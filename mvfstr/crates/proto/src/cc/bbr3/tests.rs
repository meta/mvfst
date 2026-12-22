/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::collections::VecDeque;
use std::mem;
use std::time::Duration;
use std::time::Instant;

use super::*;
use crate::cc::AckPart;
use crate::cc::Bbr3Config;
use crate::cc::Bbr3Rules;
use crate::cc::Cc;
use crate::cc::CcConfig;
use crate::cc::CongestionSignal;
use crate::config::CongestionControl;
use crate::recovery::Space;
use crate::recovery::loss::RateSample;
use crate::recovery::sent::LostSample;

mod loss;
mod probe_rtt;
mod undo;

const MSS: u64 = 1200;
const MS: Duration = Duration::from_millis(1);
/// The initial window: ten datagrams.
const IW: u64 = 10 * MSS;

/// An unacknowledged packet as the sender recorded it.
#[derive(Clone, Copy)]
struct Packet {
    pn: u64,
    sent: Instant,
    delivered: u64,
    lost: u64,
    total_sent: u64,
    tx_in_flight: u64,
    app_limited: bool,
}

/// A sender of full-size packets driving a BBR3 controller, whose rate samples carry `bw`.
struct Sim {
    cc: Cc,
    now: Instant,
    pn: u64,
    delivered: u64,
    lost: u64,
    total_sent: u64,
    declared: u32,
    flight: VecDeque<Packet>,
    bw: u64,
    app_limited: bool,
    /// RS.lost for the next rate sample, in place of the computed one.
    sample_lost: Option<u64>,
    /// Whether to leave the next ACK frame without an RTT sample, as when its largest acknowledged
    /// packet was acknowledged before.
    no_rtt_sample: bool,
}

impl Sim {
    fn new() -> Self {
        Self::start(CcConfig::default(), CcStart::default())
    }

    fn start(config: CcConfig, start: CcStart) -> Self {
        Self {
            cc: Cc::start(CongestionControl::Bbr3, &config, MSS as u16, &start).unwrap(),
            now: crate::recovery::test_epoch(),
            pn: 0,
            delivered: 0,
            lost: 0,
            total_sent: start.total_sent,
            declared: 0,
            flight: VecDeque::new(),
            bw: 1_000_000,
            app_limited: false,
            sample_lost: None,
            no_rtt_sample: false,
        }
    }

    fn bbr(&self) -> &Bbr3 {
        self.cc.bbr3()
    }

    fn bbr_mut(&mut self) -> &mut Bbr3 {
        match &mut self.cc {
            Cc::Bbr3(b) => b,
            _ => unreachable!(),
        }
    }

    /// Sends one packet, app-limited if `app_limited`, and acknowledges everything with a
    /// sample of `bw` from it.
    fn sample(&mut self, bw: u64, app_limited: bool) {
        (self.bw, self.app_limited) = (bw, app_limited);
        self.send(1);
        self.ack(self.flight.len());
        self.app_limited = false;
    }

    fn rate(&self) -> u64 {
        self.cc.pacing_rate(Duration::ZERO).get()
    }

    fn inflight(&self) -> u64 {
        self.flight.len() as u64 * MSS
    }

    /// Sends `n` packets now.
    fn send(&mut self, n: usize) {
        for _ in 0..n {
            let before = self.inflight();
            self.total_sent += MSS;
            self.cc.on_sent(&SentEvent {
                time_sent: self.now,
                bytes_in_flight: before,
                size: MSS as u16,
                total_sent: self.total_sent,
                on_path: true,
            });
            self.flight.push_back(Packet {
                pn: self.pn,
                sent: self.now,
                delivered: self.delivered,
                lost: self.lost,
                total_sent: self.total_sent,
                tx_in_flight: before + MSS,
                app_limited: self.app_limited,
            });
            self.pn += 1;
        }
    }

    /// Acknowledges the `n` oldest packets in one ACK frame.
    fn ack(&mut self, n: usize) -> bool {
        self.event(0, n, 0, false)
    }

    /// Declares the `n` oldest packets lost in a loss timeout.
    fn lose(&mut self, n: usize) -> bool {
        self.event(n, 0, 0, false)
    }

    /// Declares the `lost` oldest packets lost and acknowledges the `acked` next ones, with
    /// `spurious` earlier losses, in one ACK frame, or in a loss timeout if `acked` and `spurious`
    /// are 0. Returns whether to mark the connection app-limited.
    fn event(&mut self, lost: usize, acked: usize, spurious: u32, persistent: bool) -> bool {
        let lost: Vec<Packet> = self.flight.drain(..lost).collect();
        let samples: Vec<LostSample> = lost
            .iter()
            .map(|p| LostSample {
                size: MSS as u16,
                pn: p.pn,
                space: Space::Data,
                tx_in_flight: p.tx_in_flight,
                is_app_limited: p.app_limited,
            })
            .collect();
        self.lost += MSS * lost.len() as u64;
        self.declared = self.declared + lost.len() as u32 - spurious;
        let newest = self.flight.drain(..acked).next_back();
        self.delivered += MSS * acked as u64;
        let rate = newest.map(|p| {
            let delivered = self.delivered - p.delivered;
            RateSample {
                prior_delivered: p.delivered,
                delivered,
                interval: Duration::from_nanos(delivered * 1_000_000_000 / self.bw),
                delivery_rate: self.bw,
                is_app_limited: p.app_limited,
                tx_in_flight: p.tx_in_flight,
                lost: self.sample_lost.take().unwrap_or(self.lost - p.lost),
                total_sent: p.total_sent,
            }
        });
        let no_rtt_sample = mem::take(&mut self.no_rtt_sample);
        let ack = (acked > 0 || spurious > 0).then(|| AckPart {
            acked_bytes: MSS * acked as u64,
            largest_acked_sent: newest.map(|p| p.sent),
            rtt_sample: newest.filter(|_| !no_rtt_sample).map(|p| self.now - p.sent),
            rate,
        });
        self.cc.on_ack_or_loss(&AckOrLoss {
            now: self.now,
            ack,
            delivered: self.delivered,
            total_sent: self.total_sent,
            bytes_in_flight: self.inflight(),
            lost: &samples,
            largest_lost_sent: lost.last().map(|p| p.sent),
            persistent_congestion: persistent,
            spurious,
            newly_lost: lost.len() as u32,
            declared_lost: self.declared,
        })
    }

    /// Sends `n` packets and acknowledges them all in one ACK frame `rtt` later.
    fn round(&mut self, n: usize, rtt: Duration) {
        self.send(n);
        self.now += rtt;
        self.ack(n);
    }

    /// Fills the pipe at 1 MB/s with a 20 ms RTT, a BDP of 20,000 bytes, and enters Drain at a
    /// round start with 30 packets in flight.
    fn to_drain(&mut self) {
        self.bw = 1_000_000;
        for _ in 0..3 {
            self.round(10, 20 * MS);
        }
        self.send(40);
        self.now += 20 * MS;
        self.ack(10);
        assert_eq!(self.bbr().state, State::Drain);
    }

    /// Continues [`Sim::to_drain`] with three rounds that keep 29 packets in flight and end Drain.
    fn to_probe_bw(&mut self) {
        self.to_drain();
        for _ in 0..3 {
            self.send(30);
            self.now += 20 * MS;
            self.ack(self.flight.len() - 29);
        }
        assert_eq!(self.bbr().state, State::ProbeBwDown);
    }

    /// Continues [`Sim::to_probe_bw`] through CRUISE, REFILL once the probe wait has passed, and
    /// UP at the next round start, 20 ms later, with one packet left in flight.
    fn to_probe_bw_up(&mut self) {
        self.to_probe_bw();
        let refill = self.now + self.bbr().bw_probe_wait + MS;
        self.ack(13);
        assert_eq!(self.bbr().state, State::ProbeBwCruise);
        self.now = refill;
        self.ack(1);
        assert_eq!(self.bbr().state, State::ProbeBwRefill);
        self.send(2);
        self.now += 20 * MS;
        self.ack(self.flight.len() - 1);
        assert_eq!(self.bbr().state, State::ProbeBwUp);
    }
}

/// Returns a controller in UP at 1.25 * 1 MB/s whose pipe has just emptied, and when it emptied.
pub(crate) fn up_and_idle() -> (Cc, Instant) {
    let mut sim = Sim::new();
    sim.to_probe_bw_up();
    sim.now += 20 * MS;
    sim.ack(1);
    (sim.cc, sim.now)
}

/// Runs [`up_and_idle`], then sets a bandwidth estimate of `bw` bytes per second and a window of
/// `cwnd` bytes: UP paces at 1.25 * `bw`, and a restart from idle at `bw`.
pub(crate) fn up_and_idle_at(bw: u64, cwnd: u64) -> (Cc, Instant) {
    let (mut cc, idle) = up_and_idle();
    let Cc::Bbr3(bbr) = &mut cc else {
        unreachable!("up_and_idle gives a BBR3 controller")
    };
    bbr.bw = bw;
    bbr.pacing_rate = gain(bw, PROBE_BW_UP_PACING_GAIN);
    bbr.window.cwnd = cwnd;
    (cc, idle)
}

#[test]
fn starts_in_startup_with_the_initial_window_paced_at_2_77_times_it_per_srtt_or_1ms() {
    let sim = Sim::new();
    assert_eq!(sim.bbr().state, State::Startup);
    assert_eq!(sim.cc.cwnd(), IW);
    assert_eq!(sim.rate(), IW * 277 * 1000 / 100);
    // The path's smoothed RTT counts once it has an RTT sample.
    let start = CcStart {
        srtt: Some(40 * MS),
        ..CcStart::default()
    };
    let sim = Sim::start(CcConfig::default(), start);
    assert_eq!(sim.rate(), IW * 277 * 25 / 100);
    assert_eq!(sim.cc.ssthresh(), u64::MAX);
}

#[test]
fn the_initial_pacing_rate_is_set_again_from_the_first_min_rtt() {
    // Without an RTT sample the initial rate uses 1 ms; the first sample sets it again from
    // 100 ms, even though that lowers it. The bandwidth is too low to matter.
    let mut sim = Sim::new();
    sim.bw = 1000;
    sim.round(1, 100 * MS);
    assert_eq!(sim.rate(), IW * 277 * 10 / 100);
    // Only once.
    sim.round(1, 50 * MS);
    assert_eq!(sim.rate(), IW * 277 * 10 / 100);
}

#[test]
fn startup_raises_the_pacing_rate_to_2_77_bw_and_never_lowers_it() {
    // The rate is not discounted by a pacing margin, and before full_bw_reached it only rises.
    let start = CcStart {
        srtt: Some(10 * MS),
        ..CcStart::default()
    };
    let mut sim = Sim::start(CcConfig::default(), start);
    let initial = sim.rate();
    sim.bw = 1_000_000;
    sim.round(1, 10 * MS);
    assert_eq!(sim.rate(), initial, "2.77 * bw is lower");
    sim.bw = 2_000_000;
    sim.round(1, 10 * MS);
    assert_eq!(sim.rate(), 5_540_000);
}

#[test]
fn startup_grows_cwnd_by_the_newly_acked_bytes_below_max_inflight_or_the_initial_window() {
    // A BDP of 2,400 bytes at 120 kB/s and 20 ms: max_inflight is the budget of three 2-MSS
    // send quanta, below cwnd, but C.delivered is still below InitialCwnd.
    let mut sim = Sim::start(extra_acked_once_the_pipe_is_full(), CcStart::default());
    sim.bw = 120_000;
    sim.send(10);
    sim.now += 20 * MS;
    sim.ack(2);
    assert_eq!(sim.cc.cwnd(), IW + 2 * MSS);
    sim.ack(8);
    assert_eq!(sim.cc.cwnd(), IW + 2 * MSS);
    // A BDP of 24,000 bytes: max_inflight is twice that.
    sim.bw = 1_200_000;
    sim.round(12, 20 * MS);
    assert_eq!(sim.cc.cwnd(), 24 * MSS);
    sim.round(24, 20 * MS);
    assert_eq!(sim.cc.cwnd(), 48 * MSS);
    sim.round(48, 20 * MS);
    assert_eq!(sim.cc.cwnd(), 48 * MSS, "at or above max_inflight");
}

#[test]
fn startup_ends_after_three_rounds_without_25_percent_growth_of_max_bw() {
    let mut sim = Sim::new();
    sim.bw = 1_000_000;
    sim.round(10, 20 * MS);
    sim.round(10, 20 * MS);
    // A mid-round sample 25% higher raises max_bw, which the next round start compares,
    // although that round's own sample is lower.
    sim.send(20);
    sim.now += 20 * MS;
    sim.ack(10);
    sim.bw = 1_250_000;
    sim.ack(10);
    sim.bw = 1_000_000;
    sim.round(10, 20 * MS);
    assert_eq!(sim.bbr().state, State::Startup);
    // App-limited rounds do not count.
    sim.app_limited = true;
    sim.round(10, 20 * MS);
    sim.app_limited = false;
    sim.round(10, 20 * MS);
    sim.round(10, 20 * MS);
    assert_eq!(sim.bbr().state, State::Startup);
    sim.round(10, 20 * MS);
    // Drain, which ends at once with an empty pipe, and DOWN too.
    assert!(sim.bbr().full_bw_reached);
    assert_eq!(sim.bbr().state, State::ProbeBwCruise);
}

#[test]
fn drain_ends_after_three_full_rounds_or_at_inflight_1() {
    // Drain entered at a round start ends when round_count reaches its start + 3.
    let mut sim = Sim::new();
    sim.to_drain();
    let start = sim.bbr().round_count;
    // Each round acknowledges the previous flight and one packet of a new one, keeping 29
    // packets in flight, above Inflight(1.0) = 20,000 bytes, as `Sim::to_probe_bw` does.
    for round in 1..=3 {
        sim.send(30);
        sim.now += 20 * MS;
        let n = sim.flight.len() - 29;
        sim.ack(n);
        assert_eq!(sim.bbr().round_count, start + round);
        let expected = if round < 3 {
            State::Drain
        } else {
            State::ProbeBwDown
        };
        assert_eq!(sim.bbr().state, expected, "round {round}");
    }
    // Or once inflight is at most Inflight(1.0).
    let mut sim = Sim::new();
    sim.to_drain();
    sim.ack(13);
    assert_eq!(sim.bbr().state, State::Drain);
    sim.ack(1);
    assert_eq!(sim.inflight(), 16 * MSS);
    // DOWN, which ends at once at that inflight.
    assert_eq!(sim.bbr().state, State::ProbeBwCruise);
}

/// Returns the controller settings with the Reno-coexistence bound off, so that only the probe
/// wait starts a bandwidth probe.
fn without_reno_bound() -> CcConfig {
    CcConfig {
        bbr3: Bbr3Config {
            reno_coexistence: false,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn probe_bw_cycles_down_cruise_refill_up_with_a_probe_wait_of_2_to_3_seconds() {
    let mut sim = Sim::start(without_reno_bound(), CcStart::default());
    sim.to_probe_bw();
    let down = sim.now;
    let wait = sim.bbr().bw_probe_wait;
    // 2 s plus a whole number of milliseconds below 1,000, without a Reno bound.
    let in_range = |wait: Duration| {
        wait >= 2000 * MS && wait < 3000 * MS && wait.subsec_nanos().is_multiple_of(1_000_000)
    };
    assert!(in_range(wait), "{wait:?}");
    // CRUISE once inflight is at most Inflight(max_bw, 1.0), 20,000 bytes.
    sim.ack(12);
    assert_eq!(sim.bbr().state, State::ProbeBwDown);
    sim.ack(1);
    assert_eq!(sim.bbr().state, State::ProbeBwCruise);
    // REFILL once the wait has passed.
    sim.now = down + wait;
    sim.ack(1);
    assert_eq!(sim.bbr().state, State::ProbeBwCruise);
    sim.now += MS;
    sim.ack(1);
    assert_eq!(sim.bbr().state, State::ProbeBwRefill);
    // UP at the next round start. The plateau check starts from max_bw, not from this ACK's
    // lower sample.
    sim.send(1);
    sim.bw = 800_000;
    sim.ack(sim.flight.len());
    sim.bw = 1_000_000;
    assert_eq!(sim.bbr().state, State::ProbeBwUp);
    assert!(sim.bbr().check_probe_loss);
    assert_eq!(sim.bbr().full_bw, 1_000_000);
    // DOWN again after three rounds without growth of max_bw, with a new wait.
    sim.round(10, 20 * MS);
    sim.round(10, 20 * MS);
    assert_eq!(sim.bbr().state, State::ProbeBwUp);
    let cycle = sim.bbr().cycle_count;
    sim.send(20);
    sim.now += 20 * MS;
    sim.ack(10);
    assert_eq!(sim.bbr().state, State::ProbeBwDown);
    assert!(in_range(sim.bbr().bw_probe_wait));
    // The probe's samples end at the next round start, which ends the cycle.
    assert_eq!(sim.bbr().cycle_count, cycle);
    sim.send(1);
    sim.ack(sim.flight.len());
    assert_eq!(sim.bbr().cycle_count, cycle + 1);
    // The wait is reproducible from the seed.
    let waits: Vec<Duration> = (0..4)
        .map(|seed| {
            let mut sim = Sim::start(
                without_reno_bound(),
                CcStart {
                    seed,
                    ..CcStart::default()
                },
            );
            sim.to_probe_bw();
            sim.bbr().bw_probe_wait
        })
        .collect();
    assert_eq!(waits[0], wait);
    assert!(waits.iter().any(|w| *w != wait), "{waits:?}");
}

/// SplitMix64's increment, by which the controller's generator state advances at each draw.
const SPLITMIX64_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// Returns the first `N` outputs of the SplitMix64 generator that `seed` starts.
fn splitmix64<const N: usize>(seed: u64) -> [u64; N] {
    let mut state = seed;
    std::array::from_fn(|_| {
        state = state.wrapping_add(SPLITMIX64_GAMMA);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    })
}

/// Returns a start whose random choices come from `seed`.
fn seeded(seed: u64) -> CcStart {
    CcStart {
        seed,
        ..CcStart::default()
    }
}

#[test]
fn the_probe_wait_draws_the_reno_rounds_before_the_jitter() {
    // Entering DOWN draws twice from the seed: the rounds counter's start, 0 or 1, then the
    // probe wait's jitter, whether or not the Reno bound is on. Nothing draws before the first
    // DOWN, so these are the seed's first two outputs.
    let mut starts = [false; 2];
    for seed in 0..8 {
        let [first, second] = splitmix64(seed);
        starts[usize::from(first % 2 == 1)] = true;
        for config in [CcConfig::default(), without_reno_bound()] {
            let reno = config.bbr3.reno_coexistence;
            let mut sim = Sim::start(config, seeded(seed));
            sim.to_probe_bw();
            assert_eq!(
                (sim.bbr().rounds_since_probe_up(), sim.bbr().bw_probe_wait),
                (
                    first % 2,
                    MIN_PROBE_WAIT + Duration::from_millis(second % 1000)
                ),
                "seed {seed}, Reno bound {reno}"
            );
            assert_eq!(
                sim.bbr().rng(),
                seed.wrapping_add(SPLITMIX64_GAMMA.wrapping_mul(2)),
                "seed {seed}, Reno bound {reno}: two draws"
            );
        }
    }
    assert_eq!(
        starts,
        [true, true],
        "the seeds start the counter at 0 and at 1"
    );
}

/// Records the state, the rounds counter and cwnd in `seen` if the controller is in ProbeBW, and
/// returns whether it is in REFILL.
fn record_probe_bw(sim: &Sim, seen: &mut Vec<(State, u64, u64)>) -> bool {
    let bbr = sim.bbr();
    if bbr.is_in_probe_bw() {
        seen.push((bbr.state, bbr.rounds_since_probe_up(), sim.cc.cwnd()));
    }
    bbr.state == State::ProbeBwRefill
}

/// Runs the path of [`down_cruises_once_inflight_is_at_most_the_bdp_with_its_quantization_budget`]
/// (100 kB/s and 20 ms, a BDP of 2,000 bytes) with `config` and `seed` to the end of Drain, then
/// CRUISE and rounds of one datagram, until REFILL. Returns (state, rounds counter, cwnd) after
/// each ACK in ProbeBW, the last one REFILL's, and the time from the DOWN entry to REFILL.
fn reno_rounds_at_a_bdp_of_2000_bytes(
    config: CcConfig,
    seed: u64,
) -> (Vec<(State, u64, u64)>, Duration) {
    let mut sim = Sim::start(config, seeded(seed));
    sim.bw = 100_000;
    for _ in 0..3 {
        sim.round(10, 20 * MS);
    }
    sim.send(20);
    sim.now += 20 * MS;
    sim.ack(10);
    assert_eq!(sim.bbr().state, State::Drain);
    let mut seen = Vec::new();
    // Drain ends at its third round start, ten packets staying in flight.
    for _ in 0..3 {
        sim.send(11);
        sim.now += 20 * MS;
        sim.ack(sim.flight.len() - 10);
        if record_probe_bw(&sim, &mut seen) {
            break;
        }
    }
    let down = sim.bbr().cycle_stamp.expect("DOWN was entered");
    // The packets sent before DOWN start no round; then each round of one datagram starts one.
    if sim.bbr().state != State::ProbeBwRefill {
        sim.ack(sim.flight.len());
        let mut rounds = 0;
        while !record_probe_bw(&sim, &mut seen) {
            rounds += 1;
            assert!(rounds <= 50, "no REFILL within 50 rounds of DOWN: {seen:?}");
            sim.round(1, 20 * MS);
        }
    }
    (seen, sim.now - down)
}

#[test]
fn the_mvfst_reno_target_adds_the_quantization_budget() {
    // The draft's target is the BDP, 2,000 bytes, one datagram; mvfst's adds the quantization
    // budget, Inflight(max_bw, 1.0) of three 2-MSS send quanta, 7,200 bytes, six datagrams. REFILL
    // starts at the ACK whose round start takes the counter to that many, from its start of 0 or 1,
    // long before the probe wait.
    let mut starts = [false; 2];
    for seed in 0..4 {
        starts[usize::from(splitmix64::<1>(seed)[0] % 2 == 1)] = true;
        for (rules, target) in [(Bbr3Rules::Draft, 1), (Bbr3Rules::Mvfst, 6)] {
            let (seen, wait) = reno_rounds_at_a_bdp_of_2000_bytes(with_rules(rules), seed);
            let (refill, before) = seen.split_last().expect("REFILL was recorded");
            // cwnd does not bound mvfst's target below 7,200 bytes.
            for (state, counter, cwnd) in before {
                assert!(
                    *cwnd >= 7200,
                    "seed {seed}, {rules:?}: cwnd {cwnd} in {state:?}"
                );
                assert!(
                    *counter < target,
                    "seed {seed}, {rules:?}: {state:?} at {counter} rounds: {seen:?}"
                );
            }
            assert_eq!(
                (refill.0, refill.1),
                (State::ProbeBwRefill, target),
                "seed {seed}, {rules:?}: {seen:?}"
            );
            assert!(
                wait < MIN_PROBE_WAIT / 2,
                "seed {seed}, {rules:?}: {wait:?}"
            );
        }
    }
    assert_eq!(
        starts,
        [true, true],
        "the seeds start the counter at 0 and at 1"
    );
}

#[test]
fn reno_coexistence_waits_at_most_63_rounds() {
    // At 100 MB/s and 10 ms the BDP is 1,000,000 bytes, 833 datagrams, and cwnd stays far above 63
    // datagrams, so the bound waits its cap: REFILL starts when the counter reaches 63, 62 or 63
    // round starts after DOWN by the counter's start, at 10 ms a round long before the probe wait.
    let mut starts = [false; 2];
    for seed in 0..4 {
        let start = splitmix64::<1>(seed)[0] % 2;
        starts[usize::from(start == 1)] = true;
        let mut sim = Sim::start(CcConfig::default(), seeded(seed));
        sim.bw = 100_000_000;
        // Startup ends three rounds after the first sample, and Drain on the same ACK with this
        // little in flight.
        let mut startup = 0;
        while !sim.bbr().is_in_probe_bw() {
            startup += 1;
            assert!(startup <= 10, "seed {seed}: {:?}", sim.bbr().state);
            sim.round(100, 10 * MS);
        }
        let down = sim.bbr().cycle_stamp.expect("DOWN was entered");
        assert_eq!(
            down, sim.now,
            "seed {seed}: DOWN was entered at the latest ACK"
        );
        let down_round = sim.bbr().round_count;
        let mut rounds = 0;
        while sim.bbr().state != State::ProbeBwRefill {
            assert!(
                sim.cc.cwnd() >= 64 * MSS,
                "seed {seed}: cwnd {}",
                sim.cc.cwnd()
            );
            rounds += 1;
            assert!(rounds <= 400, "seed {seed}: no REFILL within 400 rounds");
            sim.round(1, 10 * MS);
        }
        assert_eq!(
            (
                sim.bbr().rounds_since_probe_up(),
                sim.bbr().round_count - down_round
            ),
            (63, 63 - start),
            "seed {seed}"
        );
        assert!(
            sim.now - down < MIN_PROBE_WAIT,
            "seed {seed}: {:?}",
            sim.now - down
        );
    }
    assert_eq!(
        starts,
        [true, true],
        "the seeds start the counter at 0 and at 1"
    );
}

#[test]
fn down_cruises_once_inflight_is_at_most_the_bdp_with_its_quantization_budget() {
    // At 100 kB/s and 20 ms the BDP is 2,000 bytes, so Inflight(max_bw, 1.0) is the quantization
    // budget, three 2-MSS send quanta or 7,200 bytes.
    let mut sim = Sim::start(without_reno_bound(), CcStart::default());
    sim.bw = 100_000;
    for _ in 0..3 {
        sim.round(10, 20 * MS);
    }
    // Startup ends at the next round start, and Drain three rounds later, ten packets staying
    // in flight.
    sim.send(20);
    sim.now += 20 * MS;
    sim.ack(10);
    assert_eq!(sim.bbr().state, State::Drain);
    for _ in 0..3 {
        sim.send(11);
        sim.now += 20 * MS;
        sim.ack(sim.flight.len() - 10);
    }
    assert_eq!(sim.bbr().state, State::ProbeBwDown);
    sim.ack(3);
    assert_eq!(sim.inflight(), 7 * MSS);
    assert_eq!(sim.bbr().state, State::ProbeBwDown);
    sim.ack(2);
    assert_eq!(sim.bbr().state, State::ProbeBwCruise);
}

#[test]
fn the_send_quantum_follows_the_granularity_and_the_offload_budget_adds_rate_times_horizon() {
    // At 100 kB/s the BDP is too small to matter, and the rate stays the initial one,
    // 2.77 * InitialCwnd per min_rtt.
    for (rtt, granularity, horizon, rate, quantum) in [
        (10u32, MS, 0u32, 3_324_000u64, 3_324u64),
        (10, 2 * MS, 0, 3_324_000, 6_648),
        (10, 30 * MS, 0, 3_324_000, 65_536),
        (20, MS, 0, 1_662_000, 2 * MSS),
        (10, 2 * MS, 5, 3_324_000, 6_648),
    ] {
        let start = CcStart {
            pacing_granularity: granularity,
            horizon: horizon * MS,
            ..CcStart::default()
        };
        let mut sim = Sim::start(CcConfig::default(), start);
        sim.bw = 100_000;
        sim.round(1, rtt * MS);
        assert_eq!(sim.rate(), rate);
        // The send quantum is clamp(pacing_rate * granularity, 2 MSS, 64 KiB).
        assert_eq!(sim.bbr().send_quantum, quantum, "{granularity:?}");
        // The offload budget is three quanta plus pacing_rate * horizon.
        let budget = 3 * quantum + rate * u64::from(horizon) / 1000;
        assert_eq!(sim.bbr().max_inflight(), budget, "{horizon} ms");
    }
}

#[test]
fn the_offload_budget_saturates_at_any_rate_and_horizon() {
    // In UP, where the budget also gains two datagrams.
    let mut sim = Sim::new();
    sim.to_probe_bw_up();
    let bbr = sim.bbr_mut();
    bbr.pacing_rate = u64::MAX;
    bbr.horizon = Duration::from_secs(16);
    assert_eq!(sim.bbr().offload_budget(), u64::MAX);
    assert_eq!(sim.bbr().max_inflight(), u64::MAX);
}

/// Returns the controller settings with the initial window sent unpaced.
fn unpaced_initial_window() -> CcConfig {
    CcConfig {
        bbr3: Bbr3Config {
            pace_initial_window: false,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn the_initial_window_is_paced_from_construction_at_2_77_times_it_per_1ms() {
    // No RTT sample and nothing sent: the controller is ready to pace at once, at the initial
    // rate with 1 ms for the missing srtt.
    let sim = Sim::new();
    assert!(sim.cc.pacing_ready(), "before the first send");
    let initial = IW * 2770;
    assert!(
        sim.rate().abs_diff(initial) <= IW,
        "{} B/s, want {initial} B/s within one initial window",
        sim.rate()
    );
    // With the initial window unpaced, pacing waits for it.
    let sim = Sim::start(unpaced_initial_window(), CcStart::default());
    assert!(!sim.cc.pacing_ready(), "before the first send");
}

#[test]
fn pacing_waits_for_a_control_update_after_the_initial_window_is_sent() {
    // The initial window goes out unpaced.
    let mut sim = Sim::start(unpaced_initial_window(), CcStart::default());
    sim.send(5);
    sim.ack(1);
    assert!(
        !sim.cc.pacing_ready(),
        "a control update before InitialCwnd is sent"
    );
    sim.send(6);
    assert_eq!(sim.total_sent, IW + MSS);
    assert!(!sim.cc.pacing_ready(), "no control update yet");
    sim.ack(1);
    assert!(sim.cc.pacing_ready());
}

#[test]
fn an_app_limited_sample_enters_max_bw_only_above_it() {
    let mut sim = Sim::new();
    sim.to_probe_bw();
    assert_eq!(sim.bbr().cycle_count, 1);
    // An app-limited sample equal to max_bw does not enter the filter, so it does not keep
    // max_bw for another cycle.
    sim.sample(1_000_000, true);
    sim.sample(800_000, false);
    assert_eq!(sim.bbr().bw, 1_000_000);
    sim.bbr_mut().cycle_count = 2;
    sim.sample(800_000, false);
    assert_eq!(sim.bbr().bw, 800_000);
    sim.sample(900_000, true);
    assert_eq!(sim.bbr().bw, 900_000);
}

/// Returns the controller settings with extra_acked left out of max_inflight until the pipe is
/// full.
fn extra_acked_once_the_pipe_is_full() -> CcConfig {
    CcConfig {
        bbr3: Bbr3Config {
            ack_aggregation_in_startup: false,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Returns the controller settings with `rules`.
fn with_rules(rules: Bbr3Rules) -> CcConfig {
    CcConfig {
        bbr3: Bbr3Config {
            rules,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn extra_acked_joins_max_inflight_once_the_pipe_is_full() {
    // A first ACK of 10 packets has all its bytes in excess of bw * interval.
    let mut sim = Sim::start(extra_acked_once_the_pipe_is_full(), CcStart::default());
    sim.bw = 1_000_000;
    sim.round(10, 20 * MS);
    assert_eq!(sim.bbr().extra_acked, 10 * MSS);
    // It stays out of max_inflight in Startup, where max_inflight is twice the 20,000-byte BDP.
    assert_eq!(sim.bbr().max_inflight(), 40_000);
    // Startup's filter keeps only the current round.
    sim.round(1, 20 * MS);
    assert_eq!(sim.bbr().extra_acked, MSS);
    // Once the pipe is full, it joins max_inflight and lasts ten rounds.
    let mut sim = Sim::start(extra_acked_once_the_pipe_is_full(), CcStart::default());
    sim.to_probe_bw();
    sim.ack(20);
    let extra = sim.bbr().extra_acked;
    assert!(extra >= 20 * MSS, "{extra}");
    assert_eq!(sim.bbr().max_inflight(), 40_000 + extra);
    sim.round(9, 20 * MS);
    assert_eq!(sim.bbr().extra_acked, extra);
}

#[test]
fn a_bandwidth_cap_bounds_bw_from_the_next_ack_and_lifting_it_restores_max_bw() {
    let mut sim = Sim::new();
    sim.to_probe_bw();
    assert_eq!(sim.cc.bandwidth(), Some(1_000_000));
    sim.cc.set_bandwidth_cap(Some(400_000));
    sim.ack(1);
    assert_eq!(sim.cc.bandwidth(), Some(400_000));
    // The pacing rate follows, at most UP's gain of 1.25 times the bound.
    assert!(sim.rate() <= 500_000, "{} B/s", sim.rate());
    sim.cc.set_bandwidth_cap(None);
    sim.ack(1);
    assert_eq!(sim.cc.bandwidth(), Some(1_000_000));
}

#[test]
fn a_bandwidth_cap_lowers_startups_pacing_rate_from_the_next_ack_and_lifting_it_restores_it() {
    // Startup never lowers its pacing rate on its own, but it does not keep a rate above 2.77
    // times the cap.
    let start = CcStart {
        srtt: Some(10 * MS),
        ..CcStart::default()
    };
    let mut sim = Sim::start(CcConfig::default(), start);
    sim.bw = 2_000_000;
    sim.round(1, 10 * MS);
    assert_eq!(sim.rate(), 5_540_000);
    sim.cc.set_bandwidth_cap(Some(400_000));
    sim.round(1, 10 * MS);
    assert_eq!(sim.bbr().state, State::Startup);
    assert_eq!(sim.cc.bandwidth(), Some(400_000));
    assert_eq!(sim.rate(), 1_108_000);
    sim.cc.set_bandwidth_cap(None);
    sim.round(1, 10 * MS);
    assert_eq!(sim.bbr().state, State::Startup);
    assert_eq!(sim.rate(), 5_540_000);
}

#[test]
fn extra_acked_joins_max_inflight_in_startup() {
    // A first ACK of 10 packets has all its bytes in excess of bw * interval, and they join
    // max_inflight, twice the 20,000-byte BDP, in Startup too.
    for rules in [Bbr3Rules::Draft, Bbr3Rules::Mvfst] {
        let mut sim = Sim::start(with_rules(rules), CcStart::default());
        sim.bw = 1_000_000;
        sim.round(10, 20 * MS);
        assert_eq!(sim.bbr().state, State::Startup, "{rules:?}");
        assert_eq!(sim.bbr().extra_acked, 10 * MSS, "{rules:?}");
        assert_eq!(sim.bbr().max_inflight(), 40_000 + 10 * MSS, "{rules:?}");
        // Under both rules, Startup's estimate keeps only the current round.
        sim.round(1, 20 * MS);
        assert_eq!(sim.bbr().state, State::Startup, "{rules:?}");
        assert_eq!(sim.bbr().extra_acked, MSS, "{rules:?}");
        assert_eq!(sim.bbr().max_inflight(), 40_000 + MSS, "{rules:?}");
    }
}

#[test]
fn the_controller_uses_the_extra_acked_estimate_its_rules_select() {
    // Once the pipe is full, excesses of 100, 80, 40 and 50 datagrams at rounds r, r + 1, r + 9
    // and r + 10. Both estimates span ten rounds, so at r + 9 both still hold the 100. At r + 10
    // the draft's maximum still holds the 80, and the three-sample estimate, which never stored
    // it, holds only the 50.
    let extra_acked = |rules| {
        let mut sim = Sim::start(with_rules(rules), CcStart::default());
        sim.to_probe_bw();
        let now = sim.now;
        let bbr = sim.bbr_mut();
        assert!(bbr.full_bw_reached);
        // A window that does not cap the excess, and rounds far past those of the earlier samples.
        bbr.window.cwnd = 1000 * MSS;
        let r = bbr.round_count + 20;
        [(100, r), (80, r + 1), (40, r + 9), (50, r + 10)].map(|(datagrams, round)| {
            // With bw 0 and nothing counted, the interval restarts, so the excess is the ACK's
            // bytes.
            bbr.bw = 0;
            bbr.extra_acked_delivered = 0;
            bbr.round_count = round;
            bbr.update_ack_aggregation(datagrams * MSS, now);
            bbr.extra_acked / MSS
        })
    };
    assert_eq!(extra_acked(Bbr3Rules::Draft), [100, 100, 100, 80]);
    assert_eq!(extra_acked(Bbr3Rules::Mvfst), [100, 100, 100, 50]);
}

/// Runs `samples` of (value, time) through a [`WindowedMax`] of `window` and through an
/// [`ExtraAckedFilter`] of `window + 1` rounds, the same window in rounds, and returns the best of
/// each after every sample.
fn windowed_and_exact(window: u64, samples: &[(u64, u64)]) -> (Vec<u64>, Vec<u64>) {
    let mut windowed = WindowedMax::default();
    windowed.set_window(window);
    let mut exact = ExtraAckedFilter::default();
    samples
        .iter()
        .map(|&(value, time)| {
            windowed.update(value, time);
            (windowed.best(), exact.update(value, time, window + 1))
        })
        .unzip()
}

#[test]
fn the_three_sample_estimate_forgets_an_in_window_runner_up_that_the_exact_maximum_keeps() {
    // The 80 at round 1 was never stored: it came within a quarter window of the best.
    let (windowed, exact) = windowed_and_exact(9, &[(100, 0), (80, 1), (50, 10)]);
    assert_eq!(windowed, [100, 100, 50]);
    assert_eq!(exact, [100, 100, 80]);
    // The quarter-window refresh stored the 90 at round 3 and the half-window refresh the 70 at
    // round 8; the 80 at round 4 came between them and was never stored.
    let samples = [(100, 0), (90, 3), (80, 4), (70, 8), (60, 10), (50, 13)];
    let (windowed, exact) = windowed_and_exact(9, &samples);
    assert_eq!(windowed, [100, 100, 100, 100, 90, 70]);
    assert_eq!(exact, [100, 100, 100, 100, 90, 80]);
}

/// One update of a [`WindowedMax`]: its window, the sample as (value, time), and the estimates as
/// (value, time) after it, best first.
type Step = (u64, (u64, u64), [(u64, u64); 3]);

#[test]
fn the_windowed_max_follows_each_branch_of_the_three_sample_estimate() {
    let traces: [(&str, &[Step]); 9] = [
        // An empty filter resets to the sample.
        ("an empty filter", &[(9, (30, 4), [(30, 4); 3])]),
        // A sample equal to the best resets, so the best's time moves: 10 rounds after it the old
        // best would have expired.
        (
            "a tie with the best",
            &[
                (9, (100, 0), [(100, 0); 3]),
                (9, (100, 5), [(100, 5); 3]),
                (9, (50, 10), [(100, 5), (50, 10), (50, 10)]),
            ],
        ),
        // A sample at or above the second best replaces it and the third.
        (
            "a new second",
            &[
                (9, (100, 0), [(100, 0); 3]),
                (9, (60, 3), [(100, 0), (60, 3), (60, 3)]),
                (9, (80, 4), [(100, 0), (80, 4), (80, 4)]),
            ],
        ),
        // A sample at or above only the third best replaces the third.
        (
            "a new third",
            &[
                (9, (100, 0), [(100, 0); 3]),
                (9, (90, 3), [(100, 0), (90, 3), (90, 3)]),
                (9, (70, 8), [(100, 0), (90, 3), (70, 8)]),
                (9, (75, 9), [(100, 0), (90, 3), (75, 9)]),
            ],
        ),
        // Once the best is older than the window, the second and third move up and the sample
        // becomes the third.
        (
            "a best that expires",
            &[
                (9, (100, 0), [(100, 0); 3]),
                (9, (80, 3), [(100, 0), (80, 3), (80, 3)]),
                (9, (70, 8), [(100, 0), (80, 3), (70, 8)]),
                (9, (60, 10), [(80, 3), (70, 8), (60, 10)]),
            ],
        ),
        // When the second best has expired too, they move up once more.
        (
            "a best and second that expire",
            &[
                (9, (100, 0), [(100, 0); 3]),
                (9, (80, 3), [(100, 0), (80, 3), (80, 3)]),
                (9, (70, 8), [(100, 0), (80, 3), (70, 8)]),
                (9, (50, 13), [(70, 8), (50, 13), (50, 13)]),
            ],
        ),
        // More than a quarter window after a best that the second equals, the sample becomes the
        // second and third: not at round 2 of a window of 9, but at round 3.
        (
            "the quarter refresh",
            &[
                (9, (100, 0), [(100, 0); 3]),
                (9, (60, 2), [(100, 0); 3]),
                (9, (60, 3), [(100, 0), (60, 3), (60, 3)]),
                (9, (40, 10), [(60, 3), (60, 3), (40, 10)]),
            ],
        ),
        // More than half a window after a second that the third equals, the sample becomes the
        // third: not at 4 rounds after it, but at 5.
        (
            "the half refresh",
            &[
                (9, (100, 0), [(100, 0); 3]),
                (9, (90, 3), [(100, 0), (90, 3), (90, 3)]),
                (9, (70, 7), [(100, 0), (90, 3), (90, 3)]),
                (9, (70, 8), [(100, 0), (90, 3), (70, 8)]),
                (9, (50, 13), [(70, 8), (50, 13), (50, 13)]),
            ],
        ),
        // A window of 0 keeps the largest sample of the current round only. Setting the window
        // keeps the estimates: at a window of 9 the 20 of round 2 is still the best at round 5.
        (
            "a window of 0",
            &[
                (0, (50, 1), [(50, 1); 3]),
                (0, (30, 1), [(50, 1); 3]),
                (0, (70, 1), [(70, 1); 3]),
                (0, (20, 2), [(20, 2); 3]),
                (0, (10, 2), [(20, 2); 3]),
                (9, (15, 5), [(20, 2), (15, 5), (15, 5)]),
                (0, (10, 6), [(10, 6); 3]),
            ],
        ),
    ];
    // The first wrong step of each trace.
    let wrong: Vec<String> = traces
        .iter()
        .filter_map(|(name, steps)| {
            let mut filter = WindowedMax::default();
            steps
                .iter()
                .enumerate()
                .find_map(|(i, &(window, (value, time), want))| {
                    filter.set_window(window);
                    filter.update(value, time);
                    let (got, best) = (filter.estimates, filter.best());
                    (got != want || best != want[0].0)
                        .then(|| format!("{name}, step {i}: {got:?} best {best}, want {want:?}"))
                })
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn max_bw_filter_bounds_the_three_sample_estimate_at_a_window_of_one() {
    // Nonzero rates over cycles that stay, advance by one or skip ahead, as ProbeBW's cycles and
    // idle periods move them. The estimate holds at least the newest sample and only samples of
    // the current and the previous cycle, so it is never above the two-cycle maximum, and it falls
    // below it when it forgets that maximum.
    let mut below = 0;
    for seed in 1..=8 {
        let mut rng = crate::testing::TestRng::new(seed);
        let mut exact = MaxBwFilter::default();
        let mut windowed = WindowedMax::default();
        windowed.set_window(1);
        let mut cycle = 0;
        for i in 0..2_000 {
            cycle += match rng.next_u64() % 8 {
                0..=4 => 0,
                5 | 6 => 1,
                _ => 2 + rng.next_u64() % 3,
            };
            let bw = 1 + rng.next_u64() % 100;
            exact.update(bw, cycle);
            windowed.update(bw, cycle);
            assert!(
                (bw..=exact.best()).contains(&windowed.best()),
                "seed {seed}, update {i}: {bw} at cycle {cycle}, {exact:?}, {windowed:?}"
            );
            below += usize::from(windowed.best() < exact.best());
        }
    }
    assert!(
        below > 0,
        "the estimate always matched the two-cycle maximum"
    );
}

#[test]
fn the_three_sample_max_bw_estimate_can_forget_the_previous_cycles_maximum() {
    // Cycle 2's 34 is stored as the third best, under cycle 1's 47. The 20 that follows in the
    // same cycle comes more than a quarter window (0 cycles) after the second best, which equals
    // the best, so it replaces the second and third. Once cycle 3 ages out cycle 1, the estimate
    // holds the 20, where the two-slot maximum of cycles 2 and 3 is 34.
    let samples = [(63, 0), (47, 1), (34, 2), (20, 2), (6, 3)];
    let mut exact = MaxBwFilter::default();
    let mut windowed = WindowedMax::default();
    windowed.set_window(1);
    let bests: Vec<(u64, u64)> = samples
        .iter()
        .map(|&(bw, cycle)| {
            exact.update(bw, cycle);
            windowed.update(bw, cycle);
            (exact.best(), windowed.best())
        })
        .collect();
    assert_eq!(bests, [(63, 63), (63, 63), (47, 47), (47, 47), (34, 20)]);
    // The controller's max_bw: the two-slot filter by default, and the estimate under mvfst's
    // rules.
    let max_bw = |rules| {
        let mut sim = Sim::start(with_rules(rules), CcStart::default());
        let bbr = sim.bbr_mut();
        for (bw, cycle) in samples {
            bbr.cycle_count = cycle;
            let rs = RateSample {
                prior_delivered: 0,
                delivered: MSS,
                interval: MS,
                delivery_rate: bw * 1000,
                is_app_limited: false,
                tx_in_flight: MSS,
                lost: 0,
                total_sent: MSS,
            };
            bbr.update_max_bw(Some(&rs), MSS);
        }
        bbr.max_bw()
    };
    assert_eq!(max_bw(Bbr3Rules::Draft), 34_000);
    assert_eq!(max_bw(Bbr3Rules::Mvfst), 20_000);
}

#[test]
fn once_the_pipe_is_full_cwnd_follows_max_inflight_and_the_rate_is_gain_times_bw() {
    let mut sim = Sim::new();
    sim.to_probe_bw();
    // Exactly gain * bw, here DOWN's 0.9, though lower than before.
    assert_eq!(sim.rate(), 900_000);
    sim.bbr_mut().window.cwnd = 100 * MSS;
    sim.ack(1);
    let max_inflight = sim.bbr().max_inflight();
    assert_eq!(sim.cc.cwnd(), max_inflight);
    sim.bbr_mut().window.cwnd = max_inflight - 2 * MSS;
    sim.ack(1);
    assert_eq!(sim.cc.cwnd(), max_inflight - MSS);
}

#[test]
fn persistent_congestion_drops_cwnd_to_4_mss_and_ending_recovery_restores_it() {
    let mut sim = Sim::new();
    sim.bw = 1_000_000;
    sim.round(10, 20 * MS);
    let cwnd = sim.cc.cwnd();
    sim.send(10);
    let sent = sim.now;
    sim.now += 100 * MS;
    sim.event(5, 0, 0, true);
    // MinPipeCwnd, not inflight plus a packet.
    assert_eq!(sim.cc.cwnd(), 4 * MSS);
    // Recovery starts at the newest send and each loss moves it there.
    assert!(sim.cc.in_recovery(sent));
    sim.send(1);
    assert!(!sim.cc.in_recovery(sim.now));
    sim.lose(1);
    assert!(sim.cc.in_recovery(sim.now));
    // An ACK of a packet sent no later than that does not end it, though cwnd grows; a later
    // one ends it and restores cwnd, which then grows by the ACK.
    sim.ack(4);
    assert!(sim.cc.in_recovery(sent));
    assert_eq!(sim.cc.cwnd(), 8 * MSS);
    sim.now += MS;
    sim.send(1);
    sim.now += 20 * MS;
    sim.ack(sim.flight.len());
    assert!(!sim.cc.in_recovery(sent));
    assert_eq!(sim.cc.cwnd(), cwnd + 2 * MSS);
}

/// Returns a sender in Startup at 1 MB/s that sent `flight` packets at once, with a loss round
/// among them whose losses are runs of consecutive packets, of the lengths in `runs`: the first
/// run, a packet sent after it, then the other runs, each in an ACK of the packet after it.
fn loss_round(flight: usize, runs: &[usize]) -> Sim {
    loss_round_with(CcConfig::default(), flight, runs)
}

/// Does what [`loss_round`] does, for a controller with `config`.
fn loss_round_with(config: CcConfig, flight: usize, runs: &[usize]) -> Sim {
    let mut sim = Sim::start(config, CcStart::default());
    sim.bw = 1_000_000;
    sim.round(10, 20 * MS);
    sim.send(flight);
    sim.now += 20 * MS;
    sim.event(runs[0], 1, 0, false);
    sim.send(1);
    for &run in &runs[1..] {
        sim.event(run, 1, 0, false);
    }
    sim
}

#[test]
fn startup_ends_on_more_than_2_percent_loss_with_6_loss_events_in_recovery() {
    // The loss round ends at the ACK of the packet sent after its first loss; the five losses
    // since are 10% of its tx_in_flight.
    let mut sim = loss_round(40, &[1; 5]);
    sim.ack(sim.flight.len());
    assert!(!sim.bbr().full_bw_reached, "five loss events");
    let mut sim = loss_round(40, &[1; 6]);
    assert!(sim.cc.in_recovery(sim.now));
    sim.ack(sim.flight.len());
    assert!(sim.bbr().full_bw_reached);
    assert_ne!(sim.bbr().state, State::Startup);
    let longterm = sim
        .bbr()
        .bdp_multiple(1_000_000, 100)
        .max(sim.bbr().inflight_latest);
    assert_eq!(sim.bbr().inflight_longterm, Some(longterm));
    // The check comes before the ACK ends recovery. A packet sent after the losses ends it;
    // its sample is given the losses' bytes, as if they counted.
    let mut sim = loss_round(40, &[1; 6]);
    sim.now += MS;
    sim.send(1);
    sim.sample_lost = Some(6 * MSS);
    sim.ack(sim.flight.len());
    assert!(!sim.cc.in_recovery(sim.now - MS));
    assert!(sim.bbr().full_bw_reached);
}

#[test]
fn startup_stays_through_too_much_loss_when_the_loss_exit_is_off() {
    // The loss round that ends Startup by default, with six loss events in recovery, 10% of its
    // tx_in_flight. Without the loss exit only the plateau ends Startup.
    let config = CcConfig {
        bbr3: Bbr3Config {
            startup_loss_exit: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sim = loss_round_with(config, 40, &[1; 6]);
    assert!(sim.cc.in_recovery(sim.now));
    sim.ack(sim.flight.len());
    assert_eq!(sim.bbr().state, State::Startup);
    assert!(!sim.bbr().full_bw_reached);
    assert_eq!(sim.bbr().inflight_longterm, None);
}

#[test]
fn a_run_of_consecutive_lost_packets_in_one_space_is_one_loss_event() {
    // Seven lost packets in five runs are five loss events, too few to end Startup, though
    // their bytes are far above 2%; in six runs they end it.
    let mut sim = loss_round(40, &[1, 2, 1, 2, 1]);
    sim.ack(sim.flight.len());
    assert!(!sim.bbr().full_bw_reached, "five runs");
    let mut sim = loss_round(40, &[1, 2, 1, 2, 1, 1]);
    sim.ack(sim.flight.len());
    assert!(sim.bbr().full_bw_reached, "six runs");
    // Packet numbers in another space do not join a run, and one not lost, such as that of an
    // ACK-only packet, ends it: Data 5 and 6 are one event, Handshake 6 another, Data 8 a third.
    let mut events = LossEvents::default();
    for (space, pn) in [
        (Space::Data, 5),
        (Space::Handshake, 6),
        (Space::Data, 6),
        (Space::Data, 8),
    ] {
        events.add(&LostSample {
            size: MSS as u16,
            pn,
            space,
            tx_in_flight: 0,
            is_app_limited: false,
        });
    }
    assert_eq!(events.count, 3);
}

#[test]
fn startup_needs_more_than_2_percent_of_the_bytes_in_flight_lost_to_end_on_loss() {
    // The packet that ends the loss round was sent with `flight - 1` packets in flight, and the
    // five losses after it are 6,000 bytes: more than 2% of 249 packets, exactly 2% of 250.
    let mut sim = loss_round(250, &[1; 6]);
    sim.ack(sim.flight.len());
    assert!(sim.bbr().full_bw_reached, "6,000 of 298,800 bytes");
    let mut sim = loss_round(251, &[1; 6]);
    sim.ack(sim.flight.len());
    assert!(!sim.bbr().full_bw_reached, "6,000 of 300,000 bytes");
}

#[test]
fn each_loss_round_starts_at_its_first_loss_and_counts_only_its_own_loss_events() {
    // Two loss rounds of three loss events each, both ending in recovery with more than 2%
    // lost, leave Startup alone; carried over, the count would reach six. A third loss round
    // with six ends Startup, since it starts at its first loss. Doubling bw at each round start
    // keeps the plateau check from ending Startup.
    let mut sim = Sim::new();
    sim.bw = 1_000_000;
    sim.round(10, 20 * MS);
    for (loss_round, events) in [(1, 3), (2, 3), (3, 6)] {
        sim.send(40);
        sim.now += 20 * MS;
        sim.bw *= 2;
        // The first loss starts the loss round, and the ACK of the packet sent after it ends it.
        sim.event(1, 1, 0, false);
        sim.send(1);
        for _ in 2..events {
            sim.event(1, 1, 0, false);
        }
        // A loss after a later send keeps recovery on past that ACK.
        sim.now += MS;
        sim.send(1);
        sim.event(1, 1, 0, false);
        sim.bw *= 2;
        sim.ack(sim.flight.len() - 1);
        assert!(sim.bbr().loss_round_start, "loss round {loss_round}");
        assert!(sim.cc.in_recovery(sim.now), "loss round {loss_round}");
        assert_eq!(
            sim.bbr().full_bw_reached,
            events == 6,
            "loss round {loss_round}"
        );
    }
}

#[test]
fn drain_entered_mid_round_counts_its_three_rounds_from_the_next_round_start() {
    let mut sim = Sim::new();
    sim.bw = 1_000_000;
    sim.send(10);
    sim.now += 20 * MS;
    // A round starts with the first ACK, and a loss round with the first loss, after it.
    sim.ack(1);
    sim.send(30);
    sim.ack(1);
    sim.lose(1);
    sim.send(20);
    sim.ack(7);
    sim.now += 20 * MS;
    // The next round starts with the first of five more losses, each its own run.
    for _ in 0..5 {
        sim.event(1, 1, 0, false);
    }
    let round = sim.bbr().round_count;
    // The first packet sent after the first loss ends the loss round, but this ACK does not
    // start a round: Startup's loss exit enters Drain mid-round, with 19 packets left in flight,
    // above Inflight(1.0) = 20,000 bytes.
    sim.ack(21);
    assert_eq!(sim.bbr().state, State::Drain);
    assert_eq!(sim.bbr().round_count, round);
    // The round under way does not count, so Drain lasts until the fourth round start.
    for n in 1..=4 {
        sim.send(30);
        sim.now += 20 * MS;
        let acked = sim.flight.len() - 29;
        sim.ack(acked);
        assert_eq!(sim.bbr().round_count, round + n);
        let expected = if n < 4 {
            State::Drain
        } else {
            State::ProbeBwDown
        };
        assert_eq!(sim.bbr().state, expected, "round {n}");
    }
}

#[test]
fn persistent_congestion_restarts_startups_plateau_count() {
    let mut sim = Sim::new();
    sim.bw = 1_000_000;
    for _ in 0..3 {
        sim.round(10, 20 * MS);
    }
    assert_eq!(sim.bbr().full_bw_count, 2);
    sim.send(10);
    sim.now += 100 * MS;
    sim.event(5, 0, 0, true);
    // The full-bw check starts over, so one round sets full_bw again and three more without
    // growth fill the pipe.
    for round in 1..=3 {
        sim.round(10, 20 * MS);
        assert!(!sim.bbr().full_bw_reached, "round {round}");
    }
    sim.round(10, 20 * MS);
    assert!(sim.bbr().full_bw_reached);
}

#[test]
fn persistent_congestion_outside_a_probe_sets_an_unset_inflight_shortterm_to_the_larger_cwnd() {
    // In DOWN, inflight_shortterm becomes max(cwnd, prior_cwnd).
    let mut sim = Sim::new();
    sim.to_probe_bw();
    let cwnd = sim.cc.cwnd();
    sim.event(5, 0, 0, true);
    assert_eq!(sim.bbr().inflight_shortterm, Some(cwnd));
    // A bound already set stays.
    sim.bbr_mut().inflight_shortterm = Some(10 * MSS);
    sim.event(5, 0, 0, true);
    assert_eq!(sim.bbr().inflight_shortterm, Some(10 * MSS));
    // Still in recovery, prior_cwnd keeps the window before the first drop to MinPipeCwnd.
    sim.bbr_mut().inflight_shortterm = None;
    sim.event(5, 0, 0, true);
    assert_eq!(sim.cc.cwnd(), 4 * MSS);
    assert_eq!(sim.bbr().inflight_shortterm, Some(cwnd));
    // Startup and UP probe, and leave it unset.
    let mut sim = Sim::new();
    sim.round(10, 20 * MS);
    sim.send(10);
    sim.event(5, 0, 0, true);
    assert_eq!(sim.bbr().inflight_shortterm, None);
    let mut sim = Sim::new();
    sim.to_probe_bw_up();
    sim.send(10);
    sim.event(5, 0, 0, true);
    assert_eq!(sim.bbr().inflight_shortterm, None);
}

#[test]
fn a_send_into_an_empty_pipe_restarts_probe_bw_at_bw_even_with_a_full_window() {
    let mut sim = Sim::new();
    sim.to_probe_bw_up();
    assert_eq!(sim.rate(), 1_250_000);
    // Only a send into an empty pipe restarts.
    sim.send(1);
    assert_eq!(sim.rate(), 1_250_000);
    sim.now += 20 * MS;
    sim.ack(sim.flight.len());
    assert_eq!(sim.bbr().state, State::ProbeBwUp);
    assert_eq!(sim.rate(), 1_250_000);
    // The sender has not marked itself app-limited, which the draft's restart requires.
    sim.send(1);
    assert_eq!(sim.rate(), 1_000_000);
}

#[test]
fn a_send_into_an_empty_pipe_restarts_the_ack_aggregation_interval_and_count() {
    let mut sim = Sim::new();
    sim.bw = 1_000_000;
    sim.round(10, 20 * MS);
    assert_eq!(sim.bbr().extra_acked_delivered, 10 * MSS);
    sim.now += 100 * MS;
    // The count of bytes delivered before the idle period is zeroed too, as in mvfst.
    sim.send(1);
    assert_eq!(sim.bbr().extra_acked_interval_start, Some(sim.now));
    assert_eq!(sim.bbr().extra_acked_delivered, 0);
}

#[test]
fn up_keeps_probing_while_inflight_longterm_limits_a_sender_that_fills_the_cwnd() {
    // inflight_longterm at the maximum window cannot grow, so it stays the limit.
    let config = CcConfig {
        max_window_packets: 100,
        ..CcConfig::default()
    };
    let mut sim = Sim::start(config, CcStart::default());
    sim.to_probe_bw_up();
    sim.now += 20 * MS;
    sim.ack(1);
    assert_eq!(sim.cc.cwnd(), 100 * MSS);
    sim.bbr_mut().inflight_longterm = Some(sim.cc.cwnd());
    // Each round the sender fills the cwnd, which is at inflight_longterm, restarts the
    // plateau check from max_bw, not from the samples' lower rate, so rounds without growth of
    // max_bw do not end UP.
    sim.bw = 900_000;
    for round in 1..=4 {
        let fill = sim.cc.cwnd().div_ceil(MSS) as usize;
        sim.round(fill, 20 * MS);
        assert_eq!(sim.bbr().state, State::ProbeBwUp, "round {round}");
        assert_eq!(sim.bbr().full_bw, 1_000_000);
    }
    // Three rounds that leave the cwnd unfilled do.
    for _ in 0..3 {
        sim.round(1, 20 * MS);
    }
    assert_eq!(sim.bbr().state, State::ProbeBwDown);
}

#[test]
fn up_adds_two_datagrams_to_the_quantization_budget() {
    let mut sim = Sim::new();
    sim.to_probe_bw_up();
    // 2.25 times the 20,000-byte BDP, plus extra_acked, plus two datagrams in UP only.
    let extra = sim.bbr().extra_acked;
    assert_eq!(sim.bbr().max_inflight(), 45_000 + extra + 2 * MSS);
    assert_eq!(sim.bbr().inflight(1_000_000, 100), 20_000 + 2 * MSS);
}

#[test]
fn a_new_datagram_size_moves_the_initial_window_the_minimum_and_the_maximum() {
    let config = CcConfig {
        max_window_packets: 20,
        ..unpaced_initial_window()
    };
    let mut sim = Sim::start(config, CcStart::default());
    sim.bw = 1_000_000;
    // InitialCwnd: a window still at it is recomputed, and pacing waits for its bytes.
    sim.cc.set_max_datagram_size(1452).unwrap();
    assert_eq!(sim.cc.cwnd(), 14_520);
    sim.round(12, 20 * MS);
    assert!(!sim.cc.pacing_ready(), "14,400 bytes sent");
    sim.round(1, 20 * MS);
    assert!(sim.cc.pacing_ready());
    // MinPipeCwnd: four datagrams of the size in use, which holds right after a change.
    sim.cc.set_max_datagram_size(1200).unwrap();
    sim.send(10);
    sim.event(5, 0, 0, true);
    assert_eq!(sim.cc.cwnd(), 4 * 1200);
    sim.cc.set_max_datagram_size(1452).unwrap();
    assert_eq!(sim.cc.cwnd(), 4 * 1452);
    // The clamp: twenty datagrams of the size in use.
    for _ in 0..3 {
        sim.round(40, 20 * MS);
    }
    assert_eq!(sim.cc.cwnd(), 20 * 1452);
}

#[test]
fn with_a_maximum_of_two_datagrams_cwnd_stays_at_four() {
    // The config accepts a maximum below MinPipeCwnd, and the floor wins without a panic.
    let config = CcConfig {
        max_window_packets: 2,
        ..CcConfig::default()
    };
    let mut sim = Sim::start(config, CcStart::default());
    assert_eq!(sim.cc.cwnd(), 4 * MSS);
    sim.bw = 1_000_000;
    sim.round(4, 20 * MS);
    assert_eq!(sim.cc.cwnd(), 4 * MSS);
    for size in [1452, 1200] {
        sim.cc.set_max_datagram_size(size).unwrap();
        assert_eq!(sim.cc.cwnd(), 4 * u64::from(size));
        sim.round(4, 20 * MS);
        assert_eq!(sim.cc.cwnd(), 4 * u64::from(size));
    }
    sim.send(4);
    sim.event(2, 0, 0, true);
    assert_eq!(sim.cc.cwnd(), 4 * MSS);
}

#[test]
fn a_ce_mark_changes_nothing() {
    // As in mvfst, BBR3 does not respond to ECN.
    let mut sim = Sim::new();
    sim.to_probe_bw();
    let before = format!("{:?}", sim.cc);
    let now = sim.now;
    sim.cc
        .on_congestion_event(now, now - 20 * MS, CongestionSignal::Ecn);
    assert_eq!(format!("{:?}", sim.cc), before);
}

#[test]
fn an_event_with_neither_a_newly_acknowledged_packet_nor_a_loss_only_resolves_the_episode() {
    let mut sim = Sim::new();
    sim.to_probe_bw();
    sim.lose(2);
    let before = format!("{:?}", sim.cc);
    // A frame that acknowledges only one of the two lost packets, late enough that an ACK would end
    // DOWN's probe wait. Only the episode's count of pending losses changes.
    sim.now += 3000 * MS;
    sim.event(0, 0, 1, false);
    assert_eq!(
        format!("{:?}", sim.cc),
        before.replace("pending: 2", "pending: 1")
    );
}

/// Returns `a * b / c`, saturating, in u128 arithmetic throughout: the reference that `mul_div`
/// must match for every input.
fn mul_div_in_u128(a: u64, b: u64, c: u64) -> u64 {
    u64::try_from(u128::from(a) * u128::from(b) / u128::from(c.max(1))).unwrap_or(u64::MAX)
}

#[test]
fn mul_div_is_as_in_u128_arithmetic_at_the_edges_of_64_bits() {
    // 65,535 × 281,479,271,743,489 is 2^64 - 1 and 2^32 × 2^32 is 2^64. The other factors are
    // the controller's gains, 10^9, and the values either side of u64::MAX over them.
    let factors = [
        0,
        1,
        2,
        3,
        50,
        90,
        100,
        277,
        1_000_000_000,
        65_535,
        281_479_271_743_489,
        1 << 32,
        (1 << 32) + 1,
        u64::MAX / 1_000_000_000,
        u64::MAX / 1_000_000_000 + 1,
        u64::MAX / 277,
        u64::MAX / 277 + 1,
        u64::MAX / 2,
        u64::MAX - 1,
        u64::MAX,
    ];
    // A divisor of 0 divides by 1.
    let divisors = [
        0,
        1,
        2,
        3,
        100,
        1_000_000_000,
        1 << 32,
        u64::MAX - 1,
        u64::MAX,
    ];
    for a in factors {
        for b in factors {
            for c in divisors {
                assert_eq!(
                    mul_div(a, b, c),
                    mul_div_in_u128(a, b, c),
                    "{a} × {b} / {c}"
                );
            }
        }
    }
    let mut rng = crate::testing::TestRng::new(0x3d1f);
    let mut wide = || rng.next_u64() >> (rng.next_u64() % 64);
    for _ in 0..20_000 {
        let (a, b, c) = (wide(), wide(), wide());
        assert_eq!(
            mul_div(a, b, c),
            mul_div_in_u128(a, b, c),
            "{a} × {b} / {c}"
        );
    }
    // The bandwidth-delay product and the rate of bytes per RTT, out to the longest RTTs.
    let rtts = [
        Duration::ZERO,
        Duration::from_nanos(1),
        MS,
        Duration::from_secs(1),
        Duration::from_nanos(u64::MAX),
        Duration::from_nanos(u64::MAX) + Duration::from_nanos(1),
        Duration::MAX,
    ];
    for rtt in rtts {
        // RTTs reach `mul_div` in nanoseconds, saturating at 64 bits.
        let nanos = u64::try_from(rtt.as_nanos()).unwrap_or(u64::MAX);
        for x in factors {
            assert_eq!(
                bdp(x, rtt),
                mul_div_in_u128(x, nanos, 1_000_000_000),
                "bdp({x}, {rtt:?})"
            );
            assert_eq!(
                rate_of(x, rtt),
                mul_div_in_u128(x, 1_000_000_000, nanos),
                "rate_of({x}, {rtt:?})"
            );
        }
    }
}
