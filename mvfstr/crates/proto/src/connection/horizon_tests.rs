/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Build-horizon tests over the pair harness of [`crate::testing`], whose links hold each
//! datagram until its release, and tests of the send times an ACK compares with the start of a
//! recovery period.

use std::num::NonZeroU64;
use std::ops::RangeInclusive;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Frames;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;

use super::Connection;
use super::cc_tests::setup;
use super::stream_tests::App;
use super::stream_tests::ORDER;
use super::stream_tests::RTT;
use super::stream_tests::config;
use super::stream_tests::pattern;
use super::stream_tests::run_apps;
use super::tests::Forge;
use super::tests::client_addr;
use super::tests::deliver;
use super::tests::handshake;
use super::tests::limits;
use super::tests::open_own_one_rtt;
use super::tests::server_addr;
use crate::AckPolicy;
use crate::CongestionControl;
use crate::DatagramSize;
use crate::EndpointConfig;
use crate::InlineSealer;
use crate::Release;
use crate::Stop;
use crate::TxLimits;
use crate::TxOutcome;
use crate::cc::Cc;
use crate::cc::CongestionSignal;
use crate::cc::SentEvent;
use crate::config::ConfigError;
use crate::config::TransportConfigBuilder;
use crate::pacer::BurstProgram;
use crate::recovery::Space;
use crate::testing::Pair;
use crate::testing::PairConfig;
use crate::testing::SentDatagram;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;

const MS: Duration = Duration::from_millis(1);
const US: Duration = Duration::from_micros(1);
const NS: Duration = Duration::from_nanos(1);

/// Returns `setup`'s pair with endpoints whose `build_horizon` is `horizon` and whose backends
/// hold datagrams for as long.
fn paired(setup: &Setup, horizon: Duration) -> PairConfig {
    let mut config = setup.pair();
    config.endpoint = EndpointConfig::builder([7; 32])
        .build_horizon(horizon)
        .build()
        .expect("an endpoint config");
    config.release_horizon = horizon;
    config
}

/// Returns the build horizons of the server's and the client's connections, with endpoints whose
/// `build_horizon` is `build` and whose backends hold datagrams for up to `release`.
fn horizons(build: Duration, release: Duration) -> (Duration, Duration) {
    let mut config = Setup::default().pair();
    config.endpoint = EndpointConfig::builder([7; 32])
        .build_horizon(build)
        .build()
        .expect("an endpoint config");
    config.release_horizon = release;
    let (_, pair) = handshake(config);
    (
        pair.server.conn().build_horizon(),
        pair.client.conn().build_horizon(),
    )
}

#[test]
fn accepted_connections_build_ahead_by_the_smaller_horizon_and_client_ones_not_at_all() {
    let zero = Duration::ZERO;
    // Without release support, connections do not build ahead.
    assert_eq!(horizons(5 * MS, zero), (zero, zero));
    assert_eq!(horizons(5 * MS, 2 * MS), (2 * MS, zero));
    assert_eq!(horizons(5 * MS, 100 * MS), (5 * MS, zero));
    assert_eq!(horizons(zero, 100 * MS), (zero, zero));
}

#[test]
fn the_advertised_max_ack_delay_grows_by_the_horizon_and_a_millisecond_below_2_14_ms() {
    let bound = Duration::from_millis((1 << 14) - 1);
    for (max_ack_delay, horizon, advertised) in
        [(25 * MS, 2 * MS, 28), (bound, Duration::ZERO, 16_383)]
    {
        let server_transport = config(|c| {
            c.ack_policy(AckPolicy {
                max_ack_delay,
                ..AckPolicy::default()
            })
        });
        let setup = Setup {
            server_transport,
            ..Setup::default()
        };
        let (_, pair) = handshake(paired(&setup, 2 * MS));
        assert_eq!(pair.server.conn().build_horizon(), horizon);
        let peer = pair.client.conn().handshake.peer_params.as_ref().unwrap();
        assert_eq!(peer.decoded.max_ack_delay, VarInt::from_u32(advertised));
    }
}

/// Returns a pair whose paced server has `f`'s settings, 1,452-byte datagrams, a 200 µs tick, a
/// window of 300 datagrams and a build horizon of 2 ms, one RTT after the handshake, with `len`
/// bytes queued on as many streams as their staging cap needs.
fn server_backlogged(
    f: impl FnOnce(TransportConfigBuilder) -> TransportConfigBuilder,
    len: usize,
) -> Pair {
    server_backlogged_ahead(f, len, 2 * MS)
}

/// Returns [`server_backlogged`]'s pair with a build horizon of `horizon`.
fn server_backlogged_ahead(
    f: impl FnOnce(TransportConfigBuilder) -> TransportConfigBuilder,
    len: usize,
    horizon: Duration,
) -> Pair {
    let server_transport = config(|c| {
        f(c.pacing(true)
            .pacing_granularity(200 * US)
            .initial_window(300)
            .datagram_size(DatagramSize::PeerMaximum {
                initial: 1200,
                cap: 1452,
            }))
    });
    let client_transport = config(|c| c.max_data(1 << 40).max_stream_data_uni(1 << 30));
    let setup = Setup {
        client_transport,
        server_transport,
        ..Setup::default()
    };
    let (_, mut pair) = handshake(paired(&setup, horizon));
    pair.run(pair.now + RTT);
    let conn = pair.server.conn_mut();
    let mut data = Bytes::from(pattern(len));
    while !data.is_empty() {
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        conn.stream(id).unwrap().send(&mut data).unwrap();
    }
    pair
}

/// Runs one attempt by the server at `now` with room for 44 datagrams, and returns its outcome
/// and the datagrams of each run.
fn server_attempt(pair: &mut Pair, now: Instant) -> (TxOutcome, Vec<Vec<SentDatagram>>) {
    server_attempt_into(pair, now, 44, &mut VecSink::new(1500))
}

/// Runs one attempt by the server at `now` with room for `max_segments` datagrams into `sink`,
/// and returns its outcome and the datagrams of each run.
fn server_attempt_into(
    pair: &mut Pair,
    now: Instant,
    max_segments: u16,
    sink: &mut VecSink,
) -> (TxOutcome, Vec<Vec<SentDatagram>>) {
    let limits = TxLimits {
        now,
        max_segments,
        ..pair.limits()
    };
    let conn = pair.server.conn_mut();
    let outcome = conn.poll_transmit(&limits, sink, &mut InlineSealer, None);
    let mut runs: Vec<Vec<SentDatagram>> = Vec::new();
    for datagram in sink.take() {
        match runs.last_mut() {
            Some(run) if run[0].meta.tx == datagram.meta.tx => run.push(datagram),
            _ => runs.push(vec![datagram]),
        }
    }
    (outcome, runs)
}

/// Returns the release of each run, after `t0`.
fn releases(pair: &Pair, t0: Instant, runs: &[Vec<SentDatagram>]) -> Vec<Duration> {
    runs.iter()
        .map(|run| pair.leaves(t0, run[0].meta.release) - t0)
        .collect()
}

#[test]
fn each_attempt_builds_full_runs_due_within_the_horizon_with_their_own_releases() {
    let mut pair = server_backlogged(|c| c, 400_000);
    let conn = pair.server.conn_mut();
    conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
    let t = 209 * US;
    assert_eq!((conn.pacer.burst(), conn.pacer.run_time()), (18, t));
    // From idle, the first attempt's two runs share a release; each later one builds two runs
    // T apart and ends with a full batch, until the next release is beyond now plus the horizon.
    let t0 = pair.now;
    let mut built = Vec::new();
    let last = loop {
        let (outcome, runs) = server_attempt(&mut pair, t0);
        assert!(runs.iter().all(|run| run.len() == 18), "{outcome:?}");
        built.push(releases(&pair, t0, &runs));
        if outcome.stop != Stop::BatchFull {
            break outcome;
        }
    };
    let zero = Duration::ZERO;
    let expected: [&[Duration]; 6] = [
        &[zero, zero],
        &[t, 2 * t],
        &[3 * t, 4 * t],
        &[5 * t, 6 * t],
        &[7 * t, 8 * t],
        &[9 * t],
    ];
    assert_eq!(built, expected);
    // The stop and pacing_at are the next release less the horizon, when an attempt can
    // build its run; an attempt a nanosecond earlier does not build it.
    let at = t0 + 10 * t - 2 * MS;
    assert_eq!((last.stop, last.pacing_at), (Stop::Pacing(at), Some(at)));
    let (early, runs) = server_attempt(&mut pair, at - NS);
    assert_eq!((early.stop, early.pacing_at), (Stop::Pacing(at), Some(at)));
    assert!(runs.is_empty());
    let (due, runs) = server_attempt(&mut pair, at);
    assert_eq!(releases(&pair, t0, &runs), [10 * t]);
    assert_eq!(due.stop, Stop::Pacing(t0 + 11 * t - 2 * MS));
}

#[test]
fn a_pacing_cap_spaces_the_stamped_releases_at_the_capped_run_time() {
    let mut pair = server_backlogged(|c| c, 400_000);
    let conn = pair.server.conn_mut();
    conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
    assert_eq!(conn.set_pacing_cap(NonZeroU64::new(31_250_000)), Ok(()));
    // A quarter of the rate gives N = 5 and T = 232 µs instead of 18 and 209 µs.
    let t = 232 * US;
    assert_eq!((conn.pacer.burst(), conn.pacer.run_time()), (5, t));
    // From idle, the credit's run and one more share a release, then each run leaves T after the
    // one before, up to the batch.
    let t0 = pair.now;
    let (outcome, runs) = server_attempt(&mut pair, t0);
    assert!(runs.iter().all(|run| run.len() == 5), "{outcome:?}");
    let zero = Duration::ZERO;
    assert_eq!(
        releases(&pair, t0, &runs),
        [zero, zero, t, 2 * t, 3 * t, 4 * t, 5 * t, 6 * t]
    );
}

#[test]
fn new_burst_sizes_size_the_next_run_and_out_of_range_ones_change_nothing() {
    let mut pair = server_backlogged(|c| c, 400_000);
    let conn = pair.server.conn_mut();
    conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
    assert_eq!(conn.pacer.burst(), 18);
    let before = format!("{:?}", conn.pacer);
    let out_of_range = |field| Err(ConfigError::OutOfRange { field });
    assert_eq!(
        conn.set_pacing_bursts(0, 5),
        out_of_range("pacing_min_burst")
    );
    assert_eq!(
        conn.set_pacing_bursts(6, 5),
        out_of_range("pacing_max_burst")
    );
    assert_eq!(format!("{:?}", conn.pacer), before);
    assert_eq!(conn.set_pacing_bursts(25, 25), Ok(()));
    // The run fills the 25 datagrams; the batch has no room for a second.
    let now = pair.now;
    let (outcome, runs) = server_attempt(&mut pair, now);
    assert_eq!(runs.iter().map(Vec::len).collect::<Vec<_>>(), [25]);
    assert_eq!(outcome.stop, Stop::BatchFull);
}

#[test]
fn new_burst_sizes_leave_an_unpaced_connections_attempts_as_they_were() {
    let unpaced = |c: TransportConfigBuilder| c.pacing(false);
    let mut pair = server_backlogged(unpaced, 100_000);
    assert_eq!(pair.server.conn_mut().set_pacing_bursts(25, 25), Ok(()));
    let mut twin = server_backlogged(unpaced, 100_000);
    let datagrams = |pair: &mut Pair| {
        let now = pair.now;
        let (outcome, runs) = server_attempt(pair, now);
        let sent = runs.iter().flatten();
        (
            outcome,
            sent.map(|d| (d.meta, d.data.len())).collect::<Vec<_>>(),
        )
    };
    assert_eq!(datagrams(&mut pair), datagrams(&mut twin));
}

fn run_sizes(runs: &[Vec<SentDatagram>]) -> Vec<usize> {
    runs.iter().map(Vec::len).collect()
}

/// Returns a backlogged paced server at 125,000,000 B/s, N = 18 and T = 209 µs, with `program`.
fn programmed(program: BurstProgram) -> Pair {
    let mut pair = server_backlogged(|c| c, 400_000);
    let conn = pair.server.conn_mut();
    conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
    assert_eq!(conn.set_burst_program(Some(program)), Ok(()));
    pair
}

#[test]
fn a_burst_program_releases_its_bytes_at_the_ceiling_then_the_tail_switching_mid_attempt() {
    // The ceiling at the controller's rate; a balance of 100 B less than one and a half runs,
    // which a refill of 1 B/s leaves as it is; a tail at a quarter of the ceiling, with N = 5 and
    // T = 232 µs.
    let program = BurstProgram::new(125_000_000, 27 * 1452 - 100, 1, 0, 31_250_000).unwrap();
    let mut pair = programmed(program);
    let t0 = pair.now;
    let (outcome, runs) = server_attempt(&mut pair, t0);
    // A full run, then one that ends at the datagram the balance runs out on, then runs at the
    // tail's T from the clock the 27 datagrams moved by one and a half runs, 313.5 µs.
    assert_eq!(run_sizes(&runs), [18, 9, 5, 5, 5], "{outcome:?}");
    assert_eq!(outcome.stop, Stop::BatchFull);
    let (burst_end, tail) = (313_500 * NS, 232 * US);
    let zero = Duration::ZERO;
    assert_eq!(
        releases(&pair, t0, &runs),
        [zero, zero, burst_end - tail, burst_end, burst_end + tail]
    );
    let burst: usize = runs[..2].iter().flatten().map(|d| d.data.len()).sum();
    assert_eq!(burst, 27 * 1452);
    // Set again, the program starts a new burst.
    let conn = pair.server.conn_mut();
    assert_eq!(conn.set_burst_program(Some(program)), Ok(()));
    let (_, runs) = server_attempt(&mut pair, t0);
    assert_eq!(run_sizes(&runs), [18, 9, 5, 5, 5]);
    // Cleared, it leaves the controller's rate, from the clock the tail left 2 ms ahead.
    let conn = pair.server.conn_mut();
    assert_eq!(conn.set_burst_program(None), Ok(()));
    assert_eq!((conn.pacer.burst(), conn.pacer.run_time()), (18, 209 * US));
    let (_, runs) = server_attempt(&mut pair, t0 + MS);
    assert_eq!(run_sizes(&runs), [18, 18]);
    let at = releases(&pair, t0, &runs);
    assert_eq!(at[1] - at[0], 209 * US);
}

#[test]
fn a_burst_programs_refill_lengthens_the_burst_and_its_overhead_shortens_it() {
    // Each datagram costs 1,452 + 48 = 1,500 B of a 60,000 B balance that refills at
    // 12,500,000 B/s. Runs of 18 move the clock by 209 µs, so the first two leave at 0 and the
    // later ones at the clock less a run's credit; the balance after each run is:
    //   two runs of 18 at 0:          60,000 - 36 × 1,500                 = 6,000 B;
    //   4 at 209 µs (refill 2,612.5): 6,000 + 2,612.5 - 4 × 1,500         = 2,612.5 B;
    //   2 at 255.445 µs (580.5625):   2,612.5 + 580.5625 - 2 × 1,500      = 193.0625 B;
    //   1 at 278.668 µs (290.2875):   193.0625 + 290.2875 - 1,500         = -1,016.65 B.
    // Each run holds the datagrams the balance covers at its start, so the burst ends on its
    // 43rd datagram, as charging datagram by datagram gives. Without the refill it would end on
    // the 40th, and without the overhead on the 42nd or later.
    let program = BurstProgram::new(125_000_000, 60_000, 12_500_000, 48, 31_250_000).unwrap();
    let mut pair = programmed(program);
    let t0 = pair.now;
    let (outcome, runs) = server_attempt(&mut pair, t0);
    assert_eq!(run_sizes(&runs), [18, 18, 4, 2, 1], "{outcome:?}");
    // The runs after it leave at the tail's T, the first one with the last datagram of the burst,
    // which is later than the clock less the tail's credit.
    let (_, runs) = server_attempt(&mut pair, t0);
    assert!(runs.iter().all(|run| run.len() == 5), "{runs:?}");
    let at = releases(&pair, t0, &runs);
    assert_eq!(at[0], 278_668 * NS);
    assert!(
        at[1..].windows(2).all(|w| w[1] - w[0] == 232 * US),
        "{at:?}"
    );
}

/// The paced datagram whose charge runs out the golden vector's balance, for an overhead of 28
/// bytes (IPv4) and 48 (IPv6).
const GOLDEN_SWITCH: [(u16, usize); 2] = [(28, 155), (48, 153)];

#[test]
fn the_golden_vector_switches_on_its_paced_datagram_and_charges_its_probe() {
    // PTM's QE program: a 180,000 B burst refilled at 250,000 B/s, then a 250,000 B/s tail,
    // under a ceiling of 2,500,000 B/s. Datagrams of 1,252 B, one per run, leave 500.8 µs apart,
    // the ceiling's spacing, so paced datagram k goes at (k - 1) × 500.8 µs and each gap refills
    // 125.2 B. Each datagram costs 1,252 B plus the overhead, 1,280 B (IPv4) or 1,300 B (IPv6),
    // and so does one 1,252 B probe sent right after paced datagram 100, at its time. The
    // refill is never clipped, so after paced datagram k, for k of 100 or more:
    //   IPv4: 180,000 - 1,280k - 1,280 + 125.2(k - 1) = 178,594.8 - 1,154.8k, which is 755.6 B
    //         at k = 154 and -399.2 B at k = 155;
    //   IPv6: 180,000 - 1,300k - 1,300 + 125.2(k - 1) = 178,574.8 - 1,174.8k, which is 5.2 B at
    //         k = 152 and -1,169.6 B at k = 153.
    // The balance runs out at 0.5 B or less, so the switch is on paced datagram 155 (IPv4) or
    // 153 (IPv6), one earlier than without the probe.
    for (overhead, switch) in GOLDEN_SWITCH {
        let bursts = |c: TransportConfigBuilder| {
            c.pacing_granularity(MS)
                .pacing_min_burst(1)
                .pacing_max_burst(1)
                .datagram_size(DatagramSize::Fixed(1252))
        };
        let mut pair = server_backlogged_ahead(bursts, 400_000, 100 * MS);
        let conn = pair.server.conn_mut();
        conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
        let program = BurstProgram::new(2_500_000, 180_000, 250_000, overhead, 250_000).unwrap();
        assert_eq!(conn.set_burst_program(Some(program)), Ok(()));
        assert_eq!(conn.pacer.run_time(), 500_800 * NS);
        let t0 = pair.now;
        // One datagram per attempt, all built at t0 within the 100 ms horizon: the paced
        // datagrams' releases, the paced datagram after which the tail's T applies, and what the
        // probe took from the balance in billionths of a byte, with whether it left the next
        // paced release where it was.
        let mut paced = Vec::new();
        let mut switched = None;
        let mut probe = None;
        while paced.len() < switch + 5 {
            if paced.len() == 100 {
                let conn = pair.server.conn_mut();
                let (before, refilled) = conn.pacer.balance().unwrap();
                let next = conn.pacer.next_release(t0);
                conn.recovery.make_probes_due(Space::Data, 1);
                let (_, runs) = server_attempt_into(&mut pair, t0, 1, &mut VecSink::new(1500));
                let datagram = &runs[0][0];
                assert_eq!(datagram.data.len(), 1252);
                assert_eq!(pair.leaves(t0, datagram.meta.release), paced[99]);
                let conn = pair.server.conn();
                let (after, at) = conn.pacer.balance().unwrap();
                let refill = 250_000 * (at.unwrap() - refilled.unwrap()).as_nanos() as i128;
                probe = Some((before + refill - after, conn.pacer.next_release(t0) == next));
            }
            let (outcome, runs) = server_attempt_into(&mut pair, t0, 1, &mut VecSink::new(1500));
            // Past the horizon, which an early switch reaches sooner.
            if runs.is_empty() {
                break;
            }
            assert_eq!(run_sizes(&runs), [1], "{outcome:?}");
            paced.push(pair.leaves(t0, runs[0][0].meta.release));
            if switched.is_none() && pair.server.conn().pacer.run_time() != 500_800 * NS {
                switched = Some(paced.len());
            }
        }
        let cost = i128::from(1252 + overhead) * 1_000_000_000;
        assert_eq!(
            (switched, probe),
            (Some(switch), Some((cost, true))),
            "overhead {overhead}"
        );
        // Datagrams up to the one after the switch leave at the ceiling's spacing; that one is
        // the first paced at the tail rate, 5.008 ms before the next.
        let gaps: Vec<Duration> = paced.windows(2).map(|w| w[1] - w[0]).collect();
        let first_tail = 1 + gaps.iter().position(|&gap| gap != 500_800 * NS).unwrap();
        assert_eq!(first_tail, switch + 1, "overhead {overhead}");
        assert_eq!(gaps[first_tail - 1], 5_008 * US);
        assert_eq!(paced[0], t0);
        assert_eq!(paced[switch] - t0, switch as u32 * 500_800 * NS);
    }
}

/// Returns a sink that refuses every slot.
fn refusing() -> VecSink {
    let mut sink = VecSink::new(1500);
    sink.set_refuse(true);
    sink
}

#[test]
fn an_attempt_reports_whether_a_run_is_due_now_and_its_first_release_after_now() {
    let mut pair = server_backlogged(|c| c, 400_000);
    let conn = pair.server.conn_mut();
    conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
    let t = conn.pacer.run_time();
    assert_eq!(t, 209 * US);
    let t0 = pair.now;
    // A refused slot leaves the run the attempt opened empty, so it reports neither.
    let (refused, _) = server_attempt_into(&mut pair, t0, 44, &mut refusing());
    assert_eq!((refused.datagrams, refused.stop), (0, Stop::Socket));
    assert_eq!((refused.due, refused.ahead), (false, None));
    // From idle, the first attempt's two runs are due now; each later attempt at the same time
    // builds runs ahead of it and reports the first one's release.
    let mut leads = Vec::new();
    loop {
        let (outcome, _) = server_attempt(&mut pair, t0);
        leads.push((outcome.due, outcome.ahead.map(|ahead| ahead - t0)));
        if outcome.stop != Stop::BatchFull {
            break;
        }
    }
    let ahead = |runs: u32| Some(runs * t);
    assert_eq!(
        leads,
        [
            (true, None),
            (false, ahead(1)),
            (false, ahead(3)),
            (false, ahead(5)),
            (false, ahead(7)),
            (false, ahead(9))
        ]
    );
    // The next run may be built at `at`. An attempt a nanosecond earlier, and one at `at` whose
    // slot is refused, build nothing and report neither.
    let at = t0 + 10 * t - 2 * MS;
    let (early, runs) = server_attempt(&mut pair, at - NS);
    assert!(runs.is_empty());
    assert_eq!((early.due, early.ahead), (false, None));
    let (refused, _) = server_attempt_into(&mut pair, at, 44, &mut refusing());
    assert_eq!((refused.datagrams, refused.stop), (0, Stop::Socket));
    assert_eq!((refused.due, refused.ahead), (false, None));
    let (late, runs) = server_attempt(&mut pair, at);
    assert_eq!(releases(&pair, t0, &runs), [10 * t]);
    assert_eq!((late.due, late.ahead), (false, Some(at + 2 * MS)));
}

#[test]
fn an_attempt_with_runs_due_now_and_after_now_reports_both_with_the_first_later_release() {
    let mut pair = server_backlogged(|c| c, 400_000);
    let conn = pair.server.conn_mut();
    conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
    let t = conn.pacer.run_time();
    // With room for four runs of 18, the first attempt from idle builds the credit's run and one
    // more, both due now, then two runs T apart.
    let t0 = pair.now;
    let (outcome, runs) = server_attempt_into(&mut pair, t0, 72, &mut VecSink::new(1500));
    assert_eq!(
        releases(&pair, t0, &runs),
        [Duration::ZERO, Duration::ZERO, t, 2 * t]
    );
    assert_eq!(outcome.stop, Stop::BatchFull);
    assert_eq!((outcome.due, outcome.ahead), (true, Some(t0 + t)));
}

/// Sets the server to 1 Gbit/s with a recording controller, then runs attempts at its time until
/// one stops for anything but a full batch, and returns the release of each datagram built, by
/// sequence number.
fn built_ahead(pair: &mut Pair) -> Vec<(u64, Instant)> {
    let conn = pair.server.conn_mut();
    conn.cc = conn.cc.recording();
    conn.recovery.enable_rate_samples();
    conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
    let now = pair.now;
    let mut leaves = Vec::new();
    loop {
        let (outcome, runs) = server_attempt(pair, now);
        for datagram in runs.iter().flatten() {
            leaves.push(pair.leaves(now, datagram.meta.release));
        }
        if outcome.stop != Stop::BatchFull {
            break;
        }
    }
    let conn = pair.server.conn();
    let from = conn.tx_seq - leaves.len() as u64;
    (from..).zip(leaves).collect()
}

fn sent_events(conn: &Connection) -> &[SentEvent] {
    match &conn.cc {
        Cc::Recording(recording) => &recording.sent,
        _ => panic!("the connection has no recording controller"),
    }
}

#[test]
fn packets_are_recorded_and_reported_sent_at_their_runs_release() {
    let mut pair = server_backlogged(|c| c, 400_000);
    let t0 = pair.now;
    let leaves = built_ahead(&mut pair);
    assert!(leaves.iter().any(|&(_, at)| at > t0));
    let conn = pair.server.conn();
    let sent = conn.recovery.space(Space::Data);
    let times: Vec<Duration> = sent
        .outstanding()
        .filter(|packet| packet.tx_seq >= leaves[0].0)
        .map(|packet| packet.time_sent() - t0)
        .collect();
    let expected: Vec<Duration> = leaves.iter().map(|&(_, at)| at - t0).collect();
    assert_eq!(times, expected);
    let events = sent_events(conn);
    let reported: Vec<Duration> = events[events.len() - expected.len()..]
        .iter()
        .map(|event| event.time_sent - t0)
        .collect();
    assert_eq!(reported, expected);
}

/// Hands the server hand-built 1-RTT packets from the client, one per frame list, at `now`.
/// The pair must not run afterwards: the client never sent these packet numbers.
fn from_client(pair: &mut Pair, now: Instant, packets: &[&[Frame<'_>]]) {
    let Pair { client, server, .. } = pair;
    let pn = client.conn().recovery.space(Space::Data).next_pn() + 10;
    for (pn, frames) in (pn..).zip(packets) {
        let packet = Forge::of(client.conn(), Space::Data, pn, frames).seal(client.conn());
        deliver(server.conn_mut(), now, client_addr(), packet);
    }
}

#[test]
fn an_ack_only_datagram_leaves_after_the_last_release_and_measures_its_delay_from_then() {
    let mut pair = server_backlogged(|c| c, 400_000);
    let t0 = pair.now;
    let last = built_ahead(&mut pair).last().unwrap().1;
    assert_eq!(last, t0 + 9 * 209 * US);
    // The packets follow a gap in the packet numbers, which makes an ACK due at once, while data
    // waits for the pacer.
    from_client(&mut pair, t0, &[&[Frame::Ping], &[Frame::Ping]]);
    let (ack, runs) = server_attempt(&mut pair, t0);
    assert_eq!((ack.datagrams, runs.len()), (1, 1), "{ack:?}");
    let datagram = &runs[0][0];
    assert!(matches!(datagram.meta.release, Release::At(_)));
    assert_eq!(pair.leaves(t0, datagram.meta.release), last);
    let conn = pair.server.conn();
    let delays: Vec<VarInt> = open_own_one_rtt(conn, &datagram.data)
        .iter()
        .flat_map(|plaintext| {
            Frames::new(plaintext)
                .filter_map(|frame| match frame.unwrap() {
                    Frame::Ack(ack) => Some(ack.delay()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .collect();
    // In units of 2^3 µs, the default ack_delay_exponent.
    let micros = u64::try_from((last - t0).as_micros()).unwrap();
    assert_eq!(delays, [VarInt::from_u64(micros >> 3).unwrap()]);
}

#[test]
fn an_ack_only_run_that_waits_for_the_last_release_is_reported_after_now_and_not_due() {
    let mut pair = server_backlogged(|c| c, 400_000);
    let t0 = pair.now;
    let last = built_ahead(&mut pair).last().unwrap().1;
    assert!(last > t0);
    from_client(&mut pair, t0, &[&[Frame::Ping], &[Frame::Ping]]);
    let (ack, runs) = server_attempt(&mut pair, t0);
    assert_eq!((ack.datagrams, runs.len()), (1, 1), "{ack:?}");
    assert_eq!((ack.due, ack.ahead), (false, Some(last)));
}

#[test]
fn paced_bytes_released_after_now_keep_the_connection_from_being_marked_application_limited() {
    // About 43 datagrams: two full runs, then the rest in a third released T later.
    let mut pair = server_backlogged(|c| c, 60_000);
    let t0 = pair.now;
    let last = built_ahead(&mut pair).last().unwrap().1;
    assert_eq!(last, t0 + 209 * US);
    let conn = pair.server.conn();
    assert!(conn.limited_by_app());
    assert!(!conn.recovery.is_app_limited());
    // At the release, an attempt without data to send marks the connection application-limited.
    server_attempt(&mut pair, last);
    assert!(pair.server.conn().recovery.is_app_limited());
}

#[test]
fn a_transfer_built_ahead_arrives_whole_and_in_order_with_releases_that_never_go_back() {
    let server_transport = config(|c| {
        c.pacing(true)
            .pacing_granularity(200 * US)
            .datagram_size(DatagramSize::PeerMaximum {
                initial: 1200,
                cap: 1452,
            })
    });
    let client_transport = config(|c| c.max_data(1 << 40).max_stream_data_uni(1 << 30));
    let setup = Setup {
        client_transport,
        server_transport,
        ..Setup::default()
    };
    let (_, mut pair) = handshake(paired(&setup, 2 * MS));
    let len = 1 << 20;
    let id = pair.server.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let (mut client, mut server) = (App::default(), App::default());
    server.write(id, pattern(len), true);
    let until = pair.now + Duration::from_secs(10);
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(client.data.get(&id).map(Vec::len), Some(len));
    assert!(client.data[&id] == pattern(len));
    // Every datagram of the server, those built before pacing started included, carried a
    // release; releases never went back, and the link kept them in order.
    let sent = &pair.server.sent;
    assert!(
        sent.iter()
            .all(|(_, datagram)| matches!(datagram.meta.release, Release::At(_)))
    );
    assert!(sent.windows(2).all(|pair| pair[0].0 <= pair[1].0));
    assert_eq!(pair.to_client.reordered(), 0);
}

#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "a connection with a build horizon was given no clock epoch")]
fn an_attempt_without_a_clock_epoch_on_a_connection_with_a_horizon_is_a_caller_bug() {
    let mut pair = server_backlogged(|c| c, 10_000);
    let limits = TxLimits {
        epoch: None,
        ..pair.limits()
    };
    let conn = pair.server.conn_mut();
    conn.poll_transmit(&limits, &mut VecSink::new(1500), &mut InlineSealer, None);
}

#[test]
fn an_attempt_without_a_clock_epoch_builds_nothing_ahead_of_now() {
    // `poll_transmit` panics on this caller bug in debug builds; `transmit` builds the attempt
    // as with a horizon of 0.
    let mut pair = server_backlogged(|c| c, 400_000);
    let t0 = pair.now;
    let limits = TxLimits {
        max_segments: 44,
        epoch: None,
        ..pair.limits()
    };
    let conn = pair.server.conn_mut();
    conn.pacer.set_rate(NonZeroU64::new(125_000_000).unwrap());
    assert_eq!(conn.build_horizon(), 2 * MS);
    let mut sink = VecSink::new(1500);
    // Two runs of 18 leave from idle, and the next waits for its own release, 209 µs on,
    // not for that less the horizon.
    let next = t0 + 209 * US;
    let first = conn.transmit(&limits, &mut sink, &mut InlineSealer, None);
    assert_eq!(
        (first.datagrams, first.stop, first.pacing_at),
        (36, Stop::Pacing(next), Some(next))
    );
    let again = conn.transmit(&limits, &mut sink, &mut InlineSealer, None);
    assert_eq!((again.datagrams, again.stop), (0, Stop::Pacing(next)));
    let sent = sink.take();
    assert!(
        sent.iter()
            .all(|datagram| matches!(datagram.meta.release, Release::Asap))
    );
    let data = conn.recovery.space(Space::Data);
    assert!(data.outstanding().all(|packet| packet.time_sent() <= t0));
}

#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "an unstamped run released at")]
fn an_attempt_without_a_clock_epoch_after_runs_were_built_ahead_is_a_caller_bug() {
    // The ACK-only datagram waits for the last release, after now, which only a stamp carries.
    let mut pair = server_backlogged(|c| c, 400_000);
    let t0 = pair.now;
    assert!(built_ahead(&mut pair).last().unwrap().1 > t0);
    from_client(&mut pair, t0, &[&[Frame::Ping], &[Frame::Ping]]);
    let limits = TxLimits {
        max_segments: 44,
        epoch: None,
        ..pair.limits()
    };
    let conn = pair.server.conn_mut();
    conn.transmit(&limits, &mut VecSink::new(1500), &mut InlineSealer, None);
}

/// Returns `config`'s pair after its paced server sent 256 KiB on one stream.
fn paced_transfer(config: PairConfig) -> Pair {
    let (_, mut pair) = handshake(config);
    let len = 256 << 10;
    let id = pair.server.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let (mut client, mut server) = (App::default(), App::default());
    server.write(id, pattern(len), true);
    let until = pair.now + Duration::from_secs(10);
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(client.data.get(&id).map(Vec::len), Some(len));
    pair
}

#[test]
fn attempts_without_a_horizon_report_each_built_run_due_now_and_none_after_now() {
    let server_transport = config(|c| {
        c.pacing(true)
            .pacing_granularity(200 * US)
            .datagram_size(DatagramSize::PeerMaximum {
                initial: 1200,
                cap: 1452,
            })
    });
    let client_transport = config(|c| c.max_data(1 << 40).max_stream_data_uni(1 << 30));
    let setup = Setup {
        client_transport,
        server_transport,
        ..Setup::default()
    };
    // Timer endpoints, release endpoints whose connections get a build horizon of 0, and
    // release endpoints with a horizon, whose client connections do not build ahead.
    let timer = paced_transfer(paired(&setup, Duration::ZERO));
    let mut config = paired(&setup, 2 * MS);
    config.endpoint = EndpointConfig::builder([7; 32])
        .build_horizon(Duration::ZERO)
        .build()
        .expect("an endpoint config");
    let unstamped = paced_transfer(config);
    let stamped = paced_transfer(paired(&setup, 2 * MS));
    for pair in [&timer, &unstamped] {
        let outcomes = &pair.server.outcomes;
        assert!(outcomes.iter().any(|o| matches!(o.stop, Stop::Pacing(_))));
    }
    for (peer, outcomes) in [
        ("timer server", &timer.server.outcomes),
        ("timer client", &timer.client.outcomes),
        ("unstamped server", &unstamped.server.outcomes),
        ("unstamped client", &unstamped.client.outcomes),
        ("stamped client", &stamped.client.outcomes),
    ] {
        for outcome in outcomes {
            assert_eq!(
                (outcome.due, outcome.ahead),
                (outcome.datagrams > 0, None),
                "{peer}: {outcome:?}"
            );
        }
    }
    // The same transfer's server, with a horizon, builds runs ahead.
    assert!(stamped.server.outcomes.iter().any(|o| o.ahead.is_some()));
}

/// Queues `len` more bytes on the client's stream `id` and makes one attempt at `now`, its
/// datagrams discarded. Returns how the attempt stopped and the bytes it put in flight.
fn client_sends(pair: &mut Pair, id: StreamId, len: usize, now: Instant) -> (Stop, u64) {
    let conn = pair.client.conn_mut();
    let in_flight = conn.recovery.bytes_in_flight();
    let mut data = Bytes::from(pattern(len));
    assert_eq!(conn.stream(id).unwrap().send(&mut data), Ok(len));
    let outcome = conn.poll_transmit(
        &limits(now),
        &mut VecSink::new(1500),
        &mut InlineSealer,
        None,
    );
    (outcome.stop, conn.recovery.bytes_in_flight() - in_flight)
}

/// Hands the client, at `now`, a hand-built packet from the server that acknowledges `range`, with
/// packet number `pn`, which the server never used.
fn ack_to_client(pair: &mut Pair, pn: u64, range: RangeInclusive<u64>, now: Instant) {
    let Pair { client, server, .. } = pair;
    let mut forge = Forge::of(server.conn(), Space::Data, pn, &[]);
    forge.ack = Some(range);
    let packet = forge.seal(server.conn());
    deliver(client.conn_mut(), now, server_addr(), packet);
}

/// Lifts a CUBIC connection's slow start threshold, so that its next ACK grows the window by
/// exactly the acknowledged bytes RFC 9002 lets grow it: those of packets sent after the recovery
/// period began.
fn lift_ssthresh(conn: &mut Connection) {
    let Cc::Cubic(cubic) = &mut conn.cc else {
        panic!("not CUBIC: {:?}", conn.cc);
    };
    cubic.window.ssthresh = u64::MAX;
}

/// A CUBIC client in a recovery period whose ssthresh is lifted, and the ACK it gets next.
struct Recovering {
    pair: Pair,
    /// The bytes in flight of the packets sent before the period's start, at it and after it.
    before: u64,
    at: u64,
    after: u64,
    /// The range the next ACK acknowledges: every packet in flight, and the last of the four.
    acked: RangeInclusive<u64>,
    /// The packet number of the next ACK, which the server never used.
    ack_pn: u64,
    /// When the next ACK arrives.
    ack_at: Instant,
}

/// Returns a CUBIC client after an ACK of the last of four packets declared the first one lost
/// and so began a recovery period. Two of the four stay in flight, more packets leave at the
/// period's start and a window's worth 1 ms later, and then its ssthresh is lifted.
fn cubic_recovering() -> Recovering {
    let cubic = config(|c| c.congestion_control(CongestionControl::Cubic));
    let (_, mut pair) = handshake(setup(cubic).pair());
    pair.run(pair.now + RTT);
    let t0 = pair.now;
    let ack_pn = pair.server.conn().recovery.space(Space::Data).next_pn() + 10;
    let conn = pair.client.conn_mut();
    let first = conn.recovery.space(Space::Data).next_pn();
    let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
    client_sends(&mut pair, id, 4_000, t0);
    assert_eq!(
        pair.client.conn().recovery.space(Space::Data).next_pn(),
        first + 4
    );
    let start = t0 + 20 * MS;
    ack_to_client(&mut pair, ack_pn, first + 3..=first + 3, start);
    let conn = pair.client.conn();
    assert!(
        conn.cc.in_recovery(start) && !conn.cc.in_recovery(start + NS),
        "the loss of the first packet began a recovery period"
    );
    let before = conn.recovery.bytes_in_flight();
    let (_, at) = client_sends(&mut pair, id, 1_000, start);
    let (stop, after) = client_sends(&mut pair, id, 20_000, start + MS);
    assert_eq!(stop, Stop::Cwnd, "the sender is not application-limited");
    let conn = pair.client.conn_mut();
    let last = conn.recovery.space(Space::Data).next_pn() - 1;
    lift_ssthresh(conn);
    Recovering {
        pair,
        before,
        at,
        after,
        acked: first + 1..=last,
        ack_pn: ack_pn + 1,
        ack_at: start + 20 * MS,
    }
}

#[test]
fn an_ack_grows_a_cubic_window_only_by_the_packets_sent_after_the_recovery_period_began() {
    let Recovering {
        mut pair,
        before,
        at,
        after,
        acked,
        ack_pn,
        ack_at,
    } = cubic_recovering();
    assert!(before > 0 && at > 0 && after > 0, "{before} {at} {after}");
    let cwnd = pair.client.conn().cc.cwnd();
    ack_to_client(&mut pair, ack_pn, acked, ack_at);
    let conn = pair.client.conn();
    assert_eq!(conn.recovery.bytes_in_flight(), 0);
    // The packets sent at the period's start belong to it, as do those sent before.
    assert_eq!(
        conn.cc.cwnd() - cwnd,
        after,
        "growth from {before} bytes sent before the start, {at} at it and {after} after it"
    );
}

#[test]
fn an_ack_in_a_recovery_period_converts_one_send_time() {
    let Recovering {
        mut pair,
        acked,
        ack_pn,
        ack_at,
        ..
    } = cubic_recovering();
    let before = pair.client.conn().recovery.space(Space::Data).instants();
    ack_to_client(&mut pair, ack_pn, acked.clone(), ack_at);
    let conversions = pair.client.conn().recovery.space(Space::Data).instants() - before;
    assert_eq!(
        conversions, 1,
        "send times converted for an ACK of packets {acked:?}"
    );
}

#[test]
fn a_recovery_period_that_began_before_the_connection_does_not_hold_its_packets() {
    let cubic = config(|c| c.congestion_control(CongestionControl::Cubic));
    let (epoch, mut pair) = handshake(setup(cubic).pair());
    pair.run(pair.now + RTT);
    let t0 = pair.now;
    let ack_pn = pair.server.conn().recovery.space(Space::Data).next_pn() + 10;
    let conn = pair.client.conn_mut();
    // The client's records count send times from its creation, `epoch`.
    let start = epoch - MS;
    conn.cc
        .on_congestion_event(start, start, CongestionSignal::Loss);
    assert!(conn.cc.in_recovery(start) && !conn.cc.in_recovery(epoch));
    lift_ssthresh(conn);
    let first = conn.recovery.space(Space::Data).next_pn();
    let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let (stop, sent) = client_sends(&mut pair, id, 20_000, t0);
    assert_eq!(stop, Stop::Cwnd, "the sender is not application-limited");
    let last = pair.client.conn().recovery.space(Space::Data).next_pn() - 1;
    let cwnd = pair.client.conn().cc.cwnd();
    ack_to_client(&mut pair, ack_pn, first..=last, t0 + 20 * MS);
    let conn = pair.client.conn();
    assert_eq!(conn.recovery.bytes_in_flight(), 0);
    assert_eq!(
        conn.cc.cwnd() - cwnd,
        sent,
        "every acknowledged byte grows the window"
    );
}
