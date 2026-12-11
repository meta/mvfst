/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The pacer: a per-path virtual departure clock.
//!
//! The clock has a burst credit, never releases a run before `now` or the previous release,
//! restarts after idle and takes its rate, which sizes its runs, from the congestion controller.
//! Its next release time is behind `Stop::Pacing(t)` and `TxOutcome::pacing_at`.
//!
//! A caller may cap that rate and set a two-phase burst program on it, as PTM's throttling
//! modules do on mvfst. The pacer then runs at the least of the controller's rate, the cap and
//! the program's rate for its phase: the ceiling while the program's token balance lasts, then
//! the tail rate.
//!
//! Runs follow mvfst BBR3's pacing arithmetic: N datagrams every T, from the rate r, the datagram
//! size D, the pacing granularity and the minimum and maximum bursts. Per path, with `v` the
//! virtual departure clock, `c` the burst credit's time and `rate'` the pacer's rate, N * D / T,
//! or r itself when the maximum burst lowered N:
//!
//! ```text
//! release      = max(now, v - c, last_release)
//! v            = max(v, release) + paced_bytes / rate'
//! burst_credit = min(N, max_burst - N) * D, or 0 with the credit off
//! ```
//!
//! A run takes one release and moves the clock once with all its paced bytes, so a full run
//! moves it by T, or by N * D / r when the maximum burst lowered N. A run starts while the clock
//! is at most `c` ahead of real time: a wake late by at most `c` keeps the schedule, more
//! lateness is forfeited, and after idle at most the credit and one run leave at once. With the
//! credit off a run never starts before the clock: after idle one run leaves, and all lateness is
//! forfeited. mvfst instead scales a late wake's batch by its lateness.

#[cfg(test)]
use std::cell::Cell;
use std::fmt;
use std::num::NonZeroU64;
use std::time::Duration;
use std::time::Instant;

use crate::config::ConfigError;

/// How the pacer sizes runs and its credit: [`TransportConfig`](crate::TransportConfig)'s pacing
/// granularity, minimum and maximum burst, and burst credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bursts {
    /// The tick a run is sized for, a non-zero whole number of microseconds.
    pub granularity: Duration,
    /// The fewest datagrams a run is sized for, at least 1.
    pub min: u16,
    /// The most datagrams in a run, at least `min`.
    pub max: u16,
    /// Whether the clock keeps a burst credit of one run, or of what `max` leaves of one; without
    /// it a run never starts before the clock.
    pub credit: bool,
}

/// A two-phase program for the pacer's rate, as PTM's burst pacer sets it on mvfst: runs leave at
/// up to `ceiling` while a token balance lasts, then at up to `tail_rate`. The balance starts at
/// `burst_bytes`, refills at `refill_rate` bytes per second up to `burst_bytes`, and pays for each
/// paced or probe datagram its length plus `overhead`, the bytes of the headers below QUIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BurstProgram {
    ceiling: NonZeroU64,
    burst_bytes: u64,
    refill_rate: u64,
    overhead: u16,
    tail_rate: NonZeroU64,
}

impl BurstProgram {
    /// Returns the program with rates in bytes per second, or [`ConfigError::OutOfRange`] naming
    /// the first field out of range: `burst_bytes`, `refill_rate` and `tail_rate` must be above 0
    /// and `ceiling` at least `tail_rate`, as PTM's burst pacer requires.
    pub fn new(
        ceiling: u64,
        burst_bytes: u64,
        refill_rate: u64,
        overhead: u16,
        tail_rate: u64,
    ) -> Result<Self, ConfigError> {
        let out = |field| ConfigError::OutOfRange { field };
        if burst_bytes == 0 {
            return Err(out("burst_bytes"));
        }
        if refill_rate == 0 {
            return Err(out("refill_rate"));
        }
        let tail_rate = NonZeroU64::new(tail_rate).ok_or(out("tail_rate"))?;
        let ceiling = NonZeroU64::new(ceiling)
            .filter(|&ceiling| ceiling >= tail_rate)
            .ok_or(out("ceiling"))?;
        Ok(Self {
            ceiling,
            burst_bytes,
            refill_rate,
            overhead,
            tail_rate,
        })
    }
}

/// The error of a pacing setting on a connection configured without pacing, which has no pacing
/// rate to apply it to; mvfst returns PACER_NOT_AVAILABLE then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacingUnavailable;

impl fmt::Display for PacingUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the connection is not configured to pace")
    }
}

impl std::error::Error for PacingUnavailable {}

/// A byte in billionths of a byte, the unit of a program's balance and of a throttle bucket's
/// level, so that a refill over whole nanoseconds is exact.
pub(crate) const BYTE: i128 = 1_000_000_000;

/// The balance at or below which a program switches to its tail: half a byte, as in PTM's burst
/// pacer.
const RUN_OUT: i128 = BYTE / 2;

/// A burst program and its balance.
#[derive(Clone, Debug)]
struct Program {
    params: BurstProgram,
    /// The balance in billionths of a byte.
    balance: i128,
    /// The release the balance was last refilled to; `None` while it is full from the start.
    refilled: Option<Instant>,
    /// Whether the balance ran out, so that runs leave at up to the tail rate.
    tail: bool,
}

impl Program {
    fn new(params: BurstProgram) -> Self {
        Self {
            params,
            balance: i128::from(params.burst_bytes) * BYTE,
            refilled: None,
            tail: false,
        }
    }

    /// Returns the most the rate may be in the current phase.
    fn rate(&self) -> NonZeroU64 {
        if self.tail {
            self.params.tail_rate
        } else {
            self.params.ceiling
        }
    }

    /// Refills the balance up to `release`, then charges it `bytes` sent in `datagrams` datagrams,
    /// and returns whether that ran it out.
    fn charge(&mut self, release: Instant, bytes: u64, datagrams: u64) -> bool {
        if let Some(refilled) = self.refilled {
            let elapsed = release.saturating_duration_since(refilled).as_nanos();
            let refill = u128::from(self.params.refill_rate).saturating_mul(elapsed);
            let full = i128::from(self.params.burst_bytes) * BYTE;
            let refill = i128::try_from(refill).unwrap_or(i128::MAX);
            self.balance = self.balance.saturating_add(refill).min(full);
        }
        self.refilled = Some(self.refilled.map_or(release, |at| at.max(release)));
        let overhead = u128::from(datagrams) * u128::from(self.params.overhead);
        let cost = (u128::from(bytes) + overhead).saturating_mul(BYTE as u128);
        self.balance = self
            .balance
            .saturating_sub(i128::try_from(cost).unwrap_or(i128::MAX));
        let ran_out = !self.tail && self.balance <= RUN_OUT;
        self.tail |= ran_out;
        ran_out
    }

    /// Returns how many datagrams of `size` bytes the balance pays for before it runs out, the
    /// last of them included.
    fn covers(&self, size: u64) -> u64 {
        let cost = (u128::from(size) + u128::from(self.params.overhead)) * BYTE as u128;
        let left = u128::try_from(self.balance - RUN_OUT).unwrap_or(0);
        u64::try_from(left.div_ceil(cost.max(1))).unwrap_or(u64::MAX)
    }
}

/// The pacer of one path.
#[derive(Clone, Debug)]
pub struct Pacer {
    mss: u64,
    bursts: Bursts,
    /// The controller's rate, from [`set_rate`](Self::set_rate).
    cc_rate: NonZeroU64,
    /// The rate runs leave at: the controller's, within the cap and the program's phase.
    rate: NonZeroU64,
    /// N, the datagrams of a full run.
    burst: u16,
    /// The most datagrams the next paced run holds: N, or fewer when a program's balance pays
    /// for fewer, at least 1.
    limit: u16,
    /// T, the time between full runs.
    run_time: Duration,
    /// Whether the maximum burst lowered N, so that runs leave at the rate itself.
    capped: bool,
    /// c, the burst credit at the pacer's rate: how far the clock may run ahead of a release.
    credit: Duration,
    /// The virtual departure clock; `None` before the first paced packet.
    clock: Option<Instant>,
    /// The latest release stamped, paced or not; the next release is never earlier.
    last_release: Option<Instant>,
    /// The latest release of a run with paced bytes.
    last_paced: Option<Instant>,
    /// The most the rate may be, from [`set_cap`](Self::set_cap).
    cap: Option<NonZeroU64>,
    /// The burst program, if one is set.
    program: Option<Box<Program>>,
}

#[cfg(test)]
thread_local! {
    /// Recomputations of N, T and the burst credit on this thread, for tests of their cost; kept
    /// outside `Pacer` because tests compare its `Debug` output.
    static RESCHEDULES: Cell<u64> = const { Cell::new(0) };
}

impl Pacer {
    /// Creates a pacer for datagrams of up to `max_datagram_size` bytes, sending at `rate` bytes
    /// per second in runs sized by `bursts`.
    pub fn new(max_datagram_size: u16, bursts: Bursts, rate: NonZeroU64) -> Self {
        let mut pacer = Self {
            mss: u64::from(max_datagram_size),
            bursts,
            cc_rate: rate,
            rate,
            burst: bursts.min,
            limit: bursts.min,
            run_time: Duration::ZERO,
            capped: false,
            credit: Duration::ZERO,
            clock: None,
            last_release: None,
            last_paced: None,
            cap: None,
            program: None,
        };
        pacer.apply();
        pacer
    }

    /// Sets the controller's rate in bytes per second, usually the congestion controller's pacing
    /// rate, which the pacer takes within the cap and the program's phase.
    pub fn set_rate(&mut self, rate: NonZeroU64) {
        // Runs and the credit depend only on the rate, the datagram size and the bursts, and the
        // rate only on the controller's, the cap and the program's phase.
        if rate == self.cc_rate {
            return;
        }
        self.cc_rate = rate;
        self.apply();
    }

    /// Takes the controller's rate within the cap and the program's phase, and sizes runs, the
    /// burst credit and the run limit for it.
    fn apply(&mut self) {
        let mut rate = self.cap.map_or(self.cc_rate, |cap| self.cc_rate.min(cap));
        if let Some(program) = &self.program {
            rate = rate.min(program.rate());
        }
        self.rate = rate;
        self.reschedule();
        self.limit_runs();
    }

    /// Limits the next paced run to the datagrams of a full segment that a program's balance pays
    /// for, so that the burst ends within a datagram of where the balance runs out.
    fn limit_runs(&mut self) {
        self.limit = match &self.program {
            Some(program) if !program.tail => {
                let covered = program.covers(self.mss).max(1);
                u16::try_from(covered).map_or(self.burst, |covered| self.burst.min(covered))
            }
            _ => self.burst,
        };
    }

    /// Caps the rate at `cap` bytes per second, or lifts the cap with `None`.
    pub fn set_cap(&mut self, cap: Option<NonZeroU64>) {
        self.cap = cap;
        self.apply();
    }

    /// Sets the burst program with a full balance, or clears it with `None`.
    pub fn set_program(&mut self, program: Option<BurstProgram>) {
        match (&mut self.program, program) {
            (Some(state), Some(program)) => **state = Program::new(program),
            (state, program) => *state = program.map(|program| Box::new(Program::new(program))),
        }
        self.apply();
    }

    /// Sets the minimum and maximum bursts, or refuses them with [`ConfigError::OutOfRange`] as
    /// [`TransportConfig`](crate::TransportConfig) does, changing nothing.
    pub fn set_bursts(&mut self, min: u16, max: u16) -> Result<(), ConfigError> {
        if min == 0 {
            return Err(ConfigError::OutOfRange {
                field: "pacing_min_burst",
            });
        }
        if max < min {
            return Err(ConfigError::OutOfRange {
                field: "pacing_max_burst",
            });
        }
        (self.bursts.min, self.bursts.max) = (min, max);
        self.apply();
        Ok(())
    }

    /// Takes the cap, the burst program and the bursts that callers gave `old`, as when this
    /// pacer replaces it on a new path.
    pub(crate) fn keep_settings(&mut self, old: Pacer) {
        (self.cap, self.program, self.bursts) = (old.cap, old.program, old.bursts);
        self.apply();
    }

    /// Sets the path's maximum datagram size; runs and the burst credit follow it.
    pub fn set_max_datagram_size(&mut self, max_datagram_size: u16) {
        self.mss = u64::from(max_datagram_size);
        self.apply();
    }

    /// Computes N, T and the burst credit from the rate, the datagram size and the bursts.
    fn reschedule(&mut self) {
        #[cfg(test)]
        RESCHEDULES.with(|n| n.set(n.get() + 1));
        (self.burst, self.run_time, self.capped) = schedule(self.rate.get(), self.mss, self.bursts);
        // A run may start while the clock is at most one run ahead, or what the maximum burst
        // leaves of one, so that one release takes at most two runs or the maximum burst. Without
        // the credit it is zero, and one release takes at most one run.
        let credit = if self.bursts.credit {
            self.burst.min(self.bursts.max - self.burst)
        } else {
            0
        };
        self.credit = self.duration_of(u64::from(credit) * self.mss);
    }

    /// Returns N, the datagrams of a full run.
    pub fn burst(&self) -> u16 {
        self.burst
    }

    /// Returns the most datagrams the next paced run may hold: N, or fewer when a burst program's
    /// balance pays for fewer.
    pub fn run_limit(&self) -> u16 {
        self.limit
    }

    /// Returns a burst program's balance in billionths of a byte and the release it was last
    /// refilled to, for a test.
    #[cfg(test)]
    pub(crate) fn balance(&self) -> Option<(i128, Option<Instant>)> {
        self.program
            .as_ref()
            .map(|state| (state.balance, state.refilled))
    }

    /// Returns T, the time between full runs at the current rate.
    pub fn run_time(&self) -> Duration {
        self.run_time
    }

    /// Returns the release a paced packet sent at `now` would get; the sender is pacing-blocked
    /// until then if it is later than `now` (`Stop::Pacing`).
    pub fn next_release(&self, now: Instant) -> Instant {
        let mut release = now;
        if let Some(clock) = self.clock
            && let Some(start) = clock.checked_sub(self.credit)
        {
            release = release.max(start);
        }
        release.max(self.last_release.unwrap_or(now))
    }

    /// Returns the release of a run built at `now` without paced bytes, such as an ACK-only or
    /// probe run: it waits only for the previous release on the path.
    pub fn unpaced_release(&self, now: Instant) -> Instant {
        self.last_release.map_or(now, |last| last.max(now))
    }

    /// Returns the latest release stamped, paced or not.
    pub(crate) fn last_release(&self) -> Option<Instant> {
        self.last_release
    }

    /// Records a run released at `release`: its `paced_bytes` move the clock once, and a run
    /// without paced bytes does not move it.
    pub fn on_run(&mut self, release: Instant, paced_bytes: u64) {
        self.on_charged_run(release, paced_bytes, self.mss, 0, 0);
    }

    /// Records a run released at `release` whose datagrams of up to `segment_size` bytes carried
    /// `paced_bytes` paced bytes, and `charged` more bytes in `charged_datagrams` unpaced
    /// ack-eliciting datagrams, such as probes: the paced bytes move the clock once, and a burst
    /// program's balance pays for both.
    pub fn on_charged_run(
        &mut self,
        release: Instant,
        paced_bytes: u64,
        segment_size: u64,
        charged: u64,
        charged_datagrams: u64,
    ) {
        if paced_bytes > 0 {
            let clock = self.clock.map_or(release, |clock| clock.max(release));
            self.clock = Some(clock + self.duration_of(paced_bytes));
            self.last_paced = Some(release);
        }
        self.on_release(release);
        if let Some(program) = &mut self.program
            && paced_bytes + charged > 0
        {
            // Each segment of a run but its last has the run's segment size, so the paced bytes
            // round up to the paced datagrams.
            let datagrams = paced_bytes.div_ceil(segment_size.max(1)) + charged_datagrams;
            if program.charge(release, paced_bytes + charged, datagrams) {
                self.apply();
            } else {
                self.limit_runs();
            }
        }
    }

    /// Records a run released at `release` without paced bytes or bytes a burst program charges,
    /// such as an ACK-only run: it moves neither the clock nor the balance, only the latest release.
    #[inline]
    pub(crate) fn on_release(&mut self, release: Instant) {
        self.last_release = Some(self.last_release.map_or(release, |last| last.max(release)));
    }

    /// Returns whether paced bytes released later than `now` wait below the transport, which
    /// draft-ietf-ccwg-bbr-07 counts in C.pending_transmissions.
    pub fn has_pending(&self, now: Instant) -> bool {
        self.last_paced.is_some_and(|release| release > now)
    }

    /// Stamps a paced run of `bytes` built at `now` and returns its release.
    pub fn on_paced(&mut self, now: Instant, bytes: u64) -> Instant {
        let release = self.next_release(now);
        self.on_run(release, bytes);
        release
    }

    /// Stamps an unpaced run built at `now` and returns its release.
    pub fn on_unpaced(&mut self, now: Instant) -> Instant {
        let release = self.unpaced_release(now);
        self.on_run(release, 0);
        release
    }

    /// Returns how long `bytes` take at the pacer's rate, rounded up to whole nanoseconds: N
    /// datagrams per T, so that a full run takes exactly T, or the rate itself when the maximum
    /// burst lowered N.
    fn duration_of(&self, bytes: u64) -> Duration {
        let in_u64 = || {
            if self.capped {
                return Some(bytes.checked_mul(NANOS)?.div_ceil(self.rate.get()));
            }
            // N and D fit in 16 bits each.
            let run_bytes = u64::from(self.burst) * self.mss;
            let run_nanos = u64::try_from(self.run_time.as_nanos()).ok()?;
            Some(bytes.checked_mul(run_nanos)?.div_ceil(run_bytes.max(1)))
        };
        Duration::from_nanos(in_u64().unwrap_or_else(|| self.duration_of_wide(bytes)))
    }

    /// [`Pacer::duration_of`] in nanoseconds, computed in u128 for products past 64 bits.
    #[cold]
    #[inline(never)]
    fn duration_of_wide(&self, bytes: u64) -> u64 {
        let bytes = u128::from(bytes);
        let nanos = if self.capped {
            (bytes * u128::from(NANOS)).div_ceil(u128::from(self.rate.get()))
        } else {
            let run_bytes = u128::from(self.burst) * u128::from(self.mss);
            (bytes * self.run_time.as_nanos()).div_ceil(run_bytes.max(1))
        };
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }
}

const NANOS: u64 = 1_000_000_000;
const MICROS: u64 = 1_000_000;

/// The shortest interval that runs are sized from, in full-size datagrams' time at the rate.
const PACER_WINDOW: u64 = 64;

/// Returns N, T and whether the maximum burst lowered N, at `rate` bytes per second for datagrams
/// of `mss` bytes, in integer steps: the interval
/// I = max(ceil(64 × 10^6 × D / r), G) in whole microseconds, the P = floor(r × I / (10^6 × D))
/// whole datagrams in it, N = ceil(P × G / I) within the minimum and maximum bursts, and
/// T = floor(I × N / P) microseconds. The products saturate: a tick long enough to overflow them
/// holds more datagrams than any maximum burst, so N is the maximum either way.
fn schedule(rate: u64, mss: u64, bursts: Bursts) -> (u16, Duration, bool) {
    let in_u64 = || {
        let mss = mss.max(1);
        let tick = u64::try_from(bursts.granularity.as_micros()).ok()?.max(1);
        let window = (PACER_WINDOW * MICROS).checked_mul(mss)?;
        let interval = window.div_ceil(rate).max(tick);
        let packets = (rate.checked_mul(interval)? / (MICROS * mss)).max(1);
        let wanted = packets.checked_mul(tick)?.div_ceil(interval);
        let burst = wanted.clamp(u64::from(bursts.min), u64::from(bursts.max));
        let capped = wanted > burst;
        let nanos = if capped {
            // mvfst does not cap its bursts, so its spacing does not apply here: N × D / T would
            // drift from the rate, or T reach 0. Such runs leave at the rate itself.
            let run_bytes = burst.checked_mul(mss)?;
            run_bytes.checked_mul(NANOS)?.div_ceil(rate).max(1)
        } else {
            (interval.checked_mul(burst)? / packets).checked_mul(1000)?
        };
        let run_time = Duration::from_nanos(nanos);
        Some((u16::try_from(burst).ok()?, run_time, capped))
    };
    in_u64().unwrap_or_else(|| schedule_wide(rate, mss, bursts))
}

/// [`schedule`] in u128, for values past 64 bits.
#[cold]
#[inline(never)]
fn schedule_wide(rate: u64, mss: u64, bursts: Bursts) -> (u16, Duration, bool) {
    let (rate, mss) = (u128::from(rate), u128::from(mss.max(1)));
    let tick = bursts.granularity.as_micros().max(1);
    let window = u128::from(PACER_WINDOW * MICROS) * mss;
    let interval = window.div_ceil(rate).max(tick);
    let packets = (rate.saturating_mul(interval) / (u128::from(MICROS) * mss)).max(1);
    let wanted = packets.saturating_mul(tick).div_ceil(interval);
    let burst = wanted.clamp(u128::from(bursts.min), u128::from(bursts.max));
    let capped = wanted > burst;
    let nanos = if capped {
        (burst * mss * u128::from(NANOS)).div_ceil(rate).max(1)
    } else {
        interval * burst / packets * 1000
    };
    let burst = u16::try_from(burst).unwrap_or(u16::MAX);
    let run_time = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
    (burst, run_time, capped)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    /// Builds a pacer sending 1,200 bytes per millisecond with 1,200-byte datagrams and a 1 ms
    /// tick: runs of N = 5 datagrams every T = 5 ms, and a credit of one run.
    fn pacer() -> Pacer {
        Pacer::new(1200, ms(), NonZeroU64::new(1_200_000).unwrap())
    }

    /// Returns a 1 ms tick and a minimum burst of 5, mvfst's defaults, and a maximum burst of 44.
    fn ms() -> Bursts {
        Bursts {
            granularity: MS,
            min: 5,
            max: 44,
            credit: true,
        }
    }

    fn releases(p: &mut Pacer, now: Instant, n: usize) -> Vec<Duration> {
        let base = now;
        (0..n).map(|_| p.on_paced(now, 1200) - base).collect()
    }

    const US: Duration = Duration::from_micros(1);
    const NS: Duration = Duration::from_nanos(1);

    /// Returns mvfst tperf's `--pacing` tick and minimum burst, 200 µs and 5, and a maximum of 44.
    fn tperf() -> Bursts {
        Bursts {
            granularity: 200 * US,
            min: 5,
            max: 44,
            credit: true,
        }
    }

    /// Converts `mbit` megabits per second to bytes per second.
    fn mbit(mbit: u64) -> NonZeroU64 {
        NonZeroU64::new(mbit * 125_000).unwrap()
    }

    #[test]
    fn bursts_and_their_spacing_follow_mvfsts_bbr3_arithmetic() {
        // 1,452-byte datagrams at 20, 100 and 200 Mbit/s and 1 Gbit/s.
        for (rate, burst, spacing) in [(20, 5, 2904), (100, 5, 580), (200, 5, 290), (1000, 18, 209)]
        {
            let p = Pacer::new(1452, tperf(), mbit(rate));
            assert_eq!(
                (p.burst(), p.run_time()),
                (burst, spacing * US),
                "{rate} Mbit/s"
            );
        }
        // Above 64 datagrams per tick the interval is the tick: with the maximum out of reach,
        // 1 GB/s gives runs of the 137 whole datagrams in 200 µs, every 200 µs.
        let uncapped = Bursts {
            max: u16::MAX,
            ..tperf()
        };
        let p = Pacer::new(1452, uncapped, NonZeroU64::new(1_000_000_000).unwrap());
        assert_eq!((p.burst(), p.run_time()), (137, 200 * US));
    }

    #[test]
    fn no_run_holds_more_than_the_maximum_burst() {
        // mvfst's arithmetic gives 275 datagrams per tick at 2 GB/s and 18 at 1 Gbit/s.
        let p = Pacer::new(1452, tperf(), NonZeroU64::new(2_000_000_000).unwrap());
        assert_eq!(p.burst(), 44);
        let ten = Bursts { max: 10, ..tperf() };
        assert_eq!(Pacer::new(1452, ten, mbit(1000)).burst(), 10);
        assert_eq!(Pacer::new(1452, ten, mbit(100)).burst(), 5);
    }

    #[test]
    fn a_burst_the_maximum_lowered_runs_at_the_rate_itself() {
        let gbyte = NonZeroU64::new(2_000_000_000).unwrap();
        // mvfst's spacing would be 32 µs, 1,996,500,000 B/s for 44 datagrams.
        let p = Pacer::new(1452, tperf(), gbyte);
        assert_eq!(
            (p.burst(), p.run_time()),
            (44, Duration::from_nanos(31_944))
        );
        // It would be 0 for single datagrams.
        let single = Bursts {
            min: 1,
            max: 1,
            ..tperf()
        };
        let p = Pacer::new(1452, single, gbyte);
        assert_eq!((p.burst(), p.run_time()), (1, Duration::from_nanos(726)));
        let defaults = Bursts {
            granularity: MS,
            min: 5,
            max: 44,
            credit: true,
        };
        let p = Pacer::new(1452, defaults, NonZeroU64::MAX);
        assert_eq!((p.burst(), p.run_time()), (44, Duration::from_nanos(1)));
    }

    #[test]
    fn a_tick_of_any_length_gives_runs_at_the_rate_without_overflow() {
        // Ticks this long hold more datagrams than any maximum, at any rate.
        for granularity in [Duration::from_secs(u64::MAX), Duration::MAX] {
            let longest = Bursts {
                granularity,
                ..tperf()
            };
            let p = Pacer::new(1200, longest, NonZeroU64::new(750_000).unwrap());
            assert_eq!((p.burst(), p.run_time()), (44, 70_400 * US));
            let p = Pacer::new(1200, longest, NonZeroU64::MAX);
            assert_eq!((p.burst(), p.run_time()), (44, NS));
        }
    }

    #[test]
    fn a_run_moves_the_clock_by_its_bytes_at_the_pacers_rate() {
        let t0 = crate::recovery::test_epoch();
        // N = 18 and T = 209 µs, so the pacer runs at 18 × 1,452 B per 209 µs, a little faster
        // than 1 Gbit/s.
        let mut p = Pacer::new(1452, tperf(), mbit(1000));
        assert_eq!(p.on_paced(t0, 18 * 1452), t0);
        assert_eq!(p.clock, Some(t0 + 209 * US));
        // Half a run takes half the time, rounded up to whole nanoseconds.
        p.on_paced(t0, 9 * 1452);
        assert_eq!(p.clock, Some(t0 + 209 * US + Duration::from_nanos(104_500)));
        p.on_paced(t0, 1);
        assert_eq!(p.clock, Some(t0 + 313_500 * NS + 8 * NS));
        // A burst the maximum lowered runs at the rate itself: 726 ns per datagram at 2 GB/s.
        let mut p = Pacer::new(1452, tperf(), NonZeroU64::new(2_000_000_000).unwrap());
        p.on_paced(t0, 44 * 1452);
        assert_eq!(p.clock, Some(t0 + 31_944 * NS));
        p.on_paced(t0, 1452);
        assert_eq!(p.clock, Some(t0 + 32_670 * NS));
    }

    #[test]
    fn a_run_is_debited_once_from_its_release_and_its_bytes_are_pending_until_then() {
        let t0 = crate::recovery::test_epoch();
        let (full, t) = (18 * 1452, 209 * US);
        let mut p = Pacer::new(1452, tperf(), mbit(1000));
        // A run released 100 µs ahead of the attempt that built it.
        let release = t0 + 100 * US;
        assert_eq!(p.next_release(t0), t0);
        p.on_run(release, full);
        assert_eq!(p.clock, Some(release + t));
        assert!(p.has_pending(t0) && p.has_pending(release - NS));
        assert!(!p.has_pending(release));
        // An unpaced run waits for it but does not take tokens or leave bytes pending.
        assert_eq!(p.unpaced_release(t0), release);
        p.on_run(release, 0);
        assert_eq!(p.clock, Some(release + t));
        let later = t0 + 10 * t;
        assert_eq!(p.unpaced_release(later), later);
        p.on_run(later, 0);
        assert!(!p.has_pending(t0 + t));
        assert_eq!(p.next_release(later), later);
    }

    #[test]
    fn a_wake_late_by_at_most_a_run_time_keeps_the_schedule_and_more_is_forfeited() {
        let t0 = crate::recovery::test_epoch();
        // N = 18 is at most half the maximum, so the credit is a full run: c = T = 209 µs.
        let (full, t) = (18 * 1452, 209 * US);
        let mut p = Pacer::new(1452, tperf(), mbit(1000));
        assert_eq!(p.on_paced(t0, full), t0);
        assert_eq!(p.on_paced(t0, full), t0);
        assert_eq!(p.next_release(t0), t0 + t);
        assert_eq!(p.on_paced(t0 + t, full), t0 + t);
        // Due at 2T and 150 µs late: it leaves at once, and the next run keeps its time.
        let late = t0 + 2 * t + 150 * US;
        assert_eq!(p.on_paced(late, full), late);
        assert_eq!(p.next_release(late), t0 + 3 * t);
        assert_eq!(p.on_paced(t0 + 3 * t, full), t0 + 3 * t);
        // Due at 4T and T + 50 µs late: a second run follows at once, and the 50 µs beyond the
        // credit are lost.
        let later = t0 + 5 * t + 50 * US;
        assert_eq!(p.on_paced(later, full), later);
        assert_eq!(p.on_paced(later, full), later);
        assert_eq!(p.next_release(later), later + t);
    }

    #[test]
    fn above_half_the_maximum_burst_the_credit_is_what_the_maximum_leaves() {
        let t0 = crate::recovery::test_epoch();
        // N = 18 with a maximum of 30: a credit of 12 datagrams, c = 139,334 ns of T = 209 µs.
        let (full, t, c) = (18 * 1452, 209 * US, 139_334 * NS);
        let bursts = Bursts { max: 30, ..tperf() };
        let mut p = Pacer::new(1452, bursts, mbit(1000));
        // One run leaves after idle, not two.
        assert_eq!(p.on_paced(t0, full), t0);
        assert_eq!(p.next_release(t0), t0 + t - c);
        assert_eq!(p.on_paced(t0 + t - c, full), t0 + t - c);
        // Late by c, the run still keeps the schedule; late by 10 µs more, the 10 µs are lost.
        let late = t0 + 2 * t;
        assert_eq!(p.on_paced(late, full), late);
        assert_eq!(p.next_release(late), t0 + 3 * t - c);
        let later = t0 + 3 * t + 10 * US;
        assert_eq!(p.on_paced(later, full), later);
        assert_eq!(p.next_release(later), later + t - c);
        // At the maximum the credit is zero: each run waits for the previous one's time.
        let all = Bursts { max: 18, ..tperf() };
        let mut p = Pacer::new(1452, all, mbit(1000));
        assert_eq!(p.on_paced(t0, full), t0);
        assert_eq!(p.next_release(t0), t0 + p.run_time());
    }

    #[test]
    fn single_datagrams_after_the_burst_credit_are_spaced_by_size_over_rate() {
        let t0 = crate::recovery::test_epoch();
        let mut p = pacer();
        // N = 5 and T = 5 ms: the credit of five datagrams and the one crossing it leave at
        // once, then one per ms.
        assert_eq!(
            releases(&mut p, t0, 9),
            [
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                MS,
                2 * MS,
                3 * MS
            ]
        );
    }

    #[test]
    fn after_idle_the_clock_restarts_at_now_with_one_burst_of_credit() {
        let t0 = crate::recovery::test_epoch();
        let mut p = pacer();
        releases(&mut p, t0, 9);
        let later = t0 + Duration::from_secs(1);
        assert_eq!(p.next_release(later), later);
        assert_eq!(
            releases(&mut p, later, 8),
            [
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                MS,
                2 * MS
            ]
        );
    }

    #[test]
    fn a_release_is_never_before_now() {
        let t0 = crate::recovery::test_epoch();
        let mut p = pacer();
        releases(&mut p, t0, 9);
        // The clock is at 9 ms: the next release is 4 ms, or now if later.
        assert_eq!(p.next_release(t0), t0 + 4 * MS);
        assert_eq!(p.next_release(t0 + 5 * MS), t0 + 5 * MS);
        assert_eq!(p.on_paced(t0 + 5 * MS, 1200), t0 + 5 * MS);
    }

    /// Counts the runs of `datagrams` 1,452-byte datagrams that leave at once after idle.
    fn at_once(bursts: Bursts, rate: NonZeroU64, datagrams: u64) -> usize {
        let t0 = crate::recovery::test_epoch() + Duration::from_secs(10);
        let mut p = Pacer::new(1452, bursts, rate);
        p.on_paced(t0 - Duration::from_secs(1), 1452);
        (0..100)
            .map(|_| p.on_paced(t0, datagrams * 1452))
            .take_while(|release| *release == t0)
            .count()
    }

    #[test]
    fn after_idle_at_most_the_credit_and_one_run_share_a_release() {
        // Full runs: two of N = 18 at 1 Gbit/s; one of N = 18 when the maximum is 30, whose
        // credit is 12 datagrams.
        assert_eq!(at_once(tperf(), mbit(1000), 18), 2);
        let thirty = Bursts { max: 30, ..tperf() };
        assert_eq!(at_once(thirty, mbit(1000), 18), 1);
        // One-datagram runs: N = 5 at 100 Mbit/s, five of credit and one more; at most 12 + 1
        // for N = 18 with a maximum of 30, and 18 + 1 at 1 Gbit/s.
        assert_eq!(at_once(tperf(), mbit(100), 1), 6);
        assert!(at_once(thirty, mbit(1000), 1) <= 13);
        assert!(at_once(tperf(), mbit(1000), 1) <= 19);
    }

    #[test]
    fn without_the_burst_credit_a_fresh_clock_releases_one_run() {
        let t0 = crate::recovery::test_epoch();
        // N = 18 and T = 209 µs at 1 Gbit/s, as with the credit.
        let (full, t) = (18 * 1452, 209 * US);
        let none = Bursts {
            credit: false,
            ..tperf()
        };
        let mut p = Pacer::new(1452, none, mbit(1000));
        assert_eq!((p.burst(), p.run_time()), (18, t));
        // One run leaves at once, and the next waits a full T for the clock.
        assert_eq!(p.on_paced(t0, full), t0);
        assert_eq!(p.next_release(t0), t0 + t);
        assert_eq!(p.on_paced(t0, full), t0 + t);
    }

    #[test]
    fn without_the_burst_credit_a_stale_clock_releases_one_run_or_one_datagram() {
        let none = Bursts {
            credit: false,
            ..tperf()
        };
        // One full run of N = 18 at 1 Gbit/s, where the credit lets two leave.
        assert_eq!(at_once(none, mbit(1000), 18), 1);
        // N = 5 and T = 580 µs at 100 Mbit/s: the first datagram moves the clock 116 µs past now,
        // so a second waits for it, where the credit lets five more leave.
        assert_eq!(at_once(none, mbit(100), 1), 1);
    }

    #[test]
    fn without_the_burst_credit_a_late_wake_forfeits_all_its_lateness() {
        let t0 = crate::recovery::test_epoch();
        let (full, t) = (18 * 1452, 209 * US);
        let none = Bursts {
            credit: false,
            ..tperf()
        };
        // Due at 2T and 150 µs late. Without the credit one run leaves at once and the next
        // follows it by T, so all the lateness is lost; with the credit of T, the 150 µs are
        // within it, and a second run leaves at once to keep the schedule.
        let late = t0 + 2 * t + 150 * US;
        for (bursts, next) in [(none, late + t), (tperf(), late)] {
            let mut p = Pacer::new(1452, bursts, mbit(1000));
            // On time, the schedule holds.
            assert_eq!(p.on_paced(t0, full), t0, "{bursts:?}");
            assert_eq!(p.on_paced(t0 + t, full), t0 + t, "{bursts:?}");
            assert_eq!(p.on_paced(late, full), late, "{bursts:?}");
            assert_eq!(p.next_release(late), next, "{bursts:?}");
        }
    }

    #[test]
    fn the_burst_credit_follows_the_datagram_size() {
        let t0 = crate::recovery::test_epoch();
        let mut p = pacer();
        p.set_max_datagram_size(1500);
        // N = 5 and T = 6.25 ms: five 1,500-byte datagrams of credit and the one crossing it.
        let together = (0..9)
            .map(|_| p.on_paced(t0, 1500))
            .filter(|release| *release == t0)
            .count();
        assert_eq!(together, 6);
    }

    #[test]
    fn releases_never_go_backwards_when_the_rate_drops() {
        let t0 = crate::recovery::test_epoch();
        let mut p = pacer();
        releases(&mut p, t0, 9);
        // At 1,200 bytes per second the credit spans 5 s, which would reach back before the
        // last release at 3 ms.
        p.set_rate(NonZeroU64::new(1200).unwrap());
        assert_eq!(p.on_paced(t0, 1200), t0 + 3 * MS);
    }

    /// Returns N and T at `rate` for datagrams of `mss` bytes and tperf's bursts.
    fn runs_at(rate: NonZeroU64, mss: u64) -> (u16, Duration) {
        let (burst, run_time, _) = schedule(rate.get(), mss, tperf());
        (burst, run_time)
    }

    fn runs(p: &Pacer) -> (u16, Duration) {
        (p.burst(), p.run_time())
    }

    #[test]
    fn a_cap_below_the_controllers_rate_sizes_the_runs_and_one_above_does_not() {
        let mut p = Pacer::new(1452, tperf(), mbit(1000));
        p.set_cap(Some(mbit(100)));
        assert_eq!(runs(&p), runs_at(mbit(100), 1452));
        // Below the cap the controller's rate binds; above it the cap does.
        p.set_rate(mbit(50));
        assert_eq!(runs(&p), runs_at(mbit(50), 1452));
        p.set_rate(mbit(1000));
        assert_eq!(runs(&p), runs_at(mbit(100), 1452));
        p.set_cap(Some(mbit(2000)));
        assert_eq!(runs(&p), runs_at(mbit(1000), 1452));
        p.set_cap(None);
        assert_eq!(runs(&p), runs_at(mbit(1000), 1452));
        // A full run at the cap moves the clock by the cap's T, 580 µs for five datagrams.
        let t0 = crate::recovery::test_epoch();
        p.set_cap(Some(mbit(100)));
        assert_eq!(p.on_paced(t0, 5 * 1452), t0);
        assert_eq!(p.clock, Some(t0 + 580 * US));
        // A new datagram size keeps the controller's rate beside the cap.
        p.set_max_datagram_size(1200);
        assert_eq!(runs(&p), runs_at(mbit(100), 1200));
        p.set_cap(None);
        assert_eq!(runs(&p), runs_at(mbit(1000), 1200));
    }

    #[test]
    fn a_burst_program_needs_a_burst_a_refill_and_a_tail_no_faster_than_its_ceiling() {
        let out = |field| Err(ConfigError::OutOfRange { field });
        assert_eq!(BurstProgram::new(100, 0, 1, 28, 100), out("burst_bytes"));
        assert_eq!(BurstProgram::new(100, 1, 0, 28, 100), out("refill_rate"));
        assert_eq!(BurstProgram::new(100, 1, 1, 28, 0), out("tail_rate"));
        assert_eq!(BurstProgram::new(99, 1, 1, 28, 100), out("ceiling"));
        assert!(BurstProgram::new(100, 1, 1, 0, 100).is_ok());
    }

    #[test]
    fn a_burst_programs_balance_refills_up_to_its_burst_bytes_and_no_further() {
        let t0 = crate::recovery::test_epoch();
        let mut p = Pacer::new(1200, tperf(), mbit(1000));
        // 12,000 B refilled at 1,000 B/s, each 1,200 B datagram charged 1,228 B.
        let program = BurstProgram::new(u64::MAX, 12_000, 1_000, 28, 1_000).unwrap();
        p.set_program(Some(program));
        p.on_run(t0, 2 * 1200);
        assert_eq!(p.balance(), Some(((12_000 - 2 * 1_228) * BYTE, Some(t0))));
        // A minute idle refills 60,000 B, but the balance stops at 12,000 B, so the burst after
        // it is 10 datagrams, 12,000 / 1,228 rounded up, the tenth switching to the tail.
        let later = t0 + Duration::from_secs(60);
        let burst = (1..=100).find(|_| {
            p.on_run(later, 1200);
            p.rate.get() == 1_000
        });
        assert_eq!(burst, Some(10));
    }

    #[test]
    fn unpaced_packets_wait_only_for_the_previous_release() {
        let t0 = crate::recovery::test_epoch();
        let mut p = pacer();
        // Paced releases at 0 (six times), 1 and 2 ms; the next paced one is due at 3 ms.
        releases(&mut p, t0, 8);
        assert_eq!(p.on_unpaced(t0), t0 + 2 * MS);
        assert_eq!(p.next_release(t0), t0 + 3 * MS);
        assert_eq!(p.on_unpaced(t0 + 10 * MS), t0 + 10 * MS);
    }

    /// Returns how many times pacers on this thread have computed their runs since `from`.
    fn reschedules_since(from: u64) -> u64 {
        RESCHEDULES.with(Cell::get) - from
    }

    #[test]
    fn setting_the_same_rate_does_not_reschedule() {
        // Building a pacer computes its runs once.
        let start = reschedules_since(0);
        let mut p = Pacer::new(1452, tperf(), mbit(1000));
        assert_eq!(reschedules_since(start), 1);
        let runs = (p.burst(), p.run_time(), p.capped, p.credit);
        p.set_rate(mbit(1000));
        assert_eq!(
            reschedules_since(start),
            1,
            "the same rate computed the runs again"
        );
        assert_eq!((p.burst(), p.run_time(), p.capped, p.credit), runs);
        // A new rate computes them again, and so does a new datagram size at the same rate.
        p.set_rate(mbit(100));
        assert_eq!(
            (reschedules_since(start), p.burst(), p.run_time()),
            (2, 5, 580 * US)
        );
        p.set_max_datagram_size(1200);
        assert_eq!(
            (reschedules_since(start), p.burst(), p.run_time()),
            (3, 5, 480 * US)
        );
    }

    /// Returns N, T and whether the maximum burst lowered N, in u128 arithmetic throughout: the
    /// reference that `schedule` must match for every input.
    fn schedule_in_u128(rate: u64, mss: u64, bursts: Bursts) -> (u16, Duration, bool) {
        let (rate, mss) = (u128::from(rate), u128::from(mss.max(1)));
        let tick = bursts.granularity.as_micros().max(1);
        let interval = (64 * mss * 1_000_000).div_ceil(rate).max(tick);
        let packets = (rate.saturating_mul(interval) / (1_000_000 * mss)).max(1);
        let wanted = packets.saturating_mul(tick).div_ceil(interval);
        let burst = wanted.clamp(u128::from(bursts.min), u128::from(bursts.max));
        let capped = wanted > burst;
        let nanos = if capped {
            (burst * mss * 1_000_000_000).div_ceil(rate).max(1)
        } else {
            interval * burst / packets * 1000
        };
        (
            u16::try_from(burst).unwrap_or(u16::MAX),
            Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX)),
            capped,
        )
    }

    /// Returns how long `bytes` take at `p`'s rate, in u128 arithmetic throughout: the reference
    /// that `Pacer::duration_of` must match for every input.
    fn duration_in_u128(p: &Pacer, bytes: u64) -> Duration {
        let bytes = u128::from(bytes);
        let nanos = if p.capped {
            (bytes * 1_000_000_000).div_ceil(u128::from(p.rate.get()))
        } else {
            let run_bytes = u128::from(p.burst()) * u128::from(p.mss);
            (bytes * p.run_time().as_nanos()).div_ceil(run_bytes.max(1))
        };
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    /// Returns, for each factor k, the largest value whose product with k fits in 64 bits and the
    /// smallest whose product does not.
    fn around(factors: &[u64]) -> Vec<u64> {
        factors
            .iter()
            .flat_map(|k| [u64::MAX / k, (u64::MAX / k).saturating_add(1)])
            .collect()
    }

    /// Returns a seeded value whose width is spread over 1 to 64 bits, so that products of two
    /// land on both sides of 2^64.
    fn wide(rng: &mut crate::testing::TestRng) -> u64 {
        rng.next_u64() >> (rng.next_u64() % 64)
    }

    /// Returns seeded burst limits: a minimum of 1 to 64 and a maximum from it to `u16::MAX`.
    fn limits(rng: &mut crate::testing::TestRng) -> (u16, u16) {
        let min = u16::try_from(rng.next_u64() % 64 + 1).unwrap();
        let more = u16::try_from(wide(rng) % 65_536).unwrap();
        (min, min.saturating_add(more))
    }

    /// Burst limits at their extremes and mvfst's.
    const LIMITS: [(u16, u16); 5] = [
        (1, 1),
        (5, 44),
        (1, u16::MAX),
        (5, u16::MAX),
        (u16::MAX, u16::MAX),
    ];

    #[test]
    fn runs_are_sized_as_in_u128_arithmetic_at_the_edges_of_64_bits() {
        // Ticks of 0 and 1 µs, the products' 2^64 µs boundary, and the longest durations.
        let ticks = [
            Duration::ZERO,
            NS,
            US,
            200 * US,
            MS,
            Duration::from_secs(1),
            Duration::from_micros(u64::MAX),
            Duration::from_micros(u64::MAX) + US,
            Duration::from_secs(u64::MAX),
            Duration::MAX,
        ];
        // Rates whose product with a tick in µs, and sizes whose product with 10^6, 64 × 10^6 or
        // 10^9 per datagram of a run, fall either side of 2^64.
        let mut rates = vec![
            1,
            2,
            1200,
            750_000,
            12_500_000,
            125_000_000,
            1_000_000_000,
            2_000_000_000,
            u64::MAX - 1,
            u64::MAX,
        ];
        rates.extend(around(&[2, 200, 1000, 1_000_000, 64_000_000]));
        let mut sizes = vec![0, 1, 2, 1200, 1452, 65_535, u64::MAX];
        sizes.extend(around(&[
            1_000_000,
            64_000_000,
            1_000_000_000,
            44_000_000_000,
            65_535_000_000_000,
        ]));
        for granularity in ticks {
            for (min, max) in LIMITS {
                let bursts = Bursts {
                    granularity,
                    min,
                    max,
                    credit: true,
                };
                for &rate in &rates {
                    for &mss in &sizes {
                        assert_eq!(
                            schedule(rate, mss, bursts),
                            schedule_in_u128(rate, mss, bursts),
                            "{rate} B/s, {mss} B, {bursts:?}"
                        );
                    }
                }
            }
        }
        let mut rng = crate::testing::TestRng::new(0x5ced_11e5);
        for _ in 0..20_000 {
            let (min, max) = limits(&mut rng);
            let bursts = Bursts {
                granularity: Duration::from_micros(wide(&mut rng)),
                min,
                max,
                credit: true,
            };
            let (rate, mss) = (wide(&mut rng).max(1), wide(&mut rng));
            assert_eq!(
                schedule(rate, mss, bursts),
                schedule_in_u128(rate, mss, bursts),
                "{rate} B/s, {mss} B, {bursts:?}"
            );
        }
    }

    /// Checks the burst credit and the durations of `bytes` and of byte counts at the edges of
    /// `p`'s products against u128 arithmetic.
    fn check_durations(p: &Pacer, bytes: impl IntoIterator<Item = u64>) {
        let credit = u64::from(p.burst().min(p.bursts.max - p.burst())) * p.mss;
        assert_eq!(p.credit, duration_in_u128(p, credit), "credit: {p:?}");
        let run_nanos = u64::try_from(p.run_time().as_nanos()).unwrap().max(1);
        let run_bytes = u64::from(p.burst()) * p.mss;
        let edges = [0, 1, p.mss, run_bytes, u64::MAX / 2, u64::MAX];
        let products = around(&[1_000_000_000, run_nanos]);
        for bytes in edges.into_iter().chain(products).chain(bytes) {
            assert_eq!(
                p.duration_of(bytes),
                duration_in_u128(p, bytes),
                "{bytes} B: {p:?}"
            );
        }
    }

    #[test]
    fn run_durations_are_as_in_u128_arithmetic_at_the_edges_of_64_bits() {
        // Runs the maximum lowered and runs it did not, and a size of 0, whose run of 0 bytes
        // divides by 1.
        let ticks = [
            Duration::ZERO,
            200 * US,
            MS,
            Duration::from_secs(u64::MAX),
            Duration::MAX,
        ];
        let rates = [
            1,
            1200,
            750_000,
            125_000_000,
            2_000_000_000,
            u64::MAX / 1000,
            u64::MAX,
        ];
        for granularity in ticks {
            for (min, max) in LIMITS {
                let bursts = Bursts {
                    granularity,
                    min,
                    max,
                    credit: true,
                };
                for rate in rates {
                    for mss in [0, 1, 1200, 1452, u16::MAX] {
                        let p = Pacer::new(mss, bursts, NonZeroU64::new(rate).unwrap());
                        check_durations(&p, []);
                    }
                }
            }
        }
        let mut rng = crate::testing::TestRng::new(0xd0_7a7e);
        for _ in 0..5_000 {
            let (min, max) = limits(&mut rng);
            let bursts = Bursts {
                granularity: Duration::from_micros(wide(&mut rng)),
                min,
                max,
                credit: true,
            };
            let mss = u16::try_from(rng.next_u64() % 65_536).unwrap();
            let rate = NonZeroU64::new(wide(&mut rng).max(1)).unwrap();
            let p = Pacer::new(mss, bursts, rate);
            check_durations(&p, [wide(&mut rng), wide(&mut rng), wide(&mut rng)]);
        }
    }
}
