/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The RTT estimator of RFC 9002.

use std::time::Duration;
use std::time::Instant;

use crate::config::LossRecoveryRules;

/// Minimum, smoothed, variation and latest RTT of one path (RFC 9002).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RttEstimator {
    latest: Duration,
    smoothed: Duration,
    var: Duration,
    min: Duration,
    first_sample: Option<Instant>,
}

impl RttEstimator {
    /// Creates an estimator without samples, seeded with `initial_rtt` (RFC 9002).
    pub fn new(initial_rtt: Duration) -> Self {
        Self {
            latest: Duration::ZERO,
            smoothed: initial_rtt,
            var: initial_rtt / 2,
            min: Duration::ZERO,
            first_sample: None,
        }
    }

    /// Returns the most recent sample, or zero before the first.
    pub fn latest(&self) -> Duration {
        self.latest
    }

    /// Returns the smoothed RTT.
    pub fn smoothed(&self) -> Duration {
        self.smoothed
    }

    /// Returns the RTT variation (rttvar).
    pub fn var(&self) -> Duration {
        self.var
    }

    /// Returns the minimum sample, ignoring ACK delay, or zero before the first sample.
    pub fn min(&self) -> Duration {
        self.min
    }

    /// Returns when the first sample was taken.
    pub fn first_sample_time(&self) -> Option<Instant> {
        self.first_sample
    }

    /// Takes the RTT sample `latest` with the peer's reported `ack_delay` under RFC 9002's rules:
    /// the delay is subtracted when the result is at least min_rtt. `max_ack_delay` clamps the
    /// delay when given (the peer's limit once the handshake is confirmed), and `None` leaves it
    /// unclamped.
    pub fn update(
        &mut self,
        now: Instant,
        latest: Duration,
        ack_delay: Duration,
        max_ack_delay: Option<Duration>,
    ) {
        self.update_with_rules(
            now,
            latest,
            ack_delay,
            max_ack_delay,
            LossRecoveryRules::Rfc9002,
        );
    }

    /// Takes the RTT sample as [`RttEstimator::update`], but under [`LossRecoveryRules::Mvfst`]
    /// the delay is subtracted only when the sample exceeds min_rtt by more than the delay, as
    /// mvfst does.
    pub(crate) fn update_with_rules(
        &mut self,
        now: Instant,
        latest: Duration,
        ack_delay: Duration,
        max_ack_delay: Option<Duration>,
        rules: LossRecoveryRules,
    ) {
        self.latest = latest;
        if self.first_sample.is_none() {
            self.first_sample = Some(now);
            self.min = latest;
            self.smoothed = latest;
            self.var = latest / 2;
            return;
        }
        self.min = self.min.min(latest);
        let ack_delay = max_ack_delay.map_or(ack_delay, |max| ack_delay.min(max));
        let adjusted = match rules {
            // Peer input: a delay too large to subtract is implausible and ignored, never a panic.
            LossRecoveryRules::Rfc9002 => latest
                .checked_sub(ack_delay)
                .filter(|adjusted| *adjusted >= self.min)
                .unwrap_or(latest),
            // Peer input: a delay too large to add to min_rtt is implausible and ignored, never a
            // panic.
            LossRecoveryRules::Mvfst => {
                if latest > ack_delay
                    && self
                        .min
                        .checked_add(ack_delay)
                        .is_some_and(|floor| latest > floor)
                {
                    latest - ack_delay
                } else {
                    latest
                }
            }
        };
        // rttvar uses the smoothed RTT before this sample, as RFC 9002 and RFC 6298 do.
        self.var = (3 * self.var + self.smoothed.abs_diff(adjusted)) / 4;
        self.smoothed = (7 * self.smoothed + adjusted) / 8;
    }

    /// Restarts min_rtt from the latest sample once persistent congestion is declared, as RFC 9002
    /// recommends, so that persistent congestion is not declared repeatedly when the RTT rises.
    pub fn on_persistent_congestion(&mut self) {
        self.min = self.latest;
    }

    /// Returns `smoothed_rtt + max(4 * rttvar, granularity)`: the PTO period without
    /// max_ack_delay or backoff (RFC 9002).
    pub fn pto_base(&self, granularity: Duration) -> Duration {
        self.smoothed + (4 * self.var).max(granularity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const US: Duration = Duration::from_micros(1);

    #[test]
    fn a_new_estimator_starts_from_the_initial_rtt() {
        let rtt = RttEstimator::new(333 * MS);
        assert_eq!(rtt.smoothed(), 333 * MS);
        assert_eq!(rtt.var(), Duration::from_micros(166_500));
        assert_eq!(rtt.latest(), Duration::ZERO);
        assert_eq!(rtt.min(), Duration::ZERO);
        assert_eq!(rtt.first_sample_time(), None);
    }

    #[test]
    fn the_first_sample_resets_the_estimator_and_ignores_ack_delay() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = RttEstimator::new(333 * MS);
        rtt.update(t0, 100 * MS, 20 * MS, None);
        assert_eq!(rtt.latest(), 100 * MS);
        assert_eq!(rtt.min(), 100 * MS);
        assert_eq!(rtt.smoothed(), 100 * MS);
        assert_eq!(rtt.var(), 50 * MS);
        assert_eq!(rtt.first_sample_time(), Some(t0));
    }

    /// Returns an estimator after a 100 ms first sample: smoothed 100 ms, rttvar 50 ms, min 100 ms.
    fn after_first_sample(t0: Instant) -> RttEstimator {
        let mut rtt = RttEstimator::new(333 * MS);
        rtt.update(t0, 100 * MS, Duration::ZERO, None);
        rtt
    }

    #[test]
    fn later_samples_subtract_a_plausible_ack_delay_and_update_the_averages() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = after_first_sample(t0);
        // adjusted = 120 - 10 = 110; rttvar = 3/4 * 50 + 1/4 * |100 - 110| = 40;
        // smoothed = 7/8 * 100 + 1/8 * 110 = 101.25.
        rtt.update(t0 + MS, 120 * MS, 10 * MS, None);
        assert_eq!(rtt.latest(), 120 * MS);
        assert_eq!(rtt.min(), 100 * MS);
        assert_eq!(rtt.var(), 40 * MS);
        assert_eq!(rtt.smoothed(), Duration::from_micros(101_250));
        assert_eq!(rtt.first_sample_time(), Some(t0));
    }

    #[test]
    fn an_ack_delay_that_would_go_below_min_rtt_is_not_subtracted() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = after_first_sample(t0);
        // 105 < min 100 + delay 10, so adjusted = 105; rttvar = 37.5 + 1.25; smoothed = 87.5 +
        // 13.125.
        rtt.update(t0 + MS, 105 * MS, 10 * MS, None);
        assert_eq!(rtt.var(), Duration::from_micros(38_750));
        assert_eq!(rtt.smoothed(), Duration::from_micros(100_625));
    }

    #[test]
    fn an_ack_delay_that_leaves_exactly_min_rtt_is_subtracted() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = after_first_sample(t0);
        // 110 is at least min 100 + delay 10, so adjusted = 100, as RFC 9002 subtracts when
        // latest_rtt >= min_rtt + ack_delay: rttvar = (3 * 50 + 0) / 4 = 37.5; smoothed =
        // (7 * 100 + 100) / 8 = 100.
        rtt.update(t0 + MS, 110 * MS, 10 * MS, None);
        assert_eq!(rtt.var(), Duration::from_micros(37_500));
        assert_eq!(rtt.smoothed(), 100 * MS);
        // RFC 9002's rules give the same estimator.
        let mut rfc = after_first_sample(t0);
        rfc.update_with_rules(t0 + MS, 110 * MS, 10 * MS, None, LossRecoveryRules::Rfc9002);
        assert_eq!(rfc, rtt);
    }

    #[test]
    fn under_mvfst_rules_an_ack_delay_that_leaves_exactly_min_rtt_is_not_subtracted() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = after_first_sample(t0);
        // 110 is not above min 100 + delay 10, so adjusted = 110; rttvar = (3 * 50 + 10) / 4 =
        // 40; smoothed = (7 * 100 + 110) / 8 = 101.25.
        rtt.update_with_rules(t0 + MS, 110 * MS, 10 * MS, None, LossRecoveryRules::Mvfst);
        assert_eq!(rtt.var(), 40 * MS);
        assert_eq!(rtt.smoothed(), Duration::from_micros(101_250));
    }

    #[test]
    fn a_sample_above_min_rtt_plus_the_delay_has_the_delay_subtracted() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = RttEstimator::new(333 * MS);
        rtt.update(t0, 100 * US, Duration::ZERO, None);
        // 1000 is above min 100 + delay 300, so adjusted = 700; smoothed = (7 * 100 + 700) / 8 =
        // 175; rttvar = (3 * 50 + |100 - 700|) / 4 = 187.5. latest and min ignore the delay.
        rtt.update_with_rules(t0 + MS, 1000 * US, 300 * US, None, LossRecoveryRules::Mvfst);
        assert_eq!(rtt.smoothed(), 175 * US);
        assert_eq!(rtt.var(), Duration::from_nanos(187_500));
        assert_eq!(rtt.latest(), 1000 * US);
        assert_eq!(rtt.min(), 100 * US);
    }

    #[test]
    fn a_sample_within_min_rtt_plus_the_delay_keeps_the_delay() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = RttEstimator::new(333 * MS);
        rtt.update(t0, 700 * US, Duration::ZERO, None);
        // 900 is not above min 700 + delay 300, so adjusted = 900; smoothed = (7 * 700 + 900) / 8
        // = 725; rttvar = (3 * 350 + |700 - 900|) / 4 = 312.5.
        rtt.update_with_rules(t0 + MS, 900 * US, 300 * US, None, LossRecoveryRules::Mvfst);
        assert_eq!(rtt.smoothed(), 725 * US);
        assert_eq!(rtt.var(), Duration::from_nanos(312_500));
        assert_eq!(rtt.latest(), 900 * US);
        assert_eq!(rtt.min(), 700 * US);
    }

    #[test]
    fn an_ack_delay_larger_than_the_sample_is_not_subtracted() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = RttEstimator::new(333 * MS);
        rtt.update(t0, 10 * US, Duration::ZERO, None);
        // The 300 µs delay exceeds the 10 µs sample, so adjusted = 10: smoothed stays 10 and
        // rttvar = (3 * 5 + 0) / 4 = 3.75.
        rtt.update_with_rules(t0 + MS, 10 * US, 300 * US, None, LossRecoveryRules::Mvfst);
        assert_eq!(rtt.smoothed(), 10 * US);
        assert_eq!(rtt.var(), Duration::from_nanos(3_750));
        assert_eq!(rtt.latest(), 10 * US);
        assert_eq!(rtt.min(), 10 * US);
    }

    #[test]
    fn ack_delay_is_clamped_to_max_ack_delay_only_after_confirmation() {
        let t0 = crate::recovery::test_epoch();
        // Confirmed: the 40 ms delay counts as 25 ms, adjusted = 125; rttvar = 37.5 + 6.25;
        // smoothed = 87.5 + 15.625.
        let mut confirmed = after_first_sample(t0);
        confirmed.update(t0 + MS, 150 * MS, 40 * MS, Some(25 * MS));
        assert_eq!(confirmed.var(), Duration::from_micros(43_750));
        assert_eq!(confirmed.smoothed(), Duration::from_micros(103_125));
        // Not confirmed: the whole 40 ms is subtracted, adjusted = 110.
        let mut handshaking = after_first_sample(t0);
        handshaking.update(t0 + MS, 150 * MS, 40 * MS, None);
        assert_eq!(handshaking.var(), 40 * MS);
        assert_eq!(handshaking.smoothed(), Duration::from_micros(101_250));
    }

    #[test]
    fn an_unclamped_ack_delay_too_large_to_add_is_not_subtracted() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = after_first_sample(t0);
        // Before confirmation the peer's delay is unclamped and may be any decoded value.
        rtt.update(t0 + MS, 120 * MS, Duration::MAX, None);
        assert_eq!(rtt.smoothed(), Duration::from_micros(102_500));
    }

    #[test]
    fn min_rtt_follows_the_smallest_sample_without_ack_delay() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = after_first_sample(t0);
        rtt.update(t0 + MS, 80 * MS, 30 * MS, None);
        assert_eq!(rtt.min(), 80 * MS);
        rtt.update(t0 + 2 * MS, 90 * MS, Duration::ZERO, None);
        assert_eq!(rtt.min(), 80 * MS);
    }

    #[test]
    fn persistent_congestion_restarts_min_rtt_from_the_latest_sample() {
        let t0 = crate::recovery::test_epoch();
        let mut rtt = after_first_sample(t0);
        rtt.update(t0 + MS, 80 * MS, Duration::ZERO, None);
        rtt.update(t0 + 2 * MS, 150 * MS, Duration::ZERO, None);
        rtt.on_persistent_congestion();
        assert_eq!(rtt.min(), 150 * MS);
    }

    #[test]
    fn the_pto_base_is_smoothed_plus_four_variations_or_the_granularity() {
        let t0 = crate::recovery::test_epoch();
        assert_eq!(after_first_sample(t0).pto_base(MS), 300 * MS);
        let mut small = RttEstimator::new(333 * MS);
        small.update(t0, MS, Duration::ZERO, None);
        assert_eq!(small.pto_base(10 * MS), 11 * MS);
    }
}
