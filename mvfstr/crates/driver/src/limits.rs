/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The limits on new connections past which a server driver whose endpoint has a token secret
//! answers an Initial with a Retry, as mvfst's server worker does: a sliding-window rate limit,
//! which each driver applies to its own Initials, and a limit on the host's unfinished handshakes.

use std::time::Duration;
use std::time::Instant;

/// The limits on new connections, which the host refreshes through
/// [`EndpointHandle::set_new_conn_limits`](crate::EndpointHandle::set_new_conn_limits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewConnLimits {
    /// The new connections the driver takes in each `window` before it sends Retries; `None` for
    /// no rate limit.
    pub rate: Option<u64>,
    /// The window of the rate limit.
    pub window: Duration,
    /// The host's unfinished handshakes at or above which the driver sends Retries; `None` for no
    /// such limit.
    pub unfinished: Option<u64>,
}

impl Default for NewConnLimits {
    fn default() -> Self {
        Self {
            rate: None,
            window: Duration::from_secs(1),
            unfinished: None,
        }
    }
}

/// Counts the host's handshakes that have not finished, which the driver reads for each Initial
/// it decides on while it has an unfinished-handshake limit.
pub trait UnfinishedHandshakes {
    /// Returns the host's unfinished handshakes.
    fn count(&self) -> u64;
}

/// A sliding-window rate limiter that decides as mvfst's `SlidingWindowRateLimiter` does.
#[derive(Clone, Debug)]
pub struct SlidingWindowLimiter {
    window: Duration,
    start: Option<Instant>,
    previous: u64,
    current: u64,
}

impl SlidingWindowLimiter {
    /// Creates a limiter over windows of `window`, which starts at its first check.
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            start: None,
            previous: 0,
            current: 0,
        }
    }

    /// Returns the window.
    pub fn window(&self) -> Duration {
        self.window
    }

    /// Returns whether an event at `now` goes past `limit` events per window, and counts it if it
    /// does not.
    pub fn check(&mut self, now: Instant, limit: u64) -> bool {
        let start = *self.start.get_or_insert(now);
        // In whole µs, as mvfst measures it.
        let window = self.window.as_micros().max(1);
        let mut elapsed = now.saturating_duration_since(start).as_micros();
        if elapsed > window {
            let windows = elapsed / window;
            let start =
                start + Duration::from_micros(u64::try_from(window * windows).unwrap_or(u64::MAX));
            self.start = Some(start);
            self.previous = if windows == 1 { self.current } else { 0 };
            self.current = 0;
            elapsed = now.saturating_duration_since(start).as_micros();
        }
        let left = window.saturating_sub(elapsed) as f64 / window as f64;
        let weighted = self.previous as f64 * left + self.current as f64 + 1.0;
        let limited = weighted.trunc() > limit as f64;
        if !limited {
            self.current += 1;
        }
        limited
    }
}

/// What decides whether a server driver answers an Initial without a valid retry token with a
/// Retry: its limits, its rate limiter and the host's count of unfinished handshakes.
#[derive(Default)]
pub(crate) struct RetryPolicy {
    limits: NewConnLimits,
    limiter: Option<SlidingWindowLimiter>,
    unfinished: Option<Box<dyn UnfinishedHandshakes>>,
}

impl RetryPolicy {
    /// Replaces the limits. The rate limiter keeps its counts unless the window changes.
    pub(crate) fn set_limits(&mut self, limits: NewConnLimits) {
        if self
            .limiter
            .as_ref()
            .is_some_and(|limiter| limiter.window() != limits.window)
        {
            self.limiter = None;
        }
        self.limits = limits;
    }

    /// Replaces the host's count of unfinished handshakes. Without one the count is 0.
    pub(crate) fn set_unfinished(&mut self, unfinished: Option<Box<dyn UnfinishedHandshakes>>) {
        self.unfinished = unfinished;
    }

    /// Returns whether an Initial at `now` without a valid retry token gets a Retry: the rate
    /// limiter fires, or else the host's unfinished handshakes are at or above their limit, in
    /// mvfst's order. The limiter counts the Initial when it does not fire.
    pub(crate) fn limited(&mut self, now: Instant) -> bool {
        let NewConnLimits {
            rate,
            window,
            unfinished,
        } = self.limits;
        if let Some(rate) = rate
            && self
                .limiter
                .get_or_insert_with(|| SlidingWindowLimiter::new(window))
                .check(now, rate)
        {
            return true;
        }
        unfinished.is_some_and(|limit| {
            self.unfinished
                .as_ref()
                .map_or(0, |unfinished| unfinished.count())
                >= limit
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(1);

    /// Runs checks at the offsets from a first check, with `limit`, and returns which fired.
    fn fired(limit: u64, offsets_ms: &[u64]) -> Vec<bool> {
        let epoch = Instant::now();
        let mut limiter = SlidingWindowLimiter::new(WINDOW);
        offsets_ms
            .iter()
            .map(|&ms| limiter.check(epoch + Duration::from_millis(ms), limit))
            .collect()
    }

    #[test]
    fn a_limit_of_zero_fires_every_check() {
        assert_eq!(fired(0, &[0, 1, 2_000]), [true, true, true]);
    }

    #[test]
    fn within_the_window_the_check_past_the_limit_fires_and_is_not_counted() {
        // The third fires, and so does the fourth, since the third was not counted either way.
        assert_eq!(fired(2, &[0, 10, 20, 30]), [false, false, true, true]);
    }

    #[test]
    fn the_window_boundary_belongs_to_the_window_it_ends() {
        // 1,000 ms after the start is still in the first window: not more than a window elapsed.
        assert_eq!(fired(1, &[0, 1_000]), [false, true]);
    }

    #[test]
    fn one_window_later_the_previous_count_carries_over_weighted_by_what_is_left() {
        // At 1,500 ms the previous window's one counts half: 0.5 + 0 + 1 truncates to 1.
        assert_eq!(fired(1, &[0, 1_500]), [false, false]);
        // At 1,001 ms it counts 0.999: 0.999 + 0 + 1 truncates to 1.
        assert_eq!(fired(1, &[0, 1_001]), [false, false]);
        // A check that fired in the previous window was not counted: 0.5 + 0 + 1 again.
        assert_eq!(fired(1, &[0, 10, 1_500]), [false, true, false]);
        // Two counted: at 1,100 ms, 1.8 + 0 + 1 truncates to 2, and at 1,110 ms, with that one
        // counted, 1.78 + 1 + 1 truncates to 3.
        assert_eq!(
            fired(2, &[0, 10, 1_100, 1_110]),
            [false, false, false, true]
        );
    }

    #[test]
    fn more_than_one_window_later_nothing_carries_over() {
        // 2,500 ms: two whole windows elapsed, so the previous count is 0.
        assert_eq!(
            fired(2, &[0, 10, 2_500, 2_510]),
            [false, false, false, false]
        );
        assert_eq!(
            fired(2, &[0, 10, 2_500, 2_510, 2_520]),
            [false, false, false, false, true]
        );
    }
}
