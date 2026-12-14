/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The AckSample records of bit 11, in builds with the `ack-samples` feature, from the stamps
//! `mvfstr_send_stamps` rebuilds from the connection's send order.

use std::time::Duration;
use std::time::Instant;

use mvfstr_send_stamps::Largest;
use mvfstr_send_stamps::LastAcked;
use mvfstr_send_stamps::Stamps;

use super::Connection;
use super::bump;
use crate::Prioritizer;
use crate::recovery::Space;
use crate::tap::Cx;
use crate::tap::Newly;
use crate::tap::Sample;
use crate::tap::TapBuf;
use crate::tap::ack_sample;
use crate::tap::mask;

/// The longest ACK Delay mvfst's decoder keeps; it takes a longer one as 0.
const MAX_ACK_DELAY: Duration = Duration::from_secs(1000);

/// A connection's derivation, while bit 11 of its mask is set.
#[derive(Debug)]
pub(super) struct Derivation {
    log: mvfstr_send_stamps::Derivation,
    /// The instant the log's times count from.
    base: Instant,
}

impl Derivation {
    /// Returns `t` in signed nanoseconds from the base, saturating.
    fn ns(&self, t: Instant) -> i64 {
        if t >= self.base {
            i64::try_from((t - self.base).as_nanos()).unwrap_or(i64::MAX)
        } else {
            i64::try_from((self.base - t).as_nanos()).map_or(i64::MIN, |nanos| -nanos)
        }
    }
}

impl<P: Prioritizer> Connection<P> {
    /// Starts the derivation if the mask's bit 11 is on at `now` and there is none, and ends it if
    /// the bit is off. A start after an ACK frame newly acknowledged an ack-eliciting packet is a
    /// late start, which the counters count.
    pub(super) fn follow_sample_bit(&mut self, now: Instant) {
        let on = self.tap.mask() & mask::ACK_SAMPLE != 0;
        if !on {
            self.sample = None;
        } else if self.sample.is_none() {
            let late = self.eliciting_acked;
            if late {
                bump(&mut self.counters.tap_late_starts);
            }
            let log = mvfstr_send_stamps::Derivation::new(
                self.tx_seq,
                self.tap.app_limited_closed_us(),
                late,
            );
            raise(
                &mut self.counters.tap_step_log_high_water,
                0,
                log.high_water(),
            );
            self.sample = Some(Box::new(Derivation { log, base: now }));
        }
    }

    /// Writes into `buf` the AckSample group of an ACK frame received in `space` at `ack_time`,
    /// with Largest Acknowledged `largest_pn` and ACK Delay `delay`, that newly acknowledged the
    /// tracked packets `newly`; a frame that newly acknowledged none writes nothing. A delay over
    /// [`MAX_ACK_DELAY`] counts as 0, in the record and in the frame's adjusted time.
    #[expect(clippy::too_many_arguments, reason = "the facts of one ACK frame")]
    pub(super) fn ack_sample(
        &mut self,
        buf: &mut TapBuf,
        cx: Cx,
        space: Space,
        largest_pn: u64,
        ack_time: Instant,
        delay: Duration,
        newly: &Newly,
    ) {
        if newly.count == 0 {
            return;
        }
        let largest = newly.largest.filter(|&(pn, ..)| pn == largest_pn);
        let oldest = self.oldest_tx_seq();
        let tx_seq = self.tx_seq;
        let Some(derivation) = self.sample.as_deref_mut() else {
            return;
        };
        let delay = if delay > MAX_ACK_DELAY {
            Duration::ZERO
        } else {
            delay
        };
        let delay_ns = i64::try_from(delay.as_nanos()).unwrap_or(i64::MAX);
        let adjusted = derivation.ns(ack_time).saturating_sub(delay_ns);
        let l = largest.map(|(_, sent, tx_seq)| Largest {
            tx_seq,
            sent_ns: derivation.ns(sent),
        });
        let before = derivation.log.high_water();
        let stamps = derivation.log.on_frame(l, adjusted, tx_seq, oldest);
        let counted = &mut self.counters.tap_step_log_high_water;
        raise(counted, before, derivation.log.high_water());
        let sample = Sample {
            largest_pn,
            ack_time,
            delay,
            l_sent: largest.map(|(_, sent, _)| sent),
            al_us: stamps.and_then(|s| s.app_limited_us).unwrap_or(0),
            newly: *newly,
            flags: stamps.map_or(0, flags),
        };
        self.tap.ack_sample(buf, cx, space.index() as u8, &sample);
    }

    /// Takes a write that started application-limited, whose first datagram was `tx_seq` and
    /// whose packets carry the application-limited time `app_limited_us`.
    pub(super) fn sample_write(&mut self, tx_seq: u64, app_limited_us: u64) {
        let oldest = self.oldest_tx_seq();
        if let Some(derivation) = self.sample.as_deref_mut() {
            let before = derivation.log.high_water();
            derivation.log.on_write(tx_seq, app_limited_us, oldest);
            let counted = &mut self.counters.tap_step_log_high_water;
            raise(counted, before, derivation.log.high_water());
        }
    }
}

/// Raises `counted` to the step log's high water `after` if it rose from `before`.
fn raise(counted: &mut u32, before: usize, after: usize) {
    if after > before {
        *counted = (*counted).max(u32::try_from(after).unwrap_or(u32::MAX));
    }
}

/// Returns the AckSample flags of `stamps`, those of a frame's newly acknowledged largest packet.
pub(super) fn flags(stamps: Stamps) -> u8 {
    let state = match stamps.last_acked {
        LastAcked::Absent => 0,
        LastAcked::Pass => ack_sample::LAST_ACKED | ack_sample::GATE_PASS,
        LastAcked::Fail => ack_sample::LAST_ACKED,
        LastAcked::Unresolved => ack_sample::LAST_ACKED | ack_sample::GATE_UNRESOLVED,
    };
    let unknown = if stamps.app_limited_us.is_none() {
        ack_sample::AL_UNKNOWN
    } else {
        0
    };
    ack_sample::L_NEWLY_ACKED | state | unknown
}
