/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The phase meter: a callback that the driver calls around its receive and transmit phases on a
//! seeded sample of one turn in N, with what each phase moved, so that a caller can measure the
//! CPU cost of the protocol work per byte and per packet, as mvfst's TRC does around each
//! connection's read and write loops, without reading a counter per connection.

use std::cell::Cell;
use std::num::NonZeroU32;

/// A phase of a turn that the meter brackets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeteredPhase {
    /// A receive phase: the reads of the driver's sockets and the connections' processing of what
    /// they read.
    Receive,
    /// A transmit phase: the connections' transmit attempts and the flushes of their sockets.
    Transmit,
}

/// What a metered phase moved.
///
/// In a receive phase, `packets` counts the datagrams read from the driver's sockets, each segment
/// of a GRO buffer counted, those that reached no connection included, and `bytes` their bytes.
/// In a transmit phase, `packets` counts the packets the connections sent that carry an
/// ack-eliciting frame, each packet of a coalesced datagram counted, and `bytes` their lengths,
/// header and AEAD tag included: the packets that mvfst tracks and shows its packet processors.
/// Packets whose only ack-eliciting frames are DATAGRAM frames count too, though mvfst tracks them
/// only in its `ConstrainedAndTracked` datagram mode, not in its default `Constrained` one.
/// ACK-only packets, padded packets without an ack-eliciting frame and stateless replies do not
/// count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseTotals {
    /// The bytes of the counted datagrams or packets.
    pub bytes: u64,
    /// The counted datagrams or packets.
    pub packets: u64,
}

impl PhaseTotals {
    /// Returns what was counted since `before`, an earlier reading of the same counts.
    pub(crate) fn since(self, before: Self) -> Self {
        Self {
            bytes: self.bytes - before.bytes,
            packets: self.packets - before.packets,
        }
    }
}

/// A callback around the driver's receive and transmit phases on the turns its sampling picks.
///
/// The driver calls it on its own thread, from inside its turn: [`start`](Self::start) just before
/// the phase's work and [`stop`](Self::stop) just after it, so a callback that reads CPU counters
/// in both brackets that phase's work and nothing else of the turn. Every receive and transmit
/// phase that a metered turn runs gets exactly one call of each, the phase that a work budget
/// stops included, with what it moved before it stopped. A metered turn that a work budget stops
/// stays metered when it resumes in a later poll. A panic in either call ends the driver as a
/// panic anywhere in its turn does, and so does a panic in the phase's work, after which no stop
/// comes.
pub trait PhaseMeter {
    /// Called just before the work of `phase`.
    fn start(&mut self, phase: MeteredPhase);

    /// Called just after the work of `phase`, with what it moved.
    fn stop(&mut self, phase: MeteredPhase, totals: PhaseTotals);
}

/// Which turns the driver meters: on average one in `one_in`, never with `None`, at gaps that a
/// generator seeded with `seed` draws, so that the same seed meters the same turns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeterSampling {
    /// The mean number of turns per metered turn; `None` meters none.
    pub one_in: Option<NonZeroU32>,
    /// The seed of the gaps between metered turns.
    pub seed: u64,
}

/// The driver's choice of the turns it meters: a countdown of the turns to the next metered turn,
/// reloaded at each one from a generator seeded with the sampling's seed, and the choice made for
/// the turn running.
#[derive(Debug, Default)]
pub(crate) struct Sampler {
    /// The turns to the next metered turn, that turn included; 0 while no turn is metered.
    left: Cell<u64>,
    /// The mean number of turns per metered turn.
    one_in: Cell<Option<NonZeroU32>>,
    /// The generator's state.
    state: Cell<u64>,
    /// Whether the turn running is metered, kept while a work budget stops it.
    metered: Cell<bool>,
    /// Countdown steps so far, the reloads included, for tests.
    #[cfg(test)]
    decrements: Cell<u64>,
}

impl Sampler {
    /// Returns a sampler that meters as `sampling` says.
    pub(crate) fn new(sampling: MeterSampling) -> Self {
        let sampler = Self {
            state: Cell::new(sampling.seed),
            ..Self::default()
        };
        sampler.set(sampling.one_in);
        sampler
    }

    /// Decides whether the turn starting at its intake is metered: one branch while no turn is
    /// metered, and otherwise one decrement and one more branch until the countdown runs out.
    #[inline]
    pub(crate) fn decide(&self) -> bool {
        let left = self.left.get();
        if left == 0 {
            return false;
        }
        #[cfg(test)]
        self.decrements.set(self.decrements.get() + 1);
        if left > 1 {
            self.left.set(left - 1);
            return false;
        }
        self.left.set(self.gap());
        self.metered.set(true);
        true
    }

    /// Returns whether the turn running, which resumes after a work budget stopped it, is
    /// metered: the decision made at its intake.
    pub(crate) fn resumed(&self) -> bool {
        self.metered.get()
    }

    /// Notes the end of the metered turn running.
    pub(crate) fn end_turn(&self) {
        self.metered.set(false);
    }

    /// Meters one turn in `one_in` from a countdown drawn now, or no turn with `None`.
    pub(crate) fn set(&self, one_in: Option<NonZeroU32>) {
        self.one_in.set(one_in);
        self.left.set(self.gap());
    }

    /// Draws the turns to the next metered turn, uniform from 1 to 2N - 1 so that their mean is
    /// N; 0 with no N.
    fn gap(&self) -> u64 {
        let Some(n) = self.one_in.get() else {
            return 0;
        };
        let span = 2 * u64::from(n.get()) - 1;
        // A multiply and shift maps the draw onto the span, with a bias below span / 2^64.
        1 + ((u128::from(self.draw()) * u128::from(span)) >> 64) as u64
    }

    /// Returns the generator's next value, from SplitMix64.
    fn draw(&self) -> u64 {
        let state = self.state.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
        self.state.set(state);
        let mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// Returns the countdown steps so far.
    #[cfg(test)]
    pub(crate) fn decrements(&self) -> u64 {
        self.decrements.get()
    }
}
