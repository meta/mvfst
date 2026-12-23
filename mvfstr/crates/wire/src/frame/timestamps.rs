/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The receive timestamp sections of mvfst's ACK forms, and the walk that maps their timestamps
//! to packet numbers as mvfst does.

use std::convert::Infallible;
use std::ops::ControlFlow;

use super::AckFrame;
use super::FrameError;
use crate::VarInt;
use crate::codec::Reader;

/// The layout of a receive timestamp section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimestampLayout {
    /// mvfst's legacy section, in ACK_RECEIVE_TIMESTAMPS and in ACK_EXTENDED.
    Legacy,
    /// The section of draft-ietf-quic-receive-ts-02.
    Draft02,
}

/// The receive timestamp section of an ACK frame, borrowed from the packet. Decoding read every
/// field, so its accessors find each one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampSection<'a> {
    layout: TimestampLayout,
    bytes: &'a [u8],
}

impl<'a> TimestampSection<'a> {
    pub(super) fn new(layout: TimestampLayout, bytes: &'a [u8]) -> Self {
        Self { layout, bytes }
    }

    /// Returns the section's layout.
    pub fn layout(&self) -> TimestampLayout {
        self.layout
    }

    /// Returns a legacy section's Latest Received Packet Number and Latest Received Packet Time
    /// Delta, or `None` for a draft-02 section.
    pub fn latest_received(&self) -> Option<(VarInt, VarInt)> {
        if self.layout != TimestampLayout::Legacy {
            return None;
        }
        let mut r = Reader::new(self.bytes);
        Some((r.varint().ok()?, r.varint().ok()?))
    }

    /// Returns the timestamp ranges as encoded, in order.
    pub fn ranges(&self) -> TimestampRanges<'a> {
        let mut r = Reader::new(self.bytes);
        if self.layout == TimestampLayout::Legacy {
            let _ = (r.varint(), r.varint());
        }
        let left = r.varint().map_or(0, VarInt::into_inner);
        TimestampRanges { r, left }
    }
}

/// The timestamp ranges of a [`TimestampSection`], in order.
#[derive(Clone, Debug)]
pub struct TimestampRanges<'a> {
    r: Reader<'a>,
    left: u64,
}

impl<'a> Iterator for TimestampRanges<'a> {
    type Item = TimestampRange<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        // Decoding read every field, so these reads succeed; a failure just ends the iteration.
        let range = self.read();
        if range.is_none() {
            self.left = 0;
        }
        range
    }
}

impl<'a> TimestampRanges<'a> {
    fn read(&mut self) -> Option<TimestampRange<'a>> {
        let offset = self.r.varint().ok()?;
        let count = self.r.varint().ok()?;
        let start = self.r.peek_rest();
        let before = self.r.remaining();
        for _ in 0..count.into_inner() {
            self.r.varint().ok()?;
        }
        Some(TimestampRange {
            offset,
            deltas: &start[..before - self.r.remaining()],
        })
    }
}

/// One timestamp range as encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampRange<'a> {
    /// The Gap of a legacy range, or the Delta Largest Acknowledged of a draft-02 range.
    pub offset: VarInt,
    deltas: &'a [u8],
}

impl<'a> TimestampRange<'a> {
    /// Returns the range's Timestamp Deltas as encoded, unscaled.
    pub fn deltas(&self) -> TimestampDeltas<'a> {
        TimestampDeltas {
            r: Reader::new(self.deltas),
        }
    }
}

/// The deltas of a [`TimestampRange`], in order.
#[derive(Clone, Debug)]
pub struct TimestampDeltas<'a> {
    r: Reader<'a>,
}

impl Iterator for TimestampDeltas<'_> {
    type Item = VarInt;

    fn next(&mut self) -> Option<Self::Item> {
        self.r.varint().ok()
    }
}

/// What a walk of an ACK's receive timestamps takes from the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampRules {
    /// The exponent this endpoint advertised, which scales each delta. mvfst narrows it to 8
    /// bits, and 0, or 64 and above, scales nothing.
    pub exponent: u64,
    /// The most timestamps this endpoint requested per ACK.
    pub max: u64,
    /// The smallest packet number still outstanding, or `None` when no packet is.
    pub first_outstanding: Option<u64>,
}

/// The walk of an ACK's receive timestamps, which yields `(packet number, timestamp in µs)` pairs
/// as mvfst maps them (`parseAckReceiveTimestamps` in `AckHandlers.cpp`), and reads every delta.
///
/// Each delta is scaled by the exponent first (mvfst's `convertEncodedDurationToMicroseconds`);
/// one that overflows 64 bits or exceeds 2^63 - 1 once scaled is an error.
///
/// A legacy section maps nothing when it has no ranges, when its first range has no deltas, when
/// no packet is outstanding, or when Largest Acknowledged is below the first outstanding packet.
/// Otherwise the walk starts at Largest Acknowledged, not at the Latest Received Packet Number.
/// Each range drops the packet number by its Gap, each delta names the packet number and steps it
/// down by one, and each range ends with one more step. The first timestamp is the first delta,
/// and each later one is the previous less its delta. The walk stops, without an error, at a
/// packet below the first outstanding one, once it has yielded `max` pairs, at a step or Gap that
/// would take the packet number below 0, or at a delta above the previous timestamp.
///
/// A draft-02 section skips each range without deltas whole, unchecked. Its counts summed over the
/// other ranges must not exceed `max`. Each range starts at Largest Acknowledged less its Delta
/// Largest Acknowledged, which must not exceed Largest Acknowledged, and steps down by one per
/// delta, with no step between ranges. A range must not hold more deltas than there are packets
/// from its start down to packet 0. The first timestamp is the first delta, and each later one,
/// across ranges, is the previous less its delta, which must not exceed it. A packet below the
/// first outstanding one is skipped and the walk goes on.
///
/// Each error is a FRAME_ENCODING_ERROR that names the frame's type, and ends the walk. The walk
/// departs from mvfst once: it yields a pair for each timestamp, where mvfst keeps one per packet
/// number, so draft-02 ranges that overlap yield more pairs than mvfst counts.
#[derive(Clone, Debug)]
pub struct TimestampWalk<'a> {
    /// The section's bytes still to read.
    bytes: &'a [u8],
    ty: VarInt,
    layout: TimestampLayout,
    largest: u64,
    /// The shift that scales each delta, 0 when the exponent scales nothing.
    shift: u32,
    /// The largest delta that scales to at most 2^63 - 1.
    limit: u64,
    max: u64,
    /// The first outstanding packet, or `u64::MAX`, which no packet number reaches, when no packet
    /// is outstanding.
    first: u64,
    /// Whether the walk maps, rather than only checking what mvfst checks while decoding.
    map: bool,
    /// How many more pairs a legacy walk may yield, 0 once it stops mapping.
    left: u64,
    ranges_left: u64,
    deltas_left: u64,
    pn: u64,
    /// The previous timestamp, once `started`.
    ts: u64,
    started: bool,
    /// The deltas of the draft-02 ranges read so far.
    total: u64,
}

impl<'a> TimestampWalk<'a> {
    /// Returns the walk of `ack`'s timestamps under `rules`, which maps them when `map` holds and
    /// otherwise only runs the checks mvfst runs while decoding.
    #[inline]
    pub(super) fn new(ack: &AckFrame<'a>, rules: TimestampRules, map: bool) -> Self {
        let largest = ack.largest.into_inner();
        let (layout, mut bytes) = ack
            .timestamps()
            .map_or((TimestampLayout::Legacy, &[][..]), |s| (s.layout, s.bytes));
        if layout == TimestampLayout::Legacy {
            let _ = (read_varint(&mut bytes), read_varint(&mut bytes));
        }
        let ranges_left = read_varint(&mut bytes).unwrap_or(0);
        // mvfst narrows the exponent to 8 bits, and 0, or 64 and above, scales nothing.
        let shift = match rules.exponent as u8 {
            shift @ 1..64 => u32::from(shift),
            _ => 0,
        };
        let first = rules.first_outstanding.unwrap_or(u64::MAX);
        let mapping = map && layout == TimestampLayout::Legacy && largest >= first;
        let mut walk = Self {
            bytes,
            ty: ack.frame_type(),
            layout,
            largest,
            shift,
            limit: if shift == 0 {
                u64::MAX
            } else {
                i64::MAX as u64 >> shift
            },
            max: rules.max,
            first,
            map,
            left: if mapping { rules.max } else { 0 },
            ranges_left,
            deltas_left: 0,
            pn: largest,
            ts: 0,
            started: false,
            total: 0,
        };
        if layout == TimestampLayout::Legacy && walk.ranges_left > 0 {
            // The first range takes no step before its Gap, and without deltas maps nothing.
            walk.ranges_left -= 1;
            match (read_varint(&mut walk.bytes), read_varint(&mut walk.bytes)) {
                (Some(gap), Some(count)) => {
                    match largest.checked_sub(gap) {
                        Some(pn) if count > 0 => walk.pn = pn,
                        _ => walk.left = 0,
                    }
                    walk.deltas_left = count;
                }
                _ => walk.end(),
            }
        }
        walk
    }

    /// Ends the walk with a FRAME_ENCODING_ERROR.
    #[cold]
    fn fail(&mut self, reason: &'static str) -> FrameError {
        self.end();
        FrameError::encoding(self.ty, reason)
    }

    fn end(&mut self) {
        self.ranges_left = 0;
        self.deltas_left = 0;
    }

    /// Reads the next delta and scales it, as mvfst's `convertEncodedDurationToMicroseconds`
    /// does. Decoding read every field, so a failed read just ends the walk.
    #[inline]
    fn delta(&mut self) -> Option<Result<u64, FrameError>> {
        let Some(raw) = read_varint(&mut self.bytes) else {
            self.end();
            return None;
        };
        if raw > self.limit {
            return Some(Err(self.fail("receive timestamp delta too large to scale")));
        }
        Some(Ok(raw << self.shift))
    }

    /// Reads the next range's header, or ends the walk when there is none. Returns false at the
    /// end of the walk.
    #[inline]
    fn start_range(&mut self) -> Result<bool, FrameError> {
        if self.ranges_left == 0 {
            return Ok(false);
        }
        self.ranges_left -= 1;
        let (Some(offset), Some(count)) =
            (read_varint(&mut self.bytes), read_varint(&mut self.bytes))
        else {
            self.end();
            return Ok(false);
        };
        match self.layout {
            TimestampLayout::Legacy if self.left > 0 => {
                // The step that ends the previous range, then the Gap.
                match self.pn.checked_sub(1).and_then(|pn| pn.checked_sub(offset)) {
                    Some(pn) => self.pn = pn,
                    None => self.left = 0,
                }
            }
            TimestampLayout::Legacy => {}
            TimestampLayout::Draft02 => {
                if count == 0 {
                    return Ok(true);
                }
                // `total` never exceeds `max`, so this checks the sum without overflow.
                if count > self.max - self.total {
                    return Err(self.fail("more receive timestamps than requested"));
                }
                self.total += count;
                if self.map {
                    let Some(pn) = self.largest.checked_sub(offset) else {
                        return Err(self.fail("timestamp range above Largest Acknowledged"));
                    };
                    // Largest Acknowledged is a varint, so `pn + 1` does not overflow.
                    if count > pn + 1 {
                        return Err(self.fail("receive timestamp range passes packet 0"));
                    }
                    self.pn = pn;
                }
            }
        }
        self.deltas_left = count;
        Ok(true)
    }

    /// Walks on from where the walk stands, folding each item into `acc` with `f`, until `f`
    /// breaks or the walk ends. Every way of consuming the walk comes through here, and a whole
    /// walk runs as one loop per layout.
    #[inline]
    fn run<Acc, B>(
        &mut self,
        acc: Acc,
        f: impl FnMut(Acc, Result<(u64, u64), FrameError>) -> ControlFlow<B, Acc>,
    ) -> ControlFlow<B, Acc> {
        match self.layout {
            TimestampLayout::Legacy => self.run_legacy(acc, f),
            TimestampLayout::Draft02 => self.run_draft02(acc, f),
        }
    }

    #[inline]
    fn run_legacy<Acc, B>(
        &mut self,
        mut acc: Acc,
        mut f: impl FnMut(Acc, Result<(u64, u64), FrameError>) -> ControlFlow<B, Acc>,
    ) -> ControlFlow<B, Acc> {
        // The walk's first delta maps to the first timestamp or ends the mapping, so the loop
        // below always has a previous timestamp while it maps.
        if !self.started && self.left > 0 && self.deltas_left > 0 {
            self.deltas_left -= 1;
            let delta = match self.delta() {
                None => return ControlFlow::Continue(acc),
                Some(Ok(delta)) => delta,
                Some(Err(e)) => return f(acc, Err(e)),
            };
            if let Some(pair) = self.map_legacy(delta) {
                acc = f(acc, Ok(pair))?;
            }
        }
        loop {
            while self.left > 0 && self.deltas_left > 0 {
                self.deltas_left -= 1;
                let delta = match self.delta() {
                    None => return ControlFlow::Continue(acc),
                    Some(Ok(delta)) => delta,
                    Some(Err(e)) => return f(acc, Err(e)),
                };
                let Some(ts) = self.ts.checked_sub(delta) else {
                    self.left = 0;
                    continue;
                };
                if let Some(pair) = self.map_legacy(ts) {
                    acc = f(acc, Ok(pair))?;
                }
            }
            // Once the walk stops mapping, the rest of the deltas are only checked.
            while self.deltas_left > 0 {
                self.deltas_left -= 1;
                match self.delta() {
                    None => return ControlFlow::Continue(acc),
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return f(acc, Err(e)),
                }
            }
            match self.start_range() {
                Ok(true) => {}
                Ok(false) => return ControlFlow::Continue(acc),
                Err(e) => return f(acc, Err(e)),
            }
        }
    }

    /// Takes the timestamp `ts` for the packet number a legacy walk stands at and returns the
    /// pair, or stops mapping at a packet below the first outstanding one. Mapping also stops
    /// after packet 0.
    #[inline]
    fn map_legacy(&mut self, ts: u64) -> Option<(u64, u64)> {
        if self.pn < self.first {
            self.left = 0;
            return None;
        }
        let pair = (self.pn, ts);
        self.ts = ts;
        self.started = true;
        self.left -= 1;
        match self.pn.checked_sub(1) {
            Some(pn) => self.pn = pn,
            None => self.left = 0,
        }
        Some(pair)
    }

    /// Takes the timestamp `ts` for the packet number a draft-02 walk stands at, and returns the
    /// pair, unless the packet is below the first outstanding one.
    #[inline]
    fn map_draft02(&mut self, ts: u64) -> Option<(u64, u64)> {
        let pn = self.pn;
        self.ts = ts;
        self.pn = pn.saturating_sub(1);
        (pn >= self.first).then_some((pn, ts))
    }

    #[inline]
    fn run_draft02<Acc, B>(
        &mut self,
        mut acc: Acc,
        mut f: impl FnMut(Acc, Result<(u64, u64), FrameError>) -> ControlFlow<B, Acc>,
    ) -> ControlFlow<B, Acc> {
        loop {
            // The walk's first delta is its first timestamp, so the loop below always has a
            // previous timestamp while it maps.
            if self.map && !self.started && self.deltas_left > 0 {
                self.deltas_left -= 1;
                let delta = match self.delta() {
                    None => return ControlFlow::Continue(acc),
                    Some(Ok(delta)) => delta,
                    Some(Err(e)) => return f(acc, Err(e)),
                };
                self.started = true;
                if let Some(pair) = self.map_draft02(delta) {
                    acc = f(acc, Ok(pair))?;
                }
            }
            while self.deltas_left > 0 {
                self.deltas_left -= 1;
                let delta = match self.delta() {
                    None => return ControlFlow::Continue(acc),
                    Some(Ok(delta)) => delta,
                    Some(Err(e)) => return f(acc, Err(e)),
                };
                if !self.map {
                    continue;
                }
                let Some(ts) = self.ts.checked_sub(delta) else {
                    let e = self.fail("receive timestamp delta above the previous one");
                    return f(acc, Err(e));
                };
                if let Some(pair) = self.map_draft02(ts) {
                    acc = f(acc, Ok(pair))?;
                }
            }
            match self.start_range() {
                Ok(true) => {}
                Ok(false) => return ControlFlow::Continue(acc),
                Err(e) => return f(acc, Err(e)),
            }
        }
    }
}

impl Iterator for TimestampWalk<'_> {
    type Item = Result<(u64, u64), FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.run((), |(), item| ControlFlow::Break(item)) {
            ControlFlow::Break(item) => Some(item),
            ControlFlow::Continue(()) => None,
        }
    }

    #[inline]
    fn fold<Acc, G>(mut self, init: Acc, mut g: G) -> Acc
    where
        G: FnMut(Acc, Self::Item) -> Acc,
    {
        let folded = self.run(init, |acc, item| {
            ControlFlow::<Infallible, Acc>::Continue(g(acc, item))
        });
        match folded {
            ControlFlow::Continue(acc) => acc,
            ControlFlow::Break(never) => match never {},
        }
    }
}

/// Reads a variable-length integer off the front of `bytes`.
#[inline]
fn read_varint(bytes: &mut &[u8]) -> Option<u64> {
    let (&first, rest) = bytes.split_first()?;
    if first < 0x40 {
        *bytes = rest;
        return Some(u64::from(first));
    }
    let (value, len) = VarInt::decode(bytes).ok()?;
    *bytes = bytes.get(len..)?;
    Some(value.into_inner())
}
