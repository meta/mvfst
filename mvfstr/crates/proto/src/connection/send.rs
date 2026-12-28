/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The transmit attempt.
//!
//! Each datagram starts with the first candidate the admission table lets start, scanning the
//! spaces in order and the sources in their fixed order. A start is charged the packet its
//! candidate needs, so the credit that admits it holds it. Its slot is taken from the sink
//! before any packet number, then a packet is built for the start's space and for each later
//! space with a candidate that may join, coalesced in one datagram (RFC 9000), in the room the
//! start's packet leaves. Only a sealed datagram commits anything: packet numbers, sent-packet
//! records, ACK and CLOSE state, the path's amplification credit. When a datagram ends up empty,
//! its slot goes back and its start's source is skipped for the rest of the attempt; the
//! attempt then ends `Inconsistent` if it did not send any datagram.
//!
//! In the application-data packets of the current path, a source that a scan finds without a
//! candidate is not polled again in the attempt while each datagram sent holds only frames of the
//! Ack, Control, Scheduled and Probe sources and leaves the connection open (a commit at the
//! confidentiality limit closes it). Such a datagram makes frames due only for Control, when a
//! STREAM write uses up a credit, and Control and Scheduled are always polled; sealing an ACK or a
//! probe only leaves the Ack or Probe source with less to send.
//!
//! The datagram after a full one that Scheduled started skips the scan while the sources found
//! empty stay so, the connection does not have an alternate path, and Control has neither
//! DATA_BLOCKED nor a stream's frame to send. A source ahead of Scheduled cannot start it then, so
//! Scheduled's current candidate does if the admission table lets it; otherwise a full scan runs.
//! Debug builds check that a full scan finds the same start.
//!
//! The datagram is bounded by the path's anti-amplification credit before validation, so every byte
//! sent is charged. A client pads every datagram carrying an Initial packet, and a server every
//! datagram carrying an ack-eliciting one, or, with the setting to pad ACK-only Initials, every one
//! while it is open, to the send size within the slot and the credit, and to at least 1,200 bytes
//! as RFC 9000 requires, with PADDING in the datagram's last packet; earlier packets leave room for
//! the later ones. An open server's datagram is the exception: an Initial or Handshake packet with
//! CRYPTO data to send leaves no room, and a packet of a later space joins only if the packets
//! ahead of it took all the CRYPTO data of the earlier spaces, since a client cannot open such a
//! packet until it has processed that data, and may drop it (RFC 9001).
//!
//! A server configured to hold at its write keys builds nothing from their install until the
//! application releases it, unless it closes first.
//!
//! As mvfst does, a server configured to send SCONE packets (draft-ietf-scone-protocol) to a client
//! that sent scone_supported puts one ahead of the 1-RTT packet that starts a datagram on the
//! current path while the connection is open: at the first chance, then once the interval has
//! passed since the last one, and at the first chance again after the client moves. It goes only
//! into a datagram with room for both, counts in the size of the packet behind it, and is timed
//! and counted only once that packet is sealed.

use std::fmt::Write as _;
use std::time::Duration;
use std::time::Instant;

use mvfstr_crypto::SealJob;
use mvfstr_crypto::Sealer;
use mvfstr_crypto::SlotId;
use mvfstr_crypto::TAG_LEN;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::HeaderSpec;
use mvfstr_wire::PacketLayout;
use mvfstr_wire::PacketWriter;
use mvfstr_wire::SCONE_NO_ADVICE;
use mvfstr_wire::Side;
use mvfstr_wire::VarInt;
use mvfstr_wire::encode_scone;
use mvfstr_wire::packet_number_len;
use mvfstr_wire::scone_len;

use super::Connection;
use super::MIN_DATAGRAM;
use super::State;
use super::ThrottleBucket;
use super::add;
use super::bump;
use crate::ClockEpoch;
use crate::PathId;
use crate::Prioritizer;
use crate::Release;
use crate::SegmentSink;
use crate::Stop;
use crate::TxClass;
use crate::TxExplain;
use crate::TxLimits;
use crate::TxMeta;
use crate::TxOutcome;
use crate::TxSeqRange;
use crate::cc::SentEvent;
use crate::pacer::BYTE;
use crate::recovery::SentFlags;
use crate::recovery::SentFrame;
use crate::recovery::Space;
use crate::recovery::received::AckTrigger;
use crate::sources::Candidate;
use crate::sources::PacketCx;
use crate::sources::SendCx;
use crate::sources::SourceId;
use crate::streams::guard::List;
use crate::tap::Sent;
use crate::tap::SentDetail;
use crate::tap::TapBuf;
use crate::tap::mask;
use crate::tap::reason;
use crate::transmit::admission::Blocked;
use crate::transmit::admission::Bucket;
use crate::transmit::admission::Class;
use crate::transmit::admission::Gate;
use crate::transmit::admission::Hold;
use crate::transmit::admission::Start;
use crate::transmit::admission::may_join;
use crate::transmit::admission::may_start;

/// The alternate path, which carries only Path frames.
const ALT_PATH: PathId = PathId(1);

/// A throttle bucket as the send path keeps it: its level may fall below 0 by what was sent
/// after it last was above.
#[derive(Clone, Copy, Debug)]
pub(super) struct Throttle {
    /// The bytes per second the level rises by.
    rate: u64,
    /// The highest level, in billionths of a byte.
    burst: i128,
    /// The level at `at`, in billionths of a byte.
    level: i128,
    at: Instant,
}

impl Throttle {
    pub(super) fn new(bucket: ThrottleBucket) -> Self {
        Self {
            rate: bucket.rate,
            burst: i128::from(bucket.burst) * BYTE,
            level: i128::from(bucket.tokens) * BYTE,
            at: bucket.at,
        }
    }

    /// Returns the bytes per second the level rises by.
    pub(super) fn rate(&self) -> u64 {
        self.rate
    }

    /// Returns the level at `now`: refilled since it was last set, up to the burst.
    fn level_at(&self, now: Instant) -> i128 {
        let elapsed = now.saturating_duration_since(self.at).as_nanos();
        let refill = u128::from(self.rate).saturating_mul(elapsed);
        let refill = i128::try_from(refill).unwrap_or(i128::MAX);
        self.level.saturating_add(refill).min(self.burst)
    }

    /// Returns the bytes that may be sent from a level of `level` while data may start: the level
    /// rounded up to a byte, as data starts while the level is above 0.
    fn allowance(level: i128) -> u64 {
        if level <= 0 {
            return 0;
        }
        u64::try_from((level + BYTE - 1) / BYTE).unwrap_or(u64::MAX)
    }

    /// Returns whether data may start at a level of `level` at `now`, and if not, when the level
    /// rises above 0: never with a rate or a burst of 0.
    fn gate(&self, now: Instant, level: i128) -> Bucket {
        if level > 0 {
            return Bucket::Open;
        }
        if self.rate == 0 || self.burst <= 0 {
            return Bucket::Empty(None);
        }
        let short = u128::try_from(-level).unwrap_or(0);
        let nanos = short / u128::from(self.rate) + 1;
        let wait = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        Bucket::Empty(now.checked_add(wait))
    }

    /// Holds data starts in `joins` while the level, `level` at `now`, is at or below 0: an empty
    /// bucket holds them ahead of the pacer.
    // Out of line, so that an attempt without a bucket keeps its limits in place and only this
    // call rewrites them.
    #[inline(never)]
    fn hold_starts(&self, joins: &mut JoinLimits, now: Instant, level: i128) {
        (joins.pacing, joins.hold) = self.gate(now, level).hold(joins.pacing, now);
    }
}

/// When a datagram is built, and when its run leaves.
#[derive(Clone, Copy, Debug)]
struct Times {
    now: Instant,
    release: Instant,
}

/// The candidate that starts a datagram; it fixes the datagram's path and first packet's space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StartCand {
    path: PathId,
    /// The peer connection ID that every packet of the datagram carries, since RFC 9000 does not
    /// let packets with different connection IDs share a datagram.
    dcid: ConnectionId,
    source: SourceId,
    space: Space,
    cand: Candidate,
}

/// What a scan for a start candidate found.
#[derive(Debug)]
struct Scan {
    start: Option<StartCand>,
    blocked: Blocked,
    /// Whether a candidate of a paced class may start, when the scan looked for one.
    paced: bool,
    /// The sources found empty in application-data packets on the current path: those of its
    /// limits, and those it found without a candidate there.
    empty: SourceSet,
}

/// One packet built into the datagram.
#[derive(Clone, Copy, Debug)]
struct Built {
    space: Space,
    pn: u64,
    offset: usize,
    layout: PacketLayout,
    packet: PacketCx,
    ack_eliciting: bool,
    padded: bool,
    probe: bool,
    /// The length of the SCONE packet ahead of it in the datagram, or 0.
    prefix: u16,
}

/// The open GSO run: one release, and one pacer debit when it ends.
#[derive(Clone, Copy, Debug)]
struct Run {
    path: PathId,
    first_tx: u64,
    segments: u16,
    segment_size: u16,
    class: TxClass,
    /// When its datagrams leave.
    release: Instant,
    /// Whether it took its release from the pacer's clock, so that it holds at most a burst
    /// and the pacing gate stays open while it does.
    paced: bool,
    /// The datagrams the attempt had room for when it opened.
    room: u16,
    /// The bytes of its paced datagrams.
    paced_bytes: u64,
    /// The bytes of its unpaced ack-eliciting datagrams, such as probes, which a burst program
    /// charges without moving the pacer's clock, and how many there are.
    charged_bytes: u64,
    charged: u16,
}

impl Run {
    /// Adds a datagram of `len` bytes, which takes pacing tokens if `paced`, and else is charged
    /// to a burst program if `charged`.
    fn add(&mut self, len: u16, paced: bool, charged: bool) {
        if self.segments == 0 {
            self.segment_size = len;
        }
        self.segments += 1;
        // An unpaced datagram does not take tokens, in a paced run too.
        if paced {
            self.paced_bytes += u64::from(len);
        } else if charged {
            self.charged_bytes += u64::from(len);
            self.charged += 1;
        }
    }

    /// Returns whether it is a paced run of `burst` datagrams, or of all the attempt had room for.
    fn is_full(&self, burst: u16) -> bool {
        self.paced && self.segments >= burst.min(self.room)
    }
}

/// A set of sources, kept for one attempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SourceSet(u8);

const _: () = assert!(SourceId::ORDER.len() <= 8, "a source set is a byte");

impl SourceSet {
    fn contains(self, id: SourceId) -> bool {
        self.0 & (1 << id.index()) != 0
    }

    fn insert(&mut self, id: SourceId) {
        self.0 |= 1 << id.index();
    }

    fn union(self, other: SourceSet) -> SourceSet {
        SourceSet(self.0 | other.0)
    }

    fn any(self) -> bool {
        self.0 != 0
    }
}

/// Returns whether an attempt skips source `id` once a scan finds it empty, as the module docs
/// describe: every source but Control and Scheduled.
fn may_stay_empty(id: SourceId) -> bool {
    !matches!(id, SourceId::Control | SourceId::Scheduled)
}

/// What limits the candidates of a datagram besides the admission table: the sources skipped in
/// this attempt because their start did not fit, the sources found empty in application-data
/// packets on the current path, whether the egress grant has room for the datagram, and the hold
/// on data starts, by the throttle bucket or the pacer.
#[derive(Clone, Copy, Debug)]
struct JoinLimits {
    skipped: SourceSet,
    empty: SourceSet,
    grant: bool,
    /// When data may start again, if it is held now, as [`Gate::pacing`] describes.
    pacing: Option<Instant>,
    /// What holds data until `pacing`: the pacer, or the throttle bucket.
    hold: Hold,
}

/// What building one datagram did.
#[derive(Clone, Copy, Debug)]
enum Outcome {
    /// The datagram stayed empty, and the connection did not change.
    Empty,
    /// The sealer failed; the CRYPTO bytes written went back to their buffers as lost.
    Unsealed,
    /// The datagram was sealed and committed; `paced` if the connection is configured to pace
    /// and the datagram carries a paced packet but not a probe; `streams_only` if it is one
    /// application-data packet on the current path that only the Ack, Control, Scheduled and Probe
    /// sources wrote into; and `ack_eliciting` if it carries an
    /// ack-eliciting packet.
    Sent {
        len: u16,
        paced: bool,
        streams_only: bool,
        ack_eliciting: bool,
    },
}

impl<P: Prioritizer> Connection<P> {
    /// Makes one transmit attempt, as the module docs describe.
    pub(super) fn transmit<S: SegmentSink, Z: Sealer>(
        &mut self,
        lim: &TxLimits,
        sink: &mut S,
        sealer: &mut Z,
        tap: Option<&mut TapBuf>,
    ) -> TxOutcome {
        if self.write_keys_held() {
            return TxOutcome {
                datagrams: 0,
                bytes: 0,
                stop: Stop::Idle,
                pacing_at: None,
                ahead: None,
                due: false,
                cwnd_blocked: false,
                tracked_packets: 0,
                tracked_bytes: 0,
            };
        }
        // A connection configured without pacing never paces, so its attempts run an instance whose
        // pacing checks fold away at compile time.
        if self.config.pacing() {
            self.attempt::<true, S, Z>(lim, sink, sealer, tap)
        } else {
            self.attempt::<false, S, Z>(lim, sink, sealer, tap)
        }
    }

    /// Makes the transmit attempt, with `PACES` true if the connection is configured to pace.
    fn attempt<const PACES: bool, S: SegmentSink, Z: Sealer>(
        &mut self,
        lim: &TxLimits,
        sink: &mut S,
        sealer: &mut Z,
        tap: Option<&mut TapBuf>,
    ) -> TxOutcome {
        #[cfg(debug_assertions)]
        let before = self.digest();
        #[cfg(debug_assertions)]
        let mut unsealed = false;
        let mut out = TxOutcome {
            datagrams: 0,
            bytes: 0,
            stop: Stop::Idle,
            pacing_at: None,
            ahead: None,
            due: false,
            cwnd_blocked: false,
            tracked_packets: 0,
            tracked_bytes: 0,
        };
        let (mut tap, sends) = self.tap.for_attempt(tap);
        if let Some(buf) = tap.as_deref_mut() {
            self.tap_attempt_start(buf, lim.now);
        }
        let mut skipped = SourceSet::default();
        let mut empty = SourceSet::default();
        // The start of the datagram just sent, if the next one may skip the scan.
        let mut continues: Option<StartCand> = None;
        let mut run: Option<Run> = None;
        let seg_max = self.mtu.min(lim.max_datagram);
        let pacing = PACES && self.pacing_active();
        let horizon = self.horizon_within(lim);
        // With a horizon, every run carries its release in the backend's clock.
        let stamps = lim.epoch.filter(|_| !horizon.is_zero());
        // The bucket refills by the attempt's reading once; each sealed datagram then takes its
        // length from the level. Data starts as long as the attempt's bytes stay under the
        // allowance, and only past it does the level decide the hold.
        let throttle = self
            .throttle
            .as_deref()
            .map(|bucket| (*bucket, bucket.level_at(lim.now)));
        let allowance = throttle
            .as_ref()
            .map_or(u64::MAX, |&(_, level)| Throttle::allowance(level));
        let sent_before = self.stats.sent_packets;
        loop {
            // A paced run holds the pacer's current run limit: a send can change the rate (BBR3's
            // restart from idle) after the run opened, and a burst program's balance can run
            // out. Only a pacing attempt opens paced runs.
            if pacing
                && run
                    .as_ref()
                    .is_some_and(|open| open.is_full(self.pacer.run_limit()))
            {
                self.end_run(sink, &mut run, stamps, lim.now, &mut out);
            }
            let in_paced_run = pacing && run.as_ref().is_some_and(|open| open.paced);
            let mut joins = JoinLimits {
                skipped,
                empty,
                grant: u64::from(out.bytes) + u64::from(seg_max) <= u64::from(lim.max_bytes),
                // Only a connection configured to pace can become pacing-active during the
                // attempt (BBR3 once its initial window is out).
                pacing: if in_paced_run || !PACES {
                    None
                } else {
                    self.pacing_gate(lim.now, horizon)
                },
                hold: Hold::Pacing,
            };
            if u64::from(out.bytes) >= allowance
                && let Some((bucket, level)) = &throttle
            {
                bucket.hold_starts(&mut joins, lim.now, level - i128::from(out.bytes) * BYTE);
            }
            let predict = pacing && !in_paced_run;
            let continued = continues
                .take()
                .and_then(|from| self.continue_scan(lim.now, from, &joins, predict));
            let scan = match continued {
                Some(scan) => scan,
                None => {
                    let alt = self
                        .alt
                        .is_some()
                        .then(|| self.scan(lim.now, ALT_PATH, &joins, predict, None));
                    add(&mut self.counters.full_scans, u32::from(alt.is_some()));
                    match alt.filter(|alt| alt.start.is_some()) {
                        Some(alt) => alt,
                        None => {
                            bump(&mut self.counters.full_scans);
                            self.scan(lim.now, PathId(0), &joins, predict, None)
                        }
                    }
                }
            };
            empty = scan.empty;
            joins.empty = empty;
            let Some(start) = scan.start else {
                (out.stop, out.pacing_at) = self.classify(&scan.blocked);
                // The attempt's write check. Like mvfst's, it finds a due ACK or probe before it
                // looks at the window, whatever the credit.
                out.cwnd_blocked = self.recovery.bytes_in_flight() >= self.cc.cwnd()
                    && !scan.blocked.holds_ack_or_probe()
                    && self.state == State::Open;
                break;
            };
            if out.datagrams == lim.max_segments {
                out.stop = Stop::BatchFull;
                break;
            }
            let class = if start.cand.class.is_urgent() {
                TxClass::Urgent
            } else {
                TxClass::Data
            };
            // A run goes to one address. A paced run's scan skipped the pacing gate, so the next
            // run's start is looked for again.
            if let Some(&Run { path, paced, .. }) = run.as_ref()
                && path != start.path
            {
                self.end_run(sink, &mut run, stamps, lim.now, &mut out);
                if paced {
                    continue;
                }
            }
            // A paced datagram never joins an unpaced run.
            let paced = predict && scan.paced && !self.probing();
            if paced {
                self.end_run(sink, &mut run, stamps, lim.now, &mut out);
            }
            if run.is_none() {
                let room = lim.max_segments - out.datagrams;
                let release = if paced {
                    // Only an empty attempt opens a paced run without room for a full one.
                    if room < self.pacer.run_limit() && out.datagrams > 0 {
                        out.stop = Stop::BatchFull;
                        break;
                    }
                    self.pacer.next_release(lim.now)
                } else {
                    self.pacer.unpaced_release(lim.now)
                };
                run = Some(Run {
                    path: start.path,
                    first_tx: self.tx_seq,
                    segments: 0,
                    segment_size: 0,
                    class,
                    release,
                    paced,
                    room,
                    paced_bytes: 0,
                    charged_bytes: 0,
                    charged: 0,
                });
            }
            // The slot comes before any packet number is taken.
            let Some((slot, buf)) = sink.next_segment(seg_max, class) else {
                out.stop = Stop::Socket;
                break;
            };
            let times = Times {
                now: lim.now,
                release: run.as_ref().map_or(lim.now, |open| open.release),
            };
            match self.build::<PACES, Z>(
                times,
                start,
                &joins,
                slot,
                buf,
                sealer,
                tap.as_deref_mut(),
                sends,
            ) {
                Outcome::Empty => {
                    sink.end_segment(0);
                    skipped.insert(start.source);
                    self.stats.tx_inconsistent += 1;
                }
                Outcome::Unsealed => {
                    sink.end_segment(0);
                    #[cfg(debug_assertions)]
                    {
                        unsealed = true;
                    }
                    out.stop = Stop::Inconsistent;
                    break;
                }
                Outcome::Sent {
                    len,
                    paced,
                    streams_only,
                    ack_eliciting,
                } => {
                    sink.end_segment(len);
                    if let Some(open) = &mut run {
                        // A burst program charges every ack-eliciting datagram; only a connection
                        // configured to pace has one.
                        open.add(len, paced && pacing, PACES && ack_eliciting);
                    }
                    out.datagrams += 1;
                    out.bytes += u32::from(len);
                    // The sources found empty stay so after a datagram of Ack, Control, Scheduled
                    // and Probe frames alone, unless its commit closed the connection at the
                    // confidentiality limit, which gives Close a frame to send.
                    let keeps_empty = streams_only && self.state == State::Open;
                    if !keeps_empty {
                        empty = SourceSet::default();
                    }
                    continues = (keeps_empty
                        && len == seg_max
                        && start.source == SourceId::Scheduled
                        && self.alt.is_none()
                        && !self.control_due())
                    .then_some(start);
                    // A segment shorter than the slot ends its run (the sink's slot contract).
                    if len < seg_max {
                        self.end_run(sink, &mut run, stamps, lim.now, &mut out);
                    }
                }
            }
        }
        self.end_run(sink, &mut run, stamps, lim.now, &mut out);
        // Only an attempt that sent stores the bucket, so an empty one leaves it as it was.
        if out.datagrams > 0
            && let Some((_, level)) = throttle
            && let Some(bucket) = self.throttle.as_deref_mut()
        {
            bucket.level = level - i128::from(out.bytes) * BYTE;
            bucket.at = bucket.at.max(lim.now);
        }
        // `commit` counts the packets without an ack-eliciting frame, so that a sender of data
        // counts nothing per packet. A datagram's length is the sum of its packets' lengths.
        let untracked = std::mem::take(&mut self.tx_untracked_packets);
        out.tracked_packets = (self.stats.sent_packets - sent_before) as u32 - untracked;
        out.tracked_bytes = out.bytes - std::mem::take(&mut self.tx_untracked_bytes);
        if out.datagrams == 0 && skipped.any() {
            out.stop = Stop::Inconsistent;
        }
        let reason = self.is_app_limited(out.stop);
        if let Some(buf) = tap {
            self.tap_attempt_end(buf, lim.now, reason, out.bytes);
        }
        self.app_limited = reason;
        // Paced bytes that the backend still holds are pending transmissions, which keep the
        // connection from being marked application-limited, as in draft-ietf-ccwg-bbr-07.
        if self.recovery.takes_rate_samples()
            && self.limited_by_app()
            && !self.pacer.has_pending(lim.now)
        {
            self.recovery.mark_app_limited();
        }
        // Unless sealing failed, an attempt that did not send a datagram must not change the
        // state a later attempt reads.
        #[cfg(debug_assertions)]
        if out.datagrams == 0 && !unsealed {
            debug_assert_eq!(
                before,
                self.digest(),
                "an empty attempt changed the connection"
            );
        }
        out
    }

    /// Describes the next attempt: every candidate with its space, class and the admission
    /// table's verdict, the start the attempt would take, and the stop it would report once the
    /// remaining candidates may not start.
    pub(super) fn explain(&self, lim: &TxLimits) -> TxExplain {
        if self.write_keys_held() {
            return TxExplain {
                stop: Stop::Idle,
                pacing_at: None,
                detail: "held from the write keys until the application releases it\n".to_owned(),
            };
        }
        let mut detail = String::new();
        let paced_hold = self.pacing_gate(lim.now, self.horizon_within(lim));
        let (pacing, hold) =
            self.throttle
                .as_deref()
                .map_or((paced_hold, Hold::Pacing), |bucket| {
                    bucket
                        .gate(lim.now, bucket.level_at(lim.now))
                        .hold(paced_hold, lim.now)
                });
        let joins = JoinLimits {
            skipped: SourceSet::default(),
            empty: SourceSet::default(),
            grant: u64::from(self.mtu.min(lim.max_datagram)) <= u64::from(lim.max_bytes),
            pacing,
            hold,
        };
        let scan = self.scan(lim.now, PathId(0), &joins, false, Some(&mut detail));
        let (stop, pacing_at) = self.classify(&scan.blocked);
        if let Some(start) = scan.start {
            let _ = writeln!(
                detail,
                "starts with {:?} in {:?} as {:?}",
                start.source, start.space, start.cand.class
            );
        }
        TxExplain {
            stop,
            pacing_at,
            detail,
        }
    }

    /// Finds the first candidate that may start a datagram on `path` within `joins`, scanning every
    /// space and the sources in order, and records what blocked each candidate it scanned and the
    /// sources it found empty; with `detail` it scans them all. With `find_paced`, it scans on
    /// until a candidate of a paced class may start, and reports whether one may.
    fn scan(
        &self,
        now: Instant,
        path: PathId,
        joins: &JoinLimits,
        find_paced: bool,
        mut detail: Option<&mut String>,
    ) -> Scan {
        #[cfg(test)]
        full_scans::count();
        let mut blocked = Blocked::default();
        let mut start = None;
        let mut paced = false;
        let mut empty = joins.empty;
        let mut scratch = Vec::new();
        for space in Space::ALL {
            // A discarded space is skipped, as its keys are gone, and so is a space whose packets
            // on `path` would lack a peer connection ID.
            if self.spaces[space.index()].discarded {
                continue;
            }
            let Some(dcid) = self.header_dcid(space, path) else {
                continue;
            };
            let times = Times { now, release: now };
            let cx = self.send_cx(times, space, path, &mut scratch);
            let current = space == Space::Data && path == PathId(0);
            let masked = if current {
                joins.empty
            } else {
                SourceSet::default()
            };
            #[cfg(debug_assertions)]
            self.assert_empty(masked, &cx);
            let skip = joins.skipped.union(masked);
            for id in SourceId::ORDER {
                if skip.contains(id) || !self.source_active(id, space, path, &cx.packet) {
                    continue;
                }
                let Some(cand) = self.sources.candidate(id, &cx) else {
                    if current && may_stay_empty(id) {
                        empty.insert(id);
                    }
                    continue;
                };
                let gate = self.start_gate(&cx, dcid.len(), cand, joins);
                let verdict = joins.hold.name(may_start(cand.class, &gate));
                if let Some(detail) = detail.as_deref_mut() {
                    let _ = writeln!(detail, "{space:?} {id:?} {cand:?}: {verdict:?}");
                }
                match verdict {
                    Start::Yes => {
                        paced |= cand.class.is_paced();
                        start.get_or_insert(StartCand {
                            path,
                            dcid,
                            source: id,
                            space,
                            cand,
                        });
                        if detail.is_none() && (paced || !find_paced) {
                            return Scan {
                                start,
                                blocked,
                                paced,
                                empty,
                            };
                        }
                    }
                    Start::Never => {}
                    Start::Blocked(block) => blocked.note(cand.class, block),
                }
            }
        }
        Scan {
            start,
            blocked,
            paced,
            empty,
        }
    }

    /// Returns the scan for the datagram after the full one that `from` started, without scanning
    /// the sources, as the module docs describe: Scheduled's candidate if it may start within
    /// `joins`, and with `find_paced` only if its class is paced; `None` means a full scan.
    fn continue_scan(
        &self,
        now: Instant,
        from: StartCand,
        joins: &JoinLimits,
        find_paced: bool,
    ) -> Option<Scan> {
        let mut scratch = Vec::new();
        let times = Times { now, release: now };
        let cx = self.send_cx(times, from.space, from.path, &mut scratch);
        let cand = self.sources.candidate(SourceId::Scheduled, &cx)?;
        let paced = cand.class.is_paced();
        let gate = self.start_gate(&cx, from.dcid.len(), cand, joins);
        if may_start(cand.class, &gate) != Start::Yes || (find_paced && !paced) {
            return None;
        }
        let scan = Scan {
            start: Some(StartCand { cand, ..from }),
            blocked: Blocked::default(),
            paced,
            empty: joins.empty,
        };
        #[cfg(debug_assertions)]
        self.assert_continued(&scan, now, joins, find_paced);
        Some(scan)
    }

    /// Returns whether Control has DATA_BLOCKED or a stream's frame to send, which is what a
    /// STREAM write makes due when it uses up a credit.
    fn control_due(&self) -> bool {
        let streams = &self.sources.streams;
        streams.data_blocked.pending().is_some() || streams.streams.first(List::Control).is_some()
    }

    /// Returns an attempt's stop when it cannot start a datagram, and the earliest pacing release.
    fn classify(&self, blocked: &Blocked) -> (Stop, Option<Instant>) {
        let stop = match self.state {
            State::Open => blocked.stop().unwrap_or(Stop::Idle),
            State::Closing { .. } => blocked.stop().unwrap_or(Stop::Closed),
            State::Draining { .. } | State::Drained => Stop::Closed,
        };
        (stop, blocked.pacing_at())
    }

    /// Returns why an attempt that ended at `stop` leaves the window underused for want of data,
    /// as [`reason`] bits, or 0 when it does not: it ran out of candidates with a datagram of the
    /// window unused and did not have a producer to poll or DATAGRAM frames queued
    /// ([`reason::IDLE`]), or connection flow control stopped it, which RFC 9002 treats the same
    /// way ([`reason::CONN_FLOW_CONTROL`]).
    fn is_app_limited(&self, stop: Stop) -> u8 {
        match stop {
            Stop::Idle => {
                let left = self
                    .cc
                    .cwnd()
                    .saturating_sub(self.recovery.bytes_in_flight());
                let idle = !self.sources.streams.has_pull_ready()
                    && self.sources.streams.datagrams.is_empty()
                    && left >= u64::from(self.mtu);
                if idle { reason::IDLE } else { 0 }
            }
            Stop::ConnFlowControl => reason::CONN_FLOW_CONTROL,
            _ => 0,
        }
    }

    /// Returns whether the connection is application-limited at the end of an attempt, whatever
    /// its stop, by the rules of mvfst's BBR3: less than a datagram of stream bytes is staged,
    /// those connection flow control holds back included, and DATAGRAM frames queued; push
    /// senders are not waiting for `Writable` and producers are not pull-ready; lost stream and
    /// CRYPTO data are not waiting for retransmission; and the window has room, even less than a
    /// datagram.
    pub(super) fn limited_by_app(&self) -> bool {
        let backlog = self.sources.streams.backlog();
        let datagrams = self.sources.streams.datagrams.bytes() as u64;
        backlog.staged + datagrams < u64::from(self.mtu)
            && !backlog.push_blocked
            && !backlog.pull_ready
            && !backlog.lost
            && !self.sources.crypto.iter().any(|crypto| crypto.has_lost())
            && self.cc.cwnd() > self.recovery.bytes_in_flight()
    }

    /// Returns whether source `id` may write into a packet in `space` on `path` holding `packet`
    /// in the connection's state: the alternate path carries only Path frames, and only while
    /// open; while closing, only CLOSE starts a packet and an ACK joins only a packet holding the
    /// CLOSE (RFC 9000); a draining connection does not send. A 0-RTT packet does not carry ACK,
    /// CRYPTO or path frames (RFC 9000).
    fn source_active(&self, id: SourceId, space: Space, path: PathId, packet: &PacketCx) -> bool {
        if path != PathId(0) {
            return id == SourceId::Path && self.state == State::Open && self.alt.is_some();
        }
        if space == Space::Data && self.zero_rtt_write_keys().is_some() {
            return self.state == State::Open
                && matches!(
                    id,
                    SourceId::Control | SourceId::Probe | SourceId::Scheduled | SourceId::Ping
                );
        }
        match self.state {
            State::Open => true,
            State::Closing { .. } => id == SourceId::Close || (id == SourceId::Ack && packet.close),
            State::Draining { .. } | State::Drained => false,
        }
    }

    /// Returns the context of an empty packet in `space` on `path`.
    fn send_cx<'a>(
        &self,
        times: Times,
        space: Space,
        path: PathId,
        sent: &'a mut Vec<crate::recovery::SentFrame>,
    ) -> SendCx<'a> {
        SendCx {
            now: times.now,
            release: times.release,
            space,
            path,
            probes_due: self.recovery.probes_due(space),
            ack_delay_exponent: self.config.ack_policy().ack_delay_exponent,
            packet: PacketCx::default(),
            sent,
        }
    }

    /// Returns the gate `cand` must pass to start a datagram with the empty packet `cx`
    /// describes and a peer connection ID of `dcid_len` bytes: the datagram is charged 1,200
    /// bytes, the least a padded datagram takes, if `cand` forces padding, else the packet `cand`
    /// needs. That packet is sized only where the path's credit can refuse it: the credit of a
    /// validated path is unlimited, and the admission table refuses a class that never starts
    /// before it reads the size.
    fn start_gate(
        &self,
        cx: &SendCx<'_>,
        dcid_len: usize,
        cand: Candidate,
        joins: &JoinLimits,
    ) -> Gate {
        let gate = self.join_gate(cx.space, self.credit_of(cx.path), joins);
        let datagram_size = if full_size(self.side, cx.space, cand.class)
            || (cx.space == Space::Initial && self.pads_ack_only_initials())
        {
            u64::from(MIN_DATAGRAM)
        } else if gate.credit == u64::MAX || may_start(cand.class, &gate) == Start::Never {
            0
        } else {
            let min_len = self.sources.min_len(cand, cx);
            self.room_with_dcid(cx.space, dcid_len, min_len) as u64
        };
        Gate {
            datagram_size,
            ..gate
        }
    }

    /// Returns the gate a joiner in `space` must pass in a datagram that may hold `room` bytes
    /// within `joins`; the caller sets the size the joiner would force.
    fn join_gate(&self, space: Space, room: u64, joins: &JoinLimits) -> Gate {
        Gate {
            keys: self.can_seal(space),
            credit: room,
            datagram_size: 0,
            probes_due: self.recovery.probes_due(space),
            bytes_in_flight: self.recovery.bytes_in_flight(),
            cwnd: self.cc.cwnd(),
            pacing: joins.pacing,
            conn_credit: self.sources.streams.conn_send.available(),
            grant: joins.grant,
        }
    }

    /// Returns whether the pacer holds back and stamps datagrams: when configured, once the 1-RTT
    /// keys exist and the controller is ready to pace, from the path's first RTT sample. BBR3
    /// paces before that sample at its initial rate, as the draft does, unless configured to send
    /// its initial window unpaced; NewReno and CUBIC wait for it, since their rate would come from
    /// the initial RTT alone. The pacer's first release from a fresh clock still holds the whole
    /// initial window at that rate.
    pub(super) fn pacing_active(&self) -> bool {
        self.config.pacing()
            && self.has_keys(Space::Data)
            && (self.recovery.rtt().first_sample_time().is_some() || self.cc.paces_from_the_start())
            && self.cc.pacing_ready()
    }

    /// Returns the build horizon of an attempt within `lim`: H_conn, or zero without the backend's
    /// clock epoch, which a connection with a horizon needs (`poll_transmit` debug-asserts it).
    fn horizon_within(&self, lim: &TxLimits) -> Duration {
        if lim.epoch.is_some() {
            self.horizon
        } else {
            Duration::ZERO
        }
    }

    /// Returns when paced candidates may start again, if the pacer holds them back at `now`: the
    /// next release less `horizon`, since a run is built once its release is at most `horizon`
    /// away.
    fn pacing_gate(&self, now: Instant, horizon: Duration) -> Option<Instant> {
        if !self.pacing_active() {
            return None;
        }
        let release = self.pacer.next_release(now);
        (release > now + horizon).then(|| release - horizon)
    }

    /// Returns whether probes are due in any space, which the next datagram would carry.
    fn probing(&self) -> bool {
        Space::ALL
            .into_iter()
            .any(|space| self.recovery.probes_due(space) > 0)
    }

    /// Returns the token of a client's Initials: every Initial after a Retry carries the Retry's,
    /// as RFC 9000 requires.
    fn initial_token(&self) -> &[u8] {
        if let Some(retry) = &self.retry {
            return &retry.token;
        }
        #[cfg(test)]
        if let Some(token) = &self.test_token {
            return token;
        }
        &[]
    }

    /// Returns the room a packet in `space` needs for `payload` bytes of frames, at the largest
    /// packet number and Length field: header protection samples 16 bytes from 4 bytes past the
    /// packet number's start, and the AEAD tag follows the payload.
    pub(super) fn packet_room(&self, space: Space, path: PathId, payload: usize) -> usize {
        let dcid_len = self.dcid_of(path).map_or(0, |cid| cid.len());
        self.room_with_dcid(space, dcid_len, payload)
    }

    /// Returns the room as `packet_room` does, for a packet whose peer connection ID is `dcid_len`
    /// bytes long.
    fn room_with_dcid(&self, space: Space, dcid_len: usize, payload: usize) -> usize {
        // Type, version, both connection IDs with their lengths and a Length field of up to 4
        // bytes.
        let long = || 1 + 4 + 1 + dcid_len + 1 + self.local_cid.len() + 4;
        let pn_offset = match space {
            // An Initial packet's long header also holds the token with its length.
            Space::Initial => {
                let token = self.initial_token().len();
                let token_len = VarInt::from_u64(token as u64).map_or(8, VarInt::encoded_size);
                long() + token_len + token
            }
            Space::Handshake => long(),
            // A 0-RTT packet's long header is laid out as a Handshake packet's.
            Space::Data if self.zero_rtt_write_keys().is_some() => long(),
            Space::Data => 1 + dcid_len,
        };
        (pn_offset + 4 + TAG_LEN).saturating_add(payload.max(1))
    }

    /// Returns the length of the smallest packet the writer accepts in `space`.
    pub(super) fn min_packet_len(&self, space: Space) -> usize {
        self.packet_room(space, PathId(0), 1)
    }

    /// Plans the packets that join the datagram started by `start`, as the room each keeps: one
    /// for each later space with keys and a candidate that may join a datagram of `room` bytes,
    /// sized for the smallest such candidate. The start's packet keeps its room first, then each
    /// joiner's in order, so a packet does not take the room an earlier one needs.
    fn plan(
        &self,
        times: Times,
        start: StartCand,
        joins: &JoinLimits,
        room: u64,
    ) -> [Option<usize>; 3] {
        let mut plan = [None; 3];
        let dcid_len = start.dcid.len();
        // The room left after the start's packet and the joiners planned so far, computed when the
        // first later space with keys comes up, so the packet of a 1-RTT start is not sized.
        let mut remaining = None;
        let mut scratch = Vec::new();
        for space in Space::ALL.into_iter().filter(|&space| space > start.space) {
            if !self.can_seal(space) {
                continue;
            }
            let left =
                remaining.get_or_insert_with(|| room.saturating_sub(self.start_room(times, start)));
            let cx = self.send_cx(times, space, start.path, &mut scratch);
            let gate = self.join_gate(space, room, joins);
            let probe = cx.probes_due > 0;
            let smallest = SourceId::ORDER
                .into_iter()
                .filter(|&id| {
                    !joins.skipped.contains(id)
                        && self.source_active(id, space, start.path, &cx.packet)
                })
                .filter_map(|id| self.sources.candidate(id, &cx))
                .filter(|cand| may_join(cand.class, &gate, probe))
                .map(|cand| self.room_with_dcid(space, dcid_len, self.sources.min_len(cand, &cx)))
                .min();
            if let Some(need) = smallest
                && need as u64 <= *left
            {
                plan[space.index()] = Some(need);
                *left -= need as u64;
            }
        }
        plan
    }

    /// Returns the room the packet of `start` needs, sized at the attempt's reading as the scan
    /// sizes candidates.
    fn start_room(&self, times: Times, start: StartCand) -> u64 {
        let mut sent = Vec::new();
        let at_scan = Times {
            release: times.now,
            ..times
        };
        let cx = self.send_cx(at_scan, start.space, start.path, &mut sent);
        let min_len = self.sources.min_len(start.cand, &cx);
        self.room_with_dcid(start.space, start.dcid.len(), min_len) as u64
    }

    /// Returns whether the connection pads a datagram carrying an ACK-only Initial packet as it
    /// pads one with an ack-eliciting Initial: an open server configured to.
    fn pads_ack_only_initials(&self) -> bool {
        #[cfg(test)]
        padding_reads::count();
        self.side == Side::Server
            && self.config.pad_ack_only_initials()
            && self.state == State::Open
    }

    /// Returns whether `space` has CRYPTO data to send that goes ahead of every packet of a later
    /// space: an open server's Initial or Handshake data.
    fn crypto_goes_first(&self, space: Space) -> bool {
        space != Space::Data
            && self.side == Side::Server
            && self.state == State::Open
            && self.sources.crypto[space.index()].has_data()
    }

    /// Builds one datagram into `buf` and commits it once sealed, with `PACES` as in `attempt`,
    /// writing its records into `tap` and, with `sends`, its packets' records.
    #[expect(
        clippy::too_many_arguments,
        reason = "one call site, all inputs of the datagram"
    )]
    fn build<const PACES: bool, Z: Sealer>(
        &mut self,
        times: Times,
        start: StartCand,
        joins: &JoinLimits,
        slot: SlotId,
        buf: &mut [u8],
        sealer: &mut Z,
        tap: Option<&mut TapBuf>,
        sends: bool,
    ) -> Outcome {
        let room = usize::try_from(self.credit_of(start.path))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let buf = &mut buf[..room];
        let mut plan = self.plan(times, start, joins, room as u64);
        // An application-data start's packet is the only one in its datagram; on the current path,
        // it skips the sources found empty there.
        let masked = if start.space == Space::Data && start.path == PathId(0) {
            joins.empty
        } else {
            SourceSet::default()
        };
        let skip = joins.skipped.union(masked);
        let mut built: [Option<Built>; 3] = [None; 3];
        let mut prefix = 0;
        // `armed` goes first, so that a connection that does not send SCONE packets pays one
        // branch per datagram.
        if self.scone.armed
            && start.space == Space::Data
            && start.path == PathId(0)
            && self.state == State::Open
            && self.scone.last_sent.is_none_or(|last| {
                self.config
                    .scone_send_interval()
                    .is_some_and(|interval| times.now.saturating_duration_since(last) >= interval)
            })
        {
            prefix = self.write_scone(times, start, buf);
        }
        let mut pos = prefix;
        let mut carries_initial = false;
        let mut eliciting_initial = false;
        // A server that pads its ACK-only Initials pads Initials as a client does. Only a datagram
        // that starts with an Initial packet carries one: joiners come from later spaces.
        let pad_side = if start.space == Space::Initial && self.pads_ack_only_initials() {
            Side::Client
        } else {
            self.side
        };
        for space in Space::ALL {
            if space != start.space && plan[space.index()].is_none() {
                continue;
            }
            let crypto_first = self.crypto_goes_first(space);
            let reserve: usize = if crypto_first {
                0
            } else {
                plan[space.index() + 1..].iter().flatten().sum()
            };
            let end = room.saturating_sub(reserve);
            if end <= pos {
                continue;
            }
            let sent = self.recovery.space(space);
            let pn = sent.next_pn();
            let pn_len = packet_number_len(pn, sent.largest_acked());
            let header = self.header_spec(space, start.dcid);
            let gate = self.join_gate(space, room as u64, joins);
            let admit = move |class: Class| {
                let forces = full_size(pad_side, space, class);
                let gate = Gate {
                    datagram_size: if forces { u64::from(MIN_DATAGRAM) } else { 0 },
                    ..gate
                };
                may_join(class, &gate, gate.probes_due > 0)
            };
            let Ok(mut w) = PacketWriter::new(&mut buf[pos..end], header, pn, pn_len, TAG_LEN)
            else {
                continue;
            };
            let probe = gate.probes_due > 0;
            let started = (space == start.space).then_some(start.cand);
            let mut sent = std::mem::take(&mut self.sent_frames[space.index()]);
            sent.clear();
            let mut cx = SendCx {
                now: times.now,
                release: times.release,
                space,
                path: start.path,
                probes_due: gate.probes_due,
                ack_delay_exponent: self.config.ack_policy().ack_delay_exponent,
                packet: PacketCx::default(),
                sent: &mut sent,
            };
            #[cfg(debug_assertions)]
            self.assert_empty(masked, &cx);
            for id in SourceId::FILL_ORDER {
                if !skip.contains(id) && self.source_active(id, space, start.path, &cx.packet) {
                    self.sources.fill(id, &mut w, &mut cx, admit, started);
                    if w.remaining() == 0 {
                        break;
                    }
                }
            }
            let packet = cx.packet;
            self.sent_frames[space.index()] = sent;
            // The packet leaves its reserve and the room it did not use.
            let left = room - end + w.remaining();
            keep_joiners(&mut plan, space, left, |space| {
                self.crypto_goes_first(space)
            });
            let last = plan[space.index() + 1..].iter().all(Option::is_none);
            let initial_here = space == Space::Initial;
            let needs_full = match pad_side {
                Side::Client => carries_initial || initial_here,
                Side::Server => eliciting_initial || (initial_here && w.is_ack_eliciting()),
            };
            // RFC 9000 requires these datagrams to be at least 1,200 bytes. They are filled as
            // mvfst fills them: up to the send size, within the slot and the path's credit. As in
            // mvfst, padding that the RFC does not require does not by itself put a packet in
            // flight.
            let mut padded = false;
            if last && needs_full && (pos > 0 || !w.is_empty()) {
                let required = self.side == Side::Client
                    || eliciting_initial
                    || (initial_here && w.is_ack_eliciting());
                padded = fill_datagram(&mut w, room, pos) && required;
            }
            // A datagram with Path frames is filled too, but only if the credit allows 1,200 bytes.
            if last && packet.path && !padded && end >= usize::from(MIN_DATAGRAM) {
                padded = fill_datagram(&mut w, room, pos);
            }
            if w.is_empty() {
                continue;
            }
            let ack_eliciting = w.is_ack_eliciting();
            let layout = w.finish();
            carries_initial |= initial_here;
            eliciting_initial |= initial_here && ack_eliciting;
            built[space.index()] = Some(Built {
                space,
                pn,
                offset: pos,
                layout,
                packet,
                ack_eliciting,
                padded,
                probe,
                // Only a 1-RTT start, alone in its datagram, follows a SCONE packet.
                prefix: prefix as u16,
            });
            pos += layout.len;
        }
        // A SCONE packet written ahead of a packet that was not built is left out.
        if pos == prefix {
            return Outcome::Empty;
        }
        self.commit::<PACES, Z>(
            times, start.path, slot, buf, &built, pos, sealer, tap, sends,
        )
    }

    /// Writes a SCONE packet carrying no rate advice at the start of `buf`, ahead of the 1-RTT
    /// packet of `start`, and returns its length, or 0 if `buf` cannot hold it and the smallest
    /// packet of `start`. As mvfst does, it goes to the 1-RTT packet's Destination Connection ID
    /// from the connection ID of the server's long headers.
    fn write_scone(&self, times: Times, start: StartCand, buf: &mut [u8]) -> usize {
        let len = scone_len(start.dcid.len(), self.local_cid.len());
        if (buf.len() as u64) < len as u64 + self.start_room(times, start) {
            return 0;
        }
        encode_scone(buf, SCONE_NO_ADVICE, &start.dcid, &self.local_cid).unwrap_or(0)
    }

    /// Seals the datagram's packets, then records them: packet numbers, sent-frame records, the
    /// frames each source no longer has to send, the credit of `path` and the idle timer. Loss
    /// recovery and congestion control take the packets as sent at their run's release. With
    /// `sends`, the mask's bits for sealed packets, each packet goes to the tap with `tap`.
    #[expect(
        clippy::too_many_arguments,
        reason = "one call site, all inputs of the datagram"
    )]
    fn commit<const PACES: bool, Z: Sealer>(
        &mut self,
        times: Times,
        path: PathId,
        slot: SlotId,
        buf: &mut [u8],
        built: &[Option<Built>; 3],
        len: usize,
        sealer: &mut Z,
        mut tap: Option<&mut TapBuf>,
        sends: bool,
    ) -> Outcome {
        for packet in built.iter().flatten() {
            let keys = match &self.spaces[packet.space.index()].keys {
                Some(keys) => &keys.local,
                None => self
                    .zero_rtt_write_keys()
                    .expect("should hold the keys of a space it built a packet in"),
            };
            let job = SealJob {
                slot,
                keys,
                pn: packet.pn,
                hdr_len: packet.layout.hdr_len as u16,
                len: packet.layout.len as u16,
            };
            if sealer.seal(job, &mut buf[packet.offset..]).is_err() {
                for packet in built.iter().flatten() {
                    self.sources
                        .on_unsealed(&self.sent_frames[packet.space.index()]);
                }
                return Outcome::Unsealed;
            }
        }
        let tx = self.tx_seq;
        self.tx_seq += 1;
        let mut ack_eliciting = false;
        let mut handshake_sent = false;
        let mut challenge = false;
        // ACK-only and probe datagrams do not take pacing tokens.
        let mut carries_paced = false;
        let mut carries_probe = false;
        let mut streams_only = path == PathId(0);
        // While every packet so far holds only an ACK frame, what made the first one's ACK due.
        let mut ack_only = None;
        let mut only_acks = true;
        for packet in built.iter().flatten() {
            carries_paced |= packet.packet.paced;
            carries_probe |= packet.probe;
            let cx = packet.packet;
            streams_only &= packet.space == Space::Data
                && !(cx.close || cx.crypto || cx.handshake_done || cx.path || cx.ping);
            let frames = &self.sent_frames[packet.space.index()];
            let mut flags = SentFlags::empty();
            if packet.ack_eliciting {
                flags = flags | SentFlags::ACK_ELICITING | SentFlags::IN_FLIGHT;
                if packet.probe {
                    flags = flags | SentFlags::PROBE;
                    // The Probe source fills last and adds its PING only to a packet that nothing
                    // else made ack-eliciting.
                    if !cx.ping && matches!(frames[..], [SentFrame::Ping]) {
                        bump(&mut self.counters.ping_only_probes);
                    }
                }
                only_acks = false;
            } else {
                self.tx_untracked_packets += 1;
                self.tx_untracked_bytes += packet.layout.len as u32 + u32::from(packet.prefix);
                // The frames sent leave CONNECTION_CLOSE out.
                if only_acks && !cx.close && matches!(frames[..], [SentFrame::Ack { .. }]) {
                    ack_only.get_or_insert(self.sources.ack[packet.space.index()].trigger());
                } else {
                    only_acks = false;
                }
            }
            if packet.padded {
                flags = flags | SentFlags::IN_FLIGHT;
            }
            if packet.packet.crypto {
                flags = flags | SentFlags::HAS_CRYPTO;
            }
            if path == ALT_PATH {
                flags = flags | SentFlags::OFF_PATH;
            }
            self.sources
                .on_frames_sealed(&self.sent_frames[packet.space.index()]);
            for frame in self.sent_frames[packet.space.index()].drain(..) {
                self.recovery.push_frame(packet.space, frame);
            }
            let size = packet.layout.len as u16 + packet.prefix;
            let in_flight_before = flags
                .contains(SentFlags::IN_FLIGHT)
                .then(|| self.recovery.bytes_in_flight());
            self.recovery
                .on_packet_sent(packet.space, packet.pn, times.release, size, flags, tx)
                .expect("should record the packet number it peeked");
            if sends && let Some(buf) = tap.as_deref_mut() {
                self.tap_packet(buf, times, *packet, tx, flags);
            }
            if let Some(bytes_in_flight) = in_flight_before {
                self.cc.on_sent(&SentEvent {
                    time_sent: times.release,
                    bytes_in_flight,
                    size,
                    total_sent: self.recovery.total_sent(),
                    on_path: !flags.contains(SentFlags::OFF_PATH),
                });
            }
            self.sources.on_sealed(packet.space, &packet.packet);
            if packet.space == Space::Data
                && let Some(phases) = &mut self.key_phases
            {
                phases.on_sealed(packet.pn);
            }
            self.stats.sent_packets += 1;
            // CONNECTION_CLOSE packets do not count, as mvfst's numHandshakeBytesSent leaves
            // out its close writes.
            if packet.space != Space::Data && self.state == State::Open {
                self.stats.handshake_sent_bytes += u64::from(size);
            }
            ack_eliciting |= packet.ack_eliciting;
            handshake_sent |= packet.space == Space::Handshake;
            challenge |= packet.packet.challenge;
        }
        if only_acks && let Some(trigger) = ack_only {
            let counters = &mut self.counters;
            bump(match trigger {
                AckTrigger::Immediate => &mut counters.ack_only_immediate,
                AckTrigger::Threshold => &mut counters.ack_only_threshold,
                AckTrigger::Timer => &mut counters.ack_only_timer,
                AckTrigger::Other => &mut counters.ack_only_other,
            });
        }
        if let Some(Built { prefix: 1.., .. }) = built[Space::Data.index()]
            && self.config.scone_send_interval().is_some()
        {
            self.scone.last_sent = Some(times.now);
            bump(&mut self.counters.scone_packets_sent);
        }
        // A send can change the pacing rate (BBR3's restart from idle), which the pacer takes
        // before it stamps this datagram.
        if self.cc.take_pacer_refresh() {
            self.refresh_pacing_rate();
        }
        self.stats.sent_bytes += len as u64;
        let now = times.now;
        self.charge_path(now, path, len, challenge);
        // The first ack-eliciting packet sent after a received one restarts the idle timer
        // (RFC 9000).
        if ack_eliciting && !self.idle.sent_since_receive {
            self.idle.base = now;
            self.idle.sent_since_receive = true;
        }
        if ack_eliciting {
            self.keepalive_base = now;
        }
        // A client discards its Initial keys when it first sends a Handshake packet (RFC 9001).
        if handshake_sent && self.side == Side::Client {
            self.discard_space(Space::Initial, now, tap);
        }
        self.maybe_update_keys(now);
        Outcome::Sent {
            // The datagram fits its slot, whose length is a u16.
            len: u16::try_from(len).unwrap_or(u16::MAX),
            paced: PACES && carries_paced && !carries_probe,
            streams_only,
            ack_eliciting,
        }
    }

    /// Notes to the tap a transmit attempt starting at `now`, whose records go into `buf`.
    #[cold]
    #[inline(never)]
    fn tap_attempt_start(&mut self, buf: &mut TapBuf, now: Instant) {
        let cx = self.tap_cx(now);
        let written = self.written();
        self.tap.attempt_start(buf, cx, written);
    }

    /// Notes to the tap the end of the transmit attempt at `now`, whose records go into `buf`:
    /// it sent `bytes`, counted as a write if it sent a datagram, and leaves the connection's
    /// reason `reason`.
    #[cold]
    #[inline(never)]
    fn tap_attempt_end(&mut self, buf: &mut TapBuf, now: Instant, reason: u8, bytes: u32) {
        if bytes > 0 {
            self.tap.count_write();
        }
        let cx = self.tap_cx(now);
        let written = self.written();
        let from_idle = self.tap.attempt_end(buf, cx, reason, bytes, written);
        #[cfg(feature = "ack-samples")]
        if let Some((tx_seq, app_limited_us)) = from_idle {
            self.sample_write(tx_seq, app_limited_us);
        }
        #[cfg(not(feature = "ack-samples"))]
        let _ = from_idle;
    }

    /// Writes into `buf`, under the mask's send bits, the records of `packet`, sealed in the
    /// datagram with tx_seq `tx` and recorded with `flags`: an ack-eliciting packet's Sent record,
    /// with its DETAIL extension under that bit, and its STREAM frames for the attempt's StreamTx
    /// group. Every packet's release is the connection's last send time from then on, and an
    /// ack-eliciting packet counts under bit 8 or 9.
    #[cold]
    #[inline(never)]
    fn tap_packet(
        &mut self,
        buf: &mut TapBuf,
        times: Times,
        packet: Built,
        tx: u64,
        flags: SentFlags,
    ) {
        let bits = self.tap.mask();
        if packet.ack_eliciting {
            self.tap.count_ack_eliciting();
        }
        if packet.ack_eliciting && bits & mask::SENT != 0 {
            let record = Sent {
                pn: packet.pn,
                tx_seq: tx,
                time_sent: 0,
                size: packet.layout.len as u16 + packet.prefix,
                space: packet.space.index() as u8,
                flags: flags.bits(),
            };
            let detail = (bits & mask::DETAIL != 0).then(|| self.sent_detail(&packet));
            let cx = self.tap_cx(times.now);
            self.tap.sent(buf, cx, times.release, record, detail);
        }
        if packet.ack_eliciting
            && bits & mask::VERBOSE != 0
            && let Some(sent) = self.recovery.space(packet.space).get(packet.pn)
        {
            buf.stage_sent(sent.frames(), packet.pn, times.release);
        }
        self.tap.note_sent(Some(times.release));
    }

    /// Returns the DETAIL extension of the Sent record of `packet`, just recorded, by mvfst's
    /// definitions: the bytes of the ack-eliciting packets in flight, the bytes of every packet
    /// sent, through this one, and the ack-eliciting packets sent. The tap adds the
    /// application-limited time.
    fn sent_detail(&self, packet: &Built) -> SentDetail {
        let inflight = Space::ALL
            .into_iter()
            .map(|space| self.recovery.space(space).ack_eliciting_bytes_in_flight())
            .sum();
        // The datagram counts in `sent_bytes` once all of its packets are recorded.
        let through = (packet.offset + packet.layout.len) as u64;
        SentDetail {
            inflight,
            total_bytes_sent: self.stats.sent_bytes + through,
            total_ack_eliciting: u32::try_from(self.tap.ack_eliciting()).unwrap_or(u32::MAX),
            body_size: u16::try_from(packet.layout.payload_len).unwrap_or(u16::MAX),
            reserved: 0,
            total_app_limited_us: 0,
        }
    }

    /// Closes the open run, if any, with its metadata, debits the pacer once with its paced
    /// bytes, and records in `out` whether its release is the attempt's reading `now` or later.
    /// With `stamps`, the run carries its release in the backend's clock.
    fn end_run<S: SegmentSink>(
        &mut self,
        sink: &mut S,
        run: &mut Option<Run>,
        stamps: Option<ClockEpoch>,
        now: Instant,
        out: &mut TxOutcome,
    ) {
        let Some(run) = run.take() else {
            return;
        };
        if run.segments == 0 {
            return;
        }
        debug_assert!(
            run.release >= now,
            "a run released at {:?} before the attempt's reading {now:?}",
            run.release
        );
        if run.release > now {
            debug_assert!(
                stamps.is_some(),
                "an unstamped run released at {:?}, after the attempt's reading {now:?}",
                run.release
            );
            out.ahead.get_or_insert(run.release);
        } else {
            out.due = true;
        }
        if run.paced_bytes + run.charged_bytes == 0 {
            self.pacer.on_release(run.release);
        } else {
            self.pacer.on_charged_run(
                run.release,
                run.paced_bytes,
                u64::from(run.segment_size),
                run.charged_bytes,
                u64::from(run.charged),
            );
        }
        sink.end_run(TxMeta {
            path: run.path,
            dst: self.remote_of(run.path),
            src_ip: self.local_ip,
            tos: 0,
            segment_size: run.segment_size,
            segments: run.segments,
            release: stamps.map_or(Release::Asap, |epoch| {
                Release::At(epoch.tick_at(run.release))
            }),
            class: run.class,
            tx: TxSeqRange {
                start: run.first_tx,
                end: run.first_tx + u64::from(run.segments),
            },
            sealed: true,
        });
    }

    /// Returns the Destination Connection ID of a packet in `space` on `path`, if the path has
    /// one: a long header always carries the current path's.
    fn header_dcid(&self, space: Space, path: PathId) -> Option<ConnectionId> {
        match space {
            Space::Initial | Space::Handshake => self.dcid_of(PathId(0)),
            Space::Data => self.dcid_of(path),
        }
    }

    /// Returns the header of a packet in `space` that carries the peer connection ID `dcid`.
    fn header_spec(&self, space: Space, dcid: ConnectionId) -> HeaderSpec<'_> {
        match space {
            Space::Initial => HeaderSpec::Initial {
                version: self.version,
                dcid,
                scid: self.local_cid,
                token: self.initial_token(),
            },
            Space::Handshake => HeaderSpec::Handshake {
                version: self.version,
                dcid,
                scid: self.local_cid,
            },
            Space::Data if self.zero_rtt_write_keys().is_some() => HeaderSpec::ZeroRtt {
                version: self.version,
                dcid,
                scid: self.local_cid,
            },
            Space::Data => HeaderSpec::OneRtt {
                dcid,
                spin: false,
                key_phase: self.key_phases.as_ref().is_some_and(|phases| phases.phase),
            },
        }
    }

    /// Checks that the sources in `empty` do not have a candidate for the packet `cx` describes,
    /// as an attempt that skips them assumes. Tests do not count these polls.
    #[cfg(debug_assertions)]
    fn assert_empty(&self, empty: SourceSet, cx: &SendCx<'_>) {
        #[cfg(test)]
        let polls = crate::sources::source_polls::read();
        for id in SourceId::ORDER.into_iter().filter(|&id| empty.contains(id)) {
            debug_assert!(
                self.sources.candidate(id, cx).is_none(),
                "{id:?} has a candidate in an attempt that skips it as empty"
            );
        }
        #[cfg(test)]
        crate::sources::source_polls::restore(polls);
    }

    /// Checks that `continued`, the start of a datagram that skipped the scan, is the one a full
    /// scan within `joins` finds. Tests do not count the full scan, its source polls, its
    /// scheduler walks, its searches of the peer's connection IDs or the rooms it computes.
    #[cfg(debug_assertions)]
    fn assert_continued(
        &self,
        continued: &Scan,
        now: Instant,
        joins: &JoinLimits,
        find_paced: bool,
    ) {
        #[cfg(test)]
        let counts = (
            full_scans::read(),
            crate::sources::source_polls::read(),
            crate::streams::guard::census::read(),
            crate::cid::lookups::read(),
            crate::sources::min_lens::read(),
        );
        let full = self.scan(now, PathId(0), joins, find_paced, None);
        #[cfg(test)]
        {
            full_scans::restore(counts.0);
            crate::sources::source_polls::restore(counts.1);
            crate::streams::guard::census::count(|census| *census = counts.2);
            crate::cid::lookups::restore(counts.3);
            crate::sources::min_lens::restore(counts.4);
        }
        debug_assert!(
            (continued.start, continued.paced) == (full.start, full.paced),
            "a continued start differs from the one a full scan finds: {:?} against {:?}",
            (continued.start, continued.paced),
            (full.start, full.paced)
        );
    }

    /// Returns the throttle bucket's level in billionths of a byte and when it was that, for a test.
    #[cfg(test)]
    pub(super) fn throttle_level(&self) -> Option<(i128, Instant)> {
        self.throttle
            .as_deref()
            .map(|bucket| (bucket.level, bucket.at))
    }

    /// Returns a hash of the state a later attempt reads, to check that an empty attempt does
    /// not change it.
    #[cfg(debug_assertions)]
    pub(super) fn digest(&self) -> u64 {
        use std::hash::DefaultHasher;
        use std::hash::Hash;
        use std::hash::Hasher;

        use crate::streams::conn::HashWriter;

        let mut h = DefaultHasher::new();
        for space in Space::ALL {
            let sent = self.recovery.space(space);
            (
                sent.next_pn(),
                sent.bytes_in_flight(),
                sent.tracked(),
                self.recovery.probes_due(space),
            )
                .hash(&mut h);
            let _ = write!(
                HashWriter(&mut h),
                "{:?}",
                self.sources.ack[space.index()].state()
            );
            let crypto = &self.sources.crypto[space.index()];
            let _ = write!(HashWriter(&mut h), "{:?}", crypto.offsets());
            crypto.handshake_done().hash(&mut h);
            self.spaces[space.index()].discarded.hash(&mut h);
        }
        self.sources.close.owed().hash(&mut h);
        self.sources.cids.hash(&mut h);
        self.sources.path.hash(&mut h);
        self.alt
            .map(|alt| (alt.remote, alt.credit.sent))
            .hash(&mut h);
        self.sources.ping.is_pending().hash(&mut h);
        self.sources.streams.digest(&mut h);
        // Only a commit stamps the pacer and reports a send to the controller, and only an
        // attempt that sent stores the throttle bucket.
        let _ = write!(
            HashWriter(&mut h),
            "{:?} {:?} {:?}",
            self.pacer,
            self.cc,
            self.throttle
        );
        (
            self.tx_seq,
            self.path.sent,
            self.stats.sent_packets,
            self.stats.sent_bytes,
            self.idle.base,
            self.idle.sent_since_receive,
            self.scone.armed,
            self.scone.last_sent,
        )
            .hash(&mut h);
        let _ = write!(HashWriter(&mut h), "{:?}", self.state);
        h.finish()
    }
}

/// Keeps, in order, the joiners of `plan` after the packet just built in `space` that fit in the
/// `left` bytes after it and do not come ahead of CRYPTO data that a later datagram carries;
/// `crypto` returns whether a space has CRYPTO data to send first.
fn keep_joiners(
    plan: &mut [Option<usize>; 3],
    space: Space,
    mut left: usize,
    crypto: impl Fn(Space) -> bool,
) {
    if space == Space::Data {
        return;
    }
    let mut behind = Space::ALL[..=space.index()]
        .iter()
        .any(|&earlier| crypto(earlier));
    for later in Space::ALL.into_iter().filter(|&later| later > space) {
        let joiner = &mut plan[later.index()];
        match *joiner {
            Some(need) if !behind && need <= left => left -= need,
            _ => {
                *joiner = None;
                behind |= crypto(later);
            }
        }
    }
}

/// Pads `w`, the last packet of a datagram whose earlier packets take `pos` bytes, until the
/// datagram is `room` bytes long, or 1,200 if `room` is smaller. Returns false if the buffer of
/// `w` is too short for that. It is cold and out of line because most datagrams are not padded.
#[cold]
#[inline(never)]
fn fill_datagram(w: &mut PacketWriter<'_>, room: usize, pos: usize) -> bool {
    w.pad_to(room.max(usize::from(MIN_DATAGRAM)).saturating_sub(pos))
        .is_ok()
}

/// Returns whether a datagram carrying `class` in `space` must reach 1,200 bytes: a client's
/// datagram with any Initial packet, and an ack-eliciting Initial from either side (RFC 9000).
fn full_size(side: Side, space: Space, class: Class) -> bool {
    let ack_eliciting = !matches!(class, Class::Piggyback | Class::AckOnly | Class::Response);
    space == Space::Initial && (side == Side::Client || ack_eliciting)
}

/// Counts the full scans for a datagram's start, the calls of `Connection::scan`, kept per thread
/// in tests: a test resets the count, runs an attempt and reads how many full scans it made.
#[cfg(test)]
mod full_scans {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    /// Sets the count of this thread to zero.
    pub(super) fn reset() {
        COUNT.set(0);
    }

    /// Returns the count of this thread.
    pub(super) fn read() -> u64 {
        COUNT.get()
    }

    /// Counts one full scan on this thread.
    pub(super) fn count() {
        COUNT.set(COUNT.get() + 1);
    }

    /// Sets the count of this thread back to `count`, which [`read`] returned, so that the scans
    /// in between are not counted.
    #[cfg(debug_assertions)]
    pub(super) fn restore(count: u64) {
        COUNT.set(count);
    }
}

/// Counts the reads of whether ACK-only server Initials are padded, the calls of
/// `Connection::pads_ack_only_initials`, kept per thread in tests: a test resets the count, runs
/// an operation and reads how many times it read the setting.
#[cfg(test)]
pub(super) mod padding_reads {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    /// Sets the count of this thread to zero.
    pub(in crate::connection) fn reset() {
        COUNT.set(0);
    }

    /// Returns the count of this thread.
    pub(in crate::connection) fn read() -> u64 {
        COUNT.get()
    }

    /// Counts one read on this thread.
    pub(super) fn count() {
        COUNT.set(COUNT.get() + 1);
    }
}

#[cfg(all(test, feature = "rustls"))]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use bytes::Bytes;
    use mvfstr_wire::Dir;
    use mvfstr_wire::Frame;
    use mvfstr_wire::Frames;
    use mvfstr_wire::PacketType;
    use mvfstr_wire::StreamId;
    use mvfstr_wire::TransportErrorCode;
    use mvfstr_wire::Version;
    use mvfstr_wire::scone_len;

    use super::*;
    use crate::AppCode;
    use crate::ConnEvent;
    use crate::DatagramSize;
    use crate::InlineSealer;
    use crate::SealError;
    use crate::SendOrder;
    use crate::TransportConfig;
    use crate::cid::lookups;
    use crate::connection::scone_tests::check_scone_led;
    use crate::connection::scone_tests::one_rtt_led;
    use crate::connection::scone_tests::prefix_len;
    use crate::connection::scone_tests::scone_client;
    use crate::connection::scone_tests::scone_prefix;
    use crate::connection::scone_tests::scone_server;
    use crate::connection::scone_tests::sending_scone;
    use crate::connection::stream_tests::ORDER;
    use crate::connection::stream_tests::pattern;
    use crate::connection::tests::Accepted;
    use crate::connection::tests::LIMIT;
    use crate::connection::tests::Refusing;
    use crate::connection::tests::accepted;
    use crate::connection::tests::client_addr;
    use crate::connection::tests::deliver;
    use crate::connection::tests::every_other_packet;
    use crate::connection::tests::handshake;
    use crate::connection::tests::limits;
    use crate::connection::tests::open_own_one_rtt;
    use crate::connection::tests::packet_types;
    use crate::connection::tests::server_addr;
    use crate::connection::tests::start;
    use crate::sources::Chosen;
    use crate::sources::min_lens;
    use crate::sources::source_polls;
    use crate::streams::guard::census;
    use crate::tap::TapRecord;
    use crate::tap::flags;
    use crate::tap::kind;
    use crate::testing::Pair;
    use crate::testing::Peer;
    use crate::testing::SentDatagram;
    use crate::testing::VecSink;
    use crate::testing::fixtures::Setup;
    use crate::testing::forge_one_rtt;

    #[test]
    fn building_a_packet_stops_at_the_frame_that_fills_it() {
        let (_, mut pair) = handshake(Setup::default().pair());
        let from = pair.server.sent.len();
        let server = pair.server.conn_mut();
        let id = server.open_stream(Dir::Uni, ORDER).unwrap();
        let mut short = Bytes::from_static(b"short");
        assert_eq!(server.stream(id).unwrap().send(&mut short), Ok(5));
        server.ping();
        pair.step();
        // A STREAM frame that keeps its Length leaves room for the Ping source after it.
        let server = pair.server.conn();
        let packets: Vec<Vec<u8>> = pair.server.sent[from..]
            .iter()
            .flat_map(|(_, datagram)| open_own_one_rtt(server, &datagram.data))
            .collect();
        assert!(
            packets.iter().any(|plaintext| {
                let frames: Vec<_> = Frames::new(plaintext).map(Result::unwrap).collect();
                frames
                    .windows(2)
                    .any(|pair| matches!(pair, [Frame::Stream { data: b"short", .. }, Frame::Ping]))
            }),
            "the short STREAM frame and a PING after it are not in one packet"
        );

        // Full packets end in a STREAM frame without its Length, which leaves no room.
        let from = pair.server.sent.len();
        let len = 32 * 1024;
        let mut bulk = Bytes::from(pattern(len));
        let server = pair.server.conn_mut();
        assert_eq!(server.stream(id).unwrap().send(&mut bulk), Ok(len));
        pair.run(pair.now + LIMIT);
        let full = pair.server.sent[from..]
            .iter()
            .filter(|(_, datagram)| datagram.data.len() == usize::from(MIN_DATAGRAM))
            .count();
        // 32 KiB take 28 datagrams of 1,200 bytes, each with about 1,170 stream bytes.
        assert!(full >= 25, "only {full} full datagrams");
        assert_eq!(
            pair.server.conn().sources.fills_without_room,
            0,
            "a source was offered a packet without room in it"
        );
    }

    #[test]
    fn a_bulk_send_looks_up_the_peer_connection_id_once_per_datagram() {
        // An initial window of 64 datagrams lets one attempt send all 32 KiB.
        let transport = TransportConfig::builder()
            .initial_window(64)
            .build()
            .unwrap();
        let (_, mut pair) = handshake(Setup::default().transport(transport).pair());
        let limits = TxLimits {
            max_segments: u16::MAX,
            ..pair.limits()
        };
        let server = pair.server.conn_mut();
        let id = server.open_stream(Dir::Uni, ORDER).unwrap();
        let len = 32 * 1024;
        let mut bulk = Bytes::from(pattern(len));
        assert_eq!(server.stream(id).unwrap().send(&mut bulk), Ok(len));
        let mut sink = VecSink::new(1500);
        let mut attempt = |server: &mut Connection| {
            lookups::reset();
            let out = server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
            (out, lookups::read())
        };
        let (burst, in_burst) = attempt(server);
        // An attempt that does not find anything to send makes only the lookups of the scan that
        // ends every attempt.
        let (idle, in_idle) = attempt(server);
        assert_eq!((burst.stop, idle.datagrams), (Stop::Idle, 0));
        // 32 KiB take at least 28 datagrams of 1,200 bytes.
        assert!(burst.datagrams >= 28, "only {} datagrams", burst.datagrams);
        // Building a datagram searches the peer's IDs once, and the scan for the first datagram's
        // start searches them once more; the datagrams after it skip the scan.
        let for_datagrams = in_burst - in_idle;
        assert!(
            for_datagrams <= u64::from(burst.datagrams) + 1,
            "{for_datagrams} lookups of the peer's connection ID for {} datagrams, and \
             {in_idle} for the scan that ends the attempt",
            burst.datagrams
        );
        // Each datagram carries the current path's peer ID.
        let dcid = server.remote_cid();
        for datagram in sink.take() {
            assert_eq!(&datagram.data[1..=dcid.len()], dcid.as_slice());
        }
    }

    /// Returns a pair after its handshake and the deliveries and deadlines that follow it, with an
    /// initial window of 64 datagrams so that one attempt sends 32 KiB.
    fn quiet_bulk_pair() -> Pair {
        let transport = TransportConfig::builder()
            .initial_window(64)
            .build()
            .unwrap();
        let (_, mut pair) = handshake(Setup::default().transport(transport).pair());
        pair.run(pair.now + LIMIT);
        pair
    }

    /// Returns the limits of an attempt at `pair`'s current time that may send as many datagrams
    /// as it builds.
    fn unbounded_limits(pair: &Pair) -> TxLimits {
        TxLimits {
            max_segments: u16::MAX,
            ..pair.limits()
        }
    }

    /// Stages 32 KiB on a new stream of `conn`.
    fn stage_bulk(conn: &mut Connection) {
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        let len = 32 * 1024;
        let mut bulk = Bytes::from(pattern(len));
        assert_eq!(conn.stream(id).unwrap().send(&mut bulk), Ok(len));
    }

    /// Builds one datagram on the current path at `now` as a round of an unpaced attempt does,
    /// with a scan for its start and then the build, and runs `between` on the connection after
    /// the scan. Returns the start and the plaintexts of the datagram's 1-RTT packets.
    fn scan_then_build(
        conn: &mut Connection,
        now: Instant,
        between: impl FnOnce(&mut Connection),
    ) -> (StartCand, Vec<Vec<u8>>) {
        let joins = JoinLimits {
            skipped: SourceSet::default(),
            empty: SourceSet::default(),
            grant: true,
            pacing: None,
            hold: Hold::Pacing,
        };
        let start = conn
            .scan(now, PathId(0), &joins, false, None)
            .start
            .expect("a candidate that starts a datagram");
        between(conn);
        let mut buf = vec![0; usize::from(conn.mtu)];
        let times = Times { now, release: now };
        let Outcome::Sent { len, .. } = conn.build::<false, _>(
            times,
            start,
            &joins,
            SlotId(1),
            &mut buf,
            &mut InlineSealer,
            None,
            false,
        ) else {
            panic!("the datagram started by {start:?} was not sent");
        };
        let plaintexts = open_own_one_rtt(conn, &buf[..usize::from(len)]);
        (start, plaintexts)
    }

    /// Returns the frames of a packet's plaintext.
    fn frames(plaintext: &[u8]) -> Vec<Frame<'_>> {
        Frames::new(plaintext).map(Result::unwrap).collect()
    }

    #[test]
    fn a_bulk_send_walks_the_scheduler_once_per_datagram() {
        let mut pair = quiet_bulk_pair();
        let limits = unbounded_limits(&pair);
        let server = pair.server.conn_mut();
        stage_bulk(server);
        let mut sink = VecSink::new(1500);
        let mut attempt = |server: &mut Connection| {
            census::reset();
            let out = server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
            (out, census::read().scheduler_visits)
        };
        let (burst, in_burst) = attempt(server);
        let (idle, in_idle) = attempt(server);
        assert_eq!((burst.stop, idle.datagrams), (Stop::Idle, 0));
        // 32 KiB take 28 datagrams of 1,200 bytes, each with about 1,170 stream bytes.
        assert!(burst.datagrams >= 28, "only {} datagrams", burst.datagrams);
        let full = sink
            .take()
            .iter()
            .filter(|datagram| datagram.data.len() == usize::from(MIN_DATAGRAM))
            .count();
        assert!(full >= 27, "only {full} full datagrams");
        // The scan that finds each datagram's start walks to the stream; the build then fills the
        // datagram from that stream without a second walk.
        let for_datagrams = in_burst - in_idle;
        assert_eq!(
            for_datagrams,
            u64::from(burst.datagrams),
            "{for_datagrams} streams visited by scheduler walks for {} datagrams of one stream, \
             and {in_idle} by the scan that ends an attempt",
            burst.datagrams
        );
    }

    #[test]
    fn credit_blocked_streams_ahead_of_lost_bytes_are_walked_once_per_datagram() {
        // The client lets the server send 2,400 bytes of stream data on the connection.
        let setup = Setup {
            client_transport: TransportConfig::builder().max_data(2_400).build().unwrap(),
            ..Setup::default()
        };
        let (_, mut pair) = handshake(setup.pair());
        pair.run(pair.now + LIMIT);
        let now = pair.now;
        let limits = pair.limits();
        let server = pair.server.conn_mut();
        // Four streams in wire order. The last one sends the connection's whole credit, then the
        // other three stage bytes that wait for credit, and the DATA_BLOCKED that they make due
        // goes out.
        let ids: Vec<_> = (0..4)
            .map(|_| server.open_stream(Dir::Uni, ORDER).unwrap())
            .collect();
        let mut sink = VecSink::new(1500);
        let mut lost = Bytes::from(pattern(2_400));
        assert_eq!(server.stream(ids[3]).unwrap().send(&mut lost), Ok(2_400));
        server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        for &id in &ids[..3] {
            let mut new = Bytes::from_static(&[7; 100]);
            assert_eq!(server.stream(id).unwrap().send(&mut new), Ok(100));
        }
        server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        // The last stream's bytes are lost, more than a datagram holds.
        let streams = &mut server.sources.streams;
        assert!(streams.on_stream_lost(ids[3], 0, 2_400, false, false));
        assert_eq!(
            (streams.conn_send.available(), streams.streams.lost()),
            (0, 1)
        );

        census::reset();
        let (start, plaintexts) = scan_then_build(server, now, |_| {});
        let visits = census::read().scheduler_visits;
        assert_eq!(
            (start.source, start.cand.class),
            (SourceId::Scheduled, Class::Lost)
        );
        let [plaintext] = &plaintexts[..] else {
            panic!("{} 1-RTT packets in one datagram", plaintexts.len());
        };
        assert!(
            matches!(
                frames(plaintext)[..],
                [Frame::Stream { id, offset, .. }] if id == ids[3] && offset.into_inner() == 0
            ),
            "the datagram does not hold only lost bytes of the last stream: {:?}",
            frames(plaintext)
        );
        // The scan walks past the three streams that wait for credit to the one with lost bytes;
        // the build then fills the datagram with those bytes without walking again.
        assert_eq!(
            visits, 4,
            "{visits} streams visited by scheduler walks for one datagram of lost bytes behind \
             three streams that wait for connection credit"
        );
    }

    #[test]
    fn a_bulk_send_on_a_validated_path_computes_no_min_len() {
        let mut pair = quiet_bulk_pair();
        // A PING from the client leaves the server's ACK of it to join the next datagram.
        pair.client.conn_mut().ping();
        let data = Space::Data.index();
        assert!(
            pair.run_until(pair.now + LIMIT, |pair| {
                pair.server.conn().sources.ack[data].deadline().is_some()
            }),
            "the server does not delay its ACK of the PING"
        );
        let limits = unbounded_limits(&pair);
        let server = pair.server.conn_mut();
        assert_eq!(
            server.credit_of(PathId(0)),
            u64::MAX,
            "the path is validated"
        );
        stage_bulk(server);
        let mut sink = VecSink::new(1500);
        let mut attempt = |server: &mut Connection| {
            min_lens::reset();
            let out = server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
            (out, min_lens::read())
        };
        let (burst, in_burst) = attempt(server);
        let (idle, in_idle) = attempt(server);
        assert_eq!((burst.stop, idle.datagrams), (Stop::Idle, 0));
        assert!(burst.datagrams >= 28, "only {} datagrams", burst.datagrams);
        let datagrams = sink.take();
        let first = open_own_one_rtt(server, &datagrams[0].data);
        assert!(
            first
                .iter()
                .any(|plaintext| matches!(frames(plaintext)[..], [Frame::Ack(_), ..])),
            "the ACK did not join the first datagram"
        );
        // The rooms of an ACK that only joins a datagram and of a 1-RTT start on a validated path
        // do not limit any datagram.
        assert_eq!(
            (in_burst, in_idle),
            (0, 0),
            "{in_burst} rooms of candidates computed for {} datagrams on a validated path, and \
             {in_idle} by an attempt that did not send any",
            burst.datagrams
        );
    }

    #[test]
    fn a_handshake_computes_the_rooms_that_bind_its_datagrams() {
        // The server's path is not validated before the handshake, and its datagrams carry
        // Initial and Handshake packets that later spaces' packets join.
        min_lens::reset();
        handshake(Setup::default().pair());
        assert!(
            min_lens::read() > 0,
            "a handshake did not compute any candidate's room"
        );
    }

    #[test]
    fn a_reset_of_the_stream_the_scan_chose_sends_the_next_stream_in_its_place() {
        let mut pair = quiet_bulk_pair();
        let now = pair.now;
        let server = pair.server.conn_mut();
        let ids: Vec<_> = (0..2)
            .map(|_| {
                let id = server.open_stream(Dir::Uni, ORDER).unwrap();
                let mut bytes = Bytes::from_static(&[7; 100]);
                assert_eq!(server.stream(id).unwrap().send(&mut bytes), Ok(100));
                id
            })
            .collect();
        // The application resets the first stream after the scan chose it to start the datagram,
        // so the RESET_STREAM goes ahead of the STREAM frames in the packet, behind the ACK that
        // waits to join it.
        let reset = |conn: &mut Connection| {
            conn.stream(ids[0])
                .unwrap()
                .reset(AppCode::from_u32(1))
                .unwrap();
        };
        let (start, plaintexts) = scan_then_build(server, now, reset);
        assert_eq!(
            (start.source, start.cand.class),
            (SourceId::Scheduled, Class::NewStream)
        );
        let [plaintext] = &plaintexts[..] else {
            panic!("{} 1-RTT packets in one datagram", plaintexts.len());
        };
        let frames = frames(plaintext);
        assert!(
            matches!(
                frames[..],
                [
                    ..,
                    Frame::ResetStream { id: reset_id, .. },
                    Frame::Stream { id: next, offset, data, fin: false },
                ] if reset_id == ids[0]
                    && next == ids[1]
                    && offset.into_inner() == 0
                    && data.len() == 100
            ),
            "not the first stream's RESET_STREAM and then the second stream's bytes: {frames:?}"
        );
    }

    #[test]
    fn a_stream_the_scan_chose_for_lost_bytes_that_waits_for_credit_by_the_build_gives_way() {
        let setup = Setup {
            client_transport: TransportConfig::builder().max_data(2_400).build().unwrap(),
            ..Setup::default()
        };
        let (_, mut pair) = handshake(setup.pair());
        pair.run(pair.now + LIMIT);
        let now = pair.now;
        let limits = pair.limits();
        let server = pair.server.conn_mut();
        // Two streams in wire order send the connection's whole credit, then the first stages
        // bytes that wait for credit, and the DATA_BLOCKED they make due goes out.
        let ids: Vec<_> = (0..2)
            .map(|_| server.open_stream(Dir::Uni, ORDER).unwrap())
            .collect();
        let mut sink = VecSink::new(1500);
        for &id in &ids {
            let mut bytes = Bytes::from(pattern(1_200));
            assert_eq!(server.stream(id).unwrap().send(&mut bytes), Ok(1_200));
        }
        server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        let mut new = Bytes::from_static(&[7; 100]);
        assert_eq!(server.stream(ids[0]).unwrap().send(&mut new), Ok(100));
        server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        let streams = &mut server.sources.streams;
        for &id in &ids {
            assert!(streams.on_stream_lost(id, 0, 1_200, false, false));
        }
        assert_eq!(streams.conn_send.available(), 0);
        let first = streams.streams.get(ids[0]).unwrap().slot();
        // The scan chooses the first stream's lost bytes. Before the build, they are acknowledged
        // after all, so that stream only has bytes that wait for credit.
        let acked = |conn: &mut Connection| {
            conn.sources
                .streams
                .on_stream_acked(ids[0], 0, 1_200, false);
        };
        let (start, plaintexts) = scan_then_build(server, now, acked);
        assert_eq!(
            (start.source, start.cand.class, start.cand.chosen),
            (SourceId::Scheduled, Class::Lost, Chosen::Scheduled(first))
        );
        let [plaintext] = &plaintexts[..] else {
            panic!("{} 1-RTT packets in one datagram", plaintexts.len());
        };
        let frames = frames(plaintext);
        assert!(
            matches!(
                frames[..],
                [Frame::Stream { id, offset, .. }] if id == ids[1] && offset.into_inner() == 0
            ),
            "the datagram does not hold only lost bytes of the second stream: {frames:?}"
        );
    }

    /// A sink that reads the count of source polls each time it takes a datagram.
    struct PollSink {
        sink: VecSink,
        polls: Vec<u64>,
    }

    impl SegmentSink for PollSink {
        fn next_segment(&mut self, max_len: u16, class: TxClass) -> Option<(SlotId, &mut [u8])> {
            self.sink.next_segment(max_len, class)
        }

        fn end_segment(&mut self, len: u16) {
            if len > 0 {
                self.polls.push(source_polls::read());
            }
            self.sink.end_segment(len);
        }

        fn end_run(&mut self, meta: TxMeta) {
            self.sink.end_run(meta);
        }
    }

    /// Makes one attempt on `conn` within `limits`. Returns its outcome, its datagrams, and the
    /// sources polled for each datagram: by the scan that found its start and by its build.
    fn polls_per_datagram(
        conn: &mut Connection,
        limits: &TxLimits,
    ) -> (TxOutcome, Vec<SentDatagram>, Vec<u64>) {
        let mut sink = PollSink {
            sink: VecSink::new(1500),
            polls: Vec::new(),
        };
        source_polls::reset();
        let out = conn.poll_transmit(limits, &mut sink, &mut InlineSealer, None);
        let per_datagram = std::iter::once(0)
            .chain(sink.polls.iter().copied())
            .zip(&sink.polls)
            .map(|(before, &after)| after - before)
            .collect();
        (out, sink.sink.take(), per_datagram)
    }

    /// Returns the polls of the full datagrams of `datagrams` after the first `skip`.
    fn full_after(datagrams: &[SentDatagram], polls: &[u64], skip: usize) -> Vec<u64> {
        datagrams
            .iter()
            .zip(polls)
            .skip(skip)
            .filter(|(datagram, _)| datagram.data.len() == usize::from(MIN_DATAGRAM))
            .map(|(_, &polls)| polls)
            .collect()
    }

    #[test]
    fn a_repeat_bulk_datagram_polls_only_control_and_scheduled() {
        let mut pair = quiet_bulk_pair();
        let limits = unbounded_limits(&pair);
        let server = pair.server.conn_mut();
        // A PING takes the ACK of what the server has received, so that the sources ahead of
        // Scheduled other than Control are empty when the bulk attempt starts.
        server.ping();
        server.poll_transmit(&limits, &mut VecSink::new(1500), &mut InlineSealer, None);
        stage_bulk(server);
        let (out, datagrams, polls) = polls_per_datagram(server, &limits);
        assert_eq!(out.stop, Stop::Idle);
        assert!(datagrams.len() >= 28, "only {} datagrams", datagrams.len());
        let first = open_own_one_rtt(server, &datagrams[0].data);
        let only_stream =
            |plaintext: &[u8]| matches!(frames(plaintext)[..], [Frame::Stream { .. }]);
        assert!(
            matches!(&first[..], [plaintext] if only_stream(plaintext)),
            "the first datagram holds more than STREAM bytes"
        );
        // After the first datagram, each start continues from Scheduled's candidate, and the build
        // polls Control (the streams' control frames, then the connection ID frames) and Scheduled.
        let repeats = full_after(&datagrams, &polls, 1);
        assert!(repeats.len() >= 26, "only {} full datagrams", repeats.len());
        assert!(
            repeats.iter().all(|&polls| polls <= 6),
            "sources polled for each full datagram after the first: {repeats:?}"
        );
        assert_eq!(
            server.sources.fills_without_room, 0,
            "a source was offered a packet without room in it"
        );
    }

    #[test]
    fn bulk_datagrams_after_the_one_an_ack_joined_skip_the_sources_found_empty() {
        let mut pair = quiet_bulk_pair();
        // A PING from the client leaves the server's ACK of it to join the next datagram.
        pair.client.conn_mut().ping();
        let data = Space::Data.index();
        assert!(
            pair.run_until(pair.now + LIMIT, |pair| {
                pair.server.conn().sources.ack[data].deadline().is_some()
            }),
            "the server does not delay its ACK of the PING"
        );
        let limits = unbounded_limits(&pair);
        let server = pair.server.conn_mut();
        stage_bulk(server);
        let (out, datagrams, polls) = polls_per_datagram(server, &limits);
        assert_eq!(out.stop, Stop::Idle);
        assert!(datagrams.len() >= 28, "only {} datagrams", datagrams.len());
        let first = open_own_one_rtt(server, &datagrams[0].data);
        assert!(
            first
                .iter()
                .any(|plaintext| matches!(frames(plaintext)[..], [Frame::Ack(_), ..])),
            "the ACK did not join the first datagram"
        );
        // Each full datagram after the first continues from Scheduled's candidate, and its build
        // polls Ack, which had a candidate when the scan ran, Control and Scheduled.
        let repeats = full_after(&datagrams, &polls, 2);
        assert!(repeats.len() >= 25, "only {} full datagrams", repeats.len());
        assert!(
            repeats.iter().all(|&polls| polls <= 6),
            "sources polled for each full datagram after the second: {repeats:?}"
        );
    }

    /// Returns a pair whose server holds an ACK of the client's PING, with 32 KiB staged.
    fn holding_an_ack() -> Pair {
        let mut pair = quiet_bulk_pair();
        pair.client.conn_mut().ping();
        let data = Space::Data.index();
        assert!(
            pair.run_until(pair.now + LIMIT, |pair| {
                pair.server.conn().sources.ack[data].deadline().is_some()
            }),
            "the server does not delay its ACK of the PING"
        );
        stage_bulk(pair.server.conn_mut());
        pair
    }

    #[test]
    fn a_datagram_an_ack_joined_keeps_the_sources_found_empty_for_the_next_one() {
        let mut pair = holding_an_ack();
        let limits = unbounded_limits(&pair);
        let server = pair.server.conn_mut();
        let (_, datagrams, polls) = polls_per_datagram(server, &limits);
        let first = open_own_one_rtt(server, &datagrams[0].data);
        assert!(
            first
                .iter()
                .any(|plaintext| matches!(frames(plaintext)[..], [Frame::Ack(_), ..])),
            "the ACK did not join the first datagram"
        );
        assert_eq!(
            datagrams[1].data.len(),
            usize::from(MIN_DATAGRAM),
            "the second datagram is not full"
        );
        // Sealing the ACK leaves only its own source with less to send, so the sources found empty
        // stay so. The next datagram continues from Scheduled's candidate (1), and its build polls
        // Ack, which had a candidate when the scan ran, Control twice and Scheduled (4).
        assert_eq!(
            polls[1], 5,
            "sources polled for the datagram after the one the ACK joined: {polls:?}"
        );
    }

    #[test]
    fn a_datagram_sent_while_probes_are_due_keeps_the_sources_found_empty_for_the_next_one() {
        let mut pair = quiet_bulk_pair();
        let limits = unbounded_limits(&pair);
        let server = pair.server.conn_mut();
        // A PING that the client never receives takes the ACK the server holds, and its PTO makes
        // 1-RTT probes due.
        server.ping();
        server.poll_transmit(&limits, &mut VecSink::new(1500), &mut InlineSealer, None);
        let pto = loop {
            let at = server.next_deadline().expect("a timer");
            server.on_deadline(at, None);
            if server.recovery.probes_due(Space::Data) > 0 {
                break at;
            }
        };
        assert_eq!(server.recovery.probes_due(Space::Data), 2);
        stage_bulk(server);
        let limits = TxLimits { now: pto, ..limits };
        let (_, datagrams, polls) = polls_per_datagram(server, &limits);
        assert!(
            datagrams[..2]
                .iter()
                .all(|datagram| datagram.data.len() == usize::from(MIN_DATAGRAM)),
            "the probes are not full datagrams of STREAM bytes"
        );
        // Sending the first probe only lowers the probes due, so the sources found empty stay so.
        // The scan of the second datagram polls Control twice and Probe, which starts it while a
        // probe is still due (3); its build polls Control twice and Scheduled (3).
        assert_eq!(
            polls[1], 6,
            "sources polled for the datagram after a probe, with a probe still due: {polls:?}"
        );
    }

    /// Returns the limits of a datagram that skip the Ack source as empty.
    #[cfg(debug_assertions)]
    fn skipping_ack() -> JoinLimits {
        let mut empty = SourceSet::default();
        empty.insert(SourceId::Ack);
        JoinLimits {
            skipped: SourceSet::default(),
            empty,
            grant: true,
            pacing: None,
            hold: Hold::Pacing,
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Ack has a candidate in an attempt that skips it as empty")]
    fn a_scan_that_skips_a_source_with_a_candidate_as_empty_panics_in_debug_builds() {
        let mut pair = holding_an_ack();
        let now = pair.now;
        let server = pair.server.conn_mut();
        server.scan(now, PathId(0), &skipping_ack(), false, None);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Ack has a candidate in an attempt that skips it as empty")]
    fn a_build_that_skips_a_source_with_a_candidate_as_empty_panics_in_debug_builds() {
        let mut pair = holding_an_ack();
        let now = pair.now;
        let server = pair.server.conn_mut();
        let joins = JoinLimits {
            empty: SourceSet::default(),
            ..skipping_ack()
        };
        let start = server
            .scan(now, PathId(0), &joins, false, None)
            .start
            .expect("a candidate that starts a datagram");
        assert_eq!(start.source, SourceId::Scheduled);
        let mut buf = vec![0; usize::from(server.mtu)];
        let times = Times { now, release: now };
        server.build::<false, _>(
            times,
            start,
            &skipping_ack(),
            SlotId(1),
            &mut buf,
            &mut InlineSealer,
            None,
            false,
        );
    }

    /// The length of each datagram and the frames of its 1-RTT packets, a STREAM frame by its
    /// stream, offset, length and FIN, and every other frame as it reads.
    type Shapes = Vec<(usize, Vec<String>)>;

    /// Returns the shapes of `datagrams`, which `conn` sent.
    fn shapes(conn: &Connection, datagrams: &[SentDatagram]) -> Shapes {
        datagrams
            .iter()
            .map(|datagram| {
                let frames = open_own_one_rtt(conn, &datagram.data)
                    .iter()
                    .flat_map(|plaintext| {
                        frames(plaintext)
                            .into_iter()
                            .map(|frame| match frame {
                                Frame::Stream {
                                    id,
                                    offset,
                                    data,
                                    fin,
                                } => format!("STREAM {id:?} {offset:?}+{} fin {fin}", data.len()),
                                other => format!("{other:?}"),
                            })
                            .collect::<Vec<_>>()
                    })
                    .collect();
                (datagram.data.len(), frames)
            })
            .collect()
    }

    /// Runs `prepare` on the servers of `pair` and `twin`, two pairs made the same way. Then the
    /// server of `pair` sends in one attempt, and that of `twin` in attempts of one datagram each,
    /// until one sends nothing; such attempts do not carry anything from one datagram to the next.
    /// Returns the one attempt's outcome and datagrams, and what each server sent.
    fn in_one_attempt_and_one_by_one(
        pair: &mut Pair,
        twin: &mut Pair,
        prepare: impl Fn(&mut Connection),
    ) -> (TxOutcome, Vec<SentDatagram>, Shapes, Shapes) {
        let limits = unbounded_limits(pair);
        let server = pair.server.conn_mut();
        prepare(server);
        let mut sink = VecSink::new(1500);
        let out = server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        let datagrams = sink.take();
        let at_once = shapes(server, &datagrams);

        let single = TxLimits {
            max_segments: 1,
            ..twin.limits()
        };
        let server = twin.server.conn_mut();
        prepare(server);
        let mut sink = VecSink::new(1500);
        let attempts = (0..100)
            .take_while(|_| {
                server
                    .poll_transmit(&single, &mut sink, &mut InlineSealer, None)
                    .datagrams
                    > 0
            })
            .count();
        assert!(attempts < 100, "attempts of one datagram did not run out");
        let one_by_one = shapes(server, &sink.take());
        (out, datagrams, at_once, one_by_one)
    }

    #[test]
    fn credit_running_out_mid_attempt_sends_stream_data_blocked_in_the_next_datagram() {
        // The client lets each server stream send 6,000 bytes, about five datagrams.
        let quiet = || {
            let setup = Setup {
                client_transport: TransportConfig::builder()
                    .max_stream_data_uni(6_000)
                    .build()
                    .unwrap(),
                server_transport: TransportConfig::builder()
                    .initial_window(64)
                    .build()
                    .unwrap(),
                ..Setup::default()
            };
            let (_, mut pair) = handshake(setup.pair());
            pair.run(pair.now + LIMIT);
            pair
        };
        let (mut pair, mut twin) = (quiet(), quiet());
        let stage = |conn: &mut Connection| {
            let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
            let mut bulk = Bytes::from(pattern(32 * 1024));
            assert_eq!(conn.stream(id).unwrap().send(&mut bulk), Ok(6_000));
        };
        let (out, datagrams, at_once, one_by_one) =
            in_one_attempt_and_one_by_one(&mut pair, &mut twin, stage);
        let server = pair.server.conn();
        let carries = |datagram: &SentDatagram, wanted: &dyn Fn(&Frame<'_>) -> bool| {
            open_own_one_rtt(server, &datagram.data)
                .iter()
                .any(|plaintext| frames(plaintext).iter().any(wanted))
        };
        // The datagram that spends the last byte of the stream's credit comes after full ones.
        let last = datagrams
            .iter()
            .position(|datagram| {
                carries(datagram, &|frame| {
                    matches!(frame, Frame::Stream { offset, data, .. }
                        if offset.into_inner() + data.len() as u64 == 6_000)
                })
            })
            .expect("a datagram with the stream's last byte of credit");
        assert!(last >= 2, "the credit ran out in datagram {last}");
        let blocked = |frame: &Frame<'_>| match frame {
            Frame::StreamDataBlocked { limit, .. } => limit.into_inner() == 6_000,
            _ => false,
        };
        assert!(
            datagrams
                .get(last + 1)
                .is_some_and(|next| carries(next, &blocked)),
            "the datagram after the one that spent the credit does not carry STREAM_DATA_BLOCKED, \
             in an attempt that sent {} datagrams and stopped at {:?}: {at_once:?}",
            datagrams.len(),
            out.stop
        );
        assert_eq!(
            at_once, one_by_one,
            "one attempt does not send what attempts of one datagram send"
        );
    }

    #[test]
    fn closing_at_the_confidentiality_limit_mid_attempt_sends_what_one_datagram_attempts_send() {
        // An MVFST connection does not initiate key updates, so it closes at 0.8 of the limit.
        let quiet = || {
            let transport = TransportConfig::builder()
                .initial_window(64)
                .build()
                .unwrap();
            let setup = Setup {
                client_versions: vec![Version::MVFST],
                server_versions: vec![Version::V1, Version::MVFST],
                ..Setup::default()
            }
            .transport(transport);
            let (_, mut pair) = handshake(setup.pair());
            pair.run(pair.now + LIMIT);
            pair
        };
        let (mut pair, mut twin) = (quiet(), quiet());
        // Five more packets reach 80 of a limit of 100.
        let near_the_limit = |conn: &mut Connection| {
            assert_eq!(conn.version, Version::MVFST);
            let phases = conn.key_phases.as_mut().unwrap();
            phases.confidentiality_limit = 100;
            phases.sealed = 75;
            stage_bulk(conn);
        };
        let (out, datagrams, at_once, one_by_one) =
            in_one_attempt_and_one_by_one(&mut pair, &mut twin, near_the_limit);
        let server = pair.server.conn();
        let sent: Vec<Vec<Vec<u8>>> = datagrams
            .iter()
            .map(|datagram| open_own_one_rtt(server, &datagram.data))
            .collect();
        let carries = |packets: &[Vec<u8>], wanted: &dyn Fn(&Frame<'_>) -> bool| {
            packets
                .iter()
                .any(|plaintext| frames(plaintext).iter().any(wanted))
        };
        let stream = |frame: &Frame<'_>| matches!(frame, Frame::Stream { .. });
        let close = |frame: &Frame<'_>| {
            matches!(frame, Frame::ConnectionClose { error_code, .. }
                if *error_code == TransportErrorCode::AEAD_LIMIT_REACHED)
        };
        // The fifth datagram's commit closes the connection, and the sixth carries the CLOSE.
        assert!(
            matches!(&sent[..], [bulk @ .., last] if bulk.len() == 5
                && bulk.iter().all(|packets| carries(packets, &stream) && !carries(packets, &close))
                && carries(last, &close)),
            "not five datagrams of STREAM bytes and then the CONNECTION_CLOSE, in an attempt that \
             stopped at {:?}: {at_once:?}",
            out.stop
        );
        assert_eq!(
            at_once, one_by_one,
            "one attempt does not send what attempts of one datagram send"
        );
    }

    #[test]
    fn a_joiner_never_comes_ahead_of_crypto_data_a_later_datagram_carries() {
        let after = |space: Space, mut plan: [Option<usize>; 3], left: usize, crypto: &[Space]| {
            keep_joiners(&mut plan, space, left, |space| crypto.contains(&space));
            plan
        };
        let kept = |plan, left, crypto: &[Space]| after(Space::Initial, plan, left, crypto);
        let plan = [Some(60), Some(50), Some(40)];
        // The Initial packet took all its CRYPTO data and left room for both joiners.
        assert_eq!(kept(plan, 90, &[Space::Handshake]), plan);
        // CRYPTO data left in the Initial packet's space holds both back.
        assert_eq!(
            kept(plan, 90, &[Space::Initial, Space::Handshake]),
            [Some(60), None, None]
        );
        // Room for the Handshake joiner only.
        assert_eq!(
            kept(plan, 89, &[Space::Handshake]),
            [Some(60), Some(50), None]
        );
        // The 1-RTT joiner fits where the Handshake one does not, but the Handshake CRYPTO data
        // goes in a later datagram, so it waits too; without that data it joins.
        assert_eq!(kept(plan, 45, &[Space::Handshake]), [Some(60), None, None]);
        assert_eq!(kept(plan, 45, &[]), [Some(60), None, Some(40)]);
        // The same holds for a Handshake packet that was not planned.
        let without_handshake = [Some(60), None, Some(40)];
        assert_eq!(
            kept(without_handshake, 90, &[Space::Handshake]),
            [Some(60), None, None]
        );
        assert_eq!(kept(without_handshake, 90, &[]), without_handshake);
        // And for Initial CRYPTO data left out of a datagram that a Handshake packet starts.
        let from_handshake = [None, Some(50), Some(40)];
        assert_eq!(
            after(Space::Handshake, from_handshake, 90, &[Space::Initial]),
            [None, Some(50), None]
        );
        assert_eq!(
            after(Space::Handshake, from_handshake, 90, &[]),
            from_handshake
        );
    }

    #[test]
    fn an_unpaced_datagram_in_a_paced_run_takes_no_tokens_and_counts_toward_its_burst() {
        let release = crate::recovery::test_epoch();
        let mut run = Run {
            path: PathId(0),
            first_tx: 0,
            segments: 0,
            segment_size: 0,
            class: TxClass::Urgent,
            release,
            paced: true,
            room: 44,
            paced_bytes: 0,
            charged_bytes: 0,
            charged: 0,
        };
        // An ACK-only datagram, then paced ones, in a burst of 5.
        run.add(1200, false, false);
        for _ in 0..3 {
            run.add(1200, true, true);
        }
        assert!(!run.is_full(5));
        run.add(1200, true, true);
        assert!(run.is_full(5));
        assert_eq!((run.segments, run.paced_bytes), (5, 4 * 1200));
        assert_eq!((run.segment_size, run.release), (1200, release));
        // It holds at most the datagrams the attempt had room for.
        let narrow = Run { room: 3, ..run };
        assert!(narrow.is_full(44));
        // An unpaced run is not limited to a burst.
        let unpaced = Run {
            paced: false,
            ..run
        };
        assert!(!unpaced.is_full(5));
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "before the attempt's reading")]
    fn closing_a_run_released_before_the_attempts_reading_is_a_bug() {
        use crate::testing::VecSink;

        // The pacer never releases a run before the reading it is given, so the run is made by
        // hand, with one datagram in the sink.
        let (_, mut pair) = handshake(Setup::default().pair());
        let release = pair.now;
        let conn = pair.server.conn_mut();
        let mut sink = VecSink::new(1500);
        assert!(sink.next_segment(1200, TxClass::Data).is_some());
        sink.end_segment(1200);
        let mut run = Some(Run {
            path: PathId(0),
            first_tx: conn.tx_seq,
            segments: 1,
            segment_size: 1200,
            class: TxClass::Data,
            release,
            paced: false,
            room: 1,
            paced_bytes: 0,
            charged_bytes: 0,
            charged: 0,
        });
        let mut out = TxOutcome {
            datagrams: 1,
            bytes: 1200,
            stop: Stop::Idle,
            pacing_at: None,
            ahead: None,
            due: false,
            cwnd_blocked: false,
            tracked_packets: 0,
            tracked_bytes: 0,
        };
        conn.end_run(
            &mut sink,
            &mut run,
            None,
            release + Duration::from_nanos(1),
            &mut out,
        );
    }

    /// A sink that reads a test counter each time it takes a datagram.
    struct ReadingSink {
        sink: VecSink,
        read: fn() -> u64,
        readings: Vec<u64>,
    }

    impl SegmentSink for ReadingSink {
        fn next_segment(&mut self, max_len: u16, class: TxClass) -> Option<(SlotId, &mut [u8])> {
            self.sink.next_segment(max_len, class)
        }

        fn end_segment(&mut self, len: u16) {
            if len > 0 {
                self.readings.push((self.read)());
            }
            self.sink.end_segment(len);
        }

        fn end_run(&mut self, meta: TxMeta) {
            self.sink.end_run(meta);
        }
    }

    /// Makes one attempt on `conn` within `limits`. Returns its outcome, its datagrams, the full
    /// scans for a start it had made when it took each datagram, and those it made in all.
    fn full_scans_by_datagram(
        conn: &mut Connection,
        limits: &TxLimits,
    ) -> (TxOutcome, Vec<SentDatagram>, Vec<u64>, u64) {
        let mut sink = ReadingSink {
            sink: VecSink::new(1500),
            read: full_scans::read,
            readings: Vec::new(),
        };
        full_scans::reset();
        let out = conn.poll_transmit(limits, &mut sink, &mut InlineSealer, None);
        let in_attempt = full_scans::read();
        (out, sink.sink.take(), sink.readings, in_attempt)
    }

    /// Returns the limits of an attempt at `pair`'s current time that sends at most 40 datagrams.
    fn forty_datagrams(pair: &Pair) -> TxLimits {
        TxLimits {
            max_segments: 40,
            ..pair.limits()
        }
    }

    /// Opens a unidirectional stream of `order` on `conn` and stages `len` bytes on it.
    fn stage_on_new_stream(conn: &mut Connection, order: SendOrder, len: usize) {
        let id = conn.open_stream(Dir::Uni, order).unwrap();
        let mut bytes = Bytes::from(pattern(len));
        assert_eq!(conn.stream(id).unwrap().send(&mut bytes), Ok(len));
    }

    /// Returns whether each of `datagrams` fills its slot.
    fn all_full(datagrams: &[SentDatagram]) -> bool {
        datagrams
            .iter()
            .all(|datagram| datagram.data.len() == usize::from(MIN_DATAGRAM))
    }

    /// Returns the stream of the first STREAM frame in each of `datagrams`, which `conn` sent.
    fn first_streams(conn: &Connection, datagrams: &[SentDatagram]) -> Vec<Option<StreamId>> {
        datagrams
            .iter()
            .map(|datagram| {
                open_own_one_rtt(conn, &datagram.data)
                    .iter()
                    .find_map(|plaintext| {
                        frames(plaintext).into_iter().find_map(|frame| match frame {
                            Frame::Stream { id, .. } => Some(id),
                            _ => None,
                        })
                    })
            })
            .collect()
    }

    #[test]
    fn a_bulk_attempt_of_forty_full_datagrams_scans_for_a_start_once() {
        let mut pair = quiet_bulk_pair();
        let (unbounded, forty) = (unbounded_limits(&pair), forty_datagrams(&pair));
        let server = pair.server.conn_mut();
        // A PING takes the ACK of what the server has received, so that the datagrams of the bulk
        // attempt hold only STREAM bytes.
        server.ping();
        server.poll_transmit(&unbounded, &mut VecSink::new(1500), &mut InlineSealer, None);
        // 64 KiB take more than 40 full datagrams.
        stage_on_new_stream(server, ORDER, 64 * 1024);
        let (out, datagrams, scans, in_attempt) = full_scans_by_datagram(server, &forty);
        assert_eq!((out.stop, datagrams.len()), (Stop::BatchFull, 40));
        assert!(
            all_full(&datagrams),
            "a datagram of the bulk attempt is not full"
        );
        let first = open_own_one_rtt(server, &datagrams[0].data);
        let only_stream =
            |plaintext: &[u8]| matches!(frames(plaintext)[..], [Frame::Stream { .. }]);
        assert!(
            matches!(&first[..], [plaintext] if only_stream(plaintext)),
            "the first datagram holds more than STREAM bytes"
        );
        // The first datagram's start comes from a full scan. Each later start, and the one the
        // attempt finds once it has sent 40 datagrams, continues from the full datagram before it,
        // which Scheduled started.
        assert_eq!(
            (scans, in_attempt),
            (vec![1; 40], 1),
            "full scans for a start made by the time each of 40 full datagrams was taken, and in \
             the attempt"
        );
        assert_eq!(
            server.sources.fills_without_room, 0,
            "a source was offered a packet without room in it"
        );
    }

    #[test]
    fn a_bulk_attempt_of_forty_full_datagrams_that_an_ack_joins_scans_for_a_start_once() {
        let mut pair = quiet_bulk_pair();
        // A PING from the client leaves the server's ACK of it to join the next datagram, as an
        // ACK joins the first datagram of a bulk sender's attempts between which ACKs arrive.
        pair.client.conn_mut().ping();
        let data = Space::Data.index();
        assert!(
            pair.run_until(pair.now + LIMIT, |pair| {
                pair.server.conn().sources.ack[data].deadline().is_some()
            }),
            "the server does not delay its ACK of the PING"
        );
        let forty = forty_datagrams(&pair);
        let server = pair.server.conn_mut();
        stage_on_new_stream(server, ORDER, 64 * 1024);
        let (out, datagrams, scans, in_attempt) = full_scans_by_datagram(server, &forty);
        assert_eq!((out.stop, datagrams.len()), (Stop::BatchFull, 40));
        assert!(
            all_full(&datagrams),
            "a datagram of the bulk attempt is not full"
        );
        let first = open_own_one_rtt(server, &datagrams[0].data);
        assert!(
            first
                .iter()
                .any(|plaintext| matches!(frames(plaintext)[..], [Frame::Ack(_), ..])),
            "the ACK did not join the first datagram"
        );
        // Sealing the ACK leaves only its own source with less to send, so each later start, and
        // the one the attempt finds once it has sent 40 datagrams, continues from the full datagram
        // before it, as without the ACK.
        assert_eq!(
            (scans, in_attempt),
            (vec![1; 40], 1),
            "full scans for a start made by the time each of 40 full datagrams was taken, and in \
             the attempt"
        );
        assert_eq!(
            server.sources.fills_without_room, 0,
            "a source was offered a packet without room in it"
        );
    }

    #[test]
    fn the_full_scans_counted_are_the_scans_for_a_start_made() {
        let mut pair = quiet_bulk_pair();
        let (unbounded, forty) = (unbounded_limits(&pair), forty_datagrams(&pair));
        let server = pair.server.conn_mut();
        server.take_counters();
        full_scans::reset();
        // A PING alone, a bulk attempt cut short at 40 datagrams, the rest of the bulk, and an
        // attempt with nothing to send.
        server.ping();
        server.poll_transmit(&unbounded, &mut VecSink::new(1500), &mut InlineSealer, None);
        stage_on_new_stream(server, ORDER, 64 * 1024);
        let out = server.poll_transmit(&forty, &mut VecSink::new(1500), &mut InlineSealer, None);
        assert_eq!(out.stop, Stop::BatchFull);
        server.poll_transmit(&unbounded, &mut VecSink::new(1500), &mut InlineSealer, None);
        let out =
            server.poll_transmit(&unbounded, &mut VecSink::new(1500), &mut InlineSealer, None);
        assert_eq!(out.datagrams, 0, "the last attempt has nothing to send");
        let server_scans = full_scans::read();
        let server_counted = u64::from(server.take_counters().full_scans);
        assert!(
            server_scans >= 4,
            "{server_scans} full scans in four attempts"
        );
        // Both sides' attempts as the acknowledgments go back and forth.
        pair.client.conn_mut().take_counters();
        full_scans::reset();
        pair.run(pair.now + LIMIT);
        let pair_scans = full_scans::read();
        let pair_counted = u64::from(pair.server.conn_mut().take_counters().full_scans)
            + u64::from(pair.client.conn_mut().take_counters().full_scans);
        assert!(pair_scans > 0, "the pair made no full scan");
        assert_eq!(
            (server_counted, pair_counted),
            (server_scans, pair_scans),
            "full scans counted, in the server's attempts and in the pair's"
        );
    }

    /// An incremental order in the default bucket.
    const INCREMENTAL: SendOrder = SendOrder {
        incremental: true,
        ..ORDER
    };

    #[test]
    fn incremental_streams_take_turns_in_one_attempt_as_in_attempts_of_one_datagram() {
        let (mut pair, mut twin) = (quiet_bulk_pair(), quiet_bulk_pair());
        let stage_two = |conn: &mut Connection| {
            for _ in 0..2 {
                stage_on_new_stream(conn, INCREMENTAL, 16 * 1024);
            }
        };
        let (out, datagrams, at_once, one_by_one) =
            in_one_attempt_and_one_by_one(&mut pair, &mut twin, stage_two);
        assert_eq!(out.stop, Stop::Idle);
        // The streams take turns of one full datagram, so each full datagram after the first starts
        // with the other stream than the one before it.
        let turns = first_streams(pair.server.conn(), &datagrams[..20]);
        assert!(
            all_full(&datagrams[..20])
                && turns.iter().all(Option::is_some)
                && turns.windows(2).all(|two| two[0] != two[1]),
            "the first 20 datagrams are not full datagrams of two streams in turn: {at_once:?}"
        );
        assert_eq!(
            at_once, one_by_one,
            "one attempt does not send what attempts of one datagram send"
        );
    }

    #[test]
    fn credit_running_out_in_a_full_datagram_sends_stream_data_blocked_in_the_next_one() {
        // The client lets each server stream send 6,000 bytes, about five datagrams.
        let quiet = || {
            let setup = Setup {
                client_transport: TransportConfig::builder()
                    .max_stream_data_uni(6_000)
                    .build()
                    .unwrap(),
                server_transport: TransportConfig::builder()
                    .initial_window(64)
                    .build()
                    .unwrap(),
                ..Setup::default()
            };
            let (_, mut pair) = handshake(setup.pair());
            pair.run(pair.now + LIMIT);
            pair
        };
        let (mut pair, mut twin) = (quiet(), quiet());
        // Two streams in wire order. The bytes of the second fill the datagram in which the first
        // spends its last byte of credit, so that full datagram leaves STREAM_DATA_BLOCKED due.
        let stage_two = |conn: &mut Connection| {
            for _ in 0..2 {
                let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
                let mut bulk = Bytes::from(pattern(32 * 1024));
                assert_eq!(conn.stream(id).unwrap().send(&mut bulk), Ok(6_000));
            }
        };
        let (out, datagrams, at_once, one_by_one) =
            in_one_attempt_and_one_by_one(&mut pair, &mut twin, stage_two);
        let server = pair.server.conn();
        let carries = |datagram: &SentDatagram, wanted: &dyn Fn(&Frame<'_>) -> bool| {
            open_own_one_rtt(server, &datagram.data)
                .iter()
                .any(|plaintext| frames(plaintext).iter().any(wanted))
        };
        let first = first_streams(server, &datagrams[..1])[0]
            .expect("a STREAM frame in the first datagram");
        let spent = datagrams
            .iter()
            .position(|datagram| {
                carries(datagram, &|frame| {
                    matches!(frame, Frame::Stream { id, offset, data, .. }
                        if *id == first && offset.into_inner() + data.len() as u64 == 6_000)
                })
            })
            .expect("a datagram with the first stream's last byte of credit");
        let second = |frame: &Frame<'_>| matches!(frame, Frame::Stream { id, .. } if *id != first);
        assert!(
            spent >= 2 && all_full(&datagrams[..=spent]) && carries(&datagrams[spent], &second),
            "the first stream's credit does not run out in a full datagram, after full ones, that \
             the second stream's bytes fill: {at_once:?}"
        );
        let blocked = |frame: &Frame<'_>| {
            matches!(frame, Frame::StreamDataBlocked { id, limit }
                if *id == first && limit.into_inner() == 6_000)
        };
        assert!(
            datagrams
                .get(spent + 1)
                .is_some_and(|next| carries(next, &blocked)),
            "the datagram after the full one that spent the credit does not carry \
             STREAM_DATA_BLOCKED, in an attempt that sent {} datagrams and stopped at {:?}: \
             {at_once:?}",
            datagrams.len(),
            out.stop
        );
        assert_eq!(
            at_once, one_by_one,
            "one attempt does not send what attempts of one datagram send"
        );
    }

    #[test]
    fn a_bulk_attempt_stops_where_the_window_runs_out_as_attempts_of_one_datagram_do() {
        let quiet = || {
            let (_, mut pair) = handshake(Setup::default().pair());
            pair.run(pair.now + LIMIT);
            pair
        };
        let (mut pair, mut twin) = (quiet(), quiet());
        let (out, datagrams, at_once, one_by_one) =
            in_one_attempt_and_one_by_one(&mut pair, &mut twin, stage_bulk);
        // The initial window of 10 datagrams runs out after full datagrams that Scheduled started,
        // so the start that would follow the last of them does not pass the window.
        assert!(
            out.stop == Stop::Cwnd && datagrams.len() >= 3 && all_full(&datagrams),
            "the attempt did not send full datagrams until the window ran out: {at_once:?}, \
             stopped at {:?}",
            out.stop
        );
        assert_eq!(
            at_once, one_by_one,
            "one attempt does not send what attempts of one datagram send"
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "a continued start differs from the one a full scan finds")]
    fn a_continued_start_that_a_full_scan_does_not_find_panics_in_debug_builds() {
        let mut pair = quiet_bulk_pair();
        let now = pair.now;
        let server = pair.server.conn_mut();
        stage_bulk(server);
        let joins = JoinLimits {
            skipped: SourceSet::default(),
            empty: SourceSet::default(),
            grant: true,
            pacing: None,
            hold: Hold::Pacing,
        };
        let scan = server.scan(now, PathId(0), &joins, false, None);
        let start = scan.start.expect("a candidate that starts a datagram");
        assert_eq!(start.cand.class, Class::NewStream);
        // A stale candidate: lost bytes, where the stream has only new bytes to send.
        let stale = Scan {
            start: Some(StartCand {
                cand: Candidate {
                    class: Class::Lost,
                    ..start.cand
                },
                ..start
            }),
            ..scan
        };
        server.assert_continued(&stale, now, &joins, false);
    }

    /// A sealer that seals as [`InlineSealer`] does, and first reads each packet's plaintext to
    /// record its length and whether one of its frames is ack-eliciting.
    #[derive(Default)]
    struct Reading(Vec<(u16, bool)>);

    impl Sealer for Reading {
        fn seal(&mut self, job: SealJob<'_>, pkt: &mut [u8]) -> Result<(), SealError> {
            let plaintext = &pkt[usize::from(job.hdr_len)..usize::from(job.len) - TAG_LEN];
            let eliciting =
                Frames::new(plaintext).any(|frame| frame.unwrap().kind().is_ack_eliciting());
            self.0.push((job.len, eliciting));
            InlineSealer.seal(job, pkt)
        }
    }

    /// Makes a transmit attempt of `conn` at `now` and hands its datagrams to `peer`, from `src`.
    /// Checks that the outcome counts the packets the sealer read an ack-eliciting frame in and
    /// their lengths, and returns the outcome and what the sealer read.
    fn attempt_into(
        conn: &mut Connection,
        peer: &mut Connection,
        now: Instant,
        src: SocketAddr,
    ) -> (TxOutcome, Vec<(u16, bool)>) {
        let mut sink = VecSink::new(1500);
        let mut sealer = Reading::default();
        let outcome = conn.poll_transmit(&limits(now), &mut sink, &mut sealer, None);
        let packets = sealer.0;
        let eliciting = packets.iter().filter(|(_, eliciting)| *eliciting);
        assert_eq!(
            (outcome.tracked_packets, outcome.tracked_bytes),
            (
                eliciting.clone().count() as u32,
                eliciting.map(|(len, _)| u32::from(*len)).sum::<u32>()
            ),
            "{packets:?}"
        );
        for datagram in sink.take() {
            deliver(peer, now, src, datagram.data);
        }
        (outcome, packets)
    }

    #[test]
    fn an_attempt_counts_the_packets_with_an_ack_eliciting_frame_and_their_bytes() {
        let transport = TransportConfig::builder()
            .ack_policy(every_other_packet())
            .build()
            .unwrap();
        let Accepted {
            now,
            mut client,
            mut server,
        } = accepted(&Setup::default().transport(transport));
        let (outcome, packets) = attempt_into(&mut server, &mut client, now, server_addr());
        assert!(outcome.tracked_packets > 0, "{packets:?}");
        // The client's second flight coalesces its ACK-only Initial with a Handshake packet.
        let (outcome, packets) = attempt_into(&mut client, &mut server, now, client_addr());
        assert_eq!(outcome.datagrams, 1, "{packets:?}");
        assert!(
            packets.iter().any(|(_, eliciting)| !eliciting)
                && packets.iter().any(|(_, eliciting)| *eliciting),
            "{packets:?}"
        );
        attempt_into(&mut server, &mut client, now, server_addr());
        attempt_into(&mut client, &mut server, now, client_addr());
        let id = client.open_stream(Dir::Uni, ORDER).unwrap();
        let mut data = Bytes::from(pattern(10_000));
        assert_eq!(client.stream(id).unwrap().send(&mut data), Ok(10_000));
        let (outcome, packets) = attempt_into(&mut client, &mut server, now, client_addr());
        assert!(
            outcome.tracked_packets >= 8 && packets.iter().all(|(_, eliciting)| *eliciting),
            "{packets:?}"
        );
        // The server has nothing to send but the acknowledgment of the data.
        let (outcome, packets) = attempt_into(&mut server, &mut client, now, server_addr());
        assert!(outcome.datagrams > 0, "the server acknowledges the data");
        assert_eq!(
            (outcome.tracked_packets, outcome.tracked_bytes),
            (0, 0),
            "{packets:?}"
        );
    }

    /// mvfst's default SCONE interval.
    const SCONE_INTERVAL: Duration = Duration::from_secs(20);

    /// Returns a pair of `setup` after its handshake, with a second for the deliveries and
    /// deadlines that follow it, at the time of its last event.
    fn scone_pair(setup: &Setup) -> Pair {
        let (_, mut pair) = handshake(setup.pair());
        pair.run(pair.now + Duration::from_secs(1));
        pair
    }

    /// Returns when the server of `pair` sent its first SCONE packet.
    fn first_scone_at(pair: &Pair) -> Instant {
        pair.server
            .sent
            .iter()
            .find(|(_, datagram)| scone_prefix(&datagram.data).is_some())
            .map(|(at, _)| *at)
            .expect("the server sent a SCONE packet")
    }

    /// Returns how many datagrams `peer` sent with a SCONE packet ahead of them.
    fn scone_count(peer: &Peer) -> usize {
        peer.sent
            .iter()
            .filter(|(_, datagram)| scone_prefix(&datagram.data).is_some())
            .count()
    }

    /// Makes an unpaced attempt of `conn` at `now` with slots of `slot` bytes; returns its outcome
    /// and its datagrams.
    fn send_at(conn: &mut Connection, now: Instant, slot: u16) -> (TxOutcome, Vec<SentDatagram>) {
        let mut sink = VecSink::new(slot);
        let lim = TxLimits {
            max_datagram: slot,
            ..limits(now)
        };
        let outcome = conn.poll_transmit(&lim, &mut sink, &mut InlineSealer, None);
        (outcome, sink.take())
    }

    /// Has `conn` send a PING at `now` and returns the one datagram that carries it.
    fn ping_at(conn: &mut Connection, now: Instant) -> SentDatagram {
        conn.ping();
        let sent = send_at(conn, now, 1500).1;
        let [datagram] = &sent[..] else {
            panic!("{} datagrams for a PING", sent.len());
        };
        datagram.clone()
    }

    /// Returns the Sent records in `tap`, each with its DETAIL extension.
    fn sent_with_detail(tap: &TapBuf) -> Vec<(Sent, SentDetail)> {
        let mut out = Vec::new();
        for group in tap.groups().filter(|group| group.header.kind == kind::SENT) {
            assert_ne!(group.header.flags & flags::DETAIL, 0, "{:?}", group.header);
            let (chunks, rest) = group
                .payload
                .as_chunks::<{ Sent::SIZE + SentDetail::SIZE }>();
            assert!(rest.is_empty(), "{:?}", group.header);
            out.extend(chunks.iter().map(|chunk| {
                (
                    Sent::decode(chunk),
                    SentDetail::decode(&chunk[Sent::SIZE..]),
                )
            }));
        }
        out
    }

    /// The frames of the 1-RTT PINGs a forged client sends: a PING, with PADDING that keeps the
    /// packet large enough to open.
    fn ping_frames() -> [u8; 40] {
        let mut frames = [0; 40];
        frames[0] = 0x01;
        frames
    }

    #[test]
    fn a_servers_first_1rtt_led_datagram_starts_with_a_scone_packet_to_a_client_that_takes_them() {
        let pair = scone_pair(&sending_scone(Some(SCONE_INTERVAL)));
        let server = pair.server.conn();
        let (_, first) = pair
            .server
            .sent
            .iter()
            .find(|(_, datagram)| one_rtt_led(&datagram.data))
            .expect("a datagram led by a 1-RTT packet");
        let data = &first.data;
        // FF: the long header form, the fixed bit and the six high bits of rate 127; EF7DC0FD:
        // the version that carries the rate's low bit.
        assert_eq!(data[..5], [0xff, 0xef, 0x7d, 0xc0, 0xfd]);
        let (dcid, scid) = (server.remote_cid(), server.local_cid);
        let scid_at = 6 + dcid.len();
        assert_eq!(usize::from(data[5]), dcid.len());
        assert_eq!(&data[6..scid_at], dcid.as_slice());
        assert_eq!(usize::from(data[scid_at]), scid.len());
        assert_eq!(
            &data[scid_at + 1..scid_at + 1 + scid.len()],
            scid.as_slice()
        );
        let len = check_scone_led(server, data);
        assert_eq!(len, scone_len(8, 8));
        // The short header behind it carries the same Destination Connection ID.
        assert_eq!(&data[len + 1..len + 1 + dcid.len()], dcid.as_slice());
        assert!(
            data.len() <= usize::from(server.mtu),
            "{} bytes in a slot of {}",
            data.len(),
            server.mtu
        );
        assert_eq!(open_own_one_rtt(server, &data[len..]).len(), 1);
    }

    #[test]
    fn a_scone_packet_counts_in_the_size_of_the_packet_behind_it_but_not_in_its_body() {
        for mtu in [1200, 1452] {
            let setup = Setup {
                server_transport: scone_server(
                    Some(SCONE_INTERVAL),
                    TransportConfig::builder().datagram_size(DatagramSize::Fixed(mtu)),
                ),
                ..sending_scone(None)
            };
            let mut pair = scone_pair(&setup);
            let due = first_scone_at(&pair) + SCONE_INTERVAL;
            let server = pair.server.conn_mut();
            server.set_tap_mask(mask::SENT | mask::DETAIL, due);
            let id = server.open_stream(Dir::Uni, ORDER).unwrap();
            let mut bytes = Bytes::from(pattern(usize::from(mtu)));
            assert_eq!(
                server.stream(id).unwrap().send(&mut bytes),
                Ok(usize::from(mtu))
            );
            let pn = server.recovery.space(Space::Data).next_pn();
            let in_flight = server.recovery.bytes_in_flight();
            let sent_bytes = server.stats().sent_bytes;
            let mut tap = TapBuf::default();
            let mut sink = VecSink::new(1500);
            let out =
                server.poll_transmit(&limits(due), &mut sink, &mut InlineSealer, Some(&mut tap));
            let datagrams = sink.take();
            let lens: Vec<usize> = datagrams.iter().map(|d| d.data.len()).collect();
            assert_eq!(lens.len(), 2, "{mtu}: {lens:?}");
            check_scone_led(server, &datagrams[0].data);
            assert_eq!(
                prefix_len(&datagrams[1].data),
                0,
                "{mtu}: only the first datagram carries a SCONE packet"
            );
            // The first datagram fills its slot, SCONE packet included, so the run goes on.
            assert_eq!(lens[0], usize::from(mtu));
            let meta = datagrams[0].meta;
            assert_eq!(datagrams[1].meta.tx, meta.tx, "{mtu}: one run");
            assert_eq!(
                (usize::from(meta.segments), usize::from(meta.segment_size)),
                (2, lens[0])
            );
            let total: usize = lens.iter().sum();
            assert_eq!(
                (
                    out.bytes as usize,
                    out.tracked_packets,
                    out.tracked_bytes as usize
                ),
                (total, 2, total),
                "{mtu}"
            );
            assert_eq!(server.recovery.bytes_in_flight() - in_flight, total as u64);
            assert_eq!(server.stats().sent_bytes - sent_bytes, total as u64);
            let records = sent_with_detail(&tap);
            assert_eq!(records.len(), 2, "{mtu}");
            let mut through = sent_bytes;
            for (i, (datagram, (record, detail))) in datagrams.iter().zip(&records).enumerate() {
                let len = datagram.data.len();
                assert!(len <= usize::from(mtu), "{mtu}: {len}");
                let pn = pn + i as u64;
                let packet = server.recovery.space(Space::Data).get(pn).unwrap();
                assert_eq!(
                    usize::from(packet.size),
                    len,
                    "{mtu}: packet {pn} in recovery"
                );
                assert_eq!(
                    (record.pn, usize::from(record.size)),
                    (pn, len),
                    "{mtu}: its Sent record"
                );
                through += len as u64;
                assert_eq!(detail.total_bytes_sent, through, "{mtu}: packet {pn}");
                let prefix = prefix_len(&datagram.data);
                let [plaintext] = &open_own_one_rtt(server, &datagram.data[prefix..])[..] else {
                    panic!("{mtu}: not one 1-RTT packet behind the SCONE packet");
                };
                assert_eq!(
                    usize::from(detail.body_size),
                    plaintext.len(),
                    "{mtu}: the body of packet {pn}"
                );
            }
        }
    }

    #[test]
    fn a_build_that_yields_no_packet_leaves_the_scone_packet_due_and_uncounted() {
        let mut pair = scone_pair(&sending_scone(Some(SCONE_INTERVAL)));
        let due = first_scone_at(&pair) + SCONE_INTERVAL;
        let server = pair.server.conn_mut();
        server.take_counters();
        server.ping();
        let joins = JoinLimits {
            skipped: SourceSet::default(),
            empty: SourceSet::default(),
            grant: true,
            pacing: None,
            hold: Hold::Pacing,
        };
        let start = server
            .scan(due, PathId(0), &joins, false, None)
            .start
            .expect("the PING starts a datagram");
        assert_eq!((start.source, start.space), (SourceId::Ping, Space::Data));
        // The build may take no source, as an attempt's later datagrams may not take the sources
        // whose starts came out empty, so it writes no packet.
        let mut skipped = SourceSet::default();
        for id in SourceId::ORDER {
            skipped.insert(id);
        }
        let (tx_seq, sent_bytes) = (server.tx_seq, server.stats().sent_bytes);
        let mut buf = vec![0; usize::from(server.mtu)];
        let outcome = server.build::<false, _>(
            Times {
                now: due,
                release: due,
            },
            start,
            &JoinLimits { skipped, ..joins },
            SlotId(1),
            &mut buf,
            &mut InlineSealer,
            None,
            false,
        );
        assert!(matches!(outcome, Outcome::Empty), "{outcome:?}");
        assert_eq!(
            (server.tx_seq, server.stats().sent_bytes),
            (tx_seq, sent_bytes)
        );
        assert_eq!(server.take_counters().scone_packets_sent, 0);
        let next = ping_at(server, due);
        check_scone_led(server, &next.data);
        assert_eq!(server.take_counters().scone_packets_sent, 1);
    }

    #[test]
    fn a_datagram_its_sealer_refuses_leaves_the_scone_packet_due_and_uncounted() {
        let mut pair = scone_pair(&sending_scone(Some(SCONE_INTERVAL)));
        let due = first_scone_at(&pair) + SCONE_INTERVAL;
        let server = pair.server.conn_mut();
        server.take_counters();
        server.ping();
        let mut sink = VecSink::new(1500);
        let refused = server.poll_transmit(&limits(due), &mut sink, &mut Refusing, None);
        assert_eq!((refused.datagrams, refused.stop), (0, Stop::Inconsistent));
        assert!(sink.take().is_empty());
        assert_eq!(server.take_counters().scone_packets_sent, 0);
        let next = ping_at(server, due);
        check_scone_led(server, &next.data);
        assert_eq!(server.take_counters().scone_packets_sent, 1);
    }

    #[test]
    fn a_slot_without_room_for_the_scone_packet_and_the_smallest_packet_keeps_it_due() {
        let mut pair = scone_pair(&sending_scone(Some(SCONE_INTERVAL)));
        let due = first_scone_at(&pair) + SCONE_INTERVAL;
        let server = pair.server.conn_mut();
        let len = scone_len(server.remote_cid().len(), server.local_cid.len());
        // The room of a 1-RTT packet that holds only a PING, the PING's start.
        let smallest = server.packet_room(Space::Data, PathId(0), 1);
        let slot = u16::try_from(len + smallest).unwrap();
        server.ping();
        let sent = send_at(server, due, slot - 1).1;
        let [short] = &sent[..] else {
            panic!("{} datagrams in slots of {}", sent.len(), slot - 1);
        };
        assert_eq!(prefix_len(&short.data), 0, "a slot of {} bytes", slot - 1);
        let plaintexts = open_own_one_rtt(server, &short.data);
        assert!(
            plaintexts.iter().any(|plaintext| frames(plaintext)
                .iter()
                .any(|frame| matches!(frame, Frame::Ping))),
            "the PING goes without the SCONE packet"
        );
        server.ping();
        let sent = send_at(server, due, slot).1;
        let [fits] = &sent[..] else {
            panic!("{} datagrams in slots of {slot}", sent.len());
        };
        check_scone_led(server, &fits.data);
        assert!(fits.data.len() <= usize::from(slot));
    }

    #[test]
    fn a_server_sends_no_scone_packet_to_a_client_that_did_not_send_scone_supported() {
        let interval = Some(Duration::ZERO);
        let listed = scone_pair(&sending_scone(interval));
        assert!(scone_count(&listed.server) > 0, "the client that lists it");
        let mut unlisted = scone_pair(&Setup {
            client_transport: Arc::new(TransportConfig::default()),
            ..sending_scone(interval)
        });
        let now = unlisted.now;
        assert!(
            unlisted
                .server
                .sent
                .iter()
                .any(|(_, d)| one_rtt_led(&d.data))
        );
        assert_eq!(scone_count(&unlisted.server), 0);
        let pinged = ping_at(unlisted.server.conn_mut(), now);
        assert_eq!(prefix_len(&pinged.data), 0);
    }

    #[test]
    fn a_server_without_a_scone_interval_sends_no_scone_packet() {
        let configured = scone_pair(&sending_scone(Some(Duration::ZERO)));
        assert!(scone_count(&configured.server) > 0, "the configured server");
        let mut unconfigured = scone_pair(&sending_scone(None));
        let now = unconfigured.now;
        assert!(
            unconfigured
                .server
                .sent
                .iter()
                .any(|(_, d)| one_rtt_led(&d.data))
        );
        assert_eq!(scone_count(&unconfigured.server), 0);
        let pinged = ping_at(unconfigured.server.conn_mut(), now);
        assert_eq!(prefix_len(&pinged.data), 0);
    }

    #[test]
    fn a_client_with_a_scone_interval_sends_no_scone_packet() {
        // Each side has an interval and lists scone_supported: only the server sends.
        let both =
            scone_client(TransportConfig::builder().scone_send_interval(Some(Duration::ZERO)));
        let mut pair = scone_pair(&Setup::default().transport(both));
        let now = pair.now;
        assert!(scone_count(&pair.server) > 0, "the server");
        assert!(pair.client.sent.iter().any(|(_, d)| one_rtt_led(&d.data)));
        assert_eq!(scone_count(&pair.client), 0, "the client");
        let pinged = ping_at(pair.client.conn_mut(), now);
        assert_eq!(prefix_len(&pinged.data), 0);
    }

    #[test]
    fn a_1rtt_packet_in_a_datagram_led_by_a_handshake_packet_carries_no_scone_packet() {
        // The server's application writes when the 1-RTT keys arrive, so its first flight carries
        // 1-RTT data behind its Handshake packet.
        let setup = Setup {
            server_transport: scone_server(
                Some(SCONE_INTERVAL),
                TransportConfig::builder().hold_at_write_keys(true),
            ),
            ..sending_scone(None)
        };
        let (epoch, mut pair) = start(setup.pair());
        assert!(pair.run_until(epoch + LIMIT, |pair| {
            pair.server.has_event(&ConnEvent::WriteKeysReady)
        }));
        let server = pair.server.conn_mut();
        let id = server.open_stream(Dir::Uni, ORDER).unwrap();
        let mut bytes = Bytes::from_static(&[7; 100]);
        assert_eq!(server.stream(id).unwrap().send(&mut bytes), Ok(100));
        server.release_write_keys_hold();
        assert!(pair.handshake(epoch + LIMIT));
        pair.run(pair.now + Duration::from_secs(1));
        let server = pair.server.conn();
        let sent: Vec<&[u8]> = pair.server.sent.iter().map(|(_, d)| &d.data[..]).collect();
        let joined = sent
            .iter()
            .position(|d| !one_rtt_led(d) && packet_types(d).contains(&PacketType::OneRtt))
            .expect("a 1-RTT packet behind a Handshake packet");
        let first = sent
            .iter()
            .position(|d| one_rtt_led(d))
            .expect("a datagram led by a 1-RTT packet");
        assert!(joined < first, "the joined 1-RTT packet goes first");
        check_scone_led(server, sent[first]);
        for datagram in &sent {
            if scone_prefix(datagram).is_some() {
                check_scone_led(server, datagram);
            }
        }
    }

    #[test]
    fn a_datagram_carrying_connection_close_carries_no_scone_packet() {
        let mut pair = scone_pair(&sending_scone(Some(Duration::ZERO)));
        let now = pair.now;
        let server = pair.server.conn_mut();
        // With an interval of zero, every 1-RTT-led datagram carries one.
        let datagram = ping_at(server, now);
        check_scone_led(server, &datagram.data);
        server.close(now, AppCode::from_u32(1), Bytes::new());
        let closes = send_at(server, now, 1500).1;
        assert!(!closes.is_empty(), "the CONNECTION_CLOSE");
        for datagram in &closes {
            assert_eq!(prefix_len(&datagram.data), 0);
            let plaintexts = open_own_one_rtt(server, &datagram.data);
            assert!(
                plaintexts.iter().any(|plaintext| frames(plaintext)
                    .iter()
                    .any(|frame| matches!(frame, Frame::ApplicationClose { .. }))),
                "a datagram without the CONNECTION_CLOSE"
            );
        }
    }

    #[test]
    fn a_server_sends_its_next_scone_packet_once_the_interval_has_passed() {
        let mut pair = scone_pair(&sending_scone(Some(SCONE_INTERVAL)));
        let first = first_scone_at(&pair);
        assert_eq!(
            scone_count(&pair.server),
            1,
            "one SCONE packet in the first second"
        );
        let server = pair.server.conn_mut();
        let early = ping_at(server, first + SCONE_INTERVAL - Duration::from_nanos(1));
        assert_eq!(
            prefix_len(&early.data),
            0,
            "1 ns before the interval passes"
        );
        let due = ping_at(server, first + SCONE_INTERVAL);
        check_scone_led(server, &due.data);
        let again = ping_at(server, first + SCONE_INTERVAL);
        assert_eq!(
            prefix_len(&again.data),
            0,
            "the interval runs from the last one"
        );
    }

    #[test]
    fn with_an_interval_of_zero_every_1rtt_led_datagram_carries_a_scone_packet() {
        let mut pair = scone_pair(&sending_scone(Some(Duration::ZERO)));
        stage_bulk(pair.server.conn_mut());
        pair.run(pair.now + LIMIT);
        let server = pair.server.conn();
        let led: Vec<&SentDatagram> = pair
            .server
            .sent
            .iter()
            .map(|(_, datagram)| datagram)
            .filter(|datagram| one_rtt_led(&datagram.data))
            .collect();
        // 32 KiB take at least 28 datagrams.
        assert!(led.len() >= 28, "{} datagrams", led.len());
        for datagram in led {
            check_scone_led(server, &datagram.data);
        }
    }

    #[test]
    fn with_the_longest_interval_a_server_sends_one_scone_packet_and_then_none() {
        let mut pair = scone_pair(&sending_scone(Some(Duration::MAX)));
        assert_eq!(scone_count(&pair.server), 1);
        let first = first_scone_at(&pair);
        let server = pair.server.conn_mut();
        for later in [first + SCONE_INTERVAL, first + Duration::from_secs(1 << 20)] {
            assert_eq!(prefix_len(&ping_at(server, later).data), 0);
        }
    }

    #[test]
    fn an_ack_only_datagram_carries_a_due_scone_packet_outside_the_bytes_in_flight() {
        let setup = Setup {
            server_transport: scone_server(
                Some(SCONE_INTERVAL),
                TransportConfig::builder().ack_policy(every_other_packet()),
            ),
            ..sending_scone(None)
        };
        let mut pair = scone_pair(&setup);
        let due = first_scone_at(&pair) + SCONE_INTERVAL;
        let client = pair.client.conn();
        let pings = [0, 1].map(|ahead| forge_one_rtt(client, ahead, &ping_frames()));
        let server = pair.server.conn_mut();
        for ping in pings {
            deliver(server, due, client_addr(), ping);
        }
        let pn = server.recovery.space(Space::Data).next_pn();
        let in_flight = server.recovery.bytes_in_flight();
        let sent_bytes = server.stats().sent_bytes;
        let (out, sent) = send_at(server, due, 1500);
        let [datagram] = &sent[..] else {
            panic!("{} datagrams for an ACK", sent.len());
        };
        let len = check_scone_led(server, &datagram.data);
        let [plaintext] = &open_own_one_rtt(server, &datagram.data[len..])[..] else {
            panic!("not one 1-RTT packet behind the SCONE packet");
        };
        let frames = frames(plaintext);
        assert!(
            frames.iter().all(|frame| !frame.kind().is_ack_eliciting()),
            "an ACK-only packet: {frames:?}"
        );
        let total = datagram.data.len();
        assert_eq!(
            (out.bytes as usize, out.tracked_packets, out.tracked_bytes),
            (total, 0, 0)
        );
        assert_eq!(server.recovery.bytes_in_flight(), in_flight);
        assert_eq!(server.stats().sent_bytes - sent_bytes, total as u64);
        let packet = server.recovery.space(Space::Data).get(pn).unwrap();
        assert_eq!(usize::from(packet.size), total);
    }

    #[test]
    fn a_probe_datagram_carries_a_due_scone_packet() {
        let mut pair = scone_pair(&sending_scone(Some(SCONE_INTERVAL)));
        let due = first_scone_at(&pair) + SCONE_INTERVAL;
        let server = pair.server.conn_mut();
        let pinged = ping_at(server, due - Duration::from_millis(1));
        assert_eq!(prefix_len(&pinged.data), 0, "not due yet");
        server.take_counters();
        let pto = server.next_deadline().expect("the PING's probe timeout");
        assert!(
            pto >= due,
            "the probe timeout comes {:?} before 20 s",
            due - pto
        );
        server.on_deadline(pto, None);
        assert_eq!(server.take_counters().ptos, 1);
        let pn = server.recovery.space(Space::Data).next_pn();
        let probes = send_at(server, pto, 1500).1;
        assert!(!probes.is_empty(), "a probe");
        check_scone_led(server, &probes[0].data);
        let packet = server.recovery.space(Space::Data).get(pn).unwrap();
        assert!(
            packet.flags.contains(SentFlags::PROBE),
            "{:?}",
            packet.flags
        );
        for later in &probes[1..] {
            assert_eq!(prefix_len(&later.data), 0);
        }
    }
}
