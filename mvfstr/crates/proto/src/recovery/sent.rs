/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Sent-packet tracking for one packet number space (RFC 9002).

#[cfg(test)]
use std::cell::Cell;
use std::collections::VecDeque;
use std::collections::vec_deque;
use std::fmt;
use std::ops::BitOr;
use std::ops::RangeInclusive;
use std::time::Duration;
use std::time::Instant;

use mvfstr_wire::StreamId;
use mvfstr_wire::TransportErrorCode;

use super::Space;
use crate::config::LossRecoveryRules;
use crate::transmit::TxSeqRange;

/// What a sent packet carried and counts toward (RFC 9002).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SentFlags(u8);

impl SentFlags {
    /// The packet carried an ack-eliciting frame.
    pub const ACK_ELICITING: SentFlags = SentFlags(1);
    /// The packet counts toward bytes in flight: it is ack-eliciting or carries PADDING.
    pub const IN_FLIGHT: SentFlags = SentFlags(1 << 1);
    /// The packet carried a CRYPTO frame.
    pub const HAS_CRYPTO: SentFlags = SentFlags(1 << 2);
    /// The packet was sent as a PTO probe.
    pub const PROBE: SentFlags = SentFlags(1 << 3);
    /// Reserved for DPLPMTUD probes, which mvfstr does not send.
    pub const MTU_PROBE: SentFlags = SentFlags(1 << 4);
    /// The packet went to the alternate path's address, not the current path's: it does not count
    /// in the current path's bytes in flight or for its RTT or congestion controller.
    pub const OFF_PATH: SentFlags = SentFlags(1 << 5);
    /// The backend reported the packet's datagram dropped. Only a [`SentPacket`] view carries it,
    /// set by the calls that report such a packet; ring records and Sent records never do.
    pub(crate) const DROPPED: SentFlags = SentFlags(1 << 6);

    /// Returns the empty set of flags.
    pub const fn empty() -> SentFlags {
        SentFlags(0)
    }

    /// Returns whether every flag of `other` is set.
    pub const fn contains(self, other: SentFlags) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns the flags set in `self` or `other`.
    pub const fn union(self, other: SentFlags) -> SentFlags {
        SentFlags(self.0 | other.0)
    }

    /// Returns the flags as bits, as instrumentation records carry them.
    pub const fn bits(self) -> u8 {
        self.0
    }
}

impl BitOr for SentFlags {
    type Output = SentFlags;

    fn bitor(self, rhs: SentFlags) -> SentFlags {
        self.union(rhs)
    }
}

/// A frame a sent packet carried: its source, and enough to retransmit it or to tell its owner it
/// was delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentFrame {
    /// A STREAM frame.
    Stream {
        /// The stream.
        id: StreamId,
        /// The offset of the first byte.
        offset: u64,
        /// The number of bytes.
        len: u16,
        /// Whether the frame carried the FIN bit.
        fin: bool,
        /// Whether its bytes, or its FIN, were sent before and declared lost, or resent by a
        /// probe.
        retx: bool,
    },
    /// A CRYPTO frame.
    Crypto {
        /// The encryption level of the bytes.
        level: Space,
        /// The offset of the first byte.
        offset: u64,
        /// The number of bytes.
        len: u16,
    },
    /// An ACK or ACK_ECN frame.
    Ack {
        /// Its Largest Acknowledged field.
        largest: u64,
    },
    /// A frame of the `Control` source, PATH_* or HANDSHAKE_DONE.
    Control {
        /// Which frame.
        kind: ControlKind,
        /// The stream ID or connection ID sequence number it is about, or 0.
        key: u64,
        /// The value it carried (a limit or PATH_* data), or 0.
        value: u64,
    },
    /// A PING frame.
    Ping,
}

/// The frame type of a [`SentFrame::Control`] record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlKind {
    /// MAX_DATA; `value` is the limit.
    MaxData,
    /// MAX_STREAM_DATA; `key` is the stream, `value` the limit.
    MaxStreamData,
    /// MAX_STREAMS for bidirectional streams; `value` is the limit.
    MaxStreamsBidi,
    /// MAX_STREAMS for unidirectional streams; `value` is the limit.
    MaxStreamsUni,
    /// DATA_BLOCKED; `value` is the limit.
    DataBlocked,
    /// STREAM_DATA_BLOCKED; `key` is the stream, `value` the limit.
    StreamDataBlocked,
    /// STREAMS_BLOCKED for bidirectional streams; `value` is the limit.
    StreamsBlockedBidi,
    /// STREAMS_BLOCKED for unidirectional streams; `value` is the limit.
    StreamsBlockedUni,
    /// NEW_CONNECTION_ID; `key` is the sequence number.
    NewConnectionId,
    /// RETIRE_CONNECTION_ID; `key` is the sequence number.
    RetireConnectionId,
    /// NEW_TOKEN.
    NewToken,
    /// RESET_STREAM; `key` is the stream.
    ResetStream,
    /// RESET_STREAM_AT; `key` is the stream, `value` the reliable size.
    ResetStreamAt,
    /// STOP_SENDING; `key` is the stream.
    StopSending,
    /// PATH_CHALLENGE; `key` is the path, `value` the data.
    PathChallenge,
    /// PATH_RESPONSE; `key` is the path, `value` the data.
    PathResponse,
    /// HANDSHAKE_DONE.
    HandshakeDone,
}

/// The compact record of one sent packet, 32 bytes. Times are nanoseconds since the epoch of the
/// ring that holds it, so the record does not store an `Instant` (16 bytes).
#[derive(Clone, Copy, Debug)]
pub struct SentPkt {
    pn: u64,
    time_sent: u64,
    tx_seq: u64,
    /// The sequence number of its first record in the frame ring; its last is just before the
    /// next packet's first.
    frames: u32,
    size: u16,
    flags: SentFlags,
    state: PktState,
}

/// Where a sent packet is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PktState {
    /// Sent, neither acknowledged nor declared lost.
    Outstanding,
    /// Acknowledged.
    Acked,
    /// Declared lost; kept a while so a late acknowledgment shows the loss was spurious.
    Lost,
    /// Declared lost because its datagram did not leave, which is not a congestion loss.
    Dropped,
    /// A packet number deliberately never sent; acknowledging it is an optimistic ACK.
    Skipped,
}

const _: () = assert!(size_of::<SentPkt>() == 32);
const _: () = assert!(size_of::<SentFrame>() == 24);

/// API misuse when recording a sent packet; the ring is left unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentError {
    /// The packet number is below the next one: packet numbers never repeat.
    PnReused {
        /// The packet number given.
        pn: u64,
        /// The smallest packet number still unused.
        next: u64,
    },
    /// More than [`SentPackets::MAX_SKIP`] packet numbers would be skipped at once.
    SkipTooLarge,
    /// The packet is ack-eliciting but not in flight; RFC 9002 counts every such packet in flight.
    AckElicitingNotInFlight,
}

impl fmt::Display for SentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PnReused { pn, next } => {
                write!(f, "packet number {pn} is below the next unused one, {next}")
            }
            Self::SkipTooLarge => f.write_str("too many packet numbers skipped at once"),
            Self::AckElicitingNotInFlight => {
                f.write_str("an ack-eliciting packet must count in flight")
            }
        }
    }
}

impl std::error::Error for SentError {}

/// What happened to a sent packet, as ACK processing and loss detection report it.
#[derive(Clone, Debug)]
pub enum PacketEvent<'a> {
    /// The packet was newly acknowledged; its frames were delivered.
    Acked(SentPacket<'a>),
    /// The packet was acknowledged after it had been declared lost: its frames were delivered
    /// after all, and the loss was spurious.
    AckedAfterLoss(SentPacket<'a>),
    /// The packet was declared lost; its frames that still matter must be sent again.
    Lost(SentPacket<'a>),
}

/// An ACK frame that breaks the protocol; both are PROTOCOL_VIOLATION. ACK processing stops at
/// the error and the connection is expected to close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckError {
    /// It acknowledges a packet number not sent yet (RFC 9000).
    UnsentPacket(u64),
    /// It acknowledges a packet number that was skipped on purpose: an optimistic ACK (RFC 9000).
    SkippedPacket(u64),
}

impl AckError {
    /// Returns the transport error to close the connection with.
    pub fn code(self) -> TransportErrorCode {
        TransportErrorCode::PROTOCOL_VIOLATION
    }
}

impl fmt::Display for AckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsentPacket(pn) => write!(f, "ACK of unsent packet {pn}"),
            Self::SkippedPacket(pn) => write!(f, "ACK of skipped packet number {pn}"),
        }
    }
}

impl std::error::Error for AckError {}

/// What one ACK frame newly acknowledged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AckSummary {
    /// Of the packets counted in `spurious` and sent no earlier than the cutoff given to
    /// [`SentPackets::on_ack`], the largest distance at which the loss reference
    /// ([`LossParams::rules`]) stood above one declared lost by the packet threshold, when it was
    /// declared lost; 0 when none was.
    pub spurious_reorder: u16,
    /// Of the packets counted in `spurious`, the largest dividend of the time threshold under
    /// which loss detection declared one lost by that threshold ([`LossParams::time_dividend`]);
    /// 0 when none was. Unlike `spurious_reorder` it takes no cutoff.
    pub spurious_timeout: u32,
    /// Packets newly acknowledged, in flight or not.
    pub newly_acked: u32,
    /// Bytes of in-flight packets newly acknowledged that went on the current path: those the
    /// current path's congestion controller counts.
    pub acked_bytes: u64,
    /// The packet number and send time of the largest packet newly acknowledged.
    pub largest_newly_acked: Option<(u64, Instant)>,
    /// The largest packet newly acknowledged that was ack-eliciting.
    pub largest_newly_acked_eliciting: Option<u64>,
    /// `latest_rtt` when the frame yields an RTT sample: its Largest Acknowledged is newly
    /// acknowledged and some newly acknowledged packet was ack-eliciting, as RFC 9002 requires.
    /// Also, the ACK did not arrive before the largest packet's recorded send time, and that packet
    /// went on the current path.
    pub rtt_sample: Option<Duration>,
    /// In-flight packets acknowledged after loss detection declared them lost. They are not counted
    /// as newly acknowledged, because RFC 9002 stops tracking a packet declared lost.
    pub spurious: u32,
    /// Whether some newly acknowledged packet was ack-eliciting.
    pub eliciting_acked: bool,
}

/// A packet below the largest acknowledged whose record is not acknowledged.
#[derive(Clone, Copy, Debug)]
struct Hole {
    pn: u64,
    /// How far the loss reference stood above it when loss detection declared it lost by the
    /// packet threshold; 0 unless it did. A late acknowledgment reports it, since the reference has
    /// usually grown by then.
    reorder: u16,
    /// The dividend of the time threshold in force when loss detection declared it lost by that
    /// threshold; 0 unless it did. A late acknowledgment reports it.
    timeout: u32,
}

const _: () = assert!(size_of::<Hole>() == 16);

/// The state of one ACK frame's walk over the ring. The counters are those of [`AckSummary`].
#[derive(Default)]
struct AckWalk {
    /// The send time offset before which spurious records do not count toward
    /// `spurious_reorder`.
    reorder_from: u64,
    spurious_reorder: u16,
    spurious_timeout: u32,
    newly_acked: u32,
    acked_bytes: u64,
    spurious: u32,
    eliciting_acked: bool,
    /// The packet number and send time offset of the largest packet newly acknowledged. Its
    /// `Instant` is built once, when the walk ends.
    largest_new: Option<(u64, u64)>,
    largest_new_eliciting: Option<u64>,
    /// Whether the walk records the send time hull of each range.
    records_hulls: bool,
    /// The earliest and latest send time offsets of the ack-eliciting packets sent on the current
    /// path that the current range newly acknowledged, if it acknowledged any.
    range_hull: Option<(u64, u64)>,
}

/// The thresholds of one loss detection pass (RFC 9002).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LossParams {
    /// Which packet losses are measured from (the loss reference): the largest acknowledged, or
    /// under mvfst's rules the largest acknowledged ack-eliciting packet. Also how persistent
    /// congestion is judged ([`SentPackets::detect_lost`]).
    pub rules: LossRecoveryRules,
    /// `max(kTimeThreshold * max(smoothed_rtt, latest_rtt), kGranularity)`: packets sent this
    /// long before `now` are lost once a later packet is acknowledged.
    pub loss_delay: Duration,
    /// kTimeThreshold's dividend, which a packet lost by the time threshold reports and its hole
    /// keeps.
    pub time_dividend: u32,
    /// kPacketThreshold: packets this many numbers below the loss reference are lost.
    pub packet_threshold: u64,
    /// When the first RTT sample was taken. Under RFC 9002's rules, only packets sent after it
    /// count toward persistent congestion, as RFC 9002 recommends.
    pub first_rtt_sample: Option<Instant>,
    /// The persistent congestion duration (RFC 9002): three PTOs after the first RTT sample, on
    /// every pass under RFC 9002's rules and on an Application Data acknowledgment under mvfst's;
    /// `None` otherwise.
    pub persistent_congestion: Option<Duration>,
}

/// What one loss detection pass declared lost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LossSummary {
    /// Packets declared lost, in flight or not.
    pub lost_packets: u32,
    /// Bytes of in-flight packets declared lost.
    pub lost_bytes: u64,
    /// Of `lost_bytes`, those of packets that went on the current path and were declared lost
    /// by loss detection, not dropped by the backend: the bytes a rate-sampling controller's
    /// C.lost grows by.
    pub on_path_lost_bytes: u64,
    /// In-flight packets loss detection newly declared lost, on any path; dropped datagrams'
    /// packets do not count. This is the population [`AckSummary::spurious`] and
    /// [`SentPackets::declared_lost`] count.
    pub newly_lost: u32,
    /// Of `newly_lost`, the packets past the time threshold (RFC 9002).
    pub lost_by_time: u32,
    /// Of `newly_lost`, the packets past the packet threshold (RFC 9002); a packet past both
    /// thresholds counts here and in `lost_by_time`.
    pub lost_by_reorder: u32,
    /// The send time of the last in-flight packet declared lost that went on the current path,
    /// which starts a congestion event (RFC 9002); losses on another path do not.
    pub largest_lost_sent: Option<Instant>,
    /// Whether the lost packets that went on the current path establish persistent congestion
    /// (RFC 9002); never for a pass without a duration ([`LossParams::persistent_congestion`]),
    /// such as any pass before the first RTT sample or, under mvfst's rules, a loss timer pass.
    pub persistent_congestion: bool,
}

impl LossSummary {
    /// Adds the losses of `other`, from another space.
    pub fn merge(&mut self, other: LossSummary) {
        self.lost_packets += other.lost_packets;
        self.lost_bytes += other.lost_bytes;
        self.on_path_lost_bytes += other.on_path_lost_bytes;
        self.newly_lost += other.newly_lost;
        self.lost_by_time += other.lost_by_time;
        self.lost_by_reorder += other.lost_by_reorder;
        self.largest_lost_sent = self.largest_lost_sent.max(other.largest_lost_sent);
        self.persistent_congestion |= other.persistent_congestion;
    }
}

/// What a packet's send recorded for the BBR draft's delivery-rate sampling: the connection's
/// delivery state when an on-path in-flight packet was sent. Times are nanoseconds from the epoch
/// of the ring that holds it, negative before it, so the snapshot does not store an `Instant`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendSnapshot {
    /// P.delivered: the bytes delivered on the connection when the packet was sent.
    pub delivered: u64,
    /// P.first_send_time: the send time that starts the packet's delivery interval.
    pub first_send_time: i64,
    /// P.delivered_time: the ACK time that starts the packet's delivery interval, with the ACK
    /// Delay taken off, or the send time when the interval starts at a send. The ACK Delay can
    /// put it before the epoch.
    pub delivered_time: i64,
    /// Whether the interval starts at a send, a restart or the connection's start rather than at
    /// an ACK; if so, its ACK elapsed time ends at the raw receive time.
    pub from_send: bool,
    /// P.is_app_limited: whether the connection was marked application-limited when it was sent.
    pub app_limited: bool,
    /// P.tx_in_flight: the bytes in flight, the packet included, right after it was sent.
    pub tx_in_flight: u64,
    /// P.lost: the bytes declared lost on the connection when it was sent.
    pub lost: u64,
    /// The bytes sent on the connection through this packet, packets not in flight included and
    /// off-path packets excepted.
    pub total_sent: u64,
}

const _: () = assert!(size_of::<Option<SendSnapshot>>() == 56);

/// An on-path in-flight packet loss detection declared lost, for the BBR draft's per-packet loss
/// response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LostSample {
    /// Its size in bytes.
    pub size: u16,
    /// Its packet number.
    pub pn: u64,
    /// Its packet number space.
    pub space: Space,
    /// P.tx_in_flight: the bytes in flight, the packet included, right after it was sent.
    pub tx_in_flight: u64,
    /// P.is_app_limited: whether the connection was marked application-limited when it was sent.
    pub is_app_limited: bool,
}

/// A sent packet as recovery reports it, with the frames it carried.
#[derive(Clone, Debug)]
pub struct SentPacket<'a> {
    /// The packet number.
    pub pn: u64,
    /// Its size in bytes, QUIC header and AEAD tag included.
    pub size: u16,
    /// What it carried, and whether its datagram was dropped ([`SentPacket::dropped`]).
    pub flags: SentFlags,
    /// The connection's datagram sequence number of the datagram that carried it.
    pub tx_seq: u64,
    /// Whether it went on the current path (see [`SentPackets::start_path`] and
    /// [`SentFlags::OFF_PATH`]); only such packets count for its congestion controller.
    pub on_path: bool,
    /// What its send recorded for delivery-rate sampling, for an on-path in-flight packet sent
    /// while the controller takes rate samples.
    pub snapshot: Option<&'a SendSnapshot>,
    /// On a `Lost` event of loss detection, if the packet passed the time threshold: the
    /// dividend of the threshold in force, [`LossParams::time_dividend`]; 0 otherwise.
    pub timeout_dividend: u32,
    /// On a `Lost` event of loss detection, if the packet passed the packet threshold: the loss
    /// reference ([`LossParams::rules`]) less its packet number, mvfst's lossReorderDistance; 0
    /// otherwise.
    pub reorder_distance: u32,
    frames: vec_deque::Iter<'a, SentFrame>,
    /// The epoch of the ring that holds it, from which `sent_offset` counts.
    epoch: Instant,
    sent_offset: u64,
    #[cfg(test)]
    instants: &'a Cell<u64>,
}

impl<'a> SentPacket<'a> {
    /// Returns when it was sent: its release time, the earliest time its datagram may leave.
    pub fn time_sent(&self) -> Instant {
        #[cfg(test)]
        {
            self.instants.set(self.instants.get() + 1);
        }
        self.epoch + Duration::from_nanos(self.sent_offset)
    }

    /// Returns its send time as nanoseconds since the epoch of the ring that holds it, the form
    /// [`SentPackets::offset_of`] gives for an `Instant`.
    pub(crate) fn sent_offset(&self) -> u64 {
        self.sent_offset
    }

    /// Returns the frames the packet carried, in the order they were written.
    pub fn frames(&self) -> vec_deque::Iter<'a, SentFrame> {
        self.frames.clone()
    }

    /// Returns whether the backend reported its datagram dropped: on the `Lost` event of a
    /// dropped datagram, on the `AckedAfterLoss` event of such a packet, and from
    /// [`SentPackets::get`] while its record is dropped.
    pub fn dropped(&self) -> bool {
        self.flags.contains(SentFlags::DROPPED)
    }
}

/// The sent packets of one packet number space: a ring of [`SentPkt`] records indexed by
/// packet number, and a ring of the [`SentFrame`] records they carried. Both rings reuse their
/// capacity, so steady-state sending and acknowledgment do not allocate.
#[derive(Clone, Debug)]
pub struct SentPackets {
    epoch: Instant,
    /// Records in packet-number order without gaps: `pkts[i].pn == pkts[0].pn + i`.
    pkts: VecDeque<SentPkt>,
    next_pn: u64,
    frames: VecDeque<SentFrame>,
    /// The sequence number of `frames[0]`.
    frames_front: u32,
    /// The sequence number just past the last frame of the last recorded packet; frames after
    /// it belong to the packet being built.
    frames_end: u32,
    largest_acked: Option<u64>,
    /// The largest ack-eliciting packet acknowledged while it was outstanding, or `u64::MAX`
    /// before one is; read through [`SentPackets::largest_acked_eliciting`].
    largest_acked_eliciting: u64,
    bytes_in_flight: u64,
    /// The first packet number sent on the current path; earlier packets went on a path the
    /// connection has left.
    path_from: u64,
    /// The part of `bytes_in_flight` not sent on the current path: before `path_from`, or with
    /// [`SentFlags::OFF_PATH`].
    off_path_bytes: u64,
    ack_eliciting_in_flight: u32,
    /// The bytes of the packets `ack_eliciting_in_flight` counts.
    ack_eliciting_bytes_in_flight: u64,
    last_ack_eliciting: Option<u64>,
    loss_time: Option<u64>,
    /// In-flight records declared lost by loss detection and still in the ring.
    declared_lost: u32,
    /// The packets below the largest acknowledged whose records are not acknowledged
    /// (outstanding, lost, dropped or skipped), ascending. ACK processing and loss detection
    /// visit these instead of every record behind a lost packet.
    holes: VecDeque<Hole>,
    /// The packet number where loss detection starts; the holes below it are not outstanding.
    loss_scan_from: u64,
    /// The send snapshot, if any, of each packet number from `snapshots_from` through the last
    /// record given one; a connection without snapshots never allocates it.
    /// [`SentPackets::set_last_snapshot`] drops the snapshots of pruned records, so pruning leaves
    /// this ring alone, and [`SentPackets::shrink`] clears it.
    snapshots: VecDeque<Option<SendSnapshot>>,
    /// The packet number of `snapshots[0]`; every tracked record is at or above it.
    snapshots_from: u64,
    /// Records visited by ACK processing and loss detection, for tests of their cost.
    #[cfg(test)]
    examined: u64,
    /// Drains of the frame ring by [`SentPackets::prune`], for tests of their cost.
    #[cfg(test)]
    frame_drains: u64,
    /// Record times converted to an `Instant`, for tests of their cost.
    #[cfg(test)]
    instants: Cell<u64>,
    /// Drains of the snapshot ring by [`SentPackets::set_last_snapshot`], for tests of their
    /// cost.
    #[cfg(test)]
    snapshot_drains: u64,
    /// Resizes of the snapshot ring by [`SentPackets::set_last_snapshot`], for tests of their
    /// cost.
    #[cfg(test)]
    snapshot_resizes: u64,
    /// What acknowledgments and loss detection did to the records, for the tap's reconciliation.
    #[cfg(test)]
    marked: Marked,
}

/// What a ring's acknowledgments and loss detection have done to its records since it was
/// created, discards included.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Marked {
    /// The bytes of the in-flight packets newly acknowledged: those without an ack-eliciting
    /// frame, then those with one.
    pub(crate) acked_bytes: [u64; 2],
    /// The ack-eliciting packets declared lost by loss detection.
    pub(crate) lost: u64,
}

impl SentPackets {
    /// The most packet numbers one call to [`SentPackets::on_sent`] may skip.
    pub const MAX_SKIP: u64 = 256;
    /// The record ring capacity, in entries, above which an emptied space has grown
    /// ([`SentPackets::emptied_after_growth`]).
    pub(crate) const SHRINK_ABOVE: usize = 512;
    /// The capacity, in entries, that the rings of an emptied space shrink to.
    pub(crate) const SHRINK_TO: usize = 256;
    /// The most send time intervals [`SentPackets::on_ack`] records for one ACK frame.
    pub(crate) const ACKED_SPANS: usize = 8;

    /// Creates an empty ring whose first packet will be `first_pn`. Times are kept as offsets
    /// from `epoch`, which should be no later than the first packet is sent.
    pub fn new(epoch: Instant, first_pn: u64) -> Self {
        Self {
            epoch,
            pkts: VecDeque::new(),
            next_pn: first_pn,
            frames: VecDeque::new(),
            frames_front: 0,
            frames_end: 0,
            largest_acked: None,
            largest_acked_eliciting: u64::MAX,
            bytes_in_flight: 0,
            path_from: 0,
            off_path_bytes: 0,
            ack_eliciting_in_flight: 0,
            ack_eliciting_bytes_in_flight: 0,
            last_ack_eliciting: None,
            loss_time: None,
            declared_lost: 0,
            holes: VecDeque::new(),
            loss_scan_from: 0,
            snapshots: VecDeque::new(),
            snapshots_from: 0,
            #[cfg(test)]
            examined: 0,
            #[cfg(test)]
            frame_drains: 0,
            #[cfg(test)]
            instants: Cell::new(0),
            #[cfg(test)]
            snapshot_drains: 0,
            #[cfg(test)]
            snapshot_resizes: 0,
            #[cfg(test)]
            marked: Marked::default(),
        }
    }

    /// Returns the smallest packet number not used yet.
    pub fn next_pn(&self) -> u64 {
        self.next_pn
    }

    /// Records a frame written into the packet being built.
    pub fn push_frame(&mut self, frame: SentFrame) {
        self.frames.push_back(frame);
    }

    /// Forgets the frames pushed since the last recorded packet: the packet was not sealed.
    pub fn abandon_frames(&mut self) {
        let committed = self.frames_end.wrapping_sub(self.frames_front) as usize;
        self.frames.truncate(committed);
    }

    /// Records `snapshot` as the send snapshot of the packet just recorded by
    /// [`SentPackets::on_sent`]. A packet recorded without this call does not get one.
    pub fn set_last_snapshot(&mut self, snapshot: SendSnapshot) {
        let Some(front) = self.pkts.front().map(|p| p.pn) else {
            return;
        };
        // Drop the snapshots of the records pruned since the last call, so that `snapshots[i]`
        // belongs to `pkts[i]` again; records past its end do not have one.
        let pruned = (front - self.snapshots_from).min(self.snapshots.len() as u64);
        if pruned > 0 {
            #[cfg(test)]
            {
                self.snapshot_drains += 1;
            }
            self.snapshots.drain(..pruned as usize);
        }
        self.snapshots_from = front;
        // Usually only the record just sent lacks a slot.
        if self.snapshots.len() + 1 == self.pkts.len() {
            self.snapshots.push_back(Some(snapshot));
            return;
        }
        #[cfg(test)]
        {
            self.snapshot_resizes += 1;
        }
        self.snapshots.resize(self.pkts.len(), None);
        if let Some(last) = self.snapshots.back_mut() {
            *last = Some(snapshot);
        }
    }

    /// Records a sealed packet carrying the frames pushed since the previous one. A `pn` above
    /// [`SentPackets::next_pn`] skips the numbers between, as RFC 9000 allows.
    pub fn on_sent(
        &mut self,
        pn: u64,
        now: Instant,
        size: u16,
        flags: SentFlags,
        tx_seq: u64,
    ) -> Result<(), SentError> {
        if pn < self.next_pn {
            return Err(SentError::PnReused {
                pn,
                next: self.next_pn,
            });
        }
        if pn - self.next_pn > Self::MAX_SKIP {
            return Err(SentError::SkipTooLarge);
        }
        if flags.contains(SentFlags::ACK_ELICITING) && !flags.contains(SentFlags::IN_FLIGHT) {
            return Err(SentError::AckElicitingNotInFlight);
        }
        debug_assert!(
            !flags.contains(SentFlags::DROPPED),
            "only a view carries the dropped bit"
        );
        let time_sent = self.offset(now);
        let record = |pn, size, flags, state| SentPkt {
            pn,
            time_sent,
            tx_seq,
            frames: self.frames_end,
            size,
            flags,
            state,
        };
        for skipped in self.next_pn..pn {
            self.pkts
                .push_back(record(skipped, 0, SentFlags::empty(), PktState::Skipped));
        }
        self.pkts
            .push_back(record(pn, size, flags, PktState::Outstanding));
        self.next_pn = pn + 1;
        self.frames_end = self.frames_front.wrapping_add(self.frames.len() as u32);
        if flags.contains(SentFlags::IN_FLIGHT) {
            self.bytes_in_flight += u64::from(size);
            if flags.contains(SentFlags::OFF_PATH) {
                self.off_path_bytes += u64::from(size);
            }
        }
        if flags.contains(SentFlags::ACK_ELICITING) {
            self.ack_eliciting_in_flight += 1;
            self.ack_eliciting_bytes_in_flight += u64::from(size);
            self.last_ack_eliciting = Some(time_sent);
        }
        Ok(())
    }

    /// Processes the ranges of one ACK frame, largest first, in one pass: each newly
    /// acknowledged packet is reported to `on_event` once, with its frames. Above the previous
    /// largest acknowledged every record is visited; at or below it only the holes are, so ACK
    /// frames repeating old ranges cost little even while a lost packet pins the ring. Packets
    /// acknowledged after being declared lost that were sent before `reorder_sent_from` do not
    /// count toward [`AckSummary::spurious_reorder`]; `None` counts them all. When `acked` is
    /// given, each range that newly acknowledges an ack-eliciting packet sent on the current path
    /// appends the earliest and latest send times of those packets, as nanoseconds from the
    /// ring's epoch, in range order. Past eight intervals a range widens the last one to cover
    /// both. With `None` the walk does not record them.
    pub fn on_ack<I>(
        &mut self,
        ranges: I,
        now: Instant,
        reorder_sent_from: Option<Instant>,
        mut acked: Option<&mut Vec<(u64, u64)>>,
        mut on_event: impl FnMut(PacketEvent<'_>),
    ) -> Result<AckSummary, AckError>
    where
        I: IntoIterator<Item = RangeInclusive<u64>>,
    {
        let mut walk = AckWalk {
            reorder_from: reorder_sent_from.map_or(0, |t| self.offset(t)),
            records_hulls: acked.is_some(),
            ..AckWalk::default()
        };
        let mut frame_largest = None;
        let old_largest = self.largest_acked;
        let above_old = old_largest.map_or(0, |l| l + 1);
        for range in ranges {
            let (lo, hi) = (*range.start(), *range.end());
            if hi >= self.next_pn {
                return Err(AckError::UnsentPacket(hi));
            }
            frame_largest = frame_largest.max(Some(hi));
            let Some(front) = self.pkts.front().map(|p| p.pn) else {
                continue;
            };
            // Records are contiguous from `front` to `next_pn - 1`, and holes lie between
            // `front` and the largest acknowledged, so every index is in range.
            for pn in lo.max(above_old).max(front)..=hi {
                let i = (pn - front) as usize;
                self.ack_record(i, 0, 0, &mut walk, &mut on_event)?;
            }
            if let Some(old) = old_largest
                && lo <= old
            {
                let first = self.holes.partition_point(|h| h.pn < lo);
                let end = self
                    .holes
                    .partition_point(|h| h.pn <= hi.min(old))
                    .max(first);
                for k in first..end {
                    let hole = self.holes[k];
                    let i = (hole.pn - front) as usize;
                    if let Err(error) =
                        self.ack_record(i, hole.reorder, hole.timeout, &mut walk, &mut on_event)
                    {
                        self.holes.drain(first..k);
                        return Err(error);
                    }
                }
                self.holes.drain(first..end);
            }
            // Every packet inside the range is acknowledged, so while send times follow packet
            // numbers the range's hull overlaps a span of lost packets exactly when a packet that
            // the range newly acknowledged was sent inside it. A connection's do: it records each
            // packet at its run's release, and its pacer never releases a run before the previous
            // one. Where a caller's send times do not follow packet numbers, the hull can only
            // overlap more, which may withhold persistent congestion but never declares it.
            if let Some((start, end)) = walk.range_hull.take()
                && let Some(acked) = acked.as_deref_mut()
            {
                if acked.len() < Self::ACKED_SPANS {
                    acked.push((start, end));
                } else if let Some(last) = acked.last_mut() {
                    // Past the cap a range joins the last interval as the hull of both. Ranges
                    // come largest first, so its times are lower and the start must move too. A
                    // wider interval can only overlap more spans of lost packets, so it may
                    // withhold persistent congestion but never declares it where one interval per
                    // range would not.
                    last.0 = last.0.min(start);
                    last.1 = last.1.max(end);
                }
            }
        }
        if let Some(largest) = frame_largest
            && largest >= above_old
            && let Some(front) = self.pkts.front().map(|p| p.pn)
        {
            // The records this frame left unacknowledged below its largest are new holes.
            for pn in above_old.max(front)..largest {
                if self.pkts[(pn - front) as usize].state != PktState::Acked {
                    self.holes.push_back(Hole {
                        pn,
                        reorder: 0,
                        timeout: 0,
                    });
                }
            }
        }
        self.largest_acked = self.largest_acked.max(frame_largest);
        if let Some(pn) = walk.largest_new_eliciting {
            self.largest_acked_eliciting = self.largest_acked_eliciting().map_or(pn, |l| l.max(pn));
        }
        let largest_newly_acked = walk.largest_new.map(|(pn, sent)| (pn, self.instant(sent)));
        let rtt_sample = largest_newly_acked
            .filter(|&(largest, _)| {
                walk.eliciting_acked && Some(largest) == frame_largest && self.sent_on_path(largest)
            })
            .and_then(|(_, sent)| now.checked_duration_since(sent));
        Ok(AckSummary {
            spurious_reorder: walk.spurious_reorder,
            spurious_timeout: walk.spurious_timeout,
            newly_acked: walk.newly_acked,
            acked_bytes: walk.acked_bytes,
            largest_newly_acked,
            largest_newly_acked_eliciting: walk.largest_new_eliciting,
            rtt_sample,
            spurious: walk.spurious,
            eliciting_acked: walk.eliciting_acked,
        })
    }

    /// Returns whether packet `pn`, whose record the ring holds, went on the current path.
    fn sent_on_path(&self, pn: u64) -> bool {
        let Some(front) = self.pkts.front() else {
            return false;
        };
        pn.checked_sub(front.pn)
            .and_then(|i| self.pkts.get(i as usize))
            .is_some_and(|pkt| self.on_path(pkt))
    }

    /// Returns whether `pkt` went on the current path: since the last [`SentPackets::start_path`],
    /// and not to the alternate path's address.
    fn on_path(&self, pkt: &SentPkt) -> bool {
        pkt.pn >= self.path_from && !pkt.flags.contains(SentFlags::OFF_PATH)
    }

    /// Applies an acknowledgment to `pkts[i]`, whose hole, if it was one, kept `reorder` and
    /// `timeout`.
    fn ack_record(
        &mut self,
        i: usize,
        reorder: u16,
        timeout: u32,
        walk: &mut AckWalk,
        on_event: &mut impl FnMut(PacketEvent<'_>),
    ) -> Result<(), AckError> {
        #[cfg(test)]
        {
            self.examined += 1;
        }
        let pkt = self.pkts[i];
        match pkt.state {
            PktState::Outstanding => {
                self.pkts[i].state = PktState::Acked;
                walk.newly_acked += 1;
                if pkt.flags.contains(SentFlags::IN_FLIGHT) && self.on_path(&pkt) {
                    walk.acked_bytes += u64::from(pkt.size);
                }
                walk.eliciting_acked |= pkt.flags.contains(SentFlags::ACK_ELICITING);
                if pkt.flags.contains(SentFlags::ACK_ELICITING) {
                    walk.largest_new_eliciting = walk.largest_new_eliciting.max(Some(pkt.pn));
                    if walk.records_hulls && self.on_path(&pkt) {
                        let (start, end) = walk
                            .range_hull
                            .get_or_insert((pkt.time_sent, pkt.time_sent));
                        *start = (*start).min(pkt.time_sent);
                        *end = (*end).max(pkt.time_sent);
                    }
                }
                #[cfg(test)]
                {
                    if pkt.flags.contains(SentFlags::IN_FLIGHT) {
                        let eliciting = pkt.flags.contains(SentFlags::ACK_ELICITING);
                        self.marked.acked_bytes[usize::from(eliciting)] += u64::from(pkt.size);
                    }
                }
                if walk.largest_new.is_none_or(|(l, _)| pkt.pn > l) {
                    walk.largest_new = Some((pkt.pn, pkt.time_sent));
                }
                self.leave_flight(pkt);
                on_event(PacketEvent::Acked(self.view(i)));
            }
            PktState::Lost | PktState::Dropped => {
                self.pkts[i].state = PktState::Acked;
                if pkt.state == PktState::Lost && pkt.flags.contains(SentFlags::IN_FLIGHT) {
                    walk.spurious += 1;
                    if pkt.time_sent >= walk.reorder_from {
                        walk.spurious_reorder = walk.spurious_reorder.max(reorder);
                    }
                    walk.spurious_timeout = walk.spurious_timeout.max(timeout);
                    self.declared_lost -= 1;
                }
                let mut packet = self.view(i);
                if pkt.state == PktState::Dropped {
                    packet.flags = packet.flags | SentFlags::DROPPED;
                }
                on_event(PacketEvent::AckedAfterLoss(packet));
            }
            PktState::Skipped => return Err(AckError::SkippedPacket(pkt.pn)),
            PktState::Acked => {}
        }
        Ok(())
    }

    /// Takes a packet that was outstanding out of the in-flight counters.
    fn leave_flight(&mut self, pkt: SentPkt) {
        if pkt.flags.contains(SentFlags::IN_FLIGHT) {
            self.bytes_in_flight -= u64::from(pkt.size);
            if !self.on_path(&pkt) {
                self.off_path_bytes -= u64::from(pkt.size);
            }
        }
        if pkt.flags.contains(SentFlags::ACK_ELICITING) {
            self.ack_eliciting_in_flight -= 1;
            self.ack_eliciting_bytes_in_flight -= u64::from(pkt.size);
        }
    }

    /// Declares lost every outstanding packet below the loss reference ([`LossParams::rules`])
    /// that passed the packet or time threshold (RFC 9002), reporting each to `on_event`, and sets
    /// [`SentPackets::loss_time`] for the earliest one that has not yet. Under mvfst's rules,
    /// `acked` holds the intervals that [`SentPackets::on_ack`] recorded for the ACK frame the
    /// pass follows, and an interval that overlaps the span of the lost packets breaks it.
    pub fn detect_lost(
        &mut self,
        now: Instant,
        params: &LossParams,
        acked: &[(u64, u64)],
        mut on_event: impl FnMut(PacketEvent<'_>),
    ) -> LossSummary {
        let mut summary = LossSummary::default();
        self.loss_time = None;
        // RFC 9002 measures losses from the largest acknowledged packet, whatever it was. mvfst
        // measures them from the largest acknowledged ack-eliciting packet that was outstanding,
        // which an acknowledgment of an ACK-only packet or of one declared lost does not raise.
        let reference = match params.rules {
            LossRecoveryRules::Rfc9002 => self.largest_acked,
            LossRecoveryRules::Mvfst => self.largest_acked_eliciting(),
        };
        let Some(reference) = reference else {
            return summary;
        };
        let loss_delay = duration_nanos(params.loss_delay);
        let now_offset = self.offset(now);
        // Packets sent at or before this are lost by time; `None` while `now` is too close to
        // the epoch for any to be.
        let lost_send_time = now_offset.checked_sub(loss_delay);
        // Persistent congestion is judged only by a pass with a duration: loss recovery gives one
        // to every pass after the first RTT sample under RFC 9002's rules, and only to a pass on
        // an Application Data acknowledgment under mvfst's. Under RFC 9002's rules it needs a run
        // of lost ack-eliciting packets sent after the first RTT sample, where the peer did not
        // acknowledge any packet between its ends, longer than the duration. Under mvfst's rules
        // the span runs from the earliest to the latest send time of every ack-eliciting packet
        // that this pass declares lost, needs at least the duration, and breaks only at a packet
        // that the same ACK newly acknowledged inside it (`acked`). Under both, a lost packet sent
        // on another path neither joins nor breaks a span, and only this space is considered, as
        // RFC 9002 allows.
        let pc_after = params.first_rtt_sample.map(|t| self.offset(t));
        let pc_duration = params.persistent_congestion.map(duration_nanos);
        let mut run: Option<(u64, u64)> = None;
        let mut lost_span: Option<(u64, u64)> = None;
        // Below the largest acknowledged only holes can be outstanding, and only from
        // `loss_scan_from` on. A gap between two holes is an acknowledged packet.
        let front = self.pkts.front().map_or(self.next_pn, |p| p.pn);
        let first = self.holes.partition_point(|h| h.pn < self.loss_scan_from);
        let mut scan_from = reference;
        let mut prev_hole = None;
        for k in first..self.holes.len() {
            let pn = self.holes[k].pn;
            // Holes are sorted and lie below the largest acknowledged. Those at or above a smaller
            // reference are neither lost nor timed; `scan_from` does not pass the reference, so a
            // later pass visits them.
            if pn >= reference {
                break;
            }
            if prev_hole.is_some_and(|prev| pn > prev + 1) {
                run = None;
            }
            prev_hole = Some(pn);
            let i = (pn - front) as usize;
            let pkt = self.pkts[i];
            #[cfg(test)]
            {
                self.examined += 1;
            }
            if pkt.state != PktState::Outstanding {
                continue;
            }
            let by_time = lost_send_time.is_some_and(|t| pkt.time_sent <= t);
            // Never lost before its release time, even if the peer acknowledged later packets.
            let by_reorder =
                pkt.time_sent <= now_offset && reference >= pkt.pn + params.packet_threshold;
            if by_time || by_reorder {
                self.mark_lost(i, PktState::Lost, &mut summary);
                if by_reorder {
                    self.holes[k].reorder = reorder_distance(reference, pn);
                }
                if by_time {
                    self.holes[k].timeout = params.time_dividend;
                }
                if pkt.flags.contains(SentFlags::IN_FLIGHT) {
                    summary.lost_by_time += u32::from(by_time);
                    summary.lost_by_reorder += u32::from(by_reorder);
                }
                if let Some(pc_duration) = pc_duration
                    && pkt.flags.contains(SentFlags::ACK_ELICITING)
                    && self.on_path(&pkt)
                {
                    match params.rules {
                        LossRecoveryRules::Rfc9002 => {
                            if pc_after.is_some_and(|after| pkt.time_sent > after) {
                                let (start, _) = *run.get_or_insert((pkt.time_sent, pkt.time_sent));
                                run = Some((start, pkt.time_sent));
                                summary.persistent_congestion |=
                                    pkt.time_sent - start > pc_duration;
                            }
                        }
                        LossRecoveryRules::Mvfst => {
                            let (start, end) =
                                lost_span.get_or_insert((pkt.time_sent, pkt.time_sent));
                            *start = (*start).min(pkt.time_sent);
                            *end = (*end).max(pkt.time_sent);
                        }
                    }
                }
                let mut view = self.view(i);
                if by_time {
                    view.timeout_dividend = params.time_dividend;
                }
                if by_reorder {
                    view.reorder_distance = u32::try_from(reference - pkt.pn).unwrap_or(u32::MAX);
                }
                on_event(PacketEvent::Lost(view));
            } else {
                let at = pkt.time_sent.saturating_add(loss_delay);
                self.loss_time = Some(self.loss_time.map_or(at, |t| t.min(at)));
                scan_from = scan_from.min(pn);
            }
        }
        self.loss_scan_from = scan_from;
        if let (Some(pc_duration), Some((start, end))) = (pc_duration, lost_span) {
            summary.persistent_congestion = end - start >= pc_duration
                && !acked.iter().any(|&(lo, hi)| lo <= end && hi >= start);
        }
        summary
    }

    /// Returns when the earliest outstanding packet below the loss reference passes the time
    /// threshold, if one is waiting for it.
    pub fn loss_time(&self) -> Option<Instant> {
        self.loss_time.map(|t| self.instant(t))
    }

    /// Declares lost the outstanding packets carried by datagrams `tx`, which a backend reports
    /// certainly did not leave. This is not a congestion signal: the caller retransmits their
    /// frames without a congestion response.
    pub fn on_tx_dropped(
        &mut self,
        tx: TxSeqRange,
        mut on_event: impl FnMut(PacketEvent<'_>),
    ) -> LossSummary {
        let mut summary = LossSummary::default();
        // Datagram sequence numbers grow with packet numbers, and dropped datagrams are recent.
        for i in (0..self.pkts.len()).rev() {
            let pkt = self.pkts[i];
            if pkt.tx_seq < tx.start {
                break;
            }
            if pkt.tx_seq < tx.end && pkt.state == PktState::Outstanding {
                self.mark_lost(i, PktState::Dropped, &mut summary);
                let mut packet = self.view(i);
                packet.flags = packet.flags | SentFlags::DROPPED;
                on_event(PacketEvent::Lost(packet));
            }
        }
        summary
    }

    /// Declares the outstanding `pkts[i]` lost, as `state`, and counts it in `summary`.
    fn mark_lost(&mut self, i: usize, state: PktState, summary: &mut LossSummary) {
        let pkt = self.pkts[i];
        self.pkts[i].state = state;
        self.leave_flight(pkt);
        summary.lost_packets += 1;
        #[cfg(test)]
        {
            if state == PktState::Lost && pkt.flags.contains(SentFlags::ACK_ELICITING) {
                self.marked.lost += 1;
            }
        }
        if pkt.flags.contains(SentFlags::IN_FLIGHT) {
            if state == PktState::Lost {
                self.declared_lost += 1;
                summary.newly_lost += 1;
            }
            summary.lost_bytes += u64::from(pkt.size);
            if self.on_path(&pkt) {
                let sent = self.instant(pkt.time_sent);
                summary.largest_lost_sent = summary.largest_lost_sent.max(Some(sent));
                if state == PktState::Lost {
                    summary.on_path_lost_bytes += u64::from(pkt.size);
                }
            }
        }
    }

    /// Drops resolved records from the front of the ring, with their frames: acknowledged packets,
    /// and lost packets, skipped numbers and packets not in flight sent before `forget_before` (a
    /// skipped number also once a later packet is acknowledged). Lost packets are kept until then
    /// so a late acknowledgment can reveal a spurious loss; packets not in flight are declared lost
    /// only once the peer acknowledges a later packet. Returns how many in-flight packets declared
    /// lost were forgotten unacknowledged: their losses were real.
    pub fn prune(&mut self, forget_before: Instant) -> u32 {
        let cutoff = self.offset(forget_before);
        let largest_acked = self.largest_acked;
        let mut forgotten_lost = 0;
        let mut popped = false;
        while let Some(front) = self.pkts.front() {
            let old = front.time_sent < cutoff;
            let done = match front.state {
                PktState::Acked => true,
                PktState::Lost | PktState::Dropped => old,
                PktState::Skipped => old || largest_acked.is_some_and(|l| front.pn < l),
                PktState::Outstanding => old && !front.flags.contains(SentFlags::IN_FLIGHT),
            };
            if !done {
                break;
            }
            if front.state == PktState::Lost && front.flags.contains(SentFlags::IN_FLIGHT) {
                forgotten_lost += 1;
            }
            self.pkts.pop_front();
            popped = true;
        }
        if popped {
            // The frames of the popped records lead the frame ring; those of the packet being
            // built, past `frames_end`, stay.
            let next_frames = self.pkts.front().map_or(self.frames_end, |p| p.frames);
            let n = next_frames.wrapping_sub(self.frames_front) as usize;
            self.frames.drain(..n);
            #[cfg(test)]
            {
                self.frame_drains += 1;
            }
            self.frames_front = next_frames;
        }
        let front = self.pkts.front().map_or(self.next_pn, |p| p.pn);
        while self.holes.front().is_some_and(|h| h.pn < front) {
            self.holes.pop_front();
        }
        self.declared_lost -= forgotten_lost;
        forgotten_lost
    }

    /// Returns whether the space is empty while its record ring has grown past
    /// [`SentPackets::SHRINK_ABOVE`] entries, as after a burst whose records were all pruned.
    pub(crate) fn emptied_after_growth(&self) -> bool {
        self.pkts.is_empty() && self.pkts.capacity() > Self::SHRINK_ABOVE
    }

    /// Shrinks the record, frame, hole and snapshot rings of an emptied space to
    /// [`SentPackets::SHRINK_TO`] entries, and clears the snapshot ring so that it restarts at the
    /// next packet number. Loss recovery calls it when an ACK empties a grown Data space.
    #[cold]
    pub(crate) fn shrink(&mut self) {
        debug_assert!(self.pkts.is_empty(), "only an emptied space shrinks");
        self.pkts.shrink_to(Self::SHRINK_TO);
        // `shrink_to` keeps the frames of the packet being built.
        self.frames.shrink_to(Self::SHRINK_TO);
        self.holes.shrink_to(Self::SHRINK_TO);
        // The snapshots left belong to pruned records, and the next record takes `next_pn`.
        self.snapshots.clear();
        self.snapshots.shrink_to(Self::SHRINK_TO);
        self.snapshots_from = self.next_pn;
    }

    /// Forgets every packet and frees the rings, because the space's keys were discarded
    /// (RFC 9002). Returns the in-flight bytes removed, which no longer count toward bytes in
    /// flight.
    pub fn discard(&mut self) -> u64 {
        let removed = self.bytes_in_flight;
        self.pkts = VecDeque::new();
        self.snapshots = VecDeque::new();
        self.frames = VecDeque::new();
        self.frames_front = 0;
        self.frames_end = 0;
        self.bytes_in_flight = 0;
        self.off_path_bytes = 0;
        self.ack_eliciting_in_flight = 0;
        self.ack_eliciting_bytes_in_flight = 0;
        self.last_ack_eliciting = None;
        self.loss_time = None;
        self.declared_lost = 0;
        self.holes = VecDeque::new();
        removed
    }

    /// Returns `t` as nanoseconds since the ring's epoch, the form a [`SentPacket`]'s send time
    /// takes in [`SentPacket::sent_offset`]; `None` before the epoch.
    pub(crate) fn offset_of(&self, t: Instant) -> Option<u64> {
        t.checked_duration_since(self.epoch).map(duration_nanos)
    }

    /// Returns how many record times the ring has converted to an `Instant`, for tests of their
    /// cost.
    #[cfg(test)]
    pub(crate) fn instants(&self) -> u64 {
        self.instants.get()
    }

    /// Returns what acknowledgments and loss detection have done to the records.
    #[cfg(test)]
    pub(crate) fn marked(&self) -> Marked {
        self.marked
    }

    /// Returns the capacity of the send snapshot ring, for tests that check snapshots are not kept.
    #[cfg(test)]
    pub(crate) fn snapshot_capacity(&self) -> usize {
        self.snapshots.capacity()
    }

    /// Returns the capacities of the record, frame, hole and snapshot rings, for tests of the
    /// memory they hold.
    #[cfg(test)]
    pub(crate) fn capacities(&self) -> [usize; 4] {
        [
            self.pkts.capacity(),
            self.frames.capacity(),
            self.holes.capacity(),
            self.snapshots.capacity(),
        ]
    }

    /// Returns how many records the ring holds, resolved or not.
    pub fn tracked(&self) -> usize {
        self.pkts.len()
    }

    /// Returns whether the oldest record is outstanding and in flight; while it is,
    /// [`SentPackets::prune`] has nothing to drop.
    pub fn front_in_flight(&self) -> bool {
        self.pkts.front().is_some_and(|p| {
            p.state == PktState::Outstanding && p.flags.contains(SentFlags::IN_FLIGHT)
        })
    }

    /// Returns the largest packet number the peer has acknowledged.
    pub fn largest_acked(&self) -> Option<u64> {
        self.largest_acked
    }

    /// Returns the largest ack-eliciting packet acknowledged while it was outstanding.
    fn largest_acked_eliciting(&self) -> Option<u64> {
        (self.largest_acked_eliciting != u64::MAX).then_some(self.largest_acked_eliciting)
    }

    /// Returns the packet `pn`, if it is still tracked.
    pub fn get(&self, pn: u64) -> Option<SentPacket<'_>> {
        let i = self.index(pn)?;
        let state = self.pkts[i].state;
        (state != PktState::Skipped).then(|| {
            let mut packet = self.view(i);
            if state == PktState::Dropped {
                packet.flags = packet.flags | SentFlags::DROPPED;
            }
            packet
        })
    }

    /// Returns the send snapshot of packet `pn`, if the ring tracks it and it has one.
    pub(crate) fn snapshot(&self, pn: u64) -> Option<&SendSnapshot> {
        self.index(pn)?;
        // Every tracked record is at or above `snapshots_from`.
        self.snapshots
            .get((pn - self.snapshots_from) as usize)
            .and_then(Option::as_ref)
    }

    /// Returns the ack-eliciting packets neither acknowledged nor declared lost, oldest first.
    pub fn outstanding(&self) -> impl Iterator<Item = SentPacket<'_>> + '_ {
        self.pkts
            .iter()
            .enumerate()
            .filter(|(_, pkt)| {
                pkt.state == PktState::Outstanding && pkt.flags.contains(SentFlags::ACK_ELICITING)
            })
            .map(|(i, _)| self.view(i))
    }

    /// Returns the ring index of `pn`.
    fn index(&self, pn: u64) -> Option<usize> {
        let front = self.pkts.front()?.pn;
        let i = usize::try_from(pn.checked_sub(front)?).ok()?;
        (i < self.pkts.len()).then_some(i)
    }

    /// Returns the report view of `pkts[i]`, without [`SentFlags::DROPPED`]: the callers that
    /// report a dropped packet set it.
    fn view(&self, i: usize) -> SentPacket<'_> {
        let pkt = &self.pkts[i];
        SentPacket {
            pn: pkt.pn,
            size: pkt.size,
            flags: pkt.flags,
            tx_seq: pkt.tx_seq,
            on_path: self.on_path(pkt),
            // Every tracked record is at or above `snapshots_from`.
            snapshot: self
                .snapshots
                .get(pkt.pn.wrapping_sub(self.snapshots_from) as usize)
                .and_then(Option::as_ref),
            timeout_dividend: 0,
            reorder_distance: 0,
            frames: frames_of(
                &self.pkts,
                &self.frames,
                self.frames_front,
                self.frames_end,
                i,
            ),
            epoch: self.epoch,
            sent_offset: pkt.time_sent,
            #[cfg(test)]
            instants: &self.instants,
        }
    }

    /// Returns the number of in-flight packets declared lost by loss detection that are still
    /// tracked, so a late acknowledgment may yet show their loss was spurious.
    pub fn declared_lost(&self) -> u32 {
        self.declared_lost
    }

    /// Returns the bytes of in-flight packets neither acknowledged nor declared lost.
    pub fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    /// Records that the current path is a new one: the packets sent so far stay tracked until
    /// acknowledged or lost, but leave [`SentPackets::path_bytes_in_flight`], stop giving RTT
    /// samples and no longer count for the congestion controller.
    pub fn start_path(&mut self) {
        self.path_from = self.next_pn;
        self.off_path_bytes = self.bytes_in_flight;
    }

    /// Returns the first packet number sent on the current path.
    pub fn path_from(&self) -> u64 {
        self.path_from
    }

    /// Returns the bytes in flight of packets sent on the current path: since the last
    /// [`SentPackets::start_path`], and without [`SentFlags::OFF_PATH`].
    pub fn path_bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight - self.off_path_bytes
    }

    /// Returns the number of ack-eliciting packets neither acknowledged nor declared lost.
    pub fn ack_eliciting_in_flight(&self) -> u32 {
        self.ack_eliciting_in_flight
    }

    /// Returns the bytes of the ack-eliciting packets neither acknowledged nor declared lost.
    pub fn ack_eliciting_bytes_in_flight(&self) -> u64 {
        self.ack_eliciting_bytes_in_flight
    }

    /// Returns the tx_seq of the oldest record the ring holds, resolved or not.
    pub fn front_tx_seq(&self) -> Option<u64> {
        self.pkts.front().map(|pkt| pkt.tx_seq)
    }

    /// Returns when the most recent ack-eliciting packet was sent.
    pub fn last_ack_eliciting_time(&self) -> Option<Instant> {
        self.last_ack_eliciting.map(|t| self.instant(t))
    }

    /// Returns when the last packet the ring holds was sent, whatever its kind, or once pruning
    /// emptied the ring, the last ack-eliciting packet: the space's last packet unless an ACK-only
    /// packet followed that one and was pruned too, or the space's keys were discarded.
    pub fn last_sent(&self) -> Option<Instant> {
        let last = self.pkts.back().map(|pkt| pkt.time_sent);
        last.or(self.last_ack_eliciting).map(|t| self.instant(t))
    }

    /// Returns the `Instant` `offset` nanoseconds after the ring's epoch: the send time of a
    /// packet whose [`SentPacket::sent_offset`] is `offset`.
    pub(crate) fn instant(&self, offset: u64) -> Instant {
        #[cfg(test)]
        {
            self.instants.set(self.instants.get() + 1);
        }
        self.epoch + Duration::from_nanos(offset)
    }

    fn offset(&self, t: Instant) -> u64 {
        // Saturates after 584 years.
        u64::try_from(t.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX)
    }
}

fn duration_nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Returns how far the loss reference, `reference`, stands above packet `pn`, at most `u16::MAX`.
fn reorder_distance(reference: u64, pn: u64) -> u16 {
    u16::try_from(reference.saturating_sub(pn)).unwrap_or(u16::MAX)
}

/// Returns the frame records of `pkts[i]`: from its first record to the next packet's first.
fn frames_of<'a>(
    pkts: &VecDeque<SentPkt>,
    frames: &'a VecDeque<SentFrame>,
    frames_front: u32,
    frames_end: u32,
    i: usize,
) -> vec_deque::Iter<'a, SentFrame> {
    let start = pkts[i].frames;
    let end = pkts.get(i + 1).map_or(frames_end, |next| next.frames);
    let start = start.wrapping_sub(frames_front) as usize;
    let end = end.wrapping_sub(frames_front) as usize;
    frames.range(start..end)
}

#[cfg(test)]
#[expect(
    clippy::single_range_in_vec_init,
    reason = "a one-element array of ranges is an ACK frame with one range"
)]
mod tests {
    use mvfstr_wire::Dir;
    use mvfstr_wire::Side;

    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const ELICITING: SentFlags = SentFlags::ACK_ELICITING.union(SentFlags::IN_FLIGHT);

    fn stream_frame(offset: u64) -> SentFrame {
        SentFrame::Stream {
            id: StreamId::new(Side::Server, Dir::Uni, 0).unwrap(),
            offset,
            len: 1000,
            fin: false,
            retx: false,
        }
    }

    fn frames(p: &SentPacket<'_>) -> Vec<SentFrame> {
        p.frames().copied().collect()
    }

    #[test]
    fn sent_packets_are_recorded_with_their_frames() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 100);
        assert_eq!(s.next_pn(), 100);
        s.push_frame(stream_frame(0));
        s.push_frame(SentFrame::Ack { largest: 7 });
        s.on_sent(100, t0 + MS, 1200, ELICITING, 7).unwrap();
        s.push_frame(SentFrame::Ack { largest: 9 });
        s.on_sent(101, t0 + 2 * MS, 50, SentFlags::empty(), 8)
            .unwrap();
        assert_eq!(s.next_pn(), 102);
        assert_eq!(s.bytes_in_flight(), 1200);
        assert_eq!(s.ack_eliciting_in_flight(), 1);
        assert_eq!(s.last_ack_eliciting_time(), Some(t0 + MS));

        let p = s.get(100).unwrap();
        assert_eq!(
            (p.pn, p.time_sent(), p.size, p.flags, p.tx_seq),
            (100, t0 + MS, 1200, ELICITING, 7)
        );
        assert_eq!(
            frames(&p),
            vec![stream_frame(0), SentFrame::Ack { largest: 7 }]
        );
        let p = s.get(101).unwrap();
        assert_eq!((p.size, p.flags, p.tx_seq), (50, SentFlags::empty(), 8));
        assert_eq!(frames(&p), vec![SentFrame::Ack { largest: 9 }]);
        assert!(s.get(99).is_none());
        assert!(s.get(102).is_none());
    }

    #[test]
    fn frames_of_an_abandoned_packet_are_forgotten() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        s.push_frame(stream_frame(0));
        s.on_sent(0, t0, 1200, ELICITING, 0).unwrap();
        s.push_frame(stream_frame(1000));
        s.push_frame(SentFrame::Ping);
        s.abandon_frames();
        s.push_frame(stream_frame(2000));
        s.on_sent(1, t0, 1200, ELICITING, 1).unwrap();
        assert_eq!(frames(&s.get(0).unwrap()), vec![stream_frame(0)]);
        assert_eq!(frames(&s.get(1).unwrap()), vec![stream_frame(2000)]);
    }

    #[test]
    fn an_ack_eliciting_packet_not_in_flight_is_refused() {
        // Such a record would keep the PTO armed: pruning drops a packet not in flight without
        // taking it out of the ack-eliciting count.
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        s.push_frame(SentFrame::Ping);
        assert_eq!(
            s.on_sent(0, t0, 1200, SentFlags::ACK_ELICITING, 0),
            Err(SentError::AckElicitingNotInFlight)
        );
        assert_eq!(
            (s.next_pn(), s.tracked(), s.ack_eliciting_in_flight()),
            (0, 0, 0)
        );
        // The refused call kept the pending frame.
        s.on_sent(0, t0, 1200, ELICITING, 0).unwrap();
        assert_eq!(frames(&s.get(0).unwrap()), vec![SentFrame::Ping]);
    }

    #[test]
    fn packet_numbers_never_repeat_and_gaps_are_recorded_as_skipped() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 10);
        s.on_sent(10, t0, 1200, ELICITING, 0).unwrap();
        s.push_frame(stream_frame(0));
        assert_eq!(
            s.on_sent(10, t0, 1200, ELICITING, 1),
            Err(SentError::PnReused { pn: 10, next: 11 })
        );
        assert_eq!(
            s.on_sent(11 + SentPackets::MAX_SKIP + 1, t0, 1200, ELICITING, 1),
            Err(SentError::SkipTooLarge)
        );
        assert_eq!(s.next_pn(), 11);
        // The refused calls kept the pending frame; 11 and 12 are skipped.
        s.on_sent(13, t0, 1200, ELICITING, 1).unwrap();
        assert_eq!(s.next_pn(), 14);
        assert!(s.get(11).is_none());
        assert!(s.get(12).is_none());
        assert_eq!(frames(&s.get(13).unwrap()), vec![stream_frame(0)]);
        assert_eq!(s.bytes_in_flight(), 2400);
        assert_eq!(s.ack_eliciting_in_flight(), 2);
    }

    /// Builds a ring holding packets `0..n`, each ack-eliciting, 1,200 bytes, sent `pn` ms after
    /// `t0` with one STREAM frame at offset `1000 * pn`.
    fn ring(t0: Instant, n: u64) -> SentPackets {
        let mut s = SentPackets::new(t0, 0);
        for pn in 0..n {
            s.push_frame(stream_frame(1000 * pn));
            s.on_sent(pn, t0 + pn as u32 * MS, 1200, ELICITING, pn)
                .unwrap();
        }
        s
    }

    /// Applies one ACK frame to `s` and returns its summary and events, sorted by packet number.
    fn ack(
        s: &mut SentPackets,
        ranges: &[RangeInclusive<u64>],
        now: Instant,
    ) -> Result<(AckSummary, Vec<Event>), AckError> {
        ack_from(s, ranges, now, None)
    }

    /// [`ack`] with `reorder_sent_from` for [`SentPackets::on_ack`].
    fn ack_from(
        s: &mut SentPackets,
        ranges: &[RangeInclusive<u64>],
        now: Instant,
        reorder_sent_from: Option<Instant>,
    ) -> Result<(AckSummary, Vec<Event>), AckError> {
        let mut events = Vec::new();
        let summary = s.on_ack(ranges.iter().cloned(), now, reorder_sent_from, None, |e| {
            events.push(event(&e))
        })?;
        events.sort_by_key(|e| e.1);
        Ok((summary, events))
    }

    /// A packet event as (kind, packet number, frames).
    type Event = (&'static str, u64, Vec<SentFrame>);

    fn event(e: &PacketEvent<'_>) -> Event {
        let (kind, p) = match e {
            PacketEvent::Acked(p) => ("acked", p),
            PacketEvent::AckedAfterLoss(p) => ("acked-after-loss", p),
            PacketEvent::Lost(p) => ("lost", p),
        };
        (kind, p.pn, frames(p))
    }

    #[test]
    fn an_ack_reports_each_newly_acknowledged_packet_once() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 5);
        let (summary, events) = ack(&mut s, &[3..=4, 0..=1], t0 + 10 * MS).unwrap();
        assert_eq!(summary.newly_acked, 4);
        assert_eq!(summary.acked_bytes, 4800);
        let acked: Vec<_> = events.iter().map(|e| (e.0, e.1)).collect();
        assert_eq!(
            acked,
            vec![("acked", 0), ("acked", 1), ("acked", 3), ("acked", 4)]
        );
        assert_eq!(events[2].2, vec![stream_frame(3000)]);
        assert_eq!(s.bytes_in_flight(), 1200);
        assert_eq!(s.ack_eliciting_in_flight(), 1);
        // Ranges repeated by a later ACK frame report only the new packet.
        let (summary, events) = ack(&mut s, &[0..=4], t0 + 11 * MS).unwrap();
        assert_eq!(summary.newly_acked, 1);
        assert_eq!(events, vec![("acked", 2, vec![stream_frame(2000)])]);
        assert_eq!(s.bytes_in_flight(), 0);
        assert_eq!(s.ack_eliciting_in_flight(), 0);
    }

    #[test]
    fn acknowledging_an_unsent_or_skipped_packet_number_is_an_error() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 3);
        assert_eq!(
            ack(&mut s, &[3..=3], t0).unwrap_err(),
            AckError::UnsentPacket(3)
        );
        s.on_sent(4, t0, 1200, ELICITING, 3).unwrap();
        assert_eq!(
            ack(&mut s, &[2..=4], t0).unwrap_err(),
            AckError::SkippedPacket(3)
        );
        assert_eq!(
            AckError::SkippedPacket(3).code(),
            TransportErrorCode::PROTOCOL_VIOLATION
        );
        // Also below the largest acknowledged.
        let mut s = ring(t0, 2);
        s.on_sent(3, t0, 1200, ELICITING, 2).unwrap();
        ack(&mut s, &[3..=3], t0).unwrap();
        assert_eq!(
            ack(&mut s, &[2..=2], t0).unwrap_err(),
            AckError::SkippedPacket(2)
        );
        // Even with an empty ring, an ACK of a number not sent yet is an error.
        let mut empty = SentPackets::new(t0, 50);
        assert_eq!(
            ack(&mut empty, &[50..=50], t0).unwrap_err(),
            AckError::UnsentPacket(50)
        );
    }

    #[test]
    fn an_rtt_sample_needs_a_newly_acknowledged_largest_and_an_ack_eliciting_packet() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 5);
        let (summary, _) = ack(&mut s, &[0..=2], t0 + 10 * MS).unwrap();
        assert_eq!(summary.rtt_sample, Some(8 * MS));
        assert_eq!(summary.largest_newly_acked, Some((2, t0 + 2 * MS)));
        assert_eq!(s.largest_acked(), Some(2));
        let (summary, _) = ack(&mut s, &[3..=3], t0 + 11 * MS).unwrap();
        assert_eq!(summary.rtt_sample, Some(8 * MS));
        s.on_sent(5, t0 + 5 * MS, 1200, ELICITING, 5).unwrap();
        let (summary, _) = ack(&mut s, &[5..=5, 4..=4], t0 + 4 * MS).unwrap();
        // An ACK that arrives before the largest packet's send time does not yield a sample.
        assert_eq!(summary.rtt_sample, None);
        assert_eq!(summary.largest_newly_acked, Some((5, t0 + 5 * MS)));
        assert_eq!(s.largest_acked(), Some(5));

        let mut s = ring(t0, 2);
        let (summary, _) = ack(&mut s, &[1..=1], t0 + 10 * MS).unwrap();
        assert_eq!(summary.rtt_sample, Some(9 * MS));
        // Packet 0 is new but the largest is not, so the ACK does not yield a sample.
        let (summary, _) = ack(&mut s, &[0..=1], t0 + 12 * MS).unwrap();
        assert_eq!(summary.newly_acked, 1);
        assert_eq!(summary.rtt_sample, None);
        assert_eq!(s.largest_acked(), Some(1));

        // A non-eliciting largest yields a sample only with an ack-eliciting packet beside it.
        let mut s = ring(t0, 1);
        s.on_sent(1, t0 + MS, 40, SentFlags::empty(), 1).unwrap();
        s.on_sent(2, t0 + 2 * MS, 40, SentFlags::empty(), 2)
            .unwrap();
        let (summary, _) = ack(&mut s, &[1..=1], t0 + 10 * MS).unwrap();
        assert_eq!(summary.rtt_sample, None);
        assert_eq!(summary.largest_newly_acked_eliciting, None);
        let (summary, _) = ack(&mut s, &[2..=2, 0..=0], t0 + 10 * MS).unwrap();
        assert_eq!(summary.rtt_sample, Some(8 * MS));
        // The sample comes from the ACK-only 2, the largest newly acknowledged; 0 is the largest
        // newly acknowledged ack-eliciting packet.
        assert_eq!(summary.largest_newly_acked, Some((2, t0 + 2 * MS)));
        assert_eq!(summary.largest_newly_acked_eliciting, Some(0));
    }

    /// Applies one ACK frame to `s`, whose events go to a consumer that reads only each packet's
    /// flags and frames, and returns its summary and how many send times the ring converted to an
    /// `Instant` for it.
    fn ack_converting(
        s: &mut SentPackets,
        ranges: &[RangeInclusive<u64>],
        now: Instant,
    ) -> (AckSummary, u64) {
        let before = s.instants.get();
        let summary = s
            .on_ack(ranges.iter().cloned(), now, None, None, |e| {
                let (PacketEvent::Acked(p) | PacketEvent::AckedAfterLoss(p) | PacketEvent::Lost(p)) =
                    &e;
                std::hint::black_box((p.flags, p.frames()));
            })
            .unwrap();
        (summary, s.instants.get() - before)
    }

    #[test]
    fn an_ack_converts_one_send_time_for_its_summary() {
        // Records keep send times as offsets from the ring's epoch, and a reported packet converts
        // its own only when read. For the summary, ACK processing converts only the largest newly
        // acknowledged packet's, once per frame, not each larger one it walks past.
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 32);
        let (summary, conversions) = ack_converting(&mut s, &[0..=31], t0 + 40 * MS);
        assert_eq!(summary.newly_acked, 32);
        assert_eq!(summary.largest_newly_acked, Some((31, t0 + 31 * MS)));
        assert_eq!(summary.rtt_sample, Some(9 * MS));
        assert_eq!(
            conversions, 1,
            "send times converted for an ACK of 32 packets whose events are read for their flags \
             and frames"
        );
    }

    #[test]
    fn a_reported_packet_converts_its_send_time_only_when_read() {
        let t0 = crate::recovery::test_epoch();
        let s = ring(t0, 3);
        assert_eq!(
            s.offset_of(t0 - Duration::from_nanos(1)),
            None,
            "before the epoch"
        );
        assert_eq!(s.offset_of(t0), Some(0));
        assert_eq!(s.offset_of(t0 + 2 * MS), Some(2_000_000));
        let before = s.instants.get();
        let p = s.get(2).unwrap();
        assert_eq!(p.sent_offset(), 2_000_000);
        assert_eq!(
            s.instants.get(),
            before,
            "a view and its offset do not convert"
        );
        assert_eq!(p.time_sent(), t0 + 2 * MS);
        assert_eq!(
            s.instants.get(),
            before + 1,
            "reading the send time converts it"
        );
    }

    #[test]
    fn the_summary_finds_the_largest_newly_acknowledged_packet_across_ranges_and_holes() {
        let t0 = crate::recovery::test_epoch();
        let now = t0 + 40 * MS;
        let by_packet_threshold = params(Duration::from_secs(1));
        // (newly acknowledged, spurious, largest newly acknowledged, RTT sample, conversions)
        let outcome = |(summary, conversions): (AckSummary, u64)| {
            (
                summary.newly_acked,
                summary.spurious,
                summary.largest_newly_acked,
                summary.rtt_sample,
                conversions,
            )
        };

        // Two ranges above the previous largest acknowledged; the largest is in the first.
        let mut s = ring(t0, 32);
        assert_eq!(
            outcome(ack_converting(&mut s, &[20..=31, 0..=9], now)),
            (22, 0, Some((31, t0 + 31 * MS)), Some(9 * MS), 1),
            "two ranges"
        );

        // Only holes below the previous largest acknowledged are new, so the walk over the holes
        // finds the largest. The frame's own largest is not new, so it does not give an RTT sample.
        let mut s = ring(t0, 10);
        ack(&mut s, &[9..=9], now).unwrap();
        assert_eq!(
            outcome(ack_converting(&mut s, &[0..=9], now)),
            (9, 0, Some((8, t0 + 8 * MS)), None, 1),
            "only holes"
        );

        // New packets above the previous largest, and holes both outstanding and declared lost, in
        // one frame. Acknowledging 8 declares 0-5 lost and leaves 6 and 7 outstanding.
        let mut s = ring(t0, 12);
        ack(&mut s, &[8..=8], now).unwrap();
        detect(&mut s, now, &by_packet_threshold);
        assert_eq!(
            outcome(ack_converting(&mut s, &[10..=11, 0..=7], now)),
            (4, 6, Some((11, t0 + 11 * MS)), Some(29 * MS), 1),
            "new packets, outstanding holes and lost holes"
        );

        // A frame that acknowledges only packets declared lost has no largest newly acknowledged
        // packet, so its summary does not convert a send time.
        let mut s = ring(t0, 5);
        ack(&mut s, &[4..=4], now).unwrap();
        detect(&mut s, now, &by_packet_threshold);
        assert_eq!(
            outcome(ack_converting(&mut s, &[4..=4, 0..=1], now)),
            (0, 2, None, None, 0),
            "only packets declared lost"
        );
    }

    fn params(loss_delay: Duration) -> LossParams {
        LossParams {
            rules: LossRecoveryRules::Rfc9002,
            loss_delay,
            time_dividend: 9,
            packet_threshold: 3,
            first_rtt_sample: None,
            persistent_congestion: Some(Duration::from_secs(3600)),
        }
    }

    fn detect(s: &mut SentPackets, now: Instant, params: &LossParams) -> (LossSummary, Vec<Event>) {
        let mut events = Vec::new();
        let summary = s.detect_lost(now, params, &[], |e| events.push(event(&e)));
        (summary, events)
    }

    #[test]
    fn packets_three_below_the_largest_acknowledged_are_lost() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 10);
        ack(&mut s, &[5..=5], t0 + 6 * MS).unwrap();
        let (summary, events) = detect(&mut s, t0 + 6 * MS, &params(Duration::from_secs(1)));
        let lost: Vec<_> = events.iter().map(|e| (e.0, e.1)).collect();
        assert_eq!(lost, vec![("lost", 0), ("lost", 1), ("lost", 2)]);
        assert_eq!(events[1].2, vec![stream_frame(1000)]);
        assert_eq!(summary.lost_packets, 3);
        assert_eq!(summary.lost_bytes, 3600);
        assert_eq!(summary.largest_lost_sent, Some(t0 + 2 * MS));
        assert!(!summary.persistent_congestion);
        assert_eq!(s.bytes_in_flight(), 7200);
        assert_eq!(s.ack_eliciting_in_flight(), 6);
        // 3 and 4 wait for the time threshold; packets above the largest acknowledged do not count.
        assert_eq!(s.loss_time(), Some(t0 + 3 * MS + Duration::from_secs(1)));
        // A second pass does not find new losses.
        let (summary, events) = detect(&mut s, t0 + 7 * MS, &params(Duration::from_secs(1)));
        assert_eq!((summary.lost_packets, events.len()), (0, 0));
    }

    /// Returns the packets of `summary` newly lost, and of those the ones past the time threshold
    /// and the ones past the packet threshold.
    fn splits(summary: &LossSummary) -> (u32, u32, u32) {
        (
            summary.newly_lost,
            summary.lost_by_time,
            summary.lost_by_reorder,
        )
    }

    #[test]
    fn a_loss_counts_under_each_threshold_it_passed() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 10);
        ack(&mut s, &[5..=5], t0 + 6 * MS).unwrap();
        // 0 and 1 are past both thresholds and 2 only past the packet threshold.
        let (first, _) = detect(&mut s, t0 + 6 * MS, &params(MS * 9 / 2));
        assert_eq!(splits(&first), (3, 2, 3));
        // 3 and 4 pass only the time threshold.
        let (mut merged, _) = detect(&mut s, t0 + 9 * MS, &params(MS * 9 / 2));
        assert_eq!(splits(&merged), (2, 2, 0));
        merged.merge(first);
        assert_eq!(splits(&merged), (5, 4, 3));
    }

    #[test]
    fn a_lost_packet_carries_the_time_thresholds_dividend_and_its_reorder_distance() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 10);
        ack(&mut s, &[5..=5], t0 + 6 * MS).unwrap();
        let params = LossParams {
            time_dividend: 7,
            ..params(MS * 9 / 2)
        };
        let mut lost = Vec::new();
        let mut pass = |s: &mut SentPackets, now| {
            s.detect_lost(now, &params, &[], |e| {
                if let PacketEvent::Lost(p) = e {
                    lost.push((p.pn, p.timeout_dividend, p.reorder_distance));
                }
            });
        };
        // 0 and 1 are past both thresholds and 2 only past the packet threshold. 3 and 4 pass only
        // the time threshold, at a pass that runs late: they carry the dividend in force, not
        // their age over the RTT.
        pass(&mut s, t0 + 6 * MS);
        pass(&mut s, t0 + 30 * MS);
        assert_eq!(
            lost,
            [(0, 7, 5), (1, 7, 4), (2, 0, 3), (3, 7, 0), (4, 7, 0)]
        );
    }

    #[test]
    fn a_lost_packet_outside_flight_counts_under_neither_threshold() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        s.push_frame(SentFrame::Ack { largest: 1 });
        s.on_sent(0, t0, 40, SentFlags::empty(), 0).unwrap();
        for pn in 1..5 {
            s.push_frame(stream_frame(1000 * pn));
            s.on_sent(pn, t0 + pn as u32 * MS, 1200, ELICITING, pn)
                .unwrap();
        }
        ack(&mut s, &[4..=4], t0 + 6 * MS).unwrap();
        // 0, which carries only an ACK, and 1 are past both thresholds.
        let (summary, _) = detect(&mut s, t0 + 6 * MS, &params(MS * 9 / 2));
        assert_eq!(summary.lost_packets, 2);
        assert_eq!(splits(&summary), (1, 1, 1));
    }

    #[test]
    fn packets_sent_a_loss_delay_before_now_are_lost() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 3);
        ack(&mut s, &[2..=2], t0 + 10 * MS).unwrap();
        let delay = Duration::from_micros(9_500);
        // Packet 0 was sent 10 ms ago; packet 1, 9 ms ago, waits until 1 + 9.5 ms.
        let (summary, events) = detect(&mut s, t0 + 10 * MS, &params(delay));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![0]);
        assert_eq!(summary.largest_lost_sent, Some(t0));
        assert_eq!(s.loss_time(), Some(t0 + MS + delay));
        // At exactly the loss time the packet is lost (sent at or before now - loss_delay).
        let (_, events) = detect(&mut s, t0 + MS + delay, &params(delay));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![1]);
        assert_eq!(s.loss_time(), None);
        assert_eq!(s.bytes_in_flight(), 0);
    }

    #[test]
    fn a_packet_is_never_declared_lost_before_its_release() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        for pn in 0..4 {
            s.on_sent(pn, t0 + 100 * MS, 1200, ELICITING, pn).unwrap();
        }
        // An ACK of 3 before the recorded release of 0, from a clock error or an early departure.
        ack(&mut s, &[3..=3], t0 + 10 * MS).unwrap();
        let (summary, _) = detect(&mut s, t0 + 10 * MS, &params(Duration::from_secs(1)));
        assert_eq!(summary.lost_packets, 0);
        assert_eq!(s.bytes_in_flight(), 3600);
        assert_eq!(s.loss_time(), Some(t0 + 100 * MS + Duration::from_secs(1)));
        // Once released, the packet threshold applies.
        let (_, events) = detect(&mut s, t0 + 110 * MS, &params(Duration::from_secs(1)));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![0]);
    }

    #[test]
    fn under_mvfst_rules_trailing_ack_only_packets_do_not_raise_the_loss_reference() {
        let t0 = crate::recovery::test_epoch();
        // A loss delay of 1 s, longer than the test, so only the packet threshold of 3 declares
        // losses. Each case gives the packets lost, their split as `splits` returns it, and the
        // loss time.
        let one_second = Duration::from_secs(1);
        for (rules, lost, split, loss_time) in [
            // Losses are measured from the frame's largest, 5, and 5 >= 0 + 3.
            (LossRecoveryRules::Rfc9002, &[0][..], (1, 0, 1), None),
            // They are measured from the largest acknowledged ack-eliciting packet, 2, and
            // 2 < 0 + 3: 0 waits for the time threshold, a second after it was sent.
            (
                LossRecoveryRules::Mvfst,
                &[][..],
                (0, 0, 0),
                Some(t0 + one_second),
            ),
        ] {
            // Ack-eliciting 0-2, then ACK-only 3-5, each sent `pn` ms after `t0`.
            let mut s = ring(t0, 3);
            for pn in 3..6 {
                s.push_frame(SentFrame::Ack { largest: pn });
                s.on_sent(pn, t0 + pn as u32 * MS, 40, SentFlags::empty(), pn)
                    .unwrap();
            }
            ack(&mut s, &[1..=5], t0 + 10 * MS).unwrap();
            // The largest acknowledged stays the frame's largest under both rules.
            assert_eq!(s.largest_acked(), Some(5), "{rules:?}");
            let params = LossParams {
                rules,
                ..params(one_second)
            };
            let (summary, events) = detect(&mut s, t0 + 10 * MS, &params);
            assert_eq!(
                events.iter().map(|e| e.1).collect::<Vec<_>>(),
                lost,
                "{rules:?}"
            );
            assert_eq!(splits(&summary), split, "{rules:?}");
            assert_eq!(s.loss_time(), loss_time, "{rules:?}");
        }
    }

    #[test]
    fn under_mvfst_rules_holes_above_the_loss_reference_are_neither_lost_nor_timed() {
        let t0 = crate::recovery::test_epoch();
        // Ack-eliciting 0-3, ACK-only 4 and ack-eliciting 5, each sent `pn` ms after `t0`, and a
        // loss delay of 5 ms. The ACK of 4 and 1 at 10 ms leaves holes at 0, 2 and 3; the ACK of
        // 5 at 11 ms raises the largest acknowledged ack-eliciting packet to 5. Each case gives
        // the packets each pass declares lost.
        for (rules, first, second) in [
            // Losses are measured from the frame's largest, 4: 0 is past both thresholds, and 2 and
            // 3, sent at or before 10 - 5 = 5 ms, are past the time threshold.
            (LossRecoveryRules::Rfc9002, &[0, 2, 3][..], &[][..]),
            // They are measured from 1: 0 is past the time threshold, and the pass stops at 2,
            // which it neither declares lost nor times. Once 5 is acknowledged, the next pass
            // visits 2, past both thresholds, and 3, sent at or before 11 - 5 = 6 ms.
            (LossRecoveryRules::Mvfst, &[0][..], &[2, 3][..]),
        ] {
            let mut s = ring(t0, 4);
            s.push_frame(SentFrame::Ack { largest: 0 });
            s.on_sent(4, t0 + 4 * MS, 40, SentFlags::empty(), 4)
                .unwrap();
            s.push_frame(stream_frame(5000));
            s.on_sent(5, t0 + 5 * MS, 1200, ELICITING, 5).unwrap();
            let params = LossParams {
                rules,
                ..params(5 * MS)
            };
            ack(&mut s, &[4..=4, 1..=1], t0 + 10 * MS).unwrap();
            let (_, events) = detect(&mut s, t0 + 10 * MS, &params);
            assert_eq!(
                events.iter().map(|e| e.1).collect::<Vec<_>>(),
                first,
                "{rules:?}"
            );
            // Every hole below the reference was declared lost, and those above it are not timed.
            assert_eq!(s.loss_time(), None, "{rules:?}");
            ack(&mut s, &[5..=5], t0 + 11 * MS).unwrap();
            let (_, events) = detect(&mut s, t0 + 11 * MS, &params);
            assert_eq!(
                events.iter().map(|e| e.1).collect::<Vec<_>>(),
                second,
                "{rules:?}"
            );
        }
    }

    #[test]
    fn under_mvfst_rules_an_acknowledged_dropped_packet_does_not_raise_the_loss_reference() {
        let t0 = crate::recovery::test_epoch();
        // A loss delay of 1 s, longer than the test, so only the packet threshold of 3 declares
        // losses. Each case gives the packets lost, their split as `splits` returns it, and the
        // loss time.
        let one_second = Duration::from_secs(1);
        for (rules, lost, split, loss_time) in [
            // Losses are measured from the frame's largest, 3, and 3 >= 0 + 3; 1 and 2 wait for the
            // time threshold, the first a second after 1 was sent.
            (
                LossRecoveryRules::Rfc9002,
                &[0][..],
                (1, 0, 1),
                Some(t0 + MS + one_second),
            ),
            // No ack-eliciting packet that was outstanding has been acknowledged, so there is
            // nothing to measure from: no loss and no loss time.
            (LossRecoveryRules::Mvfst, &[][..], (0, 0, 0), None),
        ] {
            let mut s = ring(t0, 4);
            // Packet 3's datagram did not leave.
            s.on_tx_dropped(TxSeqRange { start: 3, end: 4 }, |_| {});
            let (summary, events) = ack(&mut s, &[3..=3], t0 + 10 * MS).unwrap();
            assert_eq!(
                events,
                [("acked-after-loss", 3, vec![stream_frame(3000)])],
                "{rules:?}"
            );
            // A dropped packet is not newly acknowledged, so the frame gives no RTT sample under
            // either rule, and it is not a spurious loss.
            assert_eq!(
                (
                    summary.newly_acked,
                    summary.spurious,
                    summary.rtt_sample,
                    summary.largest_newly_acked_eliciting
                ),
                (0, 0, None, None),
                "{rules:?}"
            );
            let params = LossParams {
                rules,
                ..params(one_second)
            };
            let (summary, events) = detect(&mut s, t0 + 10 * MS, &params);
            assert_eq!(
                events.iter().map(|e| e.1).collect::<Vec<_>>(),
                lost,
                "{rules:?}"
            );
            assert_eq!(splits(&summary), split, "{rules:?}");
            assert_eq!(s.loss_time(), loss_time, "{rules:?}");
        }
    }

    #[test]
    fn under_mvfst_rules_the_loss_reference_is_the_largest_acked_ack_eliciting_packet() {
        let t0 = crate::recovery::test_epoch();
        // Ack-eliciting 0-12, each sent `pn` ms after `t0`, and a loss delay of 1 s, longer than
        // the test, so only the packet threshold of 3 declares losses. Every packet is
        // ack-eliciting, so both rules measure losses from 12 once it is acknowledged.
        let one_second = Duration::from_secs(1);
        for rules in [LossRecoveryRules::Rfc9002, LossRecoveryRules::Mvfst] {
            let mut s = ring(t0, 13);
            let params = LossParams {
                rules,
                ..params(one_second)
            };
            ack(&mut s, &[5..=5], t0 + 20 * MS).unwrap();
            // The walk visits 12, then the holes 3 and 4 in the second range. The largest newly
            // acknowledged ack-eliciting packet is 12, the largest it visits, not 4, the last.
            let (summary, _) = ack(&mut s, &[12..=12, 3..=4], t0 + 20 * MS).unwrap();
            assert_eq!(summary.largest_newly_acked_eliciting, Some(12), "{rules:?}");
            // 12 >= pn + 3 for the holes 0-2 and 6-9. 10 and 11 wait for the time threshold, the
            // first a second after 10 was sent.
            let (_, events) = detect(&mut s, t0 + 20 * MS, &params);
            assert_eq!(
                events.iter().map(|e| e.1).collect::<Vec<_>>(),
                [0, 1, 2, 6, 7, 8, 9],
                "{rules:?}"
            );
            assert_eq!(s.loss_time(), Some(t0 + 10 * MS + one_second), "{rules:?}");
            // A late acknowledgment of the outstanding 10, below 12, does not lower the reference:
            // 11 lies below 12 and 12 < 11 + 3, so it is not lost and still waits for the time
            // threshold, a second after it was sent.
            let (summary, _) = ack(&mut s, &[10..=10], t0 + 21 * MS).unwrap();
            assert_eq!(summary.largest_newly_acked_eliciting, Some(10), "{rules:?}");
            let (_, events) = detect(&mut s, t0 + 21 * MS, &params);
            assert_eq!(events.len(), 0, "{rules:?}");
            assert_eq!(s.loss_time(), Some(t0 + 11 * MS + one_second), "{rules:?}");
        }
    }

    /// [`params`] with a packet threshold of 4, mvfst's threshold of 3 under RFC 9002's comparison.
    fn params_at_4(loss_delay: Duration) -> LossParams {
        LossParams {
            packet_threshold: 4,
            ..params(loss_delay)
        }
    }

    /// Returns a ring of packets `0..=9` in which an ACK of 4 declared 0 lost by the packet
    /// threshold of 4, at a distance of 4, and an ACK of `5..=9` then raised the largest
    /// acknowledged to 9. Packet 0 was sent at `t0`.
    fn lost_at_distance_4(t0: Instant) -> SentPackets {
        let mut s = ring(t0, 10);
        ack(&mut s, &[4..=4], t0 + 10 * MS).unwrap();
        let (summary, events) = detect(&mut s, t0 + 10 * MS, &params_at_4(Duration::from_secs(1)));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![0]);
        assert_eq!(splits(&summary), (1, 0, 1), "lost by reordering alone");
        ack(&mut s, &[5..=9], t0 + 11 * MS).unwrap();
        s
    }

    #[test]
    fn a_hole_lost_by_reordering_keeps_the_distance_it_was_lost_at_and_its_late_ack_reports_it() {
        let t0 = crate::recovery::test_epoch();
        let mut s = lost_at_distance_4(t0);
        let (summary, events) = ack(&mut s, &[0..=0], t0 + 12 * MS).unwrap();
        assert_eq!(events, vec![("acked-after-loss", 0, vec![stream_frame(0)])]);
        // The largest acknowledged is 9 above 0 by now, but stood 4 above it at the loss. It was
        // not lost by time, so it reports no dividend.
        assert_eq!(
            (
                summary.spurious,
                summary.spurious_reorder,
                summary.spurious_timeout
            ),
            (1, 4, 0)
        );
    }

    #[test]
    fn a_hole_lost_by_both_thresholds_keeps_its_reorder_distance_and_its_time_dividend() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 10);
        ack(&mut s, &[4..=4], t0 + 10 * MS).unwrap();
        // 0 is 4 below the largest acknowledged and older than the loss delay; 1 is neither.
        let (summary, events) = detect(&mut s, t0 + 10 * MS, &params_at_4(MS * 19 / 2));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![0]);
        assert_eq!(splits(&summary), (1, 1, 1), "lost by both thresholds");
        ack(&mut s, &[5..=9], t0 + 11 * MS).unwrap();
        let (summary, _) = ack(&mut s, &[0..=0], t0 + 12 * MS).unwrap();
        // `params`' dividend, 9.
        assert_eq!(
            (
                summary.spurious,
                summary.spurious_reorder,
                summary.spurious_timeout
            ),
            (1, 4, 9)
        );
    }

    #[test]
    fn a_late_ack_of_a_packet_lost_by_time_alone_reports_its_time_dividend_but_no_reorder_distance()
    {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 3);
        ack(&mut s, &[2..=2], t0 + 6 * MS).unwrap();
        // 0 is 2 below the largest acknowledged, under the packet threshold, and older than the
        // loss delay; 1 is not.
        let (summary, events) = detect(&mut s, t0 + 6 * MS, &params_at_4(MS * 11 / 2));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![0]);
        assert_eq!(splits(&summary), (1, 1, 0), "lost by time alone");
        let (summary, _) = ack(&mut s, &[0..=0], t0 + 7 * MS).unwrap();
        // `params`' dividend, 9.
        assert_eq!(
            (
                summary.spurious,
                summary.spurious_reorder,
                summary.spurious_timeout
            ),
            (1, 0, 9)
        );
    }

    #[test]
    fn a_late_ack_reports_the_largest_time_dividend_of_its_spurious_losses_whatever_the_cutoff() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 3);
        ack(&mut s, &[2..=2], t0 + 3 * MS).unwrap();
        // With a loss delay of 2.5 ms, 0 (3 ms old) is lost by time under dividend 9, then 1 (3 ms
        // old a millisecond later) under dividend 7; neither is 3 below the largest acknowledged.
        let (_, events) = detect(&mut s, t0 + 3 * MS, &params(MS * 5 / 2));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![0]);
        let seven = LossParams {
            time_dividend: 7,
            ..params(MS * 5 / 2)
        };
        let (_, events) = detect(&mut s, t0 + 4 * MS, &seven);
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![1]);
        // The walk meets 0 before 1, and the cutoff, 1 ns after 0's send, leaves 0's dividend in.
        let cutoff = Some(t0 + Duration::from_nanos(1));
        let (summary, _) = ack_from(&mut s, &[0..=1], t0 + 5 * MS, cutoff).unwrap();
        assert_eq!(
            (
                summary.spurious,
                summary.spurious_reorder,
                summary.spurious_timeout
            ),
            (2, 0, 9)
        );
    }

    #[test]
    fn a_dropped_packet_acknowledged_late_reports_neither() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 10);
        s.on_tx_dropped(TxSeqRange { start: 0, end: 1 }, |_| {});
        // 0 ends up 9 below the largest acknowledged, but its datagram did not leave, so loss
        // detection never declares it lost.
        ack(&mut s, &[1..=9], t0 + 10 * MS).unwrap();
        let (summary, _) = detect(&mut s, t0 + 10 * MS, &params_at_4(Duration::from_secs(1)));
        assert_eq!(summary.lost_packets, 0);
        let (summary, events) = ack(&mut s, &[0..=0], t0 + 11 * MS).unwrap();
        assert_eq!(events, vec![("acked-after-loss", 0, vec![stream_frame(0)])]);
        assert_eq!(
            (
                summary.spurious,
                summary.spurious_reorder,
                summary.spurious_timeout
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn the_reorder_distance_saturates_at_16_bits() {
        assert_eq!(reorder_distance(70_000, 0), 65_535);
        assert_eq!(reorder_distance(9, 4), 5);
    }

    #[test]
    fn a_late_ack_of_a_reordering_loss_sent_before_the_cutoff_reports_no_distance() {
        let t0 = crate::recovery::test_epoch();
        // Packet 0 was sent at `t0`: a cutoff 1 ns later leaves it out, and one at `t0` keeps it.
        for (cutoff, distance) in [(t0 + Duration::from_nanos(1), 0), (t0, 4)] {
            let mut s = lost_at_distance_4(t0);
            let (summary, _) = ack_from(&mut s, &[0..=0], t0 + 12 * MS, Some(cutoff)).unwrap();
            assert_eq!(
                (summary.spurious, summary.spurious_reorder),
                (1, distance),
                "cutoff {:?} after the send",
                cutoff - t0
            );
        }
    }

    #[test]
    fn a_late_ack_of_a_lost_packet_reports_a_spurious_loss() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 5);
        ack(&mut s, &[4..=4], t0 + 5 * MS).unwrap();
        detect(&mut s, t0 + 5 * MS, &params(Duration::from_secs(1)));
        assert_eq!(s.bytes_in_flight(), 2400);
        let (summary, events) = ack(&mut s, &[4..=4, 0..=0], t0 + 6 * MS).unwrap();
        assert_eq!(events, vec![("acked-after-loss", 0, vec![stream_frame(0)])]);
        assert_eq!(summary.spurious, 1);
        assert_eq!(summary.newly_acked, 0);
        assert_eq!(summary.acked_bytes, 0);
        assert_eq!(summary.rtt_sample, None);
        assert_eq!(s.bytes_in_flight(), 2400);
        // Reported once.
        let (summary, events) = ack(&mut s, &[0..=0], t0 + 7 * MS).unwrap();
        assert_eq!((summary.spurious, events.len()), (0, 0));
    }

    /// Reproduces the persistent congestion example of RFC 9002 with one time unit of 10 ms:
    /// packets 1-7 at t = 0..6, the PTO probes 8 and 9 at t = 8 and 12, packet 1 acknowledged at
    /// t = 1.2 and packet 9 at t = 12.2 with the extra ranges given; the persistent congestion
    /// duration is 2 * 3 = 6 units. Returns what loss detection declares at t = 12.2 when the
    /// first RTT sample was taken at `first_sample` tenths of a unit.
    fn rfc_9002_example(first_sample: u32, extra: &[RangeInclusive<u64>]) -> LossSummary {
        let t0 = crate::recovery::test_epoch();
        let unit = 10 * MS;
        let mut s = SentPackets::new(t0, 1);
        for (pn, t) in (1..=9).zip([0, 1, 2, 3, 4, 5, 6, 8, 12]) {
            s.on_sent(pn, t0 + t * unit, 1200, ELICITING, pn).unwrap();
        }
        ack(&mut s, &[1..=1], t0 + unit * 12 / 10).unwrap();
        let mut ranges = vec![9..=9];
        ranges.extend_from_slice(extra);
        ack(&mut s, &ranges, t0 + unit * 122 / 10).unwrap();
        let params = LossParams {
            rules: LossRecoveryRules::Rfc9002,
            loss_delay: unit,
            time_dividend: 9,
            packet_threshold: 3,
            first_rtt_sample: Some(t0 + unit * first_sample / 10),
            persistent_congestion: Some(6 * unit),
        };
        let (summary, _) = detect(&mut s, t0 + unit * 122 / 10, &params);
        summary
    }

    #[test]
    fn persistent_congestion_needs_a_long_enough_unacknowledged_run_after_the_first_sample() {
        // Packets 2-8 are lost. With a sample before packet 2 the run spans 8 - 1 = 7 > 6.
        let summary = rfc_9002_example(9, &[]);
        assert_eq!(summary.lost_packets, 7);
        assert!(summary.persistent_congestion);
        // As the RFC's table is written the sample (t = 1.2) follows packet 2 (t = 1), so the RFC's
        // pseudocode leaves packet 2 out: the run is 3-8, 6 units, not more than 6.
        assert!(!rfc_9002_example(12, &[]).persistent_congestion);
        // An acknowledged packet inside the run breaks it.
        let summary = rfc_9002_example(9, &[5..=5]);
        assert_eq!(summary.lost_packets, 6);
        assert!(!summary.persistent_congestion);
    }

    const SEC: Duration = Duration::from_secs(1);

    /// Builds a ring holding ack-eliciting 1,200-byte packets `0..`, packet `pn` sent `sent[pn]`
    /// after `t0`.
    fn ring_sent_at(t0: Instant, sent: &[Duration]) -> SentPackets {
        let mut s = SentPackets::new(t0, 0);
        for (pn, &at) in (0..).zip(sent) {
            s.push_frame(stream_frame(1000 * pn));
            s.on_sent(pn, t0 + at, 1200, ELICITING, pn).unwrap();
        }
        s
    }

    /// Loss detection under `rules` with a persistent congestion duration of 3 s and the first RTT
    /// sample 500 ms after `t0`. The loss delay of an hour leaves losses to the packet threshold of
    /// 3.
    fn pc_params(rules: LossRecoveryRules, t0: Instant) -> LossParams {
        LossParams {
            rules,
            first_rtt_sample: Some(t0 + 500 * MS),
            persistent_congestion: Some(3 * SEC),
            ..params(Duration::from_secs(3600))
        }
    }

    /// Applies one ACK frame to `s` as a connection under `params.rules` does, then runs loss
    /// detection at the same instant: under mvfst's rules the ACK records what it newly
    /// acknowledges into `acked`, cleared first, and loss detection reads it. Returns what loss
    /// detection declared and the packets it declared lost.
    fn ack_and_detect(
        s: &mut SentPackets,
        ranges: &[RangeInclusive<u64>],
        now: Instant,
        params: &LossParams,
        acked: &mut Vec<(u64, u64)>,
    ) -> (LossSummary, Vec<u64>) {
        acked.clear();
        let recording = (params.rules == LossRecoveryRules::Mvfst).then_some(&mut *acked);
        s.on_ack(ranges.iter().cloned(), now, None, recording, |_| {})
            .unwrap();
        let mut lost = Vec::new();
        let summary = s.detect_lost(now, params, acked.as_slice(), |e| {
            if let PacketEvent::Lost(p) = e {
                lost.push(p.pn);
            }
        });
        (summary, lost)
    }

    #[test]
    fn a_lost_span_of_exactly_the_duration_is_persistent_congestion_only_under_mvfst_rules() {
        let t0 = crate::recovery::test_epoch();
        // Packet 0 is sent at 1 s and packet 1 `span` later; 2, 3 and 4 follow at 4.1, 4.2 and
        // 4.3 s. The ACK of 4 at 4.4 s declares 0 and 1 lost by the packet threshold (4 >= 1 + 3,
        // and 4 < 2 + 3), both sent after the first RTT sample at 0.5 s. The duration is 3 s.
        let just = Duration::from_micros(1);
        for (rules, span, persistent) in [
            // RFC 9002 requires the span to exceed the duration.
            (LossRecoveryRules::Rfc9002, 3 * SEC, false),
            (LossRecoveryRules::Rfc9002, 3 * SEC + just, true),
            // mvfst accepts a span equal to it. 4, newly acknowledged, was sent after the span.
            (LossRecoveryRules::Mvfst, 3 * SEC, true),
            (LossRecoveryRules::Mvfst, 3 * SEC - just, false),
        ] {
            let mut s = ring_sent_at(t0, &[SEC, SEC + span, 4100 * MS, 4200 * MS, 4300 * MS]);
            let params = pc_params(rules, t0);
            let mut acked = Vec::new();
            let (summary, lost) =
                ack_and_detect(&mut s, &[4..=4], t0 + 4400 * MS, &params, &mut acked);
            assert_eq!(lost, [0, 1], "{rules:?}, {span:?}");
            assert_eq!(
                summary.persistent_congestion, persistent,
                "{rules:?}, {span:?}"
            );
        }
    }

    /// The packets of the span tests: 0 at 1 s, 1 at 4 s, 2 at 8 s, and 3, 4 and 5 at 9, 9.5 and
    /// 10 s.
    fn span_ring(t0: Instant) -> SentPackets {
        ring_sent_at(t0, &[SEC, 4 * SEC, 8 * SEC, 9 * SEC, 9500 * MS, 10 * SEC])
    }

    #[test]
    fn a_packet_acknowledged_earlier_inside_the_span_breaks_persistent_congestion_only_under_rfc_9002_rules()
     {
        let t0 = crate::recovery::test_epoch();
        // The ACK of 1 at 4.1 s declares nothing (1 < 0 + 3). The ACK of 5 at 10.1 s declares 0 and
        // 2 lost (5 >= 2 + 3, and 5 < 3 + 3), a span from 1 to 8 s, 7 s, against a duration of 3 s.
        for (rules, persistent) in [
            // The acknowledged 1 lies between them, so they are not one run.
            (LossRecoveryRules::Rfc9002, false),
            // Only a packet the same ACK newly acknowledges breaks the span, and 5 was sent after
            // it.
            (LossRecoveryRules::Mvfst, true),
        ] {
            let mut s = span_ring(t0);
            let params = pc_params(rules, t0);
            let mut acked = Vec::new();
            let (_, lost) = ack_and_detect(&mut s, &[1..=1], t0 + 4100 * MS, &params, &mut acked);
            assert!(lost.is_empty(), "{rules:?}: {lost:?}");
            let (summary, lost) =
                ack_and_detect(&mut s, &[5..=5], t0 + 10_100 * MS, &params, &mut acked);
            assert_eq!(lost, [0, 2], "{rules:?}");
            assert_eq!(summary.persistent_congestion, persistent, "{rules:?}");
        }
    }

    #[test]
    fn under_mvfst_rules_a_packet_this_ack_acknowledges_inside_the_span_prevents_persistent_congestion()
     {
        let t0 = crate::recovery::test_epoch();
        let ns = duration_nanos;
        let params = pc_params(LossRecoveryRules::Mvfst, t0);
        // One ACK at 10.1 s acknowledges 5 and 1. It declares 0 and 2 lost, a span from 1 to 8 s,
        // and 1 was sent inside it, at 4 s.
        let mut s = span_ring(t0);
        let mut acked = Vec::new();
        let (summary, lost) = ack_and_detect(
            &mut s,
            &[5..=5, 1..=1],
            t0 + 10_100 * MS,
            &params,
            &mut acked,
        );
        assert_eq!(lost, [0, 2]);
        assert_eq!(
            acked,
            [(ns(10 * SEC), ns(10 * SEC)), (ns(4 * SEC), ns(4 * SEC))]
        );
        assert!(!summary.persistent_congestion, "1 was sent inside the span");
        // One ACK at 10.1 s acknowledges 5 and 3. It declares 0, 1 and 2 lost (5 >= 2 + 3), the
        // same span, and 3 was sent after it, at 9 s.
        let mut s = span_ring(t0);
        let (summary, lost) = ack_and_detect(
            &mut s,
            &[5..=5, 3..=3],
            t0 + 10_100 * MS,
            &params,
            &mut acked,
        );
        assert_eq!(lost, [0, 1, 2]);
        assert_eq!(
            acked,
            [(ns(10 * SEC), ns(10 * SEC)), (ns(9 * SEC), ns(9 * SEC))]
        );
        assert!(summary.persistent_congestion, "3 was sent after the span");
    }

    #[test]
    fn under_mvfst_rules_newly_acknowledged_packets_beyond_the_interval_capacity_still_prevent_persistent_congestion()
     {
        let t0 = crate::recovery::test_epoch();
        let ns = duration_nanos;
        // Only the time threshold declares losses here: a loss delay of 1 s, and a packet threshold
        // of 100.
        let params = LossParams {
            loss_delay: SEC,
            packet_threshold: 100,
            ..pc_params(LossRecoveryRules::Mvfst, t0)
        };
        // 0 at 0 s, 1 at 1 s, 2 at 4 s, then 3-19 from 10 s, 1 ms apart.
        let sent_at = |pn: u64| match pn {
            0 => Duration::ZERO,
            1 => SEC,
            2 => 4 * SEC,
            _ => 10 * SEC + (pn - 3) as u32 * MS,
        };
        let sent: Vec<_> = (0..20).map(sent_at).collect();
        let mut s = ring_sent_at(t0, &sent);
        // At 10.1 s, an ACK of nine ranges, largest first. 0 and 2, sent at or before 9.1 s, are
        // lost by time, a span of 4 s; the holes from 3 to 18 were sent less than 1 s ago.
        let ranges = [19, 17, 15, 13, 11, 9, 7, 5, 1].map(|pn| pn..=pn);
        // The buffer may have more room than the eight intervals it holds.
        let mut acked = Vec::with_capacity(16);
        let (summary, lost) =
            ack_and_detect(&mut s, &ranges, t0 + 10_100 * MS, &params, &mut acked);
        assert_eq!(lost, [0, 2]);
        // The eight high ranges fill the buffer. The ninth, 1 at 1 s, joins the last interval, 5's,
        // as the hull of both, which reaches down into the span.
        let at = |pn| ns(sent_at(pn));
        let mut expected: Vec<_> = [19, 17, 15, 13, 11, 9, 7].map(|pn| (at(pn), at(pn))).into();
        expected.push((at(1), at(5)));
        assert_eq!(acked, expected);
        // So there is no persistent congestion, as on mvfst, where 1 is among the packets the ACK
        // acknowledged.
        assert!(!summary.persistent_congestion);
    }

    #[test]
    fn under_mvfst_rules_an_ack_records_the_send_time_hull_of_each_range_it_newly_acknowledges() {
        let t0 = crate::recovery::test_epoch();
        let ns = |pn: u64| duration_nanos(pn as u32 * MS);
        // Ack-eliciting 0-7, then ACK-only 8 and 9, each sent `pn` ms after `t0`.
        let mut s = ring(t0, 8);
        for pn in 8..10 {
            s.push_frame(SentFrame::Ack { largest: pn });
            s.on_sent(pn, t0 + pn as u32 * MS, 40, SentFlags::empty(), pn)
                .unwrap();
        }
        let mut acked = Vec::new();
        s.on_ack([5..=5, 2..=2], t0 + 20 * MS, None, Some(&mut acked), |_| {})
            .unwrap();
        assert_eq!(acked, [(ns(5), ns(5)), (ns(2), ns(2))]);
        // The range of 9 newly acknowledges only an ACK-only packet: no interval. The walk of the
        // range from 2 to 8 visits 6, 7 and the ACK-only 8 above the previous largest
        // acknowledged, then the holes 3 and 4 below it; 2 and 5 were acknowledged before. Its
        // interval spans the ack-eliciting packets it newly acknowledges, from 3 to 7, in whatever
        // order the walk met them.
        acked.clear();
        s.on_ack([9..=9, 2..=8], t0 + 21 * MS, None, Some(&mut acked), |_| {})
            .unwrap();
        assert_eq!(acked, [(ns(3), ns(7))]);
    }

    #[test]
    fn a_pass_without_a_persistent_congestion_duration_declares_none() {
        let t0 = crate::recovery::test_epoch();
        // The ACK of 4 at 5.4 s declares 0 and 1 lost, sent at 1 and 5 s after the first RTT
        // sample: with the duration of 3 s that is persistent congestion under both rules, and
        // without a duration it is not.
        for rules in [LossRecoveryRules::Rfc9002, LossRecoveryRules::Mvfst] {
            for (duration, persistent) in [(Some(3 * SEC), true), (None, false)] {
                let mut s = ring_sent_at(t0, &[SEC, 5 * SEC, 5100 * MS, 5200 * MS, 5300 * MS]);
                let params = LossParams {
                    persistent_congestion: duration,
                    ..pc_params(rules, t0)
                };
                let mut acked = Vec::new();
                let (summary, lost) =
                    ack_and_detect(&mut s, &[4..=4], t0 + 5400 * MS, &params, &mut acked);
                assert_eq!(lost, [0, 1], "{rules:?}, {duration:?}");
                assert_eq!(
                    summary.persistent_congestion, persistent,
                    "{rules:?}, {duration:?}"
                );
            }
        }
    }

    #[test]
    fn resolved_records_leave_the_ring_with_their_frames() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 5);
        ack(&mut s, &[0..=1], t0 + 10 * MS).unwrap();
        s.prune(t0);
        assert_eq!(s.tracked(), 3);
        assert!(s.get(1).is_none());
        assert_eq!(frames(&s.get(2).unwrap()), vec![stream_frame(2000)]);
        // Packet 2 is lost by time and kept until the cutoff passes its send time.
        ack(&mut s, &[4..=4], t0 + 10 * MS).unwrap();
        let (_, events) = detect(&mut s, t0 + 10 * MS, &params(Duration::from_micros(7_500)));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), vec![2]);
        s.prune(t0 + 2 * MS);
        assert_eq!(s.tracked(), 3);
        s.prune(t0 + 3 * MS);
        assert_eq!(s.tracked(), 2);
        assert_eq!(frames(&s.get(3).unwrap()), vec![stream_frame(3000)]);

        // A packet not in flight at the front goes once older than the cutoff.
        let mut s = SentPackets::new(t0, 0);
        s.push_frame(SentFrame::Ack { largest: 1 });
        s.on_sent(0, t0, 40, SentFlags::empty(), 0).unwrap();
        s.push_frame(SentFrame::Ping);
        s.on_sent(1, t0 + MS, 40, ELICITING, 1).unwrap();
        s.prune(t0);
        assert_eq!(s.tracked(), 2);
        s.prune(t0 + MS);
        assert_eq!(s.tracked(), 1);
        assert_eq!(frames(&s.get(1).unwrap()), vec![SentFrame::Ping]);

        // A skipped number stays until a later packet is acknowledged.
        let mut s = ring(t0, 1);
        s.on_sent(2, t0, 1200, ELICITING, 1).unwrap();
        ack(&mut s, &[0..=0], t0 + MS).unwrap();
        s.prune(t0);
        assert_eq!(s.tracked(), 2);
        ack(&mut s, &[2..=2], t0 + MS).unwrap();
        s.prune(t0);
        assert_eq!(s.tracked(), 0);
        s.push_frame(SentFrame::Ping);
        s.on_sent(3, t0 + 2 * MS, 40, ELICITING, 2).unwrap();
        assert_eq!(frames(&s.get(3).unwrap()), vec![SentFrame::Ping]);
    }

    #[test]
    fn prune_drains_the_frame_ring_once_per_call() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 32);
        s.prune(t0);
        assert_eq!(s.frame_drains, 0, "a prune that drops no record");
        ack(&mut s, &[0..=31], t0 + 40 * MS).unwrap();
        s.prune(t0);
        assert_eq!(s.frame_drains, 1, "one drain for the 32 records dropped");
        assert_eq!((s.tracked(), s.frames.len()), (0, 0));
        s.prune(t0);
        assert_eq!(s.frame_drains, 1, "a prune of an empty ring");
        s.push_frame(stream_frame(32_000));
        s.on_sent(32, t0 + 40 * MS, 1200, ELICITING, 32).unwrap();
        assert_eq!(frames(&s.get(32).unwrap()), vec![stream_frame(32_000)]);
    }

    #[test]
    fn prune_behind_an_outstanding_packet_drains_once_and_keeps_the_later_frames() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 32);
        // Packets 10 and 11 stay outstanding and hold the front at 10.
        ack(&mut s, &[12..=31, 0..=9], t0 + 40 * MS).unwrap();
        let before: Vec<_> = (10..32).map(|pn| frames(&s.get(pn).unwrap())).collect();
        assert_eq!(before[0], vec![stream_frame(10_000)]);
        s.prune(t0);
        assert_eq!(s.tracked(), 22);
        assert!(s.get(9).is_none());
        for (pn, kept) in (10..32).zip(&before) {
            assert_eq!(
                &frames(&s.get(pn).unwrap()),
                kept,
                "the frames of packet {pn}"
            );
        }
        assert_eq!(s.frames.len(), 22);
        assert_eq!(s.frame_drains, 1, "one drain for the 10 records dropped");
    }

    #[test]
    fn prune_keeps_the_frames_of_the_packet_being_built() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 4);
        ack(&mut s, &[0..=3], t0 + 10 * MS).unwrap();
        // Packet 4 is still being built when every record before it goes.
        s.push_frame(SentFrame::Ping);
        s.prune(t0);
        assert_eq!(
            (s.tracked(), s.frames.len()),
            (0, 1),
            "only the frame of the packet being built stays"
        );
        s.on_sent(4, t0 + 10 * MS, 40, ELICITING, 4).unwrap();
        assert_eq!(frames(&s.get(4).unwrap()), vec![SentFrame::Ping]);
    }

    #[test]
    fn the_front_is_in_flight_only_while_outstanding_and_counted_in_flight() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        assert!(!s.front_in_flight(), "an empty ring");
        s.on_sent(0, t0, 1200, ELICITING, 0).unwrap();
        s.on_sent(1, t0 + MS, 1200, ELICITING, 1).unwrap();
        assert!(s.front_in_flight(), "an outstanding in-flight packet");
        ack(&mut s, &[0..=0], t0 + 10 * MS).unwrap();
        assert!(!s.front_in_flight(), "an acknowledged packet");
        s.prune(t0);
        assert!(
            s.front_in_flight(),
            "the next packet, once the acknowledged one is pruned"
        );

        let mut s = ring(t0, 4);
        ack(&mut s, &[3..=3], t0 + 10 * MS).unwrap();
        let (_, events) = detect(&mut s, t0 + 10 * MS, &params(Duration::from_secs(1)));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), [0]);
        assert!(!s.front_in_flight(), "a packet declared lost");

        let mut s = ring(t0, 2);
        s.on_tx_dropped(TxSeqRange { start: 0, end: 1 }, |_| {});
        assert!(
            !s.front_in_flight(),
            "a packet whose datagram did not leave"
        );

        let mut s = SentPackets::new(t0, 0);
        s.on_sent(0, t0, 40, SentFlags::empty(), 0).unwrap();
        s.on_sent(1, t0, 1200, ELICITING, 1).unwrap();
        assert!(!s.front_in_flight(), "an ACK-only packet");

        let mut s = SentPackets::new(t0, 0);
        s.on_sent(1, t0, 1200, ELICITING, 0).unwrap();
        assert!(!s.front_in_flight(), "a skipped packet number");

        // Pruning keeps any outstanding in-flight record, whatever else it carried and wherever it
        // went.
        let mut s = SentPackets::new(t0, 0);
        s.on_sent(0, t0, 1200, SentFlags::IN_FLIGHT, 0).unwrap();
        assert!(s.front_in_flight(), "a PADDING-only packet");
        let mut s = SentPackets::new(t0, 0);
        s.on_sent(0, t0, 1200, ELICITING | SentFlags::OFF_PATH, 0)
            .unwrap();
        assert!(
            s.front_in_flight(),
            "a packet sent to the alternate path's address"
        );
    }

    #[test]
    fn pruning_changes_nothing_while_the_front_is_in_flight() {
        // Behind the outstanding front are records that this cutoff would drop from the front:
        // acknowledged, ACK-only, skipped and dropped ones.
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 2);
        s.on_sent(2, t0, 40, SentFlags::empty(), 2).unwrap();
        s.on_sent(4, t0, 1200, ELICITING, 3).unwrap();
        s.on_sent(5, t0, 1200, ELICITING, 4).unwrap();
        s.on_sent(6, t0, 1200, ELICITING, 5).unwrap();
        ack(&mut s, &[1..=1], t0 + 10 * MS).unwrap();
        s.on_tx_dropped(TxSeqRange { start: 4, end: 5 }, |_| {});
        ack(&mut s, &[6..=6], t0 + 10 * MS).unwrap();
        assert!(s.front_in_flight());
        let before = format!("{s:?}");
        assert_eq!(s.prune(t0 + Duration::from_secs(3600)), 0);
        assert_eq!(format!("{s:?}"), before);
    }

    #[test]
    fn discarding_the_space_forgets_every_packet() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 6);
        ack(&mut s, &[5..=5], t0 + 10 * MS).unwrap();
        detect(&mut s, t0 + 10 * MS, &params(Duration::from_secs(1)));
        assert!(s.loss_time().is_some());
        assert_eq!(s.discard(), 2400);
        assert_eq!(s.bytes_in_flight(), 0);
        assert_eq!(s.ack_eliciting_in_flight(), 0);
        assert_eq!(s.tracked(), 0);
        assert_eq!(s.loss_time(), None);
        assert_eq!(s.last_ack_eliciting_time(), None);
        assert!(s.get(3).is_none());
        // Late acknowledgments of discarded packets are ignored.
        let (summary, events) = ack(&mut s, &[0..=5], t0 + 11 * MS).unwrap();
        assert_eq!((summary.newly_acked, events.len()), (0, 0));
    }

    #[test]
    fn discarding_the_space_frees_its_rings() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 6);
        s.set_last_snapshot(SendSnapshot {
            delivered: 0,
            first_send_time: 0,
            delivered_time: 0,
            from_send: true,
            app_limited: false,
            tx_in_flight: 7200,
            lost: 0,
            total_sent: 7200,
        });
        // Acknowledging 5 leaves holes at 0-4.
        ack(&mut s, &[5..=5], t0 + 10 * MS).unwrap();
        let held = s.capacities();
        assert!(
            held.iter().all(|&c| c > 0),
            "every ring holds memory: {held:?}"
        );
        assert_eq!(s.discard(), 6000);
        assert_eq!(
            s.capacities(),
            [0; 4],
            "the record, frame, hole and snapshot rings of a discarded space"
        );
        // Packet numbers go on after a discard, as they do when a client's 0-RTT is rejected.
        s.push_frame(stream_frame(6000));
        s.on_sent(6, t0 + 20 * MS, 1200, ELICITING, 6).unwrap();
        assert_eq!(frames(&s.get(6).unwrap()), vec![stream_frame(6000)]);
        assert_eq!(s.bytes_in_flight(), 1200);
    }

    #[test]
    fn a_send_appends_its_snapshot_and_the_snapshot_ring_drains_only_after_a_prune() {
        /// Returns the snapshot of each packet of `pns` that `get` returns, if it has one.
        fn held(s: &SentPackets, pns: RangeInclusive<u64>) -> Vec<Option<Option<SendSnapshot>>> {
            pns.map(|pn| s.get(pn).map(|p| p.snapshot.copied()))
                .collect()
        }

        // A sender that takes rate samples records a snapshot after nearly every send. The
        // snapshot ring drops the snapshots of pruned records only when there are some, and
        // appends a snapshot that follows one new record; it resizes only when other records came
        // in between, a packet without a snapshot or a skipped number. The snapshot each record
        // holds stays the same.
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        let snapshot = |delivered| SendSnapshot {
            delivered,
            first_send_time: 0,
            delivered_time: 0,
            from_send: true,
            app_limited: false,
            tx_in_flight: 1200,
            lost: 0,
            total_sent: delivered,
        };
        for pn in 0..10 {
            s.on_sent(pn, t0 + pn as u32 * MS, 1200, ELICITING, pn)
                .unwrap();
            s.set_last_snapshot(snapshot(pn));
        }
        assert_eq!(
            (s.snapshot_drains, s.snapshot_resizes),
            (0, 0),
            "drains and resizes for ten sends, each with its snapshot"
        );
        // An ACK-only packet without a snapshot, then packet 12, which skips 11.
        s.on_sent(10, t0 + 10 * MS, 50, SentFlags::empty(), 10)
            .unwrap();
        s.on_sent(12, t0 + 11 * MS, 1200, ELICITING, 11).unwrap();
        s.set_last_snapshot(snapshot(12));
        assert_eq!(
            (s.snapshot_drains, s.snapshot_resizes),
            (0, 1),
            "a snapshot three records after the last one resizes the ring"
        );
        // Packets 0 to 4 are acknowledged and pruned; the next snapshot drops theirs.
        ack(&mut s, &[0..=4], t0 + 20 * MS).unwrap();
        s.prune(t0);
        s.on_sent(13, t0 + 20 * MS, 1200, ELICITING, 12).unwrap();
        s.set_last_snapshot(snapshot(13));
        assert_eq!(
            (s.snapshot_drains, s.snapshot_resizes),
            (1, 1),
            "a snapshot after a prune drains the ring once"
        );
        let mut expected: Vec<_> = (5..10).map(|pn| Some(Some(snapshot(pn)))).collect();
        // Packet 10 does not have a snapshot, and `get` does not return the skipped 11.
        expected.extend([
            Some(None),
            None,
            Some(Some(snapshot(12))),
            Some(Some(snapshot(13))),
        ]);
        assert_eq!(held(&s, 5..=13), expected);
        // Every record is acknowledged and pruned; the next snapshot drops all the others.
        ack(&mut s, &[12..=13, 5..=10], t0 + 30 * MS).unwrap();
        s.prune(t0);
        assert_eq!(s.tracked(), 0);
        s.on_sent(14, t0 + 30 * MS, 1200, ELICITING, 13).unwrap();
        s.set_last_snapshot(snapshot(14));
        assert_eq!((s.snapshot_drains, s.snapshot_resizes), (2, 1));
        assert_eq!(held(&s, 14..=14), [Some(Some(snapshot(14)))]);
        // A discard empties the ring, so the next snapshot has nothing to drop.
        s.discard();
        s.on_sent(15, t0 + 40 * MS, 1200, ELICITING, 14).unwrap();
        s.set_last_snapshot(snapshot(15));
        assert_eq!((s.snapshot_drains, s.snapshot_resizes), (2, 1));
        assert_eq!(held(&s, 15..=15), [Some(Some(snapshot(15)))]);
    }

    #[test]
    fn a_snapshot_is_found_by_packet_number_only_while_its_record_is_tracked() {
        // ACK processing reads the newest packet's snapshot by its number. A pruned record's
        // snapshot stays in the snapshot ring until the next snapshot drops it, but it is not
        // returned.
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        let snapshot = |delivered| SendSnapshot {
            delivered,
            first_send_time: 0,
            delivered_time: -1,
            from_send: false,
            app_limited: false,
            tx_in_flight: 1200,
            lost: 0,
            total_sent: delivered,
        };
        for pn in 0..4 {
            s.on_sent(pn, t0, 1200, ELICITING, pn).unwrap();
            s.set_last_snapshot(snapshot(pn));
        }
        s.on_sent(4, t0, 50, SentFlags::empty(), 4).unwrap();
        assert_eq!(s.snapshot(2), Some(&snapshot(2)));
        // Packet 4 does not have a snapshot, and packet 5 was not sent.
        assert_eq!((s.snapshot(4), s.snapshot(5)), (None, None));
        ack(&mut s, &[0..=1], t0 + 10 * MS).unwrap();
        s.prune(t0);
        assert_eq!(s.tracked(), 3);
        assert_eq!(
            (s.snapshot(1), s.snapshot(2), s.snapshot(3)),
            (None, Some(&snapshot(2)), Some(&snapshot(3))),
            "snapshots of a pruned record and of tracked ones"
        );
    }

    #[test]
    fn packets_sent_before_a_new_path_stay_tracked_but_leave_its_bytes_in_flight() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 4);
        s.start_path();
        assert_eq!((s.bytes_in_flight(), s.path_bytes_in_flight()), (4800, 0));
        assert_eq!(s.path_from(), 4);
        for pn in 4..8 {
            s.push_frame(stream_frame(1000 * pn));
            s.on_sent(pn, t0 + pn as u32 * MS, 1200, ELICITING, pn)
                .unwrap();
        }
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (9600, 4800)
        );

        // Old packets are still acknowledged and declared lost, which leaves the path's count
        // alone. Acknowledging 5 declares 0-2 lost and leaves 3, 4, 6 and 7.
        ack(&mut s, &[5..=5], t0 + 9 * MS).unwrap();
        let (_, events) = detect(&mut s, t0 + 9 * MS, &params(Duration::from_secs(1)));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (4800, 3600)
        );
        let (_, events) = ack(&mut s, &[5..=5, 3..=3], t0 + 9 * MS).unwrap();
        assert_eq!(events, [("acked", 3, vec![stream_frame(3000)])]);
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (3600, 3600)
        );

        // A second new path leaves out everything sent before it, whichever path it went on.
        s.start_path();
        assert_eq!(s.path_from(), 8);
        s.on_sent(8, t0 + 10 * MS, 1200, ELICITING, 8).unwrap();
        ack(&mut s, &[3..=5], t0 + 11 * MS).unwrap();
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (3600, 1200)
        );
        s.on_tx_dropped(TxSeqRange { start: 6, end: 8 }, |_| {});
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (1200, 1200)
        );
        s.on_tx_dropped(TxSeqRange { start: 8, end: 9 }, |_| {});
        assert_eq!((s.bytes_in_flight(), s.path_bytes_in_flight()), (0, 0));
        s.on_sent(9, t0 + 12 * MS, 1200, ELICITING, 9).unwrap();
        s.start_path();
        assert_eq!(s.discard(), 1200);
        assert_eq!((s.bytes_in_flight(), s.path_bytes_in_flight()), (0, 0));
    }

    #[test]
    fn packets_sent_to_another_address_stay_tracked_but_count_neither_in_flight_nor_for_rtt() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        let off_path = ELICITING | SentFlags::OFF_PATH;
        s.on_sent(0, t0, 1200, ELICITING, 0).unwrap();
        s.on_sent(1, t0 + MS, 1200, off_path, 1).unwrap();
        s.on_sent(2, t0 + 2 * MS, 1200, ELICITING, 2).unwrap();
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (3600, 2400)
        );

        // An ACK whose largest packet went to the other address does not give an RTT sample.
        let (summary, events) = ack(&mut s, &[1..=1], t0 + 10 * MS).unwrap();
        assert_eq!(events, [("acked", 1, vec![])]);
        assert_eq!(summary.rtt_sample, None);
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (2400, 2400)
        );
        let (summary, _) = ack(&mut s, &[1..=2], t0 + 12 * MS).unwrap();
        assert_eq!(
            summary.rtt_sample,
            Some(10 * MS),
            "packet 2 went on the path"
        );

        // Such packets are declared lost like any other, and those sent before a new path leave
        // its count only once. Acknowledging 8 declares 0 and 3-5 lost and leaves 6 and 7.
        s.on_sent(3, t0 + 13 * MS, 1200, off_path, 3).unwrap();
        s.on_sent(4, t0 + 14 * MS, 1200, off_path, 4).unwrap();
        s.start_path();
        assert_eq!((s.bytes_in_flight(), s.path_bytes_in_flight()), (3600, 0));
        for pn in 5..9 {
            s.on_sent(pn, t0 + (10 + pn as u32) * MS, 1200, ELICITING, pn)
                .unwrap();
        }
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (8400, 4800)
        );
        ack(&mut s, &[8..=8], t0 + 20 * MS).unwrap();
        let (_, events) = detect(&mut s, t0 + 20 * MS, &params(Duration::from_secs(1)));
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), [0, 3, 4, 5]);
        assert_eq!(
            (s.bytes_in_flight(), s.path_bytes_in_flight()),
            (2400, 2400)
        );
    }

    #[test]
    fn packets_sent_on_another_path_give_the_controller_no_acknowledged_bytes_or_losses() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        let off_path = ELICITING | SentFlags::OFF_PATH;
        // 0 went on the previous path, 1, 4 and 5 to the alternate path's address, and the
        // others on the current path.
        s.on_sent(0, t0, 1200, ELICITING, 0).unwrap();
        s.start_path();
        let sends = [
            (1, off_path, 10),
            (2, ELICITING, 20),
            (3, ELICITING, 25),
            (4, off_path, 30),
            (5, off_path, 40),
            (6, ELICITING, 50),
            (7, ELICITING, 51),
            (8, ELICITING, 52),
        ];
        for (pn, flags, ms) in sends {
            s.on_sent(pn, t0 + ms * MS, 1200, flags, pn).unwrap();
        }
        let on_path: Vec<_> = (0..9).filter(|&pn| s.get(pn).unwrap().on_path).collect();
        assert_eq!(on_path, [2, 3, 6, 7, 8]);

        // An acknowledgment counts only the bytes of packets that went on the current path.
        let (summary, _) = ack(&mut s, &[0..=1], t0 + 60 * MS).unwrap();
        assert_eq!((summary.newly_acked, summary.acked_bytes), (2, 0));
        let (summary, _) = ack(&mut s, &[0..=3], t0 + 60 * MS).unwrap();
        assert_eq!((summary.newly_acked, summary.acked_bytes), (2, 2400));

        // Losses of packets that went elsewhere count as losses, but do not start a congestion
        // event or establish persistent congestion, even in a run long enough to.
        let params = LossParams {
            first_rtt_sample: Some(t0),
            persistent_congestion: Some(Duration::from_micros(500)),
            ..params(Duration::from_secs(1))
        };
        ack(&mut s, &[8..=8], t0 + 60 * MS).unwrap();
        let (summary, events) = detect(&mut s, t0 + 60 * MS, &params);
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), [4, 5]);
        assert_eq!((summary.lost_packets, summary.lost_bytes), (2, 2400));
        assert_eq!(summary.largest_lost_sent, None);
        assert!(!summary.persistent_congestion);

        // The same run on the current path does both.
        let (summary, events) = detect(&mut s, t0 + 2000 * MS, &params);
        assert_eq!(events.iter().map(|e| e.1).collect::<Vec<_>>(), [6, 7]);
        assert_eq!(summary.largest_lost_sent, Some(t0 + 51 * MS));
        assert!(summary.persistent_congestion);
    }

    #[test]
    fn packets_in_dropped_datagrams_are_lost_at_once() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 6);
        ack(&mut s, &[4..=4], t0 + 10 * MS).unwrap();
        let mut events = Vec::new();
        let summary = s.on_tx_dropped(TxSeqRange { start: 2, end: 5 }, |e| events.push(event(&e)));
        events.sort_by_key(|e| e.1);
        assert_eq!(
            events,
            vec![
                ("lost", 2, vec![stream_frame(2000)]),
                ("lost", 3, vec![stream_frame(3000)])
            ]
        );
        assert_eq!(summary.lost_packets, 2);
        assert_eq!(summary.lost_bytes, 2400);
        assert_eq!(summary.largest_lost_sent, Some(t0 + 3 * MS));
        assert_eq!(s.bytes_in_flight(), 3600);
        assert_eq!(s.ack_eliciting_in_flight(), 3);
    }

    #[test]
    fn a_late_ack_of_a_packet_in_a_dropped_datagram_is_not_a_spurious_loss() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 3);
        s.on_tx_dropped(TxSeqRange { start: 1, end: 2 }, |_| {});
        assert_eq!(s.declared_lost(), 0);
        // A drop is not a congestion signal, so its acknowledgment does not prove a loss spurious.
        let (summary, events) = ack(&mut s, &[0..=2], t0 + 10 * MS).unwrap();
        assert_eq!(summary.spurious, 0);
        assert_eq!(events[1], ("acked-after-loss", 1, vec![stream_frame(1000)]));
    }

    /// A packet event as (kind, packet number, whether it reads dropped).
    fn dropped_event(e: &PacketEvent<'_>) -> (&'static str, u64, bool) {
        let (kind, p) = match e {
            PacketEvent::Acked(p) => ("acked", p),
            PacketEvent::AckedAfterLoss(p) => ("acked-after-loss", p),
            PacketEvent::Lost(p) => ("lost", p),
        };
        (kind, p.pn, p.dropped())
    }

    /// Returns, for each packet number below `n`, whether `s.get` reads it dropped.
    fn held_dropped(s: &SentPackets, n: u64) -> Vec<(u64, bool)> {
        (0..n)
            .map(|pn| (pn, s.get(pn).expect("a held packet").dropped()))
            .collect()
    }

    #[test]
    fn packets_of_a_dropped_datagram_read_dropped_on_their_loss_and_late_ack() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 4);
        let mut events = Vec::new();
        s.on_tx_dropped(TxSeqRange { start: 1, end: 3 }, |e| {
            events.push(dropped_event(&e));
        });
        events.sort_by_key(|e| e.1);
        assert_eq!(events, [("lost", 1, true), ("lost", 2, true)]);
        assert_eq!(
            held_dropped(&s, 4),
            [(0, false), (1, true), (2, true), (3, false)],
            "the ring's own view reads them dropped while their records are"
        );

        let mut events = Vec::new();
        s.on_ack([0..=3], t0 + 10 * MS, None, None, |e| {
            events.push(dropped_event(&e))
        })
        .unwrap();
        events.sort_by_key(|e| e.1);
        assert_eq!(
            events,
            [
                ("acked", 0, false),
                ("acked-after-loss", 1, true),
                ("acked-after-loss", 2, true),
                ("acked", 3, false),
            ]
        );
        // The dropped bit belongs to the view: an acknowledged record no longer reads dropped.
        assert_eq!(
            held_dropped(&s, 4),
            [(0, false), (1, false), (2, false), (3, false)]
        );
    }

    #[test]
    fn packets_acked_or_lost_by_detection_never_read_dropped() {
        let t0 = crate::recovery::test_epoch();
        let mut s = ring(t0, 6);
        let mut events = Vec::new();
        s.on_ack([5..=5], t0 + 6 * MS, None, None, |e| {
            events.push(dropped_event(&e))
        })
        .unwrap();
        assert_eq!(events, [("acked", 5, false)]);

        // 0-2 pass the packet threshold.
        let mut events = Vec::new();
        s.detect_lost(t0 + 6 * MS, &params(Duration::from_secs(1)), &[], |e| {
            events.push(dropped_event(&e));
        });
        assert_eq!(
            events,
            [("lost", 0, false), ("lost", 1, false), ("lost", 2, false)]
        );
        assert_eq!(
            held_dropped(&s, 6),
            (0..6).map(|pn| (pn, false)).collect::<Vec<_>>(),
            "lost, outstanding and acknowledged records do not read dropped"
        );

        let mut events = Vec::new();
        s.on_ack([0..=4], t0 + 7 * MS, None, None, |e| {
            events.push(dropped_event(&e))
        })
        .unwrap();
        events.sort_by_key(|e| e.1);
        assert_eq!(
            events,
            [
                ("acked-after-loss", 0, false),
                ("acked-after-loss", 1, false),
                ("acked-after-loss", 2, false),
                ("acked", 3, false),
                ("acked", 4, false),
            ],
            "a late ACK of a declared loss is not a dropped datagram's"
        );
        assert_eq!(
            held_dropped(&s, 6),
            (0..6).map(|pn| (pn, false)).collect::<Vec<_>>()
        );
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "only a view carries the dropped bit")]
    fn recording_a_packet_with_the_dropped_bit_is_a_caller_bug() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        let _ = s.on_sent(0, t0, 1200, ELICITING | SentFlags::DROPPED, 0);
    }

    #[test]
    fn repeated_acks_behind_a_lost_packet_skip_the_records_already_acknowledged() {
        let t0 = crate::recovery::test_epoch();
        let now = t0 + Duration::from_secs(30);
        let mut s = ring(t0, 20_000);
        // Packet 0 is lost and pins the front of the ring for a while.
        ack(&mut s, &[1..=19_999], now).unwrap();
        let (summary, _) = detect(&mut s, now, &params(Duration::from_secs(1)));
        assert_eq!(summary.lost_packets, 1);
        assert_eq!(s.tracked(), 20_000);
        // Processing ACK frames that repeat the ranges, which a peer may send many of in one
        // packet, visits only the records they could still change.
        s.examined = 0;
        for _ in 0..100 {
            let (summary, _) = ack(&mut s, &[1..=19_999], now).unwrap();
            assert_eq!(summary.newly_acked, 0);
            detect(&mut s, now, &params(Duration::from_secs(1)));
        }
        assert!(s.examined <= 100, "{}", s.examined);
        // The lost packet is still found when acknowledged late.
        let (summary, _) = ack(&mut s, &[0..=19_999], now).unwrap();
        assert_eq!(summary.spurious, 1);
    }

    #[test]
    fn steady_state_sending_reuses_the_ring_capacity() {
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        // Ten packets of two frames each in flight; each round acknowledges the oldest.
        let mut capacity = None;
        for pn in 0..10_000u64 {
            let at = t0 + Duration::from_micros(100 * pn);
            s.push_frame(stream_frame(pn * 1000));
            s.push_frame(SentFrame::Ping);
            s.on_sent(pn, at, 1200, ELICITING, pn).unwrap();
            if pn >= 10 {
                s.on_ack([pn - 10..=pn - 10], at, None, None, |_| {})
                    .unwrap();
                s.prune(at);
            }
            if pn == 100 {
                capacity = Some((s.pkts.capacity(), s.frames.capacity()));
            }
        }
        assert_eq!(Some((s.pkts.capacity(), s.frames.capacity())), capacity);
        assert_eq!(s.tracked(), 10);
    }

    /// The send snapshot that the capacity tests give packet `pn`.
    fn burst_snapshot(pn: u64) -> SendSnapshot {
        SendSnapshot {
            delivered: 1200 * pn,
            first_send_time: 0,
            delivered_time: 0,
            from_send: true,
            app_limited: false,
            tx_in_flight: 1200,
            lost: 0,
            total_sent: 1200 * pn,
        }
    }

    #[test]
    fn an_ack_that_empties_a_grown_ring_gives_back_its_capacity() {
        // A burst of 1,500 packets, each with a frame and a send snapshot, grows the record, frame
        // and snapshot rings to 2,048 entries. An ACK of the even packets leaves the odd ones as
        // holes, and the prune after it keeps every ring. The ACK of the odd packets empties the
        // space, the prune after it keeps the capacity too, and the shrink gives back what the
        // rings hold beyond 256 entries.
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        for pn in 0..1500 {
            s.push_frame(stream_frame(1000 * pn));
            s.on_sent(pn, t0, 1200, ELICITING, pn).unwrap();
            s.set_last_snapshot(burst_snapshot(pn));
        }
        let even: Vec<_> = (0..750).rev().map(|i| 2 * i..=2 * i).collect();
        ack(&mut s, &even, t0 + 10 * MS).unwrap();
        s.prune(t0);
        assert_eq!(s.tracked(), 1499);
        let held = s.capacities();
        assert_eq!(
            (held, s.emptied_after_growth()),
            ([2048, 2048, 1024, 2048], false),
            "a ring that still holds records"
        );
        ack(&mut s, &[0..=1499], t0 + 20 * MS).unwrap();
        // The next packet is being built while the space empties.
        s.push_frame(SentFrame::Ack { largest: 9 });
        s.prune(t0);
        assert_eq!(s.tracked(), 0);
        assert_eq!(
            (s.capacities(), s.emptied_after_growth()),
            (held, true),
            "the emptied space, before the shrink"
        );
        s.shrink();
        let kept = s.capacities();
        assert!(
            kept.iter().all(|&c| c <= 256),
            "the record, frame, hole and snapshot rings of an emptied space: {kept:?}, from \
             {held:?}"
        );
        // The frame of the packet being built stays, and the snapshots that follow belong to
        // their own packets: an ACK-only packet does not have one.
        s.on_sent(1500, t0 + 30 * MS, 50, SentFlags::empty(), 1500)
            .unwrap();
        s.push_frame(stream_frame(1_500_000));
        s.on_sent(1501, t0 + 30 * MS, 1200, ELICITING, 1501)
            .unwrap();
        s.set_last_snapshot(burst_snapshot(1501));
        let ack_only = s.get(1500).unwrap();
        assert_eq!(
            (frames(&ack_only), ack_only.snapshot),
            (vec![SentFrame::Ack { largest: 9 }], None)
        );
        let next = s.get(1501).unwrap();
        assert_eq!(
            (frames(&next), next.snapshot),
            (vec![stream_frame(1_500_000)], Some(&burst_snapshot(1501)))
        );
    }

    #[test]
    fn bursts_below_the_threshold_never_reallocate() {
        // Each burst of 400 packets, a frame and a send snapshot each, grows the record, frame and
        // snapshot rings to 512 entries, which is not past the shrink threshold, so an emptied
        // space keeps them. The idle time between the bursts does not give that capacity back, and
        // later bursts reuse it.
        let t0 = crate::recovery::test_epoch();
        let mut s = SentPackets::new(t0, 0);
        let mut first_burst = None;
        for burst in 0..10u32 {
            let at = t0 + burst * Duration::from_secs(1);
            let first = s.next_pn();
            for pn in first..first + 400 {
                s.push_frame(stream_frame(1000 * pn));
                s.on_sent(pn, at, 1200, ELICITING, pn).unwrap();
                s.set_last_snapshot(burst_snapshot(pn));
            }
            let sent = s.capacities();
            let grown = *first_burst.get_or_insert(sent);
            ack(&mut s, &[first..=first + 399], at + 10 * MS).unwrap();
            s.prune(at + 10 * MS);
            assert_eq!(s.tracked(), 0);
            assert!(
                !s.emptied_after_growth(),
                "burst {burst}: a record ring of 512 entries has not grown past the threshold"
            );
            assert_eq!(
                (sent, s.capacities()),
                (grown, grown),
                "burst {burst}: the ring capacities after its sends and after its prune"
            );
        }
        assert_eq!(
            first_burst,
            Some([512, 512, 0, 512]),
            "the record, frame, hole and snapshot rings after the first burst's sends"
        );
    }
}
