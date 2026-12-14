/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Instrumentation records, the tap: compact records of what a connection's ACK processing, loss
//! detection, transmit attempts and key discards did, for a host that rebuilds a transport
//! monitor's view from them (proposal §11's instrumentation ring).
//!
//! A connection writes records only under its mask ([`Connection::set_tap_mask`]), which is 0 by
//! default, and only into a [`TapBuf`] its caller passes to an entry point; with mask 0 it writes
//! nothing. The records describe only the packets mvfst tracks, those with an ack-eliciting frame:
//! a packet without one gets no Sent record and no Outcome, and adds nothing to an AckFrame or a
//! Dropped record.
//!
//! # Framing
//!
//! Records are written in groups. Each group starts with a 16-byte [`GroupHeader`] carrying the
//! [`ConnKey`](crate::ConnKey) of the connection that wrote it, the group's length (a multiple of
//! 8, header included), its kind, its flags and its packet number space. A reader skips a group
//! whose kind it does not know by its length. An [`Outcome`] rides inside its AckFrame or LossEvent
//! group, after the group's leading record. The Sent records of one transmit attempt share a
//! group. One ACK frame's groups come in this order: AckFrame, AckSample, RecvTs, StreamProgress,
//! StreamAck; one transmit attempt's: Sent, StreamTx, TxSummary, then its AppLimited record. Every
//! field is little-endian at the offset of its `#[repr(C)]` struct, which [`LAYOUTS`] lists. Times
//! are signed microseconds from the buffer's epoch, the time of the first record after the last
//! drain; a time that does not fit saturates and sets [`flags::TIME_SATURATED`]. The `_ns` times
//! of [`AckSample`] and [`RecvTsEntry`] are signed nanoseconds from the same epoch.
//!
//! Under bit 9, each Sent, AckFrame, Outcome and AppLimited record is followed by its DETAIL
//! extension, and its group's header carries [`flags::DETAIL`]: an AckFrame group's Outcomes then
//! start after its [`AckFrameDetail`], and each Outcome takes 16 bytes with its [`OutcomeDetail`].
//! A [`SentDetail`]'s application-limited time is mvfst's getTotalAppLimitedTime, counted while the
//! mask is not 0 by a tracker that moves only on the connection's writes that send a datagram, on a
//! change of the mask from or to 0, and on a client's Retry, which starts it again from 0 as
//! mvfst's new connection state does; a migration does not move it. The AppLimited records, under
//! bit 3, start at the first group after the bit turns on, from the connection's reason, which an
//! attempt that sent nothing may have changed, so the time they give can differ from the tracker's.
//! The write count and the ack-eliciting packets that the TxSummary records and the DETAIL
//! extensions carry count only while bit 8 or 9 is set, and a [`StreamProgress`]'s `retx_acked`
//! only while bit 5 is: no count is kept that no bit reads.
//!
//! # Mask bits
//!
//! | Bit | Records |
//! |---|---|
//! | 0-2 ([`mask::ACK_FRAME`], [`mask::OUTCOME`], [`mask::LOSS_EVENT`]) | any of them: an [`AckFrame`] group per ACK frame and a [`LossEvent`] group per timeout loss and dropped datagram, each with its [`Outcome`]s |
//! | 3 ([`mask::APP_LIMITED`]) | [`AppLimited`] on each change of the application-limited reason |
//! | 0-3 | any of them: a [`Dropped`] group when a space's keys are discarded |
//! | 4 ([`mask::SENT`]) | a [`Sent`] record per sealed ack-eliciting packet |
//! | 5 ([`mask::STREAM_PROGRESS`]) | a [`StreamProgress`] group per ACK frame, one record per stream it acknowledged |
//! | 6 ([`mask::VERBOSE`]) | a [`StreamTx`] group per transmit attempt, one record per STREAM frame sent, and a [`StreamAck`] group per ACK frame, one record per interval it newly delivered |
//! | 7 ([`mask::RECV_TS`]) | a RecvTs group per ACK frame in the application data space whose receive timestamps the connection maps and that newly acknowledges a tracked packet with one: its [`RecvTsHeader`], then a [`RecvTsEntry`] per such packet |
//! | 8 ([`mask::TX_SUMMARY`]) | a [`TxSummary`] per transmit attempt that sent a datagram |
//! | 9 ([`mask::DETAIL`]) | the DETAIL extensions ([`SentDetail`], [`AckFrameDetail`], [`OutcomeDetail`], [`AppLimitedDetail`]) |
//! | 11 ([`mask::ACK_SAMPLE`]) | an [`AckSample`] group per ACK frame that newly acknowledged a tracked packet, in builds with the `ack-samples` feature, which Cargo builds do not have ([`WRITES_ACK_SAMPLES`]) |
//!
//! Bits 0-3 are the recovery mask, [`mask::RECOVERY`]. The stream groups of bits 5 and 6 and the
//! AckSample groups of bit 11 are written without the ACK bits too. A mask change from 0 sets the
//! gap flag on the connection's next group, and a change between two non-zero masks does not set
//! it. The first group a connection writes with bit 3 set comes after an AppLimited record with
//! its current reason.
//!
//! # Overflow
//!
//! A [`TapBuf`] grows by doubling up to its cap. A group that would pass the cap is not written:
//! it counts once in the writing connection's
//! [`ConnCounters::tap_overflows`](crate::ConnCounters::tap_overflows), and that connection's next
//! group that fits carries [`flags::GAP`]; under bit 3, that group is an AppLimited record with the
//! reason the skipped records reached, as mvfst's tracker moves only on a write.

use std::mem::offset_of;
use std::mem::size_of;
use std::ops::Range;
use std::time::Duration;
use std::time::Instant;

#[cfg(doc)]
use crate::Connection;
use crate::recovery::Space;
use crate::recovery::sent::PacketEvent;
use crate::recovery::sent::SentFlags;
use crate::recovery::sent::SentFrame;
use crate::recovery::sent::SentPacket;
use crate::streams::conn::Delivery;

/// The mask bits of [`Connection::set_tap_mask`].
pub mod mask {
    /// An [`AckFrame`](super::AckFrame) group per ACK frame.
    pub const ACK_FRAME: u16 = 1 << 0;
    /// [`Outcome`](super::Outcome)s, which ride in AckFrame and LossEvent groups.
    pub const OUTCOME: u16 = 1 << 1;
    /// A [`LossEvent`](super::LossEvent) group per timeout loss and dropped datagram.
    pub const LOSS_EVENT: u16 = 1 << 2;
    /// [`AppLimited`](super::AppLimited) records.
    pub const APP_LIMITED: u16 = 1 << 3;
    /// [`Sent`](super::Sent) records: the send bit.
    pub const SENT: u16 = 1 << 4;
    /// [`StreamProgress`](super::StreamProgress) records, which the stream tap writes.
    pub const STREAM_PROGRESS: u16 = 1 << 5;
    /// [`StreamTx`](super::StreamTx) and [`StreamAck`](super::StreamAck) records, which the stream
    /// tap writes.
    pub const VERBOSE: u16 = 1 << 6;
    /// [`RecvTsHeader`](super::RecvTsHeader) records with their entries.
    pub const RECV_TS: u16 = 1 << 7;
    /// [`TxSummary`](super::TxSummary) records.
    pub const TX_SUMMARY: u16 = 1 << 8;
    /// The DETAIL extensions of Sent, AckFrame, Outcome and AppLimited records.
    pub const DETAIL: u16 = 1 << 9;
    /// [`AckSample`](super::AckSample) records.
    pub const ACK_SAMPLE: u16 = 1 << 11;
    /// The recovery records: AckFrame, Outcome, LossEvent and AppLimited.
    pub const RECOVERY: u16 = 0x000f;
    /// Any of these turns on the AckFrame and LossEvent groups with their Outcomes.
    pub(crate) const ACK: u16 = ACK_FRAME | OUTCOME | LOSS_EVENT;
}

/// Whether this build's connections write the AckSample records of [`mask::ACK_SAMPLE`]. Only
/// builds with the `ack-samples` feature do, and Cargo builds do not have it; without it, the bit
/// is accepted and writes nothing.
pub const WRITES_ACK_SAMPLES: bool = cfg!(feature = "ack-samples");

/// The kind numbers of the records, as [`GroupHeader::kind`] and [`LAYOUTS`] carry them. A group's
/// kind is the kind of its leading record.
pub mod kind {
    /// The [`GroupHeader`](super::GroupHeader), only in the layout table.
    pub const HEADER: u8 = 0;
    /// [`AckFrame`](super::AckFrame), a group kind.
    pub const ACK_FRAME: u8 = 1;
    /// [`Outcome`](super::Outcome), inside AckFrame and LossEvent groups.
    pub const OUTCOME: u8 = 2;
    /// [`LossEvent`](super::LossEvent), a group kind.
    pub const LOSS_EVENT: u8 = 3;
    /// [`AppLimited`](super::AppLimited), a group kind.
    pub const APP_LIMITED: u8 = 4;
    /// [`Dropped`](super::Dropped), a group kind.
    pub const DROPPED: u8 = 5;
    /// [`Sent`](super::Sent), a group kind.
    pub const SENT: u8 = 6;
    /// [`StreamProgress`](super::StreamProgress), a group kind.
    pub const STREAM_PROGRESS: u8 = 7;
    /// [`StreamTx`](super::StreamTx), a group kind.
    pub const STREAM_TX: u8 = 8;
    /// [`StreamAck`](super::StreamAck), a group kind.
    pub const STREAM_ACK: u8 = 9;
    /// [`RecvTsHeader`](super::RecvTsHeader), a group kind.
    pub const RECV_TS: u8 = 10;
    /// [`RecvTsEntry`](super::RecvTsEntry), inside RecvTs groups.
    pub const RECV_TS_ENTRY: u8 = 11;
    /// [`TxSummary`](super::TxSummary), a group kind.
    pub const TX_SUMMARY: u8 = 12;
    /// [`SentDetail`](super::SentDetail), appended to each Sent record under DETAIL.
    pub const SENT_DETAIL: u8 = 13;
    /// [`AckFrameDetail`](super::AckFrameDetail), appended to the AckFrame record under DETAIL.
    pub const ACK_FRAME_DETAIL: u8 = 14;
    /// [`OutcomeDetail`](super::OutcomeDetail), appended to each Outcome under DETAIL.
    pub const OUTCOME_DETAIL: u8 = 15;
    /// [`AppLimitedDetail`](super::AppLimitedDetail), appended to the AppLimited record under
    /// DETAIL.
    pub const APP_LIMITED_DETAIL: u8 = 16;
    /// [`AckSample`](super::AckSample), a group kind.
    pub const ACK_SAMPLE: u8 = 17;

    /// Returns whether a group may have kind `kind`.
    pub const fn is_group(kind: u8) -> bool {
        matches!(
            kind,
            ACK_FRAME
                | LOSS_EVENT
                | APP_LIMITED
                | DROPPED
                | SENT
                | STREAM_PROGRESS
                | STREAM_TX
                | STREAM_ACK
                | RECV_TS
                | TX_SUMMARY
                | ACK_SAMPLE
        )
    }
}

/// The bits of [`GroupHeader::flags`].
pub mod flags {
    /// The connection skipped a group before this one, because the buffer was full or its mask
    /// had just turned on: totals do not continue across it.
    pub const GAP: u8 = 1 << 0;
    /// AckFrame: the frame newly acknowledged no ack-eliciting packet, so the newly acked fields
    /// are 0.
    pub const NONE_NEWLY_ACKED: u8 = 1 << 1;
    /// AckFrame: the frame gave no RTT sample of a newly acknowledged ack-eliciting largest packet,
    /// so `rtt_sample_us` is 0.
    pub const NO_RTT_SAMPLE: u8 = 1 << 2;
    /// AckFrame under DETAIL: the controller has no bandwidth estimate, so `bandwidth_bps` is 0.
    pub const NO_BANDWIDTH: u8 = 1 << 3;
    /// AckFrame under DETAIL: the frame was a plain ACK frame without ECN counts, so the counts
    /// are 0.
    pub const NO_ECN: u8 = 1 << 4;
    /// Each record of the group carries its DETAIL extension.
    pub const DETAIL: u8 = 1 << 6;
    /// A time in the group did not fit and saturated.
    pub const TIME_SATURATED: u8 = 1 << 7;
}

/// The values of [`Outcome::kind`].
pub mod outcome {
    /// Newly acknowledged.
    pub const ACKED: u8 = 0;
    /// Acknowledged after it was declared lost.
    pub const ACKED_AFTER_LOSS: u8 = 1;
    /// Declared lost.
    pub const LOST: u8 = 2;
    /// [`Outcome::flags`](super::Outcome::flags): the packet's datagram did not leave (a
    /// dropped datagram), now or before an acknowledgment after loss.
    pub const DROPPED: u8 = 1 << 0;
}

/// The bits of [`StreamProgress::flags`].
pub mod progress {
    /// The stream's FIN is acknowledged.
    pub const FIN_ACKED: u8 = 1 << 0;
    /// A nonempty frame of the stream was in a packet the ACK frame newly acknowledged, not one it
    /// acknowledged after loss.
    pub const NEWLY_ACKED: u8 = 1 << 1;
}

/// The bits of [`StreamTx::flags`] and [`StreamAck::flags`].
pub mod stream {
    /// StreamTx: the frame carried the FIN. StreamAck: the run (adjacent frames of the stream with
    /// the same flags that one ACK frame acknowledged) newly acknowledged the FIN, and this record,
    /// the run's last, ends at the FIN's offset, so a stream has at most one record with the bit.
    /// A FIN acknowledged in a zero-length frame alone in its run, or under bytes acknowledged
    /// earlier, gets no StreamAck FIN; StreamProgress's
    /// [`FIN_ACKED`](super::progress::FIN_ACKED) shows it.
    pub const FIN: u8 = 1 << 0;
    /// The frames had the retransmission bit.
    pub const RETX: u8 = 1 << 1;
    /// StreamAck: the packet was acknowledged after it was declared lost.
    pub const AFTER_LOSS: u8 = 1 << 2;
}

/// The bits of [`AckSample::flags`]. When [`L_NEWLY_ACKED`](ack_sample::L_NEWLY_ACKED) is clear,
/// the others are clear too; [`GATE_PASS`](ack_sample::GATE_PASS) comes only with
/// [`LAST_ACKED`](ack_sample::LAST_ACKED).
pub mod ack_sample {
    /// The frame newly acknowledged its Largest Acknowledged, a tracked packet, L: mvfst's
    /// `getLargestAckedPacket()` is not null.
    pub const L_NEWLY_ACKED: u8 = 1 << 0;
    /// L was sent after the connection processed its first ACK frame that newly acknowledged a
    /// tracked packet, so mvfst stamped it with `lastAckedPacketInfo`.
    pub const LAST_ACKED: u8 = 1 << 1;
    /// The frame's adjusted ACK time, its receive time less its ACK Delay, is at or after the
    /// adjusted ACK time in L's `lastAckedPacketInfo`.
    pub const GATE_PASS: u8 = 1 << 2;
    /// L's last-acked adjusted ACK time is unknown and the frame's does not reach L's send time,
    /// so the gate is undecided.
    pub const GATE_UNRESOLVED: u8 = 1 << 3;
    /// L was sent before the connection's derivation began, so `al_us` is unknown. After a late
    /// start, so is whether mvfst stamped L with `lastAckedPacketInfo`, and
    /// [`LAST_ACKED`] is then clear.
    pub const AL_UNKNOWN: u8 = 1 << 4;
}

/// The bits of [`RecvTsHeader::flags`].
pub mod recv_ts {
    /// The frame newly acknowledged its Largest Acknowledged, a tracked packet.
    pub const L_NEWLY_ACKED: u8 = 1 << 0;
}

/// The values of [`RecvTsHeader::encoding`]: the ACK form whose receive timestamps the group
/// holds.
pub mod encoding {
    /// mvfst's ACK_RECEIVE_TIMESTAMPS (0xB0).
    pub const LEGACY: u8 = 1;
    /// mvfst's ACK_EXTENDED (0xB1), with its receive timestamp feature.
    pub const EXTENDED: u8 = 2;
    /// The ACK_RECEIVE_TIMESTAMPS of draft-ietf-quic-receive-ts-02, with or without ECN counts.
    pub const DRAFT_02: u8 = 3;
}

/// The values of [`LossEvent::cause`].
pub mod cause {
    /// The loss detection timer declared the packets lost by time.
    pub const TIMEOUT: u8 = 0;
    /// The backend reported their datagrams did not leave.
    pub const DROPPED: u8 = 1;
}

/// The bits of [`AppLimited::reason`]; 0 is not limited.
pub mod reason {
    /// Nothing to send with at least a datagram of congestion window left, mvfst's definition.
    pub const IDLE: u8 = 1 << 0;
    /// Connection flow control stopped the attempt, which mvfst does not count.
    pub const CONN_FLOW_CONTROL: u8 = 1 << 1;
}

/// [`GroupHeader::space`] of a group whose kind has no packet number space.
pub const NO_SPACE: u8 = 0xff;

/// A field of a record: its name, offset and size in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TapField {
    /// The field's name.
    pub name: &'static str,
    /// Its offset from the start of the record.
    pub offset: usize,
    /// Its size.
    pub size: usize,
}

/// The layout of one record kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TapLayout {
    /// The kind number.
    pub kind: u8,
    /// The record's name.
    pub name: &'static str,
    /// Its size in bytes.
    pub size: usize,
    /// Its fields, in order.
    pub fields: &'static [TapField],
}

/// A fixed-size record of the tap, written little-endian at the offsets of its `#[repr(C)]`
/// layout.
pub trait TapRecord: Copy + Default {
    /// Its kind number.
    const KIND: u8;
    /// Its name in the layout table.
    const NAME: &'static str;
    /// Its size in bytes.
    const SIZE: usize;
    /// Its fields.
    const FIELDS: &'static [TapField];

    /// Writes the record into `out`, which holds at least [`SIZE`](Self::SIZE) bytes.
    fn encode(&self, out: &mut [u8]);

    /// Reads a record from `bytes`, which hold at least [`SIZE`](Self::SIZE) bytes.
    fn decode(bytes: &[u8]) -> Self;

    /// Returns the record's bytes.
    fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0; 64];
        self.encode(&mut out);
        out
    }
}

/// A field value of a record.
trait Field: Copy {
    const SIZE: usize;
    fn put(self, out: &mut [u8]);
    fn get(bytes: &[u8]) -> Self;
}

macro_rules! int_field {
    ($($ty:ty),*) => {$(
        impl Field for $ty {
            const SIZE: usize = size_of::<$ty>();
            fn put(self, out: &mut [u8]) {
                out[..Self::SIZE].copy_from_slice(&self.to_le_bytes());
            }
            fn get(bytes: &[u8]) -> Self {
                let mut raw = [0; size_of::<$ty>()];
                raw.copy_from_slice(&bytes[..Self::SIZE]);
                <$ty>::from_le_bytes(raw)
            }
        }
    )*};
}

int_field!(u8, u16, u32, u64, i32, i64);

impl<const N: usize> Field for [u8; N] {
    const SIZE: usize = N;
    fn put(self, out: &mut [u8]) {
        out[..N].copy_from_slice(&self);
    }
    fn get(bytes: &[u8]) -> Self {
        let mut raw = [0; N];
        raw.copy_from_slice(&bytes[..N]);
        raw
    }
}

macro_rules! record {
    (
        $(#[$meta:meta])*
        $name:ident = $kind:expr, $size:literal {
            $($(#[$field_meta:meta])* $field:ident: $ty:ty,)*
        }
    ) => {
        $(#[$meta])*
        #[repr(C)]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            $($(#[$field_meta])* pub $field: $ty,)*
        }

        const _: () = assert!(size_of::<$name>() == $size);

        impl TapRecord for $name {
            const KIND: u8 = $kind;
            const NAME: &'static str = stringify!($name);
            const SIZE: usize = size_of::<$name>();
            const FIELDS: &'static [TapField] = &[$(TapField {
                name: stringify!($field),
                offset: offset_of!($name, $field),
                size: <$ty as Field>::SIZE,
            },)*];

            fn encode(&self, out: &mut [u8]) {
                $(Field::put(self.$field, &mut out[offset_of!($name, $field)..]);)*
            }

            fn decode(bytes: &[u8]) -> Self {
                Self {
                    $($field: Field::get(&bytes[offset_of!($name, $field)..]),)*
                }
            }
        }
    };
}

record! {
    /// The 16-byte header of every group.
    GroupHeader = kind::HEADER, 16 {
        /// The slot index of the [`ConnKey`](crate::ConnKey) of the connection that wrote it.
        slot: u32,
        /// The generation of that key.
        generation: u32,
        /// The group's length in bytes, header included; a multiple of 8.
        len: u32,
        /// The kind of its leading record.
        kind: u8,
        /// [`flags`] bits: bit 0 is the gap flag, the others belong to the kind.
        flags: u8,
        /// The packet number space (0 Initial, 1 Handshake, 2 Application Data), or [`NO_SPACE`].
        space: u8,
        /// Zero.
        reserved: u8,
    }
}

record! {
    /// One ACK frame, followed in its group by an [`Outcome`] per event of an ack-eliciting packet:
    /// newly acknowledged, acknowledged after loss, or declared lost by the loss detection the
    /// frame ran, in the order ACK processing reported them. The newly acked fields count only
    /// ack-eliciting packets.
    AckFrame = kind::ACK_FRAME, 56 {
        /// The frame's Largest Acknowledged, the reference of its Outcomes' deltas.
        largest_pn: u64,
        /// The tx_seq of the largest ack-eliciting packet the frame newly acknowledged.
        newly_acked_tx_seq: u64,
        /// The connection's tx_seq when it processed the frame: the sequence number of the next
        /// datagram it builds.
        tx_seq: u64,
        /// The bytes of ack-eliciting packets newly acknowledged while an ACK bit was set, or
        /// bit 11 in builds that write AckSample records ([`WRITES_ACK_SAMPLES`]), this frame
        /// included, on every path: mvfst's `totalBytesAcked`.
        bytes_acked: u64,
        /// The tx_seq of the oldest record any space's sent-packet ring still holds after the
        /// frame, or `tx_seq` when every ring is empty: no later frame newly acknowledges a packet
        /// sent in an earlier datagram.
        oldest_tx_seq: u64,
        /// When the frame arrived.
        t_recv: i32,
        /// The decoded ACK Delay, in µs, saturating.
        ack_delay_us: u32,
        /// The send time of the largest ack-eliciting packet the frame newly acknowledged.
        newly_acked_time_sent: i32,
        /// The RTT sample in µs, unadjusted for ACK Delay, when the frame's Largest Acknowledged is
        /// that packet.
        rtt_sample_us: u32,
    }
}

record! {
    /// What happened to one ack-eliciting packet, inside an AckFrame or LossEvent group.
    Outcome = kind::OUTCOME, 8 {
        /// The group's reference packet number minus this packet's.
        pn_delta: i32,
        /// The packet's size, QUIC header and AEAD tag included.
        size: u16,
        /// An [`outcome`] value.
        kind: u8,
        /// [`outcome::DROPPED`] or 0.
        flags: u8,
    }
}

impl Outcome {
    /// Returns the record's bytes as one little-endian word, as [`TapRecord::encode`] writes
    /// them.
    fn word(&self) -> [u8; Self::SIZE] {
        let word = u64::from(self.pn_delta as u32) << (8 * offset_of!(Outcome, pn_delta))
            | u64::from(self.size) << (8 * offset_of!(Outcome, size))
            | u64::from(self.kind) << (8 * offset_of!(Outcome, kind))
            | u64::from(self.flags) << (8 * offset_of!(Outcome, flags));
        word.to_le_bytes()
    }
}

record! {
    /// Losses outside an ACK frame: a loss timeout, or datagrams the backend dropped, in one
    /// space, followed in its group by a Lost [`Outcome`] per ack-eliciting packet.
    LossEvent = kind::LOSS_EVENT, 16 {
        /// The packet number of the group's first Outcome, the reference of their deltas.
        ref_pn: u64,
        /// When the loss was declared.
        time: i32,
        /// A [`cause`] value.
        cause: u8,
        /// Zero.
        reserved: [u8; 3],
    }
}

record! {
    /// A change of the connection's application-limited reason, or its reason ahead of its first
    /// group after its mask turned on or after an overflow.
    AppLimited = kind::APP_LIMITED, 16 {
        /// The connection's tx_seq at the change: the datagrams from it on were sent in the new
        /// state.
        tx_seq: u64,
        /// When it changed.
        time: i32,
        /// [`reason`] bits; 0 is not limited.
        reason: u8,
        /// Zero.
        reserved: [u8; 3],
    }
}

record! {
    /// A space's keys were discarded; the space is in the header.
    Dropped = kind::DROPPED, 8 {
        /// When.
        time: i32,
        /// The bytes of ack-eliciting packets that left flight with it.
        bytes: u32,
    }
}

record! {
    /// One sealed ack-eliciting packet.
    Sent = kind::SENT, 24 {
        /// Its packet number.
        pn: u64,
        /// The tx_seq of its datagram, which the datagram's coalesced packets share.
        tx_seq: u64,
        /// Its send time: its run's release.
        time_sent: i32,
        /// Its size, QUIC header and AEAD tag included.
        size: u16,
        /// Its packet number space.
        space: u8,
        /// Its [`SentFlags`] bits.
        flags: u8,
    }
}

record! {
    /// A stream's progress after one ACK frame, written by the stream tap.
    StreamProgress = kind::STREAM_PROGRESS, 40 {
        /// The stream ID.
        id: u64,
        /// The end of the bytes acknowledged in order.
        acked_end: u64,
        /// The end of the bytes sent.
        sent_end: u64,
        /// The bytes acknowledged that a retransmission delivered, counted while bit 5 is set.
        retx_acked: u64,
        /// When the frame arrived.
        t_recv: i32,
        /// Per-record flags.
        flags: u8,
        /// Zero.
        reserved: [u8; 3],
    }
}

record! {
    /// A STREAM frame sent, written by the stream tap under VERBOSE.
    StreamTx = kind::STREAM_TX, 32 {
        /// The stream ID.
        id: u64,
        /// The offset of the frame's first byte.
        offset: u64,
        /// The packet number of the packet that carried it.
        pn: u64,
        /// The frame's length.
        len: u16,
        /// Per-record flags.
        flags: u8,
        /// Zero.
        reserved: u8,
        /// When.
        time: i32,
    }
}

record! {
    /// A stream interval newly delivered by an acknowledged frame, written by the stream tap under
    /// VERBOSE.
    StreamAck = kind::STREAM_ACK, 32 {
        /// The stream ID.
        id: u64,
        /// The offset of the interval's first byte.
        offset: u64,
        /// The packet number of the packet that carried it.
        pn: u64,
        /// The interval's length, at most 65,535.
        len: u16,
        /// Per-record flags.
        flags: u8,
        /// Zero.
        reserved: u8,
        /// When the frame arrived.
        time: i32,
    }
}

record! {
    /// The leading record of a RecvTs group: the peer's receive timestamps from one ACK frame,
    /// followed by `count` [`RecvTsEntry`] records.
    RecvTsHeader = kind::RECV_TS, 16 {
        /// The frame's Largest Acknowledged.
        largest_pn: u64,
        /// The entries that follow.
        count: u16,
        /// The timestamp encoding the frame used.
        encoding: u8,
        /// [`recv_ts`] bits.
        flags: u8,
        /// Zero.
        reserved: [u8; 4],
    }
}

record! {
    /// One newly acknowledged ack-eliciting packet with a peer receive timestamp.
    RecvTsEntry = kind::RECV_TS_ENTRY, 24 {
        /// The peer's receive time, in µs as the frame decodes it.
        recv_time_us: u64,
        /// The packet's send time, in signed nanoseconds from the buffer's epoch.
        send_time_ns: i64,
        /// The packet's number below the header's `largest_pn`.
        pn_delta: u32,
        /// The packet's size, QUIC header and AEAD tag included.
        size: u16,
        /// Zero.
        reserved: u16,
    }
}

record! {
    /// One transmit attempt that sent a datagram, with mvfst's per-write totals.
    TxSummary = kind::TX_SUMMARY, 40 {
        /// The connection's attempts that sent a datagram so far, counted while bit 8 or 9 is
        /// set: mvfst's `writeCount`.
        write_count: u64,
        /// The congestion window.
        cwnd: u64,
        /// The bytes the window allowed.
        writable: u64,
        /// The bytes of every packet of the attempt: mvfst's `numBytesWritten`.
        bytes: u32,
        /// When.
        time: i32,
        /// The send time of the attempt's last packet.
        last_sent: i32,
        /// Every packet of the attempt: mvfst's `numPacketsWritten`.
        packets: u16,
        /// Its ack-eliciting packets: mvfst's `numAckElicitingPacketsWritten`.
        ack_eliciting: u16,
    }
}

record! {
    /// The DETAIL extension of a Sent record.
    SentDetail = kind::SENT_DETAIL, 32 {
        /// Bytes in flight after the packet.
        inflight: u64,
        /// The bytes of every packet sent so far.
        total_bytes_sent: u64,
        /// The ack-eliciting packets sent so far, counted while bit 8 or 9 is set.
        total_ack_eliciting: u32,
        /// The packet's encoded body size.
        body_size: u16,
        /// Zero.
        reserved: u16,
        /// The time the connection was application-limited so far while its mask was not 0, in
        /// µs.
        total_app_limited_us: u64,
    }
}

record! {
    /// The DETAIL extension of an AckFrame record.
    AckFrameDetail = kind::ACK_FRAME_DETAIL, 40 {
        /// The congestion window.
        cwnd: u64,
        /// The bytes the window allows.
        writable: u64,
        /// The bandwidth estimate in bits per second, or 0 with [`flags::NO_BANDWIDTH`].
        bandwidth_bps: u64,
        /// The frame's ECT(0) count.
        ecn_ect0: u32,
        /// The frame's ECT(1) count.
        ecn_ect1: u32,
        /// The frame's ECN-CE count.
        ecn_ce: u32,
        /// Zero.
        reserved: u32,
    }
}

record! {
    /// The DETAIL extension of an Outcome; both fields are 0 for an acknowledged packet.
    OutcomeDetail = kind::OUTCOME_DETAIL, 8 {
        /// For a packet lost by the time threshold, the threshold's dividend in force.
        timeout_dividend: u32,
        /// For a packet lost by the packet threshold, the largest acknowledged less its number.
        reorder_distance: u32,
    }
}

record! {
    /// The DETAIL extension of an AppLimited record.
    AppLimitedDetail = kind::APP_LIMITED_DETAIL, 32 {
        /// The connection's write count, as TxSummary's.
        write_count: u64,
        /// The congestion window.
        cwnd: u64,
        /// The bytes the window allows.
        writable: u64,
        /// The send time of the connection's last packet of any kind.
        last_sent: i32,
        /// Zero.
        reserved: u32,
    }
}

record! {
    /// One ACK frame that newly acknowledged a tracked packet, with what mvfst's per-packet
    /// state gives a per-frame bandwidth estimator for it. The space is in the header, and times
    /// are signed nanoseconds from the buffer's epoch, which do not saturate.
    AckSample = kind::ACK_SAMPLE, 56 {
        /// The frame's Largest Acknowledged.
        largest_pn: u64,
        /// The bytes of tracked packets newly acknowledged while an ACK bit or bit 11 was set,
        /// this frame included: mvfst's `totalBytesAcked`, as in [`AckFrame::bytes_acked`].
        bytes_acked: u64,
        /// When the frame arrived.
        t_recv_ns: i64,
        /// L's send time with [`ack_sample::L_NEWLY_ACKED`], else 0.
        l_sent_ns: i64,
        /// With [`ack_sample::L_NEWLY_ACKED`] and without [`ack_sample::AL_UNKNOWN`], the
        /// application-limited time when L was sent, in µs, as the DETAIL extension of its Sent
        /// record carries it: mvfst's `totalAppLimitedTimeUsecs`. Else 0.
        al_us: u64,
        /// The decoded ACK Delay, in µs, or 0 for one over 1000 s, as mvfst's decoder takes it:
        /// the frame's adjusted ACK time is `t_recv_ns` less this.
        ack_delay_us: u32,
        /// The bytes of the tracked packets the frame newly acknowledged, saturating.
        frame_bytes: u32,
        /// The tracked packets the frame newly acknowledged, saturating.
        frame_count: u16,
        /// [`ack_sample`] bits.
        flags: u8,
        /// Zero.
        reserved: [u8; 5],
    }
}

const fn layout<R: TapRecord>() -> TapLayout {
    TapLayout {
        kind: R::KIND,
        name: R::NAME,
        size: R::SIZE,
        fields: R::FIELDS,
    }
}

/// The layout of every record kind, in kind order.
pub const LAYOUTS: &[TapLayout] = &[
    layout::<GroupHeader>(),
    layout::<AckFrame>(),
    layout::<Outcome>(),
    layout::<LossEvent>(),
    layout::<AppLimited>(),
    layout::<Dropped>(),
    layout::<Sent>(),
    layout::<StreamProgress>(),
    layout::<StreamTx>(),
    layout::<StreamAck>(),
    layout::<RecvTsHeader>(),
    layout::<RecvTsEntry>(),
    layout::<TxSummary>(),
    layout::<SentDetail>(),
    layout::<AckFrameDetail>(),
    layout::<OutcomeDetail>(),
    layout::<AppLimitedDetail>(),
    layout::<AckSample>(),
];

/// The driver-owned buffer connections write their records into. It starts empty, so a host that
/// never sets a mask never allocates for it, and keeps its capacity across drains.
#[derive(Debug)]
pub struct TapBuf {
    /// The area records are written into; its length is the bytes allocated so far.
    bytes: Vec<u8>,
    /// The end of the bytes written: the last complete group, then the group being written.
    end: usize,
    /// The end of the last complete group; bytes past it belong to a group being written.
    committed: usize,
    cap: usize,
    high_water: usize,
    epoch: Option<Instant>,
    slot: u32,
    generation: u32,
    /// Where the Sent group of the transmit attempt running starts, while it is the last group.
    sent: Option<usize>,
    /// Whether the group being written passed the cap.
    over: bool,
    /// Whether a time of the group being written saturated.
    saturated: bool,
    /// The stream tap's records waiting for their group.
    stage: StreamStage,
    /// The receive timestamps of the ACK frame being processed, waiting for their group.
    recv_ts: RecvTsStage,
}

/// The stream tap's records waiting for their group, beside the buffer's bytes rather than in
/// them, so that the groups written meanwhile do not cut them. The lists keep their capacity.
#[derive(Debug, Default)]
pub(crate) struct StreamStage {
    /// The [`mask::STREAM_PROGRESS`] and [`mask::VERBOSE`] bits of the connection staging.
    pub(crate) mask: u16,
    /// One record per stream acknowledged in the ACK frame, without its time.
    pub(crate) progress: Vec<StreamProgress>,
    /// The intervals the ACK frame newly delivered, without their times.
    pub(crate) acks: Vec<StreamAck>,
    /// The STREAM frames of the transmit attempt's sealed packets, with their send times.
    pub(crate) tx: Vec<(StreamTx, Instant)>,
    /// The runs of the ACK frame that reach their streams after its others.
    pub(crate) deferred: Vec<Delivery>,
}

impl StreamStage {
    /// Records stream `record.id`'s progress after one of its runs: its entry at index `mark`, if
    /// the list holds it there, takes `record`'s values and keeps its
    /// [`progress::NEWLY_ACKED`] bit; otherwise `record` is added. Returns the entry's index.
    pub(crate) fn progress(&mut self, mark: u32, record: StreamProgress) -> u32 {
        if let Some(entry) = self.progress.get_mut(mark as usize)
            && entry.id == record.id
        {
            let newly = entry.flags & progress::NEWLY_ACKED;
            *entry = record;
            entry.flags |= newly;
            return mark;
        }
        self.progress.push(record);
        u32::try_from(self.progress.len() - 1).unwrap_or(u32::MAX)
    }

    /// Stages the StreamAck records of `interval`, which a run newly delivered: consecutive
    /// records of at most 65,535 bytes, in ascending offset. `run` holds the run's id, packet
    /// number and flags.
    pub(crate) fn newly_delivered(&mut self, run: StreamAck, interval: Range<u64>) {
        let mut offset = interval.start;
        while offset < interval.end {
            let len = u16::try_from(interval.end - offset).unwrap_or(u16::MAX);
            self.acks.push(StreamAck { offset, len, ..run });
            offset += u64::from(len);
        }
    }

    /// Stages a StreamTx record for each STREAM frame in `frames`, those of packet `pn` sent at
    /// `time_sent`.
    pub(crate) fn sent<'a>(
        &mut self,
        frames: impl Iterator<Item = &'a SentFrame>,
        pn: u64,
        time_sent: Instant,
    ) {
        for frame in frames {
            if let SentFrame::Stream {
                id,
                offset,
                len,
                fin,
                retx,
            } = *frame
            {
                let fin = if fin { stream::FIN } else { 0 };
                let retx = if retx { stream::RETX } else { 0 };
                let record = StreamTx {
                    id: id.into_inner(),
                    offset,
                    pn,
                    len,
                    flags: fin | retx,
                    reserved: 0,
                    time: 0,
                };
                self.tx.push((record, time_sent));
            }
        }
    }
}

/// The receive timestamps of one ACK frame and the tracked packets it newly acknowledges with one,
/// beside the buffer's bytes as [`StreamStage`] is, since the frame's AckFrame group is still being
/// written while its packets join their timestamps. The lists keep their capacity.
#[derive(Debug, Default)]
pub(crate) struct RecvTsStage {
    /// The frame's Largest Acknowledged.
    largest_pn: u64,
    /// The [`encoding`] of its timestamps.
    encoding: u8,
    /// [`recv_ts`] bits.
    flags: u8,
    /// The frame's decoded timestamps: packet number, place in the walk and timestamp in µs.
    pairs: Vec<(u64, u32, u64)>,
    /// One entry per tracked packet the frame newly acknowledged with a timestamp, in the order of
    /// its Outcomes.
    entries: Vec<Stamped>,
}

/// A tracked packet an ACK frame newly acknowledged, with the peer's timestamp for it.
#[derive(Clone, Copy, Debug)]
struct Stamped {
    pn: u64,
    recv_time_us: u64,
    sent: Instant,
    size: u16,
}

impl RecvTsStage {
    /// Takes the timestamp the frame's walk decoded for packet `pn`, after the ones before it.
    pub(crate) fn decoded(&mut self, pn: u64, recv_time_us: u64) {
        let place = u32::try_from(self.pairs.len()).unwrap_or(u32::MAX);
        self.pairs.push((pn, place, recv_time_us));
    }

    /// Readies the timestamps for the frame's packets to join them, once the walk is over.
    pub(crate) fn sort(&mut self) {
        self.pairs
            .sort_unstable_by_key(|&(pn, place, _)| (pn, place));
    }

    /// Returns the timestamp of packet `pn`: the last the walk decoded for it, as mvfst's map
    /// keeps the last (`AckHandlers.cpp`).
    fn timestamp(&self, pn: u64) -> Option<u64> {
        let end = self.pairs.partition_point(|&(other, ..)| other <= pn);
        let &(other, _, recv_time_us) = self.pairs.get(end.checked_sub(1)?)?;
        (other == pn).then_some(recv_time_us)
    }
}

/// What the tracked packets an ACK frame newly acknowledges join besides its writer: nothing, or
/// the frame's receive timestamps.
pub(crate) trait Join {
    /// Takes a tracked packet the frame newly acknowledged.
    fn acked(&mut self, packet: &SentPacket<'_>);

    /// Writes what the packets joined into `buf`, as a group in `space`, once the frame's earlier
    /// groups are written.
    fn write(&mut self, state: &mut TapState, buf: &mut TapBuf, cx: Cx, space: u8);
}

/// The join of a frame without receive timestamps to record.
pub(crate) struct NoJoin;

impl Join for NoJoin {
    #[inline(always)]
    fn acked(&mut self, _packet: &SentPacket<'_>) {}

    #[inline(always)]
    fn write(&mut self, _state: &mut TapState, _buf: &mut TapBuf, _cx: Cx, _space: u8) {}
}

impl Join for RecvTsStage {
    fn acked(&mut self, packet: &SentPacket<'_>) {
        if packet.pn == self.largest_pn {
            self.flags |= recv_ts::L_NEWLY_ACKED;
        }
        if let Some(recv_time_us) = self.timestamp(packet.pn)
            && self.entries.len() < usize::from(u16::MAX)
        {
            self.entries.push(Stamped {
                pn: packet.pn,
                recv_time_us,
                sent: packet.time_sent(),
                size: packet.size,
            });
        }
    }

    fn write(&mut self, state: &mut TapState, buf: &mut TapBuf, cx: Cx, space: u8) {
        state.recv_ts(buf, cx, space, self);
    }
}

/// A writer that hands the tracked packets its frame newly acknowledges to `join` too.
pub(crate) struct Joined<'a, W, J> {
    writer: &'a mut W,
    join: &'a mut J,
}

impl<'a, W, J> Joined<'a, W, J> {
    pub(crate) fn new(writer: &'a mut W, join: &'a mut J) -> Self {
        Self { writer, join }
    }
}

impl<W: AckWriter, J: Join> AckWriter for Joined<'_, W, J> {
    #[inline(always)]
    fn on_event(&mut self, event: &PacketEvent<'_>) {
        self.writer.on_event(event);
        if let PacketEvent::Acked(packet) = event
            && packet.flags.contains(SentFlags::ACK_ELICITING)
        {
            self.join.acked(packet);
        }
    }
}

impl Default for TapBuf {
    fn default() -> Self {
        Self::new(Self::DEFAULT_CAP)
    }
}

impl TapBuf {
    /// The default cap: 1 MiB.
    pub const DEFAULT_CAP: usize = 1 << 20;

    /// Creates an empty buffer that holds at most `cap` bytes of records.
    pub fn new(cap: usize) -> Self {
        Self {
            bytes: Vec::new(),
            end: 0,
            committed: 0,
            cap,
            high_water: 0,
            epoch: None,
            slot: 0,
            generation: 0,
            sent: None,
            over: false,
            saturated: false,
            stage: StreamStage::default(),
            recv_ts: RecvTsStage::default(),
        }
    }

    /// Tags the groups written from now on with the connection key `slot` and `generation`.
    pub fn set_conn(&mut self, slot: u32, generation: u32) {
        self.slot = slot;
        self.generation = generation;
    }

    /// Returns the complete groups written since the last drain.
    pub fn records(&self) -> &[u8] {
        &self.bytes[..self.committed]
    }

    /// Returns whether the buffer holds no complete group.
    pub fn is_empty(&self) -> bool {
        self.committed == 0
    }

    /// Returns the bytes of the complete groups.
    pub fn len(&self) -> usize {
        self.committed
    }

    /// Returns the cap.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Returns the buffer's allocated capacity.
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Returns the most bytes of complete groups the buffer has held.
    pub fn high_water(&self) -> usize {
        self.high_water
    }

    /// Returns the epoch of the record times: when the first record after the last drain was
    /// written; `None` while the buffer is empty.
    pub fn epoch(&self) -> Option<Instant> {
        self.epoch
    }

    /// Returns a reader over the complete groups.
    pub fn groups(&self) -> TapGroups<'_> {
        groups(self.records())
    }

    /// Hands the complete groups and their epoch to `f`, if there are any, then empties the
    /// buffer, keeping its capacity, and resets the epoch.
    pub fn drain(&mut self, f: impl FnOnce(&[u8], Instant)) {
        if let Some(epoch) = self.epoch
            && self.committed > 0
        {
            f(&self.bytes[..self.committed], epoch);
        }
        self.clear();
    }

    /// Stages a StreamTx record for each STREAM frame of packet `pn`, sent at `time_sent`, for
    /// the transmit attempt's StreamTx group.
    pub(crate) fn stage_sent<'a>(
        &mut self,
        frames: impl Iterator<Item = &'a SentFrame>,
        pn: u64,
        time_sent: Instant,
    ) {
        self.stage.sent(frames, pn, time_sent);
    }

    /// Takes the staging lists for one ACK frame of a connection whose mask is `mask`, empty,
    /// with the mask's stream bits; [`put_stage`](Self::put_stage) gives them back.
    pub(crate) fn take_stage(&mut self, mask: u16) -> StreamStage {
        let mut stage = std::mem::take(&mut self.stage);
        stage.progress.clear();
        stage.acks.clear();
        stage.deferred.clear();
        stage.mask = mask & (mask::STREAM_PROGRESS | mask::VERBOSE);
        stage
    }

    /// Gives back the staging lists [`take_stage`](Self::take_stage) took, emptied, keeping their
    /// storage.
    pub(crate) fn put_stage(&mut self, mut stage: StreamStage) {
        stage.progress.clear();
        stage.acks.clear();
        self.stage = stage;
    }

    /// Takes the receive timestamp lists for one ACK frame with Largest Acknowledged `largest_pn`
    /// whose timestamps use `encoding`, empty; [`put_recv_ts`](Self::put_recv_ts) gives them back.
    pub(crate) fn take_recv_ts(&mut self, largest_pn: u64, encoding: u8) -> RecvTsStage {
        let mut stage = std::mem::take(&mut self.recv_ts);
        stage.pairs.clear();
        stage.entries.clear();
        stage.largest_pn = largest_pn;
        stage.encoding = encoding;
        stage.flags = 0;
        stage
    }

    /// Gives back the lists [`take_recv_ts`](Self::take_recv_ts) took, keeping their storage.
    pub(crate) fn put_recv_ts(&mut self, stage: RecvTsStage) {
        self.recv_ts = stage;
    }

    /// Empties the buffer, keeping its capacity, and resets the epoch.
    pub fn clear(&mut self) {
        self.end = 0;
        self.committed = 0;
        self.epoch = None;
        self.sent = None;
    }
}

/// Returns a reader over the groups in `bytes`, which skips groups of kinds it does not know.
pub fn groups(bytes: &[u8]) -> TapGroups<'_> {
    TapGroups { bytes }
}

/// A reader over framed groups; it skips groups of kinds it does not know by their length, and
/// stops at a malformed one.
#[derive(Clone, Debug)]
pub struct TapGroups<'a> {
    bytes: &'a [u8],
}

/// One group: its header and the bytes after it.
#[derive(Clone, Copy, Debug)]
pub struct TapGroup<'a> {
    /// The header.
    pub header: GroupHeader,
    /// The records after the header.
    pub payload: &'a [u8],
}

impl<'a> TapGroup<'a> {
    /// Returns the group's leading record, read as `R`, if the payload holds one.
    pub fn lead<R: TapRecord>(&self) -> Option<R> {
        (self.payload.len() >= R::SIZE).then(|| R::decode(self.payload))
    }

    /// Returns the records of type `R` that follow the first `skip` bytes of the payload.
    #[allow(
        clippy::chunks_exact_to_as_chunks,
        reason = "R::SIZE is a generic constant, which as_chunks cannot take"
    )]
    pub fn records<R: TapRecord + 'a>(&self, skip: usize) -> impl Iterator<Item = R> + 'a {
        self.payload
            .get(skip..)
            .unwrap_or_default()
            .chunks_exact(R::SIZE)
            .map(R::decode)
    }

    /// Returns the Outcomes of an AckFrame or LossEvent group. Under [`flags::DETAIL`], an
    /// AckFrame group's start after its [`AckFrameDetail`], and each is followed by its
    /// [`OutcomeDetail`].
    pub fn outcomes(&self) -> impl Iterator<Item = Outcome> + 'a {
        let detail = self.header.flags & flags::DETAIL != 0;
        let lead = match self.header.kind {
            kind::ACK_FRAME if detail => AckFrame::SIZE + AckFrameDetail::SIZE,
            kind::ACK_FRAME => AckFrame::SIZE,
            kind::LOSS_EVENT => LossEvent::SIZE,
            _ => self.payload.len(),
        };
        let stride = if detail {
            Outcome::SIZE + OutcomeDetail::SIZE
        } else {
            Outcome::SIZE
        };
        self.payload
            .get(lead..)
            .unwrap_or_default()
            .chunks_exact(stride)
            .map(Outcome::decode)
    }
}

impl<'a> Iterator for TapGroups<'a> {
    type Item = TapGroup<'a>;

    fn next(&mut self) -> Option<TapGroup<'a>> {
        loop {
            if self.bytes.len() < GroupHeader::SIZE {
                return None;
            }
            let header = GroupHeader::decode(self.bytes);
            let len = header.len as usize;
            if len < GroupHeader::SIZE || len > self.bytes.len() {
                self.bytes = &[];
                return None;
            }
            let (group, rest) = self.bytes.split_at(len);
            self.bytes = rest;
            if kind::is_group(header.kind) {
                return Some(TapGroup {
                    header,
                    payload: &group[GroupHeader::SIZE..],
                });
            }
        }
    }
}

/// [`TapState::pending`]: the connection's next group carries the gap flag.
const GAP: u8 = flags::GAP;
/// [`TapState::pending`]: the connection's next group follows an AppLimited record, the start
/// record, with the reason [`TapState::start_reason`] gives.
const START: u8 = 1 << 1;
/// [`TapState::pending`]: the running transmit attempt is a write from idle, which owes an
/// AppLimited record with the idle bit clear ahead of its first group.
const WRITE_START: u8 = 1 << 2;
/// [`TapState::last_reason`] before the connection writes an AppLimited record.
const UNKNOWN: u8 = 0xff;

/// The mask bits under which a transmit attempt hands the tap each packet it seals.
const SENDS: u16 = mask::SENT | mask::VERBOSE | mask::TX_SUMMARY | mask::DETAIL;

/// The mask bits under which the connection counts its writes and its ack-eliciting packets, which
/// the TxSummary records and the DETAIL extensions carry.
const COUNTS: u16 = mask::TX_SUMMARY | mask::DETAIL;

/// The bit of the AckSample records in builds that write them ([`WRITES_ACK_SAMPLES`]), else 0.
const SAMPLE: u16 = if WRITES_ACK_SAMPLES {
    mask::ACK_SAMPLE
} else {
    0
};

/// What a connection keeps for its tap: the mask and the state its records continue from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TapState {
    mask: u16,
    /// [`GAP`], [`START`] and [`WRITE_START`] bits.
    pending: u8,
    /// The reason of the last AppLimited record written, or [`UNKNOWN`]. After an overflow, the
    /// reason the skipped records reached, which the start record then carries.
    last_reason: u8,
    /// [`AckFrame::bytes_acked`] as of the last frame.
    bytes_acked: u64,
    /// The records skipped since the connection's counters last took them: one per skipped write
    /// (a start or write-start record skipped with its group counts once).
    overflows: u32,
    /// The connection's state at the start of its transmit attempt running, which the records
    /// written ahead of the attempt's first group and the tracker's write take. It is the
    /// connection's, not the shared buffer's, so an attempt that a contained panic cut short
    /// leaves nothing that another connection's records read.
    attempt: Option<Moment>,
    /// The application-limited time, while the mask is not 0. Only the connection's writes that
    /// send a datagram, a change of the mask from or to 0 and a client's Retry move it; a
    /// migration, the AppLimited records, their overflows and rollbacks do not.
    tracker: Tracker,
    /// The release time of the connection's last packet of any kind, kept while a bit of
    /// [`SENDS`] is set.
    last_sent: Option<Instant>,
    /// The connection's totals before its transmit attempt running.
    written: Written,
    /// The transmit attempts that sent a datagram while a bit of [`COUNTS`] was set: mvfst's
    /// writeCount, from the first set.
    write_count: u64,
    /// The ack-eliciting packets sent while a bit of [`COUNTS`] was set: mvfst's
    /// totalAckElicitingPacketsSent, from the first set.
    ack_eliciting: u64,
}

impl Default for TapState {
    fn default() -> Self {
        Self {
            mask: 0,
            pending: 0,
            last_reason: UNKNOWN,
            bytes_acked: 0,
            overflows: 0,
            attempt: None,
            tracker: Tracker::default(),
            last_sent: None,
            written: Written::default(),
            write_count: 0,
            ack_eliciting: 0,
        }
    }
}

/// What a group's start record takes from its connection: the entry point's time, and the
/// connection's tx_seq and application-limited reason.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Cx {
    pub(crate) now: Instant,
    pub(crate) tx_seq: u64,
    pub(crate) reason: u8,
    /// The write count and congestion state, read under [`mask::TX_SUMMARY`] or
    /// [`mask::DETAIL`]; zero otherwise.
    pub(crate) cc: CcFacts,
}

/// The write count and congestion state that TxSummary and the DETAIL extensions record.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CcFacts {
    /// The connection's transmit attempts that sent a datagram while bit 8 or 9 was set, mvfst's
    /// writeCount.
    pub(crate) write_count: u64,
    /// The congestion window.
    pub(crate) cwnd: u64,
    /// The bytes the window leaves.
    pub(crate) writable: u64,
}

/// A connection's totals that a TxSummary takes its attempt's share of.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Written {
    /// The packets sent, ACK-only ones included.
    pub(crate) packets: u64,
    /// The ack-eliciting packets sent while bit 8 or 9 was set.
    pub(crate) ack_eliciting: u64,
}

/// What an AppLimited record takes from its connection at its transition.
#[derive(Clone, Copy, Debug)]
struct Moment {
    now: Instant,
    tx_seq: u64,
    cc: CcFacts,
    last_sent: Option<Instant>,
}

/// mvfst's AppLimitedTracker: the application-limited time, from each write that ends with the
/// idle bit to the start of the next write. An attempt that sends nothing is no write, as mvfst
/// makes none when it has nothing to send, so it leaves the tracker though it changes the
/// connection's reason.
#[derive(Clone, Copy, Debug, Default)]
struct Tracker {
    /// When the reason the tracker follows turned the idle bit on, while it is on. The time
    /// depends on no other bit, so the tracker keeps no other reason.
    since: Option<Instant>,
    /// The time of the intervals that ended, each truncated to µs, as mvfst's setNotAppLimited
    /// adds them.
    total_us: u64,
}

impl Tracker {
    /// Follows the reason `bits` from `now`.
    fn follow(&mut self, now: Instant, bits: u8) {
        if bits & reason::IDLE != 0 {
            self.since.get_or_insert(now);
        } else {
            self.stop(now);
        }
    }

    /// Takes a write that started at `start` and ended at `end` with the reason `bits`: mvfst's
    /// write loop clears its tracker when the write starts and sets it again if the write ends
    /// application-limited.
    fn write(&mut self, start: Instant, end: Instant, bits: u8) {
        self.stop(start);
        self.follow(end, bits);
    }

    /// Ends the interval running, if there is one, at `now`.
    fn stop(&mut self, now: Instant) {
        if let Some(since) = self.since.take() {
            self.total_us = self.total_us.saturating_add(micros_between(since, now));
        }
    }

    /// Returns the time at `now` in µs, the interval running included, as mvfst's
    /// getTotalAppLimitedTime counts it.
    fn micros_at(&self, now: Instant) -> u64 {
        let running = self.since.map_or(0, |since| micros_between(since, now));
        self.total_us.saturating_add(running)
    }
}

/// Returns the whole µs from `since` to `now`, or 0 if `now` is earlier.
fn micros_between(since: Instant, now: Instant) -> u64 {
    let elapsed = now.saturating_duration_since(since);
    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
}

impl TapState {
    /// Returns the mask.
    pub(crate) fn mask(&self) -> u16 {
        self.mask
    }

    /// Sets the mask at `now`, the caller's time and not before the connection's latest, while the
    /// connection's reason is `reason`. A change from 0 makes the next group carry the gap flag,
    /// since totals do not continue across the time the mask was 0, and starts the
    /// application-limited tracker from `reason` at `now`; a change to 0 stops it, so an interval
    /// running ends at `now`. Turning bit 3 on makes the next group follow an AppLimited record
    /// with the connection's reason, and moves the tracker no more than any other bit does. Returns
    /// whether a bit under which transmit attempts hand the tap their packets turned on, after
    /// which the connection gives it its last send time ([`note_sent`](Self::note_sent)).
    pub(crate) fn set_mask(&mut self, mask: u16, now: Instant, reason: u8) -> bool {
        let old = self.mask;
        self.mask = mask;
        if old == 0 && mask != 0 {
            self.pending |= GAP;
            self.last_reason = UNKNOWN;
            self.tracker.follow(now, reason);
        } else if mask == 0 {
            self.tracker.stop(now);
        }
        if mask & mask::APP_LIMITED == 0 {
            self.pending &= !START;
        } else if old & mask::APP_LIMITED == 0 {
            self.pending |= START;
            self.last_reason = UNKNOWN;
        }
        old & SENDS == 0 && mask & SENDS != 0
    }

    /// Returns the application-limited time of the intervals that ended, in µs.
    #[cfg(feature = "ack-samples")]
    pub(crate) fn app_limited_closed_us(&self) -> u64 {
        self.tracker.total_us
    }

    /// Notes the release time of the connection's last packet of any kind.
    pub(crate) fn note_sent(&mut self, release: Option<Instant>) {
        self.last_sent = release;
    }

    /// Returns the records skipped since the last call, one per skipped write (a start or
    /// write-start record skipped with its group counts once), and starts counting from zero
    /// again.
    pub(crate) fn take_overflows(&mut self) -> u32 {
        std::mem::take(&mut self.overflows)
    }

    /// Returns what a transmit attempt reads of the mask, once for the attempt: `tap` when the
    /// mask is not 0, else `None`, and whether a bit is set under which the tap takes each sealed
    /// packet.
    pub(crate) fn for_attempt<'a>(
        &self,
        tap: Option<&'a mut TapBuf>,
    ) -> (Option<&'a mut TapBuf>, bool) {
        if self.mask == 0 {
            (None, false)
        } else {
            (tap, self.mask & SENDS != 0)
        }
    }

    /// Returns `tap` when an ACK bit of the mask is set, else `None`.
    pub(crate) fn acks<'a>(&self, tap: Option<&'a mut TapBuf>) -> Option<&'a mut TapBuf> {
        if self.mask & mask::ACK == 0 {
            None
        } else {
            tap
        }
    }

    /// Returns `tap` when an ACK bit, a stream bit or the AckSample bit of the mask is set, else
    /// `None`: what an ACK frame reads of the mask.
    pub(crate) fn acks_or_streams<'a>(
        &self,
        tap: Option<&'a mut TapBuf>,
    ) -> Option<&'a mut TapBuf> {
        if self.writes_ack_groups() { tap } else { None }
    }

    /// Returns whether an ACK bit, a stream bit or the AckSample bit of the mask is set: whether
    /// an ACK frame writes groups besides its RecvTs group.
    pub(crate) fn writes_ack_groups(&self) -> bool {
        self.mask & (mask::ACK | mask::STREAM_PROGRESS | mask::VERBOSE | SAMPLE) != 0
    }

    /// Returns `tap` when a bit of [`mask::RECOVERY`] is set, else `None`.
    pub(crate) fn recovery<'a>(&self, tap: Option<&'a mut TapBuf>) -> Option<&'a mut TapBuf> {
        if self.mask & mask::RECOVERY == 0 {
            None
        } else {
            tap
        }
    }

    /// Returns `tap` when the mask is not 0, under which the application-limited tracker runs,
    /// else `None`.
    pub(crate) fn app<'a>(&self, tap: Option<&'a mut TapBuf>) -> Option<&'a mut TapBuf> {
        if self.mask == 0 { None } else { tap }
    }

    /// Returns the transmit attempts that sent a datagram while bit 8 or 9 was set.
    pub(crate) fn write_count(&self) -> u64 {
        self.write_count
    }

    /// Returns the ack-eliciting packets sent while bit 8 or 9 was set.
    pub(crate) fn ack_eliciting(&self) -> u64 {
        self.ack_eliciting
    }

    /// Counts, under bit 8 or 9, a transmit attempt that sent a datagram.
    pub(crate) fn count_write(&mut self) {
        if self.mask & COUNTS != 0 {
            self.write_count += 1;
        }
    }

    /// Counts, under bit 8 or 9, an ack-eliciting packet sent.
    pub(crate) fn count_ack_eliciting(&mut self) {
        if self.mask & COUNTS != 0 {
            self.ack_eliciting += 1;
        }
    }

    /// Notes a transmit attempt starting at `cx.now`, whose first datagram would be `cx.tx_seq`,
    /// by a connection whose reason is `cx.reason` and whose totals are `written`; its Sent
    /// records go in a new group. Under bit 3, if the last reason has the idle bit, the attempt
    /// owes a write-start record ahead of its first group, as mvfst's write loop clears its
    /// tracker at the start of every write.
    pub(crate) fn attempt_start(&mut self, buf: &mut TapBuf, cx: Cx, written: Written) {
        buf.sent = None;
        buf.stage.tx.clear();
        self.written = written;
        // Records are written ahead of the attempt's first group only if it sends a datagram,
        // which its write count then counts, as mvfst counts a write when it starts.
        let cc = CcFacts {
            write_count: cx.cc.write_count + 1,
            ..cx.cc
        };
        self.attempt = Some(Moment {
            now: cx.now,
            tx_seq: cx.tx_seq,
            cc,
            last_sent: self.last_sent,
        });
        if self.mask & mask::APP_LIMITED != 0 && self.start_reason(cx.reason) & reason::IDLE != 0 {
            self.pending |= WRITE_START;
        }
    }

    /// Ends the transmit attempt and its Sent group, and writes its StreamTx group. One that sent
    /// a datagram, `bytes` in all, writes under bit 8 its TxSummary, with its share of the
    /// connection's totals, now `written`. It is a write, which the application-limited tracker
    /// takes, ending with `reason`, and under bit 3 it then writes the records it still owes and
    /// an AppLimited record if `reason` differs from the last one. One that sent nothing does
    /// neither, as mvfst makes no write when it has nothing to send. Returns, for a write that
    /// started application-limited, the tx_seq of its first datagram and the application-limited
    /// time its packets carry.
    pub(crate) fn attempt_end(
        &mut self,
        buf: &mut TapBuf,
        cx: Cx,
        reason: u8,
        bytes: u32,
        written: Written,
    ) -> Option<(u64, u64)> {
        buf.sent = None;
        self.stream_tx(buf, cx);
        let sent = bytes > 0;
        if sent && self.mask & mask::TX_SUMMARY != 0 {
            self.tx_summary(buf, cx, bytes, written);
        }
        let mut from_idle = None;
        if sent {
            let start = self.attempt.map_or(cx.now, |at| at.now);
            let limited = self.tracker.since.is_some();
            self.tracker.write(start, cx.now, reason);
            if limited {
                let tx_seq = self.attempt.map_or(cx.tx_seq, |at| at.tx_seq);
                from_idle = Some((tx_seq, self.tracker.total_us));
            }
            self.record_change(buf, cx, reason);
        }
        self.pending &= !WRITE_START;
        self.attempt = None;
        from_idle
    }

    /// Notes the connection's reason changing to `reason` at `cx.now` outside a transmit attempt,
    /// as the migration reset changes it: under bit 3 the records follow it. The
    /// application-limited tracker does not, as mvfst's moves only on its writes.
    pub(crate) fn change(&mut self, buf: &mut TapBuf, cx: Cx, reason: u8) {
        self.record_change(buf, cx, reason);
    }

    /// Notes the connection's state starting again at `cx.now` with the reason `reason`, as a
    /// client's Retry restarts it: the application-limited tracker starts from 0, limited from
    /// `cx.now`, as mvfst's tracker in the state it builds on a Retry does. Under bit 3 the records
    /// follow the reason.
    pub(crate) fn restart(&mut self, buf: &mut TapBuf, cx: Cx, reason: u8) {
        self.tracker = Tracker {
            since: Some(cx.now),
            total_us: 0,
        };
        self.record_change(buf, cx, reason);
    }

    /// Under bit 3, writes the records the connection owes, then an AppLimited record if
    /// `reason`, the reason it changes to from `cx.reason`, differs from the last one written.
    fn record_change(&mut self, buf: &mut TapBuf, cx: Cx, reason: u8) {
        if self.mask & mask::APP_LIMITED == 0
            || (self.pending & (START | WRITE_START) == 0 && reason == self.last_reason)
        {
            return;
        }
        buf.start(cx.now);
        let saved = (self.pending, self.last_reason);
        self.prefix(buf, cx, saved);
        if reason != self.last_reason {
            let at = self.moment(cx);
            self.app_record(buf, at, reason, saved);
        }
        if buf.over {
            self.overflow(buf, saved);
            return;
        }
        buf.commit();
    }

    /// Returns the reason of the last AppLimited record, written or owed as the start record:
    /// `flag`, the connection's reason, before the connection's first record under bit 3.
    fn start_reason(&self, flag: u8) -> u8 {
        if self.last_reason == UNKNOWN {
            flag
        } else {
            self.last_reason
        }
    }

    /// Writes the start record and the write-start record the connection owes, at the start of
    /// the running transmit attempt if there is one.
    fn prefix(&mut self, buf: &mut TapBuf, cx: Cx, saved: (u8, u8)) {
        let at = self.attempt.unwrap_or_else(|| self.moment(cx));
        if self.pending & START != 0 {
            self.pending &= !START;
            let reason = self.start_reason(cx.reason);
            self.app_record(buf, at, reason, saved);
        }
        if self.pending & WRITE_START != 0 {
            self.pending &= !WRITE_START;
            let reason = self.last_reason & !reason::IDLE;
            self.app_record(buf, at, reason, saved);
        }
    }

    /// Returns what an AppLimited record written now takes from the connection, whose state `cx`
    /// holds.
    fn moment(&self, cx: Cx) -> Moment {
        Moment {
            now: cx.now,
            tx_seq: cx.tx_seq,
            cc: cx.cc,
            last_sent: self.last_sent,
        }
    }

    /// Writes an AppLimited group of `reason` at `at`, with its DETAIL extension under bit 9, which
    /// becomes visible with the group that follows it.
    fn app_record(&mut self, buf: &mut TapBuf, at: Moment, reason: u8, saved: (u8, u8)) {
        let mut open = self.open(buf, kind::APP_LIMITED, NO_SPACE, saved);
        let record = AppLimited {
            tx_seq: at.tx_seq,
            time: buf.time(at.now),
            reason,
            reserved: [0; 3],
        };
        buf.push_record(&record);
        if self.mask & mask::DETAIL != 0 {
            open.flags |= flags::DETAIL;
            let detail = AppLimitedDetail {
                write_count: at.cc.write_count,
                cwnd: at.cc.cwnd,
                writable: at.cc.writable,
                last_sent: buf.time_of(at.last_sent),
                reserved: 0,
            };
            buf.push_record(&detail);
        }
        self.seal(buf, &open);
        self.last_reason = reason;
    }

    /// Writes the TxSummary group of a transmit attempt that sent `bytes`, after which the
    /// connection's totals are `written`.
    fn tx_summary(&mut self, buf: &mut TapBuf, cx: Cx, bytes: u32, written: Written) {
        let open = self.begin(buf, cx, kind::TX_SUMMARY, NO_SPACE);
        let count = |now: u64, before: u64| u16::try_from(now - before).unwrap_or(u16::MAX);
        let record = TxSummary {
            write_count: cx.cc.write_count,
            cwnd: cx.cc.cwnd,
            writable: cx.cc.writable,
            bytes,
            time: buf.time(cx.now),
            last_sent: buf.time_of(self.last_sent),
            packets: count(written.packets, self.written.packets),
            ack_eliciting: count(written.ack_eliciting, self.written.ack_eliciting),
        };
        buf.push_record(&record);
        self.close(buf, open);
    }

    /// Appends the Sent record of a packet sent at `time_sent` to the attempt's Sent group, with
    /// `detail`, its DETAIL extension under bit 9, starting the group if another group came after
    /// it or the attempt has none yet. Each record is visible once appended.
    pub(crate) fn sent(
        &mut self,
        buf: &mut TapBuf,
        cx: Cx,
        time_sent: Instant,
        mut record: Sent,
        detail: Option<SentDetail>,
    ) {
        if let Some(start) = buf.sent {
            buf.start(cx.now);
            buf.saturated = false;
            record.time_sent = buf.time(time_sent);
            buf.push_record(&record);
            if let Some(detail) = detail {
                buf.push_record(&self.app_limited_time(detail, cx.now));
            }
            if buf.over {
                let saved = (self.pending, self.last_reason);
                self.overflow(buf, saved);
                return;
            }
            let len = u32::try_from(buf.end - start).unwrap_or(u32::MAX);
            let at = start + offset_of!(GroupHeader, len);
            buf.bytes[at..at + size_of::<u32>()].copy_from_slice(&len.to_le_bytes());
            buf.bytes[start + offset_of!(GroupHeader, flags)] |= saturated(buf.saturated);
            buf.commit();
            return;
        }
        let mut open = self.begin(buf, cx, kind::SENT, NO_SPACE);
        record.time_sent = buf.time(time_sent);
        buf.push_record(&record);
        if let Some(detail) = detail {
            open.flags |= flags::DETAIL;
            buf.push_record(&self.app_limited_time(detail, cx.now));
        }
        let start = open.start;
        if self.close(buf, open) {
            buf.sent = Some(start);
        }
    }

    /// Returns `detail` with the application-limited time of a packet the transmit attempt running
    /// sends: the tracker's at the attempt's start, where mvfst's write clears it, or at `now`
    /// outside an attempt.
    fn app_limited_time(&self, detail: SentDetail, now: Instant) -> SentDetail {
        let start = self.attempt.map_or(now, |at| at.now);
        SentDetail {
            total_app_limited_us: self.tracker.micros_at(start),
            ..detail
        }
    }

    /// Adds `bytes` of tracked packets newly acknowledged by a frame that writes no AckFrame group.
    #[cfg(feature = "ack-samples")]
    pub(crate) fn add_acked(&mut self, bytes: u64) {
        self.bytes_acked += bytes;
    }

    /// Writes the AckSample group of a frame received in `space`, from `sample`.
    #[cfg(feature = "ack-samples")]
    pub(crate) fn ack_sample(&mut self, buf: &mut TapBuf, cx: Cx, space: u8, sample: &Sample) {
        let open = self.begin(buf, cx, kind::ACK_SAMPLE, space);
        let record = AckSample {
            largest_pn: sample.largest_pn,
            bytes_acked: self.bytes_acked,
            t_recv_ns: buf.time_ns(sample.ack_time),
            l_sent_ns: sample.l_sent.map_or(0, |t| buf.time_ns(t)),
            al_us: sample.al_us,
            ack_delay_us: micros(sample.delay),
            frame_bytes: u32::try_from(sample.newly.bytes).unwrap_or(u32::MAX),
            frame_count: u16::try_from(sample.newly.count).unwrap_or(u16::MAX),
            flags: sample.flags,
            reserved: [0; 5],
        };
        buf.push_record(&record);
        self.close(buf, open);
    }

    /// Writes the stream groups of an ACK frame received in `space` at `t_recv` from the records
    /// `stage` holds: StreamProgress, then StreamAck. A group with no record is not written.
    pub(crate) fn ack_streams(
        &mut self,
        buf: &mut TapBuf,
        cx: Cx,
        space: u8,
        t_recv: Instant,
        stage: &StreamStage,
    ) {
        if !stage.progress.is_empty() {
            let open = self.begin(buf, cx, kind::STREAM_PROGRESS, space);
            let t_recv = buf.time(t_recv);
            for record in &stage.progress {
                buf.push_record(&StreamProgress { t_recv, ..*record });
            }
            self.close(buf, open);
        }
        if !stage.acks.is_empty() {
            let open = self.begin(buf, cx, kind::STREAM_ACK, space);
            let time = buf.time(t_recv);
            for record in &stage.acks {
                buf.push_record(&StreamAck { time, ..*record });
            }
            self.close(buf, open);
        }
    }

    /// Writes the RecvTs group of an ACK frame received in `space` from the entries `stage` holds.
    /// A frame without entries writes none.
    fn recv_ts(&mut self, buf: &mut TapBuf, cx: Cx, space: u8, stage: &RecvTsStage) {
        if stage.entries.is_empty() {
            return;
        }
        let open = self.begin(buf, cx, kind::RECV_TS, space);
        let header = RecvTsHeader {
            largest_pn: stage.largest_pn,
            count: u16::try_from(stage.entries.len()).unwrap_or(u16::MAX),
            encoding: stage.encoding,
            flags: stage.flags,
            reserved: [0; 4],
        };
        buf.push_record(&header);
        for entry in &stage.entries {
            let delta = stage.largest_pn.saturating_sub(entry.pn);
            let record = RecvTsEntry {
                recv_time_us: entry.recv_time_us,
                send_time_ns: buf.time_ns(entry.sent),
                pn_delta: u32::try_from(delta).unwrap_or(u32::MAX),
                size: entry.size,
                reserved: 0,
            };
            buf.push_record(&record);
        }
        self.close(buf, open);
    }

    /// Writes the StreamTx group of the transmit attempt from the records its packets staged, if
    /// any, keeping the list's storage.
    fn stream_tx(&mut self, buf: &mut TapBuf, cx: Cx) {
        if buf.stage.tx.is_empty() {
            return;
        }
        let mut staged = std::mem::take(&mut buf.stage.tx);
        let open = self.begin(buf, cx, kind::STREAM_TX, NO_SPACE);
        for (record, time_sent) in &staged {
            let time = buf.time(*time_sent);
            buf.push_record(&StreamTx { time, ..*record });
        }
        self.close(buf, open);
        staged.clear();
        buf.stage.tx = staged;
    }

    /// Writes the Dropped group of `space`, whose keys were discarded at `cx.now` with `bytes` of
    /// ack-eliciting packets in flight.
    pub(crate) fn dropped(&mut self, buf: &mut TapBuf, cx: Cx, space: Space, bytes: u64) {
        let open = self.begin(buf, cx, kind::DROPPED, space.index() as u8);
        let record = Dropped {
            time: buf.time(cx.now),
            bytes: u32::try_from(bytes).unwrap_or(u32::MAX),
        };
        buf.push_record(&record);
        self.close(buf, open);
    }

    /// Starts a group of `kind` in `space`, first dropping any bytes past the last complete group.
    /// A start record the connection owes goes first; it becomes visible with the group.
    pub(crate) fn begin(&mut self, buf: &mut TapBuf, cx: Cx, kind: u8, space: u8) -> Open {
        buf.start(cx.now);
        let saved = (self.pending, self.last_reason);
        if self.pending & (START | WRITE_START) != 0 {
            self.prefix(buf, cx, saved);
        }
        self.open(buf, kind, space, saved)
    }

    /// Opens a group of `kind` in `space` at the end of the buffer, which ends the attempt's
    /// Sent group.
    fn open(&self, buf: &mut TapBuf, kind: u8, space: u8, saved: (u8, u8)) -> Open {
        buf.sent = None;
        buf.saturated = false;
        let open = Open {
            start: buf.end,
            kind,
            space,
            flags: 0,
            saved,
        };
        buf.push(&[0; GroupHeader::SIZE]);
        open
    }

    /// Writes the header of `open`, which carries the gap flag if the connection owes one.
    fn seal(&mut self, buf: &mut TapBuf, open: &Open) {
        if buf.over {
            return;
        }
        let header = GroupHeader {
            slot: buf.slot,
            generation: buf.generation,
            len: u32::try_from(buf.end - open.start).unwrap_or(u32::MAX),
            kind: open.kind,
            flags: open.flags | (self.pending & GAP) | saturated(buf.saturated),
            space: open.space,
            reserved: 0,
        };
        self.pending &= !GAP;
        header.encode(&mut buf.bytes[open.start..]);
    }

    /// Completes `open` and makes it visible, with any start record written ahead of it, and
    /// returns true; if they passed the cap, skips them instead and returns false.
    pub(crate) fn close(&mut self, buf: &mut TapBuf, open: Open) -> bool {
        if buf.over {
            self.overflow(buf, open.saved);
            return false;
        }
        self.seal(buf, &open);
        buf.commit();
        true
    }

    /// Drops `open` and any start record written ahead of it, as if neither had begun.
    pub(crate) fn abandon(&mut self, buf: &mut TapBuf, open: Open) {
        self.rollback(buf, open.saved);
    }

    /// Skips the groups that passed the cap: counts them once, and makes the connection's next
    /// group carry the gap flag and, under bit 3, follow a start record with the reason the
    /// skipped records reached.
    fn overflow(&mut self, buf: &mut TapBuf, saved: (u8, u8)) {
        let reached = self.last_reason;
        self.rollback(buf, saved);
        self.overflows = self.overflows.saturating_add(1);
        self.pending |= GAP;
        if self.mask & mask::APP_LIMITED != 0 {
            // Not the connection's own reason: an attempt that sends nothing changes that, but
            // not mvfst's tracker, which moves only on a write. A write-start record the skipped
            // records held is in the reason they reached.
            self.pending = (self.pending & !WRITE_START) | START;
            self.last_reason = reached;
        }
    }

    /// Drops the bytes past the last complete group and restores the connection's pending flags
    /// and last reason to `saved`; a buffer left without records has no epoch again.
    fn rollback(&mut self, buf: &mut TapBuf, saved: (u8, u8)) {
        (self.pending, self.last_reason) = saved;
        buf.end = buf.committed;
        buf.over = false;
        buf.sent = None;
        if buf.committed == 0 {
            buf.epoch = None;
        }
    }
}

/// A group being written into a [`TapBuf`]; it becomes visible when its connection closes it.
#[derive(Debug)]
pub(crate) struct Open {
    start: usize,
    kind: u8,
    space: u8,
    flags: u8,
    /// The connection's pending flags and last reason before the group began.
    saved: (u8, u8),
}

impl TapBuf {
    /// Starts writing at `now`: drops any bytes past the last complete group, and sets the epoch
    /// if the buffer has none.
    fn start(&mut self, now: Instant) {
        self.end = self.committed;
        self.over = false;
        self.epoch.get_or_insert(now);
    }

    /// Appends `bytes` to the group being written. Bytes that fit the area allocated are written
    /// at once; the rest grow it, or mark the group over the cap. A group over the cap is dropped
    /// whole, so what is written after the mark is never seen.
    #[inline(always)]
    fn push(&mut self, bytes: &[u8]) {
        let end = self.end + bytes.len();
        match self.bytes.get_mut(self.end..end) {
            Some(area) => {
                area.copy_from_slice(bytes);
                self.end = end;
            }
            None => self.push_grow(bytes),
        }
    }

    /// Appends `bytes` past the area allocated, unless that passes the cap, which marks the group
    /// over it. The area doubles up to the cap.
    #[cold]
    #[inline(never)]
    fn push_grow(&mut self, bytes: &[u8]) {
        let end = self.end + bytes.len();
        if self.over || end > self.cap {
            self.over = true;
            return;
        }
        let want = end.max(2 * self.bytes.len()).min(self.cap);
        self.bytes.reserve_exact(want - self.bytes.len());
        self.bytes.resize(want, 0);
        self.bytes[self.end..end].copy_from_slice(bytes);
        self.end = end;
    }

    /// Appends the 8 bytes of a record to the group being written, as [`push`](Self::push) does.
    #[inline(always)]
    fn push_word(&mut self, word: [u8; 8]) {
        let end = self.end + word.len();
        match self.bytes.get_mut(self.end..end) {
            Some(area) => {
                area.copy_from_slice(&word);
                self.end = end;
            }
            None => self.push_word_grow(word),
        }
    }

    /// Appends the 8 bytes of a record past the area allocated, as
    /// [`push_grow`](Self::push_grow) does.
    #[cold]
    #[inline(never)]
    fn push_word_grow(&mut self, word: [u8; 8]) {
        self.push_grow(&word);
    }

    /// Appends `record` to the group being written.
    #[inline(always)]
    fn push_record<R: TapRecord>(&mut self, record: &R) {
        self.push(&record.to_bytes()[..R::SIZE]);
    }

    /// Writes `record` `at` bytes into the open group's payload, over the bytes pushed for it.
    fn put_at<R: TapRecord>(&mut self, open: &Open, at: usize, record: &R) {
        if !self.over {
            record.encode(&mut self.bytes[open.start + GroupHeader::SIZE + at..]);
        }
    }

    /// Makes every byte written visible.
    fn commit(&mut self) {
        self.committed = self.end;
        self.high_water = self.high_water.max(self.committed);
    }

    /// Returns `t` as a nanosecond record time: signed nanoseconds from the epoch.
    fn time_ns(&self, t: Instant) -> i64 {
        let epoch = self.epoch.unwrap_or(t);
        if t >= epoch {
            i64::try_from((t - epoch).as_nanos()).unwrap_or(i64::MAX)
        } else {
            i64::try_from((epoch - t).as_nanos()).map_or(i64::MIN, |nanos| -nanos)
        }
    }

    /// Returns `t` as a record time, or 0 for `None`.
    fn time_of(&mut self, t: Option<Instant>) -> i32 {
        t.map_or(0, |t| self.time(t))
    }

    /// Returns `t` as a record time: signed microseconds from the epoch. A time that does not
    /// fit saturates, and marks the group being written.
    fn time(&mut self, t: Instant) -> i32 {
        let epoch = self.epoch.unwrap_or(t);
        let time = if t >= epoch {
            i32::try_from((t - epoch).as_micros()).ok()
        } else {
            i32::try_from((epoch - t).as_micros())
                .ok()
                .map(|micros| -micros)
        };
        time.unwrap_or_else(|| {
            self.saturated = true;
            if t >= epoch { i32::MAX } else { i32::MIN }
        })
    }
}

/// What a connection's ACK processing hands its writer for each ACK frame: nothing to a
/// connection without the ACK bits, and the frame's Outcomes and facts to one with them.
pub(crate) trait AckWriter {
    /// Takes one packet event of the frame, before the frame's sources do.
    fn on_event(&mut self, event: &PacketEvent<'_>);
}

/// The writer of a connection without the ACK bits, which writes nothing.
pub(crate) struct NoTap;

impl AckWriter for NoTap {
    #[inline(always)]
    fn on_event(&mut self, _event: &PacketEvent<'_>) {}
}

/// The tracked packets an ACK frame newly acknowledged.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Newly {
    /// The packet number, send time and tx_seq of the largest.
    pub(crate) largest: Option<(u64, Instant, u64)>,
    /// Their bytes.
    pub(crate) bytes: u64,
    /// How many there are.
    pub(crate) count: u32,
}

impl Newly {
    /// Adds `packet`.
    #[inline(always)]
    fn add(&mut self, packet: &SentPacket<'_>) {
        if self.largest.is_none_or(|(pn, ..)| packet.pn > pn) {
            self.largest = Some((packet.pn, packet.time_sent(), packet.tx_seq));
        }
        self.bytes += u64::from(packet.size);
        self.count += 1;
    }
}

/// The writer of an AckFrame group: its Outcomes as the events come, then the AckFrame record.
pub(crate) struct AckTap<'a> {
    buf: &'a mut TapBuf,
    open: Open,
    /// The frame's Largest Acknowledged.
    largest_pn: u64,
    /// The tracked packets newly acknowledged.
    newly: Newly,
    /// Whether the records carry their DETAIL extensions.
    detail: bool,
}

/// The writer of a connection without the ACK bits whose frames write AckSample records: it takes
/// the tracked packets each frame newly acknowledges.
#[cfg(feature = "ack-samples")]
#[derive(Default)]
pub(crate) struct SampleTap {
    /// The tracked packets newly acknowledged.
    pub(crate) newly: Newly,
}

#[cfg(feature = "ack-samples")]
impl AckWriter for SampleTap {
    #[inline(always)]
    fn on_event(&mut self, event: &PacketEvent<'_>) {
        if let PacketEvent::Acked(packet) = event
            && packet.flags.contains(SentFlags::ACK_ELICITING)
        {
            self.newly.add(packet);
        }
    }
}

/// What an AckSample record takes from its frame.
#[cfg(feature = "ack-samples")]
pub(crate) struct Sample {
    /// The frame's Largest Acknowledged.
    pub(crate) largest_pn: u64,
    /// When the frame arrived.
    pub(crate) ack_time: Instant,
    /// The decoded ACK Delay.
    pub(crate) delay: Duration,
    /// L's send time, if the frame newly acknowledged L.
    pub(crate) l_sent: Option<Instant>,
    /// The application-limited time when L was sent, in µs.
    pub(crate) al_us: u64,
    /// The tracked packets the frame newly acknowledged.
    pub(crate) newly: Newly,
    /// [`ack_sample`] bits.
    pub(crate) flags: u8,
}

/// What the AckFrame record takes from the connection once the frame is processed.
pub(crate) struct AckFacts {
    /// When the frame arrived.
    pub(crate) ack_time: Instant,
    /// The decoded ACK Delay.
    pub(crate) delay: Duration,
    /// The frame's RTT sample.
    pub(crate) rtt_sample: Option<Duration>,
    /// The connection's tx_seq.
    pub(crate) tx_seq: u64,
    /// The smallest tx_seq of the sent rings' front records, or `tx_seq` when they are empty.
    pub(crate) oldest_tx_seq: u64,
    /// The congestion window after the frame.
    pub(crate) cwnd: u64,
    /// The bytes the window leaves after the frame.
    pub(crate) writable: u64,
    /// The controller's bandwidth estimate in bytes per second, if it keeps one.
    pub(crate) bandwidth: Option<u64>,
    /// The ECT(0), ECT(1) and ECN-CE counts of an ACK_ECN frame.
    pub(crate) ecn: Option<[u32; 3]>,
}

impl<'a> AckTap<'a> {
    /// Starts the AckFrame group of a frame received in `space` with Largest Acknowledged
    /// `largest_pn`.
    // Out of line: inlined, it costs the receive path of connections without the ACK bits.
    #[inline(never)]
    pub(crate) fn begin(
        state: &mut TapState,
        buf: &'a mut TapBuf,
        cx: Cx,
        space: u8,
        largest_pn: u64,
    ) -> Self {
        let open = state.begin(buf, cx, kind::ACK_FRAME, space);
        buf.push_record(&AckFrame::default());
        let detail = state.mask & mask::DETAIL != 0;
        if detail {
            buf.push_record(&AckFrameDetail::default());
        }
        Self {
            buf,
            open,
            largest_pn,
            newly: Newly::default(),
            detail,
        }
    }

    /// Drops the group of a frame that failed.
    pub(crate) fn abandon(self, state: &mut TapState) {
        state.abandon(self.buf, self.open);
    }

    /// Fills in the AckFrame record from the frame's facts and commits the group. Returns the
    /// tracked packets the frame newly acknowledged.
    pub(crate) fn commit(self, state: &mut TapState, facts: &AckFacts) -> Newly {
        let Self {
            buf,
            mut open,
            largest_pn,
            newly,
            detail,
        } = self;
        let largest = newly.largest;
        state.bytes_acked += newly.bytes;
        let (newly_acked_tx_seq, newly_acked_time_sent) = match largest {
            Some((_, time_sent, tx_seq)) => (tx_seq, buf.time(time_sent)),
            None => {
                open.flags |= flags::NONE_NEWLY_ACKED;
                (0, 0)
            }
        };
        // As mvfst samples, only when the largest packet acknowledged is a tracked one the frame
        // newly acknowledged.
        let rtt_sample = facts
            .rtt_sample
            .filter(|_| largest.is_some_and(|(pn, ..)| pn == largest_pn));
        if rtt_sample.is_none() {
            open.flags |= flags::NO_RTT_SAMPLE;
        }
        let record = AckFrame {
            largest_pn,
            newly_acked_tx_seq,
            tx_seq: facts.tx_seq,
            bytes_acked: state.bytes_acked,
            oldest_tx_seq: facts.oldest_tx_seq,
            t_recv: buf.time(facts.ack_time),
            ack_delay_us: micros(facts.delay),
            newly_acked_time_sent,
            rtt_sample_us: rtt_sample.map_or(0, micros),
        };
        buf.put_at(&open, 0, &record);
        if detail {
            open.flags |= flags::DETAIL;
            if facts.bandwidth.is_none() {
                open.flags |= flags::NO_BANDWIDTH;
            }
            if facts.ecn.is_none() {
                open.flags |= flags::NO_ECN;
            }
            let [ecn_ect0, ecn_ect1, ecn_ce] = facts.ecn.unwrap_or_default();
            let extension = AckFrameDetail {
                cwnd: facts.cwnd,
                writable: facts.writable,
                bandwidth_bps: facts.bandwidth.map_or(0, |bw| bw.saturating_mul(8)),
                ecn_ect0,
                ecn_ect1,
                ecn_ce,
                reserved: 0,
            };
            buf.put_at(&open, AckFrame::SIZE, &extension);
        }
        state.close(buf, open);
        newly
    }
}

impl AckWriter for AckTap<'_> {
    #[inline(always)]
    fn on_event(&mut self, event: &PacketEvent<'_>) {
        let (packet, kind) = match event {
            PacketEvent::Acked(packet) => (packet, outcome::ACKED),
            PacketEvent::AckedAfterLoss(packet) => (packet, outcome::ACKED_AFTER_LOSS),
            PacketEvent::Lost(packet) => (packet, outcome::LOST),
        };
        // Only packets mvfst tracks, those with an ack-eliciting frame, write records.
        if !packet.flags.contains(SentFlags::ACK_ELICITING) {
            return;
        }
        let flags = if kind == outcome::ACKED {
            self.newly.add(packet);
            // A packet acknowledged while outstanding was never dropped.
            0
        } else {
            outcome_flags(packet)
        };
        let outcome = Outcome {
            pn_delta: pn_delta(self.largest_pn, packet.pn),
            size: packet.size,
            kind,
            flags,
        };
        self.buf.push_word(outcome.word());
        if self.detail {
            self.buf.push_record(&outcome_detail(packet));
        }
    }
}

/// The writer of LossEvent groups outside an ACK frame: a group for the tracked packets one loss
/// timeout declared lost, begun at the first of them.
pub(crate) struct LossTap<'a> {
    state: &'a mut TapState,
    buf: &'a mut TapBuf,
    cx: Cx,
    cause: u8,
    /// The open group and its reference packet number, the first Outcome's.
    open: Option<(Open, u64)>,
    /// Whether the records carry their DETAIL extensions.
    detail: bool,
}

impl<'a> LossTap<'a> {
    /// Returns a writer of groups with `cause` at `cx.now`.
    pub(crate) fn new(state: &'a mut TapState, buf: &'a mut TapBuf, cx: Cx, cause: u8) -> Self {
        let detail = state.mask & mask::DETAIL != 0;
        Self {
            state,
            buf,
            cx,
            cause,
            open: None,
            detail,
        }
    }

    /// Takes one packet event of the loss.
    pub(crate) fn on_event(&mut self, event: &PacketEvent<'_>) {
        let PacketEvent::Lost(packet) = event else {
            return;
        };
        if !packet.flags.contains(SentFlags::ACK_ELICITING) {
            return;
        }
        let (_, ref_pn) = self.open.get_or_insert_with(|| {
            let open = self
                .state
                .begin(self.buf, self.cx, kind::LOSS_EVENT, NO_SPACE);
            self.buf.push_record(&LossEvent::default());
            (open, packet.pn)
        });
        let outcome = Outcome {
            pn_delta: pn_delta(*ref_pn, packet.pn),
            size: packet.size,
            kind: outcome::LOST,
            flags: outcome_flags(packet),
        };
        self.buf.push_record(&outcome);
        if self.detail {
            self.buf.push_record(&outcome_detail(packet));
        }
    }

    /// Commits the group, if any, as one of `space`.
    pub(crate) fn finish(self, space: Space) {
        let Some((mut open, ref_pn)) = self.open else {
            return;
        };
        open.space = space.index() as u8;
        if self.detail {
            open.flags |= flags::DETAIL;
        }
        let record = LossEvent {
            ref_pn,
            time: self.buf.time(self.cx.now),
            cause: self.cause,
            reserved: [0; 3],
        };
        self.buf.put_at(&open, 0, &record);
        self.state.close(self.buf, open);
    }
}

/// Returns [`flags::TIME_SATURATED`] if `saturated`, else 0.
fn saturated(saturated: bool) -> u8 {
    if saturated { flags::TIME_SATURATED } else { 0 }
}

/// Returns the flags of `packet`'s Outcome.
fn outcome_flags(packet: &SentPacket<'_>) -> u8 {
    if packet.dropped() {
        outcome::DROPPED
    } else {
        0
    }
}

/// Returns the DETAIL extension of `packet`'s Outcome: the thresholds' values if loss detection
/// declared the packet lost by them, else 0.
fn outcome_detail(packet: &SentPacket<'_>) -> OutcomeDetail {
    OutcomeDetail {
        timeout_dividend: packet.timeout_dividend,
        reorder_distance: packet.reorder_distance,
    }
}

/// Returns `reference` less `pn`, saturating. Packet numbers are below 2^62, so the difference
/// fits an `i64`.
fn pn_delta(reference: u64, pn: u64) -> i32 {
    let delta = reference.wrapping_sub(pn) as i64;
    i32::try_from(delta).unwrap_or_else(|_| saturated_delta(delta))
}

/// Returns `delta`, which does not fit an `i32`, saturated.
#[cold]
fn saturated_delta(delta: i64) -> i32 {
    if delta > 0 { i32::MAX } else { i32::MIN }
}

/// Returns `duration` in whole microseconds, saturating.
fn micros(duration: Duration) -> u32 {
    u32::try_from(duration.as_micros()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks that `R`'s table entry has its size and lists `fields` at their `offset_of!`.
    fn check<R: TapRecord>(size: usize, fields: &[(&str, usize)]) {
        assert_eq!((R::SIZE, size_of::<R>()), (size, size), "{}", R::NAME);
        let layout = LAYOUTS
            .iter()
            .find(|layout| layout.kind == R::KIND)
            .unwrap_or_else(|| panic!("{} is in the table", R::NAME));
        assert_eq!((layout.name, layout.size), (R::NAME, size));
        let table: Vec<(&str, usize)> = layout.fields.iter().map(|f| (f.name, f.offset)).collect();
        assert_eq!(table, fields, "{}", R::NAME);
        // The fields cover the record without gaps or overlaps.
        let mut end = 0;
        for field in layout.fields {
            assert_eq!(field.offset, end, "{}.{}", R::NAME, field.name);
            end += field.size;
        }
        assert_eq!(end, size, "{}", R::NAME);
        // Read back field by field at the table's offsets.
        let pattern: Vec<u8> = (1..=size as u8).collect();
        let mut out = vec![0; size];
        R::decode(&pattern).encode(&mut out);
        for field in layout.fields {
            let at = field.offset..field.offset + field.size;
            assert_eq!(out[at.clone()], pattern[at], "{}.{}", R::NAME, field.name);
        }
    }

    macro_rules! fields {
        ($ty:ty { $($field:ident),* }) => {
            [$((stringify!($field), offset_of!($ty, $field))),*]
        };
    }

    #[test]
    fn records_have_their_sizes_and_the_table_their_offsets() {
        check::<GroupHeader>(
            16,
            &fields!(GroupHeader {
                slot,
                generation,
                len,
                kind,
                flags,
                space,
                reserved
            }),
        );
        check::<AckFrame>(
            56,
            &fields!(AckFrame {
                largest_pn,
                newly_acked_tx_seq,
                tx_seq,
                bytes_acked,
                oldest_tx_seq,
                t_recv,
                ack_delay_us,
                newly_acked_time_sent,
                rtt_sample_us
            }),
        );
        check::<Outcome>(
            8,
            &fields!(Outcome {
                pn_delta,
                size,
                kind,
                flags
            }),
        );
        check::<LossEvent>(
            16,
            &fields!(LossEvent {
                ref_pn,
                time,
                cause,
                reserved
            }),
        );
        check::<AppLimited>(
            16,
            &fields!(AppLimited {
                tx_seq,
                time,
                reason,
                reserved
            }),
        );
        check::<Dropped>(8, &fields!(Dropped { time, bytes }));
        check::<Sent>(
            24,
            &fields!(Sent {
                pn,
                tx_seq,
                time_sent,
                size,
                space,
                flags
            }),
        );
        check::<StreamProgress>(
            40,
            &fields!(StreamProgress {
                id,
                acked_end,
                sent_end,
                retx_acked,
                t_recv,
                flags,
                reserved
            }),
        );
        check::<StreamTx>(
            32,
            &fields!(StreamTx {
                id,
                offset,
                pn,
                len,
                flags,
                reserved,
                time
            }),
        );
        check::<StreamAck>(
            32,
            &fields!(StreamAck {
                id,
                offset,
                pn,
                len,
                flags,
                reserved,
                time
            }),
        );
        check::<RecvTsHeader>(
            16,
            &fields!(RecvTsHeader {
                largest_pn,
                count,
                encoding,
                flags,
                reserved
            }),
        );
        check::<RecvTsEntry>(
            24,
            &fields!(RecvTsEntry {
                recv_time_us,
                send_time_ns,
                pn_delta,
                size,
                reserved
            }),
        );
        check::<TxSummary>(
            40,
            &fields!(TxSummary {
                write_count,
                cwnd,
                writable,
                bytes,
                time,
                last_sent,
                packets,
                ack_eliciting
            }),
        );
        check::<SentDetail>(
            32,
            &fields!(SentDetail {
                inflight,
                total_bytes_sent,
                total_ack_eliciting,
                body_size,
                reserved,
                total_app_limited_us
            }),
        );
        check::<AckFrameDetail>(
            40,
            &fields!(AckFrameDetail {
                cwnd,
                writable,
                bandwidth_bps,
                ecn_ect0,
                ecn_ect1,
                ecn_ce,
                reserved
            }),
        );
        check::<OutcomeDetail>(
            8,
            &fields!(OutcomeDetail {
                timeout_dividend,
                reorder_distance
            }),
        );
        check::<AppLimitedDetail>(
            32,
            &fields!(AppLimitedDetail {
                write_count,
                cwnd,
                writable,
                last_sent,
                reserved
            }),
        );
        check::<AckSample>(
            56,
            &fields!(AckSample {
                largest_pn,
                bytes_acked,
                t_recv_ns,
                l_sent_ns,
                al_us,
                ack_delay_us,
                frame_bytes,
                frame_count,
                flags,
                reserved
            }),
        );
        let kinds: Vec<u8> = LAYOUTS.iter().map(|layout| layout.kind).collect();
        assert_eq!(kinds, (0..=kind::ACK_SAMPLE).collect::<Vec<_>>());
    }

    #[test]
    fn the_sample_bit_and_flags_have_the_values_hosts_mirror() {
        assert_eq!(mask::ACK_SAMPLE, 1 << 11);
        assert_eq!(mask::RECOVERY, 0x000f);
        assert_eq!(
            [
                ack_sample::L_NEWLY_ACKED,
                ack_sample::LAST_ACKED,
                ack_sample::GATE_PASS,
                ack_sample::GATE_UNRESOLVED,
                ack_sample::AL_UNKNOWN,
            ],
            [1, 2, 4, 8, 16]
        );
        assert_eq!(recv_ts::L_NEWLY_ACKED, 1);
        assert!(kind::is_group(kind::ACK_SAMPLE));
    }

    /// A Buck build whose proto lost the `ack-samples` feature, or names it differently from the
    /// code, compiles the AckSample path out without an error, and the tests written to pass
    /// without the feature still pass. Buck sets `fbcode_build` and the feature; Cargo sets
    /// neither.
    #[test]
    fn buck_builds_write_ack_samples_and_cargo_builds_do_not() {
        assert_eq!(
            WRITES_ACK_SAMPLES,
            cfg!(fbcode_build),
            "WRITES_ACK_SAMPLES against fbcode_build"
        );
        assert_eq!(
            WRITES_ACK_SAMPLES,
            cfg!(feature = "ack-samples"),
            "WRITES_ACK_SAMPLES against the ack-samples feature"
        );
    }

    #[test]
    fn a_record_reads_back_at_the_table_offsets() {
        let record = Sent {
            pn: 0x0102_0304_0506_0708,
            tx_seq: 0x1112_1314_1516_1718,
            time_sent: -5,
            size: 1200,
            space: 2,
            flags: 0x81,
        };
        let bytes = record.to_bytes();
        let at = |name: &str| {
            let layout = LAYOUTS
                .iter()
                .find(|layout| layout.kind == kind::SENT)
                .unwrap();
            let field = layout
                .fields
                .iter()
                .find(|field| field.name == name)
                .unwrap();
            &bytes[field.offset..field.offset + field.size]
        };
        assert_eq!(at("pn"), record.pn.to_le_bytes());
        assert_eq!(at("tx_seq"), record.tx_seq.to_le_bytes());
        assert_eq!(at("time_sent"), record.time_sent.to_le_bytes());
        assert_eq!(at("size"), record.size.to_le_bytes());
        assert_eq!(at("space"), [record.space]);
        assert_eq!(at("flags"), [record.flags]);
        assert_eq!(Sent::decode(&bytes), record);
    }

    #[test]
    fn a_time_that_does_not_fit_saturates_and_marks_its_group() {
        let mut state = TapState::default();
        let mut buf = TapBuf::default();
        let t0 = crate::recovery::test_epoch() + Duration::from_secs(3600);
        state.set_mask(mask::ACK_FRAME, t0, 0);
        let far = Duration::from_secs(40 * 60);
        let cx = |now| Cx {
            now,
            tx_seq: 0,
            reason: 0,
            cc: CcFacts::default(),
        };
        state.dropped(&mut buf, cx(t0), Space::Initial, 100);
        state.dropped(&mut buf, cx(t0 + far), Space::Handshake, 100);
        state.dropped(&mut buf, cx(t0 - far), Space::Data, 100);
        state.dropped(&mut buf, cx(t0), Space::Data, 100);
        let read: Vec<(u8, i32)> = buf
            .groups()
            .map(|g| (g.header.flags, g.lead::<Dropped>().unwrap().time))
            .collect();
        assert_eq!(
            read,
            [
                (flags::GAP, 0),
                (flags::TIME_SATURATED, i32::MAX),
                (flags::TIME_SATURATED, i32::MIN),
                (0, 0)
            ]
        );
    }

    /// Returns a group of `kind` holding `payload`.
    fn group(kind: u8, payload: &[u8]) -> Vec<u8> {
        let header = GroupHeader {
            slot: 7,
            generation: 3,
            len: (GroupHeader::SIZE + payload.len()) as u32,
            kind,
            flags: 0,
            space: NO_SPACE,
            reserved: 0,
        };
        let mut bytes = header.to_bytes()[..GroupHeader::SIZE].to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn the_reader_skips_a_group_of_an_unknown_kind_by_its_length() {
        let dropped = Dropped {
            time: 5,
            bytes: 1200,
        };
        let app = AppLimited {
            tx_seq: 9,
            time: 6,
            reason: reason::IDLE,
            reserved: [0; 3],
        };
        let mut bytes = group(kind::DROPPED, &dropped.to_bytes()[..Dropped::SIZE]);
        bytes.extend(group(200, &[0xee; 24]));
        bytes.extend(group(
            kind::APP_LIMITED,
            &app.to_bytes()[..AppLimited::SIZE],
        ));
        let read: Vec<TapGroup<'_>> = groups(&bytes).collect();
        assert_eq!(
            read.iter()
                .map(|g| (g.header.kind, g.header.len))
                .collect::<Vec<_>>(),
            [(kind::DROPPED, 24), (kind::APP_LIMITED, 32)]
        );
        assert_eq!(read[0].lead::<Dropped>(), Some(dropped));
        assert_eq!(read[1].lead::<AppLimited>(), Some(app));
        // A length that runs past the bytes ends the reading.
        let mut cut = group(kind::DROPPED, &dropped.to_bytes()[..Dropped::SIZE]);
        cut.extend(&group(kind::APP_LIMITED, &app.to_bytes()[..AppLimited::SIZE])[..20]);
        assert_eq!(groups(&cut).count(), 1);
    }
}
