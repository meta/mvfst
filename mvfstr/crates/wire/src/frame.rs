/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! QUIC frames (RFC 9000).
//!
//! [`Frames`] decodes a decrypted packet payload into [`Frame`]s that borrow from it, so stream
//! and crypto data are never copied here. [`FrameKind`] names each frame type without its
//! contents, holds RFC 9000's rules for it (which packet types may carry it, whether it is
//! ack-eliciting, whether it is a probing frame), and gives the connection's frame sources an
//! exhaustive `match` over every frame type. [`Frame::encode`] writes whole frames and refuses
//! contents that [`Frames`] would reject; [`PacketWriter`](crate::PacketWriter) writes frames
//! into a packet, with an ACK encoder that fits as many ranges as the packet holds.
//!
//! DATAGRAM frames (RFC 9221, types 0x30 and 0x31) and RESET_STREAM_AT (type 0x24, the QUIC
//! reliable stream reset extension) decode and encode here too; whether a connection takes them is
//! the business of its max_datagram_frame_size and reset_stream_at transport parameters.
//!
//! mvfst's ACK forms that carry receive timestamps or extended ACK features (types 0xB0, 0xB1,
//! 0x03178307 and 0x03178308) decode as [`Frame::Ack`] too, with their [`AckForm`]; whether a
//! connection takes them is its transport parameters' business. They are never encoded.

use std::fmt;
use std::ops::RangeInclusive;

use crate::ConnectionId;
use crate::Dir;
use crate::PacketType;
use crate::ResetToken;
use crate::StreamId;
use crate::TransportErrorCode;
use crate::VarInt;
use crate::codec::Reader;
use crate::codec::Writer;
use crate::codec::varint_from_len;
use crate::codec::varint_len_of;

mod timestamps;

pub use timestamps::TimestampDeltas;
pub use timestamps::TimestampLayout;
pub use timestamps::TimestampRange;
pub use timestamps::TimestampRanges;
pub use timestamps::TimestampRules;
pub use timestamps::TimestampSection;
pub use timestamps::TimestampWalk;

/// A frame type, without the frame's contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameKind {
    /// PADDING (0x00).
    Padding,
    /// PING (0x01).
    Ping,
    /// ACK (0x02), ACK with ECN counts (0x03), and mvfst's ACK forms (see [`AckForm`]).
    Ack,
    /// RESET_STREAM (0x04).
    ResetStream,
    /// STOP_SENDING (0x05).
    StopSending,
    /// CRYPTO (0x06).
    Crypto,
    /// NEW_TOKEN (0x07).
    NewToken,
    /// STREAM (0x08-0x0f).
    Stream,
    /// MAX_DATA (0x10).
    MaxData,
    /// MAX_STREAM_DATA (0x11).
    MaxStreamData,
    /// MAX_STREAMS (0x12 bidirectional, 0x13 unidirectional).
    MaxStreams,
    /// DATA_BLOCKED (0x14).
    DataBlocked,
    /// STREAM_DATA_BLOCKED (0x15).
    StreamDataBlocked,
    /// STREAMS_BLOCKED (0x16 bidirectional, 0x17 unidirectional).
    StreamsBlocked,
    /// NEW_CONNECTION_ID (0x18).
    NewConnectionId,
    /// RETIRE_CONNECTION_ID (0x19).
    RetireConnectionId,
    /// PATH_CHALLENGE (0x1a).
    PathChallenge,
    /// PATH_RESPONSE (0x1b).
    PathResponse,
    /// CONNECTION_CLOSE carrying a transport error code, NO_ERROR included (0x1c).
    ConnectionClose,
    /// CONNECTION_CLOSE signalling an application error (0x1d).
    ApplicationClose,
    /// HANDSHAKE_DONE (0x1e).
    HandshakeDone,
    /// RESET_STREAM_AT (0x24), the reliable stream reset extension.
    ResetStreamAt,
    /// DATAGRAM (0x30) and DATAGRAM with a Length field (0x31), RFC 9221.
    Datagram,
}

impl FrameKind {
    /// Every frame kind, in frame type order.
    pub const ALL: [FrameKind; 23] = [
        FrameKind::Padding,
        FrameKind::Ping,
        FrameKind::Ack,
        FrameKind::ResetStream,
        FrameKind::StopSending,
        FrameKind::Crypto,
        FrameKind::NewToken,
        FrameKind::Stream,
        FrameKind::MaxData,
        FrameKind::MaxStreamData,
        FrameKind::MaxStreams,
        FrameKind::DataBlocked,
        FrameKind::StreamDataBlocked,
        FrameKind::StreamsBlocked,
        FrameKind::NewConnectionId,
        FrameKind::RetireConnectionId,
        FrameKind::PathChallenge,
        FrameKind::PathResponse,
        FrameKind::ConnectionClose,
        FrameKind::ApplicationClose,
        FrameKind::HandshakeDone,
        FrameKind::ResetStreamAt,
        FrameKind::Datagram,
    ];

    /// Returns whether a frame of this kind may appear in a packet of type `ty`. As RFC 9000
    /// lists them, Initial and Handshake packets carry only PADDING, PING, ACK, CRYPTO and
    /// CONNECTION_CLOSE of type 0x1c, 0-RTT packets do not carry ACK, CRYPTO, NEW_TOKEN,
    /// PATH_RESPONSE or HANDSHAKE_DONE, and 1-RTT packets carry any frame. Receiving a frame in a
    /// packet type that does not permit it is a PROTOCOL_VIOLATION.
    ///
    /// RETIRE_CONNECTION_ID is allowed in 0-RTT as listed, although a client cannot send it there
    /// and RFC 9000 lets a server treat receiving it as a PROTOCOL_VIOLATION; that choice is the
    /// connection's.
    pub const fn allowed_in(self, ty: PacketType) -> bool {
        use FrameKind::*;
        match ty {
            PacketType::OneRtt => true,
            PacketType::Initial | PacketType::Handshake => {
                matches!(self, Padding | Ping | Ack | Crypto | ConnectionClose)
            }
            PacketType::ZeroRtt => {
                !matches!(self, Ack | Crypto | NewToken | PathResponse | HandshakeDone)
            }
        }
    }

    /// Returns whether a frame of this kind makes its packet ack-eliciting: every kind but
    /// PADDING, ACK and CONNECTION_CLOSE does.
    pub const fn is_ack_eliciting(self) -> bool {
        !matches!(
            self,
            FrameKind::Padding
                | FrameKind::Ack
                | FrameKind::ConnectionClose
                | FrameKind::ApplicationClose
        )
    }

    /// Returns whether a frame of this kind is a probing frame: PADDING, NEW_CONNECTION_ID,
    /// PATH_CHALLENGE or PATH_RESPONSE. Packets holding only probing frames may probe a new path.
    pub const fn is_probing(self) -> bool {
        matches!(
            self,
            FrameKind::Padding
                | FrameKind::NewConnectionId
                | FrameKind::PathChallenge
                | FrameKind::PathResponse
        )
    }
}

/// A decoded frame, borrowing variable-length fields from the packet payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// A run of `len` consecutive PADDING frames, decoded as one.
    Padding {
        /// The number of PADDING frames (bytes) in the run.
        len: usize,
    },
    /// PING.
    Ping,
    /// ACK or ACK_ECN, or one of mvfst's ACK forms that carry receive timestamps or extended ACK
    /// features (see [`AckForm`]).
    Ack(AckFrame<'a>),
    /// RESET_STREAM.
    ResetStream {
        /// The stream.
        id: StreamId,
        /// The application protocol error code.
        error_code: VarInt,
        /// The final size of the stream.
        final_size: VarInt,
    },
    /// STOP_SENDING.
    StopSending {
        /// The stream.
        id: StreamId,
        /// The application protocol error code.
        error_code: VarInt,
    },
    /// CRYPTO.
    Crypto {
        /// The offset of `data` in the encryption level's crypto stream.
        offset: VarInt,
        /// The crypto data.
        data: &'a [u8],
    },
    /// NEW_TOKEN.
    NewToken {
        /// The token, never empty.
        token: &'a [u8],
    },
    /// STREAM.
    Stream {
        /// The stream.
        id: StreamId,
        /// The offset of `data` in the stream.
        offset: VarInt,
        /// The stream data.
        data: &'a [u8],
        /// Whether the frame ends the stream.
        fin: bool,
    },
    /// MAX_DATA.
    MaxData(VarInt),
    /// MAX_STREAM_DATA.
    MaxStreamData {
        /// The stream.
        id: StreamId,
        /// The maximum stream data.
        max: VarInt,
    },
    /// MAX_STREAMS.
    MaxStreams {
        /// The stream type the limit applies to.
        dir: Dir,
        /// The cumulative number of streams of that type the peer may open, at most 2^60.
        max: VarInt,
    },
    /// DATA_BLOCKED.
    DataBlocked(VarInt),
    /// STREAM_DATA_BLOCKED.
    StreamDataBlocked {
        /// The stream.
        id: StreamId,
        /// The stream data limit at which the sender is blocked.
        limit: VarInt,
    },
    /// STREAMS_BLOCKED.
    StreamsBlocked {
        /// The stream type.
        dir: Dir,
        /// The stream limit at which the sender is blocked, at most 2^60.
        limit: VarInt,
    },
    /// NEW_CONNECTION_ID.
    NewConnectionId {
        /// The sequence number of the connection ID.
        seq: VarInt,
        /// Connection IDs with lower sequence numbers are to be retired.
        retire_prior_to: VarInt,
        /// The connection ID, 1 to 20 bytes.
        cid: ConnectionId,
        /// The stateless reset token for the connection ID.
        reset_token: ResetToken,
    },
    /// RETIRE_CONNECTION_ID.
    RetireConnectionId {
        /// The sequence number of the retired connection ID.
        seq: VarInt,
    },
    /// PATH_CHALLENGE.
    PathChallenge([u8; 8]),
    /// PATH_RESPONSE.
    PathResponse([u8; 8]),
    /// CONNECTION_CLOSE of type 0x1c: a transport error code, NO_ERROR included.
    ConnectionClose {
        /// The transport error code.
        error_code: TransportErrorCode,
        /// The type of the frame that caused the error, 0 if unknown.
        frame_type: VarInt,
        /// The reason phrase, which should be UTF-8.
        reason: &'a [u8],
    },
    /// CONNECTION_CLOSE of type 0x1d: an application error.
    ApplicationClose {
        /// The application protocol error code.
        error_code: VarInt,
        /// The reason phrase, which should be UTF-8.
        reason: &'a [u8],
    },
    /// HANDSHAKE_DONE.
    HandshakeDone,
    /// RESET_STREAM_AT: a RESET_STREAM that still delivers the stream's first `reliable_size`
    /// bytes.
    ResetStreamAt {
        /// The stream.
        id: StreamId,
        /// The application protocol error code.
        error_code: VarInt,
        /// The final size of the stream.
        final_size: VarInt,
        /// The number of bytes from the start of the stream that are delivered, at most
        /// `final_size`.
        reliable_size: VarInt,
    },
    /// DATAGRAM (RFC 9221).
    Datagram {
        /// The application data.
        data: &'a [u8],
        /// Whether the frame carries a Length field (type 0x31); without one (type 0x30) the data
        /// runs to the end of the packet.
        with_length: bool,
    },
}

impl Frame<'_> {
    /// Returns the length of the frame's encoding by [`encode`](Self::encode).
    pub fn encoded_len(&self) -> usize {
        fn vlen(value: VarInt) -> usize {
            value.encoded_size()
        }
        fn bytes_len(bytes: &[u8]) -> usize {
            varint_len_of(bytes.len()) + bytes.len()
        }
        let id_len = |id: &StreamId| vlen(VarInt::from(*id));
        // Every frame type written here encodes on one byte.
        1 + match self {
            Frame::Padding { len } => return *len,
            Frame::Ping | Frame::HandshakeDone => 0,
            Frame::Ack(ack) => {
                vlen(ack.largest)
                    + vlen(ack.delay)
                    + vlen(ack.range_count)
                    + vlen(ack.first_range)
                    + ack.ranges.len()
                    + ack
                        .ecn()
                        .map_or(0, |e| vlen(e.ect0) + vlen(e.ect1) + vlen(e.ce))
            }
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => id_len(id) + vlen(*error_code) + vlen(*final_size),
            Frame::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            } => id_len(id) + vlen(*error_code) + vlen(*final_size) + vlen(*reliable_size),
            Frame::StopSending { id, error_code } => id_len(id) + vlen(*error_code),
            Frame::Crypto { offset, data } => vlen(*offset) + bytes_len(data),
            Frame::NewToken { token } => bytes_len(token),
            Frame::Stream {
                id, offset, data, ..
            } => {
                let offset_len = if *offset == VarInt::ZERO {
                    0
                } else {
                    vlen(*offset)
                };
                id_len(id) + offset_len + bytes_len(data)
            }
            Frame::MaxData(max) | Frame::DataBlocked(max) => vlen(*max),
            Frame::MaxStreamData { id, max } => id_len(id) + vlen(*max),
            Frame::StreamDataBlocked { id, limit } => id_len(id) + vlen(*limit),
            Frame::MaxStreams { max, .. } => vlen(*max),
            Frame::StreamsBlocked { limit, .. } => vlen(*limit),
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                ..
            } => vlen(*seq) + vlen(*retire_prior_to) + 1 + cid.len() + ResetToken::LEN,
            Frame::RetireConnectionId { seq } => vlen(*seq),
            Frame::PathChallenge(_) | Frame::PathResponse(_) => 8,
            Frame::ConnectionClose {
                error_code,
                frame_type,
                reason,
            } => vlen(error_code.to_varint()) + vlen(*frame_type) + bytes_len(reason),
            Frame::ApplicationClose { error_code, reason } => vlen(*error_code) + bytes_len(reason),
            Frame::Datagram { data, with_length } => {
                if *with_length {
                    bytes_len(data)
                } else {
                    data.len()
                }
            }
        }
    }

    /// Writes the whole frame at the start of `out` and returns its length. STREAM frames always
    /// carry a Length field and carry an Offset field only when the offset is not zero. A DATAGRAM
    /// frame without a Length field takes the rest of the packet, so nothing, padding included,
    /// may follow it. An ACK of one of mvfst's forms is written as the ACK or ACK_ECN with its
    /// ranges and ECN counts, since those forms are decoded only. A frame that [`Frames`] would
    /// reject is refused whatever room `out` has (see [`InvalidFrame`]). On error `out` is
    /// unchanged.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, FrameEncodeError> {
        self.check().map_err(FrameEncodeError::Invalid)?;
        let len = self.encoded_len();
        let mut w = Writer::new(out.get_mut(..len).ok_or(FrameEncodeError::BufferTooShort)?);
        match self {
            Frame::Padding { len } => w.put_zeros(*len),
            Frame::Ping => w.put_varint(type_varint(PING)),
            Frame::Ack(ack) => {
                let ecn = ack.ecn();
                w.put_varint(type_varint(if ecn.is_some() { ACK_ECN } else { ACK }));
                w.put_varint(ack.largest);
                w.put_varint(ack.delay);
                w.put_varint(ack.range_count);
                w.put_varint(ack.first_range);
                w.put_slice(ack.ranges);
                if let Some(ecn) = ecn {
                    w.put_varint(ecn.ect0);
                    w.put_varint(ecn.ect1);
                    w.put_varint(ecn.ce);
                }
            }
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                w.put_varint(type_varint(RESET_STREAM));
                w.put_varint(VarInt::from(*id));
                w.put_varint(*error_code);
                w.put_varint(*final_size);
            }
            Frame::StopSending { id, error_code } => {
                w.put_varint(type_varint(STOP_SENDING));
                w.put_varint(VarInt::from(*id));
                w.put_varint(*error_code);
            }
            Frame::Crypto { offset, data } => {
                w.put_varint(type_varint(CRYPTO));
                w.put_varint(*offset);
                put_bytes(&mut w, data);
            }
            Frame::NewToken { token } => {
                w.put_varint(type_varint(NEW_TOKEN));
                put_bytes(&mut w, token);
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                let has_offset = *offset != VarInt::ZERO;
                let mut bits = STREAM | STREAM_LEN;
                if has_offset {
                    bits |= STREAM_OFF;
                }
                if *fin {
                    bits |= STREAM_FIN;
                }
                w.put_varint(type_varint(bits));
                w.put_varint(VarInt::from(*id));
                if has_offset {
                    w.put_varint(*offset);
                }
                put_bytes(&mut w, data);
            }
            Frame::MaxData(max) => {
                w.put_varint(type_varint(MAX_DATA));
                w.put_varint(*max);
            }
            Frame::MaxStreamData { id, max } => {
                w.put_varint(type_varint(MAX_STREAM_DATA));
                w.put_varint(VarInt::from(*id));
                w.put_varint(*max);
            }
            Frame::MaxStreams { dir, max } => {
                w.put_varint(type_varint(match dir {
                    Dir::Bi => MAX_STREAMS_BIDI,
                    Dir::Uni => MAX_STREAMS_UNI,
                }));
                w.put_varint(*max);
            }
            Frame::DataBlocked(limit) => {
                w.put_varint(type_varint(DATA_BLOCKED));
                w.put_varint(*limit);
            }
            Frame::StreamDataBlocked { id, limit } => {
                w.put_varint(type_varint(STREAM_DATA_BLOCKED));
                w.put_varint(VarInt::from(*id));
                w.put_varint(*limit);
            }
            Frame::StreamsBlocked { dir, limit } => {
                w.put_varint(type_varint(match dir {
                    Dir::Bi => STREAMS_BLOCKED_BIDI,
                    Dir::Uni => STREAMS_BLOCKED_UNI,
                }));
                w.put_varint(*limit);
            }
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                w.put_varint(type_varint(NEW_CONNECTION_ID));
                w.put_varint(*seq);
                w.put_varint(*retire_prior_to);
                // Connection IDs hold at most 20 bytes.
                w.put_u8(cid.len() as u8);
                w.put_slice(cid);
                w.put_slice(&reset_token.0);
            }
            Frame::RetireConnectionId { seq } => {
                w.put_varint(type_varint(RETIRE_CONNECTION_ID));
                w.put_varint(*seq);
            }
            Frame::PathChallenge(data) => {
                w.put_varint(type_varint(PATH_CHALLENGE));
                w.put_slice(data);
            }
            Frame::PathResponse(data) => {
                w.put_varint(type_varint(PATH_RESPONSE));
                w.put_slice(data);
            }
            Frame::ConnectionClose {
                error_code,
                frame_type,
                reason,
            } => {
                w.put_varint(type_varint(CONNECTION_CLOSE));
                w.put_varint(error_code.to_varint());
                w.put_varint(*frame_type);
                put_bytes(&mut w, reason);
            }
            Frame::ApplicationClose { error_code, reason } => {
                w.put_varint(type_varint(APPLICATION_CLOSE));
                w.put_varint(*error_code);
                put_bytes(&mut w, reason);
            }
            Frame::HandshakeDone => w.put_varint(type_varint(HANDSHAKE_DONE)),
            Frame::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            } => {
                w.put_varint(type_varint(RESET_STREAM_AT));
                w.put_varint(VarInt::from(*id));
                w.put_varint(*error_code);
                w.put_varint(*final_size);
                w.put_varint(*reliable_size);
            }
            Frame::Datagram { data, with_length } => {
                if *with_length {
                    w.put_varint(type_varint(DATAGRAM_LEN));
                    put_bytes(&mut w, data);
                } else {
                    w.put_varint(type_varint(DATAGRAM));
                    w.put_slice(data);
                }
            }
        }
        debug_assert_eq!(w.pos(), len);
        Ok(len)
    }

    /// Checks the field rules that [`Frames`] enforces on decode.
    fn check(&self) -> Result<(), InvalidFrame> {
        match self {
            Frame::NewToken { token: [] } => Err(InvalidFrame::EmptyToken),
            Frame::Stream { offset, data, .. } | Frame::Crypto { offset, data }
                if !ends_by_max_offset(*offset, data) =>
            {
                Err(InvalidFrame::DataBeyondMaxOffset)
            }
            Frame::MaxStreams { max: count, .. } | Frame::StreamsBlocked { limit: count, .. }
                if count.into_inner() > StreamId::INDEX_LIMIT =>
            {
                Err(InvalidFrame::StreamCountAboveLimit)
            }
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                ..
            } if retire_prior_to > seq => Err(InvalidFrame::RetirePriorToAboveSequence),
            Frame::NewConnectionId { cid, .. } if cid.is_empty() => {
                Err(InvalidFrame::EmptyConnectionId)
            }
            Frame::ResetStreamAt {
                final_size,
                reliable_size,
                ..
            } if reliable_size > final_size => Err(InvalidFrame::ReliableSizeAboveFinalSize),
            _ => Ok(()),
        }
    }

    /// Returns the frame's kind.
    pub const fn kind(&self) -> FrameKind {
        match self {
            Frame::Padding { .. } => FrameKind::Padding,
            Frame::Ping => FrameKind::Ping,
            Frame::Ack(_) => FrameKind::Ack,
            Frame::ResetStream { .. } => FrameKind::ResetStream,
            Frame::StopSending { .. } => FrameKind::StopSending,
            Frame::Crypto { .. } => FrameKind::Crypto,
            Frame::NewToken { .. } => FrameKind::NewToken,
            Frame::Stream { .. } => FrameKind::Stream,
            Frame::MaxData(_) => FrameKind::MaxData,
            Frame::MaxStreamData { .. } => FrameKind::MaxStreamData,
            Frame::MaxStreams { .. } => FrameKind::MaxStreams,
            Frame::DataBlocked(_) => FrameKind::DataBlocked,
            Frame::StreamDataBlocked { .. } => FrameKind::StreamDataBlocked,
            Frame::StreamsBlocked { .. } => FrameKind::StreamsBlocked,
            Frame::NewConnectionId { .. } => FrameKind::NewConnectionId,
            Frame::RetireConnectionId { .. } => FrameKind::RetireConnectionId,
            Frame::PathChallenge(_) => FrameKind::PathChallenge,
            Frame::PathResponse(_) => FrameKind::PathResponse,
            Frame::ConnectionClose { .. } => FrameKind::ConnectionClose,
            Frame::ApplicationClose { .. } => FrameKind::ApplicationClose,
            Frame::HandshakeDone => FrameKind::HandshakeDone,
            Frame::ResetStreamAt { .. } => FrameKind::ResetStreamAt,
            Frame::Datagram { .. } => FrameKind::Datagram,
        }
    }
}

/// The ECN counts of an ACK_ECN frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EcnCounts {
    /// Packets received with ECT(0).
    pub ect0: VarInt,
    /// Packets received with ECT(1).
    pub ect1: VarInt,
    /// Packets received with ECN-CE.
    pub ce: VarInt,
}

/// Which frame type carried an ACK, which sets what follows its ranges. Every form starts with
/// the fields of an ACK frame as RFC 9000 lays them out: Largest Acknowledged, ACK Delay, ACK
/// Range Count, First ACK Range and the ranges (mvfst's `decodeAckFrame`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AckForm {
    /// ACK (0x02), or ACK_ECN (0x03) when the frame has ECN counts.
    Plain,
    /// mvfst's ACK_RECEIVE_TIMESTAMPS (0xB0): the ACK fields, then the legacy timestamp section
    /// (mvfst's `decodeAckFrameWithReceivedTimestamps`).
    ReceiveTimestamps,
    /// mvfst's ACK_EXTENDED (0xB1): the ACK fields and Extended ACK Features, then the ECN counts
    /// if bit [`ECN_COUNTS`](Self::ECN_COUNTS) is set, then the legacy timestamp section if bit
    /// [`RECEIVE_TIMESTAMPS`](Self::RECEIVE_TIMESTAMPS) is set (mvfst's `decodeAckExtendedFrame`).
    Extended {
        /// The Extended ACK Features field. Decoding refuses any bit but the two defined.
        features: u8,
    },
    /// ACK_RECEIVE_TIMESTAMPS (0x03178307) of draft-ietf-quic-receive-ts-02: the ACK fields, then
    /// the draft-02 timestamp section (mvfst's `decodeAckFrameDraft02WithReceiveTimestamps`).
    Draft02,
    /// The draft-02 form with ECN counts (0x03178308): the ACK fields, the ECN counts, then the
    /// draft-02 timestamp section.
    Draft02Ecn,
}

impl AckForm {
    /// The Extended ACK Features bit for ECN counts.
    pub const ECN_COUNTS: u8 = 0x01;
    /// The Extended ACK Features bit for receive timestamps.
    pub const RECEIVE_TIMESTAMPS: u8 = 0x02;
}

/// A decoded ACK frame of any [`AckForm`]. Decoding checked every range and every field of the
/// timestamp section, so [`ranges`](Self::ranges) yields them without further errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckFrame<'a> {
    largest: VarInt,
    delay: VarInt,
    range_count: VarInt,
    first_range: VarInt,
    ranges: &'a [u8],
    tail: AckTail<'a>,
}

/// What follows the ranges of an ACK frame, which sets its form. The parts of mvfst's forms stay
/// encoded, so that this is no larger than the ECN counts and `Frame` stays as small as RFC 9000's
/// frames make it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckTail<'a> {
    /// Nothing, in an ACK (0x02).
    None,
    /// The ECN counts of an ACK_ECN (0x03).
    Ecn(EcnCounts),
    /// The legacy timestamp section of an ACK_RECEIVE_TIMESTAMPS (0xB0).
    ReceiveTimestamps(&'a [u8]),
    /// The fields of an ACK_EXTENDED (0xB1) from its Extended ACK Features on.
    Extended(&'a [u8]),
    /// The draft-02 timestamp section of a 0x03178307.
    Draft02(&'a [u8]),
    /// The ECN counts and the draft-02 timestamp section of a 0x03178308.
    Draft02Ecn(&'a [u8]),
}

impl<'a> AckFrame<'a> {
    /// Returns the frame's form.
    #[inline]
    pub fn form(&self) -> AckForm {
        match self.tail {
            AckTail::None | AckTail::Ecn(_) => AckForm::Plain,
            AckTail::ReceiveTimestamps(_) => AckForm::ReceiveTimestamps,
            AckTail::Extended(fields) => AckForm::Extended {
                features: extended_features(&mut Reader::new(fields)),
            },
            AckTail::Draft02(_) => AckForm::Draft02,
            AckTail::Draft02Ecn(_) => AckForm::Draft02Ecn,
        }
    }

    /// Returns the frame's type.
    pub fn frame_type(&self) -> VarInt {
        type_varint(match self.tail {
            AckTail::None => ACK,
            AckTail::Ecn(_) => ACK_ECN,
            AckTail::ReceiveTimestamps(_) => ACK_RECEIVE_TIMESTAMPS,
            AckTail::Extended(_) => ACK_EXTENDED,
            AckTail::Draft02(_) => ACK_RECEIVE_TIMESTAMPS_DRAFT_02,
            AckTail::Draft02Ecn(_) => ACK_RECEIVE_TIMESTAMPS_DRAFT_02_ECN,
        })
    }

    /// Returns the receive timestamp section, for a form that carries one.
    #[inline]
    pub fn timestamps(&self) -> Option<TimestampSection<'a>> {
        match self.tail {
            AckTail::None | AckTail::Ecn(_) => None,
            AckTail::ReceiveTimestamps(section) => {
                Some(TimestampSection::new(TimestampLayout::Legacy, section))
            }
            AckTail::Extended(fields) => extended_timestamps(fields),
            AckTail::Draft02(section) => {
                Some(TimestampSection::new(TimestampLayout::Draft02, section))
            }
            AckTail::Draft02Ecn(fields) => {
                // Decoding read the ECN counts, so this skip succeeds.
                let mut r = Reader::new(fields);
                r.skip_varints(3).ok()?;
                Some(TimestampSection::new(
                    TimestampLayout::Draft02,
                    r.peek_rest(),
                ))
            }
        }
    }

    /// Returns the walk of the receive timestamps under `rules`, which yields each timestamp that
    /// names a packet still outstanding, as mvfst maps them (see [`TimestampWalk`]). It yields
    /// nothing for a form without receive timestamps.
    #[inline]
    pub fn receive_timestamps(&self, rules: TimestampRules) -> TimestampWalk<'a> {
        TimestampWalk::new(self, rules, true)
    }

    /// Checks what mvfst checks while it decodes the receive timestamps, with the exponent and
    /// the most timestamps this endpoint advertised: that no delta overflows when scaled, and
    /// that a draft-02 section holds at most `max` timestamps. Fails with FRAME_ENCODING_ERROR
    /// naming the frame's type.
    pub fn check_timestamps(&self, exponent: u64, max: u64) -> Result<(), FrameError> {
        let rules = TimestampRules {
            exponent,
            max,
            first_outstanding: None,
        };
        TimestampWalk::new(self, rules, false).try_for_each(|pair| pair.map(drop))
    }

    /// Returns the Largest Acknowledged packet number.
    pub fn largest(&self) -> VarInt {
        self.largest
    }

    /// Returns the ACK Delay field, still scaled by the peer's ack_delay_exponent.
    pub fn delay(&self) -> VarInt {
        self.delay
    }

    /// Returns the ECN counts of an ACK_ECN frame, of an ACK_EXTENDED frame (0xB1) with feature
    /// bit 0x01, and of a draft-02 frame of type 0x03178308, or `None` for any other ACK frame.
    pub fn ecn(&self) -> Option<EcnCounts> {
        // Decoding read every field, so these reads succeed.
        match self.tail {
            AckTail::Ecn(ecn) => Some(ecn),
            AckTail::Extended(fields) => {
                let mut r = Reader::new(fields);
                if extended_features(&mut r) & AckForm::ECN_COUNTS == 0 {
                    return None;
                }
                ecn_counts(&mut r)
            }
            AckTail::Draft02Ecn(fields) => ecn_counts(&mut Reader::new(fields)),
            AckTail::None | AckTail::ReceiveTimestamps(_) | AckTail::Draft02(_) => None,
        }
    }

    /// Returns the acknowledged ranges, largest first, each as `smallest..=largest`.
    pub fn ranges(&self) -> AckRanges<'a> {
        let largest = self.largest.into_inner();
        AckRanges {
            r: Reader::new(self.ranges),
            next: Some(largest.saturating_sub(self.first_range.into_inner())..=largest),
        }
    }
}

/// The ranges of an [`AckFrame`], in descending order.
#[derive(Clone, Debug)]
pub struct AckRanges<'a> {
    r: Reader<'a>,
    next: Option<RangeInclusive<u64>>,
}

impl Iterator for AckRanges<'_> {
    type Item = RangeInclusive<u64>;

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.next.take()?;
        if !self.r.is_empty() {
            // Decoding validated every range, so these reads and subtractions succeed; a
            // failure just ends the iteration.
            if let (Ok(gap), Ok(len)) = (self.r.varint(), self.r.varint()) {
                self.next = next_ack_range(*current.start(), gap, len);
            }
        }
        Some(current)
    }
}

/// Returns the timestamp section of an ACK_EXTENDED frame whose fields from its Extended ACK
/// Features on are `fields`, if its features carry one.
fn extended_timestamps(fields: &[u8]) -> Option<TimestampSection<'_>> {
    // Decoding read every field, so these reads succeed.
    let mut r = Reader::new(fields);
    let features = extended_features(&mut r);
    if features & AckForm::RECEIVE_TIMESTAMPS == 0 {
        return None;
    }
    if features & AckForm::ECN_COUNTS != 0 {
        r.skip_varints(3).ok()?;
    }
    Some(TimestampSection::new(
        TimestampLayout::Legacy,
        r.peek_rest(),
    ))
}

/// Reads the Extended ACK Features that decoding checked.
fn extended_features(r: &mut Reader<'_>) -> u8 {
    r.varint()
        .ok()
        .and_then(|features| u8::try_from(features.into_inner()).ok())
        .unwrap_or(0)
}

/// Reads ECN counts that decoding checked.
fn ecn_counts(r: &mut Reader<'_>) -> Option<EcnCounts> {
    Some(EcnCounts {
        ect0: r.varint().ok()?,
        ect1: r.varint().ok()?,
        ce: r.varint().ok()?,
    })
}

/// Returns the range after one whose smallest packet number is `smallest`, given the next Gap
/// and ACK Range Length fields, or `None` if it would go below packet number 0.
fn next_ack_range(smallest: u64, gap: VarInt, len: VarInt) -> Option<RangeInclusive<u64>> {
    let largest = smallest.checked_sub(gap.into_inner() + 2)?;
    Some(largest.checked_sub(len.into_inner())?..=largest)
}

/// A frame that failed to decode, with the error to close the connection with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameError {
    code: TransportErrorCode,
    frame_type: VarInt,
    reason: &'static str,
}

impl FrameError {
    fn new(code: TransportErrorCode, frame_type: VarInt, reason: &'static str) -> Self {
        Self {
            code,
            frame_type,
            reason,
        }
    }

    fn encoding(frame_type: VarInt, reason: &'static str) -> Self {
        Self::new(TransportErrorCode::FRAME_ENCODING_ERROR, frame_type, reason)
    }

    /// Returns the transport error code for the CONNECTION_CLOSE frame.
    pub fn code(&self) -> TransportErrorCode {
        self.code
    }

    /// Returns the type of the offending frame, for the CONNECTION_CLOSE Frame Type field, or 0
    /// when the type itself could not be read.
    pub fn frame_type(&self) -> VarInt {
        self.frame_type
    }

    /// Returns a short description, suitable for a reason phrase.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (frame type {:#x}): {}",
            self.code,
            self.frame_type.into_inner(),
            self.reason
        )
    }
}

impl std::error::Error for FrameError {}

/// Why [`Frame::encode`] did not write a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameEncodeError {
    /// The output buffer is too short for the frame.
    BufferTooShort,
    /// The frame's contents break a field rule of RFC 9000 or of the frame's extension.
    Invalid(InvalidFrame),
}

impl fmt::Display for FrameEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("output buffer too short for the frame"),
            Self::Invalid(why) => write!(f, "invalid frame: {why}"),
        }
    }
}

impl std::error::Error for FrameEncodeError {}

/// Frame contents that RFC 9000 or the frame's extension forbids. [`Frames`] rejects each of these
/// with FRAME_ENCODING_ERROR, so a packet must not carry them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidFrame {
    /// STREAM or CRYPTO data that ends beyond offset 2^62 - 1.
    DataBeyondMaxOffset,
    /// A NEW_TOKEN frame with an empty token.
    EmptyToken,
    /// A MAX_STREAMS or STREAMS_BLOCKED count above 2^60.
    StreamCountAboveLimit,
    /// A NEW_CONNECTION_ID frame whose Retire Prior To exceeds its Sequence Number.
    RetirePriorToAboveSequence,
    /// A NEW_CONNECTION_ID frame with an empty connection ID.
    EmptyConnectionId,
    /// A RESET_STREAM_AT frame whose Reliable Size exceeds its Final Size.
    ReliableSizeAboveFinalSize,
}

impl fmt::Display for InvalidFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DataBeyondMaxOffset => "data ends beyond 2^62 - 1",
            Self::EmptyToken => "empty token",
            Self::StreamCountAboveLimit => "stream count above 2^60",
            Self::RetirePriorToAboveSequence => "retire prior to exceeds sequence number",
            Self::EmptyConnectionId => "empty connection ID",
            Self::ReliableSizeAboveFinalSize => "reliable size exceeds final size",
        })
    }
}

impl std::error::Error for InvalidFrame {}

/// The frames of a decrypted packet payload, in order.
///
/// Consecutive PADDING frames are decoded as one [`Frame::Padding`]. The first malformed frame
/// yields its error and ends the iteration. An empty payload does not yield a frame; RFC 9000
/// makes a packet without frames a PROTOCOL_VIOLATION, which the caller checks.
#[derive(Clone, Debug)]
pub struct Frames<'a> {
    r: Reader<'a>,
    failed: bool,
}

impl<'a> Frames<'a> {
    /// Iterates over the frames of `payload`.
    pub fn new(payload: &'a [u8]) -> Self {
        Self {
            r: Reader::new(payload),
            failed: false,
        }
    }

    /// Returns how many bytes of the payload the frames decoded so far took.
    pub fn offset(&self) -> usize {
        self.r.pos()
    }
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.r.is_empty() {
            return None;
        }
        let frame = decode(&mut self.r);
        self.failed = frame.is_err();
        Some(frame)
    }
}

fn decode<'a>(r: &mut Reader<'a>) -> Result<Frame<'a>, FrameError> {
    let (ty, size) = r
        .varint_sized()
        .map_err(|_| FrameError::encoding(VarInt::ZERO, "truncated frame type"))?;
    // RFC 9000 lets a receiver treat a longer encoding as a PROTOCOL_VIOLATION.
    if size != ty.encoded_size() {
        return Err(FrameError::new(
            TransportErrorCode::PROTOCOL_VIOLATION,
            ty,
            "frame type not minimally encoded",
        ));
    }
    let mut f = FieldReader { r, ty };
    Ok(match ty.into_inner() {
        PADDING => {
            let run = f.r.peek_rest().iter().take_while(|&&b| b == 0).count();
            f.bytes(run)?;
            Frame::Padding { len: 1 + run }
        }
        bits @ STREAM..=STREAM_LAST => {
            let id = f.stream_id()?;
            let offset = match bits & STREAM_OFF {
                0 => VarInt::ZERO,
                _ => f.varint()?,
            };
            let data = match bits & STREAM_LEN {
                0 => f.r.rest(),
                _ => {
                    let len = f.varint()?;
                    f.bytes_varint_len(len)?
                }
            };
            f.check_end(offset, data)?;
            Frame::Stream {
                id,
                offset,
                data,
                fin: bits & STREAM_FIN != 0,
            }
        }
        RESET_STREAM => Frame::ResetStream {
            id: f.stream_id()?,
            error_code: f.varint()?,
            final_size: f.varint()?,
        },
        RESET_STREAM_AT => {
            let id = f.stream_id()?;
            let error_code = f.varint()?;
            let final_size = f.varint()?;
            let reliable_size = f.varint()?;
            if reliable_size > final_size {
                return Err(FrameError::encoding(ty, "reliable size exceeds final size"));
            }
            Frame::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            }
        }
        STOP_SENDING => Frame::StopSending {
            id: f.stream_id()?,
            error_code: f.varint()?,
        },
        MAX_DATA => Frame::MaxData(f.varint()?),
        MAX_STREAM_DATA => Frame::MaxStreamData {
            id: f.stream_id()?,
            max: f.varint()?,
        },
        MAX_STREAMS_BIDI | MAX_STREAMS_UNI => Frame::MaxStreams {
            dir: dir_of(ty, MAX_STREAMS_UNI),
            max: f.stream_count()?,
        },
        DATA_BLOCKED => Frame::DataBlocked(f.varint()?),
        STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
            id: f.stream_id()?,
            limit: f.varint()?,
        },
        STREAMS_BLOCKED_BIDI | STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
            dir: dir_of(ty, STREAMS_BLOCKED_UNI),
            limit: f.stream_count()?,
        },
        NEW_CONNECTION_ID => {
            let seq = f.varint()?;
            let retire_prior_to = f.varint()?;
            if retire_prior_to > seq {
                return Err(FrameError::encoding(
                    ty,
                    "retire prior to exceeds sequence number",
                ));
            }
            let len = usize::from(f.u8()?);
            if !(1..=ConnectionId::MAX_LEN).contains(&len) {
                return Err(FrameError::encoding(ty, "connection ID length not 1 to 20"));
            }
            let cid = ConnectionId::new(f.bytes(len)?)
                .map_err(|_| FrameError::encoding(ty, "connection ID length not 1 to 20"))?;
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token: ResetToken(f.array()?),
            }
        }
        RETIRE_CONNECTION_ID => Frame::RetireConnectionId { seq: f.varint()? },
        PATH_CHALLENGE => Frame::PathChallenge(f.array()?),
        PATH_RESPONSE => Frame::PathResponse(f.array()?),
        CONNECTION_CLOSE => {
            let error_code = TransportErrorCode::new(f.varint()?);
            let frame_type = f.varint()?;
            let len = f.varint()?;
            Frame::ConnectionClose {
                error_code,
                frame_type,
                reason: f.bytes_varint_len(len)?,
            }
        }
        APPLICATION_CLOSE => {
            let error_code = f.varint()?;
            let len = f.varint()?;
            Frame::ApplicationClose {
                error_code,
                reason: f.bytes_varint_len(len)?,
            }
        }
        NEW_TOKEN => {
            let len = f.varint()?;
            let token = f.bytes_varint_len(len)?;
            if token.is_empty() {
                return Err(FrameError::encoding(ty, "empty token"));
            }
            Frame::NewToken { token }
        }
        PING => Frame::Ping,
        HANDSHAKE_DONE => Frame::HandshakeDone,
        CRYPTO => {
            let offset = f.varint()?;
            let len = f.varint()?;
            let data = f.bytes_varint_len(len)?;
            f.check_end(offset, data)?;
            Frame::Crypto { offset, data }
        }
        ACK | ACK_ECN => {
            let (largest, delay, range_count, first_range, ranges) = f.ack_fields()?;
            let tail = match ty.into_inner() {
                ACK_ECN => AckTail::Ecn(f.ecn_counts()?),
                _ => AckTail::None,
            };
            Frame::Ack(AckFrame {
                largest,
                delay,
                range_count,
                first_range,
                ranges,
                tail,
            })
        }
        ACK_RECEIVE_TIMESTAMPS
        | ACK_EXTENDED
        | ACK_RECEIVE_TIMESTAMPS_DRAFT_02
        | ACK_RECEIVE_TIMESTAMPS_DRAFT_02_ECN => Frame::Ack(f.ack_form()?),
        DATAGRAM => Frame::Datagram {
            data: f.r.rest(),
            with_length: false,
        },
        DATAGRAM_LEN => {
            let len = f.varint()?;
            Frame::Datagram {
                data: f.bytes_varint_len(len)?,
                with_length: true,
            }
        }
        _ => return Err(FrameError::encoding(ty, "unknown frame type")),
    })
}

/// Returns the length of a DATAGRAM frame with a Length field that carries `data_len` bytes, as
/// [`PacketWriter::datagram`](crate::PacketWriter::datagram) writes it.
pub fn datagram_frame_len(data_len: usize) -> usize {
    1 + varint_len_of(data_len) + data_len
}

/// Writes a length-prefixed byte string.
fn put_bytes(w: &mut Writer<'_>, bytes: &[u8]) {
    w.put_varint(varint_from_len(bytes.len()));
    w.put_slice(bytes);
}

/// Returns the stream direction of a MAX_STREAMS or STREAMS_BLOCKED frame type.
fn dir_of(ty: VarInt, uni: u64) -> Dir {
    if ty.into_inner() == uni {
        Dir::Uni
    } else {
        Dir::Bi
    }
}

/// Converts a frame type value to the variable-length integer that encodes it.
pub(crate) const fn type_varint(value: u64) -> VarInt {
    // Every frame type defined here is below 2^32.
    VarInt::from_u32(value as u32)
}

/// Frame type values (RFC 9000).
const PADDING: u64 = 0x00;
const PING: u64 = 0x01;
pub(crate) const ACK: u64 = 0x02;
pub(crate) const ACK_ECN: u64 = 0x03;
/// mvfst's ACK forms (`QuicConstants.h`), which are decoded only.
const ACK_RECEIVE_TIMESTAMPS: u64 = 0xb0;
const ACK_EXTENDED: u64 = 0xb1;
const ACK_RECEIVE_TIMESTAMPS_DRAFT_02: u64 = 0x0317_8307;
const ACK_RECEIVE_TIMESTAMPS_DRAFT_02_ECN: u64 = 0x0317_8308;
const RESET_STREAM: u64 = 0x04;
const STOP_SENDING: u64 = 0x05;
pub(crate) const CRYPTO: u64 = 0x06;
const NEW_TOKEN: u64 = 0x07;
pub(crate) const STREAM: u64 = 0x08;
const STREAM_LAST: u64 = 0x0f;
const MAX_DATA: u64 = 0x10;
const MAX_STREAM_DATA: u64 = 0x11;
const MAX_STREAMS_BIDI: u64 = 0x12;
const MAX_STREAMS_UNI: u64 = 0x13;
const DATA_BLOCKED: u64 = 0x14;
const STREAM_DATA_BLOCKED: u64 = 0x15;
const STREAMS_BLOCKED_BIDI: u64 = 0x16;
const STREAMS_BLOCKED_UNI: u64 = 0x17;
const NEW_CONNECTION_ID: u64 = 0x18;
const RETIRE_CONNECTION_ID: u64 = 0x19;
const PATH_CHALLENGE: u64 = 0x1a;
const PATH_RESPONSE: u64 = 0x1b;
const CONNECTION_CLOSE: u64 = 0x1c;
const APPLICATION_CLOSE: u64 = 0x1d;
const HANDSHAKE_DONE: u64 = 0x1e;
/// RESET_STREAM_AT, the reliable stream reset extension.
const RESET_STREAM_AT: u64 = 0x24;
/// DATAGRAM (RFC 9221), without and with a Length field.
const DATAGRAM: u64 = 0x30;
pub(crate) const DATAGRAM_LEN: u64 = 0x31;
/// The flag bits of a STREAM frame type.
pub(crate) const STREAM_OFF: u64 = 0x04;
pub(crate) const STREAM_LEN: u64 = 0x02;
pub(crate) const STREAM_FIN: u64 = 0x01;

/// A reader of one frame's fields, which turns a truncated field into a FRAME_ENCODING_ERROR
/// that names the frame type.
struct FieldReader<'r, 'a> {
    r: &'r mut Reader<'a>,
    ty: VarInt,
}

impl<'a> FieldReader<'_, 'a> {
    fn truncated(&self) -> FrameError {
        FrameError::encoding(self.ty, "frame truncated")
    }

    fn varint(&mut self) -> Result<VarInt, FrameError> {
        self.r.varint().map_err(|_| self.truncated())
    }

    fn stream_id(&mut self) -> Result<StreamId, FrameError> {
        Ok(StreamId::from_varint(self.varint()?))
    }

    /// Reads a stream count, which cannot exceed 2^60 since stream IDs stop at 2^62 - 1.
    fn stream_count(&mut self) -> Result<VarInt, FrameError> {
        let count = self.varint()?;
        if count.into_inner() > StreamId::INDEX_LIMIT {
            return Err(FrameError::encoding(self.ty, "stream count above 2^60"));
        }
        Ok(count)
    }

    fn u8(&mut self) -> Result<u8, FrameError> {
        self.r.u8().map_err(|_| self.truncated())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        self.r.array().map_err(|_| self.truncated())
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], FrameError> {
        self.r.bytes(len).map_err(|_| self.truncated())
    }

    fn bytes_varint_len(&mut self, len: VarInt) -> Result<&'a [u8], FrameError> {
        self.r.bytes_varint_len(len).map_err(|_| self.truncated())
    }

    /// Reads the fields every ACK frame starts with, after its type: Largest Acknowledged, ACK
    /// Delay, ACK Range Count, First ACK Range, and the ranges, which it returns as encoded.
    #[inline(always)]
    fn ack_fields(&mut self) -> Result<(VarInt, VarInt, VarInt, VarInt, &'a [u8]), FrameError> {
        let ty = self.ty;
        let negative = || FrameError::encoding(ty, "ACK range below packet number 0");
        let largest = self.varint()?;
        let delay = self.varint()?;
        let range_count = self.varint()?;
        let first_range = self.varint()?;
        let mut smallest = largest
            .into_inner()
            .checked_sub(first_range.into_inner())
            .ok_or_else(negative)?;
        let ranges_start = self.r.peek_rest();
        let before = self.r.remaining();
        // Each range takes at least two bytes, so a huge count soon runs out of input.
        for _ in 0..range_count.into_inner() {
            let gap = self.varint()?;
            let len = self.varint()?;
            smallest = *next_ack_range(smallest, gap, len)
                .ok_or_else(negative)?
                .start();
        }
        let ranges = &ranges_start[..before - self.r.remaining()];
        Ok((largest, delay, range_count, first_range, ranges))
    }

    fn ecn_counts(&mut self) -> Result<EcnCounts, FrameError> {
        Ok(EcnCounts {
            ect0: self.varint()?,
            ect1: self.varint()?,
            ce: self.varint()?,
        })
    }

    /// Reads the fields of one of mvfst's ACK forms after its type: the ACK fields, then the
    /// Extended ACK Features of an ACK_EXTENDED frame, then the ECN counts and the timestamp
    /// section the form or its features carry. It stays out of line, so that decoding the frames
    /// every packet carries does not grow with it.
    #[inline(never)]
    fn ack_form(&mut self) -> Result<AckFrame<'a>, FrameError> {
        let (largest, delay, range_count, first_range, ranges) = self.ack_fields()?;
        let start = self.r.pos();
        let tail = match self.ty.into_inner() {
            ACK_RECEIVE_TIMESTAMPS => {
                self.skip_timestamp_section(TimestampLayout::Legacy)?;
                AckTail::ReceiveTimestamps(self.r.since(start))
            }
            ACK_EXTENDED => {
                let features = self.extended_ack_features()?;
                if features & AckForm::ECN_COUNTS != 0 {
                    self.skip_varints(3)?;
                }
                if features & AckForm::RECEIVE_TIMESTAMPS != 0 {
                    self.skip_timestamp_section(TimestampLayout::Legacy)?;
                }
                AckTail::Extended(self.r.since(start))
            }
            ACK_RECEIVE_TIMESTAMPS_DRAFT_02 => {
                self.skip_timestamp_section(TimestampLayout::Draft02)?;
                AckTail::Draft02(self.r.since(start))
            }
            _ => {
                self.skip_varints(3)?;
                self.skip_timestamp_section(TimestampLayout::Draft02)?;
                AckTail::Draft02Ecn(self.r.since(start))
            }
        };
        Ok(AckFrame {
            largest,
            delay,
            range_count,
            first_range,
            ranges,
            tail,
        })
    }

    /// Reads the Extended ACK Features of an ACK_EXTENDED frame, which may hold only the bits
    /// mvfst defines.
    fn extended_ack_features(&mut self) -> Result<u8, FrameError> {
        u8::try_from(self.varint()?.into_inner())
            .ok()
            .filter(|bits| bits & !(AckForm::ECN_COUNTS | AckForm::RECEIVE_TIMESTAMPS) == 0)
            .ok_or_else(|| FrameError::encoding(self.ty, "unknown extended ACK feature"))
    }

    fn skip_varints(&mut self, count: u64) -> Result<(), FrameError> {
        self.r.skip_varints(count).map_err(|_| self.truncated())
    }

    /// Reads past a receive timestamp section of `layout`. A legacy section is Latest Received
    /// Packet Number, Latest Received Packet Time Delta and Timestamp Range Count, then per range
    /// a Gap, a Timestamp Delta Count and that many deltas (mvfst's
    /// `decodeReceiveTimestampsInAck`). A draft-02 section is Timestamp Range Count, then per
    /// range a Delta Largest Acknowledged, a Timestamp Delta Count and that many deltas (mvfst's
    /// `decodeDraft02ReceiveTimestampsInAck`). Every field is a variable-length integer and takes
    /// at least a byte, so a huge count soon runs out of input.
    #[inline]
    fn skip_timestamp_section(&mut self, layout: TimestampLayout) -> Result<(), FrameError> {
        if layout == TimestampLayout::Legacy {
            self.skip_varints(2)?;
        }
        for _ in 0..self.varint()?.into_inner() {
            self.skip_varints(1)?;
            let count = self.varint()?.into_inner();
            self.skip_varints(count)?;
        }
        Ok(())
    }

    fn check_end(&self, offset: VarInt, data: &[u8]) -> Result<(), FrameError> {
        if !ends_by_max_offset(offset, data) {
            return Err(FrameError::encoding(self.ty, "data ends beyond 2^62 - 1"));
        }
        Ok(())
    }
}

/// Returns whether stream or crypto data at `offset` ends at or below 2^62 - 1.
fn ends_by_max_offset(offset: VarInt, data: &[u8]) -> bool {
    VarInt::MAX.into_inner() - offset.into_inner() >= data.len() as u64
}
