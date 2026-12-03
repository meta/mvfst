/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/QuicConstants.h>
#include <quic/codec/QuicPacketBuilder.h>
#include <quic/codec/Types.h>
#include <quic/common/CircularDeque.h>
#include <quic/common/IntervalSet.h>
#include <quic/state/TransportSettings.h>
#include <sys/types.h>
#include <cstdint>

namespace quic {

/**
 * Write a simple QuicFrame into builder
 *
 * The input parameter is the frame to be written to the output appender.
 *
 */
[[nodiscard]] quic::Expected<size_t, QuicError> writeSimpleFrame(
    QuicSimpleFrame&& frame,
    PacketBuilderInterface& builder);

/**
 * Write a (non-ACK, non-Stream) QuicFrame into builder
 *
 * The input parameter is the frame to be written to the output appender.
 *
 */
[[nodiscard]] quic::Expected<size_t, QuicError> writeFrame(
    QuicWriteFrame&& frame,
    PacketBuilderInterface& builder);

[[nodiscard]] quic::Expected<size_t, QuicError> getTimestampFrameEncodedSize(
    const TimestampFrame& frame);

[[nodiscard]] Optional<uint64_t> getStreamFrameDataLengthSize(uint64_t dataLen);

/**
 * Write a complete stream frame header into builder
 * This writes the stream frame header into the parameter builder and returns
 * the bytes of data that can be written following the header. The number of
 * bytes are communicated by an optional that can be >= 0. It is expected that
 * the call is followed by writeStreamFrameData.
 *
 * skipLenHint: When this value is present, caller will decide if the stream
 *   length field should be skipped. Otherwise, the function has its own logic
 *   to decide it. When skipLenHint is true, the field is skipped. When it's
 *   false, it will be encoded into the header.
 */
quic::Expected<Optional<uint64_t>, QuicError> writeStreamFrameHeader(
    PacketBuilderInterface& builder,
    StreamId id,
    uint64_t offset,
    uint64_t writeBufferLen,
    uint64_t flowControlLen,
    bool fin,
    Optional<bool> skipLenHint,
    bool appendFrame = true);

void writeStreamFrameData(
    PacketBuilderInterface& builder,
    const ChainedByteRangeHead& writeBuffer,
    uint64_t dataLen);

/**
 * Writes a STREAM frame without a length field, so that it runs to the end of
 * the packet, filling the space left for it with data from writeBuffer. The
 * frame has FIN if fin is set and it takes all of writeBuffer. The bytes are
 * the ones writeStreamFrameHeader() and writeStreamFrameData() write for that
 * frame. Returns the frame's data length, or 0 without writing anything if the
 * data that flow control allows cannot fill the space.
 */
[[nodiscard]] uint64_t writeStreamFrameToPacketEnd(
    BufWriter& writer,
    uint32_t space,
    StreamId id,
    uint64_t offset,
    const ChainedByteRangeHead& writeBuffer,
    uint64_t flowControlLen,
    bool fin);

/**
 * Writes a STREAM frame with a length field that carries the first dataLen
 * bytes of writeBuffer, followed by those bytes. The bytes are the ones
 * writeStreamFrameHeader() and writeStreamFrameData() write when the frame
 * takes all dataLen bytes and leaves part of the space unused. Returns false
 * without writing anything if the frame would not leave space unused.
 */
[[nodiscard]] bool writeStreamFrameWithLength(
    BufWriter& writer,
    uint32_t space,
    StreamId id,
    uint64_t offset,
    const ChainedByteRangeHead& writeBuffer,
    uint64_t dataLen,
    bool fin);

/**
 * Write a CryptoFrame header for up to dataLen bytes. The caller writes the
 * returned number of bytes to the builder after this function returns.
 */
[[nodiscard]] quic::Expected<Optional<WriteCryptoFrame>, QuicError>
writeCryptoFrameHeader(
    uint64_t offsetIn,
    uint64_t dataLen,
    PacketBuilderInterface& builder);

/**
 * Write a CryptoFrame into builder. The builder may not be able to accept all
 * the bytes that are supplied to writeCryptoFrame.
 *
 * offset is the offset of the crypto frame to write into the builder
 * data is the actual data that needs to be written.
 *
 * Return: A WriteCryptoFrame which represents the crypto frame that was
 * written. The caller should check the structure to confirm how many bytes were
 * written.
 */
[[nodiscard]] quic::Expected<Optional<WriteCryptoFrame>, QuicError>
writeCryptoFrame(
    uint64_t offsetIn,
    const ChainedByteRangeHead& data,
    PacketBuilderInterface& builder);

/**
 * Write a AckFrame into builder
 *
 * Similar to writeStreamFrame, the codec will give a best effort to write as
 * many as AckBlock as it can. The WriteCodec may not be able to write
 * all of them though. A vector of AckBlocks, the largest acked bytes and other
 * ACK frame specific info are passed via ackFrameMetaData.
 *
 * The ackBlocks are supposed to be sorted in descending order
 * of the packet sequence numbers. Exception will be thrown if they are not
 * sorted.
 *
 * Return: A WriteAckFrameResult to indicate how many bytes and ack blocks are
 * written to the appender. Returns an empty optional if an ack block could not
 * be written.
 */
[[nodiscard]] quic::Expected<Optional<WriteAckFrameResult>, QuicError>
writeAckFrame(
    const WriteAckFrameMetaData& ackFrameMetaData,
    PacketBuilderInterface& builder,
    FrameType frameType = FrameType::ACK,
    const AckReceiveTimestampsConfig& recvTimestampsConfig =
        AckReceiveTimestampsConfig(),
    uint64_t maxRecvTimestampsToSend = 0,
    ExtendedAckFeatureMaskType extendedAckSupport = 0);

/**
 * Writes an ACK frame of type ACK straight to the writer, with as many ACK
 * blocks as fit in space. The bytes and the returned frame are the ones
 * writeAckFrame() writes and appends with FrameType::ACK and a builder that
 * has space bytes left. Returns std::nullopt if the frame does not fit.
 */
[[nodiscard]] quic::Expected<Optional<WriteAckFrame>, QuicError>
writePlainAckFrame(
    const WriteAckFrameMetaData& ackFrameMetaData,
    BufWriter& writer,
    uint64_t space);

/**
 * Helper functions to write the fields for ACK_RECEIVE_TIMESTAMPS frame
 */
[[nodiscard]] quic::Expected<size_t, QuicError>
computeSizeUsedByRecvdTimestamps(quic::WriteAckFrame& writeAckFrame);

/**
 * Write a draft-ietf-quic-receive-ts-02 ACK_RECEIVE_TIMESTAMPS frame
 * (0x03178307, or 0x03178308 when ECN counts should be reported) into the
 * builder.
 *
 * `peerExponent`: peer's advertised TP 0x4ac26 (draft default 0 if omitted).
 * Each emitted timestamp delta is the microsecond value right-shifted by it.
 * `peerMaxReceiveTimestampsPerAck`: peer's TP 0x4ac07, hard upper bound on
 * total timestamp count across all ranges. The per-session basis for the
 * first delta is `conn.connectionTime`.
 *
 * Frame type MUST be `ACK_RECEIVE_TIMESTAMPS_DRAFT_02` or its `_ECN`
 * variant.
 */
[[nodiscard]] quic::Expected<Optional<WriteAckFrameResult>, QuicError>
writeAckFrameDraft02(
    const WriteAckFrameMetaData& ackFrameMetaData,
    PacketBuilderInterface& builder,
    FrameType frameType,
    uint64_t peerExponent,
    uint64_t peerMaxReceiveTimestampsPerAck);

} // namespace quic

// namespace quic
// namespace quic
// namespace quic
