/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/state/ReceivedPacketObserverFunctions.h>

#include <quic/state/QuicStreamUtilities.h>

#include <algorithm>

namespace quic {

namespace {

using Event = SocketObserverInterface::PacketsReceivedEvent;

/**
 * What a stream had received before the frame being recorded: the bytes below
 * its currentReadOffset and those held in its readBuffer. A stream without
 * state, including one the frame opens, has received nothing. Data that the
 * transport discards is treated as received: data for a stream whose receive
 * side is closed, such as one the peer reset, or whose ingress the application
 * retired with STOP_SENDING.
 */
struct StreamReceiveState {
  const QuicStreamState* stream{nullptr};
  bool closed{false};
};

StreamReceiveState getStreamReceiveState(
    QuicConnectionStateBase& conn,
    StreamId streamId) {
  auto& streamManager = *conn.streamManager;
  if (const auto* stream = streamManager.findStream(streamId)) {
    if (stream->recvState == StreamRecvState::Closed ||
        stream->stopSendingRequested) {
      return {.closed = true};
    }
    return {.stream = stream};
  }
  // a peer stream created from now on has its ingress retired
  const bool newPeerStreamsRetired = isRemoteStream(conn.nodeType, streamId) &&
      streamManager.newPeerStreamStopSendingError().has_value();
  if (streamManager.streamExists(streamId)) {
    return {.closed = newPeerStreamsRetired};
  }
  if (isRemoteStream(conn.nodeType, streamId)) {
    const auto maybeNextStreamId = isBidirectionalStream(streamId)
        ? streamManager.nextAcceptablePeerBidirectionalStreamId()
        : streamManager.nextAcceptablePeerUnidirectionalStreamId();
    if (maybeNextStreamId && streamId >= *maybeNextStreamId) {
      return {.closed = newPeerStreamsRetired}; // this frame opens the stream
    }
  }
  return {.closed = true};
}

/**
 * Bytes of [offset, offset + len) that the stream had not received.
 */
Event::NewStreamBytes getNewStreamBytes(
    const StreamReceiveState& receiveState,
    uint64_t offset,
    uint64_t len) {
  Event::NewStreamBytes newBytes;
  if (receiveState.closed || len == 0) {
    return newBytes;
  }
  const auto end = offset + len; // exclusive
  auto addNew = [&](uint64_t newStart, uint64_t newEnd) {
    newBytes.numBytes += newEnd - newStart;
    if (!newBytes.maybeFirstOffset) {
      newBytes.maybeFirstOffset = newStart;
    }
  };

  const auto* stream = receiveState.stream;
  auto next = stream ? std::max(offset, stream->currentReadOffset) : offset;
  if (stream) {
    const auto& readBuffer = stream->readBuffer;
    // the first buffer that ends after next
    auto it = std::ranges::upper_bound(
        readBuffer, next, std::ranges::less{}, [](const StreamBuffer& buffer) {
          return buffer.offset + buffer.data.chainLength();
        });
    for (; it != readBuffer.end() && next < end && it->offset < end; ++it) {
      if (it->offset > next) {
        addNew(next, it->offset);
      }
      next = it->offset + it->data.chainLength();
    }
  }
  if (next < end) {
    addNew(next, end);
  }
  return newBytes;
}

} // namespace

void recordReceivedFrame(
    QuicConnectionStateBase& conn,
    Event::ProcessedPacket::Builder& builder,
    const QuicFrame& frame) {
  if (const auto* streamFrame = frame.asReadStreamFrame()) {
    const uint64_t len =
        streamFrame->data ? streamFrame->data->computeChainDataLength() : 0;
    builder.addStreamFrame(
        *streamFrame,
        getNewStreamBytes(
            getStreamReceiveState(conn, streamFrame->streamId),
            streamFrame->offset,
            len));
    return;
  }
  if (const auto* timestampFrame = frame.asTimestampFrame()) {
    builder.addTimestampFrame(
        *timestampFrame, conn.peerTimestampFrameState.sendExponent);
    return;
  }
  builder.addFrame(frame);
}

} // namespace quic
