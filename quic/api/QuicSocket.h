/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/MaybeManagedPtr.h>
#include <folly/Portability.h>
#include <folly/io/IOBuf.h>
#include <quic/QuicConstants.h>
#include <quic/api/QuicSocketLite.h>
#include <quic/common/FunctionRef.h>
#include <quic/common/Optional.h>
#include <quic/common/events/QuicEventBase.h>
#include <quic/observer/SocketObserverContainer.h>
#include <quic/priority/PriorityQueue.h>
#include <quic/state/EarlyDataAppParamsHandler.h>
#include <chrono>
#include <optional>

namespace quic {

class QuicSocket : virtual public QuicSocketLite {
 public:
  /**
   * Sets the handler for early data (0-RTT) application parameters.
   *
   * The handler is used to:
   * - Validate cached/resumption app params during early data setup
   * - Provide current app params for caching in session tickets
   *
   * See EarlyDataAppParamsHandler for detailed method documentation.
   *
   * @param handler Non-owning pointer. Application must ensure handler
   *                outlives the connection. Pass nullptr to clear.
   */
  virtual void setEarlyDataAppParamsHandler(
      EarlyDataAppParamsHandler* handler) = 0;

  ~QuicSocket() override = default;

  /**
   * ===== Generic Socket Methods =====
   */

  /**
   * Get the QUIC Client Connection ID
   */
  [[nodiscard]] virtual Optional<ConnectionId> getClientConnectionId()
      const = 0;

  /**
   * Get the QUIC Server Connection ID
   */
  [[nodiscard]] virtual Optional<ConnectionId> getServerConnectionId()
      const = 0;

  /**
   * Get the original Quic Server Connection ID chosen by client
   */
  [[nodiscard]] virtual Optional<ConnectionId> getClientChosenDestConnectionId()
      const = 0;

  /**
   * What the transport learned of its peer from the datagrams it received:
   * the connection's QUIC version, once known, and the IPv4 TTL or IPv6 hop
   * limit of the first datagram that carried one, which needs
   * TransportSettings::readTtlOnIngress.
   */
  struct PeerSignals {
    Optional<QuicVersion> version;
    OptionalIntegral<uint8_t> initialTtl;
  };

  [[nodiscard]] virtual PeerSignals getPeerSignals() const = 0;

  [[nodiscard]] virtual bool replaySafe() const = 0;

  /**
   * Close this socket gracefully, by waiting for all the streams to be idle
   * first.
   */
  virtual void closeGracefully() = 0;

  /**
   * Returns the current offset already read or written by the application on
   * the given stream.
   */
  [[nodiscard]] virtual quic::Expected<size_t, LocalErrorCode>
  getStreamReadOffset(StreamId id) const = 0;
  [[nodiscard]] virtual quic::Expected<size_t, LocalErrorCode>
  getStreamWriteOffset(StreamId id) const = 0;
  /**
   * Returns the amount of data buffered by the transport waiting to be written
   */
  [[nodiscard]] virtual quic::Expected<size_t, LocalErrorCode>
  getStreamWriteBufferedBytes(StreamId id) const = 0;

  /**
   * Returns the current flow control windows for the connection.
   * Use getStreamFlowControl for stream flow control window.
   */
  [[nodiscard]] virtual quic::Expected<FlowControlState, LocalErrorCode>
  getConnectionFlowControl() const = 0;

  /**
   * Returns the minimum of current send flow control window and available
   * buffer space.
   */
  [[nodiscard]] virtual quic::Expected<uint64_t, LocalErrorCode>
  getMaxWritableOnStream(StreamId id) const = 0;

  /**
   * Sets the flow control window for the connection.
   * Use setStreamFlowControlWindow for per Stream flow control.
   */
  virtual quic::Expected<void, LocalErrorCode> setConnectionFlowControlWindow(
      uint64_t windowSize) = 0;

  /**
   * Sets the flow control window for the stream.
   * Use setConnectionFlowControlWindow for connection flow control.
   */
  virtual quic::Expected<void, LocalErrorCode> setStreamFlowControlWindow(
      StreamId id,
      uint64_t windowSize) = 0;

  /**
   * Get stream priority.
   */
  virtual quic::Expected<PriorityQueue::Priority, LocalErrorCode>
  getStreamPriority(StreamId id) = 0;

  /**
   * Convenience function that sets the read callbacks of all streams to be
   * nullptr.
   */
  virtual void unsetAllReadCallbacks() = 0;

  /**
   * Convenience function that sets the read callbacks of all streams to be
   * nullptr.
   */
  virtual void unsetAllPeekCallbacks() = 0;

  /**
   * Convenience function that cancels delivery callbacks of all streams.
   */
  virtual void unsetAllDeliveryCallbacks() = 0;

  /**
   * ===== Peek/Consume API =====
   */

  class PeekCallback {
   public:
    virtual ~PeekCallback() = default;

    /**
     * Called from the transport layer when there is new data available to
     * peek on a given stream.
     * Callback can be called multiple times and it is up to application to
     * de-dupe already peeked ranges.
     */
    virtual void onDataAvailable(
        StreamId id,
        const folly::Range<PeekIterator>& peekData) noexcept = 0;

    /**
     * Called from the transport layer during peek time when there is an error
     * on the stream.
     */
    virtual void peekError(StreamId id, QuicError error) noexcept = 0;
  };

  /**
   * Callback class for pings
   */
  class PingCallback {
   public:
    virtual ~PingCallback() = default;

    /**
     * Invoked when the ping is acknowledged
     */
    virtual void pingAcknowledged() noexcept = 0;

    /**
     * Invoked if the ping times out
     */
    virtual void pingTimeout() noexcept = 0;

    /**
     * Invoked when a ping is received
     */
    virtual void onPing() noexcept = 0;
  };

  virtual quic::Expected<void, LocalErrorCode> setPeekCallback(
      StreamId id,
      PeekCallback* cb) = 0;

  /**
   * Pause/Resume peek callback being triggered when data is available.
   */
  virtual quic::Expected<void, LocalErrorCode> pausePeek(StreamId id) = 0;
  virtual quic::Expected<void, LocalErrorCode> resumePeek(StreamId id) = 0;

  /**
   * Peek at the given stream.
   *
   * The return value is Expected.  If the value hasError(), then a read error
   * occurred and it can be obtained with error().  If the value hasValue(),
   * indicates that peekCallback has been called.
   *
   * The range that is passed to callback is only valid until callback returns,
   * If caller need to preserve data that range points to - that data has to
   * be copied.
   *
   * Calling peek() when there is no data/eof to deliver will return an
   * EAGAIN-like error code.
   */
  virtual quic::Expected<void, LocalErrorCode> peek(
      StreamId id,
      FunctionRef<void(StreamId id, const folly::Range<PeekIterator>&)>
          peekCallback) = 0;

  /**
   * Consumes data on the given stream, starting from currentReadOffset
   *
   * The return value is Expected.  If the value hasError(), then a read error
   * occurred and it can be obtained with error().
   *
   * @offset - represents start of consumed range.
   * Current implementation returns error and currentReadOffset if offset !=
   * currentReadOffset
   *
   * Calling consume() when there is no data/eof to deliver
   * will return an EAGAIN-like error code.
   *
   */
  virtual quic::Expected<void, std::pair<LocalErrorCode, Optional<uint64_t>>>
  consume(StreamId id, uint64_t offset, size_t amount) = 0;

  /**
   * Equivalent of calling consume(id, stream->currentReadOffset, amount);
   */
  virtual quic::Expected<void, LocalErrorCode> consume(
      StreamId id,
      size_t amount) = 0;

  /**
   * Returns whether a stream ID represents a client-initiated stream.
   */
  bool isClientStream(StreamId stream) noexcept {
    return quic::isClientStream(stream);
  }

  /**
   * Returns whether a stream ID represents a server-initiated stream.
   */
  bool isServerStream(StreamId stream) noexcept {
    return quic::isServerStream(stream);
  }

  /**
   * Returns directionality (unidirectional or bidirectional) of a stream by ID.
   */
  StreamDirectionality getStreamDirectionality(StreamId stream) noexcept {
    return quic::getStreamDirectionality(stream);
  }

  /**
   * Register a callback to be invoked when the stream offset was transmitted.
   *
   * Currently, an offset is considered "transmitted" if it has been written to
   * to the underlying UDP socket, indicating that it has passed through
   * congestion control and pacing. In the future, this callback may be
   * triggered by socket/NIC software or hardware timestamps.
   *
   * If the registration fails, the callback (ByteEventCallback* cb) will NEVER
   * be invoked for anything. If the registration succeeds, the callback is
   * guaranteed to receive an onByteEventRegistered() notification.
   */
  virtual quic::Expected<void, LocalErrorCode> registerTxCallback(
      const StreamId id,
      const uint64_t offset,
      ByteEventCallback* cb) = 0;

  /**
   * Reset or send a stop sending on all non-control streams. Leaves the
   * connection otherwise unmodified. Note this will also trigger the
   * onStreamWriteError and readError callbacks immediately.
   */
  virtual void resetNonControlStreams(
      ApplicationErrorCode error,
      folly::StringPiece errorMsg) = 0;

  /**
   * Helper method to check a generic error for an Application error, and reset
   * the stream with the reciprocal error.
   *
   * Returns true if the error was an ApplicationErrorCode, and the stream was
   * reset.
   */
  virtual quic::Expected<void, LocalErrorCode> maybeResetStreamFromReadError(
      StreamId id,
      QuicErrorCode error) = 0;

  /**
   * This is used in conjunction with reliable resets. When we send data on a
   * stream and want to mark which offset will constitute the reliable size in a
   * future call to resetStreamReliably, we call this function. This function
   * can potentially be called multiple times on a stream to advance the offset,
   * but it is an error to call it after sending a reset.
   */
  virtual quic::Expected<void, LocalErrorCode> updateReliableDeliveryCheckpoint(
      StreamId id) = 0;

  /**
   * Send a reliable reset to the peer. The reliable size sent to the peer is
   * determined by when checkpoint(streamId) was last called. If reliable resets
   * are not supported on this connection, a regular reset is sent instead.
   *
   * A later resetStream() downgrades it to a plain RESET_STREAM with this
   * reset's error code, which is the way to answer a STOP_SENDING that arrives
   * after the reset.
   */
  virtual quic::Expected<void, LocalErrorCode> resetStreamReliably(
      StreamId id,
      ApplicationErrorCode error) = 0;

  /**
   * Whether both endpoints advertised support for reliable resets. Before the
   * handshake completes, a client uses the cached 0-RTT transport parameters.
   */
  [[nodiscard]] virtual bool isReliableResetSupported() const = 0;

  /**
   * Set the ping callback
   */
  virtual quic::Expected<void, LocalErrorCode> setPingCallback(
      PingCallback* cb) = 0;

  /**
   * Detaches the eventbase from the socket. This must be called from the
   * eventbase of socket.
   * Normally this is invoked by an app when the connection is idle, i.e.
   * there are no "active" streams on the connection, however an app might
   * think that all the streams are closed because it wrote the FIN
   * to the QuicSocket, however the QuicSocket might not have delivered the FIN
   * to the peer yet. Apps SHOULD use the delivery callback to make sure that
   * all writes for the closed stream are finished before detaching the
   * connection from the eventbase.
   */
  virtual void detachEventBase() = 0;

  /**
   * Attaches an eventbase to the socket. This must be called from the
   * eventbase that needs to be attached and the caller must make sure that
   * there is no eventbase already attached to the socket.
   */
  virtual void attachEventBase(std::shared_ptr<QuicEventBase> evb) = 0;

  /**
   * Returns whether or not the eventbase can currently be detached from the
   * socket.
   */
  virtual bool isDetachable() = 0;

  /**
   * ===== Datagram flow API =====
   *
   * Flows and priorities on top of QuicSocketLite's datagram API.
   */

  using QuicSocketLite::writeDatagram;

  /**
   * Writes a Datagram frame with a specific priority. Creates an ephemeral
   * flow for this datagram that is automatically cleaned up when the datagram
   * is sent.
   * maxQueueTime specifies how long the datagram can be queued before being
   * dropped; nullopt or 0 means no timeout.
   */
  virtual WriteResult writeDatagram(
      PriorityQueue::Priority priority,
      BufPtr buf,
      std::optional<std::chrono::milliseconds> maxQueueTime = std::nullopt) = 0;

  /**
   * Creates a new datagram flow ID that can be used to send datagrams
   * with a specific priority.
   */
  virtual quic::Expected<uint32_t, LocalErrorCode> createDatagramFlowId() = 0;

  /**
   * Writes a Datagram frame to a specific flow. The flow's priority
   * determines scheduling order relative to other flows and streams.
   * Optional intraFlowPriority orders this datagram against the others queued
   * on the same flow; lower is sent first and equal values stay FIFO.
   * sendDropOldDataFirst then drops the next to send, not the oldest.
   */
  virtual WriteResult writeDatagram(
      uint32_t flowId,
      BufPtr buf,
      uint64_t intraFlowPriority = 0) = 0;

  /**
   * Sets the priority for a datagram flow. Lower values = higher priority.
   * Priority determines scheduling order when scheduleDatagramsWithStreams
   * is enabled.
   */
  virtual quic::Expected<void, LocalErrorCode> setDatagramFlowPriority(
      uint32_t flowId,
      PriorityQueue::Priority priority) = 0;

  /**
   * Sets the max queue time for a datagram flow.
   * Datagrams in the flow will be dropped if they are queued longer than
   * maxTime. A value of 0 means no timeout, as does anything negative or
   * longer than DatagramFlowManager::kMaxQueueTime.
   * Applies to datagrams written from here on; anything already queued on the
   * flow will not expire.
   */
  virtual quic::Expected<void, LocalErrorCode> setDatagramFlowMaxQueueTime(
      uint32_t flowId,
      std::chrono::milliseconds maxTime) = 0;

  /**
   * Closes a datagram flow, draining whatever is already queued on it. A flow
   * with nothing queued closes immediately; otherwise it closes once the
   * queued datagrams have been written.
   * The flow id is finished either way - further writeDatagram() calls on it
   * fail, whether or not it has finished draining - so discard the id and
   * call createDatagramFlowId() again if you need another flow.
   * Only flows from createDatagramFlowId() can be closed; the default flow
   * backing writeDatagram(BufPtr) has no id to discard, so closing it returns
   * INVALID_OPERATION.
   */
  virtual quic::Expected<void, LocalErrorCode> closeDatagramFlow(
      uint32_t flowId) = 0;

  /**
   * Closes a datagram flow immediately, dropping any datagrams still queued on
   * it. Prefer closeDatagramFlow() unless the queued datagrams are known to be
   * worthless - this discards data the peer will never see.
   * As with closeDatagramFlow(), the default flow cannot be closed.
   */
  virtual quic::Expected<void, LocalErrorCode> closeDatagramFlowNow(
      uint32_t flowId) = 0;

  /**
   * Sets whether retransmissions are disabled for a specific stream.
   *
   * @param id The stream ID
   * @param disabled If true, retransmissions are disabled for this stream
   */
  virtual quic::Expected<void, LocalErrorCode> setStreamRetransmissionDisabled(
      StreamId id,
      bool disabled) noexcept = 0;
};
} // namespace quic
