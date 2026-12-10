/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/QuicException.h>

namespace quic {

using StreamId = uint64_t;

/**
 * Callback class for receiving data on a stream
 */
class StreamReadCallback {
 public:
  virtual ~StreamReadCallback() = default;

  /**
   * Called from the transport layer when there is data or EOF available to read
   * on the given stream ID
   */
  virtual void readAvailable(StreamId id) noexcept = 0;

  /**
   * Called from the transport layer when there is an error on the stream.
   */
  virtual void readError(StreamId id, QuicError error) noexcept = 0;
};

/**
 * Callback to be invoked when the quic transport receives a stop_sending frame
 * for a given stream id. Note that this may never be invoked if a stream is
 * considered bidirectionally closed w/o having received a stop_sending frame
 * from the peer.
 */
class StopSendingCallback {
 public:
  virtual ~StopSendingCallback() noexcept = default;
  virtual void onStopSending(StreamId id, ApplicationErrorCode ec) noexcept = 0;
};

/**
 * Callback class for receiving write readiness notifications
 */
class StreamWriteCallback {
 public:
  virtual ~StreamWriteCallback() = default;

  /**
   * Invoked when stream is ready to write after notifyPendingWriteOnStream
   * has previously been called.
   *
   * maxToSend represents the amount of data that the transport layer expects
   * to write to the network during this event loop, eg:
   *   min(remaining flow control, remaining send buffer space)
   */
  virtual void onStreamWriteReady(
      StreamId /* id */,
      uint64_t /* maxToSend */) noexcept {}

  /**
   * Invoked when a connection is being torn down after
   * notifyPendingWriteOnStream has been called
   */
  virtual void onStreamWriteError(
      StreamId /* id */,
      QuicError /* error */) noexcept {}
};

/**
 * Callback class for receiving write readiness notifications
 */
class ConnectionWriteCallback {
 public:
  virtual ~ConnectionWriteCallback() = default;

  /**
   * Invoked when connection is ready to write after
   * notifyPendingWriteOnConnection has previously been called.
   *
   * maxToSend represents the amount of data that the transport layer expects
   * to write to the network during this event loop, eg:
   *   min(remaining flow control, remaining send buffer space)
   */
  virtual void onConnectionWriteReady(uint64_t /* maxToSend */) noexcept {}

  /**
   * Invoked when a connection is being torn down after
   * notifyPendingWriteOnConnection has been called
   */
  virtual void onConnectionWriteError(
      QuicError
      /* error */) noexcept {}
};

/**
 * Structure used to communicate TX and ACK/Delivery notifications.
 */
struct ByteEvent {
  enum class Type { ACK = 1, TX = 2 };
  static constexpr std::array<Type, 2> kByteEventTypes = {
      {Type::ACK, Type::TX}};

  StreamId id{0};
  uint64_t offset{0};
  Type type;

  // sRTT at time of event
  // TODO(bschlinker): Deprecate, caller can fetch transport state if
  // desired.
  std::chrono::microseconds srtt{0us};

  // TX events only: the packet number of the packet in the write that
  // triggered the event that first sent the byte at `offset`, or the FIN at
  // it, and when that packet was sent. Resent and cloned copies don't count,
  // so both are unset when that write didn't first send it, as for a callback
  // whose offset was first sent by an earlier write.
  Optional<uint64_t> packetNum{};
  Optional<TimePoint> txTime{};
};

/**
 * Structure used to communicate cancellation of a ByteEvent.
 *
 * According to Dictionary.com, cancellation is more frequent in American
 * English than cancellation. Yet in American English, the preferred style is
 * typically not to double the final L, so cancel generally becomes canceled.
 */
using ByteEventCancellation = ByteEvent;

/**
 * Callback class for receiving byte event (TX/ACK) notifications.
 */
class ByteEventCallback {
 public:
  virtual ~ByteEventCallback() = default;

  /**
   * Invoked when a byte event has been successfully registered.
   * Since this is a convenience notification and not a mandatory callback,
   * not marking this as pure virtual.
   */
  virtual void onByteEventRegistered(ByteEvent /* byteEvent */) {}

  /**
   * Invoked when the byte event has occurred.
   */
  virtual void onByteEvent(ByteEvent byteEvent) = 0;

  /**
   * Invoked if byte event is canceled due to reset, shutdown, or other error.
   */
  virtual void onByteEventCanceled(ByteEventCancellation cancellation) = 0;
};

} // namespace quic
