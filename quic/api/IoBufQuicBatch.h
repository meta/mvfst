/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once
#include <quic/QuicException.h>
#include <quic/api/QuicBatchWriter.h>
#include <quic/client/state/ClientStateMachine.h>
#include <quic/common/FunctionRef.h>
#include <quic/state/QuicTransportStatsCallback.h>

namespace quic {

struct BufQuicBatchResult {
  uint64_t packetsSent{0};
  uint64_t bytesSent{0};
};

class IOBufQuicBatch {
 public:
  IOBufQuicBatch(
      BatchWriterPtr&& batchWriter,
      QuicAsyncUDPSocket& sock,
      const quic::SocketAddress& peerAddress,
      QuicTransportStatsCallback* statsCallback,
      QuicClientConnectionState::HappyEyeballsState* happyEyeballsState);

  ~IOBufQuicBatch() = default;

  // returns true if it succeeds and false if the loop should end
  [[nodiscard]] quic::Expected<bool, QuicError> write(
      BufPtr&& buf,
      size_t encodedSize);

  [[nodiscard]] quic::Expected<bool, QuicError> flush();

  FOLLY_ALWAYS_INLINE uint64_t getPktSent() const {
    return result_.packetsSent;
  }

  FOLLY_ALWAYS_INLINE BufQuicBatchResult getResult() const {
    return result_;
  }

  [[nodiscard]] int getLastRetryableErrno() const {
    return lastRetryableErrno_;
  }

  // Runs before each flush sends the batched packets. The callable must
  // outlive the batch.
  void setBeforeFlush(FunctionRef<quic::Expected<void, QuicError>()> callback) {
    beforeFlush_ = callback;
  }

 private:
  void reset();

  // flushes the internal buffers
  [[nodiscard]] quic::Expected<bool, QuicError> flushInternal();

  /**
   * Returns whether or not the errno can be retried later.
   */
  bool isRetriableError(int err);

  BatchWriterPtr batchWriter_;
  QuicAsyncUDPSocket& sock_;
  const quic::SocketAddress& peerAddress_;
  QuicTransportStatsCallback* statsCallback_{nullptr};
  QuicClientConnectionState::HappyEyeballsState* happyEyeballsState_;
  BufQuicBatchResult result_;
  int lastRetryableErrno_{};
  FunctionRef<quic::Expected<void, QuicError>()> beforeFlush_;
};

} // namespace quic
