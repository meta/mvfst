/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/Portability.h>
#include <folly/io/IOBuf.h>
#include <quic/QuicConstants.h>
#include <quic/common/MvfstLogging.h>
#include <quic/common/events/QuicEventBase.h>
#include <quic/common/udpsocket/QuicAsyncUDPSocket.h>
#include <quic/state/StateData.h>

#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace quic {
class BatchWriter {
 public:
  BatchWriter() = default;
  virtual ~BatchWriter() = default;

  // returns true if the batch does not contain any buffers
  [[nodiscard]] virtual bool empty() const = 0;

  // returns the size in bytes of the batched buffers
  [[nodiscard]] virtual size_t size() const = 0;

  // Drop the batch after a flush. Inplace writers also remove its bytes from
  // conn.bufAccessor, keeping any bytes written after it.
  virtual void reset() = 0;

  // returns true if we need to flush before adding a new packet
  virtual bool needsFlush(size_t /*unused*/);

  // True if write() leaves the batch in conn.bufAccessor for
  // conn.sharedWriteBatch to send. The buffer then holds other connections'
  // packets in front of this batch.
  [[nodiscard]] virtual bool defersWrites() const {
    return false;
  }

  virtual void setTxTime(std::chrono::microseconds) {
    MVLOG_WARNING
        << "setTxTime not supported for this batch writer implementation";
  }

  /* append returns true if the
   * writer needs to be flushed
   */
  virtual bool append(
      BufPtr&& buf,
      size_t bufSize,
      const quic::SocketAddress& addr,
      QuicAsyncUDPSocket* sock) = 0;
  // Keep the batch valid until reset(), including across multiple sockets.
  virtual ssize_t write(
      QuicAsyncUDPSocket& sock,
      const quic::SocketAddress& address) = 0;
};

class IOBufBatchWriter : public BatchWriter {
 public:
  IOBufBatchWriter() = default;
  ~IOBufBatchWriter() override = default;

  [[nodiscard]] bool empty() const override {
    return !buf_;
  }

  [[nodiscard]] size_t size() const override {
    return buf_ ? buf_->computeChainDataLength() : 0;
  }

 protected:
  BufPtr buf_;
};

/**
 * This writer allows for single buf inplace writes.
 * The buffer is owned by the conn/accessor, and every append will trigger a
 * flush/write.
 */
class SinglePacketInplaceBatchWriter : public IOBufBatchWriter {
 public:
  explicit SinglePacketInplaceBatchWriter(QuicConnectionStateBase& conn)
      : conn_(conn) {}

  ~SinglePacketInplaceBatchWriter() override = default;

  void reset() override;
  bool append(
      BufPtr&& /* buf */,
      size_t /*unused*/,
      const quic::SocketAddress& /*unused*/,
      QuicAsyncUDPSocket* /*unused*/) override;
  ssize_t write(QuicAsyncUDPSocket& sock, const quic::SocketAddress& address)
      override;
  [[nodiscard]] bool empty() const override;

 private:
  QuicConnectionStateBase& conn_;
};

class SendmmsgInplacePacketBatchWriter : public BatchWriter {
 public:
  explicit SendmmsgInplacePacketBatchWriter(
      QuicConnectionStateBase& conn,
      size_t maxBufs);
  ~SendmmsgInplacePacketBatchWriter() override = default;

  [[nodiscard]] bool empty() const override;

  [[nodiscard]] size_t size() const override;

  void reset() override;
  bool append(
      BufPtr&& /* buf */,
      size_t size,
      const quic::SocketAddress& /*unused*/,
      QuicAsyncUDPSocket* /*unused*/) override;
  ssize_t write(QuicAsyncUDPSocket& sock, const quic::SocketAddress& address)
      override;

 private:
  static constexpr size_t kMaxIovecs = 64;

  QuicConnectionStateBase& conn_;
  // Max number of packets we can accumulate before we need to flush
  size_t maxBufs_{1};
  // size of data in all the buffers
  size_t currSize_{0};
  // Number of packets that have been written to iovec_
  size_t numPacketsBuffered_{0};
  std::array<iovec, kMaxIovecs> iovecs_{};
};

using BatchWriterPtr = std::unique_ptr<BatchWriter, BatchWriterDeleter>;

// Receives the send errors of the messages that a connection adds to a
// SharedWriteBatch.
class SharedWriteBatchClient {
 public:
  virtual ~SharedWriteBatchClient() = default;

  // err is the errno of the failed send. This runs from the event loop, never
  // while a connection is writing into the shared buffer.
  virtual void onSharedWriteError(int err) noexcept = 0;
};

// Sends the GSO batches that the connections sharing one write buffer add
// during an event loop pass, with as few sendmmsg calls as possible. The
// messages go out at the end of the pass, or earlier when the batch is full or
// the buffer runs out of room. A batch that a full socket buffer refuses gets
// one retry from its own buffer on the next flush, so that connections can
// keep using the shared one. folly's sendmmsg carries a GSO segment size per
// message only where FOLLY_HAVE_MSG_ERRQUEUE is defined; elsewhere a message of
// several packets would leave as one datagram.
class SharedWriteBatch : public QuicEventBaseLoopCallback,
                         public std::enable_shared_from_this<SharedWriteBatch> {
 public:
  SharedWriteBatch(
      QuicAsyncUDPSocket& sock,
      BufAccessor& bufAccessor,
      QuicEventBase& evb);
  ~SharedWriteBatch() override = default;

  // Adds [data, data + len) of the shared buffer as one message to peer.
  // gsoSize is the segment size, or 0 when the message is one datagram.
  void add(
      SharedWriteBatchClient* client,
      const quic::SocketAddress& peer,
      const uint8_t* data,
      size_t len,
      int gsoSize);

  // Runs before a connection starts writing packets into the buffer. Bytes
  // after the last message are the remains of a write loop that failed, and
  // are dropped. The pending messages go out if a packet would not fit.
  void startWrite(size_t packetLen);

  // Retries what the last flush could not send, then sends the pending
  // messages. Bytes after the last message belong to a batch that is still
  // being built, and move to the front of the buffer.
  void flush();

  // client's pending messages still go out, but their errors are dropped.
  void forget(SharedWriteBatchClient* client);

  [[nodiscard]] bool empty() const {
    return pending_.empty() && retry_.empty();
  }

  // Messages handed to the socket so far.
  [[nodiscard]] uint64_t messagesSent() const {
    return messagesSent_;
  }

  void runLoopCallback() noexcept override;

  // The batch goes out once it holds this many messages or bytes, or a
  // message of half that many bytes. Each message waits for the ones added
  // after it, so a larger count raises latency, and larger bursts overflow the
  // peers' receive buffers.
  static constexpr size_t kMaxMessages = 8;
  static constexpr size_t kMaxBytes = 64 * 1024;

 private:
  // One entry per message, in the layout writemGSO takes.
  struct Messages {
    [[nodiscard]] bool empty() const {
      return iovecs.empty();
    }

    [[nodiscard]] size_t size() const {
      return iovecs.size();
    }

    void clear() {
      clients.clear();
      peers.clear();
      iovecs.clear();
      options.clear();
    }

    std::vector<SharedWriteBatchClient*> clients;
    std::vector<quic::SocketAddress> peers;
    std::vector<iovec> iovecs;
    std::vector<QuicAsyncUDPSocket::WriteOptions> options;
  };

  // The return value is the first message that a full socket buffer refused,
  // or the message count when every message went out or failed for good.
  size_t sendMessages(Messages& messages);
  void sendRetry();
  void saveRetry(size_t next);
  void queueErrors(const Messages& messages, size_t first, int err);
  void clearPending();

  QuicAsyncUDPSocket& sock_;
  BufAccessor& bufAccessor_;
  QuicEventBase& evb_;
  Messages pending_;
  // The one batch waiting for its retry. Its bytes are a copy.
  Messages retry_;
  std::vector<uint8_t> retryBytes_;
  // Each message is one iovec.
  std::vector<size_t> iovecCounts_;
  size_t pendingBytes_{0};
  uint64_t messagesSent_{0};
  std::vector<std::pair<SharedWriteBatchClient*, int>> errors_;
};
} // namespace quic
