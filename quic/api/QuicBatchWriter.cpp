/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/api/QuicBatchWriter.h>
#include <quic/common/MvfstLogging.h>

#include <cerrno>

namespace quic {
// BatchWriter
bool BatchWriter::needsFlush(size_t /*unused*/) {
  return false;
}

// SinglePacketInplaceBatchWriter
void SinglePacketInplaceBatchWriter::reset() {
  conn_.bufAccessor->clear();
}

bool SinglePacketInplaceBatchWriter::append(
    BufPtr&& /* buf */,
    size_t /*unused*/,
    const quic::SocketAddress& /*unused*/,
    QuicAsyncUDPSocket* /*unused*/) {
  // Always flush. This should trigger a write afterwards.
  return true;
}

ssize_t SinglePacketInplaceBatchWriter::write(
    QuicAsyncUDPSocket& sock,
    const quic::SocketAddress& address) {
  auto& buf = conn_.bufAccessor->buf();
  MVCHECK(!conn_.bufAccessor->isChained());

  iovec vec[kNumIovecBufferChains];
  size_t iovec_len = fillIovec(buf, vec);
  return sock.write(address, vec, iovec_len);
}

bool SinglePacketInplaceBatchWriter::empty() const {
  return conn_.bufAccessor->length() == 0;
}

SendmmsgInplacePacketBatchWriter::SendmmsgInplacePacketBatchWriter(
    QuicConnectionStateBase& conn,
    size_t maxBufs)
    : conn_(conn), maxBufs_(maxBufs) {
  MVCHECK_LE(maxBufs, kMaxIovecs, "maxBufs must be at most " << kMaxIovecs);
}

bool SendmmsgInplacePacketBatchWriter::empty() const {
  return currSize_ == 0;
}

size_t SendmmsgInplacePacketBatchWriter::size() const {
  return currSize_;
}

void SendmmsgInplacePacketBatchWriter::reset() {
  if (numPacketsBuffered_) {
    conn_.bufAccessor->clear();
  }
  currSize_ = 0;
  numPacketsBuffered_ = 0;
}

bool SendmmsgInplacePacketBatchWriter::append(
    BufPtr&& /* buf */,
    size_t size,
    const quic::SocketAddress& /*unused*/,
    QuicAsyncUDPSocket* /*unused*/) {
  MVCHECK_LT(numPacketsBuffered_, maxBufs_);

  auto& buf = conn_.bufAccessor->buf();
  MVCHECK(!buf->isChained() && buf->length() >= size);
  iovecs_[numPacketsBuffered_].iov_base = (void*)(buf->tail() - size);
  iovecs_[numPacketsBuffered_].iov_len = size;

  ++numPacketsBuffered_;
  currSize_ += size;

  // reached max buffers
  if (numPacketsBuffered_ == maxBufs_) [[unlikely]] {
    return true;
  }

  // does not need to be flushed yet
  return false;
}

ssize_t SendmmsgInplacePacketBatchWriter::write(
    QuicAsyncUDPSocket& sock,
    const quic::SocketAddress& address) {
  MVCHECK_GT(numPacketsBuffered_, 0);

  if (numPacketsBuffered_ == 1) {
    return sock.write(address, &iovecs_[0], 1);
  }

  int ret = 0;
  std::array<size_t, kMaxIovecs> messageSizes{};

  for (size_t i = 0; i < numPacketsBuffered_; i++) {
    messageSizes[i] = 1;
  }

  ret = sock.writem(
      AddressRange(&address, 1),
      &iovecs_[0],
      &messageSizes[0],
      numPacketsBuffered_);
  if (ret <= 0) {
    return ret;
  }

  if (static_cast<size_t>(ret) == numPacketsBuffered_) {
    return currSize_;
  }

  // this is a partial write - we just need to
  // return a different number than currSize_
  return 0;
}

SharedWriteBatch::SharedWriteBatch(
    QuicAsyncUDPSocket& sock,
    BufAccessor& bufAccessor,
    QuicEventBase& evb)
    : sock_(sock), bufAccessor_(bufAccessor), evb_(evb) {}

void SharedWriteBatch::add(
    SharedWriteBatchClient* client,
    const quic::SocketAddress& peer,
    const uint8_t* data,
    size_t len,
    int gsoSize) {
  clients_.push_back(client);
  peers_.push_back(peer);
  iovecs_.push_back(iovec{const_cast<uint8_t*>(data), len});
  options_.emplace_back(gsoSize, false /* zerocopyVal */);
  pendingBytes_ += len;
  // A large GSO batch already spreads its send over many packets, and gains
  // nothing from waiting.
  if (iovecs_.size() >= kMaxMessages || pendingBytes_ >= kMaxBytes ||
      len >= kMaxBytes / 2) {
    flush();
  }
  // The loop callback also delivers the errors of earlier sends.
  if (!isLoopCallbackScheduled()) {
    // Runs after the loop callbacks already queued for this pass, which
    // include the write loopers of the other connections.
    evb_.runInLoop(this, true /* thisIteration */);
  }
}

void SharedWriteBatch::startWrite(size_t packetLen) {
  const auto* pendingEnd = iovecs_.empty()
      ? bufAccessor_.data()
      : static_cast<const uint8_t*>(iovecs_.back().iov_base) +
          iovecs_.back().iov_len;
  bufAccessor_.trimEnd(bufAccessor_.tail() - pendingEnd);
  if (bufAccessor_.tailroom() < packetLen) {
    flush();
  }
}

void SharedWriteBatch::flush() {
  const size_t count = iovecs_.size();
  if (count == 0) {
    return;
  }
  messagesSent_ += count;
  if (iovecCounts_.size() < count) {
    iovecCounts_.resize(count, 1);
  }
  size_t next = 0;
  // A lone message, such as a full GSO batch, costs less with sendmsg.
  if (count == 1) {
    if (sock_.writeGSO(peers_[0], iovecs_.data(), 1, options_[0]) < 0 &&
        clients_[0]) {
      errors_.emplace_back(clients_[0], errno);
    }
    next = 1;
  }
  while (next < count) {
    const int sent = sock_.writemGSO(
        AddressRange(peers_.data() + next, count - next),
        iovecs_.data() + next,
        iovecCounts_.data() + next,
        count - next,
        options_.data() + next);
    if (sent > 0) {
      next += sent;
      continue;
    }
    // sendmmsg fails only when its first message does. The message counts as
    // sent, as it would after a failed sendmsg, and the rest still go out.
    if (clients_[next]) {
      errors_.emplace_back(clients_[next], errno);
    }
    ++next;
  }

  auto& buf = bufAccessor_.buf();
  const auto* lastEnd = static_cast<const uint8_t*>(iovecs_.back().iov_base) +
      iovecs_.back().iov_len;
  MVCHECK(lastEnd >= buf->data() && lastEnd <= buf->tail());
  if (lastEnd == buf->tail()) {
    buf->clear();
  } else {
    const auto consumed = lastEnd - buf->data();
    buf->trimStart(consumed);
    buf->retreat(consumed);
  }
  clients_.clear();
  peers_.clear();
  iovecs_.clear();
  options_.clear();
  pendingBytes_ = 0;
}

void SharedWriteBatch::forget(SharedWriteBatchClient* client) {
  for (auto& messageClient : clients_) {
    if (messageClient == client) {
      messageClient = nullptr;
    }
  }
  for (auto& error : errors_) {
    if (error.first == client) {
      error.first = nullptr;
    }
  }
}

void SharedWriteBatch::runLoopCallback() noexcept {
  // A client's error callback can shut the server down, which drops the
  // worker's reference to this batch.
  const auto self = weak_from_this().lock();
  flush();
  // No connection is writing now, so anything left in the buffer is the
  // remains of a write loop that failed.
  bufAccessor_.clear();
  // A client that closes here sends the batch, which can add errors, and can
  // forget clients, so each step reads the list again.
  for (size_t i = 0; i < errors_.size(); ++i) {
    if (auto* client = errors_[i].first) {
      client->onSharedWriteError(errors_[i].second);
    }
  }
  errors_.clear();
}

} // namespace quic
