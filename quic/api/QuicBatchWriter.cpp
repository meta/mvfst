/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/api/QuicBatchWriter.h>
#include <quic/common/MvfstLogging.h>

#include <cerrno>
#include <cstring>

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
  pending_.clients.push_back(client);
  pending_.peers.push_back(peer);
  pending_.iovecs.push_back(iovec{const_cast<uint8_t*>(data), len});
  pending_.options.emplace_back(gsoSize, false /* zerocopyVal */);
  pendingBytes_ += len;
  // A large GSO batch already spreads its send over many packets, and gains
  // nothing from waiting.
  if (pending_.size() >= kMaxMessages || pendingBytes_ >= kMaxBytes ||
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
  const auto* pendingEnd = pending_.empty()
      ? bufAccessor_.data()
      : static_cast<const uint8_t*>(pending_.iovecs.back().iov_base) +
          pending_.iovecs.back().iov_len;
  bufAccessor_.trimEnd(bufAccessor_.tail() - pendingEnd);
  if (bufAccessor_.tailroom() < packetLen) {
    flush();
  }
}

size_t SharedWriteBatch::sendMessages(Messages& messages) {
  const size_t count = messages.size();
  size_t next = 0;
  if (iovecCounts_.size() < count) {
    iovecCounts_.resize(count, 1);
  }
  // A lone message, such as a full GSO batch, costs less with sendmsg.
  if (count == 1) {
    if (sock_.writeGSO(
            messages.peers[0], messages.iovecs.data(), 1, messages.options[0]) <
        0) {
      const int err = errno;
      if (err == EAGAIN || err == EWOULDBLOCK) {
        return 0;
      }
      if (messages.clients[0]) {
        errors_.emplace_back(messages.clients[0], err);
      }
    }
    return 1;
  }
  while (next < count) {
    const int sent = sock_.writemGSO(
        AddressRange(messages.peers.data() + next, count - next),
        messages.iovecs.data() + next,
        iovecCounts_.data() + next,
        count - next,
        messages.options.data() + next);
    if (sent > 0) {
      next += sent;
      continue;
    }
    const int err = errno;
    if (err == EAGAIN || err == EWOULDBLOCK) {
      return next;
    }
    // sendmmsg fails only when its first message does. The message counts as
    // sent, as it would after a failed sendmsg, and the rest still go out.
    if (messages.clients[next]) {
      errors_.emplace_back(messages.clients[next], err);
    }
    ++next;
  }
  return next;
}

void SharedWriteBatch::sendRetry() {
  if (retry_.empty()) {
    return;
  }
  const size_t next = sendMessages(retry_);
  if (next < retry_.size()) {
    queueErrors(retry_, next, EAGAIN);
  }
  retry_.clear();
  retryBytes_.clear();
}

void SharedWriteBatch::saveRetry(size_t next) {
  MVDCHECK(retry_.empty());
  size_t bytes = 0;
  for (size_t i = next; i < pending_.size(); ++i) {
    bytes += pending_.iovecs[i].iov_len;
  }
  retryBytes_.resize(bytes);
  size_t offset = 0;
  for (size_t i = next; i < pending_.size(); ++i) {
    const auto& vec = pending_.iovecs[i];
    std::memcpy(retryBytes_.data() + offset, vec.iov_base, vec.iov_len);
    retry_.clients.push_back(pending_.clients[i]);
    retry_.peers.push_back(pending_.peers[i]);
    retry_.iovecs.push_back(iovec{retryBytes_.data() + offset, vec.iov_len});
    retry_.options.push_back(pending_.options[i]);
    offset += vec.iov_len;
  }
}

void SharedWriteBatch::queueErrors(
    const Messages& messages,
    size_t first,
    int err) {
  for (size_t i = first; i < messages.size(); ++i) {
    if (messages.clients[i]) {
      errors_.emplace_back(messages.clients[i], err);
    }
  }
}

void SharedWriteBatch::clearPending() {
  auto& buf = bufAccessor_.buf();
  const auto* lastEnd =
      static_cast<const uint8_t*>(pending_.iovecs.back().iov_base) +
      pending_.iovecs.back().iov_len;
  MVCHECK(lastEnd >= buf->data() && lastEnd <= buf->tail());
  if (lastEnd == buf->tail()) {
    buf->clear();
  } else {
    const auto consumed = lastEnd - buf->data();
    buf->trimStart(consumed);
    buf->retreat(consumed);
  }
  pending_.clear();
  pendingBytes_ = 0;
}

void SharedWriteBatch::flush() {
  sendRetry();
  if (pending_.empty()) {
    return;
  }
  messagesSent_ += pending_.size();
  const size_t next = sendMessages(pending_);
  if (next < pending_.size()) {
    saveRetry(next);
  }
  clearPending();
}

void SharedWriteBatch::forget(SharedWriteBatchClient* client) {
  for (auto* messages : {&pending_, &retry_}) {
    for (auto& messageClient : messages->clients) {
      if (messageClient == client) {
        messageClient = nullptr;
      }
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
  if (!retry_.empty()) {
    // Nothing else would schedule the retry when the worker goes quiet. The
    // next iteration is its next chance to write. Scheduling before the error
    // callbacks matters, because they can shut the worker down.
    evb_.runInLoop(this);
  }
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
