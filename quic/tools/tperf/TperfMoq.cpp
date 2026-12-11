/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/tools/tperf/TperfMoq.h>

#include <algorithm>
#include <chrono>
#include <ctime>

namespace quic::tperf {

namespace {

void putBigEndian(uint8_t* out, uint64_t value, size_t bytes) {
  for (size_t i = 0; i < bytes; ++i) {
    out[i] = static_cast<uint8_t>(value >> (8 * (bytes - 1 - i)));
  }
}

uint64_t getBigEndian(const uint8_t* in, size_t bytes) {
  uint64_t value = 0;
  for (size_t i = 0; i < bytes; ++i) {
    value = (value << 8) | in[i];
  }
  return value;
}

} // namespace

uint64_t monotonicNowNs() {
#ifdef __linux__
  timespec now{};
  clock_gettime(CLOCK_MONOTONIC, &now);
  return static_cast<uint64_t>(now.tv_sec) * 1'000'000'000 +
      static_cast<uint64_t>(now.tv_nsec);
#else
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
#endif
}

std::array<uint8_t, kObjectHeaderBytes> encodeObjectHeader(
    const ObjectHeader& header) {
  std::array<uint8_t, kObjectHeaderBytes> out{};
  putBigEndian(out.data(), header.length, 4);
  putBigEndian(out.data() + 4, header.sequence, 4);
  putBigEndian(out.data() + 8, header.sendTimeNs, 8);
  return out;
}

std::optional<ObjectHeader> parseObjectHeader(folly::ByteRange bytes) {
  if (bytes.size() < kObjectHeaderBytes) {
    return std::nullopt;
  }
  ObjectHeader header{
      .length = static_cast<uint32_t>(getBigEndian(bytes.data(), 4)),
      .sequence = static_cast<uint32_t>(getBigEndian(bytes.data() + 4, 4)),
      .sendTimeNs = getBigEndian(bytes.data() + 8, 8)};
  if (header.length < kObjectHeaderBytes) {
    return std::nullopt;
  }
  return header;
}

bool ObjectStreamParser::consume(
    folly::ByteRange bytes,
    folly::FunctionRef<void(const ObjectHeader&)> onObject) {
  if (failed_) {
    return false;
  }
  while (!bytes.empty()) {
    if (headerFilled_ < kObjectHeaderBytes) {
      const size_t take =
          std::min(kObjectHeaderBytes - headerFilled_, bytes.size());
      std::copy_n(bytes.data(), take, headerBytes_.data() + headerFilled_);
      headerFilled_ += take;
      bytes.advance(take);
      if (headerFilled_ < kObjectHeaderBytes) {
        break;
      }
      const auto header = parseObjectHeader(
          folly::ByteRange(headerBytes_.data(), headerBytes_.size()));
      if (!header || (objectSize_ && header->length != *objectSize_)) {
        failed_ = true;
        return false;
      }
      current_ = *header;
      bodyRemaining_ = header->length - kObjectHeaderBytes;
    } else {
      const auto take = std::min<uint64_t>(bodyRemaining_, bytes.size());
      bytes.advance(take);
      bodyRemaining_ -= take;
    }
    if (bodyRemaining_ == 0) {
      headerFilled_ = 0;
      onObject(current_);
    }
  }
  return true;
}

bool ObjectStreamParser::atObjectBoundary() const {
  return headerFilled_ == 0;
}

void PacedStreamReader::consume(
    folly::ByteRange bytes,
    folly::FunctionRef<void(const ObjectHeader&)> onObject) {
  if (stopped_) {
    return;
  }
  if (!parser_.consume(bytes, onObject)) {
    ++badObjects_;
    stopped_ = true;
  }
}

void PacedStreamReader::finish() {
  if (!stopped_ && !parser_.atObjectBoundary()) {
    ++badObjects_;
  }
  stopped_ = true;
}

uint64_t PacedStreamReader::badObjects() const {
  return badObjects_;
}

void StreamTally::opened(uint64_t streamId) {
  ++opened_;
  unread_.insert(streamId);
}

std::optional<uint64_t>
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
StreamTally::received(uint64_t streamId, uint64_t bytes, bool fin) {
  bytes_ += bytes;
  unread_.erase(streamId);
  const auto it = open_.try_emplace(streamId, 0).first;
  it->second += bytes;
  if (!fin) {
    return std::nullopt;
  }
  const uint64_t total = it->second;
  open_.erase(it);
  finishedMin_ = std::min(finishedMin_.value_or(total), total);
  finishedMax_ = std::max(finishedMax_, total);
  return total;
}

uint64_t StreamTally::streamsOpened() const {
  return opened_;
}

uint64_t StreamTally::bytes() const {
  return bytes_;
}

std::optional<uint64_t> StreamTally::streamBytesMin() const {
  if (!unread_.empty()) {
    return 0;
  }
  std::optional<uint64_t> min = finishedMin_;
  for (const auto& [id, total] : open_) {
    min = std::min(min.value_or(total), total);
  }
  return min;
}

uint64_t StreamTally::streamBytesMax() const {
  uint64_t max = finishedMax_;
  for (const auto& [id, total] : open_) {
    max = std::max(max, total);
  }
  return max;
}

const std::map<uint64_t, uint64_t>& StreamTally::openStreams() const {
  return open_;
}

size_t pumpQueuedObjects(
    StreamStriper& striper,
    folly::FunctionRef<bool(uint64_t)> canWrite,
    folly::FunctionRef<void(uint64_t)> writeOne) {
  size_t written = 0;
  while (const auto id = striper.next(canWrite)) {
    writeOne(*id);
    ++written;
  }
  return written;
}

uint64_t
pacedTickStartNs(uint64_t epochNs, uint64_t tick, uint32_t objectRate) {
  constexpr uint64_t kNanosPerSecond = 1'000'000'000;
  return epochNs + tick / objectRate * kNanosPerSecond +
      tick % objectRate * kNanosPerSecond / objectRate;
}

void HeldBackObjects::add(
    uint64_t streamId,
    uint64_t streamEnd,
    uint64_t connEnd) {
  objects_.insert_or_assign(
      streamId, Ends{.streamEnd = streamEnd, .connEnd = connEnd});
}

void HeldBackObjects::release(
    uint64_t connLimit,
    folly::FunctionRef<std::optional<uint64_t>(uint64_t)> streamLimit) {
  std::erase_if(objects_, [&](const auto& entry) {
    const auto& [streamId, ends] = entry;
    const auto limit = streamLimit(streamId);
    return !limit || (ends.streamEnd <= *limit && ends.connEnd <= connLimit);
  });
}

size_t HeldBackObjects::size() const {
  return objects_.size();
}

bool HeldBackObjects::empty() const {
  return objects_.empty();
}

void StreamStriper::add(uint64_t streamId) {
  streams_.push_back(streamId);
}

void StreamStriper::remove(uint64_t streamId) {
  const auto it = std::ranges::find(streams_, streamId);
  if (it == streams_.end()) {
    return;
  }
  const auto position = static_cast<size_t>(it - streams_.begin());
  streams_.erase(it);
  if (position < cursor_) {
    --cursor_;
  }
  if (cursor_ >= streams_.size()) {
    cursor_ = 0;
  }
}

size_t StreamStriper::size() const {
  return streams_.size();
}

std::optional<uint64_t> StreamStriper::next(
    folly::FunctionRef<bool(uint64_t)> writable) {
  const size_t count = streams_.size();
  for (size_t turn = 0; turn < count; ++turn) {
    size_t index = cursor_ + turn;
    if (index >= count) {
      index -= count;
    }
    if (writable(streams_[index])) {
      cursor_ = index + 1 == count ? 0 : index + 1;
      return streams_[index];
    }
  }
  return std::nullopt;
}

bool ObjectQueue::push(uint64_t sendTimeNs) {
  const bool dropOldest = size_ == kMaxQueuedObjects;
  if (dropOldest) {
    pop();
  }
  sendTimesNs_[(head_ + size_) % kMaxQueuedObjects] = sendTimeNs;
  ++size_;
  return dropOldest;
}

uint64_t ObjectQueue::pop() {
  const uint64_t sendTimeNs = sendTimesNs_[head_];
  head_ = (head_ + 1) % kMaxQueuedObjects;
  --size_;
  return sendTimeNs;
}

size_t ObjectQueue::size() const {
  return size_;
}

bool ObjectQueue::empty() const {
  return size_ == 0;
}

LatencyPercentiles computeLatencyPercentiles(std::vector<uint64_t> samplesUs) {
  if (samplesUs.empty()) {
    return {};
  }
  std::ranges::sort(samplesUs);
  const uint64_t count = samplesUs.size();
  auto atPermille = [&](uint64_t permille) {
    const uint64_t rank =
        std::max<uint64_t>((permille * count + 999) / 1000, 1);
    return samplesUs[rank - 1];
  };
  return LatencyPercentiles{
      .p50Us = atPermille(500),
      .p90Us = atPermille(900),
      .p99Us = atPermille(990),
      .p999Us = atPermille(999),
      .maxUs = samplesUs.back()};
}

} // namespace quic::tperf
