/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/Function.h>
#include <folly/Range.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <vector>

namespace quic::tperf {

// Every object that paced mode writes starts with this header. mvfstr's tperf
// writes and reads the same header, so the fields are in network byte order.
inline constexpr size_t kObjectHeaderBytes = 16;

// --object_size when it is not given.
inline constexpr uint32_t kDefaultObjectSize = 1200;

// Paced mode (--object_rate, --object_size), which client and server are both
// given. An object rate of 0 selects saturate mode.
struct TPerfPacedConfig {
  // Objects per second written to every data stream.
  uint32_t objectRate{0};
  // Bytes per object, header included.
  uint32_t objectSize{kDefaultObjectSize};
};

struct ObjectHeader {
  // Bytes in the whole object, header included.
  uint32_t length{0};
  // Sequence number of the object on its stream.
  uint32_t sequence{0};
  // CLOCK_MONOTONIC on the server host, in nanoseconds.
  uint64_t sendTimeNs{0};

  bool operator==(const ObjectHeader&) const = default;
};

// CLOCK_MONOTONIC in nanoseconds: the clock of an object's send time and of
// the client's read time. mvfstr's tperf reads the same clock, so latency is
// comparable across the two only when both run on one host.
uint64_t monotonicNowNs();

std::array<uint8_t, kObjectHeaderBytes> encodeObjectHeader(
    const ObjectHeader& header);

// Reads a header from the first kObjectHeaderBytes of `bytes`. Returns
// std::nullopt when fewer bytes are given or when the length is smaller than
// the header itself.
std::optional<ObjectHeader> parseObjectHeader(folly::ByteRange bytes);

// Splits the bytes of one stream into objects. The bytes may arrive in any
// chunking.
class ObjectStreamParser {
 public:
  ObjectStreamParser() = default;

  // Every object must be `objectSize` bytes long: a header with another length
  // fails to parse.
  explicit ObjectStreamParser(uint32_t objectSize) : objectSize_(objectSize) {}

  // Consumes the next bytes of the stream and calls `onObject` once for each
  // object whose last byte is in `bytes`, in stream order. Returns false, and
  // ignores the rest of the stream, once a header fails to parse.
  bool consume(
      folly::ByteRange bytes,
      folly::FunctionRef<void(const ObjectHeader&)> onObject);

  // Whether no object is partly consumed.
  [[nodiscard]] bool atObjectBoundary() const;

 private:
  std::array<uint8_t, kObjectHeaderBytes> headerBytes_{};
  size_t headerFilled_{0};
  uint64_t bodyRemaining_{0};
  ObjectHeader current_;
  std::optional<uint32_t> objectSize_;
  bool failed_{false};
};

// Paced mode on the client: reads the objects of one stream. A header whose
// length is not the configured --object_size, a header that does not parse,
// or a stream that ends inside an object is bad: client and server were given
// different flags.
class PacedStreamReader {
 public:
  explicit PacedStreamReader(uint32_t objectSize) : parser_(objectSize) {}

  // Consumes the next bytes of the stream and calls `onObject` for each
  // object whose last byte is in `bytes`. A bad header counts once, as soon
  // as it arrives, and ends the reading of the stream.
  void consume(
      folly::ByteRange bytes,
      folly::FunctionRef<void(const ObjectHeader&)> onObject);

  // The stream ended.
  void finish();

  [[nodiscard]] uint64_t badObjects() const;

 private:
  ObjectStreamParser parser_;
  uint64_t badObjects_{0};
  bool stopped_{false};
};

// The client's count of the data streams of one connection and their bytes.
// A stream counts once it opens, in whatever order its data and FIN arrive
// relative to other streams, and before it carries any data.
class StreamTally {
 public:
  void opened(uint64_t streamId);

  // `bytes` more on a stream; `fin` ends it. Returns the stream's total when
  // it ends.
  std::optional<uint64_t> received(uint64_t streamId, uint64_t bytes, bool fin);

  [[nodiscard]] uint64_t streamsOpened() const;

  [[nodiscard]] uint64_t bytes() const;

  // The smallest and largest totals over every stream that opened, finished
  // or still open; a stream that has carried nothing counts as 0, as in
  // mvfstr's tperf. std::nullopt and 0 without a stream.
  [[nodiscard]] std::optional<uint64_t> streamBytesMin() const;
  [[nodiscard]] uint64_t streamBytesMax() const;

  // The streams still open that carried data, by id, with their bytes.
  [[nodiscard]] const std::map<uint64_t, uint64_t>& openStreams() const;

 private:
  std::map<uint64_t, uint64_t> open_;
  // The streams that opened and have carried nothing yet.
  std::set<uint64_t> unread_;
  uint64_t opened_{0};
  uint64_t bytes_{0};
  std::optional<uint64_t> finishedMin_;
  uint64_t finishedMax_{0};
};

// Round-robin order over the data streams of one connection. Each next()
// returns the first stream after the one it returned last that `writable`
// accepts, so every writable stream gets one write per turn and blocked
// streams are skipped.
class StreamStriper {
 public:
  // Adds a stream at the end of the order.
  void add(uint64_t streamId);

  // Removes a stream. The stream after it keeps the next turn.
  void remove(uint64_t streamId);

  [[nodiscard]] size_t size() const;

  // Returns std::nullopt when no stream is writable.
  std::optional<uint64_t> next(folly::FunctionRef<bool(uint64_t)> writable);

 private:
  std::vector<uint64_t> streams_;
  // Index in streams_ where the next search starts.
  size_t cursor_{0};
};

// Paced mode on the server: writes queued objects in the striper's order, one
// per stream per turn, skipping streams for which `canWrite` is false, until
// no stream can write. `writeOne` writes a stream's oldest queued object.
// Returns the number of objects written.
size_t pumpQueuedObjects(
    StreamStriper& striper,
    folly::FunctionRef<bool(uint64_t)> canWrite,
    folly::FunctionRef<void(uint64_t)> writeOne);

// Paced mode on the server: when tick `tick` starts, on the clock of
// monotonicNowNs(): `tick`/`objectRate` seconds after `epochNs`, rounded down
// to a nanosecond. Every object of a tick carries this as its send time, so
// the latency the client measures includes a tick that ran late.
uint64_t pacedTickStartNs(uint64_t epochNs, uint64_t tick, uint32_t objectRate);

// Paced mode on the server: the objects that a stream took whole while flow
// control allowed only part of them. The transport holds back the rest until
// the peer raises its limits, so such an object is not taken yet and still
// counts as queued for late_ticks, as an object partly written does in
// mvfstr's tperf.
class HeldBackObjects {
 public:
  // An object written to `streamId` whose last byte is byte `streamEnd` of the
  // stream and byte `connEnd` of all the connection's stream data. It takes
  // the place of the stream's earlier object, which ends before it on the
  // stream and on the connection, so the limits that cover it cover that one.
  void add(uint64_t streamId, uint64_t streamEnd, uint64_t connEnd);

  // Forgets the objects that the peer's limits now cover: `connLimit` for the
  // connection, `streamLimit(id)` for a stream, which is std::nullopt once the
  // transport has closed the stream.
  void release(
      uint64_t connLimit,
      folly::FunctionRef<std::optional<uint64_t>(uint64_t)> streamLimit);

  [[nodiscard]] size_t size() const;

  [[nodiscard]] bool empty() const;

 private:
  struct Ends {
    uint64_t streamEnd;
    uint64_t connEnd;
  };

  // The newest held-back object of each stream, by stream id.
  std::map<uint64_t, Ends> objects_;
};

// Paced mode queues an object on a stream that cannot take it yet. A stream
// holds at most this many queued objects.
inline constexpr size_t kMaxQueuedObjects = 64;

// The objects queued on one stream, oldest first, kept as their send times.
class ObjectQueue {
 public:
  // Queues an object. When kMaxQueuedObjects are already queued, first drops
  // the oldest one and returns true.
  bool push(uint64_t sendTimeNs);

  // Removes the oldest object and returns its send time. The queue must not
  // be empty.
  uint64_t pop();

  [[nodiscard]] size_t size() const;

  [[nodiscard]] bool empty() const;

 private:
  std::array<uint64_t, kMaxQueuedObjects> sendTimesNs_{};
  size_t head_{0};
  size_t size_{0};
};

struct LatencyPercentiles {
  uint64_t p50Us{0};
  uint64_t p90Us{0};
  uint64_t p99Us{0};
  uint64_t p999Us{0};
  uint64_t maxUs{0};

  bool operator==(const LatencyPercentiles&) const = default;
};

// Nearest-rank percentiles: the p-th percentile is the smallest sample that
// has at least p of the samples at or below it. Every field is zero when there
// are no samples.
LatencyPercentiles computeLatencyPercentiles(std::vector<uint64_t> samplesUs);

} // namespace quic::tperf
