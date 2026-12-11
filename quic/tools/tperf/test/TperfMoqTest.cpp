/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/tools/tperf/TperfMoq.h>

#include <folly/portability/GTest.h>

#include <algorithm>
#include <deque>
#include <limits>
#include <map>
#include <optional>
#include <ostream>
#include <random>
#include <utility>

namespace quic::tperf {

inline void PrintTo(const ObjectHeader& header, std::ostream* os) {
  *os << "{length=" << header.length << " sequence=" << header.sequence
      << " sendTimeNs=" << header.sendTimeNs << "}";
}

inline void PrintTo(const LatencyPercentiles& p, std::ostream* os) {
  *os << "{p50=" << p.p50Us << " p90=" << p.p90Us << " p99=" << p.p99Us
      << " p999=" << p.p999Us << " max=" << p.maxUs << "}";
}

} // namespace quic::tperf

namespace quic::tperf::test {

namespace {

// An object as it appears on a stream: the header, then a body of `fill`
// bytes.
std::vector<uint8_t> makeObject(const ObjectHeader& header, uint8_t fill) {
  std::vector<uint8_t> bytes(header.length, fill);
  const auto encoded = encodeObjectHeader(header);
  std::ranges::copy(encoded, bytes.begin());
  return bytes;
}

std::vector<uint8_t> concat(const std::vector<std::vector<uint8_t>>& parts) {
  std::vector<uint8_t> all;
  for (const auto& part : parts) {
    all.insert(all.end(), part.begin(), part.end());
  }
  return all;
}

// Feeds `stream` to a fresh parser in chunks of the given sizes, the last
// size repeating until the stream is used up.
std::vector<ObjectHeader> parseInChunks(
    const std::vector<uint8_t>& stream,
    const std::vector<size_t>& chunkSizes) {
  ObjectStreamParser parser;
  std::vector<ObjectHeader> parsed;
  size_t offset = 0;
  size_t chunk = 0;
  while (offset < stream.size()) {
    const size_t size = std::min(
        chunkSizes[std::min(chunk, chunkSizes.size() - 1)],
        stream.size() - offset);
    EXPECT_TRUE(parser.consume(
        folly::ByteRange(stream.data() + offset, size),
        [&](const ObjectHeader& header) { parsed.push_back(header); }));
    offset += size;
    ++chunk;
  }
  return parsed;
}

} // namespace

TEST(TperfObjectHeaderTest, EncodeParseRoundTrip) {
  const std::vector<ObjectHeader> headers{
      {.length = 16, .sequence = 0, .sendTimeNs = 0},
      {.length = 1200, .sequence = 1, .sendTimeNs = 123456789012345},
      {.length = std::numeric_limits<uint32_t>::max(),
       .sequence = std::numeric_limits<uint32_t>::max(),
       .sendTimeNs = std::numeric_limits<uint64_t>::max()},
  };
  for (const auto& header : headers) {
    const auto encoded = encodeObjectHeader(header);
    const auto parsed =
        parseObjectHeader(folly::ByteRange(encoded.data(), encoded.size()));
    ASSERT_TRUE(parsed.has_value()) << "length=" << header.length;
    EXPECT_EQ(*parsed, header) << "length=" << header.length;
  }
}

// mvfst's and mvfstr's tperfs read each other's objects, so the layout is
// fixed: length, sequence, send time, each in network byte order.
TEST(TperfObjectHeaderTest, LayoutIsNetworkByteOrder) {
  const ObjectHeader header{
      .length = 0x01020304,
      .sequence = 0x05060708,
      .sendTimeNs = 0x090a0b0c0d0e0f10};
  const std::array<uint8_t, kObjectHeaderBytes> expected{
      0x01,
      0x02,
      0x03,
      0x04,
      0x05,
      0x06,
      0x07,
      0x08,
      0x09,
      0x0a,
      0x0b,
      0x0c,
      0x0d,
      0x0e,
      0x0f,
      0x10};
  EXPECT_EQ(encodeObjectHeader(header), expected);
  const auto parsed =
      parseObjectHeader(folly::ByteRange(expected.data(), expected.size()));
  ASSERT_TRUE(parsed.has_value());
  EXPECT_EQ(*parsed, header);
}

TEST(TperfObjectHeaderTest, ParseRejectsShortInputAndShortLength) {
  const auto valid =
      encodeObjectHeader({.length = 1200, .sequence = 7, .sendTimeNs = 99});
  EXPECT_FALSE(parseObjectHeader(folly::ByteRange(valid.data(), 15)));
  EXPECT_FALSE(parseObjectHeader(folly::ByteRange()));

  for (const uint32_t length : {0u, 1u, 15u}) {
    const auto encoded =
        encodeObjectHeader({.length = length, .sequence = 0, .sendTimeNs = 1});
    EXPECT_FALSE(
        parseObjectHeader(folly::ByteRange(encoded.data(), encoded.size())))
        << "length=" << length;
  }

  // Bytes after the header belong to the body and do not change the header.
  std::vector<uint8_t> longer(valid.begin(), valid.end());
  longer.resize(64, 0xff);
  const auto parsed =
      parseObjectHeader(folly::ByteRange(longer.data(), longer.size()));
  ASSERT_TRUE(parsed.has_value());
  EXPECT_EQ(parsed->length, 1200u);
  EXPECT_EQ(parsed->sequence, 7u);
  EXPECT_EQ(parsed->sendTimeNs, 99u);
}

// The client takes an object's latency when it reads the object's last byte,
// so objects have to come out whole and in order, whatever the read sizes.
TEST(TperfObjectStreamParserTest, SplitsObjectsAcrossAnyChunking) {
  const std::vector<ObjectHeader> headers{
      {.length = 16, .sequence = 0, .sendTimeNs = 1000},
      {.length = 40, .sequence = 1, .sendTimeNs = 2000},
      {.length = 1200, .sequence = 2, .sendTimeNs = 3000},
      {.length = 17, .sequence = 3, .sendTimeNs = 4000},
  };
  std::vector<std::vector<uint8_t>> objects;
  objects.reserve(headers.size());
  for (const auto& header : headers) {
    objects.push_back(makeObject(header, 0x00));
  }
  const auto stream = concat(objects);

  const std::vector<std::vector<size_t>> chunkings{
      {stream.size()},
      {1},
      {7},
      {16},
      {5, 11, 3, 1000},
      {15, 2, 1},
  };
  for (const auto& chunking : chunkings) {
    EXPECT_EQ(parseInChunks(stream, chunking), headers)
        << "first chunk size " << chunking.front();
  }
}

TEST(TperfObjectStreamParserTest, ReportsAnObjectOnItsLastByte) {
  const ObjectHeader first{.length = 100, .sequence = 0, .sendTimeNs = 5};
  const ObjectHeader second{.length = 50, .sequence = 1, .sendTimeNs = 6};
  const auto stream =
      concat({makeObject(first, 0x01), makeObject(second, 0x02)});

  ObjectStreamParser parser;
  std::vector<ObjectHeader> parsed;
  auto feed = [&](size_t from, size_t to) {
    return parser.consume(
        folly::ByteRange(stream.data() + from, to - from),
        [&](const ObjectHeader& header) { parsed.push_back(header); });
  };

  ASSERT_TRUE(feed(0, 99));
  EXPECT_TRUE(parsed.empty());
  ASSERT_TRUE(feed(99, 100));
  ASSERT_EQ(parsed.size(), 1u);
  EXPECT_EQ(parsed[0], first);
  ASSERT_TRUE(feed(100, 149));
  EXPECT_EQ(parsed.size(), 1u);
  ASSERT_TRUE(feed(149, 150));
  ASSERT_EQ(parsed.size(), 2u);
  EXPECT_EQ(parsed[1], second);
}

TEST(TperfObjectStreamParserTest, StopsAtAMalformedHeader) {
  const auto good =
      makeObject({.length = 20, .sequence = 0, .sendTimeNs = 1}, 0x00);
  std::vector<uint8_t> bad(kObjectHeaderBytes, 0x00);
  const auto badHeader =
      encodeObjectHeader({.length = 8, .sequence = 1, .sendTimeNs = 2});
  std::ranges::copy(badHeader, bad.begin());
  const auto stream = concat({good, bad, good});

  ObjectStreamParser parser;
  size_t objects = 0;
  auto count = [&](const ObjectHeader&) { ++objects; };
  EXPECT_FALSE(
      parser.consume(folly::ByteRange(stream.data(), stream.size()), count));
  EXPECT_EQ(objects, 1u);
  EXPECT_FALSE(
      parser.consume(folly::ByteRange(good.data(), good.size()), count));
  EXPECT_EQ(objects, 1u);
}

// The client's --object_size is the server's, so every object has that length
// and every stream ends on an object boundary.
TEST(TperfPacedStreamReaderTest, ReadsObjectsOfTheConfiguredSize) {
  const auto stream = concat(
      {makeObject({.length = 1200, .sequence = 0, .sendTimeNs = 1}, 0x00),
       makeObject({.length = 1200, .sequence = 1, .sendTimeNs = 2}, 0x00)});
  PacedStreamReader reader(1200);
  std::vector<ObjectHeader> read;
  auto onObject = [&](const ObjectHeader& header) { read.push_back(header); };
  reader.consume(folly::ByteRange(stream.data(), 1000), onObject);
  reader.consume(
      folly::ByteRange(stream.data() + 1000, stream.size() - 1000), onObject);
  reader.finish();
  EXPECT_EQ(read.size(), 2u);
  EXPECT_EQ(reader.badObjects(), 0u);
}

// Flags that differ between client and server show up as bad objects instead
// of as latency samples. The first object of another size counts once and
// ends the reading of the stream, as a malformed header does.
TEST(TperfPacedStreamReaderTest, CountsAnObjectOfAnotherSizeOnceAndStops) {
  const auto stream = concat(
      {makeObject({.length = 1200, .sequence = 0, .sendTimeNs = 1}, 0x00),
       makeObject({.length = 1000, .sequence = 1, .sendTimeNs = 2}, 0x00),
       makeObject({.length = 1200, .sequence = 2, .sendTimeNs = 3}, 0x00),
       makeObject({.length = 1000, .sequence = 3, .sendTimeNs = 4}, 0x00)});
  PacedStreamReader reader(1200);
  std::vector<uint32_t> sequences;
  reader.consume(
      folly::ByteRange(stream.data(), stream.size()),
      [&](const ObjectHeader& header) {
        sequences.push_back(header.sequence);
      });
  reader.finish();
  EXPECT_EQ(sequences, (std::vector<uint32_t>{0}));
  EXPECT_EQ(reader.badObjects(), 1u);
}

// The header gives the length away, so an object of another size counts when
// its header arrives, even if the stream ends before the rest of it.
TEST(TperfPacedStreamReaderTest, CountsAnObjectOfAnotherSizeAtItsHeader) {
  const auto object =
      makeObject({.length = 1000, .sequence = 0, .sendTimeNs = 1}, 0x00);
  PacedStreamReader reader(1200);
  size_t objects = 0;
  reader.consume(
      folly::ByteRange(object.data(), kObjectHeaderBytes),
      [&](const ObjectHeader&) { ++objects; });
  EXPECT_EQ(reader.badObjects(), 1u);
  reader.finish();
  EXPECT_EQ(objects, 0u);
  EXPECT_EQ(reader.badObjects(), 1u);
}

TEST(TperfPacedStreamReaderTest, CountsAStreamThatEndsInsideAnObjectAsBad) {
  const auto object =
      makeObject({.length = 100, .sequence = 0, .sendTimeNs = 1}, 0x00);
  auto noObject = [](const ObjectHeader&) {};
  for (const size_t cut : {size_t{8}, size_t{16}, size_t{99}}) {
    PacedStreamReader reader(100);
    reader.consume(folly::ByteRange(object.data(), object.size()), noObject);
    reader.consume(folly::ByteRange(object.data(), cut), noObject);
    EXPECT_EQ(reader.badObjects(), 0u) << "cut " << cut;
    reader.finish();
    EXPECT_EQ(reader.badObjects(), 1u) << "cut " << cut;
  }
}

// A header shorter than itself cannot be framed past, so it counts once and
// the rest of the stream is not read.
TEST(TperfPacedStreamReaderTest, CountsAMalformedHeaderOnceAndStops) {
  const auto good =
      makeObject({.length = 20, .sequence = 0, .sendTimeNs = 1}, 0x00);
  const auto badHeader =
      encodeObjectHeader({.length = 8, .sequence = 1, .sendTimeNs = 2});
  const std::vector<uint8_t> bad(badHeader.begin(), badHeader.end());
  const auto stream = concat({good, bad, good});
  PacedStreamReader reader(20);
  size_t objects = 0;
  auto count = [&](const ObjectHeader&) { ++objects; };
  reader.consume(folly::ByteRange(stream.data(), stream.size()), count);
  reader.consume(folly::ByteRange(good.data(), good.size()), count);
  reader.finish();
  EXPECT_EQ(objects, 1u);
  EXPECT_EQ(reader.badObjects(), 1u);
}

// With --bytes_per_stream the replacement's data can arrive before its
// predecessor's FIN.
TEST(TperfStreamTallyTest, CountsAReplacementWhoseDataArrivesBeforeTheFin) {
  StreamTally tally;
  tally.opened(3);
  EXPECT_EQ(tally.received(3, 5000, false), std::nullopt);
  tally.opened(7);
  EXPECT_EQ(tally.received(7, 1200, false), std::nullopt);
  EXPECT_EQ(tally.received(3, 1000, true), 6000u);
  EXPECT_EQ(tally.streamsOpened(), 2u);
  EXPECT_EQ(tally.bytes(), 7200u);
  EXPECT_EQ(tally.streamBytesMin(), 1200u);
  EXPECT_EQ(tally.streamBytesMax(), 6000u);
  EXPECT_EQ(tally.openStreams(), (std::map<uint64_t, uint64_t>{{7, 1200}}));
}

TEST(TperfStreamTallyTest, CountsAStreamThatEndsBeforeItsSiblingsOpen) {
  StreamTally tally;
  tally.opened(3);
  EXPECT_EQ(tally.received(3, 6000, true), 6000u);
  tally.opened(7);
  tally.opened(11);
  EXPECT_EQ(tally.received(7, 10, false), std::nullopt);
  EXPECT_EQ(tally.streamsOpened(), 3u);
  EXPECT_EQ(tally.bytes(), 6010u);
  // Stream 11 has carried nothing yet.
  EXPECT_EQ(tally.streamBytesMin(), 0u);
  EXPECT_EQ(tally.streamBytesMax(), 6000u);
  EXPECT_EQ(tally.openStreams(), (std::map<uint64_t, uint64_t>{{7, 10}}));

  StreamTally empty;
  EXPECT_EQ(empty.streamBytesMin(), std::nullopt);
  EXPECT_EQ(empty.streamBytesMax(), 0u);
}

// A frame on a higher stream opens every lower one in mvfst. A stream that
// opened and carried nothing is a starved stream, so it counts as 0 bytes in
// the summary, as in mvfstr's tperf. tperf's per-stream output lists only the
// streams that carried data, as it always has.
TEST(TperfStreamTallyTest, CountsAStreamThatCarriedNothingAsZero) {
  StreamTally tally;
  tally.opened(3);
  tally.opened(7);
  EXPECT_EQ(tally.received(7, 100, false), std::nullopt);
  EXPECT_EQ(tally.streamsOpened(), 2u);
  EXPECT_EQ(tally.streamBytesMin(), 0u);
  EXPECT_EQ(tally.streamBytesMax(), 100u);
  EXPECT_EQ(tally.openStreams(), (std::map<uint64_t, uint64_t>{{7, 100}}));

  EXPECT_EQ(tally.received(3, 40, false), std::nullopt);
  EXPECT_EQ(tally.streamBytesMin(), 40u);
  EXPECT_EQ(
      tally.openStreams(), (std::map<uint64_t, uint64_t>{{3, 40}, {7, 100}}));

  StreamTally unread;
  unread.opened(3);
  EXPECT_EQ(unread.streamBytesMin(), 0u);
  EXPECT_EQ(unread.streamBytesMax(), 0u);
  EXPECT_TRUE(unread.openStreams().empty());
}

// A stream that cannot take data keeps its objects queued while the other
// stream goes on writing, and one pump drains its backlog once it can.
TEST(TperfPacedPumpTest, ABlockedStreamQueuesAndCatchesUpInOnePump) {
  StreamStriper striper;
  striper.add(3);
  striper.add(7);
  std::map<uint64_t, std::deque<uint32_t>> queued;
  std::map<uint64_t, bool> room{{3, true}, {7, false}};
  std::vector<std::pair<uint64_t, uint32_t>> written;
  auto canWrite = [&](uint64_t id) { return !queued[id].empty() && room[id]; };
  auto writeOne = [&](uint64_t id) {
    written.emplace_back(id, queued[id].front());
    queued[id].pop_front();
  };

  for (uint32_t tick = 0; tick < 3; ++tick) {
    queued[3].push_back(tick);
    queued[7].push_back(tick);
    EXPECT_EQ(pumpQueuedObjects(striper, canWrite, writeOne), 1u);
  }
  // A backlog on the stream with room goes out in one pump as well.
  for (uint32_t seq = 3; seq < 6; ++seq) {
    queued[3].push_back(seq);
  }
  EXPECT_EQ(pumpQueuedObjects(striper, canWrite, writeOne), 3u);
  EXPECT_EQ(
      written,
      (std::vector<std::pair<uint64_t, uint32_t>>{
          {3, 0}, {3, 1}, {3, 2}, {3, 3}, {3, 4}, {3, 5}}));
  EXPECT_EQ(queued[7].size(), 3u);

  room[7] = true;
  written.clear();
  EXPECT_EQ(pumpQueuedObjects(striper, canWrite, writeOne), 3u);
  EXPECT_EQ(
      written,
      (std::vector<std::pair<uint64_t, uint32_t>>{{7, 0}, {7, 1}, {7, 2}}));
  EXPECT_EQ(pumpQueuedObjects(striper, canWrite, writeOne), 0u);
}

// Both streams with backlogs share the pump one object per turn.
TEST(TperfPacedPumpTest, StreamsWithBacklogsTakeTurns) {
  StreamStriper striper;
  striper.add(3);
  striper.add(7);
  std::map<uint64_t, uint32_t> queued{{3, 3}, {7, 2}};
  std::vector<uint64_t> order;
  EXPECT_EQ(
      pumpQueuedObjects(
          striper,
          [&](uint64_t id) { return queued[id] > 0; },
          [&](uint64_t id) {
            --queued[id];
            order.push_back(id);
          }),
      5u);
  EXPECT_EQ(order, (std::vector<uint64_t>{3, 7, 3, 7, 3}));
}

// Tick k starts k/R seconds after the epoch, worked out from k: adding up a
// rounded period would drift, and k * 10^9 alone overflows in a long run.
TEST(TperfPacedScheduleTest, TickKStartsKOverTheRateSecondsAfterTheEpoch) {
  constexpr uint64_t kEpoch = 5'000'000'000;
  EXPECT_EQ(pacedTickStartNs(kEpoch, 0, 3), kEpoch);
  EXPECT_EQ(pacedTickStartNs(kEpoch, 1, 3), kEpoch + 333'333'333);
  EXPECT_EQ(pacedTickStartNs(kEpoch, 2, 3), kEpoch + 666'666'666);
  EXPECT_EQ(pacedTickStartNs(kEpoch, 3, 3), kEpoch + 1'000'000'000);
  EXPECT_EQ(pacedTickStartNs(kEpoch, 300, 3), kEpoch + 100'000'000'000);
  EXPECT_EQ(pacedTickStartNs(kEpoch, 7, 50), kEpoch + 140'000'000);
  EXPECT_EQ(
      pacedTickStartNs(kEpoch, 30'000'000'001, 1000),
      kEpoch + 30'000'000'001'000'000);
}

// An object written whole past the connection's limit stays held back until
// the peer's limit reaches the object's last byte.
TEST(TperfHeldBackObjectsTest, ReleasesAnObjectOnceTheConnectionLimitCovers) {
  HeldBackObjects held;
  EXPECT_TRUE(held.empty());
  auto streamLimit = [](uint64_t) -> std::optional<uint64_t> {
    return 1'000'000;
  };
  held.add(3, 20000, 50000);
  EXPECT_EQ(held.size(), 1u);
  held.release(49999, streamLimit);
  EXPECT_EQ(held.size(), 1u);
  held.release(50000, streamLimit);
  EXPECT_TRUE(held.empty());
}

// Past a stream's own limit, an object stays held back while the connection
// has room, and only that stream's object does.
TEST(TperfHeldBackObjectsTest, ReleasesAnObjectOnceItsStreamLimitCovers) {
  HeldBackObjects held;
  std::map<uint64_t, uint64_t> limits{{3, 2000}, {7, 1'000'000}};
  auto streamLimit = [&](uint64_t id) -> std::optional<uint64_t> {
    return limits.at(id);
  };
  held.add(3, 2400, 2400);
  held.add(7, 1200, 3600);
  held.release(1'000'000, streamLimit);
  EXPECT_EQ(held.size(), 1u);
  held.release(1'000'000, streamLimit);
  EXPECT_EQ(held.size(), 1u);
  limits[3] = 2400;
  held.release(1'000'000, streamLimit);
  EXPECT_TRUE(held.empty());
}

// A stream the transport has closed has delivered every byte it was given,
// including one that ended at --bytes_per_stream.
TEST(TperfHeldBackObjectsTest, ReleasesTheObjectOfAClosedStream) {
  HeldBackObjects held;
  held.add(3, 6000, 6000);
  held.release(
      0, [](uint64_t) -> std::optional<uint64_t> { return std::nullopt; });
  EXPECT_TRUE(held.empty());
}

// A later object of a stream ends later on the stream and on the connection,
// so whatever limits cover it cover the stream's earlier objects too. Through
// a long backlog the set keeps one object per stream.
TEST(TperfHeldBackObjectsTest, KeepsOnlyTheNewestObjectOfEachStream) {
  HeldBackObjects held;
  for (uint64_t object = 0; object < 2000; ++object) {
    const uint64_t streamId = object % 2 == 0 ? 3 : 7;
    held.add(streamId, (object / 2 + 1) * 1200, (object + 1) * 1200);
  }
  EXPECT_EQ(held.size(), 2u);
  auto streamLimit = [](uint64_t) -> std::optional<uint64_t> {
    return 1'200'000;
  };
  // Covers the older half of each stream's objects, not its newest.
  held.release(1'200'000, streamLimit);
  EXPECT_EQ(held.size(), 2u);
  // Covers stream 3's newest object, whose last byte is the connection's
  // 2,398,800th, but not stream 7's.
  held.release(2'398'800, streamLimit);
  EXPECT_EQ(held.size(), 1u);
  held.release(2'400'000, streamLimit);
  EXPECT_TRUE(held.empty());
}

TEST(TperfStreamStriperTest, GivesEveryStreamOneTurnPerRound) {
  StreamStriper striper;
  const std::vector<uint64_t> streams{3, 7, 11, 15, 19, 23, 27, 31};
  for (const auto id : streams) {
    striper.add(id);
  }
  EXPECT_EQ(striper.size(), streams.size());

  // The writer takes a few turns each time the connection becomes writable;
  // the order carries over from one writable event to the next.
  auto writable = [](uint64_t) { return true; };
  std::vector<uint64_t> order;
  for (int event = 0; event < 8; ++event) {
    for (int write = 0; write < 3; ++write) {
      const auto id = striper.next(writable);
      ASSERT_TRUE(id.has_value());
      order.push_back(*id);
    }
  }
  for (size_t i = 0; i < order.size(); ++i) {
    EXPECT_EQ(order[i], streams[i % streams.size()]) << "turn " << i;
  }
}

TEST(TperfStreamStriperTest, SkipsBlockedStreams) {
  StreamStriper striper;
  for (const uint64_t id : {3, 7, 11, 15}) {
    striper.add(id);
  }

  bool sevenBlocked = true;
  auto writable = [&](uint64_t id) { return id != 7 || !sevenBlocked; };
  std::vector<uint64_t> order;
  order.reserve(6);
  for (int i = 0; i < 6; ++i) {
    order.push_back(striper.next(writable).value());
  }
  EXPECT_EQ(order, (std::vector<uint64_t>{3, 11, 15, 3, 11, 15}));

  sevenBlocked = false;
  order.clear();
  for (int i = 0; i < 4; ++i) {
    order.push_back(striper.next(writable).value());
  }
  EXPECT_EQ(order, (std::vector<uint64_t>{3, 7, 11, 15}));

  EXPECT_FALSE(striper.next([](uint64_t) { return false; }).has_value());
  StreamStriper empty;
  EXPECT_FALSE(empty.next([](uint64_t) { return true; }).has_value());
}

// Streams with little credit get all of it, and the streams that still have
// credit share the turns equally: no stream waits behind another's credit.
TEST(TperfStreamStriperTest, NoStarvationWithUnequalCredit) {
  StreamStriper striper;
  std::map<uint64_t, int> credit{
      {3, 1}, {7, 50}, {11, 2}, {15, 50}, {19, 3}, {23, 50}, {27, 1}, {31, 50}};
  const auto initialCredit = credit;
  for (const auto& [id, _] : credit) {
    striper.add(id);
  }

  std::map<uint64_t, int> writes;
  auto writable = [&](uint64_t id) { return credit.at(id) > 0; };
  int events = 0;
  while (events < 1000) {
    bool wrote = false;
    for (int write = 0; write < 3; ++write) {
      const auto id = striper.next(writable);
      if (!id) {
        break;
      }
      ASSERT_GT(credit.at(*id), 0) << "stream " << *id << " had no credit";
      --credit.at(*id);
      ++writes[*id];
      wrote = true;

      for (const auto& [a, aCredit] : credit) {
        for (const auto& [b, bCredit] : credit) {
          if (aCredit > 0 && bCredit > 0) {
            EXPECT_NEAR(writes[a], writes[b], 1)
                << "streams " << a << " and " << b << " after event " << events;
          }
        }
      }
    }
    ++events;
    if (!wrote) {
      break;
    }
  }
  EXPECT_LT(events, 1000);
  for (const auto& [id, granted] : initialCredit) {
    EXPECT_EQ(writes[id], granted) << "stream " << id;
  }
}

// A stream that reaches --bytes_per_stream is removed and its replacement is
// added at the end of the order; the other streams keep their turns.
TEST(TperfStreamStriperTest, RemoveAndAddKeepTheRotation) {
  StreamStriper striper;
  for (const uint64_t id : {3, 7, 11, 15}) {
    striper.add(id);
  }
  auto writable = [](uint64_t) { return true; };

  EXPECT_EQ(striper.next(writable), 3u);
  EXPECT_EQ(striper.next(writable), 7u);
  striper.remove(7);
  striper.add(19);
  EXPECT_EQ(striper.size(), 4u);
  std::vector<uint64_t> order;
  order.reserve(5);
  for (int i = 0; i < 5; ++i) {
    order.push_back(striper.next(writable).value());
  }
  EXPECT_EQ(order, (std::vector<uint64_t>{11, 15, 19, 3, 11}));

  // Removing the last stream in the order right after its turn wraps to the
  // front; removing a stream that is not next does not move the turn.
  EXPECT_EQ(striper.next(writable), 15u);
  EXPECT_EQ(striper.next(writable), 19u);
  striper.remove(19);
  striper.remove(11);
  striper.remove(1000);
  EXPECT_EQ(striper.size(), 2u);
  order.clear();
  for (int i = 0; i < 4; ++i) {
    order.push_back(striper.next(writable).value());
  }
  EXPECT_EQ(order, (std::vector<uint64_t>{3, 15, 3, 15}));
}

// A stream that cannot take objects holds at most kMaxQueuedObjects of them.
// Past that the oldest is dropped, so one blocked stream falls behind by a
// bounded amount and the newest objects survive.
TEST(TperfObjectQueueTest, DropsTheOldestPastTheCap) {
  ObjectQueue queue;
  EXPECT_TRUE(queue.empty());
  for (uint64_t i = 0; i < kMaxQueuedObjects; ++i) {
    EXPECT_FALSE(queue.push(1000 + i)) << "object " << i;
  }
  EXPECT_EQ(queue.size(), kMaxQueuedObjects);
  EXPECT_TRUE(queue.push(2000));
  EXPECT_TRUE(queue.push(2001));
  EXPECT_EQ(queue.size(), kMaxQueuedObjects);

  for (uint64_t i = 2; i < kMaxQueuedObjects; ++i) {
    EXPECT_EQ(queue.pop(), 1000 + i);
  }
  EXPECT_EQ(queue.pop(), 2000u);
  EXPECT_EQ(queue.pop(), 2001u);
  EXPECT_TRUE(queue.empty());
}

TEST(TperfObjectQueueTest, KeepsOrderAsItFillsAndDrains) {
  ObjectQueue queue;
  uint64_t pushed = 0;
  uint64_t popped = 0;
  for (int round = 0; round < 10; ++round) {
    for (int i = 0; i < 40; ++i) {
      EXPECT_FALSE(queue.push(pushed++));
    }
    EXPECT_EQ(queue.size(), 40u);
    for (int i = 0; i < 40; ++i) {
      EXPECT_EQ(queue.pop(), popped++);
    }
    EXPECT_TRUE(queue.empty());
  }
}

TEST(TperfLatencyPercentilesTest, NearestRankOnOneToOneThousand) {
  std::vector<uint64_t> samples(1000);
  for (size_t i = 0; i < samples.size(); ++i) {
    samples[i] = i + 1;
  }
  std::mt19937 rng(7);
  std::ranges::shuffle(samples, rng);
  EXPECT_EQ(
      computeLatencyPercentiles(samples),
      (LatencyPercentiles{
          .p50Us = 500,
          .p90Us = 900,
          .p99Us = 990,
          .p999Us = 999,
          .maxUs = 1000}));
}

TEST(TperfLatencyPercentilesTest, NearestRankRoundsTheRankUp) {
  EXPECT_EQ(
      computeLatencyPercentiles({10, 9, 8, 7, 6, 5, 4, 3, 2, 1}),
      (LatencyPercentiles{
          .p50Us = 5, .p90Us = 9, .p99Us = 10, .p999Us = 10, .maxUs = 10}));
  EXPECT_EQ(
      computeLatencyPercentiles({300, 100, 200}),
      (LatencyPercentiles{
          .p50Us = 200,
          .p90Us = 300,
          .p99Us = 300,
          .p999Us = 300,
          .maxUs = 300}));
}

TEST(TperfLatencyPercentilesTest, OneSampleAndNoSamples) {
  EXPECT_EQ(
      computeLatencyPercentiles({42}),
      (LatencyPercentiles{
          .p50Us = 42, .p90Us = 42, .p99Us = 42, .p999Us = 42, .maxUs = 42}));
  EXPECT_EQ(computeLatencyPercentiles({}), LatencyPercentiles{});
}

} // namespace quic::tperf::test
