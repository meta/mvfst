/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/state/ReceivedPacketObserverFunctions.h>

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <quic/fizz/server/handshake/FizzServerQuicHandshakeContext.h>
#include <quic/server/state/ServerStateMachine.h>
#include <quic/state/QuicStreamFunctions.h>

#include <string>

using namespace testing;

namespace quic::test {

namespace {

using Event = SocketObserverInterface::PacketsReceivedEvent;

constexpr StreamId kStreamId = 0; // a client-initiated bidirectional stream

Event::StreamDetails::StreamIntervals makeStreamIntervals(
    uint64_t start,
    uint64_t end) {
  Event::StreamDetails::StreamIntervals intervals;
  intervals.insert(start, end);
  return intervals;
}

} // namespace

class ReceivedPacketObserverFunctionsTest : public Test {
 protected:
  ReceivedPacketObserverFunctionsTest()
      : conn(FizzServerQuicHandshakeContext::Builder().build()) {}

  void SetUp() override {
    conn.flowControlState.peerAdvertisedInitialMaxStreamOffsetBidiLocal =
        kDefaultStreamFlowControlWindow;
    conn.flowControlState.peerAdvertisedInitialMaxStreamOffsetBidiRemote =
        kDefaultStreamFlowControlWindow;
    conn.flowControlState.peerAdvertisedInitialMaxStreamOffsetUni =
        kDefaultStreamFlowControlWindow;
    conn.flowControlState.peerAdvertisedMaxOffset =
        kDefaultConnectionFlowControlWindow;
    ASSERT_FALSE(
        conn.streamManager
            ->setMaxLocalBidirectionalStreams(kDefaultMaxStreamsBidirectional)
            .hasError());
    ASSERT_FALSE(
        conn.streamManager
            ->setMaxLocalUnidirectionalStreams(kDefaultMaxStreamsUnidirectional)
            .hasError());
  }

  QuicStreamState& getStream() {
    auto streamResult = conn.streamManager->getStream(kStreamId);
    CHECK(streamResult.has_value() && streamResult.value());
    return *streamResult.value();
  }

  void receive(uint64_t offset, uint64_t len) {
    CHECK(!appendDataToReadBuffer(
               getStream(),
               StreamBuffer(
                   folly::IOBuf::copyBuffer(std::string(len, 'a')), offset))
               .hasError());
  }

  /**
   * Records one packet that carries STREAM frames for kStreamId, each
   * [offset, offset + len), as packet processing does: each frame is recorded
   * and then applied.
   */
  Event::StreamDetails recordPacket(
      const std::vector<std::pair<uint64_t, uint64_t>>& frames) {
    auto builder = Event::ProcessedPacket::Builder().setPacketInfo(
        Event::PacketInfo::Builder()
            .setPacketNum(1)
            .setPacketNumberSpace(PacketNumberSpace::AppData)
            .setDatagram({.readCount = 1, .index = 0})
            .setTimings({})
            .build());
    for (const auto& [offset, len] : frames) {
      const QuicFrame frame(ReadStreamFrame(
          kStreamId,
          offset,
          folly::IOBuf::copyBuffer(std::string(len, 'a')),
          false /* fin */));
      recordReceivedFrame(conn, builder, frame);
      receive(offset, len);
    }
    const auto packet = std::move(builder).build();
    CHECK_EQ(1, packet.detailsPerStream.size());
    return packet.detailsPerStream.at(kStreamId);
  }

  QuicServerConnectionState conn;
};

// Bytes the application has read, and those held in the read buffer, are not
// new; the hole between them and the bytes past the buffer are.
TEST_F(
    ReceivedPacketObserverFunctionsTest,
    NewBytesAroundReadAndBufferedBytes) {
  receive(0 /* offset */, 10 /* len */);
  ASSERT_FALSE(readDataFromQuicStream(getStream(), 10).hasError());
  ASSERT_EQ(10, getStream().currentReadOffset);
  receive(20 /* offset */, 10 /* len */);

  const auto details = recordPacket({{5, 30}});

  EXPECT_EQ(makeStreamIntervals(5, 34), details.streamIntervals);
  EXPECT_EQ(30, details.streamBytesReceived);
  EXPECT_EQ(15, details.newStreamBytesReceived); // [10, 19] and [30, 34]
  EXPECT_EQ(10, details.maybeFirstNewStreamByteOffset.value());
}

// Only the holes between many buffered ranges are new.
TEST_F(ReceivedPacketObserverFunctionsTest, NewBytesBetweenBufferedRanges) {
  for (uint64_t offset = 0; offset < 20; offset += 2) {
    receive(offset, 1 /* len */);
  }
  ASSERT_EQ(10, getStream().readBuffer.size());

  const auto details = recordPacket({{11, 4}});

  EXPECT_EQ(4, details.streamBytesReceived);
  EXPECT_EQ(2, details.newStreamBytesReceived); // bytes 11 and 13
  EXPECT_EQ(11, details.maybeFirstNewStreamByteOffset.value());
}

// A byte that two STREAM frames of a packet both carry is new once.
TEST_F(
    ReceivedPacketObserverFunctionsTest,
    BytesRepeatedWithinPacketAreNewOnce) {
  const auto details = recordPacket({{0, 100}, {50, 100}});

  EXPECT_EQ(makeStreamIntervals(0, 149), details.streamIntervals);
  EXPECT_EQ(200, details.streamBytesReceived);
  EXPECT_EQ(150, details.newStreamBytesReceived);
  EXPECT_EQ(0, details.maybeFirstNewStreamByteOffset.value());
}

} // namespace quic::test
