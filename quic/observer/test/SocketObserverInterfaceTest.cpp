/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <quic/common/test/TestPacketBuilders.h>
#include <quic/common/test/TestUtils.h>
#include <quic/observer/SocketObserverInterface.h>
#include <chrono>

namespace quic::test {
class SocketObserverInterfaceTest : public ::testing::Test {
 public:
  /**
   * Fields in OutstandingPacketWrapper that are relevant to this test.
   */
  struct OutstandingPacketRelevantFields {
    Optional<PacketNumberSpace> maybePnSpace;
    Optional<PacketNum> maybePacketNum;
    Optional<uint64_t> maybeWriteCount;
    Optional<uint64_t> maybeNumPacketsWritten;
    Optional<uint64_t> maybeNumAckElicitingPacketsWritten;
  };

  static OutstandingPacketWrapper buildOutstandingPacket(
      const OutstandingPacketRelevantFields& relevantFields) {
    // unwrap optionals
    const auto& pnSpace = relevantFields.maybePnSpace.value();
    const auto& packetNum = relevantFields.maybePacketNum.value();
    const auto& writeCount = relevantFields.maybeWriteCount.value();
    const auto& numPacketsWritten =
        relevantFields.maybeNumPacketsWritten.value();
    const auto& numAckElicitingPacketsWritten =
        relevantFields.maybeNumAckElicitingPacketsWritten.value();

    // setup relevant LossState fields
    //
    // LossState is taken as a reference but does not need to remain alive
    // after OutstandingPacketWrapper generation; relevant fields are stored
    // within the OutstandingPacketWrapper's metadata
    LossState lossState;
    lossState.totalPacketsSent = numPacketsWritten;
    lossState.totalAckElicitingPacketsSent = numAckElicitingPacketsWritten;

    auto regularPacket = createNewPacket(packetNum, pnSpace);
    OutstandingPacketWrapper::Metadata::DetailsPerStream detailsPerStream;

    return OutstandingPacketBuilder()
        .setPacket(regularPacket)
        .setTime(TimePoint())
        .setEncodedSize(0)
        .setEncodedBodySize(0)
        .setTotalBytesSent(0)
        .setTotalBodyBytesSent(0)
        .setInflightBytes(0)
        .setPacketsInflight(0)
        .setLossState(lossState)
        .setWriteCount(writeCount)
        .setDetailsPerStream(detailsPerStream)
        .setTotalAppLimitedTimeUsecs(0us)
        .setPathId(0)
        .build();
  }
};

TEST_F(SocketObserverInterfaceTest, InvokeForEachNewOutstandingPacketOrdered) {
  struct InvokedOutstandingPacketFields {
    PacketNumberSpace pnSpace{PacketNumberSpace::Initial};
    PacketNum packetNum{0};
  };

  // no new packets, no old packets
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;

    // build event with writeCount = 10
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(10)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(0)
                           .setNumAckElicitingPacketsWritten(0)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(outstandingPacketsDuringInvoke, ::testing::IsEmpty());
  }

  // no new packets, has old packets
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 13;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 16;
      fields.maybeNumAckElicitingPacketsWritten = 16;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 10
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(10)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(0)
                           .setNumAckElicitingPacketsWritten(0)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(outstandingPacketsDuringInvoke, ::testing::IsEmpty());
  }

  // no new ack eliciting packets, no old packets
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;

    // build event with writeCount = 10
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(10)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(1)
                           .setNumAckElicitingPacketsWritten(0)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(outstandingPacketsDuringInvoke, ::testing::IsEmpty());
  }

  // no new ack eliciting packets, has old packets
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 13;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 16;
      fields.maybeNumAckElicitingPacketsWritten = 16;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 10
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(10)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(1)
                           .setNumAckElicitingPacketsWritten(0)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(outstandingPacketsDuringInvoke, ::testing::IsEmpty());
  }

  // first packet sent for initial, handshake, app data, single write, ordered
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 1;
      fields.maybeNumAckElicitingPacketsWritten = 1;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Handshake;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 2;
      fields.maybeNumAckElicitingPacketsWritten = 2;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 3;
      fields.maybeNumAckElicitingPacketsWritten = 3;
      return buildOutstandingPacket(fields);
    }());

    // build event
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(1)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(3)
                           .setNumAckElicitingPacketsWritten(3)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Initial),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Handshake),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1))));
  }

  // first packet sent for initial, handshake, app data, single write, reversed
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 3;
      fields.maybeNumAckElicitingPacketsWritten = 3;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Handshake;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 2;
      fields.maybeNumAckElicitingPacketsWritten = 2;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 1;
      fields.maybeNumAckElicitingPacketsWritten = 1;
      return buildOutstandingPacket(fields);
    }());

    // build event
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(1)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(3)
                           .setNumAckElicitingPacketsWritten(3)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Initial),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Handshake),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1))));
  }

  // first packet sent for initial, handshake, app data, single write, misorder
  // specifically, ordered by packet number, but random on pnspace
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Handshake;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 2;
      fields.maybeNumAckElicitingPacketsWritten = 2;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 3;
      fields.maybeNumAckElicitingPacketsWritten = 3;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 1;
      fields.maybeNumAckElicitingPacketsWritten = 1;
      return buildOutstandingPacket(fields);
    }());

    // build event
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(1)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(3)
                           .setNumAckElicitingPacketsWritten(3)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Initial),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Handshake),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1))));
  }

  // first packet for initial, handshake, app data, separate writes, ordered
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 1;
      fields.maybeNumAckElicitingPacketsWritten = 1;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Handshake;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 2;
      fields.maybeNumPacketsWritten = 2;
      fields.maybeNumAckElicitingPacketsWritten = 2;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 3;
      fields.maybeNumPacketsWritten = 3;
      fields.maybeNumAckElicitingPacketsWritten = 3;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 3
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(3)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(1)
                           .setNumAckElicitingPacketsWritten(1)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1))));
  }

  // first packet for initial, handshake, app data, separate writes, reversed
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 3;
      fields.maybeNumPacketsWritten = 3;
      fields.maybeNumAckElicitingPacketsWritten = 3;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 1;
      fields.maybeNumAckElicitingPacketsWritten = 1;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Handshake;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 2;
      fields.maybeNumPacketsWritten = 2;
      fields.maybeNumAckElicitingPacketsWritten = 2;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 3
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(3)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(1)
                           .setNumAckElicitingPacketsWritten(1)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 1))));
  }

  // retransmit initial
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 1;
      fields.maybeNumAckElicitingPacketsWritten = 1;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Handshake;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 2;
      fields.maybeNumAckElicitingPacketsWritten = 2;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 3;
      fields.maybeNumAckElicitingPacketsWritten = 3;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 2;
      fields.maybeWriteCount = 2;
      fields.maybeNumPacketsWritten = 4;
      fields.maybeNumAckElicitingPacketsWritten = 4;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 2
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(2)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(1)
                           .setNumAckElicitingPacketsWritten(1)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Initial),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 2))));
  }

  // retransmit all three
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 1;
      fields.maybeNumAckElicitingPacketsWritten = 1;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Handshake;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 2;
      fields.maybeNumAckElicitingPacketsWritten = 2;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 1;
      fields.maybeWriteCount = 1;
      fields.maybeNumPacketsWritten = 3;
      fields.maybeNumAckElicitingPacketsWritten = 3;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Initial;
      fields.maybePacketNum = 2;
      fields.maybeWriteCount = 2;
      fields.maybeNumPacketsWritten = 4;
      fields.maybeNumAckElicitingPacketsWritten = 4;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::Handshake;
      fields.maybePacketNum = 2;
      fields.maybeWriteCount = 2;
      fields.maybeNumPacketsWritten = 5;
      fields.maybeNumAckElicitingPacketsWritten = 5;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 2;
      fields.maybeWriteCount = 2;
      fields.maybeNumPacketsWritten = 6;
      fields.maybeNumAckElicitingPacketsWritten = 6;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 2
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(2)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(3)
                           .setNumAckElicitingPacketsWritten(3)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Initial),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 2)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::Handshake),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 2)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 2))));
  }

  // just app data, single new packet
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 13;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 16;
      fields.maybeNumAckElicitingPacketsWritten = 16;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 9
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(9)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(1)
                           .setNumAckElicitingPacketsWritten(1)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 13))));
  }

  // just app data, single new packet, non-ack eliciting written
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 13;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 16;
      fields.maybeNumAckElicitingPacketsWritten = 16;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 9
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(9)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(2)
                           .setNumAckElicitingPacketsWritten(1)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 13))));
  }

  // just app data, multiple new packets
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 12;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 15;
      fields.maybeNumAckElicitingPacketsWritten = 15;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 13;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 16;
      fields.maybeNumAckElicitingPacketsWritten = 16;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 9
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(9)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(2)
                           .setNumAckElicitingPacketsWritten(2)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 12)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 13))));
  }

  // just app data, multiple new packets, non-ack eliciting written
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 12;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 15;
      fields.maybeNumAckElicitingPacketsWritten = 15;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 14; // gap due to non-ack eliciting
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 17;
      fields.maybeNumAckElicitingPacketsWritten = 16;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 9
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(9)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(3)
                           .setNumAckElicitingPacketsWritten(2)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 12)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 14))));
  }

  // just app data, multiple old packets, multiple new packets
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 11;
      fields.maybeWriteCount = 8;
      fields.maybeNumPacketsWritten = 14;
      fields.maybeNumAckElicitingPacketsWritten = 14;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 12;
      fields.maybeWriteCount = 8;
      fields.maybeNumPacketsWritten = 15;
      fields.maybeNumAckElicitingPacketsWritten = 15;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 13;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 16;
      fields.maybeNumAckElicitingPacketsWritten = 16;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 14;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 17;
      fields.maybeNumAckElicitingPacketsWritten = 17;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 9
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(9)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(2)
                           .setNumAckElicitingPacketsWritten(2)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 13)),
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 14))));
  }

  // just app data, multiple old packets, single new packet
  {
    // create OutstandingPacketWrapper deque
    std::deque<OutstandingPacketWrapper> outstandingPackets;
    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 11;
      fields.maybeWriteCount = 8;
      fields.maybeNumPacketsWritten = 14;
      fields.maybeNumAckElicitingPacketsWritten = 14;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 12;
      fields.maybeWriteCount = 8;
      fields.maybeNumPacketsWritten = 15;
      fields.maybeNumAckElicitingPacketsWritten = 15;
      return buildOutstandingPacket(fields);
    }());

    outstandingPackets.emplace_back([]() {
      OutstandingPacketRelevantFields fields;
      fields.maybePnSpace = PacketNumberSpace::AppData;
      fields.maybePacketNum = 13;
      fields.maybeWriteCount = 9;
      fields.maybeNumPacketsWritten = 16;
      fields.maybeNumAckElicitingPacketsWritten = 16;
      return buildOutstandingPacket(fields);
    }());

    // build event with writeCount = 9
    const auto event = SocketObserverInterface::PacketsWrittenEvent::Builder()
                           .setOutstandingPackets(outstandingPackets)
                           .setWriteCount(9)
                           .setLastPacketSentTime(TimePoint())
                           .setCwndInBytes(std::nullopt)
                           .setWritableBytes(std::nullopt)
                           .setNumPacketsWritten(1)
                           .setNumAckElicitingPacketsWritten(1)
                           .setNumBytesWritten(0)
                           .build();

    // call invokeForEachNewOutstandingPacketOrdered and store in invoke order
    std::vector<InvokedOutstandingPacketFields> outstandingPacketsDuringInvoke;
    event.invokeForEachNewOutstandingPacketOrdered(
        [&outstandingPacketsDuringInvoke](
            const OutstandingPacketWrapper& outstandingPacket) {
          outstandingPacketsDuringInvoke.emplace_back(
              InvokedOutstandingPacketFields{
                  .pnSpace =
                      outstandingPacket.packet.header.getPacketNumberSpace(),
                  .packetNum =
                      outstandingPacket.packet.header.getPacketSequenceNum()});
        });
    EXPECT_THAT(
        outstandingPacketsDuringInvoke,
        ::testing::ElementsAre(
            ::testing::AllOf(
                ::testing::Field(
                    &InvokedOutstandingPacketFields::pnSpace,
                    PacketNumberSpace::AppData),
                ::testing::Field(
                    &InvokedOutstandingPacketFields::packetNum, 13))));
  }
}

TEST_F(SocketObserverInterfaceTest, ConnectionMigrationEventBuilder) {
  const auto now = Clock::now();
  const auto unintentional =
      SocketObserverInterface::ConnectionMigrationEvent::Builder()
          .setTime(now)
          .setOldPathId(0)
          .setNewPathId(1)
          .setIsIntentional(false)
          .setIsNatRebinding(false)
          .setIsFallback(false)
          .build();
  EXPECT_EQ(unintentional.time, now);
  EXPECT_EQ(unintentional.oldPathId, 0);
  EXPECT_EQ(unintentional.newPathId, 1);
  EXPECT_FALSE(unintentional.isIntentional);
  EXPECT_FALSE(unintentional.isNatRebinding);
  EXPECT_FALSE(unintentional.isFallback);

  const auto intentionalOnly =
      SocketObserverInterface::ConnectionMigrationEvent::Builder()
          .setTime(now)
          .setOldPathId(1)
          .setNewPathId(2)
          .setIsIntentional(true)
          .setIsNatRebinding(false)
          .setIsFallback(false)
          .build();
  EXPECT_EQ(intentionalOnly.oldPathId, 1);
  EXPECT_EQ(intentionalOnly.newPathId, 2);
  EXPECT_TRUE(intentionalOnly.isIntentional);
  EXPECT_FALSE(intentionalOnly.isNatRebinding);
  EXPECT_FALSE(intentionalOnly.isFallback);

  const auto natRebindingOnly =
      SocketObserverInterface::ConnectionMigrationEvent::Builder()
          .setTime(now)
          .setOldPathId(2)
          .setNewPathId(3)
          .setIsIntentional(false)
          .setIsNatRebinding(true)
          .setIsFallback(false)
          .build();
  EXPECT_EQ(natRebindingOnly.oldPathId, 2);
  EXPECT_EQ(natRebindingOnly.newPathId, 3);
  EXPECT_FALSE(natRebindingOnly.isIntentional);
  EXPECT_TRUE(natRebindingOnly.isNatRebinding);
  EXPECT_FALSE(natRebindingOnly.isFallback);

  const auto fallbackOnly =
      SocketObserverInterface::ConnectionMigrationEvent::Builder()
          .setTime(now)
          .setOldPathId(3)
          .setNewPathId(1)
          .setIsIntentional(false)
          .setIsNatRebinding(false)
          .setIsFallback(true)
          .build();
  EXPECT_EQ(fallbackOnly.oldPathId, 3);
  EXPECT_EQ(fallbackOnly.newPathId, 1);
  EXPECT_FALSE(fallbackOnly.isIntentional);
  EXPECT_FALSE(fallbackOnly.isNatRebinding);
  EXPECT_TRUE(fallbackOnly.isFallback);
}

} // namespace quic::test
