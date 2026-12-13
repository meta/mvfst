/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/common/test/TestPacketBuilders.h>
#include <quic/state/QuicStateFunctions.h>

namespace quic::test {

AckPacketBuilder&& AckPacketBuilder::setDstConn(
    QuicConnectionStateBase* dstConnIn) {
  dstConn = dstConnIn;
  return std::move(*this);
}

AckPacketBuilder&& AckPacketBuilder::setPacketNumberSpace(
    quic::PacketNumberSpace pnSpaceIn) {
  maybePnSpace = pnSpaceIn;
  return std::move(*this);
}

AckPacketBuilder&& AckPacketBuilder::setAckPacketNum(
    quic::PacketNum ackPacketNumIn) {
  maybeAckPacketNum = ackPacketNumIn;
  return std::move(*this);
}

AckPacketBuilder&& AckPacketBuilder::setAckPacketNumStore(
    PacketNumStore* ackPacketNumStoreIn) {
  ackPacketNumStore = ackPacketNumStoreIn;
  return std::move(*this);
}

AckPacketBuilder&& AckPacketBuilder::setAckBlocks(
    const quic::AckBlocks& ackBlocksIn) {
  maybeAckBlocks = ackBlocksIn;
  return std::move(*this);
}

AckPacketBuilder&& AckPacketBuilder::setAckDelay(
    std::chrono::microseconds ackDelayIn) {
  maybeAckDelay = ackDelayIn;
  return std::move(*this);
}

AckPacketBuilder&& AckPacketBuilder::setAead(const Aead* aeadIn) {
  maybeAead.emplace(aeadIn);
  return std::move(*this);
}

AckPacketBuilder&& AckPacketBuilder::setShortHeaderProtectionType(
    ProtectionType protectionTypeIn) {
  shortHeaderProtectionType = protectionTypeIn;
  return std::move(*this);
}

AckPacketBuilder&& AckPacketBuilder::setReceiveTimestamps(
    AckReceiveTimestampSpec receiveTimestampsIn) {
  maybeReceiveTimestamps = std::move(receiveTimestampsIn);
  return std::move(*this);
}

RegularQuicPacketBuilder::Packet AckPacketBuilder::build() && {
  // This function sends ACK to dstConn
  auto srcConnId =
      (CHECK_NOTNULL(dstConn)->nodeType == QuicNodeType::Client
           ? (CHECK(CHECK_NOTNULL(dstConn)->serverConnectionId.has_value()),
              CHECK_NOTNULL(dstConn)->serverConnectionId.value())
           : (CHECK(CHECK_NOTNULL(dstConn)->clientConnectionId.has_value()),
              CHECK_NOTNULL(dstConn)->clientConnectionId.value()));
  auto dstConnId =
      (CHECK_NOTNULL(dstConn)->nodeType == QuicNodeType::Client
           ? (CHECK(CHECK_NOTNULL(dstConn)->clientConnectionId.has_value()),
              CHECK_NOTNULL(dstConn)->clientConnectionId.value())
           : (CHECK(CHECK_NOTNULL(dstConn)->serverConnectionId.has_value()),
              CHECK_NOTNULL(dstConn)->serverConnectionId.value()));
  Optional<PacketHeader> header;

  const auto ackPnSpace =
      (CHECK(maybePnSpace.has_value()), maybePnSpace.value());
  const auto ackPacketNum = [this, &ackPnSpace]() {
    Optional<quic::PacketNum> maybeAckPacketNum;
    if (this->ackPacketNumStore) {
      CHECK(!maybeAckPacketNum.has_value());
      auto& ackPacketNumStore = *this->ackPacketNumStore;
      switch (ackPnSpace) {
        case quic::PacketNumberSpace::Initial: {
          auto& pns = ackPacketNumStore.nextInitialPacketNum;
          maybeAckPacketNum = pns;
          pns++;
          break;
        }
        case quic::PacketNumberSpace::Handshake: {
          auto& pns = ackPacketNumStore.nextHandshakePacketNum;
          maybeAckPacketNum = pns;
          pns++;
          break;
        }
        case quic::PacketNumberSpace::AppData: {
          auto& pns = ackPacketNumStore.nextAppDataPacketNum;
          maybeAckPacketNum = pns;
          pns++;
          break;
        }
      }
    }

    if (this->maybeAckPacketNum.has_value()) {
      CHECK(!maybeAckPacketNum.has_value());
      maybeAckPacketNum = this->maybeAckPacketNum;
    }

    CHECK(maybeAckPacketNum.has_value());
    return maybeAckPacketNum.value();
  }();

  if (ackPnSpace == PacketNumberSpace::Initial) {
    header = LongHeader(
        LongHeader::Types::Initial,
        srcConnId,
        dstConnId,
        ackPacketNum,
        QuicVersion::MVFST);
  } else if (ackPnSpace == PacketNumberSpace::Handshake) {
    header = LongHeader(
        LongHeader::Types::Handshake,
        srcConnId,
        dstConnId,
        ackPacketNum,
        QuicVersion::MVFST);
  } else {
    header = ShortHeader(shortHeaderProtectionType, dstConnId, ackPacketNum);
  }
  RegularQuicPacketBuilder builder(
      CHECK_NOTNULL(dstConn)->udpSendPacketLen,
      std::move(*header),
      getAckState(*CHECK_NOTNULL(dstConn), ackPnSpace)
          .largestAckScheduled.value_or(0));
  CHECK(!builder.encodePacketHeader().hasError());
  if (maybeAead) {
    builder.accountForCipherOverhead(maybeAead.value()->getCipherOverhead());
  }
  DCHECK(builder.canBuildPacket());
  WriteAckFrameState ackState;
  ackState.acks = (CHECK(maybeAckBlocks.has_value()), maybeAckBlocks.value());
  if (maybeReceiveTimestamps) {
    for (const auto& [pktNum, recvTime] :
         maybeReceiveTimestamps->packetReceiveTimes) {
      ReceivedUdpPacket::Timings timings;
      timings.receiveTimePoint = recvTime;
      ackState.recvdPacketInfos.emplace_back(pktNum, timings);
      if (!ackState.largestRecvdPacketInfo ||
          pktNum > ackState.largestRecvdPacketInfo->pktNum) {
        ackState.largestRecvdPacketInfo.emplace(pktNum, timings);
      }
      ackState.lastRecvdPacketInfo.emplace(pktNum, timings);
    }
  }
  WriteAckFrameMetaData ackData = {
      .ackState = ackState,
      .ackDelay = maybeAckDelay.value(),
      .ackDelayExponent = static_cast<uint8_t>(
          CHECK_NOTNULL(dstConn)->transportSettings.ackDelayExponent),
      .connTime = maybeReceiveTimestamps ? maybeReceiveTimestamps->connTime
                                         : TimePoint()};
  if (maybeReceiveTimestamps) {
    auto writeRes = writeAckFrame(
        ackData,
        builder,
        maybeReceiveTimestamps->frameType,
        maybeReceiveTimestamps->config,
        maybeReceiveTimestamps->config.maxReceiveTimestampsPerAck);
    CHECK(!writeRes.hasError());
    CHECK(writeRes.value().has_value());
  } else {
    CHECK(!writeAckFrame(ackData, builder).hasError());
  }
  return std::move(builder).buildPacket();
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setPacket(
    const RegularQuicWritePacket& packetIn) {
  maybePacket = packetIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setTime(
    const TimePoint& timeIn) {
  maybeTime = timeIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setPathId(
    const PathIdType& pathIdIn) {
  maybePathId = pathIdIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setEncodedSize(
    const uint32_t& encodedSizeIn) {
  maybeEncodedSize = encodedSizeIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setEncodedBodySize(
    const uint32_t& encodedBodySizeIn) {
  maybeEncodedBodySize = encodedBodySizeIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setTotalBytesSent(
    const uint64_t& totalBytesSentIn) {
  maybeTotalBytesSent = totalBytesSentIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setTotalBodyBytesSent(
    const uint64_t& totalBodyBytesSentIn) {
  maybeTotalBodyBytesSent = totalBodyBytesSentIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setInflightBytes(
    const uint64_t& inflightBytesIn) {
  maybeInflightBytes = inflightBytesIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setPacketsInflight(
    const uint64_t& packetsInflightIn) {
  maybePacketsInflight = packetsInflightIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setLossState(
    const std::reference_wrapper<const LossState>& lossStateIn) {
  maybeLossState = lossStateIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setWriteCount(
    const uint64_t& writeCountIn) {
  maybeWriteCount = writeCountIn;
  return std::move(*this);
}

OutstandingPacketBuilder&& OutstandingPacketBuilder::setDetailsPerStream(
    const OutstandingPacketWrapper::Metadata::DetailsPerStream&
        detailsPerStreamIn) {
  maybeDetailsPerStream = detailsPerStreamIn;
  return std::move(*this);
}

OutstandingPacketBuilder&&
OutstandingPacketBuilder::setTotalAppLimitedTimeUsecs(
    const std::chrono::microseconds& totalAppLimitedTimeUsecsIn) {
  maybeTotalAppLimitedTimeUsecs = totalAppLimitedTimeUsecsIn;
  return std::move(*this);
}

OutstandingPacketWrapper OutstandingPacketBuilder::build() && {
  return OutstandingPacketWrapper{
      (CHECK(maybePacket.has_value()), std::move(maybePacket.value())),
      (CHECK(maybeTime.has_value()), maybeTime.value()),
      (CHECK(maybePathId.has_value()), maybePathId.value()),
      (CHECK(maybeEncodedSize.has_value()), maybeEncodedSize.value()),
      (CHECK(maybeEncodedBodySize.has_value()), maybeEncodedBodySize.value()),
      (CHECK(maybeTotalBytesSent.has_value()), maybeTotalBytesSent.value()),
      (CHECK(maybeInflightBytes.has_value()), maybeInflightBytes.value()),
      (CHECK(maybeLossState.has_value()), maybeLossState.value().get()),
      (CHECK(maybeWriteCount.has_value()), maybeWriteCount.value()),
      OutstandingPacketWrapper::Metadata::DetailsPerStream(
          (CHECK(maybeDetailsPerStream.has_value()),
           maybeDetailsPerStream.value())),
      maybeTotalAppLimitedTimeUsecs.value()};
}

} // namespace quic::test
