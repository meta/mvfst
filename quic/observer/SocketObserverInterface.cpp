/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/common/MvfstLogging.h>
#include <quic/observer/SocketObserverInterface.h>

#include <algorithm>
#include <type_traits>
#include <utility>

namespace quic {

SocketObserverInterface::WriteEvent::Builder&&
SocketObserverInterface::WriteEvent::Builder::setOutstandingPackets(
    const std::deque<OutstandingPacketWrapper>& outstandingPacketsIn) {
  maybeOutstandingPacketsRef = outstandingPacketsIn;
  return std::move(*this);
}

SocketObserverInterface::WriteEvent::Builder&&
SocketObserverInterface::WriteEvent::Builder::setWriteCount(
    const uint64_t writeCountIn) {
  maybeWriteCount = writeCountIn;
  return std::move(*this);
}

SocketObserverInterface::WriteEvent::Builder&&
SocketObserverInterface::WriteEvent::Builder::setLastPacketSentTime(
    const TimePoint& lastPacketSentTimeIn) {
  maybeLastPacketSentTime = lastPacketSentTimeIn;
  return std::move(*this);
}

SocketObserverInterface::WriteEvent::Builder&&
SocketObserverInterface::WriteEvent::Builder::setLastPacketSentTime(
    const Optional<TimePoint>& maybeLastPacketSentTimeIn) {
  maybeLastPacketSentTime = maybeLastPacketSentTimeIn;
  return std::move(*this);
}

SocketObserverInterface::WriteEvent::Builder&&
SocketObserverInterface::WriteEvent::Builder::setCwndInBytes(
    const Optional<uint64_t>& maybeCwndInBytesIn) {
  maybeCwndInBytes = maybeCwndInBytesIn;
  return std::move(*this);
}

SocketObserverInterface::WriteEvent::Builder&&
SocketObserverInterface::WriteEvent::Builder::setWritableBytes(
    const Optional<uint64_t>& maybeWritableBytesIn) {
  maybeWritableBytes = maybeWritableBytesIn;
  return std::move(*this);
}

SocketObserverInterface::WriteEvent
SocketObserverInterface::WriteEvent::Builder::build() && {
  return WriteEvent(*this);
}

SocketObserverInterface::WriteEvent::WriteEvent(
    const WriteEvent::BuilderFields& builderFields)
    : outstandingPackets([&]() {
        MVCHECK(builderFields.maybeOutstandingPacketsRef.has_value());
        return builderFields.maybeOutstandingPacketsRef.value();
      }()),
      writeCount([&]() {
        MVCHECK(builderFields.maybeWriteCount.has_value());
        return builderFields.maybeWriteCount.value();
      }()),
      maybeLastPacketSentTime(builderFields.maybeLastPacketSentTime),
      maybeCwndInBytes(builderFields.maybeCwndInBytes),
      maybeWritableBytes(builderFields.maybeWritableBytes) {}

SocketObserverInterface::AppLimitedEvent::Builder&&
SocketObserverInterface::AppLimitedEvent::Builder::setOutstandingPackets(
    const std::deque<OutstandingPacketWrapper>& outstandingPacketsIn) {
  maybeOutstandingPacketsRef = outstandingPacketsIn;
  return std::move(*this);
}

SocketObserverInterface::AppLimitedEvent::Builder&&
SocketObserverInterface::AppLimitedEvent::Builder::setWriteCount(
    const uint64_t writeCountIn) {
  maybeWriteCount = writeCountIn;
  return std::move(*this);
}

SocketObserverInterface::AppLimitedEvent::Builder&&
SocketObserverInterface::AppLimitedEvent::Builder::setLastPacketSentTime(
    const TimePoint& lastPacketSentTimeIn) {
  maybeLastPacketSentTime = lastPacketSentTimeIn;
  return std::move(*this);
}

SocketObserverInterface::AppLimitedEvent::Builder&&
SocketObserverInterface::AppLimitedEvent::Builder::setLastPacketSentTime(
    const Optional<TimePoint>& maybeLastPacketSentTimeIn) {
  maybeLastPacketSentTime = maybeLastPacketSentTimeIn;
  return std::move(*this);
}

SocketObserverInterface::AppLimitedEvent::Builder&&
SocketObserverInterface::AppLimitedEvent::Builder::setCwndInBytes(
    const Optional<uint64_t>& maybeCwndInBytesIn) {
  maybeCwndInBytes = maybeCwndInBytesIn;
  return std::move(*this);
}

SocketObserverInterface::AppLimitedEvent::Builder&&
SocketObserverInterface::AppLimitedEvent::Builder::setWritableBytes(
    const Optional<uint64_t>& maybeWritableBytesIn) {
  maybeWritableBytes = maybeWritableBytesIn;
  return std::move(*this);
}

SocketObserverInterface::AppLimitedEvent
SocketObserverInterface::AppLimitedEvent::Builder::build() && {
  return AppLimitedEvent(std::move(*this));
}

SocketObserverInterface::AppLimitedEvent::AppLimitedEvent(
    SocketObserverInterface::AppLimitedEvent::BuilderFields&& builderFields)
    : WriteEvent(builderFields) {}

void SocketObserverInterface::PacketsWrittenEvent::
    invokeForEachNewOutstandingPacketOrdered(
        FunctionRef<void(const OutstandingPacketWrapper&)> fn) const {
  DCHECK_GE(outstandingPackets.size(), numAckElicitingPacketsWritten);
  if (numAckElicitingPacketsWritten == 0) {
    return; // nothing to do
  }

  // The packets in the OutstandingPackets deque are sorted by their sequence
  // number in their packet number space. As a result, the N packets at the end
  // of the deque may not be the N most recently sent OutstandingPacketss.
  // Furthermore, adjacent OutstandingPackets may have the same sequence
  // number because they belong to different packet number spaces. Because
  // packets in the deque are sorted only by sequence number, the ith packet
  // in the deque may have actually been sent after the i+1th packet.
  //
  // However, the deque will typically only contain AppData packets, and thus
  // we can expect that the last N elements in the deque will typically be the
  // N most recently sent OutstandingPackets. We use this to avoid needing to
  // scan the queue when the following is true:
  //
  //    (1) If the writeCount of the OutstandingPacketWrapper N packets from the
  //    end of
  //        the deque has a writeCount equal to that reported by this event, and
  //    (2) If when scanning from the OutstandingPacketWrapper N packets from
  //    the end
  //        of the deque to the end of the deque, the numAckElicitingPacketsSent
  //        recorded for each OutstandingPacketWrapper is one larger than that
  //        of the previous OutstandingPacketWrapper, and writeCount recorded is
  //        equal to the writeCount reported by this event.
  //
  // If the above is true, then the N OutstandingPackets from the end of the
  // deque were all sent during this write operation, and they are already
  // ordered such that packet i was sent before packet i+1.
  {
    const auto startIt = outstandingPackets.end() -
        static_cast<int64_t>(numAckElicitingPacketsWritten);
    bool needFullWalk = false;
    Optional<uint64_t> maybePrevNumAckElicitingPacketsSent;

    for (auto it = startIt; it != outstandingPackets.end(); it++) {
      if (writeCount != it->metadata.writeCount) {
        needFullWalk = true;
        break;
      }

      if (!maybePrevNumAckElicitingPacketsSent) {
        maybePrevNumAckElicitingPacketsSent =
            it->metadata.totalAckElicitingPacketsSent;
        continue;
      }

      MVCHECK_NE(
          maybePrevNumAckElicitingPacketsSent.value(),
          it->metadata.totalAckElicitingPacketsSent);
      if (maybePrevNumAckElicitingPacketsSent.value() >
          it->metadata.totalAckElicitingPacketsSent) {
        needFullWalk = true;
        break;
      }
    }

    if (!needFullWalk) {
      for (auto it = startIt; it != outstandingPackets.end(); it++) {
        fn(*it);
      }
      return; // we're done here
    }
  }

  // It looks like a full walk is needed.
  //
  // From the front of the deque, find OutstandingPackets with the writeCount
  // reported by this event and insert references to them into a vector.
  std::vector<std::reference_wrapper<const OutstandingPacketWrapper>>
      newOutstandingPackets;
  newOutstandingPackets.reserve(numAckElicitingPacketsWritten);
  for (const auto& packet : outstandingPackets) {
    if (packet.metadata.writeCount == writeCount) {
      newOutstandingPackets.emplace_back(packet);
    }
  }
  DCHECK_EQ(numAckElicitingPacketsWritten, newOutstandingPackets.size());

  // Now sort that vector by totalAckElicitingPacketsSent.
  std::ranges::sort(
      newOutstandingPackets, [](const auto& pkt1, const auto& pkt2) {
        const auto& pkt1TotalAckElicitingPacketsSent =
            pkt1.get().metadata.totalAckElicitingPacketsSent;
        const auto& pkt2TotalAckElicitingPacketsSent =
            pkt2.get().metadata.totalAckElicitingPacketsSent;
        return pkt1TotalAckElicitingPacketsSent <
            pkt2TotalAckElicitingPacketsSent;
      });
  DCHECK_EQ(numAckElicitingPacketsWritten, newOutstandingPackets.size());

  // Play the sorted list
  for (const auto& packet : newOutstandingPackets) {
    fn(packet);
  }
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::setOutstandingPackets(
    const std::deque<OutstandingPacketWrapper>& outstandingPacketsIn) {
  maybeOutstandingPacketsRef = outstandingPacketsIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::setWriteCount(
    const uint64_t writeCountIn) {
  maybeWriteCount = writeCountIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::setLastPacketSentTime(
    const TimePoint& lastPacketSentTimeIn) {
  maybeLastPacketSentTime = lastPacketSentTimeIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::setLastPacketSentTime(
    const Optional<TimePoint>& maybeLastPacketSentTimeIn) {
  maybeLastPacketSentTime = maybeLastPacketSentTimeIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::setCwndInBytes(
    const Optional<uint64_t>& maybeCwndInBytesIn) {
  maybeCwndInBytes = maybeCwndInBytesIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::setWritableBytes(
    const Optional<uint64_t>& maybeWritableBytesIn) {
  maybeWritableBytes = maybeWritableBytesIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::setNumPacketsWritten(
    const uint64_t numPacketsWrittenIn) {
  maybeNumPacketsWritten = numPacketsWrittenIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::
    setNumAckElicitingPacketsWritten(
        const uint64_t numAckElicitingPacketsWrittenIn) {
  maybeNumAckElicitingPacketsWritten = numAckElicitingPacketsWrittenIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent::Builder&&
SocketObserverInterface::PacketsWrittenEvent::Builder::setNumBytesWritten(
    const uint64_t numBytesWrittenIn) {
  maybeNumBytesWritten = numBytesWrittenIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsWrittenEvent
SocketObserverInterface::PacketsWrittenEvent::Builder::build() && {
  return PacketsWrittenEvent(std::move(*this));
}

SocketObserverInterface::PacketsWrittenEvent::PacketsWrittenEvent(
    SocketObserverInterface::PacketsWrittenEvent::BuilderFields&& builderFields)
    : WriteEvent(builderFields),
      numPacketsWritten([&]() {
        MVCHECK(builderFields.maybeNumPacketsWritten.has_value());
        return builderFields.maybeNumPacketsWritten.value();
      }()),
      numAckElicitingPacketsWritten([&]() {
        MVCHECK(builderFields.maybeNumAckElicitingPacketsWritten.has_value());
        return builderFields.maybeNumAckElicitingPacketsWritten.value();
      }()),
      numBytesWritten([&]() {
        MVCHECK(builderFields.maybeNumBytesWritten.has_value());
        return builderFields.maybeNumBytesWritten.value();
      }()) {}

SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder::
    setPacketReceiveTime(const TimePoint packetReceiveTimeIn) {
  maybePacketReceiveTime = packetReceiveTimeIn;
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder::
    setPacketSoftwareRxTimestamp(
        const std::chrono::system_clock::time_point
            packetSoftwareRxTimestampIn) {
  maybePacketSoftwareRxTimestamp = packetSoftwareRxTimestampIn;
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder::
    setPacketNumBytes(const uint64_t packetNumBytesIn) {
  maybePacketNumBytes = packetNumBytesIn;
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder::
    setPacketTos(const uint8_t tosIn) {
  maybePacketTos = tosIn;
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket
SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::Builder::
    build() && {
  return ReceivedUdpPacket(std::move(*this));
}

SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::
    ReceivedUdpPacket(
        SocketObserverInterface::UdpPacketsReceivedEvent::ReceivedUdpPacket::
            BuilderFields&& builderFields)
    : packetReceiveTime([&]() {
        MVCHECK(builderFields.maybePacketReceiveTime.has_value());
        return builderFields.maybePacketReceiveTime.value();
      }()),
      packetNumBytes([&]() {
        MVCHECK(builderFields.maybePacketNumBytes.has_value());
        return builderFields.maybePacketNumBytes.value();
      }()),
      packetTos([&]() {
        MVCHECK(builderFields.maybePacketTos.has_value());
        return builderFields.maybePacketTos.value();
      }()),
      maybePacketSoftwareRxTimestamp(
          builderFields.maybePacketSoftwareRxTimestamp) {}

SocketObserverInterface::UdpPacketsReceivedEvent::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::Builder::setReadCount(
    const uint64_t readCountIn) {
  maybeReadCount = readCountIn;
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::Builder::setReceiveLoopTime(
    const TimePoint receiveLoopTimeIn) {
  maybeReceiveLoopTime = receiveLoopTimeIn;
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::Builder::
    setNumPacketsReceived(const uint64_t numPacketsReceivedIn) {
  maybeNumPacketsReceived = numPacketsReceivedIn;
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::Builder::setNumBytesReceived(
    const uint64_t numBytesReceivedIn) {
  maybeNumBytesReceived = numBytesReceivedIn;
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent::Builder&&
SocketObserverInterface::UdpPacketsReceivedEvent::Builder::addReceivedUdpPacket(
    ReceivedUdpPacket&& packetIn) {
  receivedPackets.emplace_back(packetIn);
  return std::move(*this);
}

SocketObserverInterface::UdpPacketsReceivedEvent
SocketObserverInterface::UdpPacketsReceivedEvent::Builder::build() && {
  return UdpPacketsReceivedEvent(std::move(*this));
}

SocketObserverInterface::UdpPacketsReceivedEvent::UdpPacketsReceivedEvent(
    SocketObserverInterface::UdpPacketsReceivedEvent::BuilderFields&&
        builderFields)
    : readCount([&]() {
        MVCHECK(builderFields.maybeReadCount.has_value());
        return builderFields.maybeReadCount.value();
      }()),
      receiveLoopTime([&]() {
        MVCHECK(builderFields.maybeReceiveLoopTime.has_value());
        return builderFields.maybeReceiveLoopTime.value();
      }()),
      numPacketsReceived([&]() {
        MVCHECK(builderFields.maybeNumPacketsReceived.has_value());
        return builderFields.maybeNumPacketsReceived.value();
      }()),
      numBytesReceived([&]() {
        MVCHECK(builderFields.maybeNumBytesReceived.has_value());
        return builderFields.maybeNumBytesReceived.value();
      }()),
      receivedPackets(std::move(builderFields.receivedPackets)) {
  MVCHECK_EQ(numPacketsReceived, receivedPackets.size());
}

SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder&&
SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder::
    setPacketNum(const PacketNum packetNumIn) {
  maybePacketNum = packetNumIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder&&
SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder::
    setPacketNumberSpace(const PacketNumberSpace packetNumberSpaceIn) {
  maybePacketNumberSpace = packetNumberSpaceIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder&&
SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder::setDatagram(
    const ReceivedUdpPacket::ReadPosition datagramIn) {
  maybeDatagram = datagramIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder&&
SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder::setTimings(
    const ReceivedUdpPacket::Timings& timingsIn) {
  maybeTimings = timingsIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::PacketInfo
SocketObserverInterface::PacketsReceivedEvent::PacketInfo::Builder::build() && {
  return PacketInfo(std::move(*this));
}

SocketObserverInterface::PacketsReceivedEvent::PacketInfo::PacketInfo(
    SocketObserverInterface::PacketsReceivedEvent::PacketInfo::BuilderFields&&
        builderFields)
    : packetNum([&]() {
        MVCHECK(builderFields.maybePacketNum.has_value());
        return builderFields.maybePacketNum.value();
      }()),
      packetNumberSpace([&]() {
        MVCHECK(builderFields.maybePacketNumberSpace.has_value());
        return builderFields.maybePacketNumberSpace.value();
      }()),
      datagram([&]() {
        MVCHECK(builderFields.maybeDatagram.has_value());
        return builderFields.maybeDatagram.value();
      }()),
      timings([&]() {
        MVCHECK(builderFields.maybeTimings.has_value());
        return std::move(builderFields.maybeTimings.value());
      }()) {}

namespace {

void addOtherFrameDetails(
    Optional<SocketObserverInterface::PacketsReceivedEvent::FrameDetailsVec>&
        maybeFrameDetails,
    const QuicFrame& frame) {
  if (!maybeFrameDetails) {
    return;
  }
  const auto* simpleFrame = frame.asQuicSimpleFrame();
  maybeFrameDetails->emplace_back(
      SocketObserverInterface::PacketsReceivedEvent::OtherFrameDetails(
          frame.type(),
          simpleFrame ? Optional<QuicSimpleFrame::Type>(simpleFrame->type())
                      : std::nullopt));
}

} // namespace

SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder&&
SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder::
    setPacketInfo(PacketInfo&& packetInfoIn) {
  maybePacketInfo.emplace(std::move(packetInfoIn));
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder&&
SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder::
    enableFrameDetails() {
  if (!maybeFrameDetails) {
    maybeFrameDetails.emplace();
  }
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder&&
SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder::
    addFrame(const QuicFrame& frame) {
  switch (frame.type()) {
    case QuicFrame::Type::PaddingFrame:
      frameKinds.add(FrameKind::Padding);
      if (maybeFrameDetails) {
        maybeFrameDetails->emplace_back(
            PaddingFrameDetails(frame.asPaddingFrame()->numFrames));
      }
      break;
    case QuicFrame::Type::ReadAckFrame:
      frameKinds.add(FrameKind::Ack);
      if (maybeFrameDetails) {
        maybeFrameDetails->emplace_back(
            AckFrameDetails(frame.asReadAckFrame()->frameType));
      }
      break;
    case QuicFrame::Type::ReadCryptoFrame:
      frameKinds.add(FrameKind::Crypto);
      addOtherFrameDetails(maybeFrameDetails, frame);
      break;
    case QuicFrame::Type::PingFrame:
      frameKinds.add(FrameKind::Ping);
      addOtherFrameDetails(maybeFrameDetails, frame);
      break;
    case QuicFrame::Type::RstStreamFrame:
    case QuicFrame::Type::ConnectionCloseFrame:
    case QuicFrame::Type::MaxDataFrame:
    case QuicFrame::Type::MaxStreamDataFrame:
    case QuicFrame::Type::DataBlockedFrame:
    case QuicFrame::Type::StreamDataBlockedFrame:
    case QuicFrame::Type::StreamsBlockedFrame:
    case QuicFrame::Type::ReadNewTokenFrame:
    case QuicFrame::Type::QuicSimpleFrame:
    case QuicFrame::Type::NoopFrame:
    case QuicFrame::Type::DatagramFrame:
    case QuicFrame::Type::ImmediateAckFrame:
      frameKinds.add(FrameKind::Other);
      addOtherFrameDetails(maybeFrameDetails, frame);
      break;
    case QuicFrame::Type::ReadStreamFrame:
    case QuicFrame::Type::TimestampFrame:
      MVCHECK(false, "use addStreamFrame or addTimestampFrame");
  }
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder&&
SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder::
    addStreamFrame(
        const ReadStreamFrame& frame,
        const NewStreamBytes& newBytes) {
  frameKinds.add(FrameKind::Stream);
  const uint64_t len = frame.data ? frame.data->computeChainDataLength() : 0;
  auto& details = detailsPerStream[frame.streamId];
  if (len > 0) {
    (void)details.streamIntervals.tryInsert(
        frame.offset, frame.offset + len - 1);
  }
  details.streamBytesReceived += len;
  details.newStreamBytesReceived += newBytes.numBytes;
  if (newBytes.maybeFirstOffset &&
      (!details.maybeFirstNewStreamByteOffset ||
       *newBytes.maybeFirstOffset < *details.maybeFirstNewStreamByteOffset)) {
    details.maybeFirstNewStreamByteOffset = *newBytes.maybeFirstOffset;
  }
  if (maybeFrameDetails) {
    maybeFrameDetails->emplace_back(
        StreamFrameDetails(frame.streamId, frame.offset, len, frame.fin));
  }
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder&&
SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder::
    addTimestampFrame(const TimestampFrame& frame, const uint8_t exponent) {
  frameKinds.add(FrameKind::Timestamp);
  if (maybeTimestamp) {
    anomalies.add(PacketAnomaly::MultipleTimestampFrames);
  }
  const ScaledMicroseconds timestamp(
      std::chrono::microseconds(frame.timestamp), exponent);
  maybeTimestamp.emplace(timestamp);
  if (maybeFrameDetails) {
    maybeFrameDetails->emplace_back(TimestampFrameDetails(timestamp));
  }
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket
SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder::
    build() && {
  return ProcessedPacket(std::move(*this));
}

SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::ProcessedPacket(
    SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::
        BuilderFields&& builderFields)
    : packetInfo([&]() {
        MVCHECK(builderFields.maybePacketInfo.has_value());
        return std::move(builderFields.maybePacketInfo.value());
      }()),
      frameKinds(builderFields.frameKinds),
      maybeTimestamp(builderFields.maybeTimestamp),
      detailsPerStream(std::move(builderFields.detailsPerStream)),
      maybeFrameDetails(std::move(builderFields.maybeFrameDetails)),
      anomalies(builderFields.anomalies) {}

SocketObserverInterface::PacketsReceivedEvent::IgnoredPacket::Builder&&
SocketObserverInterface::PacketsReceivedEvent::IgnoredPacket::Builder::
    setPacketInfo(PacketInfo&& packetInfoIn) {
  maybePacketInfo.emplace(std::move(packetInfoIn));
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::IgnoredPacket::Builder&&
SocketObserverInterface::PacketsReceivedEvent::IgnoredPacket::Builder::
    setDropReason(const PacketDropReason dropReasonIn) {
  maybeDropReason = dropReasonIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::IgnoredPacket
SocketObserverInterface::PacketsReceivedEvent::IgnoredPacket::Builder::
    build() && {
  return IgnoredPacket(std::move(*this));
}

SocketObserverInterface::PacketsReceivedEvent::IgnoredPacket::IgnoredPacket(
    SocketObserverInterface::PacketsReceivedEvent::IgnoredPacket::
        BuilderFields&& builderFields)
    : packetInfo([&]() {
        MVCHECK(builderFields.maybePacketInfo.has_value());
        return std::move(builderFields.maybePacketInfo.value());
      }()),
      dropReason([&]() {
        MVCHECK(builderFields.maybeDropReason.has_value());
        return builderFields.maybeDropReason.value();
      }()) {}

// moving a packet, as the event and its builder do, must not copy its details
static_assert(std::is_nothrow_move_constructible_v<
              SocketObserverInterface::PacketsReceivedEvent::ReceivedPacket>);

SocketObserverInterface::PacketsReceivedEvent::Builder&&
SocketObserverInterface::PacketsReceivedEvent::Builder::setReadCount(
    const uint64_t readCountIn) {
  maybeReadCount = readCountIn;
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::Builder&&
SocketObserverInterface::PacketsReceivedEvent::Builder::addReceivedPacket(
    ProcessedPacket::Builder&& packetIn) {
  receivedPackets.emplace_back(
      std::in_place_type<ProcessedPacket>, std::move(packetIn));
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent::Builder&&
SocketObserverInterface::PacketsReceivedEvent::Builder::addReceivedPacket(
    IgnoredPacket::Builder&& packetIn) {
  receivedPackets.emplace_back(
      std::in_place_type<IgnoredPacket>, std::move(packetIn));
  return std::move(*this);
}

SocketObserverInterface::PacketsReceivedEvent
SocketObserverInterface::PacketsReceivedEvent::Builder::build() && {
  return PacketsReceivedEvent(std::move(*this));
}

SocketObserverInterface::PacketsReceivedEvent::PacketsReceivedEvent(
    SocketObserverInterface::PacketsReceivedEvent::BuilderFields&&
        builderFields)
    : readCount([&]() {
        MVCHECK(builderFields.maybeReadCount.has_value());
        return builderFields.maybeReadCount.value();
      }()),
      receivedPackets(std::move(builderFields.receivedPackets)) {}

SocketObserverInterface::AcksProcessedEvent::Builder&&
SocketObserverInterface::AcksProcessedEvent::Builder::setAckEvents(
    const std::vector<AckEvent>& ackEventsIn) {
  maybeAckEventsRef = ackEventsIn;
  return std::move(*this);
}

SocketObserverInterface::AcksProcessedEvent
SocketObserverInterface::AcksProcessedEvent::Builder::build() && {
  return AcksProcessedEvent(*this);
}

SocketObserverInterface::AcksProcessedEvent::AcksProcessedEvent(
    SocketObserverInterface::AcksProcessedEvent::BuilderFields builderFields)
    : ackEvents([&]() {
        MVCHECK(builderFields.maybeAckEventsRef.has_value());
        return builderFields.maybeAckEventsRef.value();
      }()) {}

SocketObserverInterface::SendFlowControlEvent::Builder&&
SocketObserverInterface::SendFlowControlEvent::Builder::setStreamId(
    const StreamId streamIdIn) {
  maybeStreamId = streamIdIn;
  return std::move(*this);
}

SocketObserverInterface::SendFlowControlEvent::Builder&&
SocketObserverInterface::SendFlowControlEvent::Builder::setPeerMaxOffset(
    const uint64_t peerMaxOffsetIn) {
  maybePeerMaxOffset = peerMaxOffsetIn;
  return std::move(*this);
}

SocketObserverInterface::SendFlowControlEvent::Builder&&
SocketObserverInterface::SendFlowControlEvent::Builder::setTime(
    const TimePoint timeIn) {
  maybeTime = timeIn;
  return std::move(*this);
}

SocketObserverInterface::SendFlowControlEvent
SocketObserverInterface::SendFlowControlEvent::Builder::build() && {
  return SendFlowControlEvent(std::move(*this));
}

SocketObserverInterface::SendFlowControlEvent::SendFlowControlEvent(
    SocketObserverInterface::SendFlowControlEvent::BuilderFields&&
        builderFields)
    : maybeStreamId(builderFields.maybeStreamId),
      peerMaxOffset([&]() {
        MVCHECK(builderFields.maybePeerMaxOffset.has_value());
        return builderFields.maybePeerMaxOffset.value();
      }()),
      time([&]() {
        MVCHECK(builderFields.maybeTime.has_value());
        return builderFields.maybeTime.value();
      }()) {}

SocketObserverInterface::ConnectionMigrationEvent::Builder&&
SocketObserverInterface::ConnectionMigrationEvent::Builder::setTime(
    const TimePoint timeIn) {
  maybeTime = timeIn;
  return std::move(*this);
}

SocketObserverInterface::ConnectionMigrationEvent::Builder&&
SocketObserverInterface::ConnectionMigrationEvent::Builder::setOldPathId(
    const PathIdType oldPathIdIn) {
  maybeOldPathId = oldPathIdIn;
  return std::move(*this);
}

SocketObserverInterface::ConnectionMigrationEvent::Builder&&
SocketObserverInterface::ConnectionMigrationEvent::Builder::setNewPathId(
    const PathIdType newPathIdIn) {
  maybeNewPathId = newPathIdIn;
  return std::move(*this);
}

SocketObserverInterface::ConnectionMigrationEvent::Builder&&
SocketObserverInterface::ConnectionMigrationEvent::Builder::setIsIntentional(
    const bool isIntentionalIn) {
  maybeIsIntentional = isIntentionalIn;
  return std::move(*this);
}

SocketObserverInterface::ConnectionMigrationEvent::Builder&&
SocketObserverInterface::ConnectionMigrationEvent::Builder::setIsNatRebinding(
    const bool isNatRebindingIn) {
  maybeIsNatRebinding = isNatRebindingIn;
  return std::move(*this);
}

SocketObserverInterface::ConnectionMigrationEvent::Builder&&
SocketObserverInterface::ConnectionMigrationEvent::Builder::setIsFallback(
    const bool isFallbackIn) {
  maybeIsFallback = isFallbackIn;
  return std::move(*this);
}

SocketObserverInterface::ConnectionMigrationEvent
SocketObserverInterface::ConnectionMigrationEvent::Builder::build() && {
  return ConnectionMigrationEvent(std::move(*this));
}

SocketObserverInterface::ConnectionMigrationEvent::ConnectionMigrationEvent(
    SocketObserverInterface::ConnectionMigrationEvent::BuilderFields&&
        builderFields)
    : time([&]() {
        MVCHECK(builderFields.maybeTime.has_value());
        return builderFields.maybeTime.value();
      }()),
      oldPathId([&]() {
        MVCHECK(builderFields.maybeOldPathId.has_value());
        return builderFields.maybeOldPathId.value();
      }()),
      newPathId([&]() {
        MVCHECK(builderFields.maybeNewPathId.has_value());
        return builderFields.maybeNewPathId.value();
      }()),
      isIntentional([&]() {
        MVCHECK(builderFields.maybeIsIntentional.has_value());
        return builderFields.maybeIsIntentional.value();
      }()),
      isNatRebinding([&]() {
        MVCHECK(builderFields.maybeIsNatRebinding.has_value());
        return builderFields.maybeIsNatRebinding.value();
      }()),
      isFallback([&]() {
        MVCHECK(builderFields.maybeIsFallback.has_value());
        return builderFields.maybeIsFallback.value();
      }()) {
  MVCHECK(!(isFallback && (isIntentional || isNatRebinding)));
}

} // namespace quic
