/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/QuicConstants.h>
#include <quic/QuicException.h>
#include <quic/common/FunctionRef.h>
#include <quic/common/IntervalSet.h>
#include <quic/common/NetworkData.h>
#include <quic/state/AckEvent.h>
#include <quic/state/OutstandingPacket.h>
#include <quic/state/QuicStreamUtilities.h>

#include <deque>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace quic {
class QuicEventBase;
}

namespace quic {
class QuicSocketLite;
class QuicTransportBase;

/**
 * Observer of socket events.
 */
class SocketObserverInterface {
 public:
  enum class Events {
    evbEvents = 1,
    packetsWrittenEvents = 2,
    appRateLimitedEvents = 3,
    rttSamples = 4,
    lossEvents = 5,
    spuriousLossEvents = 6,
    knobFrameEvents = 8,
    streamEvents = 9,
    acksProcessedEvents = 10,
    udpPacketsReceivedEvents = 11,
    l4sWeightUpdatedEvents = 12,
    pacingRateUpdatedEvents = 13,
    packetsReceivedEvents = 14,
    // Adds per-frame details to PacketsReceivedEvent while any observer
    // enables packetsReceivedEvents. The transport builds one event per read
    // for all observers, so every observer of the event gets the details.
    packetsReceivedFrameDetails = 15,
    sendFlowControlEvents = 16,
    streamSendBufferEvents = 17,
    connectionMigrationEvents = 18,
  };
  virtual ~SocketObserverInterface() = default;

  /**
   * Event structures.
   */

  struct CloseStartedEvent {
    // Error code provided when close() or closeNow() called.
    //
    // The presence of an error code does NOT indicate that a "problem" caused
    // the socket to close, since an error code can be an application timeout.
    Optional<QuicError> maybeCloseReason;

    // Default equality comparator available in C++20.
    //
    // mvfst currently supports C++17 onwards. However, we can enable this for
    // unit tests and other code that we expect to run in C++20.
#if FOLLY_CPLUSPLUS >= 202002L
    friend bool operator==(const CloseStartedEvent&, const CloseStartedEvent&) =
        default;
#elif defined(_WIN32)
    friend auto operator!=(
        const CloseStartedEvent& right,
        const CloseStartedEvent& left) {
      return right.maybeCloseReason != left.maybeCloseReason;
    }

    friend auto operator==(
        const CloseStartedEvent& right,
        const CloseStartedEvent& left) {
      return right.maybeCloseReason == left.maybeCloseReason;
    }
#endif
  };

  struct ClosingEvent {
    // Default equality comparator available in C++20.
    //
    // mvfst currently supports C++17 onwards. However, we can enable this for
    // unit tests and other code that we expect to run in C++20.
#if FOLLY_CPLUSPLUS >= 202002L
    friend auto operator<=>(const ClosingEvent&, const ClosingEvent&) = default;
#endif
  };

  struct WriteEvent {
    [[nodiscard]] const std::deque<OutstandingPacketWrapper>&
    getOutstandingPackets() const {
      return outstandingPackets;
    }

    // Reference to the current list of outstanding packets.
    const std::deque<OutstandingPacketWrapper>& outstandingPackets;

    // Monotonically increasing number assigned to each write operation.
    const uint64_t writeCount;

    // Timestamp when packet was last written.
    const Optional<TimePoint> maybeLastPacketSentTime;

    // CWND in bytes.
    //
    // Optional to handle cases where congestion controller not used.
    const Optional<uint64_t> maybeCwndInBytes;

    // Writable bytes.
    //
    // Optional to handle cases where congestion controller not used.
    const Optional<uint64_t> maybeWritableBytes;

    struct BuilderFields {
      Optional<
          std::reference_wrapper<const std::deque<OutstandingPacketWrapper>>>
          maybeOutstandingPacketsRef;
      Optional<uint64_t> maybeWriteCount;
      Optional<TimePoint> maybeLastPacketSentTime;
      Optional<uint64_t> maybeCwndInBytes;
      Optional<uint64_t> maybeWritableBytes;
      explicit BuilderFields() = default;
    };

    struct Builder : public BuilderFields {
      Builder&& setOutstandingPackets(
          const std::deque<OutstandingPacketWrapper>& outstandingPacketsIn);
      Builder&& setWriteCount(const uint64_t writeCountIn);
      Builder&& setLastPacketSentTime(const TimePoint& lastPacketSentTimeIn);
      Builder&& setLastPacketSentTime(
          const Optional<TimePoint>& maybeLastPacketSentTimeIn);
      Builder&& setCwndInBytes(const Optional<uint64_t>& maybeCwndInBytesIn);
      Builder&& setWritableBytes(
          const Optional<uint64_t>& maybeWritableBytesIn);
      WriteEvent build() &&;
      explicit Builder() = default;
    };

    // Do not support copy or move given that outstanding packets is a ref.
    WriteEvent(WriteEvent&&) = delete;
    WriteEvent& operator=(const WriteEvent&) = delete;
    WriteEvent& operator=(WriteEvent&& rhs) = delete;

    // Use builder to construct.
    explicit WriteEvent(const BuilderFields& builderFields);

   protected:
    // Allow QuicTransportBase to use the copy constructor for enqueuing
    friend class QuicTransportBase;
    WriteEvent(const WriteEvent&) = default;
  };

  struct AppLimitedEvent : public WriteEvent {
    struct Builder : public WriteEvent::BuilderFields {
      Builder&& setOutstandingPackets(
          const std::deque<OutstandingPacketWrapper>& outstandingPacketsIn);
      Builder&& setWriteCount(const uint64_t writeCountIn);
      Builder&& setLastPacketSentTime(const TimePoint& lastPacketSentTimeIn);
      Builder&& setLastPacketSentTime(
          const Optional<TimePoint>& maybeLastPacketSentTimeIn);
      Builder&& setCwndInBytes(const Optional<uint64_t>& maybeCwndInBytesIn);
      Builder&& setWritableBytes(
          const Optional<uint64_t>& maybeWritableBytesIn);
      AppLimitedEvent build() &&;
      explicit Builder() = default;
    };

    // Use builder to construct.
    explicit AppLimitedEvent(BuilderFields&& builderFields);
  };

  struct PacketsWrittenEvent : public WriteEvent {
    /**
     * For each new OutstandingPacketWrapper (ACK eliciting packet), invoke
     * function.
     */
    void invokeForEachNewOutstandingPacketOrdered(
        FunctionRef<void(const OutstandingPacketWrapper&)> fn) const;

    // Number of packets just written, including ACK eliciting packets.
    const uint64_t numPacketsWritten;

    // Number of ACK eliciting packets written.
    // These packets will appear in outstandingPackets.
    const uint64_t numAckElicitingPacketsWritten;

    // Number of bytes written.
    const uint64_t numBytesWritten;

    struct BuilderFields : public WriteEvent::BuilderFields {
      Optional<uint64_t> maybeNumPacketsWritten;
      Optional<uint64_t> maybeNumAckElicitingPacketsWritten;
      Optional<uint64_t> maybeNumBytesWritten;
      explicit BuilderFields() = default;
    };

    struct Builder : public BuilderFields {
      Builder&& setOutstandingPackets(
          const std::deque<OutstandingPacketWrapper>& outstandingPacketsIn);
      Builder&& setWriteCount(const uint64_t writeCountIn);
      Builder&& setLastPacketSentTime(const TimePoint& lastPacketSentTimeIn);
      Builder&& setLastPacketSentTime(
          const Optional<TimePoint>& maybeLastPacketSentTimeIn);
      Builder&& setNumPacketsWritten(const uint64_t numPacketsWrittenIn);
      Builder&& setNumAckElicitingPacketsWritten(
          const uint64_t numAckElicitingPacketsWrittenIn);
      Builder&& setNumBytesWritten(const uint64_t numBytesWrittenIn);
      Builder&& setCwndInBytes(const Optional<uint64_t>& maybeCwndInBytesIn);
      Builder&& setWritableBytes(
          const Optional<uint64_t>& maybeWritableBytesIn);
      PacketsWrittenEvent build() &&;
      explicit Builder() = default;
    };

    // Use builder to construct.
    explicit PacketsWrittenEvent(BuilderFields&& builderFields);
  };

  struct UdpPacketsReceivedEvent {
    /**
     * Packet received.
     */
    struct ReceivedUdpPacket {
      // Packet receive timestamp.
      //
      // If socket receive (RX) timestamps are used this will be the timestamp
      // provided by the kernel mapped to the steady_clock timespace and made
      // later than or equal to previous timestamps.
      const TimePoint packetReceiveTime;

      // Number of bytes in the received packet.
      const uint64_t packetNumBytes;

      // TOS value
      const uint8_t packetTos;

      // Socket RX timestamp, in system clock time.
      const Optional<std::chrono::system_clock::time_point>
          maybePacketSoftwareRxTimestamp;

      struct BuilderFields {
        Optional<TimePoint> maybePacketReceiveTime;
        Optional<std::chrono::system_clock::time_point>
            maybePacketSoftwareRxTimestamp;
        Optional<uint64_t> maybePacketNumBytes;
        Optional<uint8_t> maybePacketTos;
        explicit BuilderFields() = default;
      };

      struct Builder : public BuilderFields {
        Builder&& setPacketReceiveTime(const TimePoint packetReceiveTimeIn);
        Builder&& setPacketSoftwareRxTimestamp(
            const std::chrono::system_clock::time_point
                packetSoftwareRxTimestampIn);
        Builder&& setPacketNumBytes(const uint64_t packetNumBytesIn);
        Builder&& setPacketTos(const uint8_t packettos);
        ReceivedUdpPacket build() &&;
        explicit Builder() = default;
      };

      // Use builder to construct.
      explicit ReceivedUdpPacket(BuilderFields&& builderFields);
    };

    // Count of the read, the onNetworkData() call, that reported the packets;
    // see QuicConnectionStateBase::readCount. A read that only replays
    // datagrams the server buffered has no UdpPacketsReceivedEvent, so the
    // counts in these events can skip values.
    const uint64_t readCount;

    // Receive loop timestamp.
    const TimePoint receiveLoopTime;

    // Number of packets received.
    const uint64_t numPacketsReceived;

    // Number of bytes received.
    const uint64_t numBytesReceived;

    // Details for each received packet.
    std::vector<ReceivedUdpPacket> receivedPackets;

    struct BuilderFields {
      Optional<uint64_t> maybeReadCount;
      Optional<TimePoint> maybeReceiveLoopTime;
      Optional<uint64_t> maybeNumPacketsReceived;
      Optional<uint64_t> maybeNumBytesReceived;
      std::vector<ReceivedUdpPacket> receivedPackets;
      explicit BuilderFields() = default;
    };

    struct Builder : public BuilderFields {
      Builder&& setReadCount(const uint64_t readCountIn);
      Builder&& setReceiveLoopTime(const TimePoint receiveLoopTimeIn);
      Builder&& setNumPacketsReceived(const uint64_t numPacketsReceivedIn);
      Builder&& setNumBytesReceived(const uint64_t numBytesReceivedIn);
      Builder&& addReceivedUdpPacket(ReceivedUdpPacket&& packetIn);
      UdpPacketsReceivedEvent build() &&;
      explicit Builder() = default;
    };

    // Use builder to construct.
    explicit UdpPacketsReceivedEvent(BuilderFields&& builderFields);
  };

  /**
   * Duration that the peer encoded in units of 2^exponent microseconds, as it
   * does for the value of a TIMESTAMP frame.
   *
   * The value the peer sent is value.count() >> exponent.
   */
  struct ScaledMicroseconds {
    explicit ScaledMicroseconds(
        const std::chrono::microseconds valueIn,
        const uint8_t exponentIn)
        : value(valueIn), exponent(exponentIn) {}

    // Duration decoded from the value the peer sent.
    const std::chrono::microseconds value;

    // Exponent the peer applied when it encoded the duration.
    const uint8_t exponent;

    // Precision of value: the duration the peer encoded is at least value and
    // less than value + resolution().
    [[nodiscard]] std::chrono::microseconds resolution() const {
      return std::chrono::microseconds(uint64_t{1} << exponent);
    }
  };

  struct PacketsReceivedEvent {
    /**
     * Kinds of frames a received packet can carry.
     */
    enum class FrameKind : uint8_t {
      Padding = 0,
      Ack = 1,
      Stream = 2,
      Crypto = 3,
      Timestamp = 4,
      Ping = 5,
      Other = 6,
    };
    // FrameKinds holds values below 8
    static_assert(static_cast<uint8_t>(FrameKind::Other) < 8);

    /**
     * Ways a packet departed from what the protocol expects. The transport
     * processes such a packet as it would any other, and the event still
     * records every frame.
     */
    enum class PacketAnomaly : uint8_t {
      // The packet carried more than one TIMESTAMP frame; maybeTimestamp is
      // the value of the last.
      MultipleTimestampFrames = 0,
    };
    // PacketAnomalies holds values below 8
    static_assert(
        static_cast<uint8_t>(PacketAnomaly::MultipleTimestampFrames) < 8);

    /**
     * Set of values of an enum whose values are below 8: bit N of bits() is
     * set when the set contains the value N. Each enum it holds asserts the
     * bound next to its last value.
     */
    template <typename Enum>
    class EnumSet {
     public:
      void add(Enum value) {
        bits_ |= bit(value);
      }

      [[nodiscard]] bool contains(Enum value) const {
        return (bits_ & bit(value)) != 0;
      }

      [[nodiscard]] uint8_t bits() const {
        return bits_;
      }

      bool operator==(const EnumSet& rhs) const {
        return bits_ == rhs.bits_;
      }

     private:
      static constexpr uint8_t bit(Enum value) {
        return static_cast<uint8_t>(1U << static_cast<uint8_t>(value));
      }

      uint8_t bits_{0};
    };

    using FrameKinds = EnumSet<FrameKind>;
    using PacketAnomalies = EnumSet<PacketAnomaly>;

    /**
     * STREAM data a packet carried for one stream; the receive-side
     * counterpart of OutstandingPacketMetadata::StreamDetails.
     *
     * A byte is new if the stream had not received it before, so a byte
     * repeated within the packet is new at most once. Data that the transport
     * discards, for a stream that is closed for receiving or whose ingress the
     * application retired, is never new.
     */
    struct StreamDetails {
      template <class T>
      using IntervalSetVec = SmallVec<T, 1 /* stack size */>;
      using StreamIntervals = IntervalSet<uint64_t, 1, IntervalSetVec>;

      // Stream offsets carried by the packet, as inclusive intervals.
      StreamIntervals streamIntervals;

      // Stream bytes carried by the packet, counting repeats.
      uint64_t streamBytesReceived{0};

      // Stream bytes carried by the packet that were new.
      uint64_t newStreamBytesReceived{0};

      // Offset of the packet's first new stream byte.
      OptionalIntegral<uint64_t> maybeFirstNewStreamByteOffset;
    };

    using DetailsPerStream = InlineMap<StreamId, StreamDetails, 1>;

    /**
     * Bytes of a STREAM frame that its stream had not received before the
     * frame.
     */
    struct NewStreamBytes {
      uint64_t numBytes{0};

      // Lowest offset among the new bytes.
      OptionalIntegral<uint64_t> maybeFirstOffset;
    };

    /**
     * Per-frame details, recorded in packet order only when an observer
     * enables Events::packetsReceivedFrameDetails. Kinds without details of
     * their own, such as CRYPTO and PING, are OtherFrameDetails.
     */
    struct AckFrameDetails {
      explicit AckFrameDetails(const quic::FrameType frameTypeIn)
          : frameType(frameTypeIn) {}

      // Wire frame type, such as ACK, ACK_ECN or ACK_RECEIVE_TIMESTAMPS.
      const quic::FrameType frameType;
    };

    struct StreamFrameDetails {
      explicit StreamFrameDetails(
          const StreamId streamIdIn,
          const uint64_t offsetIn,
          const uint64_t lengthIn,
          const bool finIn)
          : streamId(streamIdIn),
            offset(offsetIn),
            length(lengthIn),
            fin(finIn) {}

      const StreamId streamId;
      const uint64_t offset;
      const uint64_t length;
      const bool fin;
    };

    struct PaddingFrameDetails {
      explicit PaddingFrameDetails(const uint16_t numBytesIn)
          : numBytes(numBytesIn) {}

      // Size of a run of consecutive PADDING frames, which are one byte each.
      const uint16_t numBytes;
    };

    struct TimestampFrameDetails {
      explicit TimestampFrameDetails(ScaledMicroseconds timestampIn)
          : timestamp(timestampIn) {}

      const ScaledMicroseconds timestamp;
    };

    struct OtherFrameDetails {
      explicit OtherFrameDetails(
          QuicFrame::Type frameTypeIn,
          Optional<QuicSimpleFrame::Type> maybeSimpleFrameTypeIn)
          : frameType(frameTypeIn),
            maybeSimpleFrameType(maybeSimpleFrameTypeIn) {}

      const QuicFrame::Type frameType;

      // Set when frameType is QuicSimpleFrame.
      Optional<QuicSimpleFrame::Type> maybeSimpleFrameType;
    };

    using FrameDetails = std::variant<
        AckFrameDetails,
        StreamFrameDetails,
        TimestampFrameDetails,
        PaddingFrameDetails,
        OtherFrameDetails>;

    // Most packets carry a few frames, which then need no allocation.
    using FrameDetailsVec = SmallVec<FrameDetails, 4 /* stack size */>;

    /**
     * Identity and arrival of a received QUIC packet.
     */
    struct PacketInfo {
      const PacketNum packetNum;
      const PacketNumberSpace packetNumberSpace;

      // Datagram that carried the packet: the read that reported it in a
      // UdpPacketsReceivedEvent and its index among that event's packets.
      const quic::ReceivedUdpPacket::ReadPosition datagram;

      // Timings of that datagram.
      quic::ReceivedUdpPacket::Timings timings;

      struct BuilderFields {
        Optional<PacketNum> maybePacketNum;
        Optional<PacketNumberSpace> maybePacketNumberSpace;
        Optional<quic::ReceivedUdpPacket::ReadPosition> maybeDatagram;
        Optional<quic::ReceivedUdpPacket::Timings> maybeTimings;
        explicit BuilderFields() = default;
      };

      struct Builder : public BuilderFields {
        Builder&& setPacketNum(const PacketNum packetNumIn);
        Builder&& setPacketNumberSpace(
            const PacketNumberSpace packetNumberSpaceIn);
        Builder&& setDatagram(
            const quic::ReceivedUdpPacket::ReadPosition datagramIn);
        Builder&& setTimings(const quic::ReceivedUdpPacket::Timings& timingsIn);
        PacketInfo build() &&;
        explicit Builder() = default;
      };

      // Use builder to construct.
      explicit PacketInfo(BuilderFields&& builderFields);
    };

    /**
     * QUIC packet that the transport decrypted, decoded and processed.
     *
     * A CONNECTION_CLOSE frame ends the packet's processing, so nothing after
     * it in the packet is recorded.
     *
     * ACK frame contents are in the AckEvent with the same packetNumberSpace
     * whose ackFramePacketNum is this packet's packetNum. acksProcessed does
     * not deliver that AckEvent when the read closes the connection.
     */
    struct ProcessedPacket {
      PacketInfo packetInfo;

      // Kinds of frames the packet carried.
      const FrameKinds frameKinds;

      // Value of the packet's TIMESTAMP frame, the last if it carried several.
      Optional<ScaledMicroseconds> maybeTimestamp;

      // STREAM data, by stream.
      DetailsPerStream detailsPerStream;

      // Every frame in packet order, if any observer enabled
      // Events::packetsReceivedFrameDetails.
      Optional<FrameDetailsVec> maybeFrameDetails;

      const PacketAnomalies anomalies;

      struct BuilderFields {
        Optional<PacketInfo> maybePacketInfo;
        FrameKinds frameKinds;
        Optional<ScaledMicroseconds> maybeTimestamp;
        DetailsPerStream detailsPerStream;
        Optional<FrameDetailsVec> maybeFrameDetails;
        PacketAnomalies anomalies;
        explicit BuilderFields() = default;
      };

      struct Builder : public BuilderFields {
        Builder&& setPacketInfo(PacketInfo&& packetInfoIn);

        // Records each frame added afterwards in maybeFrameDetails.
        Builder&& enableFrameDetails();

        // Adds a frame other than STREAM and TIMESTAMP, which carry data the
        // frame alone does not give: use addStreamFrame and addTimestampFrame.
        Builder&& addFrame(const QuicFrame& frame);

        Builder&& addStreamFrame(
            const ReadStreamFrame& frame,
            const NewStreamBytes& newBytes);

        // The codec has already decoded frame.timestamp with the peer's
        // exponent.
        Builder&& addTimestampFrame(
            const TimestampFrame& frame,
            const uint8_t exponent);

        ProcessedPacket build() &&;
        explicit Builder() = default;
      };

      // Use builder to construct.
      explicit ProcessedPacket(BuilderFields&& builderFields);
    };

    /**
     * QUIC packet that the transport decrypted but then ignored without
     * closing the connection, such as a duplicate.
     */
    struct IgnoredPacket {
      PacketInfo packetInfo;

      // Why the transport ignored the packet.
      const PacketDropReason dropReason;

      struct BuilderFields {
        Optional<PacketInfo> maybePacketInfo;
        Optional<PacketDropReason> maybeDropReason;
        explicit BuilderFields() = default;
      };

      struct Builder : public BuilderFields {
        Builder&& setPacketInfo(PacketInfo&& packetInfoIn);
        Builder&& setDropReason(const PacketDropReason dropReasonIn);
        IgnoredPacket build() &&;
        explicit Builder() = default;
      };

      // Use builder to construct.
      explicit IgnoredPacket(BuilderFields&& builderFields);
    };

    using ReceivedPacket = std::variant<ProcessedPacket, IgnoredPacket>;

    // Count of the read in which the transport handled these packets.
    const uint64_t readCount;

    // Packets in the order the transport handled them.
    std::vector<ReceivedPacket> receivedPackets;

    struct BuilderFields {
      Optional<uint64_t> maybeReadCount;
      std::vector<ReceivedPacket> receivedPackets;
      explicit BuilderFields() = default;
    };

    struct Builder : public BuilderFields {
      Builder&& setReadCount(const uint64_t readCountIn);
      // Builds the packet in place.
      Builder&& addReceivedPacket(ProcessedPacket::Builder&& packetIn);
      Builder&& addReceivedPacket(IgnoredPacket::Builder&& packetIn);
      PacketsReceivedEvent build() &&;
      explicit Builder() = default;
    };

    // Use builder to construct.
    explicit PacketsReceivedEvent(BuilderFields&& builderFields);
  };

  struct AcksProcessedEvent {
    [[nodiscard]] const std::vector<AckEvent>& getAckEvents() const {
      return ackEvents;
    }

    // Reference to last processed set of ack events.
    const std::vector<AckEvent>& ackEvents;

    struct BuilderFields {
      Optional<std::reference_wrapper<const std::vector<AckEvent>>>
          maybeAckEventsRef;
      explicit BuilderFields() = default;
    };

    struct Builder : public BuilderFields {
      Builder&& setAckEvents(const std::vector<AckEvent>& ackEventsIn);
      AcksProcessedEvent build() &&;
      explicit Builder() = default;
    };

    // Use builder to construct.
    explicit AcksProcessedEvent(BuilderFields builderFields);
  };

  struct LostPacket {
    explicit LostPacket(
        bool lostByTimeout,
        bool lostByReorderThreshold,
        quic::OutstandingPacketMetadata pktMetadata,
        quic::PacketNum packetNum,
        quic::PacketNumberSpace pnSpace)
        : lostByTimeout(lostByTimeout),
          lostByReorderThreshold(lostByReorderThreshold),
          packetMetadata(std::move(pktMetadata)),
          packetNum(packetNum),
          pnSpace(pnSpace) {}

    bool lostByTimeout{false};
    bool lostByReorderThreshold{false};
    const quic::OutstandingPacketMetadata packetMetadata;
    const quic::PacketNum packetNum;
    const quic::PacketNumberSpace pnSpace;
  };

  struct LossEvent {
    explicit LossEvent(TimePoint time = Clock::now()) : lossTime(time) {}

    bool hasPackets() {
      return lostPackets.size() > 0;
    }

    void addLostPacket(
        const quic::OutstandingPacketMetadata& pktMetadata,
        const quic::PacketNum packetNum,
        const quic::PacketNumberSpace pnSpace) {
      lostPackets.emplace_back(
          pktMetadata.lossTimeoutDividend.has_value(),
          pktMetadata.lossReorderDistance.has_value(),
          pktMetadata,
          packetNum,
          pnSpace);
    }

    const TimePoint lossTime;
    std::vector<LostPacket> lostPackets;
  };

  struct PacketRTT {
    explicit PacketRTT(
        TimePoint rcvTimeIn,
        std::chrono::microseconds rttSampleIn,
        std::chrono::microseconds ackDelayIn,
        const quic::OutstandingPacketWrapper& pkt)
        : rcvTime(rcvTimeIn),
          rttSample(rttSampleIn),
          ackDelay(ackDelayIn),
          metadata(pkt.metadata),
          lastAckedPacketInfo(pkt.lastAckedPacketInfo) {}

    TimePoint rcvTime;
    std::chrono::microseconds rttSample;
    std::chrono::microseconds ackDelay;
    const quic::OutstandingPacketMetadata metadata;
    const Optional<OutstandingPacketWrapper::LastAckedPacketInfo>
        lastAckedPacketInfo;
  };

  struct SpuriousLossEvent {
    explicit SpuriousLossEvent(const TimePoint rcvTimeIn = Clock::now())
        : rcvTime(rcvTimeIn) {}

    bool hasPackets() {
      return spuriousPackets.size() > 0;
    }

    void addSpuriousPacket(
        const quic::OutstandingPacketMetadata& pktMetadata,
        const quic::PacketNum packetNum,
        const quic::PacketNumberSpace pnSpace) {
      spuriousPackets.emplace_back(
          pktMetadata.lossTimeoutDividend.has_value(),
          pktMetadata.lossReorderDistance.has_value(),
          pktMetadata,
          packetNum,
          pnSpace);
    }

    const TimePoint rcvTime;
    std::vector<LostPacket> spuriousPackets;
  };

  struct KnobFrameEvent {
    explicit KnobFrameEvent(TimePoint rcvTimeIn, quic::KnobFrame knobFrame)
        : rcvTime(rcvTimeIn), knobFrame(std::move(knobFrame)) {}

    const TimePoint rcvTime;
    const quic::KnobFrame knobFrame;
  };

  struct StreamEvent {
    StreamEvent(
        const StreamId id,
        StreamInitiator initiator,
        StreamDirectionality directionality)
        : streamId(id),
          streamInitiator(initiator),
          streamDirectionality(directionality) {}

    const StreamId streamId;
    const StreamInitiator streamInitiator;
    const StreamDirectionality streamDirectionality;
  };

  using StreamOpenEvent = StreamEvent;
  using StreamCloseEvent = StreamEvent;

  struct L4sWeightUpdateEvent {
    explicit L4sWeightUpdateEvent(
        double l4sWeightIn,
        uint32_t newECT1EchoedIn,
        uint32_t newCEEchoedIn)
        : l4sWeight(l4sWeightIn),
          newECT1Echoed(newECT1EchoedIn),
          newCEEchoed(newCEEchoedIn) {}

    double l4sWeight;
    uint32_t newECT1Echoed;
    uint32_t newCEEchoed;
  };

  struct PacingRateUpdateEvent {
    explicit PacingRateUpdateEvent(
        uint64_t packetsPerInterval,
        std::chrono::microseconds interval)
        : packetsPerInterval(packetsPerInterval), interval(interval) {}

    uint64_t packetsPerInterval;
    std::chrono::microseconds interval;
  };

  /**
   * Sending new data on a stream or on the connection reached the peer's flow
   * control limit, or the peer raised a limit that sending had reached.
   */
  struct SendFlowControlEvent {
    // The stream, or unset for the connection-level limit.
    const Optional<StreamId> maybeStreamId;
    // The peer's limit: the max offset that sending reached, or the new max
    // offset that allows sending again.
    const uint64_t peerMaxOffset;
    // When the transport noticed the change.
    const TimePoint time;

    struct BuilderFields {
      Optional<StreamId> maybeStreamId;
      Optional<uint64_t> maybePeerMaxOffset;
      Optional<TimePoint> maybeTime;
      explicit BuilderFields() = default;
    };

    struct Builder : public BuilderFields {
      Builder&& setStreamId(const StreamId streamIdIn);
      Builder&& setPeerMaxOffset(const uint64_t peerMaxOffsetIn);
      Builder&& setTime(const TimePoint timeIn);
      SendFlowControlEvent build() &&;
      explicit Builder() = default;
    };

    // Use builder to construct.
    explicit SendFlowControlEvent(BuilderFields&& builderFields);
  };

  /**
   * The transport sent every byte the application had written to a stream
   * that the application has not ended, so the stream now waits for the
   * application.
   */
  struct StreamSendBufferDrainedEvent {
    StreamId streamId{0};
    // Stream bytes sent at least once: the stream's next offset to write.
    uint64_t streamOffset{0};
    // The peer's flow-control limit on the stream. When it equals
    // streamOffset, new data would also wait for the peer.
    uint64_t peerMaxOffset{0};
    // The packet that carried the last byte.
    PacketNum packetNum{0};
    // When that packet was written.
    TimePoint time;
  };

  /**
   * Connection migration occurred on the socket, either a forward migration to
   * a new path or a server fallback reversion to a previously validated path.
   */
  struct ConnectionMigrationEvent {
    // When the connection migration occurred.
    const TimePoint time;
    // Path ID before the migration.
    const PathIdType oldPathId;
    // Path ID after the migration.
    const PathIdType newPathId;
    // True when the migration was intentional (client switched connection ID
    // on the server, or client-initiated migration).
    const bool isIntentional;
    // True when the server's NAT-rebinding heuristic (maybeNATRebinding: same
    // peer IP with changed port, or IPv4 address change within the same /24)
    // matched. False for client-initiated migration and fallback reversion.
    const bool isNatRebinding;
    // True when the server reverted to a previously validated fallback path
    // after validation of the migrated path failed.
    const bool isFallback;

    struct BuilderFields {
      Optional<TimePoint> maybeTime;
      Optional<PathIdType> maybeOldPathId;
      Optional<PathIdType> maybeNewPathId;
      Optional<bool> maybeIsIntentional;
      Optional<bool> maybeIsNatRebinding;
      Optional<bool> maybeIsFallback;
      explicit BuilderFields() = default;
    };

    struct Builder : public BuilderFields {
      Builder&& setTime(TimePoint timeIn);
      Builder&& setOldPathId(PathIdType oldPathIdIn);
      Builder&& setNewPathId(PathIdType newPathIdIn);
      Builder&& setIsIntentional(bool isIntentionalIn);
      Builder&& setIsNatRebinding(bool isNatRebindingIn);
      Builder&& setIsFallback(bool isFallbackIn);
      ConnectionMigrationEvent build() &&;
      explicit Builder() = default;
    };

    // Use builder to construct.
    explicit ConnectionMigrationEvent(BuilderFields&& builderFields);
  };

  /**
   * Events.
   */

  /**
   * closeStarted() is invoked when socket close begins.
   *
   * The socket may stay open for some time after this event to drain.
   *
   * @param socket   Socket being closed.
   * @param event    CloseStartedEvent with details.
   */
  virtual void closeStarted(
      QuicSocketLite* /* socket */,
      const CloseStartedEvent& /* event */) noexcept {}

  /**
   * closing() is invoked right before the transport is unbound from UDP socket.
   *
   * closeStarted() should have been invoked prior to this event as this event
   * marks the completion of the socket being closed and the last opportunity
   * to capture state from the socket.
   *
   * Called immediately BEFORE the transport is unbound from the UDP socket to
   * be consistent with TCP sockets, for which the closing() event would mark
   * the last opportunity to get information (such as TCP_INFO) from the socket.
   *
   * @param socket   Socket being closed.
   * @param event    ClosingEvent with details.
   */
  virtual void closing(
      QuicSocketLite* /* socket */,
      const ClosingEvent& /* event */) noexcept {}

  /**
   * evbAttach() will be invoked when a new event base is attached to this
   * socket. This will be called from the new event base's thread.
   *
   * @param socket    Socket on which the new event base was attached.
   * @param evb       The new event base that is getting attached.
   */
  virtual void evbAttach(
      QuicSocketLite* /* socket */,
      QuicEventBase* /* evb */) noexcept {}

  /**
   * evbDetach() will be invoked when an existing event base is detached
   * from the socket. This will be called from the existing event base's thread.
   *
   * @param socket    Socket on which the existing EVB is getting detached.
   * @param evb       The existing event base that is getting detached.
   */
  virtual void evbDetach(
      QuicSocketLite* /* socket */,
      QuicEventBase* /* evb */) noexcept {}

  /**
   * startWritingFromAppLimited() is invoked when the socket is currently
   * app rate limited and is being given an opportunity to write packets.
   *
   * @param socket   Socket that is starting to write from an app limited state.
   * @param event    AppLimitedEvent with details.
   */
  virtual void startWritingFromAppLimited(
      QuicSocketLite* /* socket */,
      const AppLimitedEvent& /* event */) {}

  /**
   * packetsWritten() is invoked when packets are written to the UDP socket.
   *
   * @param socket   Socket for which packets were written.
   * @param event    PacketsWrittenEvent with details.
   */
  virtual void packetsWritten(
      QuicSocketLite* /* socket */,
      const PacketsWrittenEvent& /* event */) {}

  /**
   * appRateLimited() is invoked when the socket becomes app rate limited.
   *
   * @param socket   Socket that has become application rate limited.
   * @param event    AppLimitedEvent with details.
   */
  virtual void appRateLimited(
      QuicSocketLite* /* socket */,
      const AppLimitedEvent& /* event */) {}

  /**
   * udpPacketsReceived() is invoked when UDP packets are read from the socket,
   * before they are decrypted and processed.
   *
   * Each datagram is reported once, by the read that received it; a datagram
   * the transport buffers until it can decrypt it is not reported again when
   * it is processed.
   *
   * @param socket   Socket for which packets were received.
   * @param event    UdpPacketsReceivedEvent with details.
   */
  virtual void udpPacketsReceived(
      QuicSocketLite* /* socket */,
      const UdpPacketsReceivedEvent& /* event */) {}

  /**
   * packetsReceived() is invoked after the transport handles the QUIC packets
   * decrypted from the UDP packets of a read, with one entry for each packet:
   * processed, or ignored without closing the connection.
   *
   * A packet whose processing fails gets no entry, nor does any packet that a
   * closed server decrypts. A read with no entries invokes no
   * packetsReceived(), so the read counts of these events can skip values.
   *
   * @param socket   Socket for which packets were received.
   * @param event    PacketsReceivedEvent with details.
   */
  virtual void packetsReceived(
      QuicSocketLite* /* socket */,
      const PacketsReceivedEvent& /* event */) {}

  /**
   * acksProcessed() is invoked when ACKs from remote are processed.
   *
   * @param socket   Socket when the callback is processed.
   * @param event    Event with information about ACKs processed.
   */
  virtual void acksProcessed(
      QuicSocketLite*, /* socket */
      const struct AcksProcessedEvent& /* event */) {}

  /**
   * packetLossDetected() is invoked when a packet loss is detected.
   *
   * @param socket   Socket for which packet loss was detected.
   * @param event    LossEvent with details.
   */
  virtual void packetLossDetected(
      QuicSocketLite*, /* socket */
      const LossEvent& /* event */) {}

  /**
   * rttSampleGenerated() is invoked when a RTT sample is made.
   *
   * @param socket   Socket for which an RTT sample was generated.
   * @param event    PacketRTTEvent with details.
   */
  virtual void rttSampleGenerated(
      QuicSocketLite*, /* socket */
      const PacketRTT& /* event */) {}

  /**
   * spuriousLossDetected() is invoked when an ACK arrives for a packet that is
   * declared lost
   *
   * @param socket   Socket when the callback is processed.
   * @param packet   const reference to the lost packet.
   */
  virtual void spuriousLossDetected(
      QuicSocketLite*, /* socket */
      const SpuriousLossEvent& /* event */) {}

  /**
   * knobFrameReceived() is invoked when a knob frame is received.
   *
   * @param socket   Socket when the callback is processed.
   * @param event    const reference to the KnobFrameEvent.
   */
  virtual void knobFrameReceived(
      QuicSocketLite*, /* socket */
      const KnobFrameEvent& /* event */) {}

  /**
   * streamOpened() is invoked when a new stream is opened.
   *
   * @param socket   Socket associated with the event.
   * @param event    Event containing details.
   */
  virtual void streamOpened(
      QuicSocketLite*, /* socket */
      const StreamOpenEvent& /* event */) {}

  /**
   * streamClosed() is invoked when a stream is closed.
   *
   * @param socket   Socket associated with the event.
   * @param event    Event containing details.
   */
  virtual void streamClosed(
      QuicSocketLite*, /* socket */
      const StreamCloseEvent& /* event */) {}

  /**
   * l4sWeightUpdated() is invoked when l4s in enabled and new CE markings are
   * echoed by the peer
   *
   * @param socket   Socket associated with the event
   * @param event    Event with the new weight and received ECN marks
   */
  virtual void l4sWeightUpdated(
      QuicSocketLite* /* socket */,
      const L4sWeightUpdateEvent& /* event */) noexcept {}

  /**
    pacingRateUpdated() is invoked when a pacer is enabled and its rate is
    updated by the transport
    @param socket   Socket associated with the event
    @param event    Event with the number of packets and the interval over which
                    to pace them
   */
  virtual void pacingRateUpdated(
      QuicSocketLite* /* socket */,
      const PacingRateUpdateEvent& /* event */) noexcept {}

  /**
   * sendFlowControlBlocked() is invoked when a write of new data uses up the
   * peer's flow control limit on a stream or on the connection, whether or
   * not more data waits to be sent. Reported once per limit, and not for a
   * stream that has sent its FIN or been reset.
   *
   * @param socket   Socket associated with the event
   * @param event    Event with the stream (none for the connection) and the
   *                 limit that sending reached
   */
  virtual void sendFlowControlBlocked(
      QuicSocketLite* /* socket */,
      const SendFlowControlEvent& /* event */) noexcept {}

  /**
   * sendFlowControlUnblocked() is invoked when the peer raises, with
   * MAX_STREAM_DATA or MAX_DATA, a limit that sending had reached. Not
   * reported for a stream that has since sent its FIN, which needs no more
   * credit.
   *
   * @param socket   Socket associated with the event
   * @param event    Event with the stream (none for the connection) and the
   *                 new limit
   */
  virtual void sendFlowControlUnblocked(
      QuicSocketLite* /* socket */,
      const SendFlowControlEvent& /* event */) noexcept {}

  /**
   * streamSendBufferDrained() is invoked when the transport writes into a
   * packet the last byte the application had written to a stream that the
   * application has not ended (no FIN written). It fires each time the
   * stream's buffer drains, as the packet is written and before
   * packetsWritten() reports it.
   *
   * @param socket   Socket associated with the event
   * @param event    Event with the stream, how far it has sent, its
   *                 flow-control limit and the packet
   */
  virtual void streamSendBufferDrained(
      QuicSocketLite* /* socket */,
      const StreamSendBufferDrainedEvent& /* event */) noexcept {}

  /**
   * connectionMigration() is invoked when the connection migrates to a
   * different path, including server fallback reversion to a previously
   * validated path after validation fails.
   *
   * @param socket   Socket associated with the event.
   * @param event    Event with the old and new path IDs, timestamp, and
   *                 migration classification flags.
   */
  virtual void connectionMigration(
      QuicSocketLite* /* socket */,
      const ConnectionMigrationEvent& /* event */) {}
};

static_assert(std::is_nothrow_move_constructible_v<
              SocketObserverInterface::ConnectionMigrationEvent>);

} // namespace quic
