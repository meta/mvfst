/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <map>
#include <set>

#include <quic/QuicConstants.h>
#include <quic/QuicException.h>
#include <quic/api/QuicAckScheduler.h>
#include <quic/codec/QuicPacketBuilder.h>
#include <quic/codec/QuicPacketRebuilder.h>
#include <quic/codec/QuicWriteCodec.h>
#include <quic/codec/Types.h>
#include <quic/flowcontrol/QuicFlowController.h>
#include <quic/state/OutstandingPacket.h>
#include <quic/state/QuicStateFunctions.h>
#include <quic/state/QuicStreamFunctions.h>
#include <quic/state/TimestampFrameFunctions.h>

#include <folly/lang/Assume.h>

namespace quic {

struct SchedulingResult {
  Optional<ClonedPacketIdentifier> clonedPacketIdentifier;
  Optional<PacketBuilderInterface::Packet> packet;
  size_t shortHeaderPadding;
  PacketTransmissionReason transmissionReason;
  bool isPtoRetransmission;

  explicit SchedulingResult(
      Optional<ClonedPacketIdentifier> clonedPacketIdentifierIn,
      Optional<PacketBuilderInterface::Packet> packetIn,
      size_t shortHeaderPaddingIn = 0,
      PacketTransmissionReason transmissionReasonIn =
          PacketTransmissionReason::Normal,
      bool isPtoRetransmissionIn = false)
      : clonedPacketIdentifier(std::move(clonedPacketIdentifierIn)),
        packet(std::move(packetIn)),
        shortHeaderPadding(shortHeaderPaddingIn),
        transmissionReason(transmissionReasonIn),
        isPtoRetransmission(isPtoRetransmissionIn) {}

  // Constructs the packet in place, saving a move of it on every write.
  explicit SchedulingResult(
      Optional<ClonedPacketIdentifier> clonedPacketIdentifierIn,
      PacketBuilderInterface::Packet&& packetIn,
      size_t shortHeaderPaddingIn = 0,
      PacketTransmissionReason transmissionReasonIn =
          PacketTransmissionReason::Normal,
      bool isPtoRetransmissionIn = false)
      : clonedPacketIdentifier(std::move(clonedPacketIdentifierIn)),
        packet(std::in_place, std::move(packetIn)),
        shortHeaderPadding(shortHeaderPaddingIn),
        transmissionReason(transmissionReasonIn),
        isPtoRetransmission(isPtoRetransmissionIn) {}
};

/**
 * A short header packet with one STREAM frame of new data, which may follow an
 * ACK frame, or with only an ACK frame. A packet whose last frame ends before
 * the packet does is followed by the modulo padding. The scheduler writes it
 * straight into the write buffer.
 */
struct StreamOnlyPacket {
  RegularQuicWritePacket packet;
  // The first headerLength bytes of the packet in the write buffer.
  uint32_t headerLength;
  uint16_t paddingBytes;
  PacketTransmissionReason transmissionReason;

  // Takes the STREAM frame's fields so that the frame is built in place.
  // Copying a WriteStreamFrame right after writing it stalls on store
  // forwarding.
  StreamOnlyPacket(
      PacketHeader&& header,
      Optional<WriteAckFrame>&& ackFrame,
      StreamId streamId,
      uint64_t offset,
      uint64_t len,
      bool fin,
      uint16_t paddingBytesIn,
      uint32_t headerLengthIn,
      PacketTransmissionReason transmissionReasonIn)
      : packet(std::move(header)),
        headerLength(headerLengthIn),
        paddingBytes(paddingBytesIn),
        transmissionReason(transmissionReasonIn) {
    packet.frames.reserve(
        1 + (ackFrame.has_value() ? 1 : 0) + (paddingBytes > 0 ? 1 : 0));
    if (ackFrame) {
      packet.frames.emplace_back(std::move(*ackFrame));
    }
    packet.frames.emplace_back(WriteStreamFrame(streamId, offset, len, fin));
    if (paddingBytes > 0) {
      // One PADDING frame per byte, as the packet builder records them.
      PaddingFrame padding;
      padding.numFrames = paddingBytes;
      packet.frames.emplace_back(padding);
    }
    packet.empty = false;
  }

  StreamOnlyPacket(
      PacketHeader&& header,
      WriteAckFrame&& ackFrame,
      uint16_t paddingBytesIn,
      uint32_t headerLengthIn,
      PacketTransmissionReason transmissionReasonIn)
      : packet(std::move(header)),
        headerLength(headerLengthIn),
        paddingBytes(paddingBytesIn),
        transmissionReason(transmissionReasonIn) {
    packet.frames.reserve(paddingBytes > 0 ? 2 : 1);
    packet.frames.emplace_back(std::move(ackFrame));
    if (paddingBytes > 0) {
      PaddingFrame padding;
      padding.numFrames = paddingBytes;
      packet.frames.emplace_back(padding);
    }
    packet.empty = false;
  }
};

/**
 * Common interface for Quic packet schedulers
 * used at the top level.
 */
class QuicPacketScheduler {
 public:
  virtual ~QuicPacketScheduler() = default;

  /**
   * Writes the next packet at the tail of the write buffer if it is a short
   * header packet that needs nothing but a STREAM frame of new data and an ACK
   * frame of type ACK, or only that ACK frame. The STREAM frame fills the
   * packet, or carries all of the stream's data when no other stream exists.
   * The arguments are the ones the caller would give the
   * InplaceQuicPacketBuilder and scheduleFramesForPacket(), and the bytes are
   * the ones they would write. On success the header moves into the returned
   * packet. Otherwise this returns std::nullopt without writing anything.
   */
  [[nodiscard]] virtual Optional<StreamOnlyPacket> writeStreamOnlyPacket(
      BufAccessor& /* bufAccessor */,
      uint32_t /* remainingBytes */,
      PacketHeader& /* header */,
      PacketNum /* largestAckedPacketNum */,
      uint8_t /* cipherOverhead */,
      uint32_t /* writableBytes */) {
    return std::nullopt;
  }

  /**
   * Schedules frames and writes them to the builder and returns
   * a pair of ClonedPacketIdentifier and the Packet that was built.
   *
   * Returns an optional ClonedPacketIdentifier which indicates if the built out
   * packet is a clone and the associated ClonedPacketIdentifier for both origin
   * and clone.
   */
  [[nodiscard]] virtual quic::Expected<SchedulingResult, QuicError>
  scheduleFramesForPacket(
      PacketBuilderInterface&& builder,
      uint32_t writableBytes) = 0;

  /**
   * Returns whether the scheduler has data to send.
   */
  [[nodiscard]] virtual bool hasData() const = 0;

  /**
   * Returns the name of the scheduler.
   */
  [[nodiscard]] virtual folly::StringPiece name() const = 0;
};

class StreamFrameScheduler {
 public:
  explicit StreamFrameScheduler(QuicConnectionStateBase& conn);

  /**
   * Return: the first boolean indicates if at least one Blocked frame
   * is written into the packet by writeStreams function.
   */
  [[nodiscard]] quic::Expected<void, QuicError> writeStreams(
      PacketBuilderInterface& builder);

  [[nodiscard]] bool hasPendingData() const;

  /**
   * Returns the stream that the next packet starts with if all that stream
   * has to send is new data in its write buffer, and nullptr otherwise. Streams
   * that use the unified send buffer return nullptr.
   */
  [[nodiscard]] QuicStreamState* nextStreamWithOnlyNewData() const;

 private:
  // Return true if this stream wrote some data
  [[nodiscard]] quic::Expected<bool, QuicError> writeStreamLossBuffers(
      PacketBuilderInterface& builder,
      QuicStreamState& stream);

  // How writing a stream into a packet ended.
  enum class StreamWriteResult : uint8_t {
    PACKET_FULL,
    NOT_LIMITED,
    CONN_FC_LIMITED,
  };
  // Whether a packet has room left after a pass that writes lost bytes.
  enum class LossWriteResult : uint8_t { PACKET_FULL, ROOM_LEFT };

  /**
   * Writes a single stream: its lost bytes first, then its new data and FIN.
   *
   * @param builder: The packet builder used to construct the packet.
   * @param stream: The state of the QUIC stream being written.
   * @param connWritableBytes: The number of writable bytes available in the
   *                           connection. It can be 0 and still write loss data
   *                           or stream FIN.  Mutated by this function
   *
   * Return: StreamWriteResult indicating whether the packet is full, connection
   * flow control limited, or not limited by connection flow control.
   */
  [[nodiscard]] quic::Expected<StreamWriteResult, QuicError> writeSingleStream(
      PacketBuilderInterface& builder,
      QuicStreamState& stream,
      uint64_t& connWritableBytes);

  /**
   * Writes a stream's new data and FIN, never its lost bytes.
   *
   * It writes as much as stream and connection flow control and the packet
   * allow. writeSingleStream calls it after the stream's lost bytes; with
   * LossWriteOrder::ByLevelBeforeHead, the priority queue's loop calls it for
   * a stream's turn, after writeLossThroughLevel.
   *
   * @param builder: The packet builder used to construct the packet.
   * @param stream: The state of the QUIC stream being written.
   * @param connWritableBytes: The bytes connection flow control allows. It can
   *                           be 0 and still write the stream's FIN. Reduced
   *                           by the new data written.
   *
   * Return: StreamWriteResult indicating whether the packet is full, connection
   * flow control limited, or not limited by connection flow control.
   */
  [[nodiscard]] quic::Expected<StreamWriteResult, QuicError>
  writeStreamNewDataOnly(
      PacketBuilderInterface& builder,
      QuicStreamState& stream,
      uint64_t& connWritableBytes);

  /**
   * Writes the lost bytes of every queued stream at the head's level or a more
   * urgent one, before the head's turn.
   *
   * A level is a set of priorities that share turns by the queue's
   * compareServiceOrder; levels go most urgent first, as it orders them.
   * Within a level, streams go in the stream manager's lossStreams() order,
   * and each stream that writes moves to its back, so streams with more than a
   * packet of lost bytes take turns. Control streams are skipped; they write
   * their lost bytes at their own turn. Returns at once, comparing nothing,
   * when no stream has lost bytes.
   *
   * @param builder: The packet builder used to construct the packet.
   * @param writableStreams: The priority queue being written from. Only the
   *                         streams it holds are written, and its
   *                         compareServiceOrder orders their levels.
   * @param headPriority: The priority of the head about to take its turn. Its
   *                      level is the least urgent one written.
   * @param lossWritten: The streams whose lost bytes are already in this
   *                     packet, which are skipped. Gains each stream this call
   *                     writes.
   *
   * Return: LossWriteResult indicating whether the packet is full or has room
   * left for the head's turn.
   */
  [[nodiscard]] quic::Expected<LossWriteResult, QuicError>
  writeLossThroughLevel(
      PacketBuilderInterface& builder,
      const PriorityQueue& writableStreams,
      const PriorityQueue::Priority& headPriority,
      std::vector<StreamId>& lossWritten);

  [[nodiscard]] quic::Expected<StreamId, QuicError> writeStreamsHelper(
      PacketBuilderInterface& builder,
      const std::set<StreamId>& writableStreams,
      StreamId nextScheduledStream,
      uint64_t& connWritableBytes,
      bool streamPerPacket);

  [[nodiscard]] quic::Expected<void, QuicError> writeStreamsHelper(
      PacketBuilderInterface& builder,
      PriorityQueue& writableStreams,
      uint64_t& connWritableBytes,
      bool streamPerPacket);

  /**
   * Helper function to write either stream data if stream is not flow
   * controlled or a blocked frame otherwise.
   *
   * Return: A boolean indicates if write is successful.
   */
  [[nodiscard]] quic::Expected<bool, QuicError> writeStreamFrame(
      PacketBuilderInterface& builder,
      QuicStreamState& stream,
      uint64_t& connWritableBytes);

  QuicConnectionStateBase& conn_;
};

class RstStreamScheduler {
 public:
  explicit RstStreamScheduler(const QuicConnectionStateBase& conn);

  [[nodiscard]] bool hasPendingRsts() const;

  [[nodiscard]] quic::Expected<bool, QuicError> writeRsts(
      PacketBuilderInterface& builder);

 private:
  const QuicConnectionStateBase& conn_;
};

/*
 * Simple frames are those whose mechanics are "simple" wrt the send/receive
 * mechanics. These frames are retransmitted regularly on loss.
 */
class SimpleFrameScheduler {
 public:
  explicit SimpleFrameScheduler(const QuicConnectionStateBase& conn);

  [[nodiscard]] bool hasPendingSimpleFrames() const;

  bool writeSimpleFrames(PacketBuilderInterface& builder);

 private:
  const QuicConnectionStateBase& conn_;
};

/*
 * PathValidationFrameScheduler schedules PathChallenge and PathResponse frames
 * for a specific path. This is used for writing packets on a path that is
 * not currently in use by the connection.
 * Note: For the current path, SimpleFrameScheduler schedules these frames.
 */
class PathValidationFrameScheduler {
 public:
  explicit PathValidationFrameScheduler(
      const QuicConnectionStateBase& conn,
      PathIdType pathId);

  [[nodiscard]] bool hasPendingPathValidationFrames() const;

  bool writePathValidationFrames(PacketBuilderInterface& builder);

 private:
  const QuicConnectionStateBase& conn_;
  const PathIdType pathId_;
};

class PingFrameScheduler {
 public:
  explicit PingFrameScheduler(const QuicConnectionStateBase& conn);

  [[nodiscard]] bool hasPingFrame() const;

  bool writePing(PacketBuilderInterface& builder);

 private:
  const QuicConnectionStateBase& conn_;
};

class DatagramFrameScheduler {
 public:
  explicit DatagramFrameScheduler(QuicConnectionStateBase& conn);

  [[nodiscard]] bool hasPendingDatagramFrames() const;

  [[nodiscard]] quic::Expected<bool, QuicError> writeDatagramFrames(
      PacketBuilderInterface& builder);

 private:
  QuicConnectionStateBase& conn_;
};

class WindowUpdateScheduler {
 public:
  explicit WindowUpdateScheduler(const QuicConnectionStateBase& conn);

  [[nodiscard]] bool hasPendingWindowUpdates() const;

  [[nodiscard]] quic::Expected<void, QuicError> writeWindowUpdates(
      PacketBuilderInterface& builder);

 private:
  const QuicConnectionStateBase& conn_;
};

class BlockedScheduler {
 public:
  explicit BlockedScheduler(const QuicConnectionStateBase& conn);

  [[nodiscard]] bool hasPendingBlockedFrames() const;

  [[nodiscard]] quic::Expected<void, QuicError> writeBlockedFrames(
      PacketBuilderInterface& builder);

 private:
  const QuicConnectionStateBase& conn_;
};

class CryptoStreamScheduler {
 public:
  explicit CryptoStreamScheduler(
      const QuicConnectionStateBase& conn,
      QuicCryptoStream& cryptoStream);

  /**
   * Returns whether or we could write data to the stream.
   */
  [[nodiscard]] quic::Expected<bool, QuicError> writeCryptoData(
      PacketBuilderInterface& builder);

  [[nodiscard]] bool hasData() const;

  [[nodiscard]] folly::StringPiece name() const {
    return "CryptoScheduler";
  }

 private:
  const QuicConnectionStateBase& conn_;
  QuicCryptoStream& cryptoStream_;
};

class ImmediateAckFrameScheduler {
 public:
  explicit ImmediateAckFrameScheduler(const QuicConnectionStateBase& conn);

  [[nodiscard]] bool hasPendingImmediateAckFrame() const;

  bool writeImmediateAckFrame(PacketBuilderInterface& builder);

 private:
  const QuicConnectionStateBase& conn_;
};

class TimestampFrameScheduler {
 public:
  explicit TimestampFrameScheduler(const QuicConnectionStateBase& conn)
      : conn_(conn) {}

  [[nodiscard]] Optional<TimestampFrame> maybeGenerateTimestampFrame(
      const TimestampFramePacketObserver& packetObserver,
      bool hasPendingEligibleData) const;

  [[nodiscard]] quic::Expected<bool, QuicError> writeTimestampFrame(
      TimestampFrame frame,
      PacketBuilderInterface& builder) const;

 private:
  const QuicConnectionStateBase& conn_;
};

class FrameScheduler : public QuicPacketScheduler {
 public:
  ~FrameScheduler() override = default;

  struct Builder {
    Builder(
        QuicConnectionStateBase& conn,
        EncryptionLevel encryptionLevel,
        PacketNumberSpace packetNumberSpace,
        folly::StringPiece name);

    Builder& streamFrames();
    Builder& ackFrames();
    Builder& resetFrames();
    Builder& windowUpdateFrames();
    Builder& blockedFrames();
    Builder& cryptoFrames();
    Builder& simpleFrames();
    Builder& pingFrames();
    Builder& datagramFrames();
    Builder& immediateAckFrames();
    Builder& timestampFrames();
    Builder& pathValidationFrames(PathIdType pathId);

    FrameScheduler build() &&;

   private:
    QuicConnectionStateBase& conn_;
    EncryptionLevel encryptionLevel_;
    PacketNumberSpace packetNumberSpace_;
    folly::StringPiece name_;

    // schedulers
    bool streamFrameScheduler_{false};
    bool ackScheduler_{false};
    bool rstScheduler_{false};
    bool windowUpdateScheduler_{false};
    bool blockedScheduler_{false};
    bool cryptoStreamScheduler_{false};
    bool simpleFrameScheduler_{false};
    bool pingFrameScheduler_{false};
    bool datagramFrameScheduler_{false};
    bool immediateAckFrameScheduler_{false};
    bool timestampFrameScheduler_{false};
    Optional<PathIdType> schedulePathValidationFramesForPathId_;
  };

  FrameScheduler(folly::StringPiece name, QuicConnectionStateBase& conn);

  [[nodiscard]] quic::Expected<SchedulingResult, QuicError>
  scheduleFramesForPacket(
      PacketBuilderInterface&& builder,
      uint32_t writableBytes) override;

  [[nodiscard]] Optional<StreamOnlyPacket> writeStreamOnlyPacket(
      BufAccessor& bufAccessor,
      uint32_t remainingBytes,
      PacketHeader& header,
      PacketNum largestAckedPacketNum,
      uint8_t cipherOverhead,
      uint32_t writableBytes) override;

  // If any scheduler, including AckScheduler, has pending data to send
  [[nodiscard]] bool hasData() const override;

  // If AckScheduler has any pending acks to write.
  [[nodiscard]] bool hasPendingAcks() const;

  // If any of the non-Ack scheduler has pending data to send
  [[nodiscard]] virtual bool hasImmediateData() const;

  void setTransmissionReason(PacketTransmissionReason reason) {
    transmissionReason_ = reason;
  }

  [[nodiscard]] folly::StringPiece name() const override;

 private:
  // Whether scheduleFramesForPacket() would write anything other than ACK,
  // STREAM and modulo PADDING frames into a short header packet.
  [[nodiscard]] bool hasFramesBesidesAcksAndStreams() const;

  [[nodiscard]] Optional<StreamOnlyPacket> writeAckOnlyPacket(
      BufAccessor& bufAccessor,
      uint32_t remainingBytes,
      PacketHeader& header,
      PacketNum largestAckedPacketNum,
      uint8_t cipherOverhead,
      uint32_t writableBytes);

  Optional<StreamFrameScheduler> streamFrameScheduler_;
  Optional<AckScheduler> ackScheduler_;
  Optional<RstStreamScheduler> rstScheduler_;
  Optional<WindowUpdateScheduler> windowUpdateScheduler_;
  Optional<BlockedScheduler> blockedScheduler_;
  Optional<CryptoStreamScheduler> cryptoStreamScheduler_;
  Optional<SimpleFrameScheduler> simpleFrameScheduler_;
  Optional<PingFrameScheduler> pingFrameScheduler_;
  Optional<DatagramFrameScheduler> datagramFrameScheduler_;
  Optional<ImmediateAckFrameScheduler> immediateAckFrameScheduler_;
  Optional<TimestampFrameScheduler> timestampFrameScheduler_;
  Optional<PathValidationFrameScheduler> pathValidationFrameScheduler_;
  folly::StringPiece name_;
  QuicConnectionStateBase& conn_;
  PacketTransmissionReason transmissionReason_{
      PacketTransmissionReason::Normal};
};

/**
 * A packet scheduler wrapping a normal FrameScheduler with the ability to clone
 * exiting packets that are still outstanding. A CloningScheduler first tries to
 * write new frames with new data into a packet. If that fails due to the lack
 * of new data, it falls back to cloning one inflight packet from a connection's
 * outstanding packets if there is at least one outstanding packet that's
 * smaller than the writableBytes limit.
 */
class CloningScheduler : public QuicPacketScheduler {
 public:
  // Normally a scheduler takes in a const conn, and update conn later. But for
  // this one I want to update conn right inside this class itself.
  CloningScheduler(
      FrameScheduler& scheduler,
      QuicConnectionStateBase& conn,
      const folly::StringPiece name,
      uint64_t cipherOverhead,
      PacketTransmissionReason transmissionReason =
          PacketTransmissionReason::PtoProbe);

  [[nodiscard]] bool hasData() const override;

  /**
   * Returns a optional ClonedPacketIdentifier which indicates if the built out
   * packet is a clone and the associated ClonedPacketIdentifier for both origin
   * and clone.
   */
  [[nodiscard]] quic::Expected<SchedulingResult, QuicError>
  scheduleFramesForPacket(
      PacketBuilderInterface&& builder,
      uint32_t writableBytes) override;

  [[nodiscard]] folly::StringPiece name() const override;

 private:
  FrameScheduler& frameScheduler_;
  QuicConnectionStateBase& conn_;
  folly::StringPiece name_;
  uint64_t cipherOverhead_;
  PacketTransmissionReason transmissionReason_;
};

class CryptoPtoScheduler : public QuicPacketScheduler {
 public:
  CryptoPtoScheduler(
      FrameScheduler& scheduler,
      QuicConnectionStateBase& conn,
      EncryptionLevel encryptionLevel,
      folly::StringPiece name,
      PacketTransmissionReason transmissionReason =
          PacketTransmissionReason::PtoProbe);

  [[nodiscard]] bool hasData() const override;

  [[nodiscard]] quic::Expected<SchedulingResult, QuicError>
  scheduleFramesForPacket(
      PacketBuilderInterface&& builder,
      uint32_t writableBytes) override;

  [[nodiscard]] folly::StringPiece name() const override;

 private:
  [[nodiscard]] std::optional<StreamSendBuffer::SendRange>
  nextUnselectedOutstanding(
      const StreamSendBuffer::SendRange& originalRange) const;

  FrameScheduler& frameScheduler_;
  QuicConnectionStateBase& conn_;
  QuicCryptoStream& cryptoStream_;
  PacketNumberSpace packetNumberSpace_;
  folly::StringPiece name_;
  IntervalSet<uint64_t> selectedCryptoData_;
  PacketTransmissionReason transmissionReason_;
};

class AppDataPtoScheduler : public QuicPacketScheduler {
 public:
  AppDataPtoScheduler(
      FrameScheduler& scheduler,
      QuicConnectionStateBase& conn,
      folly::StringPiece name,
      PacketTransmissionReason transmissionReason =
          PacketTransmissionReason::PtoProbe);

  [[nodiscard]] bool hasData() const override;

  [[nodiscard]] quic::Expected<SchedulingResult, QuicError>
  scheduleFramesForPacket(
      PacketBuilderInterface&& builder,
      uint32_t writableBytes) override;

  [[nodiscard]] folly::StringPiece name() const override;

 private:
  [[nodiscard]] std::optional<StreamSendBuffer::SendRange>
  nextUnselectedOutstanding(
      const StreamSendBuffer& sendBuffer,
      StreamId streamId,
      const StreamSendBuffer::SendRange& originalRange) const;

  [[nodiscard]] std::optional<StreamSendBuffer::SendRange>
  nextUnselectedCryptoOutstanding(
      const StreamSendBuffer& sendBuffer,
      const StreamSendBuffer::SendRange& originalRange) const;

  FrameScheduler& frameScheduler_;
  QuicConnectionStateBase& conn_;
  folly::StringPiece name_;
  std::map<StreamId, IntervalSet<uint64_t>> selectedStreamData_;
  std::set<StreamId> selectedStreamFin_;
  IntervalSet<uint64_t> selectedCryptoData_;
  PacketTransmissionReason transmissionReason_;
};

} // namespace quic
