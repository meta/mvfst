/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/QuicConstants.h>
#include <quic/common/BufUtil.h>
#include <quic/common/Optional.h>
#include <quic/common/TimePoints.h>
#include <quic/mvfst-config.h>

#include <folly/portability/Sockets.h>

#include <memory>
#include <type_traits>
#include <vector>

namespace quic {

/**
 * Received UDP packet with timings.
 *
 * A single UDP packet can contain multiple QUIC packets due to UDP packet
 * coalescing (see RFC 9000, section 12.2). When invoked, this function attempts
 * to transform the UDP packet data into one or more QUIC packets.
 */
struct ReceivedUdpPacket {
  struct Timings {
    /**
     * Socket timestamp with additional information.
     */
    struct SocketTimestampExt {
      // raw duration read from the socket
      std::chrono::nanoseconds rawDuration{};

      // duration transformed into SystemClock TimePoint
      chrono::SystemClockTimePointExt systemClock;

      SocketTimestampExt() = default;
      SocketTimestampExt(const SocketTimestampExt&) noexcept = default;
      SocketTimestampExt(SocketTimestampExt&&) noexcept = default;
      SocketTimestampExt& operator=(const SocketTimestampExt&) noexcept =
          default;
      SocketTimestampExt& operator=(SocketTimestampExt&&) noexcept = default;
      ~SocketTimestampExt() noexcept = default;
    };

    // Legacy Receive TimePoint.
    //
    // This TimePoint is being deprecated in favor of having TimePoints that are
    // named specifically for the timing event being tracked.
    //
    // The meaning of this TimePoint varies by transport implementation and
    // settings: it can be the time when recv() started or completed, the socket
    // RX timestamp for this packet or another packet received during the same
    // call to recv*(), or something else entirely.
    //
    // TODO(bschlinker): Complete deprecation
    TimePoint receiveTimePoint;

    // Socket timestamps, when available.
    Optional<SocketTimestampExt> maybeSoftwareTs;

    Timings() = default;
    Timings(const Timings&) = default;
    Timings(Timings&&) noexcept = default;
    Timings& operator=(const Timings&) = default;
    Timings& operator=(Timings&&) noexcept = default;
    ~Timings() = default;
  };

  /**
   * Where the transport first reported a datagram: the count of the read that
   * received it and its index among that read's datagrams.
   */
  struct ReadPosition {
    uint64_t readCount{0};
    uint64_t index{0};
  };

  ReceivedUdpPacket() = default;

  explicit ReceivedUdpPacket(BufPtr&& bufIn) : buf(std::move(bufIn)) {}

  template <typename TimingsType>
  ReceivedUdpPacket(BufPtr&& bufIn, TimingsType&& timingsIn, uint8_t tosValueIn)
      : buf(std::move(bufIn)),
        timings(std::forward<TimingsType>(timingsIn)),
        tosValue(tosValueIn) {}

  template <typename TimingsType>
  ReceivedUdpPacket(
      BufPtr&& bufIn,
      TimingsType&& timingsIn,
      uint8_t tosValueIn,
      const sockaddr* peerAddressIn,
      socklen_t peerAddressLen)
      : buf(std::move(bufIn)),
        timings(std::forward<TimingsType>(timingsIn)),
        tosValue(tosValueIn) {
    emplacePeerAddress(peerAddressIn, peerAddressLen);
  }

  void emplacePeerAddress(const sockaddr* peerAddressIn, socklen_t len) {
    if constexpr (std::is_constructible_v<
                      quic::SocketAddress,
                      const sockaddr*,
                      socklen_t>) {
      peerAddress.emplace(peerAddressIn, len);
    } else {
      peerAddress.emplace();
      peerAddress->setFromSockaddr(peerAddressIn, len);
    }
  }

  BufQueue buf;
  Timings timings;

  // ToS / TClass value
  uint8_t tosValue{0};

  // Hop Limit / TTL value
  OptionalIntegral<uint8_t> ttlValue;

  // Source address of the datagram. Populated by socket readers
  // (recvmmsgNetworkData, recvMsg, recvMmsg).
  Optional<quic::SocketAddress> peerAddress;

  // Set by the transport when it first reads the datagram, and kept when it
  // buffers the datagram.
  Optional<ReadPosition> maybeReadPosition;

  // Whether the transport is processing this datagram a second time, after
  // buffering it until it could decrypt it. The read that buffered the
  // datagram already counted it and reported it to observers and packet
  // processors.
  bool replayed{false};
};

struct NetworkData {
  NetworkData() = default;

  NetworkData(
      BufPtr&& buf,
      const TimePoint& receiveTimePointIn,
      uint8_t tosValueIn)
      : receiveTimePoint_(receiveTimePointIn) {
    if (buf) {
      totalData_ = buf->computeChainDataLength();
      packets_.emplace_back(std::move(buf));
      packets_.back().timings.receiveTimePoint = receiveTimePointIn;
      packets_.back().tosValue = tosValueIn;
    }
  }

  explicit NetworkData(ReceivedUdpPacket&& udpPacket)
      : receiveTimePoint_(udpPacket.timings.receiveTimePoint) {
    totalData_ = udpPacket.buf.chainLength();
    packets_.push_back(std::move(udpPacket));
  }

  NetworkData(
      std::vector<BufPtr>&& packetBufs,
      const TimePoint& receiveTimePointIn)
      : receiveTimePoint_(receiveTimePointIn),
        packets_([&packetBufs, &receiveTimePointIn]() {
          std::vector<ReceivedUdpPacket> result;
          result.reserve(packetBufs.size());
          for (auto& packetBuf : packetBufs) {
            result.emplace_back(std::move(packetBuf));
          }
          for (auto& packet : result) {
            packet.timings.receiveTimePoint = receiveTimePointIn;
          }
          return result;
        }()),
        totalData_([this]() {
          size_t result = 0;
          for (const auto& packet : packets_) {
            result += packet.buf.chainLength();
          }
          return result;
        }()) {}

  void reserve(size_t size) {
    packets_.reserve(size);
  }

  void addPacket(ReceivedUdpPacket&& packetIn) {
    packets_.emplace_back(std::move(packetIn));
    packets_.back().timings.receiveTimePoint = receiveTimePoint_;
    totalData_ += packets_.back().buf.chainLength();
  }

  template <typename... Args>
  ReceivedUdpPacket& emplacePacket(Args&&... args) {
    auto& packet = packets_.emplace_back(std::forward<Args>(args)...);
    packet.timings.receiveTimePoint = receiveTimePoint_;
    totalData_ += packet.buf.chainLength();
    return packet;
  }

  [[nodiscard]] const std::vector<ReceivedUdpPacket>& getPackets() const {
    return packets_;
  }

  std::vector<ReceivedUdpPacket> movePackets() && {
    return std::move(packets_);
  }

  void setReceiveTimePoint(const TimePoint& receiveTimePointIn) {
    receiveTimePoint_ = receiveTimePointIn;
    for (auto& packet : packets_) {
      packet.timings.receiveTimePoint = receiveTimePointIn;
    }
  }

  void setPeerAddressForAllPackets(const quic::SocketAddress& peerAddress) {
    for (auto& packet : packets_) {
      packet.peerAddress = peerAddress;
    }
  }

  [[nodiscard]] TimePoint getReceiveTimePoint() const {
    return receiveTimePoint_;
  }

  [[nodiscard]] size_t getTotalData() const {
    return totalData_;
  }

  BufPtr moveAllData() && {
    BufPtr buf;
    for (auto& packet : packets_) {
      if (buf) {
        buf->appendToChain(packet.buf.move());
      } else {
        buf = packet.buf.move();
      }
    }
    return buf;
  }

 private:
  TimePoint receiveTimePoint_;
  std::vector<ReceivedUdpPacket> packets_;
  size_t totalData_{0};
};

} // namespace quic
