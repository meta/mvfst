/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/common/Expected.h>
#include <quic/common/Optional.h>

#include <folly/io/IOBuf.h>

#include <array>
#include <cstdint>

#include <quic/QuicConstants.h>
#include <quic/QuicException.h>

namespace quic {
constexpr uint8_t kStatelessResetTokenLength = 16;
using StatelessResetToken = std::array<uint8_t, kStatelessResetTokenLength>;

// max size of a connId as specified in the draft
constexpr size_t kMaxConnectionIdSize = 20;

// Minimum required length (in bytes) for the destination connection-id
// on inbound initial packets.
constexpr size_t kMinInitialDestinationConnIdLength = 8;

constexpr uint64_t kInitialConnectionIdSequenceNumber = 0x0;

// First two bits of CID is version
enum class ConnectionIdVersion : uint8_t { V0 = 0, V1 = 1, V2 = 2, V3 = 3 };

class ContiguousReadCursor;

struct ConnectionId {
  uint8_t* data() {
    return connid.data();
  }

  [[nodiscard]] const uint8_t* data() const {
    return connid.data();
  }

  [[nodiscard]] uint8_t size() const {
    return connidLen;
  }

  bool operator==(const ConnectionId& other) const;
  bool operator!=(const ConnectionId& other) const;

  [[nodiscard]] std::string hex() const;

  /**
   * Create a ConnectionId from a vector of bytes.
   * Returns Expected<ConnectionId, QuicError> to handle validation errors.
   */
  [[nodiscard]] static quic::Expected<ConnectionId, QuicError> create(
      const std::vector<uint8_t>& connidIn);

  /**
   * Create a ConnectionId from a cursor and length.
   * Returns Expected<ConnectionId, QuicError> to handle validation errors.
   */
  [[nodiscard]] static quic::Expected<ConnectionId, QuicError> create(
      ContiguousReadCursor& cursor,
      size_t len);

  /**
   * Create an connection id and crash if it's invalid length.
   */
  static ConnectionId createAndMaybeCrash(const std::vector<uint8_t>& connidIn);

  /**
   * Create a zero-length ConnectionId.
   */
  static ConnectionId createZeroLength();

  /**
   * Create a random ConnectionId with the given length.
   * Returns Expected<ConnectionId, QuicError> to handle validation errors.
   */
  static quic::Expected<ConnectionId, QuicError> createRandom(size_t len);

 private:
  ConnectionId() = default;

  explicit ConnectionId(const std::vector<uint8_t>& connidIn);

  std::array<uint8_t, kMaxConnectionIdSize> connid;
  uint8_t connidLen;
};

struct ConnectionIdHash {
  size_t operator()(const ConnectionId& connId) const {
    // FNV-1 hash, byte-for-byte compatible with the historical
    // folly::hash::fnv32_buf_BROKEN (including its signed-char XOR)
    uint32_t hash = 2166136261UL;
    const uint8_t* buf = connId.data();
    const size_t n = connId.size();
    for (size_t i = 0; i < n; ++i) {
      hash = hash + (hash << 1) + (hash << 4) + (hash << 7) + (hash << 8) +
          (hash << 24);
      hash ^= static_cast<int8_t>(buf[i]);
    }
    return hash;
  }
};

inline std::ostream& operator<<(std::ostream& os, const ConnectionId& connId) {
  os << connId.hex();
  return os;
}

inline Buf toData(const ConnectionId& connId) {
  return BufHelpers::wrapBufferAsValue(connId.data(), connId.size());
}

struct ConnectionIdData {
  ConnectionIdData(const ConnectionId& connIdIn, uint64_t sequenceNumberIn)
      : connId(connIdIn), sequenceNumber(sequenceNumberIn) {}

  ConnectionIdData(
      const ConnectionId& connIdIn,
      uint64_t sequenceNumberIn,
      StatelessResetToken tokenIn)
      : connId(connIdIn), sequenceNumber(sequenceNumberIn), token(tokenIn) {}

  ConnectionId connId;
  uint64_t sequenceNumber;
  Optional<StatelessResetToken> token;
  bool inUse{false}; // Only used for peer connection ids
};

/**
 * Encapsulate parameters to generate server chosen connection id
 */
struct ServerConnectionIdParams {
  explicit ServerConnectionIdParams(
      uint32_t hostIdIn,
      uint8_t processIdIn,
      uint8_t workerIdIn)
      : ServerConnectionIdParams(
            ConnectionIdVersion::V1,
            hostIdIn,
            processIdIn,
            workerIdIn) {}

  explicit ServerConnectionIdParams(
      ConnectionIdVersion versionIn,
      uint32_t hostIdIn,
      uint8_t processIdIn,
      uint8_t workerIdIn) {
    setVersion(versionIn);
    setHostId(hostIdIn);
    setProcessId(processIdIn);
    setWorkerId(workerIdIn);
  }

  /**
   * Set Quic connection-id short version
   */
  void setVersion(ConnectionIdVersion versionIn);

  /**
   * Set Quic Host id
   * Depending on version, lower 2 or 3 bytes used
   */
  void setHostId(uint32_t hostIdIn);

  /**
   * Set Quic process id
   */
  void setProcessId(uint8_t processIdIn);

  /**
   * Set Quic server worker Id
   */
  void setWorkerId(uint8_t workerIdIn);

  // Quic connection-id short version
  ConnectionIdVersion version{ConnectionIdVersion::V0};
  // Quic Host id
  uint32_t hostId{0};
  // Quic process id
  uint8_t processId{0};
  // Quic server worker Id
  uint8_t workerId{0};
};

bool operator==(
    const ServerConnectionIdParams& lhs,
    const ServerConnectionIdParams& rhs);

bool operator!=(
    const ServerConnectionIdParams& lhs,
    const ServerConnectionIdParams& rhs);

} // namespace quic
