/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/codec/Types.h>
#include <quic/common/NetworkData.h>
#include <quic/observer/SocketObserverInterface.h>
#include <quic/observer/SocketObserverMacros.h>
#include <quic/state/ReadContext.h>
#include <quic/state/StateData.h>

/**
 * Recording of received QUIC packets for
 * SocketObserverInterface::PacketsReceivedEvent.
 *
 * Packet processing records packets only while the read collects them for
 * observers, which the transport signals by engaging
 * ReadContext::maybePacketsReceived. At any other time
 * maybeStartProcessedPacket() returns nothing, and processing only checks the
 * empty builder before each frame and when the packet is done.
 *
 * Processing starts a processed packet once it knows the packet is not a
 * duplicate, passes each frame to recordReceivedFrame() before applying it,
 * and adds the packet to the read's event after the whole packet has been
 * processed, or once a CONNECTION_CLOSE frame ends its processing. A packet
 * that the transport decrypts but then ignores, such as a duplicate, is added
 * as an ignored packet instead. A packet whose processing fails is never
 * added, nor is one that a closed server decrypts.
 */
namespace quic {

using ProcessedPacketBuilder =
    SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder;

[[nodiscard]] Optional<ProcessedPacketBuilder> startProcessedPacket(
    const QuicConnectionStateBase& conn,
    const ReadContext::PacketsReceivedCollection& collection,
    PacketNum packetNum,
    PacketNumberSpace pnSpace,
    const ReceivedUdpPacket& udpPacket);

/**
 * Starts a processed packet if the read collects packets for observers.
 */
[[nodiscard]] inline Optional<ProcessedPacketBuilder> maybeStartProcessedPacket(
    const QuicConnectionStateBase& conn,
    const ReadContext& readContext,
    PacketNum packetNum,
    PacketNumberSpace pnSpace,
    const ReceivedUdpPacket& udpPacket) {
#if QUIC_SOCKET_OBSERVERS_ENABLED
  if (readContext.maybePacketsReceived) {
    return startProcessedPacket(
        conn, *readContext.maybePacketsReceived, packetNum, pnSpace, udpPacket);
  }
#else
  (void)conn;
  (void)readContext;
  (void)packetNum;
  (void)pnSpace;
  (void)udpPacket;
#endif
  return std::nullopt;
}

/**
 * Adds a frame to a processed packet.
 *
 * Call before the frame is applied, so that the stream's receive state still
 * tells new bytes from repeated ones, including bytes repeated by an earlier
 * frame of the same packet.
 */
void recordReceivedFrame(
    QuicConnectionStateBase& conn,
    ProcessedPacketBuilder& builder,
    const QuicFrame& frame);

/**
 * Adds a processed packet to the read's PacketsReceivedEvent.
 */
void addProcessedPacket(
    ReadContext& readContext,
    ProcessedPacketBuilder&& builder);

void addIgnoredPacket(
    const QuicConnectionStateBase& conn,
    ReadContext::PacketsReceivedCollection& collection,
    PacketNum packetNum,
    PacketNumberSpace pnSpace,
    const ReceivedUdpPacket& udpPacket,
    PacketDropReason dropReason);

/**
 * Adds a packet that the transport decrypted but ignored to the read's
 * PacketsReceivedEvent, if the read collects packets for observers.
 */
inline void maybeAddIgnoredPacket(
    const QuicConnectionStateBase& conn,
    ReadContext& readContext,
    PacketNum packetNum,
    PacketNumberSpace pnSpace,
    const ReceivedUdpPacket& udpPacket,
    PacketDropReason dropReason) {
#if QUIC_SOCKET_OBSERVERS_ENABLED
  if (readContext.maybePacketsReceived) {
    addIgnoredPacket(
        conn,
        *readContext.maybePacketsReceived,
        packetNum,
        pnSpace,
        udpPacket,
        dropReason);
  }
#else
  (void)conn;
  (void)readContext;
  (void)packetNum;
  (void)pnSpace;
  (void)udpPacket;
  (void)dropReason;
#endif
}

} // namespace quic
