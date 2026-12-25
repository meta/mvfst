/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/io/SocketOptionMap.h>
#include <quic/common/NetworkData.h>
#include <quic/common/Optional.h>
#include <quic/state/ClonedPacketIdentifier.h>
#include <quic/state/OutstandingPacket.h>

namespace quic {

struct AckEvent;
struct LossEvent;

class PacketProcessor {
 public:
  struct PrewriteRequest {
    Optional<folly::SocketCmsgMap> cmsgs;
  };

  virtual ~PacketProcessor() = default;

  /**
   * Called before processing the datagrams a read received. Not called for a
   * server read that only replays datagrams it buffered until it could decrypt
   * them, which the read that received them already reported, so processing
   * those datagrams falls outside every preread()/postread() pair. A client
   * processes the datagrams it buffered within the read that made them
   * decryptable.
   */
  virtual void preread() {}

  /**
   * Called for each received UDP packet during network data processing.
   *
   * Called once per datagram: not again when the transport processes a
   * datagram that it buffered until it could decrypt it.
   */
  virtual void onPacketRead(const ReceivedUdpPacket& /* packet */) {}

  /**
   * Called after processing the datagrams a read received, for each read
   * that preread() was called for.
   */
  virtual void postread() {}

  /**
   * Called before a write loop start. The returned PrewriteRequest
   * will apply to that write loop only.
   */
  virtual Optional<PrewriteRequest> prewrite() {
    return std::nullopt;
  }

  /**
   * Guaranteed to be called once if prewrite was successfully
   * called. Postwrite is called directly before the end of
   * the write loop.
   */
  virtual void postwrite() {}

  /**
   * Called each time a packet is sent.
   *
   * Every call to onPacketSent() will (eventually) trigger a corresponding call
   * to onPacketDestroyed(), q.v.
   */
  virtual void onPacketSent(const OutstandingPacketWrapper& /* packet */) {}

  /**
   * Called when an OutstandingPacket is ACKed.
   */
  virtual void onPacketAck(const AckEvent* FOLLY_NULLABLE /* ackEvent */) {}

  /**
   * Called when an AckEvent and/or LossEvent is processed.
   *
   * This callback is independent from onPacketAck() while callers migrate to
   * the paired ACK/loss API. Implementations may receive ACK-only, ACK+loss, or
   * loss-only invocations.
   */
  virtual void onPacketAckOrLoss(
      const AckEvent* FOLLY_NULLABLE /* ackEvent */,
      const LossEvent* FOLLY_NULLABLE /* lossEvent */) {}

  /**
   * Called when an OutstandingPacket is being destroyed.
   *
   * Knowing when the OutstandingPacket is destroyed enables processors
   * to know when the transport has stopped tracking a packet. This can be
   * useful for a number of reasons. For example:
   *
   *  - When an OutstandingPacket is marked lost it is not immediately
   *    destroyed. Instead, the packet remains alive for some period to
   *    provide an opportunity for spurious loss detection. This callback
   *    enables processors to know when such an opportunity has expired.
   *
   *  - When an OutstandingPacket is destroyed, its metadata can be reviewed by
   *    processors to understand what the packet experienced, including
   *    information about its corresponding AckEvents and LossEvents.
   */
  virtual void onPacketDestroyed(const OutstandingPacketWrapper& /* packet */) {
  }
};
} // namespace quic
