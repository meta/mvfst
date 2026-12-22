/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/common/Optional.h>
#include <quic/observer/SocketObserverInterface.h>

namespace quic {

/**
 * State for one read: one call to QuicTransportBaseLite::onNetworkData and the
 * processing of the datagrams it hands to the transport.
 *
 * The transport keeps the context on its stack for the read and passes it
 * through packet processing, so what belongs to a read ends with that read
 * instead of living in the connection state.
 */
struct ReadContext {
  explicit ReadContext(const uint64_t readCountIn) : readCount(readCountIn) {}

  // Count of the read; see QuicConnectionStateBase::readCount.
  const uint64_t readCount;

  /**
   * What a read collects for SocketObserverInterface::PacketsReceivedEvent.
   */
  struct PacketsReceivedCollection {
    SocketObserverInterface::PacketsReceivedEvent::Builder eventBuilder;

    // Whether an observer of the event enabled
    // SocketObserverInterface::Events::packetsReceivedFrameDetails.
    bool recordFrameDetails{false};
  };

  // Set when an observer wants the read's PacketsReceivedEvent.
  Optional<PacketsReceivedCollection> maybePacketsReceived;
};

} // namespace quic
