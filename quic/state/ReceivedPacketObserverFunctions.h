/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/codec/Types.h>
#include <quic/observer/SocketObserverInterface.h>
#include <quic/state/StateData.h>

/**
 * Recording of received QUIC packets for
 * SocketObserverInterface::PacketsReceivedEvent, for what the event's builders
 * cannot derive from a frame alone: whether a STREAM frame's bytes are new to
 * the stream, and the exponent the peer applies to TIMESTAMP frames.
 */
namespace quic {

/**
 * Adds a frame to a processed packet's builder.
 *
 * Call before the frame is applied, so that the stream's receive state still
 * tells new bytes from repeated ones, including bytes repeated by an earlier
 * frame of the same packet.
 */
void recordReceivedFrame(
    QuicConnectionStateBase& conn,
    SocketObserverInterface::PacketsReceivedEvent::ProcessedPacket::Builder&
        builder,
    const QuicFrame& frame);

} // namespace quic
