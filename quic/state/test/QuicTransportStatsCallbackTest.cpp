/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <folly/portability/GMock.h>
#include <folly/portability/GTest.h>
#include <quic/state/test/MockQuicStats.h>

using namespace testing;

namespace quic::test {

TEST(QuicTransportStatsCallbackTest, DefaultDropBatchReportsEachDrop) {
  StrictMock<MockQuicStats> stats;

  EXPECT_CALL(
      stats,
      onPacketDropped(PacketDropReason(PacketDropReason::DUPLICATE_PACKET)))
      .Times(3);
  stats.onPacketDroppedBatch(3, PacketDropReason::DUPLICATE_PACKET);
}

TEST(QuicTransportStatsCallbackTest, DefaultClientInitialBatchReportsEach) {
  StrictMock<MockQuicStats> stats;

  EXPECT_CALL(stats, onClientInitialReceived(QuicVersion::MVFST)).Times(2);
  stats.onClientInitialReceivedBatch(2, QuicVersion::MVFST);
}

// Every batch gets its own n, so a default that called another method's
// single-event form would miss its count.
TEST(QuicTransportStatsCallbackTest, DefaultCountBatchesReportEachEvent) {
  StrictMock<MockQuicStats> stats;

  EXPECT_CALL(stats, onDuplicatedPacketReceived()).Times(1);
  EXPECT_CALL(stats, onOutOfOrderPacketReceived()).Times(2);
  EXPECT_CALL(stats, onPacketRetransmission()).Times(3);
  EXPECT_CALL(stats, onPacketLoss()).Times(4);
  EXPECT_CALL(stats, onPacketLossByTimeout()).Times(5);
  EXPECT_CALL(stats, onPacketLossByReorderingThreshold()).Times(6);
  EXPECT_CALL(stats, onConnectionWritableBytesLimited()).Times(7);
  EXPECT_CALL(stats, onConnFlowControlUpdate()).Times(8);
  EXPECT_CALL(stats, onConnFlowControlBlocked()).Times(9);
  EXPECT_CALL(stats, onStreamFlowControlUpdate()).Times(10);
  EXPECT_CALL(stats, onStreamFlowControlBlocked()).Times(11);
  EXPECT_CALL(stats, onCwndBlocked()).Times(12);
  stats.onDuplicatedPacketReceivedBatch(1);
  stats.onOutOfOrderPacketReceivedBatch(2);
  stats.onPacketRetransmissionBatch(3);
  stats.onPacketLossBatch(4);
  stats.onPacketLossByTimeoutBatch(5);
  stats.onPacketLossByReorderingThresholdBatch(6);
  stats.onConnectionWritableBytesLimitedBatch(7);
  stats.onConnFlowControlUpdateBatch(8);
  stats.onConnFlowControlBlockedBatch(9);
  stats.onStreamFlowControlUpdateBatch(10);
  stats.onStreamFlowControlBlockedBatch(11);
  stats.onCwndBlockedBatch(12);
}

} // namespace quic::test
