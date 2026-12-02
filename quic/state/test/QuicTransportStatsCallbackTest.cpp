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

TEST(QuicTransportStatsCallbackTest, DefaultEventBatchesReportEachEvent) {
  StrictMock<MockQuicStats> stats;

  EXPECT_CALL(stats, onNewQuicStream()).Times(1);
  EXPECT_CALL(stats, onQuicStreamClosed()).Times(2);
  EXPECT_CALL(stats, onPTO()).Times(3);
  EXPECT_CALL(stats, onPacerTimerLagged()).Times(4);
  EXPECT_CALL(stats, onPacketSpuriousLoss()).Times(5);
  EXPECT_CALL(stats, onStatelessReset()).Times(6);
  stats.onNewQuicStreamBatch(1);
  stats.onQuicStreamClosedBatch(2);
  stats.onPTOBatch(3);
  stats.onPacerTimerLaggedBatch(4);
  stats.onPacketSpuriousLossBatch(5);
  stats.onStatelessResetBatch(6);
}

TEST(QuicTransportStatsCallbackTest, DefaultWriteErrorBatchKeepsItsErrorType) {
  using SocketErrorType = QuicTransportStatsCallback::SocketErrorType;
  StrictMock<MockQuicStats> stats;

  EXPECT_CALL(stats, onUDPSocketWriteError(SocketErrorType::NOBUFS)).Times(3);
  stats.onUDPSocketWriteErrorBatch(3, SocketErrorType::NOBUFS);
}

TEST(
    QuicTransportStatsCallbackTest,
    DefaultConnectionIdBatchKeepsItsEncodings) {
  StrictMock<MockQuicStats> stats;

  EXPECT_CALL(stats, onConnectionIdCreated(3)).Times(2);
  stats.onConnectionIdCreatedBatch(2, 3);
  stats.onConnectionIdCreatedBatch(0, 1);
}

TEST(QuicTransportStatsCallbackTest, DefaultEventBatchesOfZeroReportNothing) {
  StrictMock<MockQuicStats> stats;

  stats.onNewQuicStreamBatch(0);
  stats.onQuicStreamClosedBatch(0);
  stats.onPTOBatch(0);
  stats.onPacerTimerLaggedBatch(0);
  stats.onPacketSpuriousLossBatch(0);
  stats.onStatelessResetBatch(0);
  stats.onUDPSocketWriteErrorBatch(
      0, QuicTransportStatsCallback::SocketErrorType::AGAIN);
}

} // namespace quic::test
