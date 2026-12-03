/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <folly/lang/Builtin.h>
#include <quic/common/MvfstLogging.h>
#include <quic/state/AckedPacketIterator.h>
#include <quic/state/QuicStateFunctions.h>

namespace quic {

namespace {

// How many packets ahead of the current one next() prefetches. An ACK usually
// covers a run of consecutive outstanding packets. With many connections on a
// core, they are cold by the time the ACK arrives.
constexpr size_t kPrefetchDistance = 4;
constexpr size_t kCacheLineSize = 64;

void prefetchPacket(const OutstandingPacketWrapper& packet) {
  const auto* bytes = reinterpret_cast<const char*>(&packet);
  for (size_t offset = 0; offset < sizeof(OutstandingPacketWrapper);
       offset += kCacheLineSize) {
    FOLLY_BUILTIN_PREFETCH(bytes + offset, 0, 3);
  }
}

} // namespace

AckedPacketIterator::AckedPacketIterator(
    const quic::ReadAckFrame::Vec& ackBlocks,
    QuicConnectionStateBase& conn,
    PacketNumberSpace pnSpace)
    : ackBlocks_(ackBlocks), conn_(conn), pnSpace_(pnSpace) {
  outstandingsIter_ = getLastOutstandingPacket(
      conn,
      pnSpace,
      true /* includeDeclaredLost */,
      true /* includeScheduledForDestruction */);
  ackBlockIter_ = ackBlocks.cbegin();
  auto moveResult = moveToNextValid();
  valid_ = (moveResult == MoveResult::SUCCESS);
  if (valid_) {
    const auto remaining = static_cast<size_t>(
        conn_.outstandings.packets.rend() - outstandingsIter_);
    for (size_t i = 1; i < std::min(remaining, kPrefetchDistance + 1); ++i) {
      prefetchPacket(*(outstandingsIter_ + i));
    }
  }
}

OutstandingPacketWrapper& AckedPacketIterator::operator*() {
  return *outstandingsIter_;
}

OutstandingPacketWrapper* AckedPacketIterator::operator->() {
  return &(*outstandingsIter_);
}

void AckedPacketIterator::eraseAckedOutstandings() {
  while (ackBlockIter_ != ackBlocks_.cend()) {
    auto moveResult = moveToNextValidInAckBlock(*ackBlockIter_);
    while (moveResult == MoveResult::SUCCESS) {
      auto eraseEnd = outstandingsIter_;
      while ((outstandingsIter_ != conn_.outstandings.packets.rend()) &&
             (outstandingsIter_->packet.header.getPacketSequenceNum() >=
              ackBlockIter_->startPacket) &&
             (outstandingsIter_->packet.header.getPacketNumberSpace() ==
              pnSpace_)) {
        MVCHECK(outstandingsIter_->metadata.scheduledForDestruction);
        MVCHECK_GT(conn_.outstandings.scheduledForDestructionCount, 0);
        conn_.outstandings.scheduledForDestructionCount--;
        outstandingsIter_++;
      }
      auto nextElem = conn_.outstandings.packets.erase(
          outstandingsIter_.base(), eraseEnd.base());
      outstandingsIter_ = std::reverse_iterator<decltype(nextElem)>(nextElem);
      eraseEnd = outstandingsIter_;
      moveResult = moveToNextValidInAckBlock(*ackBlockIter_);
    }
    ackBlockIter_++;
  }
  valid_ = false;
}

bool AckedPacketIterator::valid() {
  return valid_;
}

void AckedPacketIterator::next() {
  outstandingsIter_++;
  const auto remaining = static_cast<size_t>(
      conn_.outstandings.packets.rend() - outstandingsIter_);
  if (remaining == 0) {
    valid_ = false;
    return;
  }
  if (remaining > kPrefetchDistance) {
    prefetchPacket(*(outstandingsIter_ + kPrefetchDistance));
  }
  moveToNextValid();
}

AckedPacketIterator::MoveResult AckedPacketIterator::moveToNextValid() {
  while (ackBlockIter_ != ackBlocks_.cend()) {
    auto moveResult = moveToNextValidInAckBlock(*ackBlockIter_);

    if (outstandingsIter_ == conn_.outstandings.packets.rend()) {
      // We've reached the end of the outstanding packets.
      valid_ = false;
      return MoveResult::FAILURE;
    }

    if (moveResult == MoveResult::SUCCESS) {
      // We've found a valid packet.
      return MoveResult::SUCCESS;
    }

    ackBlockIter_++;
  }

  valid_ = false;
  return MoveResult::FAILURE;
}

AckedPacketIterator::MoveResult AckedPacketIterator::moveToNextValidInAckBlock(
    const AckBlock& ackBlock) {
  // Within a run of acked packets the current packet is already in this space
  // at or below the block's end. Searching would return it unchanged after
  // probing cold packets across the whole outstanding list.
  if (outstandingsIter_ == conn_.outstandings.packets.rend() ||
      outstandingsIter_->packet.header.getPacketNumberSpace() != pnSpace_ ||
      outstandingsIter_->packet.header.getPacketSequenceNum() >
          ackBlock.endPacket) {
    outstandingsIter_ = std::lower_bound(
        outstandingsIter_,
        conn_.outstandings.packets.rend(),
        ackBlock.endPacket,
        [&](const auto& packetWithTime, const auto& val) {
          return packetWithTime.packet.header.getPacketSequenceNum() > val;
        });
  }

  while (
      (outstandingsIter_ != conn_.outstandings.packets.rend()) &&
      (pnSpace_ != outstandingsIter_->packet.header.getPacketNumberSpace())) {
    outstandingsIter_++;
  }

  if ((outstandingsIter_ == conn_.outstandings.packets.rend()) ||
      (outstandingsIter_->packet.header.getPacketSequenceNum() <
       ackBlockIter_->startPacket)) {
    return MoveResult::FAILURE;
  }

  return MoveResult::SUCCESS;
}

} // namespace quic
