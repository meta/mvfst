/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/mvfst-config.h>

#include <quic/common/FunctionRef.h>
#include <quic/common/Optional.h>
#include <quic/priority/PriorityQueue.h>
#include <list>

namespace quic {

class RoundRobin {
 public:
  RoundRobin() = default;
  ~RoundRobin() = default;

  // Moving a std::list invalidates only its past-the-end iterator, so nextIt_
  // has to be re-seated rather than copied whenever it is not on an element -
  // which is always the case for an empty RoundRobin.  Copying would leave
  // nextIt_ pointing into the source list, so it is disallowed.
  RoundRobin(RoundRobin&& other) noexcept;
  RoundRobin& operator=(RoundRobin&& other) noexcept;
  RoundRobin(const RoundRobin&) = delete;
  RoundRobin& operator=(const RoundRobin&) = delete;

  // A turn ends after n calls to consume(), or after that many bytes have been
  // reported to it.  Bytes are the fairer measure when elements differ in how
  // much they write per turn.
  void advanceAfterNext(size_t n);
  void advanceAfterBytes(uint64_t bytes);

  [[nodiscard]] bool empty() const;
  void insert(quic::PriorityQueue::Identifier value);
  bool erase(quic::PriorityQueue::Identifier value);
  quic::PriorityQueue::Identifier getNext(
      const quic::Optional<uint64_t>& bytes);
  [[nodiscard]] quic::PriorityQueue::Identifier peekNext() const;
  // The first element, from the one whose turn it is around the rotation, for
  // which `matches` is true. Changes nothing. An extension point for queues
  // that implement more sophisticated priority schemes on a RoundRobin.
  [[nodiscard]] quic::Optional<quic::PriorityQueue::Identifier>
  peekFirstMatching(
      FunctionRef<bool(quic::PriorityQueue::Identifier)> matches) const;
  // Moves `value` to the end of the rotation, just before the element whose
  // turn it is, without reallocating it. The turn, and its progress, stay where
  // they were. Does nothing for the element whose turn it is, or one not in the
  // rotation.
  void moveBehindTurn(quic::PriorityQueue::Identifier value);
  void consume(const quic::Optional<uint64_t>& bytes);
  void clear();

 private:
  using ListType = std::list<PriorityQueue::Identifier>;

  // Where `value` is in list_, or list_.end() if it isn't.
  ListType::iterator find(PriorityQueue::Identifier value);
  void erase(ListType::iterator eraseIt);
  void maybeAdvance();
  void buildIndex();

  ListType list_;
  ListType::iterator nextIt_{list_.end()};
  ValueMap<
      PriorityQueue::Identifier,
      ListType::iterator,
      PriorityQueue::Identifier::hash>
      indexMap_;
  enum class AdvanceType : uint8_t { Nexts, Bytes };
  AdvanceType advanceType_{AdvanceType::Nexts};
  bool useIndexMap_{false};
  uint64_t advanceAfter_{1};
  uint64_t current_{0};
};

} // namespace quic
