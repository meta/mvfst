/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/priority/HTTPPriorityQueueWithBroker.h>

#include <folly/chrono/Clock.h>

#include <optional>

namespace quic {

HTTPPriorityQueueWithBroker::HTTPPriorityQueueWithBroker()
    : HTTPPriorityQueueWithBroker(
          std::make_shared<const folly::chrono::SteadyClockImpl>()) {}

HTTPPriorityQueueWithBroker::HTTPPriorityQueueWithBroker(
    std::shared_ptr<const chrono::SteadyClock> clock)
    : clock_(std::move(clock)) {
  MVCHECK(clock_, "the broker asks gates with its clock's time");
}

void HTTPPriorityQueueWithBroker::setStreamGate(
    StreamId id,
    std::shared_ptr<StreamGate> gate) {
  MVCHECK(gate, "a stream's gate is removed with clearStreamGate");
  gates_[id] = std::move(gate);
}

bool HTTPPriorityQueueWithBroker::clearStreamGate(StreamId id) {
  return gates_.erase(id) > 0;
}

void HTTPPriorityQueueWithBroker::clear() {
  HTTPPriorityQueue::clear();
  // The transport clears the queue only when the connection closes.
  gates_.clear();
}

void HTTPPriorityQueueWithBroker::onStreamRemoved(Identifier id) {
  if (id.isStreamID()) {
    gates_.erase(id.asStreamID());
  }
}

PriorityQueue::Identifier HTTPPriorityQueueWithBroker::getNextScheduledID(
    quic::Optional<uint64_t> previousConsumed) {
  if (gates_.empty()) {
    return HTTPPriorityQueue::getNextScheduledID(previousConsumed);
  }
  const auto id = peekNextScheduledID();
  consumeServed(id, previousConsumed);
  return id;
}

PriorityQueue::Identifier HTTPPriorityQueueWithBroker::peekNextScheduledID()
    const {
  if (gates_.empty()) {
    return HTTPPriorityQueue::peekNextScheduledID();
  }
  return head().id;
}

PriorityQueue::Priority HTTPPriorityQueueWithBroker::headPriority() const {
  if (gates_.empty()) {
    return HTTPPriorityQueue::headPriority();
  }
  return head().priority;
}

void HTTPPriorityQueueWithBroker::consume(
    Identifier id,
    quic::Optional<uint64_t> consumed) {
  MVDCHECK(contains(id), "consumed a stream the queue doesn't hold");
  consumeServed(id, consumed);
}

HTTPPriorityQueueWithBroker::StreamGate* FOLLY_NULLABLE
HTTPPriorityQueueWithBroker::gateOf(Identifier id) const {
  if (!id.isStreamID()) {
    return nullptr;
  }
  auto it = gates_.find(id.asStreamID());
  return it == gates_.end() ? nullptr : it->second.get();
}

bool HTTPPriorityQueueWithBroker::needsPriority(
    StreamGate& gate,
    Identifier id,
    const Priority& priority,
    TimePoint now) const {
  StreamGate::WriteOpportunity opportunity;
  opportunity.id = id.asStreamID();
  opportunity.streamPriority = priority;
  opportunity.now = now;
  return gate.needsPriority(opportunity);
}

HTTPPriorityQueueWithBroker::Head HTTPPriorityQueueWithBroker::head() const {
  const auto now = clock_->now();
  // The first stream, in the base queue's order, that is ungated or whose
  // gate says yes.
  std::optional<Head> writer;
  std::ignore = peekFirstMatching([&](Identifier id, const Priority& priority) {
    auto* gate = gateOf(id);
    if (gate && !needsPriority(*gate, id, priority, now)) {
      return false;
    }
    writer = Head{.id = id, .priority = priority};
    return true;
  });
  if (writer) {
    return *writer;
  }
  // No stream writes ahead of the others, so the room no other stream wants
  // goes to the first gated stream: the base queue's own head, read without
  // this queue's overrides.
  return Head{
      .id = HTTPPriorityQueue::peekNextScheduledID(),
      .priority = HTTPPriorityQueue::headPriority()};
}

} // namespace quic
