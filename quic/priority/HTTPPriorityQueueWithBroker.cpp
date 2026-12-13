/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/priority/HTTPPriorityQueueWithBroker.h>

#include <folly/chrono/Clock.h>

namespace quic {

namespace {
// HTTP's least urgent urgency.
constexpr uint8_t kLeastUrgentUrgency = 7;
} // namespace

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
    const std::optional<Priority>& competing,
    TimePoint now) const {
  StreamGate::WriteOpportunity opportunity;
  opportunity.id = id.asStreamID();
  opportunity.streamPriority = priority;
  if (competing) {
    opportunity.competingPriority = *competing;
  }
  opportunity.now = now;
  return gate.needsPriority(opportunity);
}

HTTPPriorityQueueWithBroker::Head HTTPPriorityQueueWithBroker::head() const {
  const auto now = clock_->now();

  struct GatedStream {
    Head head;
    StreamGate* gate;
  };

  // The gated streams ahead of the first ungated one, in the base queue's
  // order, and that ungated stream.
  SmallVec<GatedStream, 4> gated;
  std::optional<Head> writer;
  std::ignore = peekFirstMatching([&](Identifier id, const Priority& priority) {
    if (auto* gate = gateOf(id)) {
      gated.push_back(
          GatedStream{
              .head = Head{.id = id, .priority = priority}, .gate = gate});
      return false;
    }
    writer = Head{.id = id, .priority = priority};
    return true;
  });
  // From the back, each gated stream is asked against the stream that writes
  // if it says no, and takes the writer's place after a yes, so the frontmost
  // yes writes.
  for (size_t i = gated.size(); i-- > 0;) {
    const auto& stream = gated[i];
    std::optional<Priority> competing;
    if (writer) {
      competing = writer->priority;
    }
    if (needsPriority(
            *stream.gate,
            stream.head.id,
            stream.head.priority,
            competing,
            now)) {
      writer = stream.head;
    }
  }
  if (writer) {
    return *writer;
  }
  // No stream writes ahead of the others, so the room no other stream wants
  // goes to the first gated stream: the base queue's own head, read without
  // this queue's overrides. That turn is at the least urgent level, so every
  // lost byte goes before its new data.
  return Head{
      .id = HTTPPriorityQueue::peekNextScheduledID(),
      .priority = Priority(kLeastUrgentUrgency, /*incremental=*/true)};
}

} // namespace quic
