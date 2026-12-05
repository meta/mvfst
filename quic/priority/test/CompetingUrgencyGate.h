/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/priority/HTTPPriorityQueue.h>
#include <quic/priority/HTTPPriorityQueueWithBroker.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

namespace quic::test {

/**
 * A StreamGate for tests that answers by the urgency of the stream that
 * writes if it says no, and records that urgency for every question:
 * std::nullopt when no other stream would write.
 */
class CompetingUrgencyGate : public HTTPPriorityQueueWithBroker::StreamGate {
 public:
  using Urgency = std::optional<uint8_t>;
  using Answer = std::function<bool(Urgency competing)>;
  using Questions = std::vector<Urgency>;

  explicit CompetingUrgencyGate(Answer answerFn)
      : answer(std::move(answerFn)) {}

  bool needsPriority(const WriteOpportunity& opportunity) noexcept override {
    Urgency competing;
    if (opportunity.competingPriority) {
      competing =
          HTTPPriorityQueue::Priority(*opportunity.competingPriority)->urgency;
    }
    questions.push_back(competing);
    return answer(competing);
  }

  // How the gate answers; a test may replace it between questions.
  Answer answer;
  // The competing urgency of each question, in the order asked.
  Questions questions;
};

} // namespace quic::test
