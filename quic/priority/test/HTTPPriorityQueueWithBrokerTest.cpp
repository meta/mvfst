/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <folly/Portability.h>
#include <folly/portability/GMock.h>
#include <folly/portability/GTest.h>
#include <quic/priority/HTTPPriorityQueue.h>
#include <quic/priority/HTTPPriorityQueueWithBroker.h>
#include <quic/priority/test/CompetingUrgencyGate.h>

#include <functional>
#include <optional>
#include <vector>

namespace {

using namespace quic;
using namespace std::chrono_literals;
using Identifier = PriorityQueue::Identifier;
using quic::test::CompetingUrgencyGate;

Identifier sid(uint64_t id) {
  return Identifier::fromStreamID(id);
}

HTTPPriorityQueue::Priority urgency(uint8_t value, bool incremental = false) {
  return {value, incremental};
}

class FakeGate : public HTTPPriorityQueueWithBroker::StreamGate {
 public:
  bool needsPriority(const WriteOpportunity& opportunity) noexcept override {
    opportunities.push_back(opportunity);
    return yes;
  }

  bool yes{false};
  std::vector<WriteOpportunity> opportunities;
};

// A steady clock that reads `time`, which a test sets.
class FakeSteadyClock : public quic::chrono::SteadyClock {
 public:
  [[nodiscard]] TimePoint now() const override {
    return time;
  }

  TimePoint time{quic::Clock::now()};
};

class HTTPPriorityQueueWithBrokerTest : public testing::Test {
 protected:
  // Stream 0 is gated at urgency 0; stream 4 isn't, at urgency 5.
  void queueGatedAndUngated() {
    queue_.setStreamGate(0, gate_);
    queue_.insertOrUpdate(sid(0), urgency(0));
    queue_.insertOrUpdate(sid(4), urgency(5));
  }

  // The order the scheduler writes the streams in, each writing all it has,
  // with no transaction open.
  std::vector<uint64_t> drain() {
    std::vector<uint64_t> order;
    while (!queue_.empty()) {
      order.push_back(queue_.peekNextScheduledID().asStreamID());
      queue_.erase(sid(order.back()));
    }
    return order;
  }

  // One packet the head fills.
  uint64_t fillPacket() {
    auto txn = queue_.beginTransaction();
    const auto id = queue_.peekNextScheduledID();
    queue_.consume(id, 1200);
    queue_.commitTransaction(std::move(txn));
    return id.asStreamID();
  }

  std::shared_ptr<FakeSteadyClock> clock_{std::make_shared<FakeSteadyClock>()};
  HTTPPriorityQueueWithBroker queue_{clock_};
  std::shared_ptr<FakeGate> gate_{std::make_shared<FakeGate>()};
};

TEST_F(HTTPPriorityQueueWithBrokerTest, WithoutGatesMatchesTheBaseQueue) {
  HTTPPriorityQueue bare;
  std::vector<std::function<void(PriorityQueue&)>> steps{
      [](PriorityQueue& q) {
        q.insertOrUpdate(sid(0), urgency(3, /*incremental=*/true));
      },
      [](PriorityQueue& q) {
        q.insertOrUpdate(sid(4), urgency(3, /*incremental=*/true));
      },
      [](PriorityQueue& q) { q.insertOrUpdate(sid(8), urgency(1)); },
      [](PriorityQueue& q) {
        q.insertOrUpdate(
            Identifier::fromDatagramFlowID(1),
            urgency(3, /*incremental=*/true));
      },
      [](PriorityQueue& q) { q.consume(100); },
      [](PriorityQueue& q) {
        auto txn = q.beginTransaction();
        q.erase(sid(8));
        q.consume(q.peekNextScheduledID(), 100);
        q.rollbackTransaction(std::move(txn));
      },
      [](PriorityQueue& q) {
        auto txn = q.beginTransaction();
        q.erase(sid(8));
        q.commitTransaction(std::move(txn));
      },
      [](PriorityQueue& q) { q.updateIfExist(sid(0), urgency(2)); },
      [](PriorityQueue& q) {
        q.insertOrUpdate(
            sid(12),
            HTTPPriorityQueue::Priority(HTTPPriorityQueue::Priority::PAUSED));
      },
      [](PriorityQueue& q) { q.getNextScheduledID(50); },
      [](PriorityQueue& q) { q.erase(sid(0)); },
      [](PriorityQueue& q) { q.getNextScheduledID(std::nullopt); },
      [](PriorityQueue& q) { q.clear(); },
  };

  for (size_t i = 0; i < steps.size(); ++i) {
    SCOPED_TRACE(i);
    steps[i](queue_);
    steps[i](bare);
    ASSERT_EQ(queue_.empty(), bare.empty());
    for (auto id : {sid(0), sid(4), sid(8), sid(12)}) {
      EXPECT_EQ(queue_.contains(id), bare.contains(id));
    }
    if (!bare.empty()) {
      EXPECT_EQ(queue_.peekNextScheduledID(), bare.peekNextScheduledID());
      EXPECT_TRUE(
          bare.equalPriority(queue_.headPriority(), bare.headPriority()));
    }
  }
}

TEST_F(HTTPPriorityQueueWithBrokerTest, NoPassesTheStreamOver) {
  queueGatedAndUngated();
  clock_->time += 5ms;

  EXPECT_EQ(queue_.peekNextScheduledID(), sid(4));

  ASSERT_EQ(gate_->opportunities.size(), 1);
  const auto& asked = gate_->opportunities[0];
  EXPECT_EQ(asked.id, 0);
  EXPECT_TRUE(queue_.equalPriority(asked.streamPriority, urgency(0)));
  ASSERT_TRUE(asked.competingPriority.has_value());
  EXPECT_TRUE(queue_.equalPriority(*asked.competingPriority, urgency(5)));
  EXPECT_EQ(asked.now, clock_->time);
  EXPECT_TRUE(queue_.equalPriority(queue_.headPriority(), urgency(5)));
  EXPECT_EQ(drain(), (std::vector<uint64_t>{4, 0}));
}

// Each question names the stream that writes instead after a no, and nothing
// once no other stream has anything to send.
TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    QuestionsNameTheStreamThatWritesInstead) {
  queueGatedAndUngated();
  queue_.insertOrUpdate(sid(8), urgency(3));

  ASSERT_EQ(queue_.peekNextScheduledID(), sid(8));
  queue_.erase(sid(8));
  ASSERT_EQ(queue_.peekNextScheduledID(), sid(4));
  queue_.erase(sid(4));
  ASSERT_EQ(queue_.peekNextScheduledID(), sid(0));

  ASSERT_EQ(gate_->opportunities.size(), 3);
  EXPECT_TRUE(queue_.equalPriority(
      *gate_->opportunities[0].competingPriority, urgency(3)));
  EXPECT_TRUE(queue_.equalPriority(
      *gate_->opportunities[1].competingPriority, urgency(5)));
  EXPECT_FALSE(gate_->opportunities[2].competingPriority.has_value());
}

TEST_F(HTTPPriorityQueueWithBrokerTest, YesKeepsOwnPriority) {
  gate_->yes = true;
  queueGatedAndUngated();

  EXPECT_TRUE(queue_.equalPriority(queue_.headPriority(), urgency(0)));
  EXPECT_EQ(drain(), (std::vector<uint64_t>{0, 4}));
}

// Streams after the first ungated one are never asked: they come after it
// whatever their gates say.
TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    StreamsBehindTheFirstUngatedOneAreNotAsked) {
  auto gate8 = std::make_shared<FakeGate>();
  gate8->yes = true;
  queueGatedAndUngated();
  queue_.setStreamGate(8, gate8);
  queue_.insertOrUpdate(sid(8), urgency(6));

  EXPECT_EQ(queue_.peekNextScheduledID(), sid(4));

  EXPECT_EQ(gate_->opportunities.size(), 1);
  EXPECT_TRUE(gate8->opportunities.empty());
}

// Gated streams ahead of the first ungated one are asked from the back, each
// once, and the frontmost yes writes.
TEST_F(HTTPPriorityQueueWithBrokerTest, FirstYesInOrderWrites) {
  auto gate4 = std::make_shared<FakeGate>();
  auto gate8 = std::make_shared<FakeGate>();
  queue_.setStreamGate(0, gate_);
  queue_.setStreamGate(4, gate4);
  queue_.setStreamGate(8, gate8);
  queue_.insertOrUpdate(sid(0), urgency(0));
  queue_.insertOrUpdate(sid(4), urgency(1));
  queue_.insertOrUpdate(sid(8), urgency(2));
  queue_.insertOrUpdate(sid(12), urgency(3));
  gate4->yes = true;
  gate8->yes = true;

  EXPECT_EQ(queue_.peekNextScheduledID(), sid(4));

  EXPECT_EQ(gate_->opportunities.size(), 1);
  EXPECT_EQ(gate4->opportunities.size(), 1);
  EXPECT_EQ(gate8->opportunities.size(), 1);
}

// With nothing else to send, a gated stream that says no gets the room.
TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    RoomNoOtherStreamWantsGoesToAGatedStream) {
  queue_.setStreamGate(0, gate_);
  queue_.insertOrUpdate(sid(0), urgency(0));

  EXPECT_EQ(queue_.peekNextScheduledID(), sid(0));
}

// With several gated streams ahead of the first ungated one, each gate is
// asked against the stream that really writes if it says no.
TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    EachGateIsAskedAgainstTheStreamThatWrites) {
  using Urgency = CompetingUrgencyGate::Urgency;
  using Questions = CompetingUrgencyGate::Questions;
  {
    SCOPED_TRACE("X takes the room G holds back for");
    // G at urgency 0 goes first only ahead of urgency 6; X at urgency 1
    // goes first ahead of anything; C at urgency 6 isn't gated.
    auto g = std::make_shared<CompetingUrgencyGate>(
        [](Urgency c) { return c == 6; });
    auto x =
        std::make_shared<CompetingUrgencyGate>([](Urgency) { return true; });
    HTTPPriorityQueueWithBroker queue;
    queue.setStreamGate(0, g);
    queue.setStreamGate(4, x);
    queue.insertOrUpdate(sid(0), urgency(0));
    queue.insertOrUpdate(sid(4), urgency(1));
    queue.insertOrUpdate(sid(8), urgency(6));

    EXPECT_EQ(queue.peekNextScheduledID(), sid(4));
    EXPECT_EQ(g->questions, Questions{1});
    EXPECT_EQ(x->questions, Questions{6});
  }
  {
    SCOPED_TRACE("G1 goes ahead of G3, which writes if G1 says no");
    // G1 at urgency 0 goes first ahead of urgency 2 or lower; G2 at urgency 1
    // only ahead of urgency 6; G3 at urgency 2 ahead of urgency 6. C at
    // urgency 6 isn't gated. If G1 said no, G2 would too, and G3 would
    // write, so G1 is asked against G3's urgency.
    auto g1 = std::make_shared<CompetingUrgencyGate>(
        [](Urgency c) { return c >= 2; });
    auto g2 = std::make_shared<CompetingUrgencyGate>(
        [](Urgency c) { return c == 6; });
    auto g3 = std::make_shared<CompetingUrgencyGate>(
        [](Urgency c) { return c == 6; });
    HTTPPriorityQueueWithBroker queue;
    queue.setStreamGate(0, g1);
    queue.setStreamGate(4, g2);
    queue.setStreamGate(8, g3);
    queue.insertOrUpdate(sid(0), urgency(0));
    queue.insertOrUpdate(sid(4), urgency(1));
    queue.insertOrUpdate(sid(8), urgency(2));
    queue.insertOrUpdate(sid(12), urgency(6));

    EXPECT_EQ(queue.peekNextScheduledID(), sid(0));
    EXPECT_EQ(g3->questions, Questions{6});
    EXPECT_EQ(g2->questions, Questions{2});
    EXPECT_EQ(g1->questions, Questions{2});
  }
}

TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    StreamQueuedBeforeItsGateIsGatedAtOnce) {
  queue_.insertOrUpdate(sid(0), urgency(0));
  queue_.insertOrUpdate(sid(4), urgency(5));

  queue_.setStreamGate(0, gate_);

  EXPECT_EQ(drain(), (std::vector<uint64_t>{4, 0}));
}

TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    ClearedGateLeavesTheStreamAtItsPriority) {
  queueGatedAndUngated();

  EXPECT_TRUE(queue_.clearStreamGate(0));

  EXPECT_FALSE(queue_.clearStreamGate(0));
  EXPECT_EQ(drain(), (std::vector<uint64_t>{0, 4}));
}

// Reading the head asks the gates but changes nothing in the queue.
TEST_F(HTTPPriorityQueueWithBrokerTest, ReadingTheHeadChangesNothing) {
  queue_.setStreamGate(0, gate_);
  queue_.insertOrUpdate(sid(0), urgency(6, /*incremental=*/true));
  queue_.insertOrUpdate(sid(4), urgency(6, /*incremental=*/true));
  queue_.insertOrUpdate(sid(8), urgency(2));

  for (int i = 0; i < 100; ++i) {
    EXPECT_EQ(queue_.peekNextScheduledID(), sid(8));
    EXPECT_TRUE(queue_.equalPriority(queue_.headPriority(), urgency(2)));
    EXPECT_FALSE(queue_.empty());
  }
  queue_.erase(sid(8));
  for (int i = 0; i < 100; ++i) {
    EXPECT_EQ(queue_.peekNextScheduledID(), sid(4));
  }

  // Stream 0 still has the turn in its round robin.
  gate_->yes = true;
  EXPECT_EQ(drain(), (std::vector<uint64_t>{0, 4}));
}

// Passing over a gated stream never moves its peers' round robin: the peer
// served goes to the end of the rotation, and the gated stream keeps its turn.
TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    PassedOverStreamKeepsItsRoundRobinTurn) {
  queue_.setStreamGate(0, gate_);
  queue_.insertOrUpdate(sid(0), urgency(6, /*incremental=*/true));
  queue_.insertOrUpdate(sid(4), urgency(6, /*incremental=*/true));
  queue_.insertOrUpdate(sid(8), urgency(6, /*incremental=*/true));
  std::vector<uint64_t> writers;

  for (const bool yes : {false, true, false, false, true, true, false}) {
    gate_->yes = yes;
    writers.push_back(fillPacket());
  }

  EXPECT_EQ(writers, (std::vector<uint64_t>{4, 0, 8, 4, 0, 8, 4}));
}

// Gated streams that all say no, with nothing else to send, take turns.
TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    GatedStreamsTakeTurnsAtRoomNobodyWants) {
  auto gate8 = std::make_shared<FakeGate>();
  queue_.setStreamGate(0, gate_);
  queue_.setStreamGate(8, gate8);
  queue_.insertOrUpdate(sid(0), urgency(0, /*incremental=*/true));
  queue_.insertOrUpdate(sid(8), urgency(0, /*incremental=*/true));

  std::vector<uint64_t> writers;
  writers.reserve(4);
  for (int i = 0; i < 4; ++i) {
    writers.push_back(fillPacket());
  }

  EXPECT_EQ(writers, (std::vector<uint64_t>{0, 8, 0, 8}));
}

TEST_F(HTTPPriorityQueueWithBrokerTest, GetNextConsumesTheStreamItReturns) {
  queue_.setStreamGate(0, gate_);
  queue_.insertOrUpdate(sid(0), urgency(6, /*incremental=*/true));
  queue_.insertOrUpdate(sid(4), urgency(6, /*incremental=*/true));
  queue_.insertOrUpdate(sid(8), urgency(6, /*incremental=*/true));

  EXPECT_EQ(queue_.getNextScheduledID(1200), sid(4));
  EXPECT_EQ(queue_.getNextScheduledID(1200), sid(8));
  gate_->yes = true;

  EXPECT_EQ(queue_.getNextScheduledID(1200), sid(0));
}

// The base queue's rollback restores whatever the scheduler erased in the
// packet, gated or not.
TEST_F(HTTPPriorityQueueWithBrokerTest, RollbackRestoresErasedStreams) {
  queueGatedAndUngated();
  auto txn = queue_.beginTransaction();
  queue_.erase(sid(4));
  queue_.erase(sid(0));
  EXPECT_TRUE(queue_.empty());

  queue_.rollbackTransaction(std::move(txn));

  EXPECT_EQ(drain(), (std::vector<uint64_t>{4, 0}));
}

TEST_F(HTTPPriorityQueueWithBrokerTest, CommitKeepsErasedStreamsErased) {
  queueGatedAndUngated();
  auto txn = queue_.beginTransaction();
  queue_.erase(sid(0));

  queue_.commitTransaction(std::move(txn));

  EXPECT_EQ(drain(), (std::vector<uint64_t>{4}));
}

// The transport queues a stream outside any transaction when the app writes,
// bytes are lost, flow control opens or a priority changes; no later
// rollback undoes it.
TEST_F(HTTPPriorityQueueWithBrokerTest, QueueingOutsideATransactionStays) {
  queueGatedAndUngated();

  auto txn = queue_.beginTransaction();
  queue_.rollbackTransaction(std::move(txn));

  EXPECT_EQ(drain(), (std::vector<uint64_t>{4, 0}));
}

// A reset or close erases a gated stream outside any transaction; a later
// packet's rollback doesn't bring it back.
TEST_F(HTTPPriorityQueueWithBrokerTest, EraseOutsideATransactionStays) {
  queueGatedAndUngated();
  queue_.erase(sid(0));
  auto txn = queue_.beginTransaction();
  queue_.erase(sid(4));

  queue_.rollbackTransaction(std::move(txn));

  EXPECT_FALSE(queue_.contains(sid(0)));
  EXPECT_EQ(drain(), (std::vector<uint64_t>{4}));
}

TEST_F(HTTPPriorityQueueWithBrokerTest, ClearDropsTheGates) {
  queueGatedAndUngated();

  queue_.clear();

  EXPECT_TRUE(queue_.empty());
  EXPECT_FALSE(queue_.contains(sid(0)));
  EXPECT_FALSE(queue_.clearStreamGate(0));
}

// A removed stream's gate goes with it, and once no gate is left the queue
// schedules as the base queue alone.
TEST_F(HTTPPriorityQueueWithBrokerTest, RemovedStreamLosesItsGate) {
  queueGatedAndUngated();
  queue_.erase(sid(0));

  queue_.onStreamRemoved(sid(0));

  EXPECT_FALSE(queue_.clearStreamGate(0));
  queue_.insertOrUpdate(sid(8), urgency(0));
  EXPECT_EQ(queue_.peekNextScheduledID(), sid(8));
  EXPECT_EQ(gate_->opportunities.size(), 0);
}

// Datagram flows are scheduled among the streams, and a gated stream that
// says no gets the room they leave.
TEST_F(HTTPPriorityQueueWithBrokerTest, DatagramFlowsShareTheQueue) {
  const auto flow = Identifier::fromDatagramFlowID(1);
  queueGatedAndUngated();
  queue_.insertOrUpdate(flow, urgency(3, /*incremental=*/true));

  std::vector<Identifier> order;
  while (!queue_.empty()) {
    order.push_back(queue_.peekNextScheduledID());
    queue_.erase(order.back());
  }

  EXPECT_EQ(order, (std::vector<Identifier>{flow, sid(4), sid(0)}));
}

// The transport requeues a stream inside the packet's transaction when it
// records the packet; committing or rolling back, as on an error, leaves the
// queue consistent.
TEST_F(HTTPPriorityQueueWithBrokerTest, RequeueWhileRecordingAPacket) {
  for (const bool commit : {true, false}) {
    SCOPED_TRACE(commit);
    HTTPPriorityQueueWithBroker queue;
    auto gate = std::make_shared<FakeGate>();
    gate->yes = true;
    queue.setStreamGate(0, gate);
    queue.insertOrUpdate(sid(0), urgency(0));
    queue.insertOrUpdate(sid(4), urgency(5));
    auto txn = queue.beginTransaction();
    ASSERT_EQ(queue.peekNextScheduledID(), sid(0));
    queue.consume(sid(0), 1200);
    gate->yes = false;
    queue.insertOrUpdate(sid(0), urgency(0));

    if (commit) {
      queue.commitTransaction(std::move(txn));
    } else {
      queue.rollbackTransaction(std::move(txn));
    }

    EXPECT_EQ(queue.peekNextScheduledID(), sid(4));
    EXPECT_TRUE(queue.contains(sid(0)));
    EXPECT_TRUE(queue.contains(sid(4)));
  }
}

// With no stream that writes ahead of the others, the room goes to the base
// queue's own head, at the least urgent level, so lost bytes at any level go
// first.
TEST_F(HTTPPriorityQueueWithBrokerTest, IdleRoomGoesToTheBaseQueuesHead) {
  auto lowerGate = std::make_shared<FakeGate>();
  queue_.setStreamGate(0, gate_);
  queue_.setStreamGate(4, lowerGate);
  queue_.insertOrUpdate(sid(0), urgency(2));
  queue_.insertOrUpdate(sid(4), urgency(5, /*incremental=*/true));

  EXPECT_EQ(queue_.peekNextScheduledID(), sid(0));
  EXPECT_EQ(
      HTTPPriorityQueue::Priority(queue_.headPriority()),
      urgency(7, /*incremental=*/true));
  EXPECT_EQ(queue_.headHTTPPriority(), urgency(7, /*incremental=*/true));
  EXPECT_FALSE(gate_->opportunities.empty());
  EXPECT_FALSE(lowerGate->opportunities.empty());

  lowerGate->yes = true;
  EXPECT_EQ(queue_.peekNextScheduledID(), sid(4));
  EXPECT_EQ(queue_.headHTTPPriority(), urgency(5, /*incremental=*/true));
}

#if !defined(NDEBUG) && !defined(_WIN32)
TEST_F(
    HTTPPriorityQueueWithBrokerTest,
    ConsumingAStreamNotQueuedFailsTheDebugCheck) {
  if (folly::kIsSanitize) {
    GTEST_SKIP() << "death tests are unreliable under sanitizers";
  }
  queueGatedAndUngated();

  EXPECT_DEATH(
      queue_.consume(sid(8), 100), "consumed a stream the queue doesn't hold");
}
#endif

} // namespace
