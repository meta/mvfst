/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <folly/portability/GMock.h>
#include <folly/portability/GTest.h>
#include <quic/priority/HTTPPriorityQueue.h>
#include <algorithm>
#include <array>
#include <deque>
#include <list>
#include <optional>
#include <random>
#include <tuple>

namespace {

using namespace quic;
using Identifier = quic::PriorityQueue::Identifier;

class HTTPPriorityQueueTest : public testing::Test {
 protected:
  HTTPPriorityQueue queue_;
};

TEST_F(HTTPPriorityQueueTest, EmptyQueue) {
  queue_.clear();
  EXPECT_TRUE(queue_.empty());
}

TEST_F(HTTPPriorityQueueTest, IncrementalEmptyQueue) {
  auto id = Identifier::fromStreamID(1);
  auto priority = HTTPPriorityQueue::Priority(0, true);
  queue_.insertOrUpdate(id, priority);
  EXPECT_FALSE(queue_.empty());
  queue_.clear();
  EXPECT_TRUE(queue_.empty());
}

TEST_F(HTTPPriorityQueueTest, Compare) {
  std::vector<HTTPPriorityQueue::Priority> pris = {
      {0, false},
      {0, false, 1},
      {0, true},
      PriorityQueue::Priority(),
      {7, false},
      {7, false, std::numeric_limits<uint32_t>::max()},
      {7, true},
      {HTTPPriorityQueue::Priority::PAUSED}};
  for (size_t i = 0; i < pris.size(); ++i) {
    for (size_t j = 0; j < pris.size(); ++j) {
      EXPECT_TRUE(
          (i == j && pris[i] == pris[j]) || (i != j && !(pris[i] == pris[j])));
      EXPECT_TRUE(
          (i == j && queue_.equalPriority(pris[i], pris[j])) ||
          (i != j && !queue_.equalPriority(pris[i], pris[j])));
      EXPECT_TRUE(i >= j || (i < j && pris[i] < pris[j])) << i << " " << j;
    }
  }
  // TODO: will change when default changes
  EXPECT_EQ(pris[3], HTTPPriorityQueue::Priority(3, true));
  PriorityQueue::Priority baseDefaultPri;
  auto* defaultPri = static_cast<HTTPPriorityQueue::Priority*>(&baseDefaultPri);
  EXPECT_TRUE(
      HTTPPriorityQueue::Priority(
          3, false, std::numeric_limits<uint32_t>::max()) < *defaultPri);
  EXPECT_TRUE(
      *defaultPri < HTTPPriorityQueue::Priority(
                        4, false, std::numeric_limits<uint32_t>::max()));
}

TEST_F(HTTPPriorityQueueTest, InsertSingleElement) {
  auto id = Identifier::fromStreamID(1);
  auto priority = HTTPPriorityQueue::Priority(0, false);
  queue_.insertOrUpdate(id, priority);
  EXPECT_FALSE(queue_.empty());
  EXPECT_EQ(queue_.getNextScheduledID(std::nullopt), id);
}

TEST_F(HTTPPriorityQueueTest, InsertMultipleElements) {
  auto id1 = Identifier::fromStreamID(1);
  auto id2 = Identifier::fromStreamID(2);
  auto priority1 = HTTPPriorityQueue::Priority(0, false);
  auto priority2 = HTTPPriorityQueue::Priority(1, false);
  queue_.insertOrUpdate(id1, priority1);
  queue_.insertOrUpdate(id2, priority2);
  EXPECT_EQ(queue_.getNextScheduledID(std::nullopt), id1);
  EXPECT_EQ(queue_.getNextScheduledID(std::nullopt), id1);
  queue_.erase(id1);
  EXPECT_EQ(queue_.getNextScheduledID(std::nullopt), id2);
}

TEST_F(HTTPPriorityQueueTest, UpdatePriority) {
  auto id = Identifier::fromStreamID(1);
  auto priority = HTTPPriorityQueue::Priority(0, false);
  queue_.insertOrUpdate(id, priority);
  auto newPriority = HTTPPriorityQueue::Priority(1, false);
  queue_.updateIfExist(id, newPriority);
  EXPECT_EQ(queue_.getNextScheduledID(std::nullopt), id);
  queue_.updateIfExist(id, newPriority);
  EXPECT_EQ(queue_.getNextScheduledID(std::nullopt), id);
}

TEST_F(HTTPPriorityQueueTest, EraseElement) {
  auto id = Identifier::fromStreamID(1);
  auto priority = HTTPPriorityQueue::Priority(0, false);
  queue_.insertOrUpdate(id, priority);
  queue_.erase(id);
  EXPECT_TRUE(queue_.empty());
  queue_.updateIfExist(id, HTTPPriorityQueue::Priority(0, false));
}

TEST_F(HTTPPriorityQueueTest, HeapUpOnErase) {
  std::vector<size_t> items{1, 4, 2, 5, 6, 3};
  for (auto i : items) {
    // identical priority and order, sort by stream ID
    queue_.insertOrUpdate(
        Identifier::fromStreamID(i), HTTPPriorityQueue::Priority(0, false, 0));
  }
  queue_.erase(Identifier::fromStreamID(5)); // swaps with 3 which moves up
  for (auto i = 1; i < 7; i++) {
    if (i == 5) {
      continue;
    }
    EXPECT_EQ(queue_.getNextScheduledID(std::nullopt).asUint64(), i);
    queue_.erase(Identifier::fromStreamID(i));
  }
  EXPECT_TRUE(queue_.empty());
}

TEST_F(HTTPPriorityQueueTest, UpdateIncrementalToNonIncremental) {
  auto id = Identifier::fromStreamID(1);
  auto priority = HTTPPriorityQueue::Priority(7, true);
  queue_.insertOrUpdate(id, priority);
  auto id2 = Identifier::fromStreamID(2);
  queue_.insertOrUpdate(id2, HTTPPriorityQueue::Priority(0, true));

  // Update from incremental to non-incremental (updateIfExist)
  queue_.updateIfExist(id, HTTPPriorityQueue::Priority(0, false));
  EXPECT_TRUE(queue_.getNextScheduledID(std::nullopt) == id);
  queue_.erase(id);
  EXPECT_TRUE(queue_.getNextScheduledID(std::nullopt) == id2);
  // Update from incremental to non-incremental (insertOrUpdate)
  queue_.insertOrUpdate(id2, HTTPPriorityQueue::Priority(0, false));
  EXPECT_TRUE(
      queue_.headHTTPPriority() == HTTPPriorityQueue::Priority(0, false));
}

TEST_F(HTTPPriorityQueueTest, UpdateNonIncrementalToIncremental) {
  auto id = Identifier::fromStreamID(1);
  auto priority = HTTPPriorityQueue::Priority(0, false);
  queue_.insertOrUpdate(id, priority);
  auto id2 = Identifier::fromStreamID(2);
  queue_.insertOrUpdate(id2, HTTPPriorityQueue::Priority(0, true));

  // Update from non-incremental to incremental
  priority = HTTPPriorityQueue::Priority(0, true);
  queue_.updateIfExist(id, priority);
  EXPECT_TRUE(queue_.contains(id));
  EXPECT_TRUE(queue_.getNextScheduledID(std::nullopt) == id2);
  EXPECT_TRUE(queue_.getNextScheduledID(std::nullopt) == id);
}

TEST_F(HTTPPriorityQueueTest, UpdateIncrementalUrgency) {
  auto id = Identifier::fromStreamID(1);
  auto priority = HTTPPriorityQueue::Priority(0, true);
  queue_.insertOrUpdate(id, priority);

  // Update urgency of incremental priority from 0 -> 1
  priority = HTTPPriorityQueue::Priority(1, true);
  queue_.updateIfExist(id, priority);
  EXPECT_TRUE(queue_.contains(id));
  EXPECT_TRUE(queue_.getNextScheduledID(std::nullopt) == id);
  EXPECT_TRUE(
      queue_.headHTTPPriority() == HTTPPriorityQueue::Priority(1, true));
}

TEST_F(HTTPPriorityQueueTest, InsertOrUpdateNoOp) {
  auto id = Identifier::fromStreamID(1);
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(0, true));
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(0, true));

  // Update urgency of incremental priority from 0 -> 1
  queue_.updateIfExist(id, HTTPPriorityQueue::Priority(1, true));
  EXPECT_TRUE(queue_.contains(id));
  EXPECT_TRUE(queue_.getNextScheduledID(std::nullopt) == id);
  EXPECT_TRUE(
      queue_.headHTTPPriority() == HTTPPriorityQueue::Priority(1, true));
}

TEST_F(HTTPPriorityQueueTest, PeekAndClear) {
  for (size_t i = 0; i < 16; i++) {
    queue_.insertOrUpdate(
        Identifier::fromStreamID(i), HTTPPriorityQueue::Priority(i / 2, i % 2));
  }
  EXPECT_EQ(queue_.peekNextScheduledID(), Identifier::fromStreamID(0));
  EXPECT_EQ(queue_.peekNextScheduledID(), Identifier::fromStreamID(0));
  queue_.erase(Identifier::fromStreamID(0));
  EXPECT_EQ(queue_.peekNextScheduledID(), Identifier::fromStreamID(1));
  EXPECT_EQ(queue_.peekNextScheduledID(), Identifier::fromStreamID(1));
  queue_.clear();
}

TEST_F(HTTPPriorityQueueTest, DoubleBeginTransaction) {
  auto txn = queue_.beginTransaction();
  queue_.insertOrUpdate(
      Identifier::fromStreamID(0), HTTPPriorityQueue::Priority(7, false));
  // begin without commit/rollback => rollback
  txn = queue_.beginTransaction();
  queue_.insertOrUpdate(
      Identifier::fromStreamID(1), HTTPPriorityQueue::Priority(0, false));
  queue_.rollbackTransaction(std::move(txn));
  EXPECT_TRUE(queue_.contains(Identifier::fromStreamID(0)));
  EXPECT_TRUE(queue_.contains(Identifier::fromStreamID(1)));
}

TEST_F(HTTPPriorityQueueTest, InsertWithoutTransaction) {
  // no txn, erase not rollbackable.
  queue_.insertOrUpdate(
      Identifier::fromStreamID(0), HTTPPriorityQueue::Priority(7, false));
  queue_.erase(Identifier::fromStreamID(0));
  // beginTransaction here
  auto txn = queue_.beginTransaction();
  queue_.insertOrUpdate(
      Identifier::fromStreamID(1), HTTPPriorityQueue::Priority(0, false));
  queue_.rollbackTransaction(std::move(txn));
  EXPECT_FALSE(queue_.contains(Identifier::fromStreamID(0)));
  EXPECT_TRUE(queue_.contains(Identifier::fromStreamID(1)));
}

TEST_F(HTTPPriorityQueueTest, Paused) {
  auto id = Identifier::fromStreamID(0);
  // insert paused -> nope
  HTTPPriorityQueue::Priority paused(HTTPPriorityQueue::Priority::PAUSED);
  queue_.insertOrUpdate(id, paused);
  EXPECT_TRUE(queue_.empty());

  // update unpaused(seq) -> paused: deleted
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(0, false));
  EXPECT_EQ(queue_.peekNextScheduledID(), id);
  queue_.updateIfExist(id, paused);
  EXPECT_TRUE(queue_.empty());

  // update from paused to unpaused: no-op -- is this right?
  queue_.updateIfExist(id, HTTPPriorityQueue::Priority(0, true));
  EXPECT_TRUE(queue_.empty());

  // update unpaused(rr) -> paused: deleted
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(0, true));
  EXPECT_EQ(queue_.peekNextScheduledID(), id);
  queue_.updateIfExist(id, paused);
  EXPECT_TRUE(queue_.empty());
}

TEST_F(HTTPPriorityQueueTest, ComplexOperations) {
  std::vector<HTTPPriorityQueue::Priority> ids;
  auto txn = queue_.beginTransaction();
  // Insert elements with different priorities
  for (int i = 0; i < 20; ++i) {
    // every 4th stream has same pri, and those 5 streams are in reverse stream
    // ID order, 6 and 14 are RR.
    auto priority = HTTPPriorityQueue::Priority(i % 4, i % 8 == 6, 20 - i);
    ids.push_back(priority);
    queue_.insertOrUpdate(Identifier::fromStreamID(i), priority);
  }

  // Update some priorities to shuffle their position
  auto setPriority = [&](size_t index,
                         const HTTPPriorityQueue::Priority& pri) mutable {
    ids[index] = pri;
    queue_.updateIfExist(Identifier::fromStreamID(index), pri);
  };
  setPriority(5, HTTPPriorityQueue::Priority(0, false));
  setPriority(10, HTTPPriorityQueue::Priority(3, false));
  setPriority(15, HTTPPriorityQueue::Priority(1, false));

  // Erase some elements
  queue_.erase(Identifier::fromStreamID(5)); // highest pri
  queue_.erase(Identifier::fromStreamID(7)); // lowest pri
  queue_.erase(Identifier::fromStreamID(12));
  queue_.commitTransaction(std::move(txn));

  // Call getNextScheduledID + erase until the queue is empty
  HTTPPriorityQueue::Priority lastPriority = queue_.headHTTPPriority();
  // clang-format off
  std::list<size_t> expectedOrder{
    /*u=0*/   16,  8, 4,  0,
    /*u=1*/   15, 17, 13, 9, 1,
    /*u=2*/   18,  2,
    /*u=2,i*/  6, 14,
    /*u=3*/   10, 19, 11, 3
  };
  // clang-format on

  txn = queue_.beginTransaction();
  while (!queue_.empty()) {
    // priorities should not decrease
    auto headHTTPPriority = queue_.headHTTPPriority();
    CHECK(lastPriority == headHTTPPriority || lastPriority < headHTTPPriority);
    lastPriority = headHTTPPriority;
    auto nextId = queue_.peekNextScheduledID();
    queue_.consume(std::nullopt);
    CHECK_EQ(nextId.asUint64(), expectedOrder.front());
    expectedOrder.pop_front();
    auto expectedPri = ids[nextId.asUint64()];
    CHECK(expectedPri == headHTTPPriority);
    queue_.erase(nextId);
    CHECK(!queue_.contains(nextId));
  }
  queue_.rollbackTransaction(std::move(txn));
  EXPECT_FALSE(queue_.empty());
  EXPECT_TRUE(
      queue_.headHTTPPriority() == HTTPPriorityQueue::Priority(0, false, 4));
}

TEST_F(HTTPPriorityQueueTest, IndexEverything) {
  // Insert elements with different priorities
  for (int i = 1; i < 200; ++i) {
    auto priority = HTTPPriorityQueue::Priority(i % 8, i % 16 == 0, 200 - i);
    queue_.insertOrUpdate(Identifier::fromStreamID(i), priority);
  }
  // 3 is a generator for the prime set modulo 199
  size_t g = 3;
  size_t id = g;
  for (size_t x = 0; x < 199; x++) {
    queue_.erase(Identifier::fromStreamID(id));
    id = (id * g) % 199;
  }
  // The only number left is 199
  EXPECT_EQ(queue_.peekNextScheduledID().asUint64(), 199);
  queue_.erase(Identifier::fromStreamID(199));
  EXPECT_TRUE(queue_.empty());
}

TEST_F(HTTPPriorityQueueTest, ToLogFields) {
  // Test for PAUSED priority
  HTTPPriorityQueue::Priority pausedPriority(
      HTTPPriorityQueue::Priority::PAUSED);
  auto lookup =
      [](const std::vector<std::pair<std::string, std::string>>& fields,
         const std::string& key) {
        auto it = std::ranges::find_if(
            fields, [&key](const std::pair<std::string, std::string>& field) {
              return field.first == key;
            });
        if (it != fields.end()) {
          return it->second;
        }
        return std::string{};
      };

  auto fieldsPaused = queue_.toLogFields(pausedPriority);
  EXPECT_EQ(lookup(fieldsPaused, "paused"), "true");

  // Test for regular priority
  HTTPPriorityQueue::Priority regularPriority1(3, true, 0);
  auto fieldsRegular1 = queue_.toLogFields(regularPriority1);
  EXPECT_EQ(lookup(fieldsRegular1, "urgency"), "3");
  EXPECT_EQ(lookup(fieldsRegular1, "incremental"), "true");
  EXPECT_EQ(lookup(fieldsRegular1, "order"), "0");

  HTTPPriorityQueue::Priority regularPriority2(4, false, 5);
  auto fieldsRegular2 = queue_.toLogFields(regularPriority2);
  EXPECT_EQ(lookup(fieldsRegular2, "urgency"), "4");
  EXPECT_EQ(lookup(fieldsRegular2, "incremental"), "false");
  EXPECT_EQ(lookup(fieldsRegular2, "order"), "5");
}

TEST_F(HTTPPriorityQueueTest, ImplicitPriorityConstructor) {
  // Test with uninitialized basePriority
  PriorityQueue::Priority uninitializedPriority;
  HTTPPriorityQueue::Priority priorityWithDefault(uninitializedPriority);

  EXPECT_EQ(
      priorityWithDefault->urgency,
      HTTPPriorityQueue::Priority::kDefaultPriority.urgency);
  EXPECT_EQ(
      priorityWithDefault->incremental,
      HTTPPriorityQueue::Priority::kDefaultPriority.incremental);
  EXPECT_EQ(
      priorityWithDefault->order,
      HTTPPriorityQueue::Priority::kDefaultPriority.order);
}

TEST_F(HTTPPriorityQueueTest, PriorityAssignmentOperator) {
  PriorityQueue::Priority uninitializedPriority;
  HTTPPriorityQueue::Priority priority(0, false);
  priority = uninitializedPriority;

  EXPECT_EQ(
      priority->urgency, HTTPPriorityQueue::Priority::kDefaultPriority.urgency);
  EXPECT_EQ(
      priority->incremental,
      HTTPPriorityQueue::Priority::kDefaultPriority.incremental);
  EXPECT_EQ(
      priority->order, HTTPPriorityQueue::Priority::kDefaultPriority.order);
}

TEST_F(HTTPPriorityQueueTest, RollbackPreservesReinsertedMembership) {
  const auto id = Identifier::fromStreamID(1);
  const auto priority = HTTPPriorityQueue::Priority(3, true);
  queue_.insertOrUpdate(id, priority);
  auto transaction = queue_.beginTransaction();
  queue_.erase(id);
  ASSERT_FALSE(queue_.contains(id));
  queue_.insertOrUpdate(id, priority);
  ASSERT_EQ(queue_.getRoundRobinElements(), 1);
  queue_.rollbackTransaction(std::move(transaction));

  const bool containsAfterRollback = queue_.contains(id);
  const auto countAfterRollback = queue_.getRoundRobinElements();
  queue_.erase(id);
  const bool containsAfterErase = queue_.contains(id);
  const bool emptyAfterErase = queue_.empty();
  const auto countAfterErase = queue_.getRoundRobinElements();
  queue_.clear();

  EXPECT_TRUE(containsAfterRollback);
  EXPECT_FALSE(containsAfterErase);
  EXPECT_EQ(countAfterRollback, 1);
  EXPECT_EQ(countAfterErase, 0);
  EXPECT_TRUE(emptyAfterErase);
}

TEST_F(HTTPPriorityQueueTest, RollbackPreservesReinsertedUrgency) {
  const auto id = Identifier::fromStreamID(1);
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(3, true));
  auto transaction = queue_.beginTransaction();
  queue_.erase(id);
  const auto replacement = HTTPPriorityQueue::Priority(1, true);
  queue_.insertOrUpdate(id, replacement);
  queue_.rollbackTransaction(std::move(transaction));

  ASSERT_TRUE(queue_.contains(id));
  EXPECT_EQ(queue_.getRoundRobinElements(), 1);
  EXPECT_TRUE(queue_.headHTTPPriority() == replacement);
  queue_.erase(id);
  EXPECT_EQ(queue_.getRoundRobinElements(), 0);
  EXPECT_TRUE(queue_.empty());
}

TEST_F(HTTPPriorityQueueTest, RollbackPreservesSequentialReplacement) {
  const auto id = Identifier::fromStreamID(1);
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(3, true));
  auto transaction = queue_.beginTransaction();
  queue_.erase(id);
  const auto replacement = HTTPPriorityQueue::Priority(1, false);
  queue_.insertOrUpdate(id, replacement);
  queue_.rollbackTransaction(std::move(transaction));

  ASSERT_TRUE(queue_.contains(id));
  EXPECT_EQ(queue_.getRoundRobinElements(), 0);
  EXPECT_TRUE(queue_.headHTTPPriority() == replacement);
  queue_.erase(id);
  EXPECT_TRUE(queue_.empty());
}

TEST_F(HTTPPriorityQueueTest, RollbackRestoresLatestRepeatedErase) {
  const auto id = Identifier::fromStreamID(1);
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(3, false, 9));
  auto transaction = queue_.beginTransaction();
  queue_.erase(id);
  const auto replacement = HTTPPriorityQueue::Priority(1, false, 7);
  queue_.insertOrUpdate(id, replacement);
  queue_.erase(id);
  ASSERT_TRUE(queue_.empty());
  queue_.rollbackTransaction(std::move(transaction));

  ASSERT_TRUE(queue_.contains(id));
  EXPECT_EQ(queue_.getRoundRobinElements(), 0);
  EXPECT_EQ(queue_.headHTTPPriority(), replacement);
  queue_.erase(id);
  EXPECT_TRUE(queue_.empty());
}

TEST_F(HTTPPriorityQueueTest, RollbackPreservesPausedReplacement) {
  const auto id = Identifier::fromStreamID(1);
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(3, true));
  auto transaction = queue_.beginTransaction();
  queue_.erase(id);
  queue_.insertOrUpdate(id, HTTPPriorityQueue::Priority(1, true));
  const auto paused =
      HTTPPriorityQueue::Priority(HTTPPriorityQueue::Priority::PAUSED);
  queue_.updateIfExist(id, paused);
  ASSERT_TRUE(queue_.empty());

  queue_.rollbackTransaction(std::move(transaction));

  EXPECT_FALSE(queue_.contains(id));
  EXPECT_EQ(queue_.getRoundRobinElements(), 0);
  EXPECT_TRUE(queue_.empty());
}

using QueuePriority = HTTPPriorityQueue::Priority;

struct Entry {
  Identifier id;
  QueuePriority priority;
};

// (stream ID, priority) pairs, printable when an expectation fails.
std::vector<std::pair<uint64_t, uint64_t>> asPairs(
    const std::vector<Entry>& entries) {
  std::vector<std::pair<uint64_t, uint64_t>> pairs;
  pairs.reserve(entries.size());
  for (const auto& entry : entries) {
    pairs.emplace_back(entry.id.asStreamID(), entry.priority.toUint64());
  }
  return pairs;
}

std::optional<uint64_t> asStreamID(quic::Optional<Identifier> id) {
  if (!id) {
    return std::nullopt;
  }
  return id->asStreamID();
}

// A plain-container model of how HTTPPriorityQueue schedules: at each urgency,
// the sequential elements by order and then ID, then the incremental elements
// in rotation, the one whose turn it is first.
class QueueModel {
 public:
  void insertOrUpdate(Identifier id, const QueuePriority& priority) {
    forgetErased(id);
    if (contains(id)) {
      if (updatedInPlace(id, priority)) {
        return;
      }
      remove(id);
    }
    if (!priority->paused) {
      add(id, priority);
    }
  }

  void updateIfExist(Identifier id, const QueuePriority& priority) {
    if (!contains(id)) {
      return;
    }
    forgetErased(id);
    if (updatedInPlace(id, priority)) {
      return;
    }
    remove(id);
    if (!priority->paused) {
      add(id, priority);
    }
  }

  void erase(Identifier id) {
    const auto priority = priorityOf(id);
    if (!priority) {
      return;
    }
    if (inTransaction_) {
      erased_.push_back({id, *priority});
    }
    remove(id);
  }

  void clear() {
    sequential_.clear();
    for (auto& rotation : rotations_) {
      rotation.clear();
    }
  }

  Identifier getNext() {
    const auto head = servingOrder().front().id;
    consume();
    return head;
  }

  // Ends the head's turn if it's incremental.
  void consume() {
    const auto head = servingOrder().front();
    if (head.priority->incremental) {
      endTurn(rotations_[head.priority->urgency]);
    }
  }

  void consumeServed(Identifier id) {
    for (auto& rotation : rotations_) {
      const auto it = std::ranges::find(rotation, id);
      if (it == rotation.end()) {
        continue;
      }
      if (it == rotation.begin()) {
        endTurn(rotation);
      } else {
        rotation.erase(it);
        rotation.push_back(id);
      }
      return;
    }
  }

  void beginTransaction() {
    if (inTransaction_) {
      rollbackTransaction();
    }
    inTransaction_ = true;
  }

  void commitTransaction() {
    inTransaction_ = false;
    erased_.clear();
  }

  void rollbackTransaction() {
    for (const auto& entry : erased_) {
      if (!contains(entry.id)) {
        add(entry.id, entry.priority);
      }
    }
    erased_.clear();
    inTransaction_ = false;
  }

  [[nodiscard]] bool empty() const {
    return servingOrder().empty();
  }

  [[nodiscard]] bool contains(Identifier id) const {
    return priorityOf(id).has_value();
  }

  [[nodiscard]] size_t incrementalCount() const {
    size_t count = 0;
    for (const auto& rotation : rotations_) {
      count += rotation.size();
    }
    return count;
  }

  [[nodiscard]] std::vector<Entry> servingOrder() const {
    auto sequential = sequential_;
    std::ranges::sort(sequential, [](const Entry& a, const Entry& b) {
      return std::tuple(
                 a.priority->urgency, a.priority->order, a.id.asUint64()) <
          std::tuple(b.priority->urgency, b.priority->order, b.id.asUint64());
    });
    std::vector<Entry> order;
    auto next = sequential.begin();
    for (size_t urgency = 0; urgency < rotations_.size(); ++urgency) {
      for (; next != sequential.end() && next->priority->urgency <= urgency;
           ++next) {
        order.push_back(*next);
      }
      for (const auto id : rotations_[urgency]) {
        order.push_back(
            {id, {static_cast<uint8_t>(urgency), /*incremental=*/true}});
      }
    }
    return order;
  }

 private:
  [[nodiscard]] std::optional<QueuePriority> priorityOf(Identifier id) const {
    for (const auto& entry : sequential_) {
      if (entry.id == id) {
        return entry.priority;
      }
    }
    for (size_t urgency = 0; urgency < rotations_.size(); ++urgency) {
      if (std::ranges::find(rotations_[urgency], id) !=
          rotations_[urgency].end()) {
        return QueuePriority{
            static_cast<uint8_t>(urgency), /*incremental=*/true};
      }
    }
    return std::nullopt;
  }

  // A sequential element changes priority in place, and an incremental one
  // keeps its place at the same urgency.
  bool updatedInPlace(Identifier id, const QueuePriority& priority) {
    if (priority->paused) {
      return false;
    }
    const auto current = *priorityOf(id);
    if (current->incremental || priority->incremental) {
      return current->incremental && priority->incremental &&
          current->urgency == priority->urgency;
    }
    for (auto& entry : sequential_) {
      if (entry.id == id) {
        entry.priority = priority;
      }
    }
    return true;
  }

  void add(Identifier id, const QueuePriority& priority) {
    if (priority->incremental) {
      rotations_[priority->urgency].push_back(id);
    } else {
      sequential_.push_back({id, priority});
    }
  }

  void remove(Identifier id) {
    std::erase_if(
        sequential_, [id](const Entry& entry) { return entry.id == id; });
    for (auto& rotation : rotations_) {
      std::erase(rotation, id);
    }
  }

  void forgetErased(Identifier id) {
    std::erase_if(erased_, [id](const Entry& entry) { return entry.id == id; });
  }

  static void endTurn(std::deque<Identifier>& rotation) {
    rotation.push_back(rotation.front());
    rotation.pop_front();
  }

  std::vector<Entry> sequential_;
  std::array<std::deque<Identifier>, 8> rotations_;
  std::vector<Entry> erased_;
  bool inTransaction_{false};
};

// Reaches the protected extension points.
class ExtendedQueue : public HTTPPriorityQueue {
 public:
  using HTTPPriorityQueue::consumeServed;
  using HTTPPriorityQueue::peekFirstMatching;

  // Every element in serving order, with the priority it's offered at, read
  // through peekFirstMatching alone.
  [[nodiscard]] std::vector<Entry> servingOrder() const {
    std::vector<Entry> order;
    const auto none =
        peekFirstMatching([&](Identifier id, const Priority& priority) {
          order.push_back({id, priority});
          return false;
        });
    EXPECT_FALSE(none);
    return order;
  }
};

struct Op {
  enum class Kind : uint8_t {
    InsertOrUpdate,
    UpdateIfExist,
    Erase,
    GetNext,
    Consume,
    BeginTransaction,
    CommitTransaction,
    RollbackTransaction,
    Clear,
  };
  Kind kind;
  Identifier id;
  QueuePriority priority;
};

enum class Mix : uint8_t { Any, SequentialOnly, IncrementalOnly };

class RandomOps {
 public:
  RandomOps(uint32_t seed, size_t idCount, Mix mix = Mix::Any)
      : rng_(seed), idCount_(idCount), mix_(mix) {}

  [[nodiscard]] size_t idCount() const {
    return idCount_;
  }

  [[nodiscard]] size_t below(size_t n) {
    return std::uniform_int_distribution<size_t>(0, n - 1)(rng_);
  }

  [[nodiscard]] Identifier randomId() {
    return Identifier::fromStreamID(4 * below(idCount_));
  }

  [[nodiscard]] QueuePriority randomPriority() {
    if (below(10) == 0) {
      return {QueuePriority::PAUSED};
    }
    if (mix_ == Mix::IncrementalOnly) {
      return {static_cast<uint8_t>(2 + below(2)), /*incremental=*/true};
    }
    static constexpr std::array<uint8_t, 5> kUrgencies{0, 1, 2, 3, 7};
    const auto urgency = kUrgencies[below(kUrgencies.size())];
    if (mix_ == Mix::Any && below(2) == 0) {
      return {urgency, /*incremental=*/true};
    }
    return {
        urgency,
        /*incremental=*/false,
        static_cast<QueuePriority::OrderId>(below(4))};
  }

  [[nodiscard]] Op next() {
    using Kind = Op::Kind;
    static constexpr std::array kKinds{
        Kind::InsertOrUpdate,
        Kind::InsertOrUpdate,
        Kind::UpdateIfExist,
        Kind::Erase,
        Kind::GetNext,
        Kind::Consume,
        Kind::BeginTransaction,
        Kind::CommitTransaction,
        Kind::RollbackTransaction};
    const auto kind =
        below(100) == 0 ? Kind::Clear : kKinds[below(kKinds.size())];
    const auto id = randomId();
    return Op{.kind = kind, .id = id, .priority = randomPriority()};
  }

 private:
  std::mt19937 rng_;
  size_t idCount_;
  Mix mix_;
};

// Applies `op` to the queue and the model, and checks the ID
// getNextScheduledID returns. GetNext and Consume skip an empty queue, where
// they're errors, and a commit or rollback needs an open transaction.
template <class Queue>
void apply(
    const Op& op,
    Queue& queue,
    std::optional<PriorityQueue::Transaction>& transaction,
    QueueModel& model) {
  switch (op.kind) {
    case Op::Kind::InsertOrUpdate:
      queue.insertOrUpdate(op.id, op.priority);
      model.insertOrUpdate(op.id, op.priority);
      return;
    case Op::Kind::UpdateIfExist:
      queue.updateIfExist(op.id, op.priority);
      model.updateIfExist(op.id, op.priority);
      return;
    case Op::Kind::Erase:
      queue.erase(op.id);
      model.erase(op.id);
      return;
    case Op::Kind::GetNext:
      if (!model.empty()) {
        ASSERT_EQ(queue.getNextScheduledID(std::nullopt), model.getNext());
      }
      return;
    case Op::Kind::Consume:
      if (!model.empty()) {
        queue.consume(std::nullopt);
        model.consume();
      }
      return;
    case Op::Kind::BeginTransaction:
      transaction = queue.beginTransaction();
      model.beginTransaction();
      return;
    case Op::Kind::CommitTransaction:
      if (transaction) {
        queue.commitTransaction(std::move(*transaction));
        transaction.reset();
        model.commitTransaction();
      }
      return;
    case Op::Kind::RollbackTransaction:
      if (transaction) {
        queue.rollbackTransaction(std::move(*transaction));
        transaction.reset();
        model.rollbackTransaction();
      }
      return;
    case Op::Kind::Clear:
      queue.clear();
      model.clear();
      return;
  }
}

void expectSameState(
    const HTTPPriorityQueue& queue,
    const QueueModel& model,
    size_t idCount) {
  ASSERT_EQ(queue.empty(), model.empty());
  ASSERT_EQ(queue.getRoundRobinElements(), model.incrementalCount());
  for (size_t i = 0; i < idCount; ++i) {
    const auto id = Identifier::fromStreamID(4 * i);
    ASSERT_EQ(queue.contains(id), model.contains(id)) << "stream " << 4 * i;
  }
  if (!model.empty()) {
    const auto head = model.servingOrder().front();
    ASSERT_EQ(queue.peekNextScheduledID(), head.id);
    ASSERT_EQ(queue.headHTTPPriority(), head.priority);
  }
}

// Takes every element, in turn, from the queue and the model.
template <class Queue>
void expectSameDrain(Queue& queue, QueueModel& model) {
  while (!model.empty()) {
    ASSERT_FALSE(queue.empty());
    const auto id = model.getNext();
    ASSERT_EQ(queue.getNextScheduledID(std::nullopt), id);
    queue.erase(id);
    model.erase(id);
  }
  EXPECT_TRUE(queue.empty());
}

TEST(HTTPPriorityQueueModelTest, RandomOperationsMatchTheModel) {
  for (uint32_t seed = 0; seed < 200; ++seed) {
    SCOPED_TRACE(seed);
    RandomOps ops(seed, seed % 2 == 0 ? 8 : 40);
    HTTPPriorityQueue queue;
    std::optional<PriorityQueue::Transaction> transaction;
    QueueModel model;

    for (int step = 0; step < 400; ++step) {
      ASSERT_NO_FATAL_FAILURE(apply(ops.next(), queue, transaction, model));
      ASSERT_NO_FATAL_FAILURE(expectSameState(queue, model, ops.idCount()));
    }
    ASSERT_NO_FATAL_FAILURE(expectSameDrain(queue, model));
  }
}

// Past 100 sequential or 30 same-urgency incremental elements, the queue and
// its rotations index their elements, and drop the indexes again as the queue
// drains.
TEST(HTTPPriorityQueueModelTest, QueuesPastTheIndexThresholdsMatchTheModel) {
  for (uint32_t seed = 0; seed < 20; ++seed) {
    SCOPED_TRACE(seed);
    RandomOps ops(
        seed, 160, seed % 2 == 0 ? Mix::SequentialOnly : Mix::IncrementalOnly);
    HTTPPriorityQueue queue;
    std::optional<PriorityQueue::Transaction> transaction;
    QueueModel model;
    for (size_t i = 0; i < ops.idCount(); ++i) {
      const auto id = Identifier::fromStreamID(4 * i);
      const auto priority = ops.randomPriority();
      queue.insertOrUpdate(id, priority);
      model.insertOrUpdate(id, priority);
    }

    for (int step = 0; step < 1000; ++step) {
      ASSERT_NO_FATAL_FAILURE(apply(ops.next(), queue, transaction, model));
      ASSERT_NO_FATAL_FAILURE(expectSameState(queue, model, ops.idCount()));
    }
    ASSERT_NO_FATAL_FAILURE(expectSameDrain(queue, model));
  }
}

TEST(HTTPPriorityQueueExtensionTest, PeekFirstMatchingFollowsTheServingOrder) {
  for (uint32_t seed = 0; seed < 100; ++seed) {
    SCOPED_TRACE(seed);
    RandomOps ops(seed, seed % 2 == 0 ? 8 : 40);
    ExtendedQueue queue;
    std::optional<PriorityQueue::Transaction> transaction;
    QueueModel model;

    for (int step = 0; step < 300; ++step) {
      ASSERT_NO_FATAL_FAILURE(apply(ops.next(), queue, transaction, model));
      const auto order = model.servingOrder();

      const auto first = queue.peekFirstMatching(
          [](Identifier, const QueuePriority&) { return true; });
      if (order.empty()) {
        ASSERT_FALSE(first);
      } else {
        ASSERT_EQ(asStreamID(first), queue.peekNextScheduledID().asStreamID());
      }
      ASSERT_EQ(asPairs(queue.servingOrder()), asPairs(order));

      const auto modulus = 1 + ops.below(4);
      const auto remainder = ops.below(modulus);
      const auto matches = [&](Identifier id) {
        return (id.asStreamID() / 4) % modulus == remainder;
      };
      const auto expected = std::ranges::find_if(
          order, [&](const Entry& entry) { return matches(entry.id); });
      ASSERT_EQ(
          asStreamID(
              queue.peekFirstMatching([&](Identifier id, const QueuePriority&) {
                return matches(id);
              })),
          expected == order.end() ? std::nullopt : asStreamID(expected->id));

      // Peeking changed nothing.
      ASSERT_NO_FATAL_FAILURE(expectSameState(queue, model, ops.idCount()));
    }
    ASSERT_NO_FATAL_FAILURE(expectSameDrain(queue, model));
  }
}

TEST(HTTPPriorityQueueExtensionTest, ConsumeServedAtTheHeadIsConsume) {
  for (uint32_t seed = 0; seed < 100; ++seed) {
    SCOPED_TRACE(seed);
    const size_t idCount = seed % 2 == 0 ? 8 : 40;
    RandomOps servedOps(seed, idCount);
    RandomOps consumedOps(seed, idCount);
    ExtendedQueue served;
    ExtendedQueue consumed;
    std::optional<PriorityQueue::Transaction> servedTransaction;
    std::optional<PriorityQueue::Transaction> consumedTransaction;
    QueueModel servedModel;
    QueueModel consumedModel;

    for (int step = 0; step < 300; ++step) {
      ASSERT_NO_FATAL_FAILURE(
          apply(servedOps.next(), served, servedTransaction, servedModel));
      ASSERT_NO_FATAL_FAILURE(apply(
          consumedOps.next(), consumed, consumedTransaction, consumedModel));
      if (!servedModel.empty()) {
        served.consumeServed(served.peekNextScheduledID(), std::nullopt);
        servedModel.consume();
        consumed.consume(std::nullopt);
        consumedModel.consume();
      }
      ASSERT_EQ(
          asPairs(served.servingOrder()), asPairs(consumed.servingOrder()));
    }
  }
}

TEST(HTTPPriorityQueueExtensionTest, ConsumeServedOutOfTurnKeepsTheTurn) {
  ExtendedQueue queue;
  const auto id = [](uint64_t stream) {
    return Identifier::fromStreamID(stream);
  };
  for (uint64_t stream : {0, 4, 8}) {
    queue.insertOrUpdate(id(stream), QueuePriority(3, /*incremental=*/true));
  }
  queue.insertOrUpdate(id(12), QueuePriority(5, /*incremental=*/false));
  const auto order = [&] {
    std::vector<uint64_t> streams;
    for (const auto& entry : queue.servingOrder()) {
      streams.push_back(entry.id.asStreamID());
    }
    return streams;
  };

  // Served while 0 had the turn, 4 goes to the end of the rotation.
  queue.consumeServed(id(4), std::nullopt);
  EXPECT_EQ(order(), (std::vector<uint64_t>{0, 8, 4, 12}));
  EXPECT_EQ(queue.peekNextScheduledID(), id(0));

  // A sequential element has no turns.
  queue.consumeServed(id(12), std::nullopt);
  EXPECT_EQ(order(), (std::vector<uint64_t>{0, 8, 4, 12}));

  // Served at its turn, 0 ends it.
  queue.consumeServed(id(0), std::nullopt);
  EXPECT_EQ(order(), (std::vector<uint64_t>{8, 4, 0, 12}));
}

TEST(
    HTTPPriorityQueueExtensionTest,
    ExtensionsMixedWithOperationsMatchTheModel) {
  for (uint32_t seed = 0; seed < 200; ++seed) {
    SCOPED_TRACE(seed);
    RandomOps ops(seed, seed % 2 == 0 ? 8 : 40);
    ExtendedQueue queue;
    std::optional<PriorityQueue::Transaction> transaction;
    QueueModel model;

    for (int step = 0; step < 400; ++step) {
      if (ops.below(4) == 0) {
        const auto id = ops.randomId();
        queue.consumeServed(id, std::nullopt);
        model.consumeServed(id);
      } else {
        ASSERT_NO_FATAL_FAILURE(apply(ops.next(), queue, transaction, model));
      }
      ASSERT_NO_FATAL_FAILURE(expectSameState(queue, model, ops.idCount()));
      ASSERT_EQ(asPairs(queue.servingOrder()), asPairs(model.servingOrder()));
    }
    ASSERT_NO_FATAL_FAILURE(expectSameDrain(queue, model));
  }
}

// The stream scheduler's hooks keep today's behavior on this queue: consume
// told any ID is consume, and a removed stream changes nothing.
TEST(HTTPPriorityQueueModelTest, SchedulerHooksMatchTheModel) {
  for (uint32_t seed = 0; seed < 200; ++seed) {
    SCOPED_TRACE(seed);
    RandomOps ops(seed, seed % 2 == 0 ? 8 : 40);
    HTTPPriorityQueue queue;
    std::optional<PriorityQueue::Transaction> transaction;
    QueueModel model;

    for (int step = 0; step < 400; ++step) {
      const auto id = ops.randomId();
      switch (ops.below(5)) {
        case 0:
          if (!model.empty()) {
            queue.consume(id, std::nullopt);
            model.consume();
          }
          break;
        case 1:
          queue.onStreamRemoved(id);
          break;
        default:
          ASSERT_NO_FATAL_FAILURE(apply(ops.next(), queue, transaction, model));
      }
      ASSERT_NO_FATAL_FAILURE(expectSameState(queue, model, ops.idCount()));
    }
    ASSERT_NO_FATAL_FAILURE(expectSameDrain(queue, model));
  }
}

// Only urgency orders service: incremental, order and pause don't change the
// result, and an uninitialized priority is at the default urgency.
TEST(HTTPPriorityQueueServiceOrderTest, ServiceOrderComparesUrgencies) {
  using ServiceOrder = PriorityQueue::ServiceOrder;
  using Priority = HTTPPriorityQueue::Priority;
  const HTTPPriorityQueue queue;

  EXPECT_EQ(
      queue.compareServiceOrder(
          Priority(0, /*incremental=*/false),
          Priority(1, /*incremental=*/true)),
      ServiceOrder::Before);
  EXPECT_EQ(
      queue.compareServiceOrder(
          Priority(5, /*incremental=*/true),
          Priority(2, /*incremental=*/false)),
      ServiceOrder::After);
  EXPECT_EQ(
      queue.compareServiceOrder(
          Priority(2, /*incremental=*/false, /*order=*/9),
          Priority(2, /*incremental=*/true)),
      ServiceOrder::SharesTurns);
  EXPECT_EQ(
      queue.compareServiceOrder(
          Priority(Priority::PAUSED), Priority(7, /*incremental=*/true)),
      ServiceOrder::SharesTurns);
  EXPECT_EQ(
      queue.compareServiceOrder(
          PriorityQueue::Priority{}, Priority(3, /*incremental=*/false)),
      ServiceOrder::SharesTurns);
  EXPECT_EQ(
      queue.compareServiceOrder(
          PriorityQueue::Priority{}, Priority(4, /*incremental=*/true)),
      ServiceOrder::Before);
}

} // namespace
