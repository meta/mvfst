/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/tools/tperf/TperfServer.h>

#include <fmt/format.h>
#include <folly/SocketAddress.h>
#include <folly/io/async/AsyncUDPSocket.h>
#include <folly/io/async/ScopedEventBaseThread.h>
#include <folly/portability/GMock.h>
#include <folly/portability/GTest.h>
#include <quic/api/test/ApiMocks.h>
#include <quic/common/test/TestUtils.h>
#include <quic/server/QuicServerTransport.h>

#include <latch>
#include <memory>
#include <set>
#include <vector>

namespace quic::tperf::test {

namespace {

constexpr size_t kNumWorkers = 4;
constexpr size_t kTransportsPerWorker = 32;

} // namespace

// With --num_server_worker over 1, each worker thread accepts and destroys its
// own transports at the same time as the others, and attaching an observer to a
// transport or destroying the transport runs folly DestructorCheck::Safety on
// the observer, which is not thread safe. So the accept observer gives every
// worker thread its own TPerfObserver: one for all the transports that worker
// accepts, never one that another worker uses.
TEST(TperfAcceptObserverTest, EachWorkerThreadAttachesItsOwnObserver) {
  TPerfAcceptObserver acceptObserver(
      /*logAppRateLimited=*/false, /*logLoss=*/false, /*logRttSample=*/false);
  auto serverCtx = quic::test::createServerCtx();
  ::testing::NiceMock<MockConnectionSetupCallback> setupCb;
  ::testing::NiceMock<MockConnectionCallback> connCb;

  // attached[w][t]: the TPerfObservers on worker w's t-th transport.
  std::vector<std::vector<std::vector<TPerfObserver*>>> attached(kNumWorkers);
  std::latch allStarted(kNumWorkers);
  std::latch allDone(kNumWorkers);
  std::vector<std::unique_ptr<folly::ScopedEventBaseThread>> workers;
  workers.reserve(kNumWorkers);
  for (size_t w = 0; w < kNumWorkers; ++w) {
    workers.push_back(
        std::make_unique<folly::ScopedEventBaseThread>(
            fmt::format("tperf_worker{}", w)));
  }
  for (size_t w = 0; w < kNumWorkers; ++w) {
    auto* evb = workers[w]->getEventBase();
    evb->runInEventBaseThread([&, w, evb] {
      // As QuicServer::addAcceptObserver does on each worker's thread before
      // the worker accepts; there is no QuicServerWorker here.
      acceptObserver.observerAttach(nullptr);
      allStarted.arrive_and_wait();
      std::vector<QuicServerTransport::Ptr> transports;
      for (size_t t = 0; t < kTransportsPerWorker; ++t) {
        auto sock = std::make_unique<folly::AsyncUDPSocket>(evb);
        sock->bind(folly::SocketAddress("::1", 0));
        auto transport = QuicServerTransport::make(
            evb, std::move(sock), &setupCb, &connCb, serverCtx);
        acceptObserver.accept(transport.get());
        attached[w].push_back(transport->findObservers<TPerfObserver>());
        transports.push_back(std::move(transport));
      }
      for (auto& transport : transports) {
        transport->closeNow(std::nullopt);
      }
      transports.clear();
      allDone.count_down();
    });
  }
  allDone.wait();
  workers.clear();

  std::set<TPerfObserver*> workerObservers;
  for (size_t w = 0; w < kNumWorkers; ++w) {
    ASSERT_EQ(attached[w].size(), kTransportsPerWorker);
    for (const auto& observers : attached[w]) {
      ASSERT_EQ(observers.size(), 1) << "worker " << w;
      EXPECT_EQ(observers[0], attached[w][0][0])
          << "worker " << w << " attached more than one TPerfObserver";
    }
    const auto* observer = attached[w][0][0];
    const auto& events = observer->getEventSet();
    EXPECT_TRUE(events.isEnabled(
        SocketObserverInterface::Events::appRateLimitedEvents));
    EXPECT_TRUE(events.isEnabled(SocketObserverInterface::Events::rttSamples));
    EXPECT_TRUE(events.isEnabled(SocketObserverInterface::Events::lossEvents));
    workerObservers.insert(attached[w][0][0]);
  }
  EXPECT_EQ(workerObservers.size(), kNumWorkers)
      << "worker threads share a TPerfObserver";
}

} // namespace quic::tperf::test
