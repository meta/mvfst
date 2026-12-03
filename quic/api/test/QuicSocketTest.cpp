/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <gtest/gtest.h>
#include <quic/api/QuicSocket.h>
#include <quic/api/test/MockQuicSocket.h>
#include <quic/api/test/Mocks.h>

using namespace quic;
using namespace testing;

class QuicSocketTest : public Test {
 public:
  void SetUp() override {
    socket_ = std::make_shared<MockQuicSocket>();
  }

 protected:
  std::shared_ptr<MockQuicSocket> socket_;
};

TEST_F(QuicSocketTest, ObserverAddRemoveNoContainer) {
  auto obs1 = std::make_shared<StrictMock<MockLegacyObserver>>();
  EXPECT_CALL(*socket_, getSocketObserverContainer()).WillOnce(Return(nullptr));
  EXPECT_FALSE(socket_->addObserver(obs1));

  auto obs2 = std::make_shared<StrictMock<MockLegacyObserver>>();
  EXPECT_CALL(*socket_, getSocketObserverContainer()).WillOnce(Return(nullptr));
  EXPECT_FALSE(socket_->removeObserver(obs1));
}

TEST_F(QuicSocketTest, ObserverAddRemoveWithContainer) {
  auto observerContainer =
      std::make_shared<quic::SocketObserverContainer>(socket_.get());

  InSequence s;

  auto obs1 = std::make_unique<StrictMock<MockLegacyObserver>>();
  EXPECT_CALL(*socket_, getSocketObserverContainer())
      .WillOnce(Return(observerContainer.get()));
  EXPECT_CALL(*obs1, observerAttach(socket_.get()));
  EXPECT_TRUE(socket_->addObserver(obs1.get()));

  EXPECT_EQ(1, observerContainer->numObservers());

  auto obs2 = std::make_unique<StrictMock<MockLegacyObserver>>();
  EXPECT_CALL(*socket_, getSocketObserverContainer())
      .WillOnce(Return(observerContainer.get()));
  EXPECT_CALL(*obs1, observerDetach(socket_.get()));
  EXPECT_TRUE(socket_->removeObserver(obs1.get()));
}

TEST_F(QuicSocketTest, ObserverSharedPtrAddRemoveNoContainer) {
  auto obs1 = std::make_shared<StrictMock<MockLegacyObserver>>();
  EXPECT_CALL(*socket_, getSocketObserverContainer()).WillOnce(Return(nullptr));
  EXPECT_FALSE(socket_->addObserver(obs1));

  auto obs2 = std::make_shared<StrictMock<MockLegacyObserver>>();
  EXPECT_CALL(*socket_, getSocketObserverContainer()).WillOnce(Return(nullptr));
  EXPECT_FALSE(socket_->removeObserver(obs1));
}

TEST_F(QuicSocketTest, ObserverSharedPtrAddRemoveWithContainer) {
  auto observerContainer =
      std::make_shared<quic::SocketObserverContainer>(socket_.get());

  InSequence s;

  auto obs1 = std::make_shared<StrictMock<MockLegacyObserver>>();
  EXPECT_CALL(*socket_, getSocketObserverContainer())
      .WillOnce(Return(observerContainer.get()));
  EXPECT_CALL(*obs1, observerAttach(socket_.get()));
  EXPECT_TRUE(socket_->addObserver(obs1));

  EXPECT_EQ(1, observerContainer->numObservers());

  auto obs2 = std::make_shared<StrictMock<MockLegacyObserver>>();
  EXPECT_CALL(*socket_, getSocketObserverContainer())
      .WillOnce(Return(observerContainer.get()));
  EXPECT_CALL(*obs1, observerDetach(socket_.get()));
  EXPECT_TRUE(socket_->removeObserver(obs1));
}

TEST_F(QuicSocketTest, ObserverEventsFollowAddAndRemove) {
  using Events = SocketObserverInterface::Events;
  auto observerContainer =
      std::make_shared<quic::SocketObserverContainer>(socket_.get());
  auto rttObserver = std::make_shared<NiceMock<MockLegacyObserver>>(
      LegacyObserver::EventSetBuilder().enable(Events::rttSamples).build());
  auto writeObserver = std::make_shared<NiceMock<MockLegacyObserver>>(
      LegacyObserver::EventSetBuilder()
          .enable(Events::rttSamples, Events::packetsWrittenEvents)
          .build());
  EXPECT_FALSE(observerContainer->hasObserversForEvent<Events::rttSamples>());

  observerContainer->addObserver(rttObserver);
  observerContainer->addObserver(writeObserver);
  EXPECT_TRUE(observerContainer->hasObserversForEvent<Events::rttSamples>());
  EXPECT_TRUE(
      observerContainer->hasObserversForEvent<Events::packetsWrittenEvents>());
  EXPECT_FALSE(observerContainer->hasObserversForEvent<Events::lossEvents>());

  EXPECT_TRUE(observerContainer->removeObserver(writeObserver));
  EXPECT_TRUE(observerContainer->hasObserversForEvent<Events::rttSamples>());
  EXPECT_FALSE(
      observerContainer->hasObserversForEvent<Events::packetsWrittenEvents>());

  // Adding an observer twice keeps one copy, so one removal detaches it.
  observerContainer->addObserver(rttObserver);
  EXPECT_TRUE(observerContainer->removeObserver(rttObserver));
  EXPECT_FALSE(observerContainer->hasObserversForEvent<Events::rttSamples>());
}

TEST_F(QuicSocketTest, ObserverEventsAfterRemovalDuringCallback) {
  using Events = SocketObserverInterface::Events;
  auto observerContainer =
      std::make_shared<quic::SocketObserverContainer>(socket_.get());
  auto observer = std::make_shared<NiceMock<MockLegacyObserver>>(
      LegacyObserver::EventSetBuilder().enable(Events::evbEvents).build());
  observerContainer->addObserver(observer);
  EXPECT_TRUE(observerContainer->hasObserversForEvent<Events::evbEvents>());

  EXPECT_CALL(*observer, evbAttach(socket_.get(), nullptr))
      .WillOnce(InvokeWithoutArgs([&]() {
        EXPECT_TRUE(observerContainer->removeObserver(observer.get()));
      }));
  observerContainer->invokeInterfaceMethod<Events::evbEvents>(
      [](auto* obs, auto* socket) { obs->evbAttach(socket, nullptr); });
  EXPECT_EQ(0, observerContainer->numObservers());
  EXPECT_FALSE(observerContainer->hasObserversForEvent<Events::evbEvents>());
}
