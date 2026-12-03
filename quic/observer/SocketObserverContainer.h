/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/ObserverContainer.h>
#include <quic/common/MvfstLogging.h>
#include <quic/observer/SocketObserverInterface.h>

#include <bitset>

namespace quic {
class QuicSocketLite;

using SocketObserverContainerPolicy = folly::ObserverContainerBasePolicyDefault<
    SocketObserverInterface::Events /* EventEnum */,
    32 /* BitsetSize (max number of interface events) */>;

using SocketObserverContainerBaseT = folly::ObserverContainer<
    SocketObserverInterface,
    QuicSocketLite,
    SocketObserverContainerPolicy>;

class SocketObserverContainer : public SocketObserverContainerBaseT {
 public:
  using SocketObserverContainerBaseT::addObserver;
  using SocketObserverContainerBaseT::removeObserver;
  using SocketObserverContainerBaseT::SocketObserverContainerBaseT;

  void addObserver(std::shared_ptr<Observer> observer) override {
    if (observer) {
      subscribedEvents_ |= eventBits(observer->getEventSet());
    }
    SocketObserverContainerBaseT::addObserver(std::move(observer));
  }

  bool removeObserver(std::shared_ptr<Observer> observer) override {
    const bool removed =
        SocketObserverContainerBaseT::removeObserver(std::move(observer));
    if (removed) {
      subscribedEventsStale_ = true;
    }
    return removed;
  }

  /**
   * Returns if any observer in the container is subscribed to a given event.
   *
   * Hides the base class version, which walks the observers on every call.
   */
  template <SocketObserverInterface::Events event>
  bool hasObserversForEvent() {
    if (subscribedEventsStale_) {
      refreshSubscribedEvents();
    }
    return subscribedEvents_.test(static_cast<size_t>(event));
  }

  /**
   * Legacy observer for use during transition to folly::ObserverList.
   */
  class LegacyObserver : public Observer {
   public:
    using EventSet = typename Observer::EventSet;
    using EventSetBuilder = typename Observer::EventSetBuilder;
    using Observer::Observer;

    ~LegacyObserver() override = default;

    /**
     * observerAttach() will be invoked when an observer is added.
     *
     * @param socket      Socket where observer was installed.
     */
    virtual void observerAttach(QuicSocketLite* /* socket */) noexcept {}

    /**
     * observerDetach() will be invoked if the observer is uninstalled prior
     * to socket destruction.
     *
     * No further callbacks will be invoked after observerDetach().
     *
     * @param socket      Socket where observer was uninstalled.
     */
    virtual void observerDetach(QuicSocketLite* /* socket */) noexcept {}

    /**
     * destroy() will be invoked when the QuicSocketLite's destructor is
     * invoked.
     *
     * No further callbacks will be invoked after destroy().
     *
     * @param socket      Socket being destroyed.
     */
    virtual void destroy(QuicSocketLite* /* socket */) noexcept {}

   private:
    void attached(QuicSocketLite* obj) noexcept override {
      observerAttach(obj);
    }

    void detached(QuicSocketLite* obj) noexcept override {
      observerDetach(obj);
    }

    void destroyed(QuicSocketLite* obj, DestroyContext* /* ctx */) noexcept
        override {
      destroy(obj);
    }

    void addedToObserverContainer(
        ObserverContainerBase* list) noexcept override {
      MVCHECK(list->getObject());
    }

    void removedFromObserverContainer(
        ObserverContainerBase* list) noexcept override {
      MVCHECK(list->getObject());
    }

    void movedToObserverContainer(
        ObserverContainerBase* oldList,
        ObserverContainerBase* newList) noexcept override {
      MVCHECK(oldList->getObject());
      MVCHECK(newList->getObject());
    }
  };

 private:
  using EventBits = std::bitset<SocketObserverContainerPolicy::bitset_size()>;

  static EventBits eventBits(const Observer::EventSet& eventSet) {
    EventBits bits;
    for (size_t i = 0; i < bits.size(); ++i) {
      bits[i] =
          eventSet.isEnabled(static_cast<SocketObserverInterface::Events>(i));
    }
    return bits;
  }

  void refreshSubscribedEvents() {
    EventBits bits;
    for (const auto* observer : getObservers()) {
      bits |= eventBits(observer->getEventSet());
    }
    subscribedEvents_ = bits;
    subscribedEventsStale_ = false;
  }

  // Includes every event that an observer in the container subscribes to.
  // Removing an observer leaves its events set until the next query refreshes
  // them. The first query refreshes them too, which covers observers that the
  // base class adds during construction, from constructor callbacks or from
  // another container.
  EventBits subscribedEvents_;
  bool subscribedEventsStale_{true};
};

} // namespace quic
