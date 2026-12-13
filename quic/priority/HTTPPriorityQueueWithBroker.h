/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/CppAttributes.h>
#include <quic/QuicConstants.h>
#include <quic/codec/Types.h>
#include <quic/mvfst-config.h>
#include <quic/priority/HTTPPriorityQueue.h>
#include <quic/priority/PriorityQueue.h>

#include <memory>
#include <optional>

namespace quic {

/**
 * An HTTPPriorityQueue in which a per-stream StreamGate decides whether the
 * stream's new data competes at its own priority or only for room no other
 * stream wants.
 *
 * Every stream keeps its own priority in the base queue; this subclass only
 * chooses which of them it presents. Its head is the first stream, in the
 * base queue's order, that is ungated, unless a gated stream ahead of it says
 * it needs its priority now: those are asked from the back, each once, and
 * the frontmost yes goes first. When no stream is ungated and no gate says
 * yes, the base queue's own head, a gated stream, gets the room, after every
 * lost byte. Lost bytes
 * aren't the queue's to decide: the connection needs
 * TransportSettings::lossWriteOrder set to LossWriteOrder::ByLevelBeforeHead,
 * so the scheduler sends them by priority level ahead of new data, gated
 * streams' included. Without it, a gated stream that says no also holds back
 * its lost bytes until it's the head again.
 *
 * Each gate is asked against the stream that writes instead after a no: the
 * first ungated stream after it, or a gated stream between them whose gate
 * takes that room in turn. Asking from the back makes every question name the
 * stream that really writes after a no. As those streams run out of data, the
 * gate is asked against the next, level by level, so it can decide at each
 * urgency whether its stream needs to go first.
 *
 * Nothing is stored between calls: peekNextScheduledID asks the gates, which
 * keep their own state, and changes nothing in the queue. Consuming tells the
 * base queue which stream was served, so a gated stream that is passed over
 * keeps its place in its round robin. Insertion, erasure and transactions are
 * the base queue's. A stream's gate goes when the transport removes the
 * stream, or with clear. With no gates set, the base queue schedules as it
 * would on its own.
 *
 * An application builds the queue and installs it with the socket's
 * setPriorityQueue before the connection starts, and keeps it to set gates.
 */
class HTTPPriorityQueueWithBroker : public HTTPPriorityQueue {
 public:
  /**
   * Decides whether a stream needs its own priority now to keep up with a
   * target rate. The queue holds one gate per gated stream.
   *
   * A yes lets the stream write new data at its own priority, whatever fits
   * in the packet, as it would with no gate. A no means the stream is on or
   * ahead of its rate: its new data goes out only when no other stream has
   * anything to send, so it's never kept off an idle link. A gate decides new
   * data only: the scheduler sends lost bytes by priority level before new
   * data.
   *
   * Each question names the stream that writes instead after a no, so a gate
   * can answer per level: no ahead of a stream at its own urgency, say, and
   * yes ahead of a lower one. As those streams finish, the queue asks again
   * with the next one, down to room nobody else wants.
   *
   * The queue asks while it chooses its head, which can be many times per
   * packet, with its clock's time; a gate keeps whatever state it needs, such
   * as a token bucket, and must leave it unchanged when asked again with the
   * same inputs. It can read its stream's counters, such as the bytes sent,
   * through the socket's read-only accessors. Whatever a gate answers, other
   * streams get at least the room they'd get if the stream had no gate, the
   * write loop never spins, and room no other stream wants goes to a gated
   * stream.
   *
   * A gate must be cheap, change nothing but its own state, and never change
   * the socket or the queue. Every call runs on the transport's event base
   * while packets are being built.
   */
  class StreamGate {
   public:
    virtual ~StreamGate() = default;

    struct WriteOpportunity {
      StreamId id{0};
      // The stream's own priority, as the transport gave it to the queue.
      PriorityQueue::Priority streamPriority{};
      // The priority of the stream that writes if this one says no: the first
      // ungated stream after it, or a gated stream between them that would
      // take the room in its place. Nothing when no stream after it would
      // write.
      quic::Optional<PriorityQueue::Priority> competingPriority;
      TimePoint now;
    };

    // Whether the stream needs its own priority now to stay on its rate.
    virtual bool needsPriority(
        const WriteOpportunity& opportunity) noexcept = 0;
  };

  // Asks gates with the steady clock's time.
  HTTPPriorityQueueWithBroker();

  // Asks gates with `clock`'s time. The clock must not be null.
  explicit HTTPPriorityQueueWithBroker(
      std::shared_ptr<const chrono::SteadyClock> clock);

  // Gates the stream, replacing any gate it had, until clearStreamGate or the
  // transport removes the stream. The gate must not be null.
  void setStreamGate(StreamId id, std::shared_ptr<StreamGate> gate);

  // Removes the stream's gate, leaving the stream at its own priority. Returns
  // whether it had one.
  bool clearStreamGate(StreamId id);

  void clear() override;
  void onStreamRemoved(Identifier id) override;
  Identifier getNextScheduledID(
      quic::Optional<uint64_t> previousConsumed) override;
  [[nodiscard]] Identifier peekNextScheduledID() const override;
  // The presented head's priority, which the scheduler compares lost bytes'
  // levels against. When no stream writes ahead of the others it's the least
  // urgent level, so every lost byte goes before the new data that takes the
  // room.
  [[nodiscard]] quic::PriorityQueue::Priority headPriority() const override;
  using HTTPPriorityQueue::consume;
  void consume(Identifier id, quic::Optional<uint64_t> consumed) override;

 private:
  struct Head {
    Identifier id;
    Priority priority;
  };

  [[nodiscard]] StreamGate* FOLLY_NULLABLE gateOf(Identifier id) const;
  [[nodiscard]] bool needsPriority(
      StreamGate& gate,
      Identifier id,
      const Priority& priority,
      const std::optional<Priority>& competing,
      TimePoint now) const;
  [[nodiscard]] Head head() const;

  std::shared_ptr<const chrono::SteadyClock> clock_;
  UnorderedMap<StreamId, std::shared_ptr<StreamGate>> gates_;
};

} // namespace quic
