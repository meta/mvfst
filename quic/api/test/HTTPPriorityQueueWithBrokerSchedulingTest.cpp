/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <fmt/format.h>
#include <folly/portability/GTest.h>

#include <quic/api/QuicPacketScheduler.h>
#include <quic/api/QuicTransportFunctions.h>
#include <quic/client/state/ClientStateMachine.h>
#include <quic/codec/QuicInteger.h>
#include <quic/codec/QuicPacketBuilder.h>
#include <quic/common/MvfstLogging.h>
#include <quic/common/test/TestUtils.h>
#include <quic/fizz/client/handshake/FizzClientQuicHandshakeContext.h>
#include <quic/flowcontrol/QuicFlowController.h>
#include <quic/priority/HTTPPriorityQueue.h>
#include <quic/priority/HTTPPriorityQueueWithBroker.h>
#include <quic/priority/test/CompetingUrgencyGate.h>
#include <quic/state/QuicStreamFunctions.h>

#include <algorithm>
#include <array>
#include <limits>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <vector>

// Isolation properties of HTTPPriorityQueueWithBroker under the real stream
// scheduler. Each case builds the same connection twice and compares every
// other flow's bytes.
//
// In one packet, against no gate, the cases are every combination of (8,640
// per test):
// - packet room: 200 or 1,400 bytes;
// - the gated stream's urgency: higher than its peers, at their urgency
//   incremental or not, or lower than the first two;
// - peers: 1, 2 or 3, in order an incremental stream at urgency 1 with half a
//   packet of data, a backlogged incremental one at urgency 1, and a
//   backlogged one at urgency 3;
// - the gate's answer: no or yes;
// - the gated stream's new data: 1 byte, 63 and 64 (the length field's one-
//   and two-byte sizes), half the room, or 5,000;
// - connection credit: unlimited, a quarter of the room, or a third;
// - a datagram flow at urgency 3: none or present;
// - one stream per packet: off or on;
// - lost bytes: none, 100 on the gated stream, or 100 on its first peer.
// A second gate goes on the first peer with the same answer, in its own test.
// Two small sweeps add open room at the length field's step and a few bytes
// left after a peer runs out.
//
// Over 50 packets, against the application pacing the gated stream's writes
// at the same rate and burst, the cases are every combination of room {400,
// 900, 1,400}, rate {0.05, 0.1, 0.25, 0.5, 1} of the room per packet, burst
// {0, one room, five}, and seven schedules of peers and arrivals, plus one
// case with lost bytes and datagrams.
//
// Asserted:
// - In the packet, every ungated stream and the datagram flow get at least the
//   bytes they get without the gate, and a gate that always says yes leaves
//   the packet exactly as it is without one.
// - A gated stream with data and credit left after the packet, lost bytes or
//   not, left no room it could use, unless the packet holds one stream or the
//   case has a datagram flow.
// - With no gates, the queue builds exactly the packets HTTPPriorityQueue
//   builds.
// - Over 50 packets, with a gate that says yes while a rate-and-burst credit
//   is positive: against an application that paces the gated stream itself,
//   each urgency's ungated streams trail by at most 1.15 packets when the
//   application hands data over byte by byte and 1.65 when it waits for half
//   a packet of credit: a gated stream keeps its round-robin place while it
//   waits, which an application-paced stream doesn't. A yes lets the stream
//   send at most one packet beyond its credit before it's asked again. Bytes
//   it sends in room no other stream wants are charged in full and can take
//   the credit further down, which accrual repays.
// - Over 1,200 seeded random connections, with gates whose answers ignore any
//   rate, including random ones: no empty packet or unused room while data is
//   queued, everything is sent, and after every packet the ungated streams
//   have their bytes without gates, less a phase-shift bound of one packet
//   per gated stream: a gated stream that says yes at its round-robin turn
//   takes it when it comes, which can move its peers' turns by a packet.
//
// Measured and not asserted: a datagram written in a packet ends the queue's
// turn there, as one datagram frame per packet is the default, so a gated
// stream behind it gets none of the room after it. 80 of the 8,640 one-gate
// cases leave 44 to 343 bytes unused that way, and 360 of the two-gate cases
// 44 to 1,047.

namespace quic::test {

namespace {

using StreamGate = HTTPPriorityQueueWithBroker::StreamGate;

constexpr uint64_t kUnlimitedCredit = 1000000;
constexpr size_t kPacingPackets = 50;
constexpr size_t kEquivalencePackets = 3;
// The room in a packet of a connection gatedConn builds.
constexpr uint64_t kGatedConnRoom = 1400;

struct CaseStream {
  uint8_t urgency{0};
  bool incremental{false};
  uint64_t newBytes{0};
  uint64_t lostBytes{0};
};

struct CaseGate {
  size_t stream{0};
  // The gate's answer at every turn.
  bool yes{false};
};

struct Case {
  std::string name;
  std::vector<CaseStream> streams;
  std::vector<CaseGate> gates;
  uint64_t packetRoom{0};
  uint64_t connCredit{kUnlimitedCredit};
  bool streamPerPacket{false};
  bool datagrams{false};
  uint8_t datagramUrgency{0};
  size_t datagramLen{0};
  size_t datagramCount{0};
  // The stream whose data is written only at arrivalPacket.
  std::optional<size_t> arrival;
  size_t arrivalPacket{0};

  [[nodiscard]] bool isGated(size_t f) const {
    return std::ranges::any_of(
        gates, [f](const CaseGate& g) { return g.stream == f; });
  }

  [[nodiscard]] bool alwaysYes() const {
    return std::ranges::all_of(gates, [](const CaseGate& g) { return g.yes; });
  }
};

// A rate r and burst b for the gated stream, kept as a credit that starts at
// max(b, 1,400 B + 10 ms of r), accrues r, and stops growing 10 s of r above
// its start. Each packet takes packetSeconds; an idle gap of gapSeconds comes
// before packet gapPacket.
struct Pacing {
  double bytesPerSecond{0};
  uint64_t burstBytes{0};
  double packetSeconds{0.001};
  size_t gapPacket{0};
  double gapSeconds{0};
};

struct PacerCase {
  Case c;
  Pacing pacing;
};

struct RateCredit {
  RateCredit(double bytesPerSecond, uint64_t burstBytes)
      : rate(bytesPerSecond),
        credit(
            std::max(
                static_cast<double>(burstBytes),
                1400 + 0.010 * bytesPerSecond)),
        maxCredit(credit + 10 * bytesPerSecond) {}

  void advance(double seconds) {
    credit = std::min(maxCredit, credit + seconds * rate);
  }

  void charge(uint64_t bytes) {
    credit -= static_cast<double>(bytes);
    lowest = std::min(lowest, credit);
  }

  double rate;
  double credit;
  double maxCredit;
  // The lowest the credit has been. Bytes sent in spare room are charged in
  // full, so with spare room it can go arbitrarily low and accrual repays it.
  double lowest{0};
  // The most new bytes sent at the stream's own priority under one yes beyond
  // the credit the gate had when it said yes, before it was asked again.
  double maxOverrunPerYes{0};
  // New bytes sent after a no, in room no other stream wanted.
  uint64_t bytesAfterNo{0};
};

class FixedGate : public StreamGate {
 public:
  explicit FixedGate(bool yes) : yes_(yes) {}

  bool needsPriority(const WriteOpportunity&) noexcept override {
    return yes_;
  }

 private:
  bool yes_;
};

// Says yes while the stream is behind its rate, that is while the credit is
// positive. Each question first charges the credit the new bytes its stream
// sent since the last one, under that one's answer, so using spare room
// drives the credit negative; asked again with nothing sent, it changes
// nothing. It reads the bytes sent from the test's connection, as a
// production gate reads them through the socket.
class RateGate : public StreamGate {
 public:
  explicit RateGate(std::shared_ptr<RateCredit> credit)
      : credit_(std::move(credit)) {}

  // The connection whose stream the gate is on.
  void readFrom(QuicClientConnectionState& conn) {
    conn_ = &conn;
  }

  bool needsPriority(const WriteOpportunity& opportunity) noexcept override {
    const auto newBytesSent = sentBytes(opportunity.id);
    const auto sent = newBytesSent - chargedBytes_;
    chargedBytes_ = newBytesSent;
    if (sent > 0) {
      credit_->charge(sent);
      if (creditAtYes_) {
        credit_->maxOverrunPerYes = std::max(
            credit_->maxOverrunPerYes,
            static_cast<double>(sent) - *creditAtYes_);
      } else {
        credit_->bytesAfterNo += sent;
      }
    }
    const double credit = credit_->credit;
    const bool yes = credit > 0;
    creditAtYes_ = yes ? std::optional<double>(credit) : std::nullopt;
    return yes;
  }

 private:
  // The new bytes the stream has sent, not counting retransmissions or its
  // FIN.
  [[nodiscard]] uint64_t sentBytes(StreamId id) const {
    const auto* stream = MVCHECK_NOTNULL(conn_)->streamManager->findStream(id);
    if (!stream) {
      return chargedBytes_;
    }
    return stream->writeOffset() - (stream->hasSentFIN() ? 1 : 0);
  }

  std::shared_ptr<RateCredit> credit_;
  QuicClientConnectionState* conn_{nullptr};
  uint64_t chargedBytes_{0};
  std::optional<double> creditAtYes_;
};

// How the app writes the paced stream's data with no gate: SMOOTH hands over
// every byte of credit before each packet; CHUNKED, a test pacer policy,
// waits until the credit reaches half the UDP payload and then hands it all
// over.
enum class AppPacer : uint8_t { NONE, SMOOTH, CHUNKED };

enum class QueueType : uint8_t { HTTP, BROKER };

struct SentPacket {
  std::vector<WriteStreamFrame> streamFrames;
  size_t datagramFrames{0};
  // Room the scheduler left unused in the packet.
  uint64_t unusedSpace{0};

  [[nodiscard]] uint64_t bytesOf(StreamId id) const {
    uint64_t bytes = 0;
    for (const auto& frame : streamFrames) {
      if (frame.streamId == id) {
        bytes += frame.len;
      }
    }
    return bytes;
  }

  bool operator==(const SentPacket& other) const {
    return streamFrames == other.streamFrames &&
        datagramFrames == other.datagramFrames &&
        unusedSpace == other.unusedSpace;
  }
};

struct CaseRun {
  std::vector<StreamId> ids;
  // One per packet; empty when nothing was writable.
  std::vector<SentPacket> packets;
  // Room the first packet may leave unused while a gated stream can still
  // write new data: none if that stream's frame ends the packet, since it
  // would have taken the rest, and otherwise less than the smallest frame it
  // could add.
  std::optional<uint64_t> allowedUnused;
  // The first packet went out empty though a gated stream could send.
  bool emptyWhileGatedCouldSend{false};

  // Bytes flow f wrote in packet p; the last flow is the datagram flow.
  [[nodiscard]] uint64_t bytes(const Case& c, size_t f, size_t p) const {
    return f < ids.size() ? packets[p].bytesOf(ids[f])
                          : packets[p].datagramFrames * c.datagramLen;
  }
};

Case& addCase(
    std::vector<Case>& cases,
    std::string name,
    uint64_t packetRoom,
    std::vector<CaseStream> streams,
    std::vector<CaseGate> gates) {
  auto& c = cases.emplace_back();
  c.name = std::move(name);
  c.packetRoom = packetRoom;
  c.streams = std::move(streams);
  c.gates = std::move(gates);
  return c;
}

struct GridUrgency {
  const char* name;
  uint8_t urgency;
  bool incremental;
};

constexpr std::array<GridUrgency, 4> kGridUrgencies{{
    {.name = "higher than its peers", .urgency = 0, .incremental = false},
    {.name = "incremental at its peers' urgency",
     .urgency = 1,
     .incremental = true},
    {.name = "non-incremental at its peers' urgency",
     .urgency = 1,
     .incremental = false},
    {.name = "lower than its first peers", .urgency = 2, .incremental = false},
}};

enum class GridCredit : uint8_t { UNLIMITED, QUARTER, THIRD };
enum class GridLoss : uint8_t { NONE, GATED, PEER };

constexpr uint64_t kGridLostBytes = 100;

std::vector<Case> packetGrid(bool twoGates) {
  static constexpr std::array<const char*, 2> kAnswers{
      "the gate says no", "the gate says yes"};
  static constexpr std::array<const char*, 3> kCredits{
      "unlimited credit",
      "a quarter of the room in credit",
      "a third of the room in credit"};
  static constexpr std::array<const char*, 3> kLosses{
      "no loss", "gated stream lost 100", "first peer lost 100"};
  std::vector<Case> cases;
  for (const uint64_t room : {200, 1400}) {
    for (const auto& urgency : kGridUrgencies) {
      for (size_t peers = 1; peers <= 3; ++peers) {
        for (const bool yes : {false, true}) {
          for (const uint64_t gatedNew :
               std::array<uint64_t, 5>{1, 63, 64, room / 2, 5000}) {
            for (const auto credit :
                 {GridCredit::UNLIMITED,
                  GridCredit::QUARTER,
                  GridCredit::THIRD}) {
              for (const bool datagram : {false, true}) {
                for (const bool streamPerPacket : {false, true}) {
                  for (const auto loss :
                       {GridLoss::NONE, GridLoss::GATED, GridLoss::PEER}) {
                    const std::array<CaseStream, 3> allPeers{{
                        {.urgency = 1,
                         .incremental = true,
                         .newBytes = room / 2,
                         .lostBytes =
                             loss == GridLoss::PEER ? kGridLostBytes : 0},
                        {.urgency = 1,
                         .incremental = true,
                         .newBytes = 5000,
                         .lostBytes = 0},
                        {.urgency = 3,
                         .incremental = false,
                         .newBytes = 5000,
                         .lostBytes = 0},
                    }};
                    std::vector<CaseStream> streams{
                        {.urgency = urgency.urgency,
                         .incremental = urgency.incremental,
                         .newBytes = gatedNew,
                         .lostBytes =
                             loss == GridLoss::GATED ? kGridLostBytes : 0}};
                    for (size_t p = 0; p < peers; ++p) {
                      streams.push_back(allPeers[p]);
                    }
                    std::vector<CaseGate> gates{{.stream = 0, .yes = yes}};
                    if (twoGates) {
                      gates.push_back({.stream = 1, .yes = yes});
                    }
                    auto& c = addCase(
                        cases,
                        fmt::format(
                            "room {}, {}, {} peers, {}, {} new, {}, {}, {}, "
                            "{}",
                            room,
                            urgency.name,
                            peers,
                            kAnswers[yes ? 1 : 0],
                            gatedNew,
                            kCredits[static_cast<size_t>(credit)],
                            datagram ? "a datagram" : "no datagram",
                            streamPerPacket ? "one stream per packet"
                                            : "streams share packets",
                            kLosses[static_cast<size_t>(loss)]),
                        room,
                        std::move(streams),
                        std::move(gates));
                    c.connCredit = credit == GridCredit::UNLIMITED
                        ? kUnlimitedCredit
                        : (credit == GridCredit::QUARTER ? room / 4 : room / 3);
                    c.streamPerPacket = streamPerPacket;
                    if (datagram) {
                      c.datagrams = true;
                      c.datagramUrgency = 3;
                      c.datagramLen = room / 4;
                      c.datagramCount = 2;
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  return cases;
}

// Cases the grid's rooms and peers can't reach: open room for a peer around
// the length field's 63/64-byte step after a gated stream's yes, with and
// without lost bytes ahead of the peer's new data; and 1 to 8 bytes left
// after a peer runs out, too few for the next peer's frame.
std::vector<Case> sweepCases() {
  std::vector<Case> cases;
  for (uint64_t open = 60; open <= 72; ++open) {
    for (const uint64_t lost : {0, 101}) {
      addCase(
          cases,
          fmt::format(
              "{} bytes of open room after a yes, peer lost {}", open, lost),
          43 + open + (lost > 0 ? 105 : 0),
          {{.urgency = 1,
            .incremental = true,
            .newBytes = 5000,
            .lostBytes = lost},
           {.urgency = 0,
            .incremental = false,
            .newBytes = 41,
            .lostBytes = 0}},
          {{.stream = 1, .yes = true}});
    }
  }
  for (const uint64_t gatedNew : {0, 100, 300}) {
    for (const uint64_t peerNew : {64, 200}) {
      for (uint64_t sliver = 1; sliver <= 8; ++sliver) {
        const uint64_t peerFrame =
            peerNew + 2 + getQuicIntegerSize(peerNew).value();
        addCase(
            cases,
            fmt::format(
                "{} bytes left after a {}-byte peer, {} gated bytes",
                sliver,
                peerNew,
                gatedNew),
            (gatedNew > 0 ? gatedNew + 2 : 0) + peerFrame + sliver,
            {{.urgency = 1,
              .incremental = true,
              .newBytes = peerNew,
              .lostBytes = 0},
             {.urgency = 0,
              .incremental = false,
              .newBytes = gatedNew > 0 ? gatedNew : 5000,
              .lostBytes = 0},
             {.urgency = 3,
              .incremental = false,
              .newBytes = 5000,
              .lostBytes = 0}},
            {{.stream = 1, .yes = gatedNew > 0}});
      }
    }
  }
  return cases;
}

PacerCase& addPacerCase(
    std::vector<PacerCase>& cases,
    std::string name,
    uint64_t packetRoom,
    std::vector<CaseStream> streams,
    size_t gated,
    Pacing pacing) {
  auto& p = cases.emplace_back();
  p.c.name = std::move(name);
  p.c.packetRoom = packetRoom;
  p.c.streams = std::move(streams);
  p.c.gates = {{.stream = gated, .yes = false}};
  p.pacing = pacing;
  return p;
}

// Every combination of: packet room {400, 900, 1,400}; a rate of {0.05,
// 0.1, 0.25, 0.5, 1} of the room per packet; a burst of 0, one room or five;
// and a schedule of peers: two incremental peers at the gated stream's
// urgency, with the gated stream non-incremental or incremental; peers above
// and below it; a stream arriving above a backlogged one below the gated
// stream, at packet 1, 5 or 20; and peers above and below with a 20-second
// idle gap before packet 20, which fills the credit to its cap.
std::vector<PacerCase> pacerCases() {
  std::vector<PacerCase> cases;
  for (const uint64_t room : {400, 900, 1400}) {
    for (const double fraction : {0.05, 0.1, 0.25, 0.5, 1.0}) {
      for (const uint64_t burst : std::array<uint64_t, 3>{0, room, 5 * room}) {
        const double rate = fraction * static_cast<double>(room) * 1000;
        const auto name = [&](const std::string& schedule) {
          return fmt::format(
              "{}, room {}, {} of the room per packet, burst {}",
              schedule,
              room,
              fraction,
              burst);
        };
        for (const bool incremental : {false, true}) {
          addPacerCase(
              cases,
              name(
                  incremental ? "incremental, between two incremental peers"
                              : "between two incremental peers"),
              room,
              {{.urgency = 1,
                .incremental = true,
                .newBytes = 5000,
                .lostBytes = 0},
               {.urgency = 1,
                .incremental = incremental,
                .newBytes = 20000,
                .lostBytes = 0},
               {.urgency = 1,
                .incremental = true,
                .newBytes = 5000,
                .lostBytes = 0}},
              1,
              {.bytesPerSecond = rate, .burstBytes = burst});
        }
        addPacerCase(
            cases,
            name("peers above and below"),
            room,
            {{.urgency = 0,
              .incremental = true,
              .newBytes = 3000,
              .lostBytes = 0},
             {.urgency = 1,
              .incremental = false,
              .newBytes = 20000,
              .lostBytes = 0},
             {.urgency = 2,
              .incremental = false,
              .newBytes = 5000,
              .lostBytes = 0}},
            1,
            {.bytesPerSecond = rate, .burstBytes = burst});
        for (const size_t arrivalPacket : {1, 5, 20}) {
          auto& arrival = addPacerCase(
              cases,
              name(
                  fmt::format(
                      "a stream arriving at packet {} above a backlogged one",
                      arrivalPacket)),
              room,
              {{.urgency = 0,
                .incremental = false,
                .newBytes = 20000,
                .lostBytes = 0},
               {.urgency = 2,
                .incremental = true,
                .newBytes = 20000,
                .lostBytes = 0},
               {.urgency = 1,
                .incremental = true,
                .newBytes = 20000,
                .lostBytes = 0}},
              0,
              {.bytesPerSecond = rate, .burstBytes = burst});
          arrival.c.arrival = 2;
          arrival.c.arrivalPacket = arrivalPacket;
        }
        auto& gap = addPacerCase(
            cases,
            name("an idle gap that fills the credit to its cap"),
            room,
            {{.urgency = 0,
              .incremental = true,
              .newBytes = 3000,
              .lostBytes = 0},
             {.urgency = 1,
              .incremental = false,
              .newBytes = 20000,
              .lostBytes = 0},
             {.urgency = 2,
              .incremental = false,
              .newBytes = 5000,
              .lostBytes = 0}},
            1,
            {.bytesPerSecond = rate, .burstBytes = burst});
        gap.pacing.gapPacket = 20;
        gap.pacing.gapSeconds = 20;
      }
    }
  }
  // Lost bytes and datagrams, which the sweep's schedules don't have.
  auto& mixed = addPacerCase(
      cases,
      "lost bytes and datagrams around the paced stream",
      1399,
      {{.urgency = 3, .incremental = true, .newBytes = 212, .lostBytes = 0},
       {.urgency = 0, .incremental = true, .newBytes = 1479, .lostBytes = 20},
       {.urgency = 0, .incremental = false, .newBytes = 5000, .lostBytes = 414},
       {.urgency = 3, .incremental = true, .newBytes = 1787, .lostBytes = 0},
       {.urgency = 3, .incremental = true, .newBytes = 3316, .lostBytes = 428}},
      2,
      {.bytesPerSecond = 125000, .burstBytes = 0});
  mixed.c.datagrams = true;
  mixed.c.datagramUrgency = 2;
  mixed.c.datagramLen = 552;
  mixed.c.datagramCount = 5;
  return cases;
}

std::string failureSummary(const std::vector<std::string>& failures) {
  std::string out = fmt::format("{} cases failed", failures.size());
  for (size_t i = 0; i < std::min<size_t>(failures.size(), 5); ++i) {
    out += "\n" + failures[i];
  }
  return out;
}

BufPtr exactBuffer(uint64_t size) {
  return folly::IOBuf::copyBuffer(std::string(size, 'x'));
}

RegularQuicPacketBuilder packetBuilder(QuicClientConnectionState& conn) {
  ShortHeader shortHeader(
      ProtectionType::KeyPhaseZero,
      getTestConnectionId(),
      getNextPacketNum(conn, PacketNumberSpace::AppData));
  RegularQuicPacketBuilder builder(
      static_cast<uint32_t>(conn.udpSendPacketLen),
      std::move(shortHeader),
      conn.ackStates.appDataAckState.largestAckedByPeer.value_or(0));
  MVCHECK(!builder.encodePacketHeader().hasError());
  return builder;
}

QuicStreamState& streamState(QuicClientConnectionState& conn, StreamId id) {
  return *MVCHECK_NOTNULL(conn.streamManager->findStream(id));
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void writeData(QuicClientConnectionState& conn, StreamId id, uint64_t bytes) {
  auto& stream = streamState(conn, id);
  MVCHECK(!writeDataToQuicStream(stream, exactBuffer(bytes), /*eof=*/false)
               .hasError());
}

void queueDatagram(
    QuicClientConnectionState& conn,
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
    uint32_t flowId,
    size_t len,
    uint8_t urgency) {
  BufQueue buf;
  buf.append(folly::IOBuf::copyBuffer(std::string(len, 'd')));
  (void)conn.datagramState.flowManager.addDatagram(std::move(buf), flowId);
  const HTTPPriorityQueue::Priority priority(urgency, /*incremental=*/false);
  (void)conn.datagramState.flowManager.setFlowPriority(flowId, priority);
  conn.streamManager->writeQueue().insertOrUpdate(
      PriorityQueue::Identifier::fromDatagramFlowID(flowId), priority);
}

// Builds one packet the way the transport's write loop does: fills it inside
// a queue transaction, records it as sent, then commits.
SentPacket sendPacket(QuicClientConnectionState& conn) {
  auto& queue = conn.streamManager->writeQueue();
  auto txn = queue.beginTransaction();
  auto builder = packetBuilder(conn);
  StreamFrameScheduler scheduler(conn);
  EXPECT_FALSE(scheduler.writeStreams(builder).hasError());
  SentPacket sent;
  sent.unusedSpace = builder.remainingSpaceInPkt();
  auto packet = std::move(builder).buildPacket().packet;
  for (const auto& frame : packet.frames) {
    if (const auto* streamFrame = frame.asWriteStreamFrame()) {
      sent.streamFrames.push_back(*streamFrame);
    } else if (frame.asDatagramFrame()) {
      ++sent.datagramFrames;
    }
  }
  EXPECT_FALSE(
      updateConnection(
          conn,
          *MVCHECK_NOTNULL(conn.pathManager->getPath(conn.currentPathId)),
          std::nullopt,
          std::move(packet),
          Clock::now(),
          static_cast<uint32_t>(conn.udpSendPacketLen),
          0)
          .hasError());
  queue.commitTransaction(std::move(txn));
  return sent;
}

class HTTPPriorityQueueWithBrokerSchedulingTest : public testing::Test {
 protected:
  // Runs the case for `packets` packets. With gates, its gates go on through
  // a HTTPPriorityQueueWithBroker; with pacing, the paced stream instead gets a
  // RateGate, or with an app pacer no gate and its data written at that rate.
  static CaseRun run(
      const Case& c,
      QueueType queueType,
      bool withGates,
      size_t packets,
      const Pacing* pacing = nullptr,
      AppPacer pacer = AppPacer::NONE,
      std::shared_ptr<RateCredit>* creditOut = nullptr) {
    auto connPtr = makeConn(c, queueType);
    auto& conn = *connPtr;
    auto* broker = dynamic_cast<HTTPPriorityQueueWithBroker*>(
        &conn.streamManager->writeQueue());
    MVCHECK(queueType == QueueType::HTTP || broker);
    std::shared_ptr<RateCredit> credit;
    std::optional<size_t> paced;
    uint64_t pacedLeft = 0;
    if (pacing) {
      credit = std::make_shared<RateCredit>(
          pacing->bytesPerSecond, pacing->burstBytes);
      paced = c.gates.front().stream;
      pacedLeft = c.streams[*paced].newBytes;
      if (creditOut) {
        *creditOut = credit;
      }
    }
    // The chunked pacer's release threshold: half the UDP payload.
    const double minChunk = pacer == AppPacer::CHUNKED
        ? static_cast<double>(conn.udpSendPacketLen) / 2
        : 1;
    CaseRun result;
    std::vector<BufPtr> lossData;
    for (size_t i = 0; i < c.streams.size(); ++i) {
      const auto& s = c.streams[i];
      auto* stream =
          conn.streamManager->createNextBidirectionalStream().value();
      stream->priority = HTTPPriorityQueue::Priority(s.urgency, s.incremental);
      const auto id = stream->id;
      result.ids.push_back(id);
      // Gates go on before any data, as an application sets them before it
      // writes the stream.
      if (withGates && broker) {
        setGate(c, i, pacing, pacer, credit, conn, *broker, id);
      }
      if (s.lostBytes > 0) {
        stream->currentWriteOffset = s.lostBytes + 1;
        lossData.push_back(exactBuffer(s.lostBytes));
        stream->lossBuffer.emplace_back(
            ChainedByteRangeHead(lossData.back()), 0, /*eofIn=*/false);
      }
      if (pacer != AppPacer::NONE && paced == i) {
        // The app writes what its pacer allows now, so the stream joins the
        // queue in the same place as with the gate.
        releasePaced(conn, id, *credit, pacedLeft, minChunk);
      } else if (s.newBytes > 0 && c.arrival != i) {
        writeData(conn, id, s.newBytes);
      }
      conn.streamManager->updateWritableStreams(streamState(conn, id));
    }
    std::vector<uint64_t> gatedHeaders;
    for (const auto& gate : c.gates) {
      const auto& stream = streamState(conn, result.ids[gate.stream]);
      const auto offset = stream.nextOffsetToWrite();
      gatedHeaders.push_back(
          1 + getQuicIntegerSize(stream.id).value() +
          (offset > 0 ? getQuicIntegerSize(offset).value() : 0));
    }
    for (size_t p = 0; p < packets; ++p) {
      if (pacing) {
        credit->advance(
            pacing->packetSeconds +
            (p == pacing->gapPacket ? pacing->gapSeconds : 0));
        if (pacer != AppPacer::NONE) {
          releasePaced(conn, result.ids[*paced], *credit, pacedLeft, minChunk);
        }
      }
      if (c.arrival && p == c.arrivalPacket) {
        writeData(conn, result.ids[*c.arrival], c.streams[*c.arrival].newBytes);
        conn.streamManager->updateWritableStreams(
            streamState(conn, result.ids[*c.arrival]));
      }
      if (!conn.streamManager->hasWritable()) {
        result.packets.emplace_back();
        continue;
      }
      result.packets.push_back(sendPacket(conn));
      if (p == 0 && withGates && broker && !pacing) {
        result.allowedUnused =
            allowedUnused(c, conn, result.ids, gatedHeaders, result.packets[0]);
        const auto& sent = result.packets[0];
        result.emptyWhileGatedCouldSend =
            sent.streamFrames.empty() && sent.datagramFrames == 0 &&
            std::ranges::any_of(c.gates, [&](const CaseGate& gate) {
              return couldSendNewData(conn, result.ids[gate.stream]);
            });
      }
    }
    return result;
  }

  // In the first packet, every ungated stream and the datagram flow get at
  // least their bytes with no gate; a gate that always says yes changes
  // nothing; and a gated stream with data and credit left leaves no room it
  // could use.
  static void checkEachPacketAgainstNoGate(const std::vector<Case>& cases) {
    std::vector<std::string> failures;
    for (const auto& c : cases) {
      const auto with = run(c, QueueType::BROKER, /*withGates=*/true, 1);
      const auto without = run(c, QueueType::HTTP, /*withGates=*/false, 1);
      for (size_t f = 0; f <= c.streams.size(); ++f) {
        if (c.isGated(f) || (f == c.streams.size() && !c.datagrams)) {
          continue;
        }
        if (with.bytes(c, f, 0) < without.bytes(c, f, 0)) {
          failures.push_back(
              fmt::format(
                  "flow {} wrote {} bytes with the gate and {} without: {}",
                  f,
                  with.bytes(c, f, 0),
                  without.bytes(c, f, 0),
                  c.name));
        }
      }
      if (c.alwaysYes() && !(with.packets[0] == without.packets[0])) {
        failures.push_back(
            fmt::format(
                "a gate that always says yes changed the packet: {}", c.name));
      }
      if (with.emptyWhileGatedCouldSend) {
        failures.push_back(
            fmt::format(
                "an empty packet with a gated stream that could send: {}",
                c.name));
      }
      // A datagram ends the queue's turn in the packet, which can leave a
      // gated stream behind it the room after it.
      if (!c.streamPerPacket && !c.datagrams && with.allowedUnused &&
          with.packets[0].unusedSpace > *with.allowedUnused) {
        failures.push_back(
            fmt::format(
                "{} bytes left unused with a gated stream that could write: {}",
                with.packets[0].unusedSpace,
                c.name));
      }
    }
    EXPECT_TRUE(failures.empty()) << failureSummary(failures);
  }

  // Against an application that paces the gated stream itself, each urgency's
  // ungated streams trail by at most `lagBoundPackets` packets: a gated stream
  // keeps its round-robin place while it waits, which an application-paced
  // stream doesn't, and a yes can overshoot by up to a packet. Over
  // kPacingPackets packets. A yes also lets the stream send at most one packet
  // beyond its credit before it's asked again.
  static void checkUrgenciesAgainstPacer(
      AppPacer pacer,
      double lagBoundPackets) {
    std::vector<std::string> failures;
    for (const auto& [c, pacing] : pacerCases()) {
      std::shared_ptr<RateCredit> credit;
      const auto withGate = sumPerUrgency(
          c,
          run(c,
              QueueType::BROKER,
              /*withGates=*/true,
              kPacingPackets,
              &pacing,
              AppPacer::NONE,
              &credit));
      const auto room = static_cast<double>(c.packetRoom);
      if (credit && credit->maxOverrunPerYes > room) {
        failures.push_back(
            fmt::format(
                "{} bytes beyond the credit under one yes: {}",
                credit->maxOverrunPerYes,
                c.name));
      }
      const auto withPacer = sumPerUrgency(
          c,
          run(c,
              QueueType::HTTP,
              /*withGates=*/false,
              kPacingPackets,
              &pacing,
              pacer));
      for (size_t u = 0; u < withGate.size(); ++u) {
        uint64_t gateBytes = 0;
        uint64_t pacerBytes = 0;
        for (size_t p = 0; p < kPacingPackets; ++p) {
          gateBytes += withGate[u][p];
          pacerBytes += withPacer[u][p];
          if (static_cast<double>(gateBytes) + lagBoundPackets * room <
              static_cast<double>(pacerBytes)) {
            failures.push_back(
                fmt::format(
                    "urgency {} had {} bytes with the gate and {} with the "
                    "pacer after packet {}: {}",
                    u,
                    gateBytes,
                    pacerBytes,
                    p,
                    c.name));
            break;
          }
        }
      }
    }
    EXPECT_TRUE(failures.empty()) << failureSummary(failures);
  }

  // A connection with a HTTPPriorityQueueWithBroker whose packets hold 1,400
  // bytes, and one stream at each priority given, the first gated by `gate`.
  struct GatedConn {
    std::unique_ptr<QuicClientConnectionState> conn;
    HTTPPriorityQueueWithBroker* broker{nullptr};
    std::vector<StreamId> ids;
  };

  static GatedConn gatedConn(
      const std::vector<HTTPPriorityQueue::Priority>& priorities,
      std::shared_ptr<StreamGate> gate,
      QueueType queueType = QueueType::BROKER) {
    Case c;
    c.packetRoom = 1400;
    GatedConn result;
    result.conn = makeConn(c, queueType);
    result.broker = dynamic_cast<HTTPPriorityQueueWithBroker*>(
        &result.conn->streamManager->writeQueue());
    result.conn->flowControlState.peerAdvertisedMaxOffset = 100000000;
    for (const auto& priority : priorities) {
      auto* stream =
          result.conn->streamManager->createNextBidirectionalStream().value();
      stream->priority = priority;
      stream->flowControlState.peerAdvertisedMaxOffset = 100000000;
      result.ids.push_back(stream->id);
    }
    if (result.broker && gate) {
      if (auto* rate = dynamic_cast<RateGate*>(gate.get())) {
        rate->readFrom(*result.conn);
      }
      result.broker->setStreamGate(result.ids.front(), std::move(gate));
    }
    return result;
  }

  static void queueData(
      QuicClientConnectionState& conn,
      // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
      StreamId id,
      uint64_t bytes,
      bool eof = false) {
    auto& stream = streamState(conn, id);
    MVCHECK(!writeDataToQuicStream(stream, exactBuffer(bytes), eof).hasError());
    conn.streamManager->updateWritableStreams(stream);
  }

  // Sends `bytes` of the stream, alone in a packet, and marks them lost.
  static void
  sendThenLose(QuicClientConnectionState& conn, StreamId id, uint64_t bytes) {
    queueData(conn, id, bytes);
    MVCHECK_EQ(sendPacket(conn).bytesOf(id), bytes);
    auto& stream = streamState(conn, id);
    stream.lossBuffer.emplace_back(
        std::move(stream.retransmissionBuffer.at(0)));
    stream.retransmissionBuffer.clear();
    conn.streamManager->updateWritableStreams(stream);
  }

  // Each STREAM frame of the packet as its stream, offset and length.
  static std::vector<std::tuple<StreamId, uint64_t, uint64_t>> framesOf(
      const SentPacket& packet) {
    std::vector<std::tuple<StreamId, uint64_t, uint64_t>> frames;
    frames.reserve(packet.streamFrames.size());
    for (const auto& frame : packet.streamFrames) {
      frames.emplace_back(frame.streamId, frame.offset, frame.len);
    }
    return frames;
  }

 private:
  static std::unique_ptr<QuicClientConnectionState> makeConn(
      const Case& c,
      QueueType queueType) {
    auto conn = std::make_unique<QuicClientConnectionState>(
        FizzClientQuicHandshakeContext::Builder().build());
    conn->transportSettings.streamFramePerPacket = c.streamPerPacket;
    // The order the broker needs; both queues use it, so they compare alike.
    conn->transportSettings.lossWriteOrder = LossWriteOrder::ByLevelBeforeHead;
    MVCHECK(
        !conn->streamManager->refreshTransportSettings(conn->transportSettings)
             .hasError());
    // As an application installs it, before the connection has streams.
    if (queueType == QueueType::BROKER) {
      auto queue = std::make_unique<HTTPPriorityQueueWithBroker>();
      queue->setDisablePausedPriority(
          conn->transportSettings.disablePausedPriority);
      MVCHECK(
          !conn->streamManager->setPriorityQueue(std::move(queue)).hasError());
    }
    MVCHECK(
        !conn->streamManager->setMaxLocalBidirectionalStreams(10).hasError());
    conn->flowControlState.peerAdvertisedMaxOffset = c.connCredit;
    conn->flowControlState.peerAdvertisedInitialMaxStreamOffsetBidiRemote =
        100000;
    initializePathManagerState(*conn);
    conn->udpSendPacketLen +=
        c.packetRoom - packetBuilder(*conn).remainingSpaceInPkt();
    if (c.datagrams) {
      conn->transportSettings.datagramConfig.enabled = true;
      conn->transportSettings.datagramConfig.scheduleDatagramsWithStreams =
          true;
      conn->datagramState.maxWriteFrameSize = 1200;
      conn->datagramState.maxWriteBufferSize = 100;
      for (size_t i = 0; i < c.datagramCount; ++i) {
        queueDatagram(*conn, 100, c.datagramLen, c.datagramUrgency);
      }
    }
    return conn;
  }

  static void setGate(
      const Case& c,
      size_t i,
      const Pacing* pacing,
      AppPacer pacer,
      const std::shared_ptr<RateCredit>& credit,
      QuicClientConnectionState& conn,
      HTTPPriorityQueueWithBroker& broker,
      StreamId id) {
    if (pacing) {
      if (pacer == AppPacer::NONE && c.gates.front().stream == i) {
        auto gate = std::make_shared<RateGate>(credit);
        gate->readFrom(conn);
        broker.setStreamGate(id, std::move(gate));
      }
      return;
    }
    for (const auto& gate : c.gates) {
      if (gate.stream != i) {
        continue;
      }
      broker.setStreamGate(id, std::make_shared<FixedGate>(gate.yes));
    }
  }

  static std::optional<uint64_t> allowedUnused(
      const Case& c,
      QuicClientConnectionState& conn,
      // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
      const std::vector<StreamId>& ids,
      const std::vector<uint64_t>& gatedHeaders,
      const SentPacket& packet) {
    std::optional<uint64_t> allowed;
    for (size_t g = 0; g < c.gates.size(); ++g) {
      const auto id = ids[c.gates[g].stream];
      if (!couldSendNewData(conn, id)) {
        continue;
      }
      const bool endsPacket = !packet.streamFrames.empty() &&
          packet.streamFrames.back().streamId == id;
      const uint64_t mayLeave = endsPacket ? 0 : gatedHeaders[g];
      allowed = std::min(allowed.value_or(mayLeave), mayLeave);
    }
    return allowed;
  }

  // Whether a gated stream can still send new data after the packet.
  static bool couldSendNewData(QuicClientConnectionState& conn, StreamId id) {
    const auto& stream = streamState(conn, id);
    return stream.pendingWriteBytes() > 0 &&
        getSendStreamFlowControlBytesWire(stream) > 0 &&
        getSendConnFlowControlBytesWire(conn) > 0;
  }

  // The ungated streams' bytes in each packet, summed at each urgency.
  static std::vector<std::vector<uint64_t>> sumPerUrgency(
      const Case& c,
      const CaseRun& run) {
    std::vector<std::vector<uint64_t>> sums(
        8, std::vector<uint64_t>(run.packets.size(), 0));
    for (size_t f = 0; f < c.streams.size(); ++f) {
      if (c.isGated(f)) {
        continue;
      }
      for (size_t p = 0; p < run.packets.size(); ++p) {
        sums[c.streams[f].urgency][p] += run.bytes(c, f, p);
      }
    }
    return sums;
  }

  // Writes the paced stream's new data its pacer has credit for, once that
  // credit reaches minChunk.
  static void releasePaced(
      QuicClientConnectionState& conn,
      StreamId id,
      RateCredit& credit,
      uint64_t& left,
      double minChunk) {
    if (left == 0 || credit.credit < std::max(1.0, minChunk)) {
      return;
    }
    const auto release = std::min(left, static_cast<uint64_t>(credit.credit));
    credit.credit -= static_cast<double>(release);
    left -= release;
    writeData(conn, id, release);
    conn.streamManager->updateWritableStreams(streamState(conn, id));
  }
};

TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    OtherFlowsKeepTheirBytesInEachPacket) {
  auto cases = packetGrid(/*twoGates=*/false);
  for (auto& c : sweepCases()) {
    cases.push_back(std::move(c));
  }
  checkEachPacketAgainstNoGate(cases);
}

TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    OtherFlowsKeepTheirBytesInEachPacketWithTwoGates) {
  checkEachPacketAgainstNoGate(packetGrid(/*twoGates=*/true));
}

TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    WithoutGatesBuildsTheSamePackets) {
  std::vector<std::string> failures;
  for (const auto& c : packetGrid(/*twoGates=*/false)) {
    const auto broker =
        run(c, QueueType::BROKER, /*withGates=*/false, kEquivalencePackets)
            .packets;
    const auto http =
        run(c, QueueType::HTTP, /*withGates=*/false, kEquivalencePackets)
            .packets;
    if (broker != http) {
      failures.push_back(c.name);
    }
  }
  EXPECT_TRUE(failures.empty()) << failureSummary(failures);
}

TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    UrgenciesStayWithinAPacketOfChunkedAppPacer) {
  // Measured worst: 1.595 packets. The chunked pacer holds its stream back
  // until half a packet of credit, which the gate, asked at every turn,
  // doesn't.
  checkUrgenciesAgainstPacer(AppPacer::CHUNKED, /*lagBoundPackets=*/1.65);
}

TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    UrgenciesStayWithinAPacketOfSmoothAppPacer) {
  // Measured worst: 1.095 packets.
  checkUrgenciesAgainstPacer(AppPacer::SMOOTH, /*lagBoundPackets=*/1.15);
}

// Answers from `answers` in turn, repeating the last.
class ScriptedGate : public StreamGate {
 public:
  explicit ScriptedGate(std::vector<bool> answers)
      : answers_(std::move(answers)) {}

  bool needsPriority(const WriteOpportunity&) noexcept override {
    const bool yes = answers_[std::min(asked_, answers_.size() - 1)];
    ++asked_;
    return yes;
  }

  // Answers each question with `yes` from now on.
  void answer(bool yes) {
    answers_ = {yes};
    asked_ = 0;
  }

 private:
  std::vector<bool> answers_;
  size_t asked_{0};
};

// A backlogged gated stream among same-urgency incremental peers that each
// send responses, the next as soon as one finishes. Whatever the gate says,
// the peers send at least what they send with no gate over 400 packets.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    BackloggedPeersKeepTheirBytes) {
  std::vector<std::string> failures;
  const auto peerBytes = [](QueueType queueType,
                            size_t peers,
                            std::vector<bool> answers,
                            uint64_t response) {
    std::vector<HTTPPriorityQueue::Priority> priorities(
        peers + 1, HTTPPriorityQueue::Priority(1, /*incremental=*/true));
    auto [conn, broker, ids] = gatedConn(
        priorities,
        std::make_shared<ScriptedGate>(std::move(answers)),
        queueType);
    queueData(*conn, ids[0], 10000000);
    for (size_t i = 1; i <= peers; ++i) {
      queueData(*conn, ids[i], response);
    }
    uint64_t bytes = 0;
    for (size_t p = 0; p < 400; ++p) {
      const auto sent = sendPacket(*conn);
      for (size_t i = 1; i <= peers; ++i) {
        bytes += sent.bytesOf(ids[i]);
        if (streamState(*conn, ids[i]).pendingWriteBytes() == 0) {
          queueData(*conn, ids[i], response);
        }
      }
    }
    return bytes;
  };
  const std::vector<std::pair<std::string, std::vector<bool>>> gates{
      {"always yes", {true}},
      {"always no", {false}},
      {"yes and no in turn", {true, false, true, false, true, false}},
      {"no, then yes", {false, false, false, false, false, true}}};
  for (size_t peers = 1; peers <= 3; ++peers) {
    for (const uint64_t response : {700, 1400, 2800}) {
      const auto noGate = peerBytes(QueueType::HTTP, peers, {true}, response);
      for (const auto& [name, answers] : gates) {
        const auto withGate =
            peerBytes(QueueType::BROKER, peers, answers, response);
        if (withGate < noGate) {
          failures.push_back(
              fmt::format(
                  "{} peers with {}-byte responses, {}: {} bytes, {} without a "
                  "gate",
                  peers,
                  response,
                  name,
                  withGate,
                  noGate));
        }
      }
    }
  }
  EXPECT_TRUE(failures.empty()) << failureSummary(failures);
}

// Brandon's case: gated G at urgency 0 above incremental peers at urgency 6.
// Whether G says no or writes, the peers' round robin neither advances nor
// resets for it, so each peer's turn comes once per rotation.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    GatedTurnsKeepPeersRoundRobin) {
  struct Variant {
    std::string name;
    HTTPPriorityQueue::Priority gated;
    size_t peers;
    std::vector<bool> answers;
  };

  const std::vector<Variant> variants{
      {"G above, yes now and then",
       HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       2,
       {false, true, false, false, true, true, false, false, false, true}},
      {"G above, yes and no in turn",
       HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       2,
       {true, false, true, false, true, false, true, false}},
      {"G above three peers",
       HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       3,
       {false, true, false, false, true, true, false, false, false, true}},
      {"G among the peers",
       HTTPPriorityQueue::Priority(6, /*incremental=*/true),
       2,
       {false, true, false, false, true, true, false, false, false, true}}};
  for (const auto& v : variants) {
    SCOPED_TRACE(v.name);
    std::vector<HTTPPriorityQueue::Priority> priorities{v.gated};
    for (size_t i = 0; i < v.peers; ++i) {
      priorities.emplace_back(6, /*incremental=*/true);
    }
    auto gate = std::make_shared<ScriptedGate>(std::vector<bool>{false});
    auto [conn, broker, ids] = gatedConn(priorities, gate);
    for (auto id : ids) {
      queueData(*conn, id, 10000000);
    }
    std::vector<StreamId> peerTurns;
    for (const bool yes : v.answers) {
      // One packet per answer, so every question in it gets the same one.
      gate->answer(yes);
      const auto packet = sendPacket(*conn);
      ASSERT_FALSE(packet.streamFrames.empty());
      const auto writer = packet.streamFrames.front().streamId;
      if (writer != ids[0]) {
        peerTurns.push_back(writer);
      }
    }
    ASSERT_GT(peerTurns.size(), v.peers);
    for (size_t i = v.peers; i < peerTurns.size(); ++i) {
      EXPECT_EQ(peerTurns[i], peerTurns[i - v.peers]) << "peer turn " << i;
    }
    for (size_t i = 1; i < v.peers; ++i) {
      EXPECT_NE(peerTurns[i], peerTurns[i - 1]);
    }
  }
}

// A yes ahead of a stream at the gated stream's own urgency lets it fill the
// packet, and the next packet asks it again against that stream.
TEST_F(HTTPPriorityQueueWithBrokerSchedulingTest, YesAtOwnLevelFillsThePacket) {
  auto gate = std::make_shared<CompetingUrgencyGate>(
      [](CompetingUrgencyGate::Urgency competing) { return competing == 0; });
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(6, /*incremental=*/true)},
      gate);
  for (auto id : ids) {
    queueData(*conn, id, 100000);
  }

  for (int p = 0; p < 2; ++p) {
    SCOPED_TRACE(p);
    gate->questions.clear();
    const auto packet = sendPacket(*conn);
    ASSERT_EQ(packet.streamFrames.size(), 1);
    EXPECT_EQ(packet.streamFrames.front().streamId, ids[0]);
    EXPECT_EQ(gate->questions, CompetingUrgencyGate::Questions{0});
  }
}

// Asked no ahead of a stream at its own urgency and yes ahead of a lower one,
// the gated stream lets the first write and then takes the rest of the packet
// ahead of the lower one, whose round robin doesn't move.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    YesBelowOwnLevelGoesAheadOfIt) {
  auto gate = std::make_shared<CompetingUrgencyGate>(
      [](CompetingUrgencyGate::Urgency competing) { return competing == 6; });
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(6, /*incremental=*/true),
       HTTPPriorityQueue::Priority(6, /*incremental=*/true)},
      gate);
  queueData(*conn, ids[0], 100000);
  queueData(*conn, ids[1], 300);
  queueData(*conn, ids[2], 100000);
  queueData(*conn, ids[3], 100000);

  const auto packet = sendPacket(*conn);
  const auto questions = gate->questions;
  gate->answer = [](CompetingUrgencyGate::Urgency) { return false; };
  const auto next = sendPacket(*conn);

  ASSERT_EQ(packet.streamFrames.size(), 2);
  EXPECT_EQ(packet.streamFrames[0].streamId, ids[1]);
  EXPECT_EQ(packet.streamFrames[1].streamId, ids[0]);
  EXPECT_EQ(questions, (CompetingUrgencyGate::Questions{0, 6}));
  // The urgency 6 round robin starts where it would have.
  EXPECT_EQ(next.streamFrames.front().streamId, ids[2]);
}

// A gated stream that runs out of data partway through a packet isn't asked
// again in it; the stream below it fills the rest.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    DrainedStreamIsNotAskedAgain) {
  auto gate = std::make_shared<CompetingUrgencyGate>(
      [](CompetingUrgencyGate::Urgency competing) { return competing == 6; });
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(6, /*incremental=*/true)},
      gate);
  queueData(*conn, ids[0], 300);
  queueData(*conn, ids[1], 100000);

  const auto packet = sendPacket(*conn);

  EXPECT_EQ(packet.bytesOf(ids[0]), 300);
  EXPECT_GT(packet.bytesOf(ids[1]), 0);
  EXPECT_EQ(gate->questions, CompetingUrgencyGate::Questions{6});
}

// G at urgency 0 goes first only ahead of urgency 6, and gated X at urgency 1
// ahead of anything, above ungated C at urgency 6. G is asked against X,
// which writes if G says no, so X goes first; with lost bytes, G sends only
// those, and its new data still waits behind X.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    GateIsAskedAgainstTheStreamThatWrites) {
  for (const bool lost : {false, true}) {
    SCOPED_TRACE(lost);
    auto gate = std::make_shared<CompetingUrgencyGate>(
        [](CompetingUrgencyGate::Urgency competing) { return competing == 6; });
    auto [conn, broker, ids] = gatedConn(
        {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
         HTTPPriorityQueue::Priority(1, /*incremental=*/false),
         HTTPPriorityQueue::Priority(6, /*incremental=*/false)},
        gate);
    broker->setStreamGate(ids[1], std::make_shared<FixedGate>(/*yes=*/true));
    BufPtr lossData;
    if (lost) {
      auto& stream = streamState(*conn, ids[0]);
      lossData = exactBuffer(100);
      stream.currentWriteOffset = 101;
      stream.lossBuffer.emplace_back(
          ChainedByteRangeHead(lossData), 0, /*eofIn=*/false);
    }
    for (auto id : ids) {
      queueData(*conn, id, 100000);
    }

    const auto packet = sendPacket(*conn);
    const auto questions = gate->questions;
    const auto next = sendPacket(*conn);

    ASSERT_FALSE(packet.streamFrames.empty());
    if (lost) {
      ASSERT_EQ(packet.streamFrames.size(), 2);
      EXPECT_EQ(packet.streamFrames[0].streamId, ids[0]);
      EXPECT_EQ(packet.streamFrames[0].offset, 0);
      EXPECT_EQ(packet.streamFrames[1].streamId, ids[1]);
    } else {
      EXPECT_EQ(packet.streamFrames.front().streamId, ids[1]);
    }
    EXPECT_EQ(packet.bytesOf(ids[0]), lost ? 100 : 0);
    // Asked once, against X: at its turn, or, with lost bytes, for its new
    // data after them.
    EXPECT_EQ(questions, CompetingUrgencyGate::Questions{1});
    ASSERT_FALSE(next.streamFrames.empty());
    EXPECT_EQ(next.streamFrames.front().streamId, ids[1]);
    EXPECT_EQ(next.bytesOf(ids[0]), 0);
  }
}

// When every gated stream says no, the room no other stream wants goes to the
// first one, after every lost byte: B's lost bytes at urgency 3 go before A's
// excess new data at urgency 1.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    LostBytesGoBeforeIdleRoomNewData) {
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(1, /*incremental=*/false),
       HTTPPriorityQueue::Priority(3, /*incremental=*/false)},
      std::make_shared<FixedGate>(/*yes=*/false));
  broker->setStreamGate(ids[1], std::make_shared<FixedGate>(/*yes=*/false));
  sendThenLose(*conn, ids[1], 300);
  queueData(*conn, ids[0], 100000);

  const auto packet = sendPacket(*conn);

  ASSERT_EQ(packet.streamFrames.size(), 2);
  EXPECT_EQ(packet.streamFrames[0].streamId, ids[1]);
  EXPECT_EQ(packet.streamFrames[0].offset, 0);
  EXPECT_EQ(packet.bytesOf(ids[1]), 300);
  EXPECT_EQ(packet.streamFrames[1].streamId, ids[0]);
}

// Without gates, lost bytes below the head's level still wait for their own
// turn: A's new data at urgency 1 fills the packet ahead of B's lost bytes at
// urgency 3.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    WithoutGatesLostBytesBelowTheHeadWait) {
  for (const auto queueType : {QueueType::HTTP, QueueType::BROKER}) {
    SCOPED_TRACE(static_cast<int>(queueType));
    auto [conn, broker, ids] = gatedConn(
        {HTTPPriorityQueue::Priority(1, /*incremental=*/false),
         HTTPPriorityQueue::Priority(3, /*incremental=*/false)},
        /*gate=*/nullptr,
        queueType);
    sendThenLose(*conn, ids[1], 300);
    queueData(*conn, ids[0], 100000);

    const auto packet = sendPacket(*conn);

    ASSERT_EQ(packet.streamFrames.size(), 1);
    EXPECT_EQ(packet.streamFrames[0].streamId, ids[0]);
    EXPECT_EQ(packet.bytesOf(ids[1]), 0);
  }
}

// G1 at urgency 0 goes first ahead of urgency 2 or lower, G2 at urgency 1
// only ahead of urgency 6, and G3 at urgency 2 ahead of urgency 6, above
// ungated C at urgency 6. If G1 said no, G2 would too, and G3 would write,
// so G1 is asked against G3 and goes first.
TEST_F(HTTPPriorityQueueWithBrokerSchedulingTest, GatesAreAskedFromTheBack) {
  auto g1 = std::make_shared<CompetingUrgencyGate>(
      [](CompetingUrgencyGate::Urgency competing) { return competing >= 2; });
  auto g2 = std::make_shared<CompetingUrgencyGate>(
      [](CompetingUrgencyGate::Urgency competing) { return competing == 6; });
  auto g3 = std::make_shared<CompetingUrgencyGate>(
      [](CompetingUrgencyGate::Urgency competing) { return competing == 6; });
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(1, /*incremental=*/false),
       HTTPPriorityQueue::Priority(2, /*incremental=*/false),
       HTTPPriorityQueue::Priority(6, /*incremental=*/false)},
      g1);
  broker->setStreamGate(ids[1], g2);
  broker->setStreamGate(ids[2], g3);
  for (auto id : ids) {
    queueData(*conn, id, 100000);
  }

  const auto packet = sendPacket(*conn);

  ASSERT_FALSE(packet.streamFrames.empty());
  EXPECT_EQ(packet.streamFrames.front().streamId, ids[0]);
  EXPECT_EQ(g3->questions, CompetingUrgencyGate::Questions{6});
  EXPECT_EQ(g2->questions, CompetingUrgencyGate::Questions{2});
  EXPECT_EQ(g1->questions, CompetingUrgencyGate::Questions{2});
}

// Under constant load from a stream below it, a gated stream that was passed
// over goes first at the first head read after its gate starts saying yes,
// whether the yes comes from its gate changing or from credit it gains with
// time alone.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    PassedOverStreamGoesFirstOnceItNeedsTo) {
  {
    SCOPED_TRACE("gate flips");
    auto gate = std::make_shared<ScriptedGate>(std::vector<bool>{false});
    auto [conn, broker, ids] = gatedConn(
        {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
         HTTPPriorityQueue::Priority(1, /*incremental=*/false)},
        gate);
    queueData(*conn, ids[0], 100000);
    queueData(*conn, ids[1], 100000);
    for (int p = 0; p < 5; ++p) {
      ASSERT_EQ(sendPacket(*conn).bytesOf(ids[0]), 0);
    }

    gate->answer(/*yes=*/true);
    const auto packet = sendPacket(*conn);

    ASSERT_FALSE(packet.streamFrames.empty());
    EXPECT_EQ(packet.streamFrames.front().streamId, ids[0]);
    EXPECT_EQ(packet.bytesOf(ids[1]), 0);
  }
  {
    SCOPED_TRACE("credit grows with time");
    auto credit = std::make_shared<RateCredit>(0, 0);
    credit->credit = 0;
    auto [conn, broker, ids] = gatedConn(
        {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
         HTTPPriorityQueue::Priority(1, /*incremental=*/false)},
        std::make_shared<RateGate>(credit));
    queueData(*conn, ids[0], 100000);
    queueData(*conn, ids[1], 100000);
    for (int p = 0; p < 5; ++p) {
      ASSERT_EQ(sendPacket(*conn).bytesOf(ids[0]), 0);
    }

    // Nothing is sent or queued between the packets: only time passes.
    credit->credit = 1400;
    const auto packet = sendPacket(*conn);

    ASSERT_FALSE(packet.streamFrames.empty());
    EXPECT_EQ(packet.streamFrames.front().streamId, ids[0]);
  }
}

// Wraps a queue and keeps the first head it reads until the queue changes, as
// a queue that decided once and kept the decision would.
class FirstHeadKeepingQueue : public PriorityQueue {
 public:
  explicit FirstHeadKeepingQueue(std::unique_ptr<PriorityQueue> inner)
      : inner_(std::move(inner)) {}

  [[nodiscard]] bool contains(Identifier id) const noexcept override {
    return inner_->contains(id);
  }

  [[nodiscard]] bool empty() const noexcept override {
    return inner_->empty();
  }

  [[nodiscard]] PriorityLogFields toLogFields(
      const Priority& priority) const override {
    return inner_->toLogFields(priority);
  }

  [[nodiscard]] bool equalPriority(const Priority& p1, const Priority& p2)
      const override {
    return inner_->equalPriority(p1, p2);
  }

  [[nodiscard]] ServiceOrder compareServiceOrder(
      const Priority& p1,
      const Priority& p2) const override {
    return inner_->compareServiceOrder(p1, p2);
  }

  void insertOrUpdate(Identifier id, Priority priority) override {
    kept_->reset();
    inner_->insertOrUpdate(id, priority);
  }

  void updateIfExist(Identifier id, Priority priority) override {
    kept_->reset();
    inner_->updateIfExist(id, priority);
  }

  void erase(Identifier id) override {
    kept_->reset();
    inner_->erase(id);
  }

  void clear() override {
    kept_->reset();
    inner_->clear();
  }

  Identifier getNextScheduledID(quic::Optional<uint64_t> consumed) override {
    kept_->reset();
    return inner_->getNextScheduledID(consumed);
  }

  [[nodiscard]] Identifier peekNextScheduledID() const override {
    if (!*kept_) {
      *kept_ = inner_->peekNextScheduledID();
    }
    return **kept_;
  }

  [[nodiscard]] Priority headPriority() const override {
    return inner_->headPriority();
  }

  void consume(quic::Optional<uint64_t> consumed) override {
    kept_->reset();
    inner_->consume(consumed);
  }

  void consume(Identifier id, quic::Optional<uint64_t> consumed) override {
    kept_->reset();
    inner_->consume(id, consumed);
  }

  Transaction beginTransaction() override {
    inner_->beginTransaction();
    return makeTransaction();
  }

  void commitTransaction(Transaction&&) override {
    inner_->commitTransaction(makeTransaction());
  }

  void rollbackTransaction(Transaction&&) override {
    inner_->rollbackTransaction(makeTransaction());
  }

  void onStreamRemoved(Identifier id) override {
    inner_->onStreamRemoved(id);
  }

 private:
  std::unique_ptr<PriorityQueue> inner_;
  std::shared_ptr<std::optional<Identifier>> kept_{
      std::make_shared<std::optional<Identifier>>()};
};

// Brandon's case: u0 is gated and refused, so u5 is the head. A write cycle
// reads the head and then can't send anything, so u5 writes nothing. Time
// passes, u0's gate now says yes, and nothing else touches the queue. The
// next cycle's first head read gives u0 at once.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    RefusedStreamGoesFirstAfterAnIdleCycle) {
  for (const bool keepFirstHead : {false, true}) {
    SCOPED_TRACE(keepFirstHead);
    auto credit = std::make_shared<RateCredit>(0, 0);
    credit->credit = 0;
    auto [conn, unused, ids] = gatedConn(
        {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
         HTTPPriorityQueue::Priority(5, /*incremental=*/false)},
        nullptr,
        QueueType::HTTP);
    auto broker = std::make_unique<HTTPPriorityQueueWithBroker>();
    auto gate = std::make_shared<RateGate>(credit);
    gate->readFrom(*conn);
    broker->setStreamGate(ids[0], std::move(gate));
    std::unique_ptr<PriorityQueue> queue = std::move(broker);
    if (keepFirstHead) {
      queue = std::make_unique<FirstHeadKeepingQueue>(std::move(queue));
    }
    ASSERT_FALSE(
        conn->streamManager->setPriorityQueue(std::move(queue)).hasError());
    queueData(*conn, ids[0], 100000);
    queueData(*conn, ids[1], 100000);
    // The cycle that can't send: the head is read, and nothing is written.
    ASSERT_EQ(
        conn->streamManager->writeQueue().peekNextScheduledID(),
        PriorityQueue::Identifier::fromStreamID(ids[1]));

    credit->credit = 1400;
    const auto packet = sendPacket(*conn);

    ASSERT_FALSE(packet.streamFrames.empty());
    // A queue that kept its first decision would still give u5 the packet.
    EXPECT_EQ(
        packet.streamFrames.front().streamId, keepFirstHead ? ids[1] : ids[0]);
  }
}

// The same, with u5 two incremental streams, the first of which wrote part of
// its data in the previous cycle. u0 goes first at the next cycle, and the
// u5 round robin carries on where it was.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    RefusedStreamGoesFirstAfterAPartialCycle) {
  auto credit = std::make_shared<RateCredit>(0, 0);
  credit->credit = 0;
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(5, /*incremental=*/true),
       HTTPPriorityQueue::Priority(5, /*incremental=*/true)},
      std::make_shared<RateGate>(credit));
  for (auto id : ids) {
    queueData(*conn, id, 100000);
  }
  const auto first = sendPacket(*conn);
  ASSERT_EQ(first.streamFrames.front().streamId, ids[1]);

  credit->credit = 1400;
  const auto released = sendPacket(*conn);
  credit->credit = -1000000;
  const auto after = sendPacket(*conn);

  EXPECT_EQ(released.streamFrames.front().streamId, ids[0]);
  EXPECT_EQ(released.bytesOf(ids[1]) + released.bytesOf(ids[2]), 0);
  EXPECT_EQ(after.streamFrames.front().streamId, ids[2]);
}

// With no spare room, a backlogged stream below the gated one, every byte the
// gated stream sends comes under a yes, which needs a positive credit, so its
// credit never goes a packet below zero.
TEST_F(HTTPPriorityQueueWithBrokerSchedulingTest, NoSpareRoomBoundsTheDebt) {
  for (const double fraction : {0.05, 0.25, 0.5}) {
    SCOPED_TRACE(fraction);
    auto credit = std::make_shared<RateCredit>(fraction * 1400 * 1000, 0);
    auto [conn, broker, ids] = gatedConn(
        {HTTPPriorityQueue::Priority(1, /*incremental=*/false),
         HTTPPriorityQueue::Priority(2, /*incremental=*/false)},
        std::make_shared<RateGate>(credit));
    queueData(*conn, ids[0], 10000000);
    queueData(*conn, ids[1], 10000000);
    uint64_t gatedBytes = 0;

    for (size_t p = 0; p < 400; ++p) {
      credit->advance(0.001);
      gatedBytes += sendPacket(*conn).bytesOf(ids[0]);
    }

    // Measured lowest: -1,324.
    EXPECT_GT(credit->lowest, -1400.0);
    EXPECT_EQ(credit->bytesAfterNo, 0);
    // About the rate: 400 packets of credit and the starting 1,400 B, give or
    // take a packet.
    EXPECT_NEAR(
        static_cast<double>(gatedBytes),
        fraction * 1400 * 400 + 1400 + 0.010 * fraction * 1400 * 1000,
        1400);
  }
}

// G, gated at urgency 0, says no and has 100 lost bytes and a backlog; C,
// ungated at urgency 3, has a backlog. G's lost bytes go out first, ahead of
// C's new data, and G's new data waits.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    GatedStreamSendsLostBytesAheadOfALowerHead) {
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(3, /*incremental=*/false)},
      std::make_shared<FixedGate>(/*yes=*/true));
  const auto g = ids[0];
  const auto c = ids[1];
  sendThenLose(*conn, g, 100);
  broker->setStreamGate(g, std::make_shared<FixedGate>(/*yes=*/false));
  queueData(*conn, g, 5000);
  queueData(*conn, c, 5000);

  const auto packet = sendPacket(*conn);

  const auto frames = framesOf(packet);
  ASSERT_EQ(frames.size(), 2);
  EXPECT_EQ(frames[0], std::make_tuple(g, uint64_t{0}, uint64_t{100}));
  EXPECT_EQ(std::get<0>(frames[1]), c);
  EXPECT_EQ(packet.unusedSpace, 0);
}

// G is gated and says no, with 100 lost bytes and a backlog; U is ungated at
// the same urgency with 300 bytes. G's lost bytes go first, U writes, and G's
// new data takes the rest of the packet, which no other stream wants.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    GatedStreamSendsLostBytesThenTakesRoomLeft) {
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(1, /*incremental=*/false),
       HTTPPriorityQueue::Priority(1, /*incremental=*/false)},
      std::make_shared<FixedGate>(/*yes=*/true));
  const auto g = ids[0];
  const auto u = ids[1];
  sendThenLose(*conn, g, 100);
  broker->setStreamGate(g, std::make_shared<FixedGate>(/*yes=*/false));
  queueData(*conn, g, 5000);
  queueData(*conn, u, 300);

  const auto packet = sendPacket(*conn);

  const auto frames = framesOf(packet);
  ASSERT_EQ(frames.size(), 3);
  EXPECT_EQ(frames[0], std::make_tuple(g, uint64_t{0}, uint64_t{100}));
  EXPECT_EQ(frames[1], std::make_tuple(u, uint64_t{0}, uint64_t{300}));
  EXPECT_EQ(std::get<0>(frames[2]), g);
  EXPECT_EQ(std::get<1>(frames[2]), 100);
  EXPECT_EQ(packet.unusedSpace, 0);
}

// G at urgency 0 says no, then yes; S at urgency 2 is gated, says no, and has
// 100 lost bytes; a datagram flow is at urgency 3. The datagram is the head
// when the scheduler reads it, and G's gate says yes on its next question, but
// the datagram stays at its own urgency: S's lost bytes go before it.
TEST_F(
    HTTPPriorityQueueWithBrokerSchedulingTest,
    DatagramHeadKeepsItsLevelWhenAGateChangesItsAnswer) {
  auto [conn, broker, ids] = gatedConn(
      {HTTPPriorityQueue::Priority(0, /*incremental=*/false),
       HTTPPriorityQueue::Priority(2, /*incremental=*/false)},
      std::make_shared<FixedGate>(/*yes=*/true));
  const auto g = ids[0];
  const auto s = ids[1];
  sendThenLose(*conn, s, 100);
  broker->setStreamGate(
      g, std::make_shared<ScriptedGate>(std::vector<bool>{false, true}));
  broker->setStreamGate(s, std::make_shared<FixedGate>(/*yes=*/false));
  queueData(*conn, g, 5000);
  conn->transportSettings.datagramConfig.enabled = true;
  conn->transportSettings.datagramConfig.scheduleDatagramsWithStreams = true;
  conn->datagramState.maxWriteFrameSize = 1200;
  conn->datagramState.maxWriteBufferSize = 100;
  queueDatagram(*conn, 100, 200, 3);

  const auto packet = sendPacket(*conn);

  EXPECT_EQ(
      framesOf(packet),
      (std::vector<std::tuple<StreamId, uint64_t, uint64_t>>{{s, 0, 100}}));
  EXPECT_EQ(packet.datagramFrames, 1);
}

// Brandon's three sequences, one packet per write: G gated and UG ungated at
// the same urgency, incremental and backlogged. A gated stream whose gate
// said no at its turn goes first at the start of every later round until it
// writes, and once it writes the rotation carries on with UG.
TEST_F(HTTPPriorityQueueWithBrokerSchedulingTest, PassedOverStreamOwesItsTurn) {
  // The gate's answer for the packet, and whether G writes it.
  struct Step {
    bool yes;
    bool gWrites;
  };

  const std::vector<std::pair<std::string, std::vector<Step>>> sequences{
      {"G-w, UG-w, G-nW, UG-w; next round G",
       {{true, true}, {true, false}, {false, false}, {true, true}}},
      {"G-w, UG-w, G-nW, UG-w, G-w; next round UG",
       {{true, true},
        {true, false},
        {false, false},
        {true, true},
        {true, false}}},
      {"G-w, UG-w, G-nW, UG-w; G-uw, UG-w; next round G-w",
       {{true, true},
        {true, false},
        {false, false},
        {false, false},
        {true, true}}},
  };
  for (const auto& [name, steps] : sequences) {
    SCOPED_TRACE(name);
    auto gate = std::make_shared<ScriptedGate>(std::vector<bool>{true});
    auto [conn, broker, ids] = gatedConn(
        {HTTPPriorityQueue::Priority(1, /*incremental=*/true),
         HTTPPriorityQueue::Priority(1, /*incremental=*/true)},
        gate);
    for (auto id : ids) {
      queueData(*conn, id, 10000000);
    }
    for (size_t i = 0; i < steps.size(); ++i) {
      // One packet per answer, so every question in it gets the same one.
      gate->answer(steps[i].yes);
      const auto packet = sendPacket(*conn);
      ASSERT_EQ(packet.streamFrames.size(), 1) << "packet " << i;
      EXPECT_EQ(
          packet.streamFrames.front().streamId, ids[steps[i].gWrites ? 0 : 1])
          << "packet " << i;
    }
  }
}

enum class GatePattern : uint8_t {
  RANDOM,
  ALWAYS_NO,
  ALWAYS_YES,
  ALTERNATING,
  NO_AT_THE_HEAD,
  YES_AT_THE_HEAD,
};

// Answers by a pattern that ignores the stream's rate, including answers that
// change from one call to the next with the same inputs.
class PatternGate : public StreamGate {
 public:
  PatternGate(
      GatePattern pattern,
      uint32_t seed,
      const HTTPPriorityQueue& order,
      StreamId id)
      : pattern_(pattern), random_(seed), order_(order), id_(id) {}

  bool needsPriority(const WriteOpportunity&) noexcept override {
    ++asked_;
    // The base queue's own head, read without the broker's override.
    const bool atHead = !order_.empty() &&
        order_.HTTPPriorityQueue::peekNextScheduledID() ==
            PriorityQueue::Identifier::fromStreamID(id_);
    switch (pattern_) {
      case GatePattern::RANDOM:
        return (random_() & 1) != 0;
      case GatePattern::ALWAYS_NO:
        return false;
      case GatePattern::ALWAYS_YES:
        return true;
      case GatePattern::ALTERNATING:
        return asked_ % 2 == 0;
      case GatePattern::NO_AT_THE_HEAD:
        return !atHead;
      case GatePattern::YES_AT_THE_HEAD:
        return atHead;
    }
    return false;
  }

 private:
  GatePattern pattern_;
  std::mt19937 random_;
  const HTTPPriorityQueue& order_;
  StreamId id_;
  uint64_t asked_{0};
};

// Seeded random connections, with gates answering by every pattern, through
// the real scheduler: the write loop never stalls, no packet leaves room a
// stream with data could use, the ungated streams are done no later than with
// no gates, and every stream is eventually done.
TEST_F(HTTPPriorityQueueWithBrokerSchedulingTest, AnyGateKeepsTheQueueSound) {
  constexpr std::array<GatePattern, 6> kPatterns{
      GatePattern::RANDOM,
      GatePattern::ALWAYS_NO,
      GatePattern::ALWAYS_YES,
      GatePattern::ALTERNATING,
      GatePattern::NO_AT_THE_HEAD,
      GatePattern::YES_AT_THE_HEAD};
  std::vector<std::string> failures;
  size_t runs = 0;
  for (uint32_t seed = 0; seed < 200; ++seed) {
    std::mt19937 random(seed);
    const auto pick = [&](uint32_t n) { return random() % n; };
    const size_t streamCount = 2 + pick(4);
    std::vector<HTTPPriorityQueue::Priority> priorities;
    std::vector<uint64_t> sizes;
    for (size_t i = 0; i < streamCount; ++i) {
      priorities.emplace_back(static_cast<uint8_t>(pick(4)), pick(2) == 0);
      sizes.push_back(1 + pick(6000));
    }
    std::set<size_t> gated{pick(static_cast<uint32_t>(streamCount))};
    if (pick(2) == 0) {
      gated.insert(pick(static_cast<uint32_t>(streamCount)));
    }
    for (const auto pattern : kPatterns) {
      ++runs;
      // The ungated streams' bytes after each packet.
      const auto drain = [&](bool withGates) {
        auto [conn, unused, ids] =
            gatedConn(priorities, nullptr, QueueType::HTTP);
        auto broker = std::make_unique<HTTPPriorityQueueWithBroker>();
        const HTTPPriorityQueue& order = *broker;
        if (withGates) {
          for (auto g : gated) {
            broker->setStreamGate(
                ids[g],
                std::make_shared<PatternGate>(pattern, seed, order, ids[g]));
          }
        }
        MVCHECK(!conn->streamManager->setPriorityQueue(std::move(broker))
                     .hasError());
        for (size_t i = 0; i < ids.size(); ++i) {
          queueData(*conn, ids[i], sizes[i]);
        }
        std::vector<uint64_t> ungatedBytes;
        uint64_t total = 0;
        for (size_t p = 0; p < 1000 && conn->streamManager->hasWritable();
             ++p) {
          const auto packet = sendPacket(*conn);
          const bool dataLeft = std::ranges::any_of(ids, [&](StreamId id) {
            return streamState(*conn, id).pendingWriteBytes() > 0;
          });
          if (packet.streamFrames.empty()) {
            failures.push_back(
                fmt::format("seed {}: an empty packet with data queued", seed));
            break;
          }
          if (dataLeft && packet.unusedSpace > 20) {
            failures.push_back(
                fmt::format(
                    "seed {}: {} bytes unused with data queued",
                    seed,
                    packet.unusedSpace));
          }
          for (size_t i = 0; i < ids.size(); ++i) {
            if (!gated.contains(i)) {
              total += packet.bytesOf(ids[i]);
            }
          }
          ungatedBytes.push_back(total);
        }
        if (conn->streamManager->hasWritable()) {
          failures.push_back(fmt::format("seed {}: not done in 1000", seed));
        }
        return ungatedBytes;
      };
      const auto withGates = drain(/*withGates=*/true);
      const auto withoutGates = drain(/*withGates=*/false);
      // The phase-shift bound: a gated stream that says yes at its
      // round-robin turn takes it when it comes, which can move its peers'
      // turns by a packet. The grid asserts each packet with no allowance.
      const uint64_t phaseShiftBound = kGatedConnRoom * gated.size();
      for (size_t p = 0; p < withoutGates.size(); ++p) {
        const auto with =
            p < withGates.size() ? withGates[p] : withGates.back();
        if (with + phaseShiftBound < withoutGates[p]) {
          failures.push_back(
              fmt::format(
                  "seed {}, pattern {}: ungated streams had {} bytes after "
                  "packet {} with gates and {} without",
                  seed,
                  static_cast<int>(pattern),
                  with,
                  p,
                  withoutGates[p]));
          break;
        }
      }
    }
  }
  EXPECT_EQ(runs, 1200);
  EXPECT_TRUE(failures.empty()) << failureSummary(failures);
}

} // namespace

} // namespace quic::test
