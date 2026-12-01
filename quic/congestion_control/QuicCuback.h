/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <quic/congestion_control/CongestionController.h>
#include <quic/state/StateData.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <string_view>

namespace quic {

// The congestion avoidance parameters that stay fixed until the next
// congestion event. Windows are in bytes and the bandwidth in bytes per second.
// abe is set when the epoch began with the ABE reduction (RFC 8511).
struct CubackEpoch {
  double wMax{0};
  double cwndPrior{0};
  double cwndEpoch{0};
  double bandwidth{0};
  bool abe{false};
};

// Bytes that have to be acknowledged, counted from the start of the epoch, for
// the window to reach w.
[[nodiscard]] double
cubackAckedBytes(const CubackEpoch& epoch, double w, double smss);

// Bytes that have to be acknowledged for the window to grow from w by one SMSS.
[[nodiscard]] double
cubackIncreaseBytes(const CubackEpoch& epoch, double w, double smss);

// ABBA (draft-kazuho-ccwg-abba) predicts rtt = slope * cwnd + intercept from
// two points of a congestion epoch. Windows are in bytes and RTTs in
// microseconds.
struct AbbaPoint {
  double cwnd{0};
  double rtt{0};
};

struct AbbaLine {
  double slope{0};
  double intercept{0};
};

// The line through the cwnd and RTT at a congestion event and the low point of
// the epoch that follows.
[[nodiscard]] AbbaLine abbaFit(const AbbaPoint& high, const AbbaPoint& low);

// The bytes that ABBA adds to cwnd when ackedBytes are acknowledged at the
// given cwnd and latest RTT.
[[nodiscard]] double abbaIncrease(
    const AbbaLine& line,
    const AbbaPoint& latest,
    double ackedBytes,
    const CubackEpoch& epoch);

// Cuback, as specified in draft-kazuho-ccwg-cuback-01: CUBIC (RFC 9438) whose
// congestion avoidance is driven by acknowledged bytes. Slow start is HyStart++
// (RFC 9406). On an L4S path, its response to CE marks follows Prague
// (draft-briscoe-iccrg-prague-congestion-control-04). On other paths, a CE mark
// outside slow start reduces cwnd by the ABE factor (RFC 8511). Unless
// ccaConfig.enableAbba is off, cwnd also grows faster in congestion avoidance
// when the RTT shows bandwidth that cwnd does not use (draft-kazuho-ccwg-abba).
class Cuback : public CongestionController {
 public:
  enum class State : uint8_t {
    SlowStart = 0,
    ConservativeSlowStart = 1,
    Recovery = 2,
    CongestionAvoidance = 3,
  };

  explicit Cuback(QuicConnectionStateBase& conn);

  void onRemoveBytesFromInflight(uint64_t bytesToRemove) override;

  void onPacketSent(const OutstandingPacketWrapper& packet) override;

  void onPacketAckOrLoss(
      const AckEvent* FOLLY_NULLABLE ackEvent,
      const LossEvent* FOLLY_NULLABLE lossEvent) override;

  [[nodiscard]] uint64_t getWritableBytes() const noexcept override;

  [[nodiscard]] uint64_t getCongestionWindow() const noexcept override;

  [[nodiscard]] CongestionControlType type() const noexcept override;

  [[nodiscard]] bool isAppLimited() const noexcept override;

  void setAppLimited() noexcept override;

  void setAppIdle(bool, TimePoint) noexcept override {}

  void getStats(CongestionControllerStats& stats) const override;

  [[nodiscard]] State getState() const noexcept;

 private:
  // The high point is the cwnd and RTT at a congestion event; after a loss, its
  // RTT falls to the lowest RTT of the recovery. The low point is the cwnd at
  // the end of the recovery and the lowest RTT since. originRttFloor is the
  // RTT floor when the line moved to the origin.
  struct Abba {
    AbbaPoint high;
    bool lossEvent{false};
    Optional<AbbaPoint> low;
    AbbaLine line;
    bool throughOrigin{false};
    double originRttFloor{0};
  };

  // The lowest RTT over the last min RTT, kept in four slots so that the
  // window advances without dropping every recent sample at once.
  class RttFloor {
   public:
    void onSample(
        std::chrono::microseconds rtt,
        TimePoint now,
        std::chrono::microseconds minRtt);
    [[nodiscard]] Optional<std::chrono::microseconds> get() const;

   private:
    std::array<std::chrono::microseconds, 4> slots_{};
    Optional<TimePoint> newestSlotEnd_;
  };

  // The state before the latest loss-triggered congestion event, kept until
  // its losses turn out spurious or real.
  struct UndoState {
    uint64_t cwndBytes;
    uint64_t ssthreshBytes;
    CubackEpoch epoch;
    uint64_t pendingBytes;
    State state;
    PacketNum recoveryEndPacketNum;
    bool l4sEpoch;
    Optional<Abba> abba;
    // Packets of the event that are declared lost and not acknowledged.
    uint64_t lostPackets;
  };

  void onSpuriousLosses(const AckEvent& ack);
  void onEcnCounts(const AckEvent& ack);
  void onL4sCe(const AckEvent& ack);
  void endL4sEpoch();
  void onLoss(const LossEvent& loss);
  void onAck(const AckEvent& ack);
  void finishL4sSlowStartExit();
  void restartL4sWeight(const AckEvent& ack);
  void onCongestionEvent(std::string_view trigger, bool ce);
  void onPersistentCongestion();

  void onSlowStartAck(const AckEvent& ack, uint64_t ackedBytes, bool grow);
  void onHystartRoundEnd();
  void startHystartRound();
  void growInCongestionAvoidance(uint64_t ackedBytes);
  void enterCongestionAvoidance(std::string_view trigger);

  void startAbba(bool ce);
  void lowerAbbaHighRtt();
  void startAbbaLowPoint();
  void updateAbba();
  void accelerate(uint64_t cwndBytes, uint64_t ackedBytes);
  [[nodiscard]] std::chrono::microseconds latestRtt() const;

  [[nodiscard]] Optional<UndoState> undoState(const LossEvent& loss) const;
  [[nodiscard]] bool isCwndLimited(const AckEvent& ack) const;
  [[nodiscard]] uint64_t ackedBytesAfterRecovery(const AckEvent& ack) const;
  [[nodiscard]] uint64_t unmarkedBytes(uint64_t ackedBytes) const;
  [[nodiscard]] bool isL4s() const;
  [[nodiscard]] uint64_t increaseBytes();
  [[nodiscard]] double bandwidth(uint64_t window) const;
  [[nodiscard]] PacketNum nextPacketNum() const;

  void setCwnd(uint64_t cwndBytes);
  void setPacingRate();
  void setState(State state, std::string_view trigger);

  QuicConnectionStateBase& conn_;
  State state_{State::SlowStart};
  uint64_t cwndBytes_;
  uint64_t ssthreshBytes_{std::numeric_limits<uint64_t>::max()};

  CubackEpoch epoch_;
  uint64_t pendingBytes_{0};
  // The bytes that the next increase consumes, until cwnd changes.
  Optional<uint64_t> increaseBytes_;

  // Losses of packets below this number and ACKs of them belong to the latest
  // congestion event.
  PacketNum recoveryEndPacketNum_{0};
  // ACKs of packets below this number count as cwnd limited. It is the max
  // value while the sender is cwnd limited.
  PacketNum cwndLimitedEndPacketNum_{0};
  bool appLimited_{false};
  uint64_t ecnCeCount_{0};
  uint64_t ecnEct1Count_{0};
  // The marks that the latest ACK added to the echoed counts.
  uint64_t newCeMarks_{0};
  uint64_t newEct1Marks_{0};
  // Set by a reduction on L4S marks and cleared by a loss. While set, cwnd
  // grows by Prague's additive increase.
  bool l4sEpoch_{false};
  // L4S marks before this time do not reduce cwnd.
  TimePoint ignoreCeUntil_;
  // Set when slow start ends. The first ACK in congestion avoidance then
  // restarts the tracker's weight, so that the marks of slow start's overshoot
  // do not count toward it.
  bool l4sRestartPending_{false};
  // The window at the L4S mark that ended slow start, until the recovery ends.
  Optional<uint64_t> l4sExitCwndBytes_;
  Optional<UndoState> undo_;
  Optional<Abba> abba_;
  RttFloor rttFloor_;

  PacketNum hystartRoundEndPacketNum_{0};
  std::chrono::microseconds lastRoundMinRtt_{std::chrono::microseconds::max()};
  std::chrono::microseconds currentRoundMinRtt_{
      std::chrono::microseconds::max()};
  std::chrono::microseconds cssBaselineMinRtt_{
      std::chrono::microseconds::max()};
  uint64_t rttSampleCount_{0};
  uint64_t cssRounds_{0};
};

std::string_view cubackStateToString(Cuback::State state);

} // namespace quic
