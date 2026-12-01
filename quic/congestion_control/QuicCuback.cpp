/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/congestion_control/QuicCuback.h>

#include <folly/lang/Assume.h>
#include <quic/congestion_control/CongestionControlFunctions.h>
#include <quic/congestion_control/EcnL4sTracker.h>
#include <quic/logging/QLoggerConstants.h>
#include <quic/logging/QLoggerMacros.h>

#include <algorithm>
#include <cmath>

namespace quic {

namespace {

constexpr double kBetaCubic = 0.7;
constexpr double kAlphaCubic = 3 * (1 - kBetaCubic) / (1 + kBetaCubic);
// ABE reduces CUBIC by 0.85 and Reno by 0.8 on a CE mark. The Reno-friendly
// curve of an ABE epoch matches Reno with ABE.
constexpr double kBetaAbe = 0.85;
constexpr double kBetaRenoAbe = 0.8;
constexpr double kAlphaAbe =
    (1 + kBetaRenoAbe) * (1 - kBetaAbe) / ((1 - kBetaRenoAbe) * (1 + kBetaAbe));
// In segments per second cubed.
constexpr double kCubicC = 0.4;

constexpr std::chrono::microseconds kMinRttThresh = 4ms;
constexpr std::chrono::microseconds kMaxRttThresh = 16ms;
// RFC 9406 recommends 8. With 16, slow start ends with a shorter queue.
constexpr int64_t kMinRttDivisor = 16;
constexpr uint64_t kRttSamplesPerRound = 8;
constexpr uint64_t kCssGrowthDivisor = 4;
constexpr uint64_t kCssRounds = 5;
// Pacing at twice cwnd over srtt keeps the pacing rate after a reduction above
// the send rate before it.
constexpr uint64_t kPacingGain = 2;
// Prague paces at cwnd over srtt outside slow start.
constexpr double kL4sPacingGain = 1;
// The window at the end of the L4S slow-start exit, as a fraction of the
// window at the mark.
constexpr double kBetaL4sExit = 0.85;
// ABBA leaves its line flat until the two points differ by this much RTT, and
// keeps this share of the fitted slope.
constexpr std::chrono::microseconds kAbbaRttSpanThresh = 5ms;
constexpr double kAbbaMaxSlopeRatio = 2.0 / 3;

constexpr auto kEcnTrigger = "ecn";
constexpr auto kL4sTrigger = "l4s";
constexpr auto kL4sEndTrigger = "l4s end";
constexpr auto kDelayIncreaseTrigger = "delay increase";
constexpr auto kDelayDecreaseTrigger = "delay decrease";
constexpr auto kCssRoundsTrigger = "css rounds";
constexpr auto kSsthreshTrigger = "ssthresh";
constexpr auto kRecoveryEndTrigger = "recovery end";
constexpr auto kSpuriousLossTrigger = "spurious loss";

// The Reno-friendly curve uses alpha below cwnd_prior and 1 above it.
double renoAckedBytes(const CubackEpoch& epoch, double w, double smss) {
  const double alpha = epoch.abe ? kAlphaAbe : kAlphaCubic;
  const double knee = std::max(epoch.cwndPrior, epoch.cwndEpoch);
  const double belowKnee = std::min(w, knee);
  double bytes = (belowKnee - epoch.cwndEpoch) *
      (belowKnee + epoch.cwndEpoch - smss) / (2 * alpha * smss);
  if (w > knee) {
    bytes += (w - knee) * (w + knee - smss) / (2 * smss);
  }
  return bytes;
}

double cubicAckedBytes(const CubackEpoch& epoch, double w, double smss) {
  const double k = std::cbrt((epoch.wMax - epoch.cwndEpoch) / (kCubicC * smss));
  return epoch.bandwidth * (k + std::cbrt((w - epoch.wMax) / (kCubicC * smss)));
}

bool isSlowStart(Cuback::State state) {
  return state == Cuback::State::SlowStart ||
      state == Cuback::State::ConservativeSlowStart;
}

} // namespace

double cubackAckedBytes(const CubackEpoch& epoch, double w, double smss) {
  return std::min(
      cubicAckedBytes(epoch, w, smss), renoAckedBytes(epoch, w, smss));
}

double cubackIncreaseBytes(const CubackEpoch& epoch, double w, double smss) {
  return std::max(
      2 * smss,
      cubackAckedBytes(epoch, w + smss, smss) -
          cubackAckedBytes(epoch, w, smss));
}

AbbaLine abbaFit(const AbbaPoint& high, const AbbaPoint& low) {
  if (high.rtt - low.rtt < static_cast<double>(kAbbaRttSpanThresh.count())) {
    return {.slope = 0, .intercept = low.rtt};
  }
  // The slope stops at the line through the origin, on which cwnd is the
  // bandwidth times the RTT.
  const double originSlope = low.rtt / low.cwnd;
  const double span = high.cwnd - low.cwnd;
  const double slope = kAbbaMaxSlopeRatio *
      (span > 0 ? std::min((high.rtt - low.rtt) / span, originSlope)
                : originSlope);
  return {.slope = slope, .intercept = low.rtt - slope * low.cwnd};
}

double abbaIncrease(
    const AbbaLine& line,
    const AbbaPoint& latest,
    double ackedBytes,
    const CubackEpoch& epoch) {
  if (line.slope <= 0 || latest.rtt <= 0 ||
      latest.rtt >= line.slope * latest.cwnd + line.intercept) {
    return 0;
  }
  // Each round trip takes 1 / (1 + 2/3) of the room that the RTT shows. With
  // feedback a round trip late, the run stays within the margin that the
  // flattened slope leaves.
  const double windowAtRtt = (latest.rtt - line.intercept) / line.slope;
  double gain = (1 - windowAtRtt / latest.cwnd) / (1 + kAbbaMaxSlopeRatio);
  const double beta = epoch.abe ? kBetaAbe : kBetaCubic;
  if (latest.cwnd < epoch.cwndPrior / beta) {
    // A round trip grows cwnd by at most beta^(-2/3) here, so the reduction
    // that follows leaves cwnd below the window that met congestion.
    gain = std::min(gain, std::pow(beta, -2.0 / 3) - 1);
  }
  return std::min(ackedBytes * gain, ackedBytes / 2);
}

Cuback::Cuback(QuicConnectionStateBase& conn)
    : conn_(conn),
      cwndBytes_(boundedCwnd(
          conn.transportSettings.initCwndInMss * conn.udpSendPacketLen,
          conn.udpSendPacketLen,
          conn.transportSettings.maxCwndInMss,
          conn.transportSettings.minCwndInMss)),
      ecnCeCount_(conn.ackStates.appDataAckState.ecnCECountEchoed),
      ecnEct1Count_(conn.ackStates.appDataAckState.ecnECT1CountEchoed),
      hystartRoundEndPacketNum_(conn.ackStates.appDataAckState.nextPacketNum) {
  if (conn_.pacer) {
    conn_.pacer->setRttFactor(1, 1);
  }
}

void Cuback::onRemoveBytesFromInflight(uint64_t /* bytesToRemove */) {}

void Cuback::onPacketSent(const OutstandingPacketWrapper& /* packet */) {
  if (conn_.lossState.inflightBytes < cwndBytes_) {
    return;
  }
  cwndLimitedEndPacketNum_ = std::numeric_limits<PacketNum>::max();
  if (appLimited_) {
    appLimited_ = false;
    QLOG(conn_, addAppUnlimitedUpdate);
  }
}

void Cuback::onPacketAckOrLoss(
    const AckEvent* FOLLY_NULLABLE ackEvent,
    const LossEvent* FOLLY_NULLABLE lossEvent) {
  // Recovery and the cwnd limited state are tracked by packet number, which
  // orders packets only within a space, so only AppData drives Cuback.
  const AckEvent* ack = ackEvent && !ackEvent->implicit &&
          ackEvent->packetNumberSpace == PacketNumberSpace::AppData
      ? ackEvent
      : nullptr;
  const LossEvent* loss =
      lossEvent && lossEvent->packetNumberSpace == PacketNumberSpace::AppData
      ? lossEvent
      : nullptr;
  if (!ack && !loss) {
    return;
  }

  if (ack) {
    if (ack->rttSample && conn_.transportSettings.ccaConfig.enableAbba) {
      rttFloor_.onSample(latestRtt(), ack->ackTime, conn_.lossState.mrtt);
    }
    if (l4sEpoch_ && !isL4s()) {
      endL4sEpoch();
    }
    onSpuriousLosses(*ack);
    onEcnCounts(*ack);
  }
  if (loss) {
    onLoss(*loss);
  }
  if (ack && ack->largestNewlyAckedPacket) {
    onAck(*ack);
  }

  setPacingRate();
  QLOG(
      conn_,
      addMetricUpdate,
      conn_.lossState.lrtt,
      conn_.lossState.mrtt,
      conn_.lossState.srtt,
      conn_.lossState.maybeLrttAckDelay.value_or(0us),
      conn_.lossState.rttvar,
      cwndBytes_,
      conn_.lossState.inflightBytes,
      ssthreshBytes_ == std::numeric_limits<uint64_t>::max()
          ? std::nullopt
          : Optional<uint64_t>(ssthreshBytes_),
      std::nullopt,
      conn_.lossState.srtt > 0us ? Optional<uint64_t>(
                                       cwndBytes_ * kPacingGain * 1'000'000 /
                                       conn_.lossState.srtt.count())
                                 : std::nullopt,
      conn_.lossState.ptoCount);
}

uint64_t Cuback::getWritableBytes() const noexcept {
  return cwndBytes_ > conn_.lossState.inflightBytes
      ? cwndBytes_ - conn_.lossState.inflightBytes
      : 0;
}

uint64_t Cuback::getCongestionWindow() const noexcept {
  return cwndBytes_;
}

CongestionControlType Cuback::type() const noexcept {
  return CongestionControlType::Cuback;
}

bool Cuback::isAppLimited() const noexcept {
  return appLimited_;
}

void Cuback::setAppLimited() noexcept {
  if (cwndLimitedEndPacketNum_ == std::numeric_limits<PacketNum>::max() &&
      conn_.lossState.inflightBytes < cwndBytes_) {
    cwndLimitedEndPacketNum_ = nextPacketNum();
  }
  if (!appLimited_) {
    appLimited_ = true;
    QLOG(conn_, addAppLimitedUpdate);
  }
}

void Cuback::getStats(CongestionControllerStats& stats) const {
  stats.cubackStats.state = static_cast<uint8_t>(state_);
  stats.cubackStats.ssthresh = ssthreshBytes_;
}

Cuback::State Cuback::getState() const noexcept {
  return state_;
}

void Cuback::onSpuriousLosses(const AckEvent& ack) {
  if (!undo_ || ack.numPacketsSpuriouslyAcked == 0) {
    return;
  }
  if (ack.numPacketsSpuriouslyAcked > undo_->lostPackets) {
    undo_.reset();
    return;
  }
  undo_->lostPackets -= ack.numPacketsSpuriouslyAcked;
  if (undo_->lostPackets > 0) {
    return;
  }
  // Once cwnd is back above cwnd_prior, the current values stay.
  if (cwndBytes_ < undo_->cwndBytes) {
    setCwnd(undo_->cwndBytes);
    ssthreshBytes_ = undo_->ssthreshBytes;
    epoch_ = undo_->epoch;
    pendingBytes_ = undo_->pendingBytes;
    recoveryEndPacketNum_ = undo_->recoveryEndPacketNum;
    l4sEpoch_ = undo_->l4sEpoch;
    abba_ = undo_->abba;
    setState(undo_->state, kSpuriousLossTrigger);
  }
  undo_.reset();
}

void Cuback::onEcnCounts(const AckEvent& ack) {
  // The transport keeps running maxima of the echoed counts.
  const auto& ackState = conn_.ackStates.appDataAckState;
  newCeMarks_ = ackState.ecnCECountEchoed - ecnCeCount_;
  newEct1Marks_ = ackState.ecnECT1CountEchoed - ecnEct1Count_;
  ecnCeCount_ = ackState.ecnCECountEchoed;
  ecnEct1Count_ = ackState.ecnECT1CountEchoed;
  if (newCeMarks_ == 0) {
    return;
  }
  if (isL4s()) {
    onL4sCe(ack);
    return;
  }
  const bool ecnValidated = conn_.ecnState == ECNState::ValidatedECN ||
      conn_.ecnState == ECNState::ValidatedL4S;
  if (ecnValidated && ack.largestAckedPacket >= recoveryEndPacketNum_) {
    undo_.reset();
    onCongestionEvent(kEcnTrigger, /* ce= */ true);
  }
}

void Cuback::onL4sCe(const AckEvent& ack) {
  const bool slowStart = isSlowStart(state_);
  // Marks during a recovery, within a virtual RTT of a reduction, or before
  // the tracker's first update after slow start do not reduce cwnd.
  if (!slowStart &&
      (state_ == State::Recovery || ack.ackTime < ignoreCeUntil_ ||
       l4sRestartPending_ || conn_.ecnL4sTracker->isRestarting())) {
    return;
  }
  // The mark that ends slow start halves cwnd until the end of the recovery,
  // so that slow start's queue drains before the tracker's weight restarts.
  const double alpha = slowStart ? 1 : conn_.ecnL4sTracker->getL4sWeight();
  if (slowStart) {
    l4sExitCwndBytes_ = cwndBytes_;
  }
  undo_.reset();
  setCwnd(
      static_cast<uint64_t>(static_cast<double>(cwndBytes_) * (1 - alpha / 2)));
  ssthreshBytes_ = cwndBytes_;
  pendingBytes_ = 0;
  l4sEpoch_ = true;
  abba_.reset();
  ignoreCeUntil_ = ack.ackTime + conn_.ecnL4sTracker->getRttVirt();
  if (slowStart) {
    // The packets in flight left during the overshoot of slow start, so their
    // marks and losses do not reduce cwnd again.
    recoveryEndPacketNum_ = nextPacketNum();
    setState(State::Recovery, kL4sTrigger);
  }
  QLOG(
      conn_,
      addCongestionMetricUpdate,
      conn_.lossState.inflightBytes,
      cwndBytes_,
      std::string(kL4sTrigger),
      std::string(cubackStateToString(state_)));
}

void Cuback::endL4sEpoch() {
  // Without L4S feedback, cwnd grows on the Cuback curve again, as if slow
  // start had just ended.
  l4sEpoch_ = false;
  l4sExitCwndBytes_.reset();
  epoch_.cwndPrior = static_cast<double>(cwndBytes_);
  enterCongestionAvoidance(kL4sEndTrigger);
  QLOG(
      conn_,
      addCongestionMetricUpdate,
      conn_.lossState.inflightBytes,
      cwndBytes_,
      std::string(kL4sEndTrigger),
      std::string(cubackStateToString(state_)));
}

void Cuback::onLoss(const LossEvent& loss) {
  if (loss.largestLostPacketNum &&
      *loss.largestLostPacketNum >= recoveryEndPacketNum_) {
    auto undo = undoState(loss);
    onCongestionEvent(kCongestionPacketLoss, /* ce= */ false);
    undo_ = std::move(undo);
  } else if (undo_) {
    undo_->lostPackets += loss.lostPackets;
  }
  if (loss.persistentCongestion) {
    undo_.reset();
    onPersistentCongestion();
  }
}

void Cuback::onAck(const AckEvent& ack) {
  if (state_ == State::Recovery) {
    if (*ack.largestNewlyAckedPacket < recoveryEndPacketNum_) {
      lowerAbbaHighRtt();
      return;
    }
    setState(State::CongestionAvoidance, kRecoveryEndTrigger);
    finishL4sSlowStartExit();
    startAbbaLowPoint();
  }
  const uint64_t ackedBytes = ackedBytesAfterRecovery(ack);
  const bool grow = isCwndLimited(ack);
  switch (state_) {
    case State::SlowStart:
    case State::ConservativeSlowStart:
      onSlowStartAck(ack, ackedBytes, grow);
      break;
    case State::CongestionAvoidance:
      updateAbba();
      if (grow) {
        const uint64_t cwnd = cwndBytes_;
        growInCongestionAvoidance(
            l4sEpoch_ ? unmarkedBytes(ackedBytes) : ackedBytes);
        accelerate(cwnd, ackedBytes);
      }
      break;
    case State::Recovery:
      break;
  }
  restartL4sWeight(ack);
}

void Cuback::finishL4sSlowStartExit() {
  if (!l4sExitCwndBytes_) {
    return;
  }
  setCwnd(
      static_cast<uint64_t>(
          static_cast<double>(*l4sExitCwndBytes_) * kBetaL4sExit));
  ssthreshBytes_ = cwndBytes_;
  l4sExitCwndBytes_.reset();
}

void Cuback::restartL4sWeight(const AckEvent& ack) {
  // The transport adds the tracker when it validates L4S. Until then, the
  // restart stays pending.
  if (!l4sRestartPending_ || state_ != State::CongestionAvoidance ||
      !conn_.ecnL4sTracker) {
    return;
  }
  conn_.ecnL4sTracker->restart(ack.ackTime);
  l4sRestartPending_ = false;
}

void Cuback::onCongestionEvent(std::string_view trigger, bool ce) {
  l4sExitCwndBytes_.reset();
  // RFC 8511 does not recommend ABE in slow start.
  const bool abe = ce && !isSlowStart(state_);
  const double beta = abe ? kBetaAbe : kBetaCubic;
  const auto cwnd = static_cast<double>(cwndBytes_);
  // Fast convergence: a flow that peaks below its last W_max lowers W_max. In
  // an L4S epoch, the marks hold cwnd in place, and W_max is stale.
  epoch_.wMax = cwnd < epoch_.wMax && !l4sEpoch_ ? cwnd * (1 + beta) / 2 : cwnd;
  l4sEpoch_ = false;
  epoch_.cwndPrior = cwnd;
  epoch_.bandwidth = bandwidth(cwndBytes_);
  epoch_.abe = abe;
  ssthreshBytes_ = boundedCwnd(
      static_cast<uint64_t>(cwnd * beta),
      conn_.udpSendPacketLen,
      conn_.transportSettings.maxCwndInMss,
      conn_.transportSettings.minCwndInMss);
  setCwnd(ssthreshBytes_);
  epoch_.cwndEpoch = static_cast<double>(cwndBytes_);
  pendingBytes_ = 0;
  recoveryEndPacketNum_ = nextPacketNum();
  startAbba(ce);
  setState(State::Recovery, trigger);
}

void Cuback::onPersistentCongestion() {
  l4sExitCwndBytes_.reset();
  setCwnd(conn_.transportSettings.minCwndInMss * conn_.udpSendPacketLen);
  pendingBytes_ = 0;
  l4sEpoch_ = false;
  abba_.reset();
  // The packets that were in flight still belong to the congestion event, so
  // their losses do not reduce cwnd again.
  recoveryEndPacketNum_ = nextPacketNum();
  if (cwndBytes_ >= ssthreshBytes_) {
    enterCongestionAvoidance(kPersistentCongestion);
  } else {
    setState(State::SlowStart, kPersistentCongestion);
  }
}

void Cuback::onSlowStartAck(
    const AckEvent& ack,
    uint64_t ackedBytes,
    bool grow) {
  const uint64_t growth = grow ? ackedBytes : 0;
  if (ssthreshBytes_ != std::numeric_limits<uint64_t>::max()) {
    // HyStart++ runs only in the first slow start. Later ones end at ssthresh,
    // and the bytes past it count toward congestion avoidance.
    const uint64_t slowStartGrowth =
        std::min(growth, ssthreshBytes_ - std::min(ssthreshBytes_, cwndBytes_));
    setCwnd(cwndBytes_ + slowStartGrowth);
    if (cwndBytes_ >= ssthreshBytes_) {
      enterCongestionAvoidance(kSsthreshTrigger);
      growInCongestionAvoidance(growth - slowStartGrowth);
    }
    return;
  }

  // Growth per ACK stays uncapped without pacing, where RFC 9406 recommends 8
  // segments.
  setCwnd(
      cwndBytes_ +
      (state_ == State::ConservativeSlowStart ? growth / kCssGrowthDivisor
                                              : growth));

  if (ack.rttSample) {
    currentRoundMinRtt_ = std::min(currentRoundMinRtt_, *ack.rttSample);
    rttSampleCount_++;
  }
  if (rttSampleCount_ >= kRttSamplesPerRound) {
    if (state_ == State::SlowStart &&
        currentRoundMinRtt_ != std::chrono::microseconds::max() &&
        lastRoundMinRtt_ != std::chrono::microseconds::max()) {
      const auto rttThresh = std::clamp(
          lastRoundMinRtt_ / kMinRttDivisor, kMinRttThresh, kMaxRttThresh);
      if (currentRoundMinRtt_ >= lastRoundMinRtt_ + rttThresh) {
        cssBaselineMinRtt_ = currentRoundMinRtt_;
        cssRounds_ = 0;
        setState(State::ConservativeSlowStart, kDelayIncreaseTrigger);
      }
    } else if (
        state_ == State::ConservativeSlowStart &&
        currentRoundMinRtt_ < cssBaselineMinRtt_) {
      cssBaselineMinRtt_ = std::chrono::microseconds::max();
      setState(State::SlowStart, kDelayDecreaseTrigger);
    }
  }
  if (*ack.largestNewlyAckedPacket >= hystartRoundEndPacketNum_) {
    onHystartRoundEnd();
  }
}

void Cuback::onHystartRoundEnd() {
  // The round in which CSS started counts toward its rounds.
  if (state_ == State::ConservativeSlowStart && ++cssRounds_ >= kCssRounds) {
    ssthreshBytes_ = cwndBytes_;
    epoch_.cwndPrior = static_cast<double>(cwndBytes_);
    enterCongestionAvoidance(kCssRoundsTrigger);
    return;
  }
  startHystartRound();
}

void Cuback::startHystartRound() {
  lastRoundMinRtt_ = currentRoundMinRtt_;
  currentRoundMinRtt_ = std::chrono::microseconds::max();
  rttSampleCount_ = 0;
  hystartRoundEndPacketNum_ = nextPacketNum();
}

void Cuback::growInCongestionAvoidance(uint64_t ackedBytes) {
  const uint64_t maxCwnd =
      conn_.transportSettings.maxCwndInMss * conn_.udpSendPacketLen;
  if (ackedBytes == 0 || cwndBytes_ >= maxCwnd) {
    return;
  }
  pendingBytes_ += ackedBytes;
  while (pendingBytes_ >= increaseBytes()) {
    pendingBytes_ -= increaseBytes();
    setCwnd(cwndBytes_ + conn_.udpSendPacketLen);
    if (cwndBytes_ >= maxCwnd) {
      pendingBytes_ = 0;
      return;
    }
  }
}

void Cuback::enterCongestionAvoidance(std::string_view trigger) {
  // Without a reduction, the epoch starts at W_max, so K is zero.
  epoch_.wMax = static_cast<double>(cwndBytes_);
  epoch_.cwndEpoch = static_cast<double>(cwndBytes_);
  epoch_.bandwidth = bandwidth(cwndBytes_);
  epoch_.abe = false;
  pendingBytes_ = 0;
  increaseBytes_.reset();
  setState(State::CongestionAvoidance, trigger);
}

void Cuback::startAbba(bool ce) {
  if (!conn_.transportSettings.ccaConfig.enableAbba) {
    return;
  }
  // A CE mark reports a queue that formed before it, so its RTT comes from the
  // round trip before the mark. After a loss, the queue stays full until the
  // recovery ends.
  const auto rtt = ce ? rttFloor_.get().value_or(latestRtt()) : latestRtt();
  abba_.emplace();
  abba_->high = {
      .cwnd = epoch_.cwndPrior, .rtt = static_cast<double>(rtt.count())};
  abba_->lossEvent = !ce;
}

void Cuback::lowerAbbaHighRtt() {
  if (abba_ && abba_->lossEvent) {
    abba_->high.rtt =
        std::min(abba_->high.rtt, static_cast<double>(latestRtt().count()));
  }
}

void Cuback::startAbbaLowPoint() {
  if (!abba_) {
    return;
  }
  abba_->low = AbbaPoint{
      .cwnd = static_cast<double>(cwndBytes_), .rtt = abba_->high.rtt};
  abba_->line = abbaFit(abba_->high, *abba_->low);
}

void Cuback::updateAbba() {
  if (!abba_ || !abba_->low) {
    return;
  }
  auto& abba = *abba_;
  const auto latest = static_cast<double>(latestRtt().count());
  // A lower RTT at a larger window shows that jitter inflated the RTT of the
  // low point.
  if (!abba.throughOrigin && latest > 0 && latest < abba.low->rtt) {
    abba.low->rtt = latest;
    abba.line = abbaFit(abba.high, *abba.low);
  }
  const double beta = epoch_.abe ? kBetaAbe : kBetaCubic;
  const auto cwnd = static_cast<double>(cwndBytes_);
  if (abba.throughOrigin || cwnd <= abba.high.cwnd * (2 - beta)) {
    return;
  }
  // Well past the window that met congestion, the line runs from the origin
  // through the current window, and growth stays fast until the RTT rises to
  // meet it.
  const auto rtt =
      static_cast<double>(rttFloor_.get().value_or(latestRtt()).count());
  abba.line = {
      .slope =
          std::max(rtt, abba.line.slope * cwnd + abba.line.intercept) / cwnd,
      .intercept = 0};
  abba.throughOrigin = true;
  abba.originRttFloor = rtt;
}

void Cuback::accelerate(uint64_t cwndBytes, uint64_t ackedBytes) {
  if (!abba_) {
    return;
  }
  const auto latest = static_cast<double>(latestRtt().count());
  // A line through the origin drawn below the BDP is steeper than the RTT can
  // rise once the link is full, so the RTT would never meet it. The stop rule
  // ends growth along it once the RTT exceeds the floor at the redraw by the
  // span threshold.
  if (conn_.transportSettings.ccaConfig.enableAbbaStopOnQueue &&
      abba_->throughOrigin &&
      latest >= abba_->originRttFloor +
              static_cast<double>(kAbbaRttSpanThresh.count())) {
    return;
  }
  const auto increase = abbaIncrease(
      abba_->line,
      {.cwnd = static_cast<double>(cwndBytes), .rtt = latest},
      static_cast<double>(ackedBytes),
      epoch_);
  const auto accelerated = cwndBytes + static_cast<uint64_t>(increase);
  if (accelerated > cwndBytes_) {
    setCwnd(accelerated);
  }
}

std::chrono::microseconds Cuback::latestRtt() const {
  // The sample keeps its ACK delay when removing it would take the sample below
  // the min RTT.
  const auto& lossState = conn_.lossState;
  const auto withoutAckDelay =
      lossState.lrtt - lossState.maybeLrttAckDelay.value_or(0us);
  return withoutAckDelay > lossState.mrtt ? withoutAckDelay : lossState.lrtt;
}

void Cuback::RttFloor::onSample(
    std::chrono::microseconds rtt,
    TimePoint now,
    std::chrono::microseconds minRtt) {
  const auto slotLength =
      std::max<std::chrono::microseconds>(minRtt / std::ssize(slots_), 1us);
  if (!newestSlotEnd_) {
    slots_.fill(std::chrono::microseconds::max());
    newestSlotEnd_ = now + slotLength;
  } else if (now >= *newestSlotEnd_) {
    const auto endedSlots = (now - *newestSlotEnd_) / slotLength + 1;
    const auto shift = std::min<std::ptrdiff_t>(endedSlots, std::ssize(slots_));
    std::ranges::copy_backward(
        slots_.begin(), slots_.end() - shift, slots_.end());
    std::ranges::fill_n(
        slots_.begin(), shift, std::chrono::microseconds::max());
    *newestSlotEnd_ += slotLength * endedSlots;
  }
  slots_[0] = std::min(slots_[0], rtt);
}

Optional<std::chrono::microseconds> Cuback::RttFloor::get() const {
  if (!newestSlotEnd_) {
    return std::nullopt;
  }
  return *std::ranges::min_element(slots_);
}

Optional<Cuback::UndoState> Cuback::undoState(const LossEvent& loss) const {
  // While losses of an earlier event are pending, the spurious ACK counts of
  // the two events are indistinguishable.
  if (!conn_.transportSettings.ccaConfig.enableSpuriousLossRecovery ||
      conn_.outstandings.declaredLostCount != loss.lostPackets) {
    return std::nullopt;
  }
  return UndoState{
      .cwndBytes = cwndBytes_,
      .ssthreshBytes = ssthreshBytes_,
      .epoch = epoch_,
      .pendingBytes = pendingBytes_,
      .state = state_,
      .recoveryEndPacketNum = recoveryEndPacketNum_,
      .l4sEpoch = l4sEpoch_,
      .abba = abba_,
      .lostPackets = loss.lostPackets};
}

bool Cuback::isCwndLimited(const AckEvent& ack) const {
  return std::ranges::any_of(ack.ackedPackets, [this](const auto& packet) {
    return packet.packetNum < cwndLimitedEndPacketNum_;
  });
}

uint64_t Cuback::ackedBytesAfterRecovery(const AckEvent& ack) const {
  uint64_t bytes = 0;
  for (const auto& packet : ack.ackedPackets) {
    if (packet.packetNum >= recoveryEndPacketNum_) {
      bytes += packet.outstandingPacketMetadata.encodedSize;
    }
  }
  return bytes;
}

uint64_t Cuback::unmarkedBytes(uint64_t ackedBytes) const {
  // The ECN counts are in packets, so the share of the bytes that carried CE
  // comes from the packets.
  const uint64_t marks = newCeMarks_ + newEct1Marks_;
  return marks == 0 ? ackedBytes : ackedBytes * newEct1Marks_ / marks;
}

bool Cuback::isL4s() const {
  return conn_.ecnState == ECNState::ValidatedL4S && conn_.ecnL4sTracker;
}

uint64_t Cuback::increaseBytes() {
  if (l4sEpoch_) {
    // Prague adds one segment per cwnd acknowledged at the virtual RTT, and
    // 1/M^2 of that at a shorter srtt, where M is the virtual RTT over srtt.
    // Flows then converge to rates that do not depend on their RTTs.
    const auto srtt = conn_.lossState.srtt;
    const double m = srtt > 0us && conn_.ecnL4sTracker
        ? std::max(
              1.0,
              static_cast<double>(conn_.ecnL4sTracker->getRttVirt().count()) /
                  static_cast<double>(srtt.count()))
        : 1.0;
    return static_cast<uint64_t>(
        std::ceil(m * m * static_cast<double>(cwndBytes_)));
  }
  if (!increaseBytes_) {
    // Without an RTT sample the epoch's bandwidth is unknown, and cwnd grows
    // like Reno.
    const double bytes = epoch_.bandwidth > 0
        ? cubackIncreaseBytes(
              epoch_,
              static_cast<double>(cwndBytes_),
              static_cast<double>(conn_.udpSendPacketLen))
        : static_cast<double>(cwndBytes_);
    increaseBytes_ = static_cast<uint64_t>(std::ceil(bytes));
  }
  return *increaseBytes_;
}

double Cuback::bandwidth(uint64_t window) const {
  if (conn_.lossState.srtt == 0us) {
    return 0;
  }
  return static_cast<double>(window) * 1'000'000 /
      static_cast<double>(conn_.lossState.srtt.count());
}

PacketNum Cuback::nextPacketNum() const {
  return conn_.ackStates.appDataAckState.nextPacketNum;
}

void Cuback::setCwnd(uint64_t cwndBytes) {
  cwndBytes_ = boundedCwnd(
      cwndBytes,
      conn_.udpSendPacketLen,
      conn_.transportSettings.maxCwndInMss,
      conn_.transportSettings.minCwndInMss);
  increaseBytes_.reset();
}

void Cuback::setPacingRate() {
  if (conn_.pacer) {
    conn_.pacer->refreshPacingRate(
        l4sEpoch_ ? static_cast<uint64_t>(
                        static_cast<double>(cwndBytes_) * kL4sPacingGain)
                  : cwndBytes_ * kPacingGain,
        conn_.lossState.srtt);
  }
}

void Cuback::setState(State state, std::string_view trigger) {
  if (state == state_) {
    return;
  }
  QLOG(
      conn_,
      addCongestionStateUpdate,
      std::string(cubackStateToString(state_)),
      std::string(cubackStateToString(state)),
      std::string(trigger));
  if (isSlowStart(state_) && !isSlowStart(state)) {
    l4sRestartPending_ = true;
  }
  state_ = state;
}

std::string_view cubackStateToString(Cuback::State state) {
  switch (state) {
    case Cuback::State::SlowStart:
      return "SlowStart";
    case Cuback::State::ConservativeSlowStart:
      return "ConservativeSlowStart";
    case Cuback::State::Recovery:
      return "Recovery";
    case Cuback::State::CongestionAvoidance:
      return "CongestionAvoidance";
  }
  folly::assume_unreachable();
}

} // namespace quic
