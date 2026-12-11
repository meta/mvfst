/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/io/async/EventBase.h>
#include <folly/io/async/HHWheelTimer.h>
#include <folly/stats/Histogram.h>
#include <quic/client/QuicClientTransport.h>
#include <quic/common/events/FollyQuicEventBase.h>
#include <quic/tools/tperf/TperfMoq.h>

#include <chrono>
#include <memory>
#include <optional>
#include <vector>

namespace quic::tperf {

// What the client is told about the load. --num_streams, --object_rate and
// --object_size are the server's values, which the harness gives to both.
struct TPerfClientLoad {
  uint32_t numConns{1};
  // Reported as streams_per_conn.
  uint32_t numStreams{1};
  // With an object rate above 0 the client reads every stream as objects.
  TPerfPacedConfig paced;
};

class TPerfClient : public folly::HHWheelTimer::Callback {
 public:
  TPerfClient(
      std::string host,
      uint16_t port,
      std::chrono::milliseconds transportTimerResolution,
      int32_t duration,
      uint64_t window,
      bool autotuneWindow,
      bool gso,
      quic::CongestionControlType congestionControlType,
      uint32_t maxReceivePacketSize,
      std::string knobsStr,
      bool useAckReceiveTimestamps,
      bool useDraft02AckReceiveTimestamps,
      bool advertiseLegacyAckReceiveTimestamps,
      bool sendDraft02AckReceiveTimestamps,
      uint32_t maxAckReceiveTimestampsToSend,
      bool useL4sEcn,
      bool readEcn,
      uint32_t dscp,
      TPerfClientLoad load = TPerfClientLoad());
  ~TPerfClient() override;

  void timeoutExpired() noexcept override;

  void callbackCanceled() noexcept override {}

  void start();

 private:
  class Connection;

  std::shared_ptr<quic::QuicClientTransport> makeTransport(
      const quic::SocketAddress& addr);
  void onStreamOpened();
  void onConnectionDone();
  void readObjects(PacedStreamReader& reader, const folly::IOBuf& data);
  void recordFinishedStream(uint64_t bytes);
  void printSummary();

  bool timerScheduled_{false};
  bool summaryPrinted_{false};
  std::string host_;
  uint16_t port_;
  TPerfClientLoad load_;
  std::vector<std::unique_ptr<Connection>> conns_;
  folly::EventBase fEvb_;
  std::shared_ptr<FollyQuicEventBase> qEvb_;
  folly::Histogram<uint64_t> bytesPerStreamHistogram_{
      1024,
      0,
      1024 * 1024 * 1024};
  // Paced mode: objects read to their last byte, and their latencies.
  uint64_t objects_{0};
  // Paced mode: bad objects of the streams that have ended.
  uint64_t badObjects_{0};
  std::vector<uint64_t> latencySamplesUs_;
  std::chrono::seconds duration_;
  uint64_t window_;
  bool autotuneWindow_{false};
  bool gso_;
  quic::CongestionControlType congestionControlType_;
  uint32_t maxReceivePacketSize_;
  std::string knobsStr_;
  bool useAckReceiveTimestamps_{false};
  bool useDraft02AckReceiveTimestamps_{false};
  bool advertiseLegacyAckReceiveTimestamps_{true};
  bool sendDraft02AckReceiveTimestamps_{true};
  uint32_t maxAckReceiveTimestampsToSend_;
  bool useL4sEcn_{false};
  bool readEcn_{false};
  uint32_t dscp_;
};

} // namespace quic::tperf
