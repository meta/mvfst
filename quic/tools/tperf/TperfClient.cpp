/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <algorithm>
#include <cstdio>
#include <map>
#include <sstream>
#include <utility>

#include <fizz/crypto/Utils.h>
#include <folly/io/async/AsyncUDPSocket.h>
#include <quic/common/MvfstLogging.h>
#include <quic/common/test/TestClientUtils.h>
#include <quic/common/udpsocket/FollyQuicAsyncUDPSocket.h>
#include <quic/fizz/client/handshake/FizzClientQuicHandshakeContext.h>
#include <quic/tools/tperf/TperfClient.h>
#include <quic/tools/tperf/TperfMoq.h>

namespace quic::tperf {

// One connection to the server. With --num_conns=N the client runs N of these
// on its event base.
class TPerfClient::Connection
    : public quic::QuicSocket::ConnectionSetupCallback,
      public quic::QuicSocket::ConnectionCallback,
      public quic::QuicSocket::ReadCallback {
 public:
  explicit Connection(TPerfClient& client) : client_(client) {}

  void readAvailable(quic::StreamId streamId) noexcept override {
    auto readData = transport->read(streamId, 0);
    if (readData.hasError()) {
      MVLOG_FATAL << "TPerfClient failed read from stream=" << streamId
                  << ", error=" << (uint32_t)readData.error();
    }

    // A FIN that arrives after the stream's last byte was read comes with no
    // buffer. tperf's server sends its FIN with data, mvfstr's can send it on
    // its own.
    const folly::IOBuf* data = readData->first.get();
    const uint64_t readBytes = data ? data->computeChainDataLength() : 0;
    const bool fin = readData.value().second;
    if (client_.load_.paced.objectRate > 0) {
      auto& reader =
          readers.try_emplace(streamId, client_.load_.paced.objectSize)
              .first->second;
      if (data) {
        client_.readObjects(reader, *data);
      }
      if (fin) {
        reader.finish();
        client_.badObjects_ += reader.badObjects();
        readers.erase(streamId);
      }
    }
    if (const auto finished = tally.received(streamId, readBytes, fin)) {
      client_.recordFinishedStream(*finished);
    }
  }

  void readError(
      quic::StreamId /*streamId*/,
      QuicError
      /*error*/) noexcept override {
    // A read error only terminates the ingress portion of the stream state.
    // Your application should probably terminate the egress portion via
    // resetStream
  }

  void onNewBidirectionalStream(quic::StreamId id) noexcept override {
    MVLOG_INFO << "TPerfClient: new bidirectional stream=" << id;
    transport->setReadCallback(id, this);
  }

  void onNewUnidirectionalStream(quic::StreamId id) noexcept override {
    MVVLOG(5) << "TPerfClient: new unidirectional stream=" << id;
    client_.onStreamOpened();
    transport->setReadCallback(id, this);
    tally.opened(id);
  }

  void onTransportReady() noexcept override {
    MVLOG_INFO << "TPerfClient: onTransportReady";
  }

  void onStopSending(
      quic::StreamId id,
      quic::ApplicationErrorCode /*error*/) noexcept override {
    MVVLOG(10) << "TPerfClient got StopSending stream id=" << id;
  }

  void onConnectionEnd() noexcept override {
    MVLOG_INFO << "TPerfClient connection end";
    ended = true;
    client_.onConnectionDone();
  }

  void onConnectionSetupError(QuicError error) noexcept override {
    onConnectionError(std::move(error));
  }

  void onConnectionError(QuicError error) noexcept override {
    MVLOG_ERROR << "TPerfClient error: " << toString(error.code);
    ended = true;
    client_.onConnectionDone();
  }

  std::shared_ptr<quic::QuicClientTransport> transport;
  StreamTally tally;
  // Paced mode: the readers of the streams that have not ended.
  std::map<quic::StreamId, PacedStreamReader> readers;
  bool ended{false};

 private:
  TPerfClient& client_;
};

TPerfClient::TPerfClient(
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
    TPerfClientLoad load)
    : host_(std::move(host)),
      port_(port),
      load_(load),
      fEvb_(transportTimerResolution),
      qEvb_(std::make_shared<FollyQuicEventBase>(&fEvb_)),
      duration_(duration),
      window_(window),
      autotuneWindow_(autotuneWindow),
      gso_(gso),
      congestionControlType_(congestionControlType),
      maxReceivePacketSize_(maxReceivePacketSize),
      knobsStr_(std::move(knobsStr)),
      useAckReceiveTimestamps_(useAckReceiveTimestamps),
      useDraft02AckReceiveTimestamps_(useDraft02AckReceiveTimestamps),
      advertiseLegacyAckReceiveTimestamps_(advertiseLegacyAckReceiveTimestamps),
      sendDraft02AckReceiveTimestamps_(sendDraft02AckReceiveTimestamps),
      maxAckReceiveTimestampsToSend_(maxAckReceiveTimestampsToSend),
      useL4sEcn_(useL4sEcn),
      readEcn_(readEcn),
      dscp_(dscp) {
  fizz::Error err;
  FIZZ_THROW_ON_ERROR(fizz::CryptoUtils::init(err), err);
  fEvb_.setName("tperf_client");
}

TPerfClient::~TPerfClient() = default;

void TPerfClient::timeoutExpired() noexcept {
  uint64_t receivedBytes = 0;
  uint64_t receivedStreams = 0;
  for (const auto& conn : conns_) {
    conn->transport->closeNow(std::nullopt);
    receivedBytes += conn->tally.bytes();
    receivedStreams += conn->tally.streamsOpened();
  }
  constexpr double bytesPerMegabit = 131072;
  MVLOG_INFO << "Received " << receivedBytes << " bytes in "
             << duration_.count() << " seconds.";
  MVLOG_INFO << "Overall throughput: "
             << (receivedBytes / bytesPerMegabit) / duration_.count() << "Mb/s";
  // Per Stream Stats
  MVLOG_INFO << "Average per Stream throughput: "
             << ((receivedBytes / receivedStreams) / bytesPerMegabit) /
          duration_.count()
             << "Mb/s over " << receivedStreams << " streams";
  if (receivedStreams != 1) {
    MVLOG_INFO << "Histogram per Stream bytes: " << '\n';
    MVLOG_INFO << "Lo\tHi\tNum\tSum";
    for (const auto& conn : conns_) {
      for (const auto& [id, bytes] : conn->tally.openStreams()) {
        bytesPerStreamHistogram_.addValue(bytes);
      }
    }
    std::ostringstream os;
    bytesPerStreamHistogram_.toTSV(os);
    std::vector<std::string> lines;
    folly::split('\n', os.str(), lines);
    for (const auto& line : lines) {
      MVLOG_INFO << line;
    }
    MVLOG_INFO << "Per stream bytes breakdown: ";
    for (size_t i = 0; i < conns_.size(); ++i) {
      for (const auto& [id, bytes] : conns_[i]->tally.openStreams()) {
        if (conns_.size() == 1) {
          MVLOG_INFO << fmt::format("stream: {}, bytes: {}", id, bytes);
        } else {
          MVLOG_INFO << fmt::format(
              "conn: {}, stream: {}, bytes: {}", i, id, bytes);
        }
      }
    }
  }
  printSummary();
}

void TPerfClient::onStreamOpened() {
  if (!timerScheduled_) {
    timerScheduled_ = true;
    fEvb_.timer().scheduleTimeout(this, duration_);
  }
}

void TPerfClient::onConnectionDone() {
  if (std::ranges::all_of(
          conns_, [](const auto& conn) { return conn->ended; })) {
    fEvb_.terminateLoopSoon();
  }
}

void TPerfClient::readObjects(
    PacedStreamReader& reader,
    const folly::IOBuf& data) {
  const uint64_t readTimeNs = monotonicNowNs();
  for (const auto range : data) {
    reader.consume(range, [&](const ObjectHeader& header) {
      ++objects_;
      latencySamplesUs_.push_back(
          readTimeNs > header.sendTimeNs
              ? (readTimeNs - header.sendTimeNs) / 1000
              : 0);
    });
  }
}

void TPerfClient::recordFinishedStream(uint64_t bytes) {
  bytesPerStreamHistogram_.addValue(bytes);
}

// duration_s is --duration and the rates divide by it, as in tperf's
// throughput lines and in mvfstr's summary.
void TPerfClient::printSummary() {
  summaryPrinted_ = true;
  const auto seconds = duration_.count();
  auto mbps = [seconds](uint64_t bytes) {
    return seconds > 0
        ? static_cast<double>(bytes) * 8 / 1e6 / static_cast<double>(seconds)
        : 0.0;
  };
  uint64_t bytes = 0;
  uint64_t streamsOpened = 0;
  std::optional<uint64_t> streamBytesMin;
  uint64_t streamBytesMax = 0;
  uint64_t badObjects = badObjects_;
  std::vector<double> connMbps;
  connMbps.reserve(conns_.size());
  for (const auto& conn : conns_) {
    const auto& tally = conn->tally;
    bytes += tally.bytes();
    streamsOpened += tally.streamsOpened();
    connMbps.push_back(mbps(tally.bytes()));
    if (const auto connMin = tally.streamBytesMin()) {
      streamBytesMin = std::min(streamBytesMin.value_or(*connMin), *connMin);
    }
    streamBytesMax = std::max(streamBytesMax, tally.streamBytesMax());
    for (const auto& [id, reader] : conn->readers) {
      badObjects += reader.badObjects();
    }
  }
  MVCHECK(!connMbps.empty());
  std::ranges::sort(connMbps);
  const bool paced = load_.paced.objectRate > 0;
  std::string line = fmt::format(
      "tperf_summary stack=mvfst mode={} conns={} streams_per_conn={} "
      "duration_s={} bytes={} mbps={:.3f} conn_mbps_min={:.3f} "
      "conn_mbps_p50={:.3f} conn_mbps_max={:.3f} stream_bytes_min={} "
      "stream_bytes_max={} streams_opened={}",
      paced ? "paced" : "saturate",
      conns_.size(),
      load_.numStreams,
      seconds,
      bytes,
      mbps(bytes),
      connMbps.front(),
      connMbps[(connMbps.size() + 1) / 2 - 1],
      connMbps.back(),
      streamBytesMin.value_or(0),
      streamBytesMax,
      streamsOpened);
  if (paced) {
    const auto latency =
        computeLatencyPercentiles(std::move(latencySamplesUs_));
    line += fmt::format(
        " objects={} bad_objects={} lat_us_p50={} lat_us_p90={} "
        "lat_us_p99={} lat_us_p999={} lat_us_max={}",
        objects_,
        badObjects,
        latency.p50Us,
        latency.p90Us,
        latency.p99Us,
        latency.p999Us,
        latency.maxUs);
  }
  fmt::print("{}\n", line);
  std::fflush(stdout);
}

std::shared_ptr<quic::QuicClientTransport> TPerfClient::makeTransport(
    const quic::SocketAddress& addr) {
  auto sock = std::make_unique<folly::AsyncUDPSocket>(&fEvb_);
  auto sockWrapper =
      std::make_unique<FollyQuicAsyncUDPSocket>(qEvb_, std::move(sock));

  auto fizzClientContext =
      FizzClientQuicHandshakeContext::Builder()
          .setCertificateVerifier(test::createTestCertificateVerifier())
          .build();
  auto quicClient = std::make_shared<quic::QuicClientTransport>(
      qEvb_, std::move(sockWrapper), std::move(fizzClientContext));
  quicClient->setHostname("tperf");
  quicClient->addNewPeerAddress(addr);
  quicClient->setCongestionControllerFactory(
      std::make_shared<DefaultCongestionControllerFactory>());
  auto settings = quicClient->getTransportSettings();
  settings.advertisedInitialUniStreamFlowControlWindow =
      std::numeric_limits<uint32_t>::max();
  settings.advertisedInitialConnectionFlowControlWindow = window_;
  settings.autotuneReceiveConnFlowControl = autotuneWindow_;
  settings.connectUDP = true;
  settings.shouldUseRecvmmsgForBatchRecv = true;
  settings.maxRecvBatchSize = 64;
  settings.numGROBuffers_ = 64;
  settings.defaultCongestionController = congestionControlType_;
  if (congestionControlType_ == quic::CongestionControlType::BBR) {
    settings.pacingEnabled = true;
    settings.pacingTickInterval = 200us;
    settings.writeLimitRttFraction = 0;
  }
  if (gso_) {
    settings.batchingMode = QuicBatchingMode::BATCHING_MODE_GSO;
  }
  settings.maxBatchSize = 1;
  settings.maxRecvPacketSize = maxReceivePacketSize_;
  if (!knobsStr_.empty()) {
    settings.knobs.push_back(
        {kDefaultQuicTransportKnobSpace,
         kDefaultQuicTransportKnobId,
         knobsStr_});
  }

  // `--use_draft02_*` implies requesting timestamps and so populates the
  // local config; the flag alone would be a no-op.
  if (useAckReceiveTimestamps_ || useDraft02AckReceiveTimestamps_) {
    MVLOG_INFO << " Using ACK receive timestamps on client"
               << " (legacy=" << advertiseLegacyAckReceiveTimestamps_
               << " draft02=" << useDraft02AckReceiveTimestamps_ << ")";

    settings.maybeAckReceiveTimestampsConfigSentToPeer = {
        .maxReceiveTimestampsPerAck = maxAckReceiveTimestampsToSend_,
        .receiveTimestampsExponent = kDefaultReceiveTimestampsExponent};
    settings.enableIetfAckReceiveTimestamps = useDraft02AckReceiveTimestamps_;
    settings.advertiseLegacyAckReceiveTimestamps =
        advertiseLegacyAckReceiveTimestamps_;
    settings.sendDraft02AckReceiveTimestamps = sendDraft02AckReceiveTimestamps_;
  }
  if (useL4sEcn_) {
    settings.enableEcnOnEgress = true;
    settings.useL4sEcn = true;
    settings.minBurstPackets = 1;
    settings.ccaConfig.onlyGrowCwndWhenLimited = true;
    settings.ccaConfig.leaveHeadroomForCwndLimited = true;
  }

  settings.readEcnOnIngress = readEcn_;
  settings.dscpValue = dscp_;

  quicClient->setTransportSettings(settings);
  return quicClient;
}

void TPerfClient::start() {
  quic::SocketAddress addr(host_.c_str(), port_);
  for (uint32_t i = 0; i < load_.numConns; ++i) {
    auto conn = std::make_unique<Connection>(*this);
    conn->transport = makeTransport(addr);
    conns_.push_back(std::move(conn));
  }

  MVLOG_INFO << "TPerfClient connecting to " << addr.describe();
  for (const auto& conn : conns_) {
    conn->transport->start(conn.get(), conn.get());
  }
  fEvb_.loopForever();
  // The connections can all end before the timer fires; the run still ends
  // with its summary.
  if (!summaryPrinted_) {
    printSummary();
  }
}

} // namespace quic::tperf
