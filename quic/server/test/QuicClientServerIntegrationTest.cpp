/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/api/test/Mocks.h>
#include <quic/client/QuicClientTransport.h>
#include <quic/common/events/FollyQuicEventBase.h>
#include <quic/common/test/TestClientUtils.h>
#include <quic/common/test/TestUtils.h>
#include <quic/congestion_control/ServerCongestionControllerFactory.h>
#include <quic/fizz/client/handshake/FizzClientQuicHandshakeContext.h>
#include <quic/server/QuicServer.h>
#include <quic/server/QuicSharedUDPSocketFactory.h>
#include <quic/server/ThreadedQuicServer.h>

#include <folly/container/F14Map.h>
#include <folly/io/async/AsyncTimeout.h>
#include <folly/portability/GMock.h>
#include <folly/portability/GTest.h>
#include <atomic>
#include <chrono>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using namespace testing;
using namespace std::chrono_literals;

namespace quic::test {

// dummy/no-op callback to install on QuicServerTransport
class MockMergedConnectionCallbacks : public MockConnectionSetupCallback,
                                      public MockConnectionCallback {};

// Shared between the test fixture and `QuicTransportFactory` so tests can
// reach into the server-side connection state after the handshake completes.
// The mutex guards `transport`: the factory writes it on the server worker
// thread while the test thread reads via `get()` after `clientConnect()`.
class ServerTransportCapture {
 public:
  void set(
      std::shared_ptr<QuicServerTransport> t,
      std::shared_ptr<MockMergedConnectionCallbacks> callbacks) {
    std::scoped_lock g(mutex_);
    transport_ = t;
    callbacks_.push_back(std::move(callbacks));
  }

  std::shared_ptr<QuicServerTransport> get() const {
    std::scoped_lock g(mutex_);
    return transport_.lock();
  }

  std::shared_ptr<MockMergedConnectionCallbacks> callbacks() const {
    std::scoped_lock g(mutex_);
    return callbacks_.empty() ? nullptr : callbacks_.back();
  }

 private:
  mutable std::mutex mutex_;
  std::weak_ptr<QuicServerTransport> transport_;
  std::vector<std::shared_ptr<MockMergedConnectionCallbacks>> callbacks_;
};

class QuicTransportFactory : public quic::QuicServerTransportFactory {
 public:
  QuicTransportFactory(
      std::shared_ptr<ServerTransportCapture> capture,
      std::shared_ptr<const fizz::server::FizzServerContext> ctx)
      : capture_(std::move(capture)), ctx_(std::move(ctx)) {}

  quic::QuicServerTransport::Ptr make(
      folly::EventBase* evb,
      std::unique_ptr<FollyAsyncUDPSocketAlias> socket,
      const quic::SocketAddress& /* peerAddr */,
      quic::QuicVersion /*quicVersion*/) noexcept override {
    auto noopCb = std::make_shared<NiceMock<MockMergedConnectionCallbacks>>();
    auto transport = quic::QuicServerTransport::make(
        evb, std::move(socket), noopCb.get(), noopCb.get(), ctx_);
    static auto ccFactory =
        std::make_shared<quic::ServerCongestionControllerFactory>();
    transport->setCongestionControllerFactory(ccFactory);
    if (capture_) {
      capture_->set(transport, std::move(noopCb));
    }
    return transport;
  }

 private:
  std::shared_ptr<ServerTransportCapture> capture_;
  std::shared_ptr<const fizz::server::FizzServerContext> ctx_;
};

// Copy of the server-side connection-state fields the tests assert on. The
// server worker EventBase mutates these fields during the handshake, so the
// test thread must not read them directly off the raw connection-state
// pointer. `snapshotServerConnState()` copies them out on the worker thread.
struct ServerConnStateSnapshot {
  bool hasConn{false};
  AckReceiveTimestampsVersion negotiatedOutgoing{
      AckReceiveTimestampsVersion::None};
  bool hasPeerConfig{false};
  AckReceiveTimestampsVersion peerConfigVersion{
      AckReceiveTimestampsVersion::None};
  uint64_t peerMaxReceiveTimestampsPerAck{0};
};

class EndpointReadState {
 public:
  void append(StreamId id, const folly::IOBuf* data, bool eof) {
    std::scoped_lock g(mutex_);
    auto& state = streams_[id];
    if (data) {
      state.data += data->clone()->moveToFbString().toStdString();
    }
    state.eof = state.eof || eof;
  }

  void setError(StreamId id) {
    std::scoped_lock g(mutex_);
    streams_[id].error = true;
  }

  bool received(StreamId id, std::string_view data) const {
    std::scoped_lock g(mutex_);
    const auto it = streams_.find(id);
    return it != streams_.end() && it->second.data == data && it->second.eof;
  }

  bool receivedError(StreamId id) const {
    std::scoped_lock g(mutex_);
    const auto it = streams_.find(id);
    return it != streams_.end() && it->second.error;
  }

 private:
  struct StreamReadState {
    std::string data;
    bool eof{false};
    bool error{false};
  };

  mutable std::mutex mutex_;
  folly::F14FastMap<StreamId, StreamReadState> streams_;
};

class ServerTransportParameters : public testing::Test {
 public:
  void SetUp() override {
    qEvb_ = std::make_shared<FollyQuicEventBase>(&evb_);
    serverCapture_ = std::make_shared<ServerTransportCapture>();
  }

  void TearDown() override {
    if (client_) {
      client_->close(std::nullopt);
    }
    if (server_) {
      server_->shutdown();
    }
    evb_.loop();
  }

  void clientConnect() {
    CHECK(client_) << "client not initialized";
    bool replaySafe = false;
    EXPECT_CALL(clientSetupCb_, onReplaySafe()).WillOnce([&] {
      replaySafe = true;
      evb_.terminateLoopSoon();
    });
    client_->start(&clientSetupCb_, &clientConnCb_);

    // A handshake that never completes fails the test instead of hanging it.
    auto timeout = folly::AsyncTimeout::make(
        evb_, [&]() noexcept { evb_.terminateLoopSoon(); });
    timeout->scheduleTimeout(std::chrono::seconds(30));
    evb_.loopForever();
    EXPECT_TRUE(replaySafe) << "the handshake did not complete";
  }

  // start server with the transport settings that unit test can set accordingly
  void startServer() {
    serverTs_.statelessResetTokenSecret = getRandSecret();
    quic::ServerOptions options;
    options.transportSettings = serverTs_;
    options.socketFactory = std::move(serverSocketFactory_);
    if (rejectNewConnections_) {
      options.rejectNewConnections = rejectNewConnections_;
    }
    server_ = std::make_unique<quic::ThreadedQuicServer>(
        std::move(options),
        std::make_unique<QuicTransportFactory>(
            serverCapture_, quic::test::createServerCtx()));
    server_->start(quic::SocketAddress("::1", 0), 1);
  }

  // Snapshot the server-side connection-state fields. Call after
  // `clientConnect()`. The fields are read on the server worker EventBase to
  // avoid racing the handshake, then returned by value.
  ServerConnStateSnapshot snapshotServerConnState() {
    ServerConnStateSnapshot snapshot;
    auto transport = serverCapture_->get();
    if (!transport) {
      return snapshot;
    }
    transport->getEventBase()->runInEventBaseThreadAndWait([&] {
      auto* serverConn =
          dynamic_cast<const QuicServerConnectionState*>(transport->getState());
      if (!serverConn) {
        return;
      }
      snapshot.hasConn = true;
      snapshot.negotiatedOutgoing =
          serverConn->negotiatedOutgoingAckReceiveTimestampsVersion;
      if (serverConn->maybePeerReceiveTimestampsConfig.has_value()) {
        snapshot.hasPeerConfig = true;
        snapshot.peerConfigVersion =
            serverConn->maybePeerReceiveTimestampsConfig->version;
        snapshot.peerMaxReceiveTimestampsPerAck =
            serverConn->maybePeerReceiveTimestampsConfig
                ->maxReceiveTimestampsPerAck;
      }
    });
    return snapshot;
  }

  // create new quic client
  std::shared_ptr<QuicClientTransport> createQuicClient(
      std::shared_ptr<fizz::client::FizzClientContext> clientCtx =
          quic::test::createClientCtx()) {
    // server must be already started
    CHECK(server_)
        << "::startServer() must be invoked prior to ::createQuicClient()";
    auto fizzClientContext =
        FizzClientQuicHandshakeContext::Builder()
            .setFizzClientContext(std::move(clientCtx))
            .setCertificateVerifier(createTestCertificateVerifier())
            .build();
    auto client = std::make_shared<QuicClientTransport>(
        qEvb_,
        std::make_unique<FollyQuicAsyncUDPSocket>(qEvb_),
        std::move(fizzClientContext));
    client->addNewPeerAddress(server_->server().getAddress());
    client->setHostname("::1");
    client->setSupportedVersions({QuicVersion::MVFST});
    return client;
  }

  bool waitUntil(const std::function<bool()>& condition) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    bool satisfied = false;
    std::function<void()> poll;
    poll = [&] {
      satisfied = condition();
      if (satisfied || std::chrono::steady_clock::now() >= deadline) {
        evb_.terminateLoopSoon();
        return;
      }
      evb_.runAfterDelay(poll, 1);
    };
    evb_.runInLoop(poll);
    evb_.loopForever();
    return satisfied;
  }

  std::shared_ptr<QuicClientTransport> client_;
  std::unique_ptr<quic::ThreadedQuicServer> server_;
  std::shared_ptr<ServerTransportCapture> serverCapture_;
  TransportSettings serverTs_{};
  // The server's default socket factory when null.
  std::unique_ptr<QuicUDPSocketFactory> serverSocketFactory_;
  // The server accepts every connection when empty.
  std::function<bool(const quic::SocketAddress&)> rejectNewConnections_;
  folly::EventBase evb_;
  std::shared_ptr<FollyQuicEventBase> qEvb_;
  NiceMock<MockConnectionSetupCallback> clientSetupCb_;
  NiceMock<MockConnectionCallback> clientConnCb_;
  NiceMock<MockReadCallback> clientReadCb_;
  NiceMock<MockReadCallback> serverReadCb_;
  EndpointReadState clientReadState_;
  EndpointReadState serverReadState_;
};

struct UnifiedBufferEndpointConfig {
  bool clientUnified{false};
  bool serverUnified{false};
};

class UnifiedBufferClientServerIntegrationTest
    : public ServerTransportParameters,
      public WithParamInterface<UnifiedBufferEndpointConfig> {};

TEST_P(
    UnifiedBufferClientServerIntegrationTest,
    DataFinAndResetUseEachEndpointsLocalSetting) {
  serverTs_.useUnifiedAppStreamSendBuffer = GetParam().serverUnified;
  startServer();

  client_ = createQuicClient();
  auto clientSettings = client_->getTransportSettings();
  clientSettings.useUnifiedAppStreamSendBuffer = GetParam().clientUnified;
  client_->setTransportSettings(std::move(clientSettings));
  clientConnect();

  auto serverTransport = serverCapture_->get();
  auto serverCallbacks = serverCapture_->callbacks();
  ASSERT_NE(serverTransport, nullptr);
  ASSERT_NE(serverCallbacks, nullptr);

  ON_CALL(*serverCallbacks, onNewBidirectionalStream(_))
      .WillByDefault([this, serverTransport](StreamId id) {
        serverTransport->setReadCallback(id, &serverReadCb_);
      });
  ON_CALL(serverReadCb_, readAvailable(_))
      .WillByDefault([this, serverTransport](StreamId id) {
        auto result =
            serverTransport->read(id, std::numeric_limits<uint64_t>::max());
        if (result.has_value()) {
          serverReadState_.append(
              id, result->first.get(), result->second /* eof */);
        }
      });
  ON_CALL(serverReadCb_, readError(_, _))
      .WillByDefault([this](StreamId id, const QuicError&) {
        serverReadState_.setError(id);
      });

  ON_CALL(clientConnCb_, onNewBidirectionalStream(_))
      .WillByDefault([this](StreamId id) {
        client_->setReadCallback(id, &clientReadCb_);
      });
  ON_CALL(clientReadCb_, readAvailable(_)).WillByDefault([this](StreamId id) {
    auto result = client_->read(id, std::numeric_limits<uint64_t>::max());
    if (result.has_value()) {
      clientReadState_.append(
          id, result->first.get(), result->second /* eof */);
    }
  });

  constexpr std::string_view kClientData = "client unified data";
  const auto clientStreamId = client_->createBidirectionalStream().value();
  auto* clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  ASSERT_NE(clientConn, nullptr);
  auto* clientStream = clientConn->streamManager->findStream(clientStreamId);
  ASSERT_NE(clientStream, nullptr);
  EXPECT_EQ(clientStream->usesUnifiedSendBuffer(), GetParam().clientUnified);
  ASSERT_FALSE(
      client_
          ->writeChain(
              clientStreamId, folly::IOBuf::copyBuffer(kClientData), true)
          .hasError());
  ASSERT_TRUE(waitUntil(
      [&] { return serverReadState_.received(clientStreamId, kClientData); }));

  bool serverPeerUsesUnified = false;
  serverTransport->getEventBase()->runInEventBaseThreadAndWait([&] {
    auto* serverConn = dynamic_cast<const QuicServerConnectionState*>(
        serverTransport->getState());
    auto* stream = serverConn->streamManager->findStream(clientStreamId);
    serverPeerUsesUnified = stream && stream->usesUnifiedSendBuffer();
  });
  EXPECT_EQ(serverPeerUsesUnified, GetParam().serverUnified);

  constexpr std::string_view kServerData = "server unified data";
  std::optional<StreamId> serverStreamId;
  bool serverLocalUsesUnified = false;
  bool serverWriteSucceeded = false;
  serverTransport->getEventBase()->runInEventBaseThreadAndWait([&] {
    auto streamResult = serverTransport->createBidirectionalStream();
    if (streamResult.hasError()) {
      return;
    }
    serverStreamId = streamResult.value();
    auto* serverConn = dynamic_cast<const QuicServerConnectionState*>(
        serverTransport->getState());
    auto* stream = serverConn->streamManager->findStream(*serverStreamId);
    serverLocalUsesUnified = stream && stream->usesUnifiedSendBuffer();
    serverWriteSucceeded =
        serverTransport
            ->writeChain(
                *serverStreamId, folly::IOBuf::copyBuffer(kServerData), true)
            .has_value();
  });
  ASSERT_TRUE(serverStreamId.has_value());
  ASSERT_TRUE(serverWriteSucceeded);
  EXPECT_EQ(serverLocalUsesUnified, GetParam().serverUnified);
  ASSERT_TRUE(waitUntil(
      [&] { return clientReadState_.received(*serverStreamId, kServerData); }));

  auto* clientPeerStream =
      clientConn->streamManager->findStream(*serverStreamId);
  ASSERT_NE(clientPeerStream, nullptr);
  EXPECT_EQ(
      clientPeerStream->usesUnifiedSendBuffer(), GetParam().clientUnified);

  const auto resetStreamId = client_->createBidirectionalStream().value();
  auto* resetStream = clientConn->streamManager->findStream(resetStreamId);
  ASSERT_NE(resetStream, nullptr);
  EXPECT_EQ(resetStream->usesUnifiedSendBuffer(), GetParam().clientUnified);
  ASSERT_FALSE(
      client_->resetStream(resetStreamId, GenericApplicationErrorCode::UNKNOWN)
          .hasError());
  ASSERT_TRUE(
      waitUntil([&] { return serverReadState_.receivedError(resetStreamId); }));

  serverTransport->getEventBase()->runInEventBaseThreadAndWait([&] {
    auto* serverConn = dynamic_cast<const QuicServerConnectionState*>(
        serverTransport->getState());
    auto* stream = serverConn->streamManager->findStream(resetStreamId);
    serverPeerUsesUnified = stream && stream->usesUnifiedSendBuffer();
  });
  EXPECT_EQ(serverPeerUsesUnified, GetParam().serverUnified);
}

INSTANTIATE_TEST_SUITE_P(
    UnifiedBufferModes,
    UnifiedBufferClientServerIntegrationTest,
    Values(
        UnifiedBufferEndpointConfig{false, false},
        UnifiedBufferEndpointConfig{true, false},
        UnifiedBufferEndpointConfig{false, true},
        UnifiedBufferEndpointConfig{true, true}),
    [](const TestParamInfo<UnifiedBufferEndpointConfig>& info) {
      return std::string(
                 info.param.clientUnified ? "ClientUnified" : "ClientLegacy") +
          (info.param.serverUnified ? "ServerUnified" : "ServerLegacy");
    });

// The server's handshake and stream data go out through the worker's shared
// write batch, which only Linux servers use.
TEST_F(ServerTransportParameters, BatchedWritesAcrossConnectionsDeliverData) {
#ifdef FOLLY_HAVE_MSG_ERRQUEUE
  serverTs_.batchingMode = QuicBatchingMode::BATCHING_MODE_GSO;
  serverTs_.batchWritesAcrossConnections = true;
  startServer();
  client_ = createQuicClient();
  clientConnect();

  auto serverTransport = serverCapture_->get();
  ASSERT_NE(serverTransport, nullptr);
  ON_CALL(clientConnCb_, onNewBidirectionalStream(_))
      .WillByDefault([this](StreamId id) {
        client_->setReadCallback(id, &clientReadCb_);
      });
  ON_CALL(clientReadCb_, readAvailable(_)).WillByDefault([this](StreamId id) {
    auto result = client_->read(id, std::numeric_limits<uint64_t>::max());
    if (result.has_value()) {
      clientReadState_.append(
          id, result->first.get(), result->second /* eof */);
    }
  });

  // Several packets, so that the server sends GSO batches.
  const std::string serverData(20000, 's');
  std::optional<StreamId> serverStreamId;
  bool usesSharedBatch = false;
  serverTransport->getEventBase()->runInEventBaseThreadAndWait([&] {
    auto* serverConn = dynamic_cast<const QuicServerConnectionState*>(
        serverTransport->getState());
    usesSharedBatch = serverConn && serverConn->sharedWriteBatch;
    auto streamResult = serverTransport->createBidirectionalStream();
    if (streamResult.hasError()) {
      return;
    }
    serverStreamId = streamResult.value();
    if (serverTransport
            ->writeChain(
                *serverStreamId, folly::IOBuf::copyBuffer(serverData), true)
            .hasError()) {
      serverStreamId.reset();
    }
  });
  EXPECT_TRUE(usesSharedBatch);
  ASSERT_TRUE(serverStreamId.has_value());
  ASSERT_TRUE(waitUntil(
      [&] { return clientReadState_.received(*serverStreamId, serverData); }));
  bool gsoSupported = false;
  uint64_t messagesSent = 0;
  serverTransport->getEventBase()->runInEventBaseThreadAndWait([&] {
    auto* serverConn = dynamic_cast<const QuicServerConnectionState*>(
        serverTransport->getState());
    if (serverConn && serverConn->sharedWriteBatch) {
      gsoSupported =
          serverConn->gsoSupported.has_value() && *serverConn->gsoSupported;
      messagesSent = serverConn->sharedWriteBatch->messagesSent();
    }
  });
  // Without GSO the connection keeps its own writer.
  if (gsoSupported) {
    EXPECT_GT(messagesSent, 0);
  }
#else // !FOLLY_HAVE_MSG_ERRQUEUE
  GTEST_SKIP();
#endif
}

// A socket factory whose sockets may write differently from the listener keeps
// each connection on its own socket.
TEST_F(ServerTransportParameters, BatchedWritesNeedListenerLikeSockets) {
#ifdef FOLLY_HAVE_MSG_ERRQUEUE
  class OwnSocketsFactory : public QuicSharedUDPSocketFactory {
   public:
    [[nodiscard]] bool socketsWriteLikeListener() const override {
      return false;
    }
  };

  serverTs_.batchingMode = QuicBatchingMode::BATCHING_MODE_GSO;
  serverTs_.batchWritesAcrossConnections = true;
  serverSocketFactory_ = std::make_unique<OwnSocketsFactory>();
  startServer();
  client_ = createQuicClient();
  clientConnect();

  auto serverTransport = serverCapture_->get();
  ASSERT_NE(serverTransport, nullptr);
  bool usesSharedBatch = true;
  serverTransport->getEventBase()->runInEventBaseThreadAndWait([&] {
    auto* serverConn = dynamic_cast<const QuicServerConnectionState*>(
        serverTransport->getState());
    usesSharedBatch = serverConn && serverConn->sharedWriteBatch;
  });
  EXPECT_FALSE(usesSharedBatch);
#else // !FOLLY_HAVE_MSG_ERRQUEUE
  GTEST_SKIP();
#endif
}

/**
 * Tests the parameters that are sent with the default TransportSettings. Test
 * will need to be modified when we begin sending a new transport parameter on
 * the wire by default.
 */
TEST_F(ServerTransportParameters, RejectedClientSeesConnectionRefused) {
  serverTs_.rejectWithConnectionRefused = true;
  rejectNewConnections_ = [](const quic::SocketAddress&) { return true; };
  startServer();
  client_ = createQuicClient();

  std::optional<QuicErrorCode> error;
  EXPECT_CALL(clientSetupCb_, onConnectionSetupError(_))
      .WillOnce([&](QuicError err) { error = err.code; });
  client_->start(&clientSetupCb_, &clientConnCb_);
  ASSERT_TRUE(waitUntil([&] { return error.has_value(); }));
  // SERVER_BUSY is mvfst's name for CONNECTION_REFUSED (0x02).
  EXPECT_EQ(*error, QuicErrorCode(TransportErrorCode::SERVER_BUSY));
  EXPECT_EQ(serverCapture_->get(), nullptr);
}

// The ClientHello spans two Initials, and the server starts rejecting after the
// first one.
TEST_F(ServerTransportParameters, RejectKeepsConnectionInHandshake) {
  serverTs_.rejectWithConnectionRefused = true;
  std::atomic<int> checks{0};
  rejectNewConnections_ = [&](const quic::SocketAddress&) {
    return checks.fetch_add(1) > 0;
  };
  startServer();
  auto clientCtx = quic::test::createClientCtx();
  auto alpns = clientCtx->getSupportedAlpns();
  for (char c = 'a'; c < 'i'; ++c) {
    alpns.emplace_back(200, c);
  }
  clientCtx->setSupportedAlpns(std::move(alpns));
  client_ = createQuicClient(std::move(clientCtx));
  clientConnect();
  EXPECT_EQ(checks.load(), 1);
}

TEST_F(ServerTransportParameters, InvariantlyAdvertisedParameters) {
  startServer();

  // create & connect client
  client_ = createQuicClient();
  clientConnect();

  // validate all the parameters we unconditionally advertise
  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());

  using _id = TransportParameterId;
  auto expectedParams = {
      _id::initial_max_stream_data_bidi_local,
      _id::initial_max_stream_data_bidi_remote,
      _id::initial_max_stream_data_uni,
      _id::initial_max_data,
      _id::initial_max_streams_bidi,
      _id::initial_max_streams_uni,
      _id::idle_timeout,
      _id::ack_delay_exponent,
      _id::max_packet_size,
      _id::stateless_reset_token,
      _id::active_connection_id_limit,
      _id::ack_receive_timestamps_enabled};

  // validate equality of expected params and params sent by server
  EXPECT_EQ(serverTransportParams->parameters.size(), expectedParams.size());
  for (auto paramId : expectedParams) {
    auto param = findParameter(serverTransportParams->parameters, paramId);
    EXPECT_NE(param, serverTransportParams->parameters.end());
  }
}

TEST_F(ServerTransportParameters, DatagramTestDisabled) {
  // turn off datagram support
  serverTs_.datagramConfig.enabled = false;
  startServer();

  // create & connect client
  client_ = createQuicClient();
  clientConnect();

  // validate no datagram support was advertised by server
  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());

  auto param = getIntegerParameter(
      TransportParameterId::max_datagram_frame_size,
      serverTransportParams->parameters);
  ASSERT_TRUE(param.has_value());
  EXPECT_FALSE(param.value().has_value());
}

TEST_F(ServerTransportParameters, DatagramTestEnabled) {
  // turn on datagram support
  serverTs_.datagramConfig.enabled = true;
  startServer();

  // create & connect client
  client_ = createQuicClient();
  clientConnect();

  // validate datagram support was advertised by server
  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());

  auto param = getIntegerParameter(
      TransportParameterId::max_datagram_frame_size,
      serverTransportParams->parameters);
  ASSERT_TRUE(param.has_value());
  CHECK(param.value().has_value());
  // also validate value because why not
  EXPECT_EQ(param.value(), kMaxDatagramFrameSize);
}

TEST_F(ServerTransportParameters, disableMigrationParam) {
  // turn off migration
  serverTs_.disableMigration = true;
  startServer();

  // create & connect client
  client_ = createQuicClient();
  clientConnect();
  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());

  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());

  // validate disable_migration parameter was rx'd
  auto it = findParameter(
      serverTransportParams->parameters,
      TransportParameterId::disable_migration);
  EXPECT_NE(it, serverTransportParams->parameters.end());
}

// draft-ietf-quic-receive-ts-02 end-to-end negotiation matrix. Each test
// configures client + server `TransportSettings`, runs the real handshake,
// and asserts the advertised TPs, the client's
// `negotiatedOutgoingAckReceiveTimestampsVersion`, and the client's
// `maybePeerReceiveTimestampsConfig`.

namespace {

constexpr uint64_t kTestTimestampsMax = 5;
// Matches `kDefaultReceiveTimestampsExponent` so the matrix runs against
// the production default.
constexpr uint64_t kTestTimestampsExponent = 3;

AckReceiveTimestampsConfig testAckRxTsConfig() {
  return AckReceiveTimestampsConfig{
      .maxReceiveTimestampsPerAck = kTestTimestampsMax,
      .receiveTimestampsExponent = kTestTimestampsExponent};
}

bool serverAdvertisedLegacyAckReceiveTimestamps(
    const ::quic::ServerTransportParameters& params) {
  auto it = findParameter(
      params.parameters, TransportParameterId::ack_receive_timestamps_enabled);
  return it != params.parameters.end();
}

bool serverAdvertisedDraft02AckReceiveTimestamps(
    const ::quic::ServerTransportParameters& params) {
  auto it = findParameter(
      params.parameters,
      TransportParameterId::draft_02_max_receive_timestamps_per_ack);
  return it != params.parameters.end();
}

} // namespace

// Scenario A: both endpoints advertise legacy + draft-02. Negotiated
// outgoing version is draft-02 (higher-priority wire format when both
// available).
TEST_F(
    ServerTransportParameters,
    AckRxTsBothEndpointsDualAdvertiseNegotiatesDraft02) {
  serverTs_.enableIetfAckReceiveTimestamps = true;
  serverTs_.advertiseLegacyAckReceiveTimestamps = true;
  serverTs_.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  startServer();

  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.enableIetfAckReceiveTimestamps = true;
  clientTs.advertiseLegacyAckReceiveTimestamps = true;
  clientTs.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());
  EXPECT_TRUE(
      serverAdvertisedLegacyAckReceiveTimestamps(*serverTransportParams));
  EXPECT_TRUE(
      serverAdvertisedDraft02AckReceiveTimestamps(*serverTransportParams));
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::DraftIetf02);
  ASSERT_TRUE(clientConn->maybePeerReceiveTimestampsConfig.has_value());
  EXPECT_EQ(
      clientConn->maybePeerReceiveTimestampsConfig->version,
      AckReceiveTimestampsVersion::DraftIetf02);

  auto serverConn = snapshotServerConnState();
  ASSERT_TRUE(serverConn.hasConn);
  EXPECT_EQ(
      serverConn.negotiatedOutgoing, AckReceiveTimestampsVersion::DraftIetf02);
  ASSERT_TRUE(serverConn.hasPeerConfig);
  EXPECT_EQ(
      serverConn.peerConfigVersion, AckReceiveTimestampsVersion::DraftIetf02);
}

// Scenario B: dual-advertise client + legacy-only server. The server did not
// advertise draft-02, and the client's `enableIetf` stops it from sending
// legacy timestamps, so the client sends none. The client advertised
// draft-02, so the server sends draft-02 timestamps. Connection succeeds.
TEST_F(
    ServerTransportParameters,
    AckRxTsDualAdvertiseClientLegacyServerOnlyServerSendsDraft02) {
  serverTs_.enableIetfAckReceiveTimestamps = false;
  serverTs_.advertiseLegacyAckReceiveTimestamps = true;
  serverTs_.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  startServer();

  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.enableIetfAckReceiveTimestamps = true;
  clientTs.advertiseLegacyAckReceiveTimestamps = true;
  clientTs.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());
  EXPECT_TRUE(
      serverAdvertisedLegacyAckReceiveTimestamps(*serverTransportParams));
  EXPECT_FALSE(
      serverAdvertisedDraft02AckReceiveTimestamps(*serverTransportParams));
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::None);
  ASSERT_TRUE(clientConn->maybePeerReceiveTimestampsConfig.has_value());
  EXPECT_EQ(
      clientConn->maybePeerReceiveTimestampsConfig->version,
      AckReceiveTimestampsVersion::LegacyMvfst);

  // Server side: client advertised both formats, and the server's
  // `sendDraft02` (default true) picks draft-02 even though the server does
  // not advertise it.
  auto serverConn = snapshotServerConnState();
  ASSERT_TRUE(serverConn.hasConn);
  EXPECT_EQ(
      serverConn.negotiatedOutgoing, AckReceiveTimestampsVersion::DraftIetf02);
  ASSERT_TRUE(serverConn.hasPeerConfig);
  EXPECT_EQ(
      serverConn.peerConfigVersion, AckReceiveTimestampsVersion::DraftIetf02);
}

// Scenario C: client advertises only draft-02 (legacy off); server
// advertises only legacy. No overlapping wire format, so no negotiated
// outgoing version and no timestamp frames. The client-side peer config is
// populated from the server's legacy TPs, but the outgoing-version branch
// in `updateNegotiatedAckFeatures` requires
// `advertiseLegacyAckReceiveTimestamps` locally. Receive-path gate coverage
// is tracked in Task #21 and Task #29.
TEST_F(
    ServerTransportParameters,
    AckRxTsClientLegacyOffServerLegacyNegotiatesNone) {
  serverTs_.enableIetfAckReceiveTimestamps = false;
  serverTs_.advertiseLegacyAckReceiveTimestamps = true;
  serverTs_.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  startServer();

  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.enableIetfAckReceiveTimestamps = true;
  clientTs.advertiseLegacyAckReceiveTimestamps = false;
  clientTs.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::None);
  ASSERT_TRUE(clientConn->maybePeerReceiveTimestampsConfig.has_value());
  EXPECT_EQ(
      clientConn->maybePeerReceiveTimestampsConfig->version,
      AckReceiveTimestampsVersion::LegacyMvfst);
  EXPECT_EQ(
      clientConn->maybePeerReceiveTimestampsConfig->maxReceiveTimestampsPerAck,
      kTestTimestampsMax);
}

// Scenario D: legacy-only client + dual-advertise server. The client does
// not advertise draft-02, but it sends draft-02 timestamps because the server
// asked for them and `sendDraft02` defaults to true. The server only sees the
// client's legacy advertise, and its `enableIetf` stops it from sending
// legacy timestamps, so the server sends none.
TEST_F(
    ServerTransportParameters,
    AckRxTsLegacyClientDualAdvertiseServerOnlyClientSendsDraft02) {
  serverTs_.enableIetfAckReceiveTimestamps = true;
  serverTs_.advertiseLegacyAckReceiveTimestamps = true;
  serverTs_.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  startServer();

  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.enableIetfAckReceiveTimestamps = false;
  clientTs.advertiseLegacyAckReceiveTimestamps = true;
  clientTs.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::DraftIetf02);
  ASSERT_TRUE(clientConn->maybePeerReceiveTimestampsConfig.has_value());
  EXPECT_EQ(
      clientConn->maybePeerReceiveTimestampsConfig->version,
      AckReceiveTimestampsVersion::DraftIetf02);

  auto serverConn = snapshotServerConnState();
  ASSERT_TRUE(serverConn.hasConn);
  EXPECT_EQ(serverConn.negotiatedOutgoing, AckReceiveTimestampsVersion::None);
  ASSERT_TRUE(serverConn.hasPeerConfig);
  EXPECT_EQ(
      serverConn.peerConfigVersion, AckReceiveTimestampsVersion::LegacyMvfst);
}

// Scenario E: neither side advertises receive timestamps. Negotiated
// outgoing version stays None and no peer config is populated.
TEST_F(ServerTransportParameters, AckRxTsBothEndpointsDisabledNoNegotiation) {
  serverTs_.advertiseLegacyAckReceiveTimestamps = false;
  serverTs_.enableIetfAckReceiveTimestamps = false;
  startServer();
  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.advertiseLegacyAckReceiveTimestamps = false;
  clientTs.enableIetfAckReceiveTimestamps = false;
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());
  EXPECT_FALSE(
      serverAdvertisedLegacyAckReceiveTimestamps(*serverTransportParams));
  EXPECT_FALSE(
      serverAdvertisedDraft02AckReceiveTimestamps(*serverTransportParams));
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::None);
  EXPECT_FALSE(clientConn->maybePeerReceiveTimestampsConfig.has_value());

  auto serverConn = snapshotServerConnState();
  ASSERT_TRUE(serverConn.hasConn);
  EXPECT_EQ(serverConn.negotiatedOutgoing, AckReceiveTimestampsVersion::None);
  EXPECT_FALSE(serverConn.hasPeerConfig);
}

// draft-ietf-quic-receive-ts-02 spec: negotiation is ONE-WAY per direction.
// Endpoint A's outbound (A sending ACK_RECEIVE_TIMESTAMPS frames to B)
// is governed by B's advertisement that B wants timestamps. A's OWN
// advertisement governs only the B->A direction, independently. A sends only
// with `sendDraft02` and a local receive timestamps config.

// Client advertises draft-02 (asking for timestamps from server); server
// does NOT advertise. Expected: server sends timestamps to client; client
// does not send timestamps to server.
TEST_F(
    ServerTransportParameters,
    AckRxTsDraft02OneWayClientAdvertisesServerDoesNot) {
  // Server: enableIetf and legacy off, so the server advertises NO timestamp
  // TPs, but it has the local config that sending needs.
  serverTs_.enableIetfAckReceiveTimestamps = false;
  serverTs_.advertiseLegacyAckReceiveTimestamps = false;
  serverTs_.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  startServer();

  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.enableIetfAckReceiveTimestamps = true;
  clientTs.advertiseLegacyAckReceiveTimestamps = false;
  clientTs.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());
  // Server advertised nothing.
  EXPECT_FALSE(
      serverAdvertisedLegacyAckReceiveTimestamps(*serverTransportParams));
  EXPECT_FALSE(
      serverAdvertisedDraft02AckReceiveTimestamps(*serverTransportParams));
  // Client did not see any peer-receive-timestamps TPs.
  EXPECT_FALSE(clientConn->maybePeerReceiveTimestampsConfig.has_value());
  // Client's outbound stays None (server did not ask for timestamps).
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::None);

  auto serverConn = snapshotServerConnState();
  ASSERT_TRUE(serverConn.hasConn);
  // Server saw client's draft-02 advertisement.
  ASSERT_TRUE(serverConn.hasPeerConfig);
  EXPECT_EQ(
      serverConn.peerConfigVersion, AckReceiveTimestampsVersion::DraftIetf02);
  // Server's outbound is DraftIetf02 even though server itself did not
  // advertise: spec-conformant one-way negotiation.
  EXPECT_EQ(
      serverConn.negotiatedOutgoing, AckReceiveTimestampsVersion::DraftIetf02);
}

// Inverse: server advertises, client does not.
TEST_F(
    ServerTransportParameters,
    AckRxTsDraft02OneWayServerAdvertisesClientDoesNot) {
  serverTs_.enableIetfAckReceiveTimestamps = true;
  serverTs_.advertiseLegacyAckReceiveTimestamps = false;
  serverTs_.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  startServer();

  // Client: enableIetf and legacy off, so the client advertises NO timestamp
  // TPs, but it has the local config that sending needs.
  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.enableIetfAckReceiveTimestamps = false;
  clientTs.advertiseLegacyAckReceiveTimestamps = false;
  clientTs.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  const auto& serverTransportParams =
      clientConn->clientHandshakeLayer->getServerTransportParams();
  CHECK(serverTransportParams.has_value());
  EXPECT_FALSE(
      serverAdvertisedLegacyAckReceiveTimestamps(*serverTransportParams));
  EXPECT_TRUE(
      serverAdvertisedDraft02AckReceiveTimestamps(*serverTransportParams));
  // Client saw server's draft-02 advertisement.
  ASSERT_TRUE(clientConn->maybePeerReceiveTimestampsConfig.has_value());
  EXPECT_EQ(
      clientConn->maybePeerReceiveTimestampsConfig->version,
      AckReceiveTimestampsVersion::DraftIetf02);
  // Client's outbound is DraftIetf02 even though client itself did not
  // advertise: spec-conformant one-way negotiation.
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::DraftIetf02);

  auto serverConn = snapshotServerConnState();
  ASSERT_TRUE(serverConn.hasConn);
  // Server did not see any peer-receive-timestamps TPs from client.
  EXPECT_FALSE(serverConn.hasPeerConfig);
  // Server's outbound stays None.
  EXPECT_EQ(serverConn.negotiatedOutgoing, AckReceiveTimestampsVersion::None);
}

// Server advertises draft-02, but the client has no local receive timestamps
// config, so it sends none even though `sendDraft02` defaults to true.
TEST_F(
    ServerTransportParameters,
    AckRxTsDraft02ClientWithoutConfigDoesNotSend) {
  serverTs_.enableIetfAckReceiveTimestamps = true;
  serverTs_.advertiseLegacyAckReceiveTimestamps = true;
  serverTs_.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  startServer();

  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.maybeAckReceiveTimestampsConfigSentToPeer = std::nullopt;
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  ASSERT_TRUE(clientConn->maybePeerReceiveTimestampsConfig.has_value());
  EXPECT_EQ(
      clientConn->maybePeerReceiveTimestampsConfig->version,
      AckReceiveTimestampsVersion::DraftIetf02);
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::None);
}

// Both endpoints advertise + enableIetf, but client opts out of sending via
// `sendDraft02AckReceiveTimestamps=false`. Asymmetric outcome: server still
// sends draft-02 to client (client advertised); client does NOT send to
// server (operator opt-out, independent of advertisement).
TEST_F(
    ServerTransportParameters,
    AckRxTsDraft02SendDisabledClientReceivesNoSend) {
  serverTs_.enableIetfAckReceiveTimestamps = true;
  serverTs_.advertiseLegacyAckReceiveTimestamps = false;
  serverTs_.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  // server's sendDraft02AckReceiveTimestamps defaults to true.
  startServer();

  client_ = createQuicClient();
  auto clientTs = client_->getTransportSettings();
  clientTs.enableIetfAckReceiveTimestamps = true;
  clientTs.advertiseLegacyAckReceiveTimestamps = false;
  clientTs.maybeAckReceiveTimestampsConfigSentToPeer = testAckRxTsConfig();
  clientTs.sendDraft02AckReceiveTimestamps = false;
  client_->setTransportSettings(std::move(clientTs));
  clientConnect();

  auto clientConn =
      dynamic_cast<const QuicClientConnectionState*>(client_->getState());
  // The client does not send draft-02 and the server did not advertise
  // legacy, so the client has no peer config to send with.
  EXPECT_FALSE(clientConn->maybePeerReceiveTimestampsConfig.has_value());
  // Client's outbound is None: operator opt-out via sendDraft02 = false.
  EXPECT_EQ(
      clientConn->negotiatedOutgoingAckReceiveTimestampsVersion,
      AckReceiveTimestampsVersion::None);

  auto serverConn = snapshotServerConnState();
  ASSERT_TRUE(serverConn.hasConn);
  ASSERT_TRUE(serverConn.hasPeerConfig);
  EXPECT_EQ(
      serverConn.peerConfigVersion, AckReceiveTimestampsVersion::DraftIetf02);
  // Server's outbound stays DraftIetf02: client advertised, server's
  // sendDraft02 defaults to true.
  EXPECT_EQ(
      serverConn.negotiatedOutgoing, AckReceiveTimestampsVersion::DraftIetf02);
}

} // namespace quic::test
