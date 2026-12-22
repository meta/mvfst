/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/io/async/AsyncUDPSocket.h>
#include <folly/io/async/EventBase.h>
#include <quic/api/QuicBatchWriter.h>
#include <quic/api/QuicTransportBase.h>
#include <quic/api/QuicTransportFunctions.h>
#include <quic/codec/ConnectionIdAlgo.h>
#include <quic/common/TransportKnobs.h>
#include <quic/common/events/FollyQuicEventBase.h>
#include <quic/common/udpsocket/FollyQuicAsyncUDPSocket.h>
#include <quic/congestion_control/CongestionControllerFactory.h>
#include <quic/handshake/HandshakeLayer.h>
#include <quic/server/handshake/ServerTransportParametersExtension.h>
#include <quic/server/state/ServerConnectionIdRejector.h>
#include <quic/server/state/ServerStateMachine.h>
#include <quic/state/QuicTransportStatsCallback.h>

#include <folly/io/async/AsyncTransportCertificate.h>

#include <fizz/record/Types.h>

namespace quic {

struct ServerAcceptParams {
  TransportSettings transportSettings;
  const std::vector<QuicVersion>& supportedVersions;
  const SocketAddress& originalPeerAddress;
  bool validNewToken{false};
  const Optional<ConnectionId>& clientConnectionId;
  const ConnectionId& clientChosenDestConnectionId;
  ServerConnectionIdParams serverConnectionIdParams;
  ConnectionIdAlgo* connIdAlgo{nullptr};
  ServerConnectionIdRejector* connIdRejector{nullptr};
  BufAccessor* bufAccessor{nullptr};
  const QuicTimer::SharedPtr& pacingTimer;
  QuicTransportStatsCallback* statsCallback{nullptr};
  // Sends the batches that the worker's connections leave in bufAccessor.
  std::shared_ptr<SharedWriteBatch> sharedWriteBatch;
};

struct CipherInfo {
  TrafficKey trafficKey;
  fizz::CipherSuite cipherSuite;
  BufPtr packetProtectionKey;
};

class QuicServerTransport
    : public QuicTransportBase,
      public ServerHandshake::HandshakeCallback,
      public QuicPathManager::PathValidationCallback,
      public SharedWriteBatchClient,
      public std::enable_shared_from_this<QuicServerTransport> {
 public:
  using Ptr = std::shared_ptr<QuicServerTransport>;
  using Ref = const QuicServerTransport&;
  using SourceIdentity = std::pair<quic::SocketAddress, ConnectionId>;

  class RoutingCallback {
   public:
    virtual ~RoutingCallback() = default;

    // Called when a connection id is available
    virtual void onConnectionIdAvailable(
        Ptr transport,
        ConnectionId id) noexcept = 0;

    virtual void onConnectionIdRetired(
        Ref transport,
        ConnectionId id) noexcept = 0;

    // Called when a connection id is bound and ip address should not
    // be used any more for routing.
    virtual void onConnectionIdBound(Ptr transport) noexcept = 0;

    // Called when the connection is finished and needs to be Unbound.
    virtual void onConnectionUnbound(
        QuicServerTransport* transport,
        const SourceIdentity& address,
        const std::vector<ConnectionIdData>& connectionIdData) noexcept = 0;
  };

  class HandshakeFinishedCallback {
   public:
    virtual ~HandshakeFinishedCallback() = default;

    virtual void onHandshakeFinished() noexcept = 0;

    virtual void onHandshakeUnfinished() noexcept = 0;
  };

  static QuicServerTransport::Ptr make(
      folly::EventBase* evb,
      std::unique_ptr<FollyAsyncUDPSocketAlias> sock,
      const folly::MaybeManagedPtr<ConnectionSetupCallback>& connSetupCb,
      const folly::MaybeManagedPtr<ConnectionCallback>& connStreamsCb,
      std::shared_ptr<const fizz::server::FizzServerContext> ctx,
      bool useConnectionEndWithErrorCallback = false);

  QuicServerTransport(
      std::shared_ptr<QuicEventBase> evb,
      std::unique_ptr<QuicAsyncUDPSocket> sock,
      folly::MaybeManagedPtr<ConnectionSetupCallback> connSetupCb,
      folly::MaybeManagedPtr<ConnectionCallback> connStreamsCb,
      std::shared_ptr<const fizz::server::FizzServerContext> ctx,
      std::unique_ptr<CryptoFactory> cryptoFactory = nullptr,
      bool useConnectionEndWithErrorCallback = false);

  // Testing only API:
  QuicServerTransport(
      std::shared_ptr<QuicEventBase> evb,
      std::unique_ptr<QuicAsyncUDPSocket> sock,
      folly::MaybeManagedPtr<ConnectionSetupCallback> connSetupCb,
      folly::MaybeManagedPtr<ConnectionCallback> connStreamsCb,
      std::shared_ptr<const fizz::server::FizzServerContext> ctx,
      std::unique_ptr<CryptoFactory> cryptoFactory,
      PacketNum startingPacketNum);

  ~QuicServerTransport() override;

  virtual void setRoutingCallback(RoutingCallback* callback) noexcept;

  virtual void setHandshakeFinishedCallback(
      HandshakeFinishedCallback* callback) noexcept;

  virtual void setOriginalPeerAddress(const quic::SocketAddress& addr);

  virtual void setServerConnectionIdParams(
      ServerConnectionIdParams params) noexcept;

  /**
   * Set callback for various transport stats (such as packet received, dropped
   * etc).
   */
  virtual void setTransportStatsCallback(
      QuicTransportStatsCallback* statsCallback) noexcept;

  /**
   * Set ConnectionIdAlgo implementation to encode and decode ConnectionId with
   * various info, such as routing related info.
   */
  virtual void setConnectionIdAlgo(ConnectionIdAlgo* connIdAlgo) noexcept;

  void setServerConnectionIdRejector(
      ServerConnectionIdRejector* connIdRejector) noexcept;

  virtual void setClientConnectionId(const ConnectionId& clientConnectionId);

  void setClientChosenDestConnectionId(const ConnectionId& serverCid);

  // Original destination connection id recovered from the retry token in the
  // client's Initial. Must be set before the transport processes that Initial.
  void setRetryOriginalDstConnId(const ConnectionId& originalDstConnId);

  /*
   * Set a callback to validate whether a specific transport knob parameter
   * is allowed to be registered.
   */
  using ShouldRegisterKnobParamHandlerFn =
      std::function<bool(TransportKnobParamId)>;
  virtual void setShouldRegisterKnobParamHandlerFn(
      ShouldRegisterKnobParamHandlerFn fn);

  using QuicExperimentHandlerFn =
      std::function<void(QuicConnectionStateBase&, uint16_t)>;
  void setQuicExperimentHandlerFn(QuicExperimentHandlerFn fn);

  void verifiedClientAddress();

  // From QuicTransportBase
  quic::Expected<void, QuicError> onReadData(
      const quic::SocketAddress& localAddress,
      ReceivedUdpPacket&& udpPacket,
      ReadContext& readContext) override;
  quic::Expected<void, QuicError> writeData() override;
  void closeTransport() override;
  void unbindConnection() override;
  bool hasWriteCipher() const override;
  std::shared_ptr<QuicTransportBaseLite> sharedGuard() override;
  QuicConnectionStats getConnectionsStats() const override;

  const fizz::server::FizzServerContext& getCtx() {
    return *ctx_;
  }

  void configureForAccept(ServerAcceptParams&& params);

  virtual void accept(folly::Optional<QuicVersion> quicVersion = folly::none);

  virtual void setBufAccessor(BufAccessor* bufAccessor);

  const std::shared_ptr<const fizz::Cert> getPeerCertificate() const override;

  const std::shared_ptr<const fizz::Cert> getSelfCertificate() const override;

  virtual CipherInfo getOneRttCipherInfo() const;

  /*
   * Export the underlying TLS key material.
   * label is the label argument for the TLS exporter.
   * context is the context value argument for the TLS exporter.
   * keyLength is the length of the exported key.
   */
  Optional<std::vector<uint8_t>> getExportedKeyingMaterial(
      const std::string& label,
      const Optional<ByteRange>& context,
      uint16_t keyLength) const override {
    return serverConn_->serverHandshakeLayer->getExportedKeyingMaterial(
        label, context, keyLength);
  }

  Optional<Handshake::TLSSummary> getTLSSummary() const override {
    if (serverConn_->serverHandshakeLayer) {
      return serverConn_->serverHandshakeLayer->getTLSSummary();
    }
    return std::nullopt;
  }

  Optional<std::string> getSni();

  /* Log a collection of statistics that are meant to be sampled consistently
   * over time, rather than driven by transport events.
   */
  void logTimeBasedStats() const;

  Optional<std::vector<TransportParameter>> getPeerTransportParams()
      const override;

  void setCongestionControl(CongestionControlType type) override;

 protected:
  // From QuicSocket
  SocketObserverContainer* getSocketObserverContainer() const override {
    return wrappedObserverContainer_.getPtr();
  }

  // From ServerHandshake::HandshakeCallback
  void onCryptoEventAvailable() noexcept override;

  void onTransportKnobs(BufPtr knobBlob) override;

  void handleTransportKnobParams(const TransportKnobParams& params);

  // Made it protected for testing purpose
  void registerTransportKnobParamHandler(
      uint64_t paramId,
      std::function<quic::Expected<void, QuicError>(
          QuicServerTransport&,
          TransportKnobParam::Val)>&& handler);

 private:
  class QuicEventBaseAsFollyExecutor : public folly::Executor {
   public:
    explicit QuicEventBaseAsFollyExecutor(quic::QuicEventBase* eventBase)
        : eventBase_(eventBase) {}

    void add(folly::Func f) override {
      eventBase_->runInLoop(std::move(f).asStdFunction());
    }

   private:
    quic::QuicEventBase* eventBase_;
  };

  void processPendingData(bool async);
  void maybeNotifyTransportReady();
  void maybeNotifyWriteCipherAvailable();
  void maybeNotifyConnectionIdRetired();
  void maybeNotifyConnectionIdBound();
  [[nodiscard]] quic::Expected<void, QuicError> maybeWriteNewSessionTicket();
  void maybeIssueConnectionIds();
  void maybeNotifyHandshakeFinished();
  bool hasReadCipher() const;
  void registerAllTransportKnobParamHandlers();
  bool shouldWriteNewSessionTicket();

  void onPathValidationResult(const PathInfo& pathInfo) override;

  void onSharedWriteError(int err) noexcept override;

  folly::Executor* getFollyEventbase() const {
    // TODO (jbeshay): handle nullptr
    if (auto* follyEvb{
            getEventBase()->getTypedEventBase<FollyQuicEventBase>()}) {
      return follyEvb->getBackingEventBase();
    } else {
      if (!eventBaseAsFollyExecutor_) {
        eventBaseAsFollyExecutor_.emplace(getEventBase().get());
      }
      return &*eventBaseAsFollyExecutor_;
    }
  }

 private:
  void detachSharedWriteBatch();

  RoutingCallback* routingCb_{nullptr};
  HandshakeFinishedCallback* handshakeFinishedCb_{nullptr};
  std::shared_ptr<const fizz::server::FizzServerContext> ctx_;
  // The worker owns the batch, and conn_->sharedWriteBatch points to it while
  // the connection is bound.
  std::weak_ptr<SharedWriteBatch> sharedWriteBatch_;
  bool notifiedRouting_{false};
  bool notifiedConnIdBound_{false};
  Optional<TimePoint> newSessionTicketWrittenTimestamp_;
  Optional<uint64_t> newSessionTicketWrittenCwndHint_;
  QuicServerConnectionState* serverConn_;
  folly::F14FastMap<
      uint64_t,
      std::function<quic::Expected<void, QuicError>(
          QuicServerTransport&,
          TransportKnobParam::Val)>>
      transportKnobParamHandlers_;
  ShouldRegisterKnobParamHandlerFn shouldRegisterKnobParamHandlerFn_;
  QuicExperimentHandlerFn quicExperimentHandlerFn_;
  bool quicExperimentApplied_{false};
  mutable std::optional<QuicEventBaseAsFollyExecutor> eventBaseAsFollyExecutor_;

  // Container of observers for the socket / transport.
  //
  // This member MUST be last in the list of members to ensure it is destroyed
  // first, before any other members are destroyed. This ensures that observers
  // can inspect any socket / transport state available through public methods
  // when destruction of the transport begins.
  const WrappedSocketObserverContainer wrappedObserverContainer_;
};
} // namespace quic
