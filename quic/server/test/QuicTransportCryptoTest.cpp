/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/fizz/client/test/QuicClientTransportTestUtil.h>
#include <quic/server/test/QuicServerTransportTestUtil.h>

using namespace testing;

namespace quic::test {

class QuicTransportCryptoTest : public QuicServerTransportTestBase {
 public:
  void SetUpChild() override {
    auto& conn = server->getNonConstConn();
    auto handshake =
        std::move(*getFizzServerContext()).makeServerHandshake(&conn);
    conn.serverHandshakeLayer = handshake.get();
    conn.handshakeLayer = std::move(handshake);
    fakeHandshake = nullptr;

    auto clientSocket = std::make_unique<NiceMock<MockAsyncUDPSocket>>(qEvb_);
    ON_CALL(*clientSocket, address()).WillByDefault(Return(clientAddr));
    EXPECT_CALL(*clientSocket, write(_, _, _))
        .WillRepeatedly(Invoke([&](const quic::SocketAddress&,
                                   const struct iovec* vec,
                                   size_t count) {
          clientWrites_.push_back(copyChain(folly::IOBuf::wrapIov(vec, count)));
          return getTotalIovecLen(vec, count);
        }));
    clientCtx_ = createClientCtx();
    auto context = FizzClientQuicHandshakeContext::Builder()
                       .setFizzClientContext(clientCtx_)
                       .setCertificateVerifier(createTestCertificateVerifier())
                       .build();
    client_ = std::make_shared<TestingQuicClientTransport>(
        qEvb_, std::move(clientSocket), std::move(context));
    client_->setSupportedVersions({QuicVersion::MVFST});
    client_->setHostname("Fizz");
    client_->addNewPeerAddress(serverAddr);
    clientConnectionId = client_->getConn().clientConnectionId;
    initialDestinationConnectionId =
        client_->getConn().initialDestinationConnectionId;
    server->setClientConnectionId(*clientConnectionId);
    server->setClientChosenDestConnectionId(*initialDestinationConnectionId);
    server->accept(QuicVersion::MVFST);
    setupClientReadCodec();
  }

  void startClient(bool split) {
    if (split) {
      // Additional ALPN offers make the real ClientHello span two datagrams.
      std::vector<std::string> alpns{"quic_test"};
      for (char c = 'a'; c <= 'f'; ++c) {
        alpns.emplace_back(200, c);
      }
      clientCtx_->setSupportedAlpns(std::move(alpns));
    }
    auto& clientConn = client_->getNonConstConn();
    clientConn.transportSettings.skipOneInNPacketSequenceNumber = 0;
    clientConn.ackStates.initialAckState->nextPacketNum = 0;
    getNonConstConn().transportSettings.skipOneInNPacketSequenceNumber = 0;
    getNonConstConn().ackStates.initialAckState->nextPacketNum = 0;
    client_->start(&clientSetupCallback_, &clientCallback_);
    loopForWrites();
    ASSERT_EQ(clientWrites_.size(), split ? 2 : 1);
  }

  void deliverInitial(size_t index, bool writes = true) {
    ReceivedUdpPacket packet(std::move(clientWrites_[index]));
    packet.timings.receiveTimePoint = Clock::now();
    deliverData(NetworkData(std::move(packet)), writes);
  }

  void expectInitialAck(PacketNum first, PacketNum last, bool withCrypto) {
    ASSERT_FALSE(serverWrites.empty());
    auto queue = bufToQueue(copyChain(serverWrites.front()->clone()));
    AckStates ackStates;
    auto result = clientReadCodec->parsePacket(queue, ackStates);
    auto packet = result.regularPacket();
    ASSERT_NE(packet, nullptr);
    EXPECT_EQ(
        packet->header.getPacketNumberSpace(), PacketNumberSpace::Initial);
    bool hasCrypto = false;
    const ReadAckFrame* ack = nullptr;
    for (const auto& frame : packet->frames) {
      if (frame.asReadCryptoFrame()) {
        hasCrypto = true;
      } else if (frame.asReadAckFrame()) {
        ack = frame.asReadAckFrame();
      }
    }
    EXPECT_EQ(hasCrypto, withCrypto);
    ASSERT_NE(ack, nullptr);
    ASSERT_EQ(ack->ackBlocks.size(), 1);
    EXPECT_EQ(ack->ackBlocks.front().startPacket, first);
    EXPECT_EQ(ack->ackBlocks.front().endPacket, last);
    const auto bytes = serverWrites.front()->computeChainDataLength();
    EXPECT_LE(
        getConn().lossState.totalBytesSent,
        3 * getConn().lossState.totalBytesRecvd);
    if (withCrypto) {
      EXPECT_GE(bytes, kMinInitialPacketSize);
      EXPECT_EQ(
          getConn().outstandings.packetCount[PacketNumberSpace::Initial], 1);
    } else {
      ASSERT_EQ(serverWrites.size(), 1);
      EXPECT_EQ(packet->frames.size(), 1);
      // Two 8-byte connection IDs, a 2-byte length, a 1-byte packet
      // number, a single ACK range and a 16-byte authentication tag.
      const auto delay = ack->ackDelay.count() >> kDefaultAckDelayExponent;
      EXPECT_EQ(bytes, 27 + 4 + QuicInteger(delay).getSize().value() + 16);
      EXPECT_EQ(getConn().lossState.totalBytesSent, bytes);
    }
  }

  void deliverServerWrites() {
    ASSERT_FALSE(serverWrites.empty());
    auto writes = std::move(serverWrites);
    serverWrites.clear();
    for (auto& packet : writes) {
      NetworkData data(ReceivedUdpPacket(std::move(packet)));
      data.setPeerAddressForAllPackets(serverAddr);
      client_->onNetworkData(clientAddr, std::move(data));
    }
  }

  void completeHandshake() {
    auto& conn = server->getNonConstConn();
    deliverClientWrites();
    deliverServerWrites();
    loopForWrites();
    ASSERT_EQ(
        client_->getConn().clientHandshakeLayer->getPhase(),
        ClientHandshake::Phase::OneRttKeysDerived);
    deliverClientWrites();
    ASSERT_EQ(
        conn.serverHandshakeLayer->getPhase(),
        ServerHandshake::Phase::Established);
    ASSERT_NE(conn.readCodec->getHandshakeReadCipher(), nullptr);
    ASSERT_NE(client_->getConn().handshakeWriteCipher, nullptr);
    ASSERT_FALSE(server->isClosed());
  }

  void TearDown() override {
    client_->closeNow(std::nullopt);
    server->closeNow(std::nullopt);
  }

  void deliverClientWrites() {
    ASSERT_FALSE(clientWrites_.empty());
    auto writes = std::move(clientWrites_);
    clientWrites_.clear();
    for (auto& packet : writes) {
      deliverData(std::move(packet));
    }
  }

  BufPtr makeClientHandshakePacket(uint64_t offset, const BufPtr& data) {
    const auto& conn = client_->getConn();
    auto packetNum =
        client_->getNonConstConn().ackStates.handshakeAckState->nextPacketNum++;
    ChainedByteRangeHead bytes(data);
    return packetToBufCleartext(
        createCryptoPacket(
            *conn.clientConnectionId,
            *conn.serverConnectionId,
            packetNum,
            QuicVersion::MVFST,
            ProtectionType::Handshake,
            bytes,
            *conn.handshakeWriteCipher,
            0,
            offset),
        *conn.handshakeWriteCipher,
        *conn.handshakeWriteHeaderCipher,
        packetNum);
  }

 protected:
  NiceMock<MockConnectionSetupCallback> clientSetupCallback_;
  NiceMock<MockConnectionCallback> clientCallback_;
  std::vector<BufPtr> clientWrites_;
  std::shared_ptr<fizz::client::FizzClientContext> clientCtx_;
  std::shared_ptr<TestingQuicClientTransport> client_;
};

TEST_F(QuicTransportCryptoTest, ClientHelloFirstInitialLost) {
  ASSERT_NO_FATAL_FAILURE(startClient(true));
  deliverInitial(1);
  ASSERT_NO_FATAL_FAILURE(expectInitialAck(1, 1, false));
  deliverServerWrites();
  const auto& loss = client_->getConn().lossState;
  EXPECT_GT(loss.srtt, 0us);
  EXPECT_TRUE(loss.lossTimes[PacketNumberSpace::Initial].has_value());
}

TEST_F(QuicTransportCryptoTest, ClientHelloSecondInitialLost) {
  // Leave enough room to distinguish a rescheduled PTO from timer rounding.
  client_->getNonConstConn().transportSettings.initialRtt = 5s;
  ASSERT_NO_FATAL_FAILURE(startClient(true));
  deliverInitial(0);
  ASSERT_NO_FATAL_FAILURE(expectInitialAck(0, 0, false));
  auto& timer = client_->lossTimeout();
  ASSERT_TRUE(timer.isTimerCallbackScheduled());
  const auto originalDeadline =
      Clock::now() + timer.getTimerCallbackTimeRemaining();
  deliverServerWrites();
  const auto& loss = client_->getConn().lossState;
  EXPECT_GT(loss.srtt, 0us);
  EXPECT_FALSE(loss.lossTimes[PacketNumberSpace::Initial].has_value());
  ASSERT_TRUE(timer.isTimerCallbackScheduled());
  EXPECT_EQ(loss.currentAlarmMethod, LossState::AlarmMethod::PTO);
  const auto newDeadline = Clock::now() + timer.getTimerCallbackTimeRemaining();
  EXPECT_LT(newDeadline + 1s, originalDeadline);
  EXPECT_EQ(
      client_->getConn().serverConnectionId, getConn().serverConnectionId);

  // Discard the original tail. Only the client's probe can complete the hello.
  clientWrites_.clear();
  timer.cancelTimerCallback();
  timer.timeoutExpired();
  loopForWrites();
  ASSERT_FALSE(clientWrites_.empty());
  completeHandshake();
}

TEST_F(QuicTransportCryptoTest, ClientHelloAckDoesNotTriggerImmediateProbe) {
  getNonConstConn().transportSettings.immediatelyRetransmitInitialPackets =
      true;
  ASSERT_NO_FATAL_FAILURE(startClient(true));
  deliverInitial(0);
  ASSERT_NO_FATAL_FAILURE(expectInitialAck(0, 0, false));
  serverWrites.clear();
  deliverInitial(1);
  size_t initialPackets = 0;
  size_t probes = 0;
  for (const auto& packet : getConn().outstandings.packets) {
    if (packet.packet.header.getPacketNumberSpace() !=
        PacketNumberSpace::Initial) {
      continue;
    }
    ++initialPackets;
    EXPECT_THAT(
        packet.packet.frames, Contains(Truly([](const QuicWriteFrame& frame) {
          return frame.asWriteCryptoFrame() != nullptr;
        })));
    if (packet.metadata.transmissionReason ==
        PacketTransmissionReason::ImmediateInitialProbe) {
      ++probes;
    }
  }
  EXPECT_EQ(initialPackets, 2);
  EXPECT_EQ(probes, 1);
}

TEST_F(QuicTransportCryptoTest, ClientHelloSingleInitial) {
  ASSERT_NO_FATAL_FAILURE(startClient(false));
  deliverInitial(0);
  expectInitialAck(0, 0, true);
  EXPECT_EQ(getConn().ackStates.initialAckState->nextPacketNum, 1);
}

TEST_F(QuicTransportCryptoTest, ClientHelloBatchedInitials) {
  ASSERT_NO_FATAL_FAILURE(startClient(true));
  deliverInitial(0, false);
  deliverInitial(1);
  expectInitialAck(0, 1, true);
  EXPECT_EQ(getConn().ackStates.initialAckState->nextPacketNum, 1);
}

TEST_F(QuicTransportCryptoTest, ClientHelloDelayedSecondInitial) {
  ASSERT_NO_FATAL_FAILURE(startClient(true));
  deliverInitial(0);
  ASSERT_NO_FATAL_FAILURE(expectInitialAck(0, 0, false));
  serverWrites.clear();
  deliverInitial(1);
  expectInitialAck(0, 1, true);
}

TEST_F(QuicTransportCryptoTest, ClientHelloAfterHelloRetryRequest) {
  clientCtx_->setDefaultShares({});
  ASSERT_NO_FATAL_FAILURE(startClient(true));
  deliverInitial(0, false);
  deliverInitial(1);
  ASSERT_NO_FATAL_FAILURE(expectInitialAck(0, 1, true));
  ASSERT_FALSE(getConn().handshakeWriteCipher);
  clientWrites_.clear();
  deliverServerWrites();
  loopForWrites();
  ASSERT_EQ(clientWrites_.size(), 2);
  deliverInitial(0);
  ASSERT_EQ(serverWrites.size(), 1);
  EXPECT_LT(
      serverWrites.front()->computeChainDataLength(), kMinInitialPacketSize);
  serverWrites.clear();
  deliverInitial(1);
  EXPECT_TRUE(getConn().handshakeWriteCipher);
}

TEST_F(QuicTransportCryptoTest, ClientHelloReorderedInitials) {
  ASSERT_NO_FATAL_FAILURE(startClient(true));
  deliverInitial(1);
  ASSERT_NO_FATAL_FAILURE(expectInitialAck(1, 1, false));
  serverWrites.clear();
  deliverInitial(0);
  expectInitialAck(0, 1, true);
}

TEST_F(
    QuicTransportCryptoTest,
    RejectNewHandshakeCryptoButAllowRetransmission) {
  ASSERT_NO_FATAL_FAILURE(startClient(false));
  ASSERT_NO_FATAL_FAILURE(completeHandshake());
  const auto& stream = server->getConn().cryptoState->handshakeStream;
  const auto consumed = stream.currentReadOffset;
  ASSERT_GT(consumed, 0);
  auto& retransmissions =
      client_->getNonConstConn()
          .cryptoState->handshakeStream.retransmissionBuffer;
  ASSERT_FALSE(retransmissions.empty());
  auto finished =
      folly::IOBuf::copyBuffer(retransmissions.begin()->second.data.toStr());
  ASSERT_EQ(finished->computeChainDataLength(), consumed);

  deliverData(makeClientHandshakePacket(0, finished));
  EXPECT_FALSE(server->isClosed());
  EXPECT_EQ(stream.currentReadOffset, consumed);
  EXPECT_TRUE(stream.readBuffer.empty());

  auto unexpected = folly::IOBuf::copyBuffer("unexpected crypto data");
  deliverDataWithoutErrorCheck(makeClientHandshakePacket(consumed, unexpected));
  EXPECT_TRUE(server->isClosed());
  ASSERT_TRUE(server->getConn().localConnectionError.has_value());
  EXPECT_EQ(
      server->getConn().localConnectionError->code,
      TransportErrorCode::PROTOCOL_VIOLATION);
}

} // namespace quic::test
