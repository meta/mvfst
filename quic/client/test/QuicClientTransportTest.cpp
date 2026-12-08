/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <gtest/gtest.h>
#include <quic/api/test/ApiMocks.h>
#include <quic/client/QuicClientTransport.h>
#include <quic/client/test/Mocks.h>
#include <quic/common/events/test/QuicEventBaseMock.h>
#include <quic/common/test/TestUtils.h>
#include <quic/common/udpsocket/test/QuicAsyncUDPSocketMock.h>
#include <array>

using namespace ::testing;

namespace quic::test {

class QuicClientTransportMock : public QuicClientTransport {
 public:
  QuicClientTransportMock(
      std::shared_ptr<QuicEventBase> evb,
      std::unique_ptr<QuicAsyncUDPSocket> socket,
      std::shared_ptr<ClientHandshakeFactory> handshakeFactory)
      : QuicTransportBaseLite(evb, std::move(socket)),
        QuicClientTransport(
            evb,
            nullptr /* Initialized through the QuicTransportBaseLite constructor
                     */
            ,
            handshakeFactory) {
    initializePathManagerState(*clientConn_);
  }

  void readWithRecvmsg(
      QuicAsyncUDPSocket& sock,
      uint64_t readBufferSize,
      uint16_t numPackets) {
    CHECK(
        !QuicClientTransport::readWithRecvmsg(sock, readBufferSize, numPackets)
             .hasError());
  }

  void readWithRecvmsgSinglePacketLoop(
      QuicAsyncUDPSocket& sock,
      uint64_t readBufferSize) {
    CHECK(!QuicClientTransport::readWithRecvmsgSinglePacketLoop(
               sock, readBufferSize)
               .hasError());
  }

  quic::Expected<void, QuicError> readWithRecvmsgSinglePacketLoopForTest(
      QuicAsyncUDPSocket& sock,
      uint64_t readBufferSize) {
    return QuicClientTransport::readWithRecvmsgSinglePacketLoop(
        sock, readBufferSize);
  }

  void setNumGROBuffers(uint32_t numGROBuffers) {
    numGROBuffers_ = numGROBuffers;
  }

  static constexpr size_t kSegmentBufferPeriodReads =
      RecvmmsgStorage::kPeriodReads;

  quic::Expected<void, QuicError> recvMmsgForTest(
      QuicAsyncUDPSocket& sock,
      uint64_t readBufferSize,
      uint16_t numPackets,
      NetworkData& networkData,
      size_t& totalData) {
    recvmmsgStorage_.resize(numPackets);
    return QuicClientTransport::recvMmsg(
        sock, readBufferSize, numPackets, networkData, totalData);
  }

  quic::Expected<void, QuicError> processPackets(
      const quic::SocketAddress& /*localAddress*/,
      NetworkData&& networkData) override {
    if (!networkData.getPackets().empty()) {
      server_ = networkData.getPackets().front().peerAddress;
    }
    networkDataVec_.push_back(std::move(networkData));
    return {};
  }

  QuicClientConnectionState* getClientConn() {
    return clientConn_;
  }

  std::vector<NetworkData> networkDataVec_;
  Optional<quic::SocketAddress> server_;
};

class QuicClientTransportTest : public Test {
 public:
  void SetUp() override {
    evb_ = std::make_shared<QuicEventBaseMock>();
    auto sock = std::make_unique<QuicAsyncUDPSocketMock>();
    sockPtr_ = sock.get();
    ON_CALL(*sock, setReuseAddr(_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, setAdditionalCmsgsFunc(_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, setDFAndTurnOffPMTU())
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, setErrMessageCallback(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, setTosOrTrafficClass(_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, init(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, applyOptions(testing::_, testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, bind(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, connect(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, close())
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, setGRO(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, getGRO()).WillByDefault(testing::Return(0));
    ON_CALL(*sock, getGSO()).WillByDefault(testing::Return(0));
    ON_CALL(*sock, setRecvTos(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, getRecvTos()).WillByDefault(testing::Return(false));
    ON_CALL(*sock, setCmsgs(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, appendCmsgs(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, getTimestamping()).WillByDefault(testing::Return(0));
    ON_CALL(*sock, setReusePort(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, setRcvBuf(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, setSndBuf(testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));
    ON_CALL(*sock, setFD(testing::_, testing::_))
        .WillByDefault(testing::Return(quic::Expected<void, QuicError>{}));

    mockFactory_ = std::make_shared<MockClientHandshakeFactory>();
    EXPECT_CALL(*mockFactory_, makeClientHandshakeImpl(_))
        .WillRepeatedly(Invoke(
            [&](QuicClientConnectionState* conn)
                -> std::unique_ptr<quic::ClientHandshake> {
              auto handshake = std::make_unique<MockClientHandshake>(conn);
              mockHandshake_ = handshake.get();
              return handshake;
            }));

    EXPECT_CALL(*sockPtr_, getLocalAddressFamily()).WillRepeatedly(Invoke([]() {
      return AF_INET6;
    }));

    quicClient_ = std::make_shared<QuicClientTransportMock>(
        evb_, std::move(sock), mockFactory_);
  }

  void TearDown() override {
    quicClient_->closeNow(std::nullopt);
  }

  std::shared_ptr<QuicEventBaseMock> evb_;
  std::shared_ptr<MockClientHandshakeFactory> mockFactory_;
  MockClientHandshake* mockHandshake_{nullptr};
  std::shared_ptr<QuicClientTransportMock> quicClient_;
  QuicAsyncUDPSocketMock* sockPtr_{nullptr};
};

TEST_F(QuicClientTransportTest, TestReadWithRecvmsg) {
  int numRecvmsgCalls = 0;
  EXPECT_CALL(*sockPtr_, recvmsg(_, _))
      .WillRepeatedly(Invoke([&](struct msghdr* /* msg */, int /* flags */) {
        ++numRecvmsgCalls;
        return numRecvmsgCalls > 1 ? 0 : 10;
      }));
  quicClient_->readWithRecvmsg(
      *sockPtr_, 1024 /* readBufferSize */, 128 /* numPackets */);
  EXPECT_EQ(quicClient_->networkDataVec_.size(), 1);
  EXPECT_EQ(quicClient_->networkDataVec_[0].getPackets().size(), 1);
}

TEST_F(QuicClientTransportTest, RecvMmsgGetsLocalAddressFamilyOnce) {
  constexpr uint16_t kNumPackets = 8;

  EXPECT_CALL(*sockPtr_, getLocalAddressFamily())
      .Times(1)
      .WillOnce(Return(AF_INET6));
  EXPECT_CALL(*sockPtr_, recvmmsg(_, kNumPackets, _, nullptr))
      .WillOnce(Return(0));

  NetworkData networkData;
  size_t totalData = 0;
  auto result = quicClient_->recvMmsgForTest(
      *sockPtr_,
      1024 /* readBufferSize */,
      kNumPackets,
      networkData,
      totalData);

  EXPECT_FALSE(result.hasError());
  EXPECT_TRUE(networkData.getPackets().empty());
  EXPECT_EQ(totalData, 0);
}

#ifdef FOLLY_HAVE_MSG_ERRQUEUE
namespace {
constexpr uint32_t kNumGROBuffers = 4;
constexpr uint16_t kSegmentBufferSize = 1500;

std::string makeDatagram(size_t size, size_t shift = 0) {
  std::string datagram(size, '\0');
  for (size_t i = 0; i < size; ++i) {
    datagram[i] = static_cast<char>('a' + (i + shift) % 26);
  }
  return datagram;
}

// Scatters a datagram over the iovecs of msg the way the kernel does: the
// bytes that do not fit are dropped, msg_len keeps the full length as with
// MSG_TRUNC, and a nonzero gro adds the GRO segment size.
int fillGroDatagram(
    struct mmsghdr& mmsg,
    const std::string& datagram,
    uint16_t gro) {
  auto& msg = mmsg.msg_hdr;
  size_t copied = 0;
  for (size_t k = 0; k < msg.msg_iovlen && copied < datagram.size(); ++k) {
    const auto len = std::min(msg.msg_iov[k].iov_len, datagram.size() - copied);
    memcpy(msg.msg_iov[k].iov_base, datagram.data() + copied, len);
    copied += len;
  }
  if (gro > 0) {
    auto* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_UDP;
    cmsg->cmsg_type = UDP_GRO;
    cmsg->cmsg_len = CMSG_LEN(sizeof(gro));
    memcpy(CMSG_DATA(cmsg), &gro, sizeof(gro));
    msg.msg_controllen = CMSG_SPACE(sizeof(gro));
  } else {
    msg.msg_controllen = 0;
  }
  sockaddr_in6 peer{};
  peer.sin6_family = AF_INET6;
  peer.sin6_port = htons(4433);
  peer.sin6_addr = in6addr_loopback;
  memcpy(msg.msg_name, &peer, sizeof(peer));
  msg.msg_namelen = sizeof(peer);
  mmsg.msg_len = datagram.size();
  return 1;
}

std::vector<std::string> packetContents(const NetworkData& networkData) {
  std::vector<std::string> contents;
  for (const auto& packet : networkData.getPackets()) {
    contents.push_back(packet.buf.front()->toString());
  }
  return contents;
}

std::vector<size_t> iovLengths(const struct mmsghdr& mmsg) {
  std::vector<size_t> lengths;
  for (size_t k = 0; k < mmsg.msg_hdr.msg_iovlen; ++k) {
    lengths.push_back(mmsg.msg_hdr.msg_iov[k].iov_len);
  }
  return lengths;
}

bool packetsOwnTheirBuffers(const NetworkData& networkData) {
  return std::all_of(
      networkData.getPackets().begin(),
      networkData.getPackets().end(),
      [](const auto& packet) {
        return !packet.buf.front()->isChained() &&
            !packet.buf.front()->isSharedOne();
      });
}
} // namespace

TEST_F(QuicClientTransportTest, RecvMmsgGroSegmentsUseSeparateBuffers) {
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const auto datagram = makeDatagram(2 * kSegmentBufferSize + 700);
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 1, _, nullptr))
      .WillOnce(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            return fillGroDatagram(msgs[0], datagram, kSegmentBufferSize);
          }));

  NetworkData networkData;
  size_t totalData = 0;
  ASSERT_FALSE(quicClient_
                   ->recvMmsgForTest(
                       *sockPtr_,
                       kSegmentBufferSize * kNumGROBuffers,
                       1 /* numPackets */,
                       networkData,
                       totalData)
                   .hasError());

  const std::vector<std::string> expected = {
      datagram.substr(0, kSegmentBufferSize),
      datagram.substr(kSegmentBufferSize, kSegmentBufferSize),
      datagram.substr(2 * kSegmentBufferSize)};
  EXPECT_EQ(packetContents(networkData), expected);
  EXPECT_TRUE(packetsOwnTheirBuffers(networkData));
  EXPECT_EQ(totalData, datagram.size());
}

TEST_F(QuicClientTransportTest, RecvMmsgNonGroDatagramsWithGroEnabled) {
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const auto small = makeDatagram(1200);
  const auto large = makeDatagram(kSegmentBufferSize + 100);
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 2, _, nullptr))
      .WillOnce(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            fillGroDatagram(msgs[0], small, 0 /* gro */);
            fillGroDatagram(msgs[1], large, 0 /* gro */);
            return 2;
          }));

  NetworkData networkData;
  size_t totalData = 0;
  ASSERT_FALSE(quicClient_
                   ->recvMmsgForTest(
                       *sockPtr_,
                       kSegmentBufferSize * kNumGROBuffers,
                       2 /* numPackets */,
                       networkData,
                       totalData)
                   .hasError());

  // The large datagram is longer than a segment buffer and is gathered.
  const std::vector<std::string> expected = {small, large};
  EXPECT_EQ(packetContents(networkData), expected);
  EXPECT_TRUE(packetsOwnTheirBuffers(networkData));
}

TEST_F(QuicClientTransportTest, RecvMmsgGroDatagramLargerThanIovecs) {
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const auto datagram = makeDatagram((kNumGROBuffers + 1) * kSegmentBufferSize);
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 1, _, nullptr))
      .WillOnce(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            return fillGroDatagram(msgs[0], datagram, kSegmentBufferSize);
          }));

  NetworkData networkData;
  size_t totalData = 0;
  ASSERT_FALSE(quicClient_
                   ->recvMmsgForTest(
                       *sockPtr_,
                       kSegmentBufferSize * kNumGROBuffers,
                       1 /* numPackets */,
                       networkData,
                       totalData)
                   .hasError());

  // The segment that did not fit in the iovecs is dropped.
  std::vector<std::string> expected;
  for (size_t k = 0; k < kNumGROBuffers; ++k) {
    expected.push_back(
        datagram.substr(k * kSegmentBufferSize, kSegmentBufferSize));
  }
  EXPECT_EQ(packetContents(networkData), expected);
  EXPECT_TRUE(packetsOwnTheirBuffers(networkData));
  EXPECT_EQ(totalData, kNumGROBuffers * kSegmentBufferSize);
}

TEST_F(QuicClientTransportTest, RecvMmsgReplacesOnlyConsumedSegmentBuffers) {
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  // The first datagram gives the slot three buffers. The second fills two of
  // them, and the third read replaces only those two.
  const std::array<std::string, 3> datagrams = {
      makeDatagram(3 * kSegmentBufferSize),
      makeDatagram(2 * kSegmentBufferSize, 7 /* shift */),
      makeDatagram(3 * kSegmentBufferSize, 13 /* shift */)};
  std::vector<std::vector<void*>> iovBases;
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 1, _, nullptr))
      .Times(3)
      .WillRepeatedly(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            auto& bases = iovBases.emplace_back();
            for (size_t k = 0; k < msgs[0].msg_hdr.msg_iovlen; ++k) {
              bases.push_back(msgs[0].msg_hdr.msg_iov[k].iov_base);
            }
            return fillGroDatagram(
                msgs[0], datagrams[iovBases.size() - 1], kSegmentBufferSize);
          }));

  // Each read's packets stay alive across the later reads, like packets that
  // the stream read buffer retains.
  std::array<NetworkData, 3> reads;
  for (auto& networkData : reads) {
    size_t totalData = 0;
    ASSERT_FALSE(quicClient_
                     ->recvMmsgForTest(
                         *sockPtr_,
                         kSegmentBufferSize * kNumGROBuffers,
                         1 /* numPackets */,
                         networkData,
                         totalData)
                     .hasError());
  }

  for (size_t read = 0; read < reads.size(); ++read) {
    SCOPED_TRACE(read);
    std::vector<std::string> expected;
    for (size_t offset = 0; offset < datagrams[read].size();
         offset += kSegmentBufferSize) {
      expected.push_back(datagrams[read].substr(offset, kSegmentBufferSize));
    }
    EXPECT_EQ(packetContents(reads[read]), expected);
    EXPECT_TRUE(packetsOwnTheirBuffers(reads[read]));
  }
  ASSERT_EQ(iovBases.size(), 3);
  // Three segment buffers and the overflow area.
  ASSERT_EQ(iovBases[1].size(), 4);
  ASSERT_EQ(iovBases[2].size(), 4);
  EXPECT_NE(iovBases[2][0], iovBases[1][0]);
  EXPECT_NE(iovBases[2][1], iovBases[1][1]);
  EXPECT_EQ(iovBases[2][2], iovBases[1][2]);
  EXPECT_EQ(iovBases[2][3], iovBases[1][3]);
}

TEST_F(QuicClientTransportTest, RecvMmsgGroAdoptsPeerSegmentSize) {
  constexpr uint16_t kPeerSegmentSize = 1000;
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const auto datagram = makeDatagram(2 * kPeerSegmentSize + 500);
  const std::vector<std::string> expected = {
      datagram.substr(0, kPeerSegmentSize),
      datagram.substr(kPeerSegmentSize, kPeerSegmentSize),
      datagram.substr(2 * kPeerSegmentSize)};
  std::vector<std::vector<size_t>> readIovLengths;
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 1, _, nullptr))
      .Times(2)
      .WillRepeatedly(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            readIovLengths.push_back(iovLengths(msgs[0]));
            return fillGroDatagram(msgs[0], datagram, kPeerSegmentSize);
          }));

  // The first datagram straddles the overflow area, which is laid out for our
  // own packets. The next read has a buffer per peer segment.
  for (int read = 0; read < 2; ++read) {
    SCOPED_TRACE(read);
    NetworkData networkData;
    size_t totalData = 0;
    ASSERT_FALSE(quicClient_
                     ->recvMmsgForTest(
                         *sockPtr_,
                         kSegmentBufferSize * kNumGROBuffers,
                         1 /* numPackets */,
                         networkData,
                         totalData)
                     .hasError());
    EXPECT_EQ(packetContents(networkData), expected);
    if (read == 1) {
      EXPECT_TRUE(packetsOwnTheirBuffers(networkData));
    }
  }
  const std::vector<std::vector<size_t>> expectedIovLengths = {
      {kNumGROBuffers * kSegmentBufferSize},
      {kPeerSegmentSize,
       kPeerSegmentSize,
       kPeerSegmentSize,
       kNumGROBuffers * kSegmentBufferSize - 3 * kPeerSegmentSize}};
  EXPECT_EQ(readIovLengths, expectedIovLengths);
}

TEST_F(QuicClientTransportTest, RecvMmsgGroKeepsCapacityAfterSmallSegments) {
  constexpr uint16_t kSmallSegment = 100;
  constexpr uint16_t kLargeSegment = 1252;
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const auto small = makeDatagram(2 * kSmallSegment);
  const auto large = makeDatagram(kNumGROBuffers * kLargeSegment, 1);
  const std::string* next = &small;
  uint16_t nextGro = kSmallSegment;
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 1, _, nullptr))
      .WillRepeatedly(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            return fillGroDatagram(msgs[0], *next, nextGro);
          }));
  auto read = [&]() {
    NetworkData networkData;
    size_t totalData = 0;
    EXPECT_FALSE(quicClient_
                     ->recvMmsgForTest(
                         *sockPtr_,
                         kSegmentBufferSize * kNumGROBuffers,
                         1 /* numPackets */,
                         networkData,
                         totalData)
                     .hasError());
    return networkData;
  };

  // The small datagram makes the client expect 100 byte segments, and a full
  // train of large packets still fits afterwards.
  read();
  next = &large;
  nextGro = kLargeSegment;
  std::vector<std::string> expected;
  for (size_t k = 0; k < kNumGROBuffers; ++k) {
    expected.push_back(large.substr(k * kLargeSegment, kLargeSegment));
  }
  EXPECT_EQ(packetContents(read()), expected);
}

TEST_F(QuicClientTransportTest, RecvMmsgNonGroDatagramRestoresSegmentSize) {
  constexpr uint16_t kSmallSegment = 100;
  constexpr uint16_t kFullSize = 1252;
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const auto small = makeDatagram(2 * kSmallSegment);
  const auto full = makeDatagram(kFullSize, 1);
  const std::string* next = &small;
  uint16_t nextGro = kSmallSegment;
  std::vector<size_t> firstIovLengths;
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 1, _, nullptr))
      .WillRepeatedly(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            firstIovLengths.push_back(msgs[0].msg_hdr.msg_iov[0].iov_len);
            return fillGroDatagram(msgs[0], *next, nextGro);
          }));
  auto read = [&]() {
    NetworkData networkData;
    size_t totalData = 0;
    EXPECT_FALSE(quicClient_
                     ->recvMmsgForTest(
                         *sockPtr_,
                         kSegmentBufferSize * kNumGROBuffers,
                         1 /* numPackets */,
                         networkData,
                         totalData)
                     .hasError());
    return networkData;
  };

  // Small GRO segments shrink the segment buffers. The first full-size
  // datagram without GRO does not fit and is gathered, and the next one gets a
  // buffer of its size.
  read();
  next = &full;
  nextGro = 0;
  const std::vector<std::string> expected = {full};
  EXPECT_EQ(packetContents(read()), expected);
  EXPECT_EQ(packetContents(read()), expected);
  ASSERT_EQ(firstIovLengths.size(), 3);
  EXPECT_EQ(firstIovLengths[1], kSmallSegment);
  EXPECT_EQ(firstIovLengths[2], kFullSize);
}

TEST_F(QuicClientTransportTest, RecvMmsgGroGathersFromBufferAndOverflow) {
  constexpr uint16_t kPeerSegmentSize = 1000;
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const auto small = makeDatagram(700);
  const auto peer = makeDatagram(2 * kPeerSegmentSize + 500);
  const std::string* next = &small;
  uint16_t gro = kSegmentBufferSize;
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 1, _, nullptr))
      .Times(2)
      .WillRepeatedly(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            return fillGroDatagram(msgs[0], *next, gro);
          }));
  NetworkData networkData;
  size_t totalData = 0;
  ASSERT_FALSE(quicClient_
                   ->recvMmsgForTest(
                       *sockPtr_,
                       kSegmentBufferSize * kNumGROBuffers,
                       1 /* numPackets */,
                       networkData,
                       totalData)
                   .hasError());

  // The slot now has one buffer. The peer's datagram fills it and continues
  // in the overflow area, and its segments straddle both.
  next = &peer;
  gro = kPeerSegmentSize;
  NetworkData peerData;
  ASSERT_FALSE(quicClient_
                   ->recvMmsgForTest(
                       *sockPtr_,
                       kSegmentBufferSize * kNumGROBuffers,
                       1 /* numPackets */,
                       peerData,
                       totalData)
                   .hasError());
  const std::vector<std::string> expected = {
      peer.substr(0, kPeerSegmentSize),
      peer.substr(kPeerSegmentSize, kPeerSegmentSize),
      peer.substr(2 * kPeerSegmentSize)};
  EXPECT_EQ(packetContents(peerData), expected);
}

TEST_F(QuicClientTransportTest, RecvMmsgGroKeepsTheSegmentBuffersItNeeds) {
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const auto small = makeDatagram(700);
  const auto large = makeDatagram(2 * kSegmentBufferSize + 700);
  const std::string* next = &small;
  std::vector<size_t> lastIovLengths;
  EXPECT_CALL(*sockPtr_, recvmmsg(_, 1, _, nullptr))
      .WillRepeatedly(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            lastIovLengths = iovLengths(msgs[0]);
            return fillGroDatagram(msgs[0], *next, kSegmentBufferSize);
          }));
  auto read = [&](const std::string& datagram) {
    next = &datagram;
    NetworkData networkData;
    size_t totalData = 0;
    EXPECT_FALSE(quicClient_
                     ->recvMmsgForTest(
                         *sockPtr_,
                         kSegmentBufferSize * kNumGROBuffers,
                         1 /* numPackets */,
                         networkData,
                         totalData)
                     .hasError());
    return networkData;
  };

  read(small);
  EXPECT_EQ(
      lastIovLengths,
      std::vector<size_t>({kNumGROBuffers * kSegmentBufferSize}));

  // One segment lands in the slot's buffer and the rest in the overflow area.
  auto networkData = read(large);
  EXPECT_EQ(
      lastIovLengths,
      std::vector<size_t>(
          {kSegmentBufferSize, (kNumGROBuffers - 1) * kSegmentBufferSize}));
  const std::vector<std::string> expected = {
      large.substr(0, kSegmentBufferSize),
      large.substr(kSegmentBufferSize, kSegmentBufferSize),
      large.substr(2 * kSegmentBufferSize)};
  EXPECT_EQ(packetContents(networkData), expected);
  EXPECT_TRUE(packetsOwnTheirBuffers(networkData));

  read(small);
  EXPECT_EQ(
      lastIovLengths,
      std::vector<size_t>(
          {kSegmentBufferSize,
           kSegmentBufferSize,
           kSegmentBufferSize,
           kSegmentBufferSize}));

  // Two periods of small datagrams after the large one leave the slot with
  // one buffer.
  for (size_t i = 0; i < 2 * QuicClientTransportMock::kSegmentBufferPeriodReads;
       ++i) {
    read(small);
  }
  EXPECT_EQ(
      lastIovLengths,
      std::vector<size_t>(
          {kSegmentBufferSize, (kNumGROBuffers - 1) * kSegmentBufferSize}));
}

TEST_F(QuicClientTransportTest, RecvMmsgPreparesOnlyTheSlotsTheLastReadFilled) {
  constexpr uint16_t kNumPackets = 3;
  // Stands in for state that only preparing the slot again overwrites.
  constexpr socklen_t kUntouchedNameLen = 1;
  quicClient_->setNumGROBuffers(kNumGROBuffers);
  EXPECT_CALL(*sockPtr_, getGRO()).WillRepeatedly(Return(1));
  const std::array<std::string, 3> datagrams = {
      makeDatagram(700),
      makeDatagram(800, 7 /* shift */),
      makeDatagram(2 * kSegmentBufferSize + 100, 13 /* shift */)};
  std::vector<socklen_t> nameLens;
  auto fill = [&](struct mmsghdr* msgs, size_t count) {
    nameLens.clear();
    for (uint16_t i = 0; i < kNumPackets; ++i) {
      nameLens.push_back(msgs[i].msg_hdr.msg_namelen);
    }
    for (size_t i = 0; i < count; ++i) {
      fillGroDatagram(msgs[i], datagrams[i], kSegmentBufferSize);
    }
    return static_cast<int>(count);
  };
  EXPECT_CALL(*sockPtr_, recvmmsg(_, kNumPackets, _, nullptr))
      .WillOnce(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            const auto filled = fill(msgs, 1);
            msgs[2].msg_hdr.msg_namelen = kUntouchedNameLen;
            return filled;
          }))
      .WillOnce(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            return fill(msgs, 2);
          }))
      .WillOnce(Invoke(
          [&](struct mmsghdr* msgs, unsigned int, unsigned int, timespec*) {
            return fill(msgs, 3);
          }));
  auto read = [&] {
    NetworkData networkData;
    size_t totalData = 0;
    EXPECT_FALSE(quicClient_
                     ->recvMmsgForTest(
                         *sockPtr_,
                         kSegmentBufferSize * kNumGROBuffers,
                         kNumPackets,
                         networkData,
                         totalData)
                     .hasError());
    return packetContents(networkData);
  };
  constexpr socklen_t kPrepared = sizeof(struct sockaddr_storage);

  EXPECT_EQ(read(), std::vector<std::string>({datagrams[0]}));
  EXPECT_EQ(nameLens, std::vector<socklen_t>(kNumPackets, kPrepared));

  // Only the slot the first read filled is prepared again.
  EXPECT_EQ(read(), std::vector<std::string>({datagrams[0], datagrams[1]}));
  EXPECT_EQ(
      nameLens,
      std::vector<socklen_t>({kPrepared, kPrepared, kUntouchedNameLen}));

  // The last slot still holds the buffers of the first read's preparation.
  const std::vector<std::string> expected = {
      datagrams[0],
      datagrams[1],
      datagrams[2].substr(0, kSegmentBufferSize),
      datagrams[2].substr(kSegmentBufferSize, kSegmentBufferSize),
      datagrams[2].substr(2 * kSegmentBufferSize)};
  EXPECT_EQ(read(), expected);
}
#endif

TEST_F(QuicClientTransportTest, TestReadWithRecvmsgSinglePacketLoop) {
  int numRecvmsgCalls = 0;
  const int numCallsExpected =
      quicClient_->getTransportSettings().maxRecvBatchSize;
  auto transportSettings = quicClient_->getTransportSettings();
  transportSettings.networkDataPerSocketRead = true;
  quicClient_->setTransportSettings(std::move(transportSettings));

  quicClient_->getClientConn()->oneRttWriteCipher = test::createNoOpAead();
  ASSERT_FALSE(quicClient_->getClientConn()
                   ->streamManager->setMaxLocalBidirectionalStreams(128)
                   .hasError());
  StreamId streamId = quicClient_->createBidirectionalStream().value();
  ASSERT_FALSE(
      quicClient_->writeChain(streamId, folly::IOBuf::copyBuffer("test"), false)
          .hasError());

  EXPECT_CALL(*sockPtr_, recvmsg(_, _))
      .WillRepeatedly(Invoke([&](struct msghdr* /* msg */, int /* flags */) {
        ++numRecvmsgCalls;
        return numRecvmsgCalls > numCallsExpected ? 0 : 42;
      }));
  quic::SocketAddress localAddress("::1", 12345);
  EXPECT_CALL(*sockPtr_, address())
      .WillOnce(
          Return(quic::Expected<quic::SocketAddress, QuicError>{localAddress}));
  // update WriteLooper() will call runInLoop() only once.
  EXPECT_CALL(*evb_, runInLoopWithCbPtr(_, _)).WillOnce(Return());
  quicClient_->readWithRecvmsgSinglePacketLoop(
      *sockPtr_, 1024 /* readBufferSize */);
  EXPECT_EQ(quicClient_->networkDataVec_.size(), numCallsExpected);
  for (const auto& networkData : quicClient_->networkDataVec_) {
    EXPECT_EQ(networkData.getPackets().size(), 1);
  }
  EXPECT_EQ(quicClient_->getReceivedUdpDatagramCount(), numCallsExpected);
}

TEST_F(
    QuicClientTransportTest,
    ReadWithRecvmsgSinglePacketLoopReturnsLocalAddressError) {
  EXPECT_CALL(*sockPtr_, recvmsg(_, _))
      .WillOnce(
          Invoke([](struct msghdr* /* msg */, int /* flags */) { return 42; }));
  EXPECT_CALL(*sockPtr_, address()).WillOnce(Invoke([] {
    return quic::make_unexpected(QuicError(
        QuicErrorCode(TransportErrorCode::INTERNAL_ERROR),
        "local address unavailable"));
  }));

  auto result = quicClient_->readWithRecvmsgSinglePacketLoopForTest(
      *sockPtr_, 1024 /* readBufferSize */);

  ASSERT_TRUE(result.hasError());
  EXPECT_EQ(result.error().code, TransportErrorCode::INTERNAL_ERROR);
  EXPECT_EQ(result.error().message, "local address unavailable");
}

TEST_F(QuicClientTransportTest, NoDoubleObserverContainer) {
  // Full transport owns the sole container; the Lite base must not create one.
  EXPECT_EQ(quicClient_->numObservers(), 0);
  MockObserver obs;
  EXPECT_TRUE(quicClient_->addObserver(&obs));
  EXPECT_EQ(quicClient_->numObservers(), 1);
  EXPECT_FALSE(quicClient_->getClientConn()->observerContainer.expired());
  EXPECT_TRUE(quicClient_->removeObserver(&obs));
  EXPECT_EQ(quicClient_->numObservers(), 0);
}

} // namespace quic::test
