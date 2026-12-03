/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <algorithm>
#include <array>

#include <folly/portability/GMock.h>
#include <folly/portability/GTest.h>

#include <fizz/crypto/aead/test/Mocks.h>
#include <quic/common/StringUtils.h>
#include <quic/common/test/TestUtils.h>
#include <quic/fizz/handshake/FizzCryptoFactory.h>
#include <quic/fizz/handshake/FizzPacketNumberCipher.h>
#include <quic/handshake/test/Mocks.h>

using namespace testing;

namespace quic::test {

class QuicFizzTestFactory : public QuicFizzFactory {
 public:
  ~QuicFizzTestFactory() override = default;

  fizz::Status makeAead(
      std::unique_ptr<fizz::Aead>& ret,
      fizz::Error& /* err */,
      fizz::CipherSuite) const override {
    ret = std::move(aead_);
    return fizz::Status::Success;
  }

  void setMockAead(std::unique_ptr<fizz::Aead> aead) {
    aead_ = std::move(aead);
  }

  mutable std::unique_ptr<fizz::Aead> aead_;
};

class FizzCryptoFactoryTest : public Test {
 public:
  std::unique_ptr<fizz::test::MockAead> createMockAead() {
    auto mockAead = std::make_unique<StrictMock<fizz::test::MockAead>>();
    EXPECT_CALL(*mockAead, _setKey(_)).WillOnce(Invoke([&](auto& trafficKey) {
      trafficKey_ = std::move(trafficKey);
    }));
    EXPECT_CALL(*mockAead, keyLength())
        .WillRepeatedly(Return(fizz::AESGCM128::kKeyLength));
    EXPECT_CALL(*mockAead, ivLength())
        .WillRepeatedly(Return(fizz::AESGCM128::kIVLength));
    // QUIC_DEFAULT_AEAD may read the key to pick an implementation.
    EXPECT_CALL(*mockAead, getKey()).Times(AnyNumber());
    return mockAead;
  }

  std::unique_ptr<MockPacketNumberCipher> createMockPacketNumberCipher() {
    auto mockPacketNumberCipher = std::make_unique<MockPacketNumberCipher>();
    EXPECT_CALL(*mockPacketNumberCipher, setKey(_))
        .WillOnce(Invoke([&](ByteRange key) -> quic::Expected<void, QuicError> {
          packetCipherKey_ = folly::IOBuf::copyBuffer(key);
          return {};
        }));
    EXPECT_CALL(*mockPacketNumberCipher, keyLength())
        .WillRepeatedly(Return(fizz::AESGCM128::kKeyLength));
    return mockPacketNumberCipher;
  }

  Optional<fizz::TrafficKey> trafficKey_;
  Optional<std::unique_ptr<folly::IOBuf>> packetCipherKey_;
};

TEST_F(FizzCryptoFactoryTest, TestV1ClearTextCipher) {
  // test vector taken from
  // https://datatracker.ietf.org/doc/html/rfc9001#appendix-A
  auto connidOpt = quic::unhexlify("8394c8f03e515708");
  CHECK(connidOpt.has_value()) << "Failed to unhexlify connection ID";
  auto connid = connidOpt.value();
  std::vector<uint8_t> destinationConnidVector;
  for (size_t i = 0; i < connid.size(); ++i) {
    destinationConnidVector.push_back(connid.data()[i]);
  }
  ConnectionId destinationConnid =
      ConnectionId::createAndMaybeCrash(destinationConnidVector);
  auto fizzFactory = std::make_shared<QuicFizzTestFactory>();
  fizzFactory->setMockAead(createMockAead());
  auto aead =
      FizzCryptoTestFactory(fizzFactory)
          .getClientInitialCipher(destinationConnid, QuicVersion::QUIC_V1);

  std::string expectedKey = "1f369613dd76d5467730efcbe3b1a22d";
  std::string expectedIv = "fa044b2f42a3fd3b46fb255c";
  auto trafficKeyHex = quic::hexlify(std::string(trafficKey_->key->coalesce()));
  auto trafficIvHex = quic::hexlify(std::string(trafficKey_->iv->coalesce()));
  EXPECT_EQ(trafficKeyHex, expectedKey);
  EXPECT_EQ(trafficIvHex, expectedIv);
}

TEST_F(FizzCryptoFactoryTest, TestPacketEncryptionKey) {
  FizzCryptoTestFactory cryptoFactory;
  cryptoFactory.setDefault();
  cryptoFactory.setMockPacketNumberCipher(createMockPacketNumberCipher());
  auto clientKey = std::vector<uint8_t>(
      {0x0c, 0x74, 0xbb, 0x95, 0xa1, 0x04, 0x8e, 0x52, 0xef, 0x3b, 0x72,
       0xe1, 0x28, 0x89, 0x35, 0x1c, 0xd7, 0x3a, 0x55, 0x0f, 0xb6, 0x2c,
       0x4b, 0xb0, 0x87, 0xe9, 0x15, 0xcc, 0xe9, 0x6c, 0xe3, 0xa0});
  auto expectedHex = "cd253a36ff93937c469384a823af6c56";
  auto packetCipher = cryptoFactory.makePacketNumberCipher(
      quic::ByteRange(clientKey.data(), clientKey.size()));
  auto secretHex =
      quic::hexlify(std::string(packetCipherKey_.value()->coalesce()));
  EXPECT_EQ(secretHex, expectedHex);

  // reset the cipher
  cryptoFactory.setMockPacketNumberCipher(createMockPacketNumberCipher());
  auto serverKey = std::vector<uint8_t>(
      {0x4c, 0x9e, 0xdf, 0x24, 0xb0, 0xe5, 0xe5, 0x06, 0xdd, 0x3b, 0xfa,
       0x4e, 0x0a, 0x03, 0x11, 0xe8, 0xc4, 0x1f, 0x35, 0x42, 0x73, 0xd8,
       0xcb, 0x49, 0xdd, 0xd8, 0x46, 0x41, 0x38, 0xd4, 0x7e, 0xc6});

  auto expectedKey2 = "2579d8696f85eda68d3502b65596586b";

  auto packetCipher2 = cryptoFactory.makePacketNumberCipher(
      quic::ByteRange(serverKey.data(), serverKey.size()));
  auto secretHex2 =
      quic::hexlify(std::string(packetCipherKey_.value()->coalesce()));
  EXPECT_EQ(secretHex2, expectedKey2);
}

// Whichever AES-128 implementation the build picks, its header protection
// masks match OpenSSL's.
TEST(FizzCryptoFactoryHeaderCipherTest, Aes128MasksMatchOpenSSL) {
  FizzCryptoFactory cryptoFactory;
  auto cipher = cryptoFactory.makePacketNumberCipher(
      fizz::CipherSuite::TLS_AES_128_GCM_SHA256);
  ASSERT_FALSE(cipher.hasError());
  FizzOpenSSLAes128PacketNumberCipher openssl;
  std::array<uint8_t, 16> key{};
  std::array<uint8_t, 16 * 5> samples{};
  for (size_t i = 0; i < key.size(); ++i) {
    key[i] = static_cast<uint8_t>(i * 7 + 3);
  }
  for (size_t i = 0; i < samples.size(); ++i) {
    samples[i] = static_cast<uint8_t>(i * 13 + 1);
  }
  ASSERT_FALSE((*cipher)->setKey(ByteRange(key.data(), key.size())).hasError());
  ASSERT_FALSE(openssl.setKey(ByteRange(key.data(), key.size())).hasError());

  std::array<uint8_t, samples.size()> masks{};
  std::array<uint8_t, samples.size()> expected{};
  ASSERT_FALSE((*cipher)
                   ->computeMasks(
                       ByteRange(samples.data(), samples.size()),
                       MutableByteRange(masks.data(), masks.size()))
                   .hasError());
  ASSERT_FALSE(openssl
                   .computeMasks(
                       ByteRange(samples.data(), samples.size()),
                       MutableByteRange(expected.data(), expected.size()))
                   .hasError());
  EXPECT_EQ(masks, expected);
  auto oneMask = (*cipher)->mask(ByteRange(samples.data(), 16));
  ASSERT_FALSE(oneMask.hasError());
  EXPECT_TRUE(std::equal(oneMask->begin(), oneMask->end(), expected.begin()));
}

} // namespace quic::test
