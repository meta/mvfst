/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <fizz/crypto/Utils.h>
#include <quic/fizz/handshake/FizzCryptoFactory.h>

#include <quic/handshake/HandshakeLayer.h>

#include QUIC_DEFAULT_AEAD_HEADER
#include QUIC_DEFAULT_PACKET_NUM_HEADER

#ifdef MVFST_HABERDASHERY_HEADER_PROTECTION
#include <quic/facebook/handshake/XSecAesPacketNumberCipher.h> // @manual // @fb-only
#endif

namespace quic {

#ifdef MVFST_HABERDASHERY_HEADER_PROTECTION
namespace {
bool haberdasheryAes128Supported() {
  static const bool supported = haberdashery::broadwell::Aes128::isSupported();
  return supported;
}
} // namespace
#endif

quic::Expected<BufPtr, QuicError> FizzCryptoFactory::makeInitialTrafficSecret(
    folly::StringPiece label,
    const ConnectionId& clientDestinationConnId,
    QuicVersion version) const {
  std::unique_ptr<fizz::KeyDerivation> deriver;
  fizz::Error err;
  FIZZ_THROW_ON_ERROR(
      fizzFactory_->makeKeyDeriver(
          deriver, err, fizz::CipherSuite::TLS_AES_128_GCM_SHA256),
      err);
  auto connIdRange = quic::ByteRange(
      clientDestinationConnId.data(), clientDestinationConnId.size());
  folly::StringPiece salt = getQuicVersionSalt(version);
  std::vector<uint8_t> initialSecret;
  FIZZ_THROW_ON_ERROR(
      deriver->hkdfExtract(initialSecret, err, salt, connIdRange), err);
  fizz::Buf trafficSecret;
  FIZZ_THROW_ON_ERROR(
      deriver->expandLabel(
          trafficSecret,
          err,
          ByteRange(initialSecret.data(), initialSecret.size()),
          label,
          BufHelpers::create(0),
          fizz::Sha256::HashLen),
      err);
  return trafficSecret;
}

quic::Expected<std::unique_ptr<Aead>, QuicError>
FizzCryptoFactory::makeInitialAead(
    folly::StringPiece label,
    const ConnectionId& clientDestinationConnId,
    QuicVersion version) const {
  auto trafficSecretResult =
      makeInitialTrafficSecret(label, clientDestinationConnId, version);
  if (!trafficSecretResult.has_value()) {
    return quic::make_unexpected(trafficSecretResult.error());
  }
  auto& trafficSecret = trafficSecretResult.value();

  std::unique_ptr<fizz::KeyDerivation> deriver;
  fizz::Error err;
  FIZZ_THROW_ON_ERROR(
      fizzFactory_->makeKeyDeriver(
          deriver, err, fizz::CipherSuite::TLS_AES_128_GCM_SHA256),
      err);

  std::unique_ptr<fizz::Aead> aead;
  FIZZ_THROW_ON_ERROR(
      fizzFactory_->makeAead(
          aead, err, fizz::CipherSuite::TLS_AES_128_GCM_SHA256),
      err);
  fizz::Buf key;
  FIZZ_THROW_ON_ERROR(
      deriver->expandLabel(
          key,
          err,
          trafficSecret->coalesce(),
          kQuicKeyLabel,
          BufHelpers::create(0),
          aead->keyLength()),
      err);
  fizz::Buf iv;
  FIZZ_THROW_ON_ERROR(
      deriver->expandLabel(
          iv,
          err,
          trafficSecret->coalesce(),
          kQuicIVLabel,
          BufHelpers::create(0),
          aead->ivLength()),
      err);

  fizz::TrafficKey trafficKey;
  trafficKey.key = std::move(key);
  trafficKey.iv = std::move(iv);
  FIZZ_THROW_ON_ERROR(aead->setKey(err, std::move(trafficKey)), err);
  return QUIC_DEFAULT_AEAD::wrap(std::move(aead));
}

quic::Expected<std::unique_ptr<PacketNumberCipher>, QuicError>
FizzCryptoFactory::makePacketNumberCipher(ByteRange baseSecret) const {
  auto pnCipherResult =
      makePacketNumberCipher(fizz::CipherSuite::TLS_AES_128_GCM_SHA256);
  if (!pnCipherResult.has_value()) {
    return quic::make_unexpected(pnCipherResult.error());
  }
  auto pnCipher = std::move(pnCipherResult.value());

  std::unique_ptr<fizz::KeyDerivation> deriver;
  fizz::Error err;
  FIZZ_THROW_ON_ERROR(
      fizzFactory_->makeKeyDeriver(
          deriver, err, fizz::CipherSuite::TLS_AES_128_GCM_SHA256),
      err);
  fizz::Buf pnKey;
  FIZZ_THROW_ON_ERROR(
      deriver->expandLabel(
          pnKey,
          err,
          baseSecret,
          kQuicPNLabel,
          BufHelpers::create(0),
          pnCipher->keyLength()),
      err);
  auto setKeyResult = pnCipher->setKey(pnKey->coalesce());
  if (!setKeyResult.has_value()) {
    return quic::make_unexpected(setKeyResult.error());
  }
  return pnCipher;
}

quic::Expected<std::unique_ptr<PacketNumberCipher>, QuicError>
FizzCryptoFactory::makePacketNumberCipher(fizz::CipherSuite cipher) const {
  switch (cipher) {
    case fizz::CipherSuite::TLS_AES_128_GCM_SHA256:
#ifdef MVFST_HABERDASHERY_HEADER_PROTECTION
      if (haberdasheryAes128Supported()) {
        return std::make_unique<Aes128XSecEcbPacketNumberCipher>();
      }
#endif
      return std::make_unique<QUIC_DEFAULT_AES128_PACKET_NUM_CIPHER>();
    case fizz::CipherSuite::TLS_AES_256_GCM_SHA384:
      return std::make_unique<QUIC_DEFAULT_AES256_PACKET_NUM_CIPHER>();
    default:
      return quic::make_unexpected(QuicError(
          TransportErrorCode::INTERNAL_ERROR,
          "Packet number cipher not implemented"));
  }
}

CryptoFactory::CryptoEqualFn FizzCryptoFactory::getCryptoEqualFunction() const {
  return fizz::CryptoUtils::equal;
}
} // namespace quic
