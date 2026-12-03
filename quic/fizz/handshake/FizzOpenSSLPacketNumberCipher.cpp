/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/common/MvfstLogging.h>
#include <quic/fizz/handshake/FizzOpenSSLPacketNumberCipher.h>

#include <limits>

namespace quic {

static quic::Expected<void, QuicError> setKeyImpl(
    folly::ssl::EvpCipherCtxUniquePtr& context,
    const EVP_CIPHER* cipher,
    ByteRange key) {
  DCHECK_EQ(key.size(), EVP_CIPHER_key_length(cipher));
  context.reset(EVP_CIPHER_CTX_new());
  if (context == nullptr) {
    return quic::make_unexpected(QuicError(
        TransportErrorCode::INTERNAL_ERROR,
        "Unable to allocate an EVP_CIPHER_CTX object"));
  }
  if (EVP_EncryptInit_ex(context.get(), cipher, nullptr, key.data(), nullptr) !=
      1) {
    return quic::make_unexpected(
        QuicError(TransportErrorCode::INTERNAL_ERROR, "Init error"));
  }
  return {};
}

// ECB encrypts each 16 byte sample independently, so one call covers a batch.
static quic::Expected<void, QuicError> computeMasksImpl(
    const folly::ssl::EvpCipherCtxUniquePtr& context,
    ByteRange samples,
    MutableByteRange masks) {
  MVCHECK_EQ(samples.size(), masks.size());
  MVCHECK_EQ(samples.size() % sizeof(Sample), 0);
  int outLen = 0;
  if (samples.size() > static_cast<size_t>(std::numeric_limits<int>::max()) ||
      EVP_EncryptUpdate(
          context.get(),
          masks.data(),
          &outLen,
          samples.data(),
          static_cast<int>(samples.size())) != 1 ||
      static_cast<size_t>(outLen) != masks.size()) {
    return quic::make_unexpected(
        QuicError(TransportErrorCode::INTERNAL_ERROR, "Encryption error"));
  }
  return {};
}

static quic::Expected<HeaderProtectionMask, QuicError> maskImpl(
    const folly::ssl::EvpCipherCtxUniquePtr& context,
    ByteRange sample) {
  HeaderProtectionMask outMask;
  MVCHECK_EQ(sample.size(), outMask.size());
  auto result = computeMasksImpl(
      context, sample, MutableByteRange(outMask.data(), outMask.size()));
  if (result.hasError()) {
    return quic::make_unexpected(result.error());
  }
  return outMask;
}

quic::Expected<void, QuicError> FizzOpenSSLAes128PacketNumberCipher::setKey(
    ByteRange key) {
  pnKey_ = BufHelpers::copyBuffer(key);
  return setKeyImpl(encryptCtx_, EVP_aes_128_ecb(), key);
}

quic::Expected<void, QuicError> FizzOpenSSLAes256PacketNumberCipher::setKey(
    ByteRange key) {
  pnKey_ = BufHelpers::copyBuffer(key);
  return setKeyImpl(encryptCtx_, EVP_aes_256_ecb(), key);
}

const BufPtr& FizzOpenSSLAes128PacketNumberCipher::getKey() const {
  return pnKey_;
}

const BufPtr& FizzOpenSSLAes256PacketNumberCipher::getKey() const {
  return pnKey_;
}

quic::Expected<HeaderProtectionMask, QuicError>
FizzOpenSSLAes128PacketNumberCipher::mask(ByteRange sample) const {
  return maskImpl(encryptCtx_, sample);
}

quic::Expected<HeaderProtectionMask, QuicError>
FizzOpenSSLAes256PacketNumberCipher::mask(ByteRange sample) const {
  return maskImpl(encryptCtx_, sample);
}

quic::Expected<void, QuicError>
FizzOpenSSLAes128PacketNumberCipher::computeMasks(
    ByteRange samples,
    MutableByteRange masks) const {
  return computeMasksImpl(encryptCtx_, samples, masks);
}

quic::Expected<void, QuicError>
FizzOpenSSLAes256PacketNumberCipher::computeMasks(
    ByteRange samples,
    MutableByteRange masks) const {
  return computeMasksImpl(encryptCtx_, samples, masks);
}

constexpr size_t kAES128KeyLength = 16;

size_t FizzOpenSSLAes128PacketNumberCipher::keyLength() const {
  return kAES128KeyLength;
}

constexpr size_t kAES256KeyLength = 32;

size_t FizzOpenSSLAes256PacketNumberCipher::keyLength() const {
  return kAES256KeyLength;
}

} // namespace quic
