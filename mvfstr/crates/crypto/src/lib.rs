/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! QUIC packet protection for mvfstr.
//!
//! The crate derives the Initial keys of v1, of MVFST 0xfaceb002 and of mvfst's aliases of the
//! two ([`initial_keys`]), computes Retry integrity tags with the key mvfst picks for each version
//! ([`retry_integrity_tag`]), seals and opens address validation tokens as mvfst's servers do
//! ([`TokenKey`]), and implements AES-128-GCM,
//! AES-256-GCM and ChaCha20-Poly1305 packet and header protection as [`PacketKey`]s and
//! [`HeaderProtectionKey`]s that implement rustls's traits of the same names too, with the usage
//! limits of RFC 9001 on every packet key.
//! [`QuicAlgorithm`] is the `rustls::quic::Algorithm` through which rustls's TLS 1.3 key schedule
//! builds every Handshake, 1-RTT and key-update key as an mvfstr key; `with_quic_suites`
//! rewrites a caller's `CryptoProvider` to suites that carry it. [`KeySet`] holds the keys of one
//! level and [`KeyUpdater`] derives later 1-RTT key phases; both are built either from rustls or
//! from the raw [`TrafficSecret`]s of another TLS stack. The [`seal`] module holds the
//! [`Sealer`] seam, through which the connection seals a packet it built in a backend slot;
//! [`InlineSealer`] seals it at once.
//!
//! `verify_tls13_certificate_signature` checks a TLS 1.3 CertificateVerify signature with the
//! end-entity certificate's key. [`SystemRandom`] gives random bytes from the library that
//! protects packets.
//!
//! The crate does not perform I/O or read a clock.
//!
//! # The `rustls` feature
//!
//! The bridge to rustls is behind the `rustls` feature, which is on by default: the
//! `rustls::quic::Algorithm` impl of `QuicAlgorithm`, the `suite` module, `default_provider`,
//! `verify_tls13_certificate_signature`, rustls's key traits on mvfstr's keys and mvfstr's traits
//! on rustls's keys, the constructors that take rustls's keys and secrets, and the rustls
//! `SecureRandom` impl of [`SystemRandom`]. Without it the crate does not depend on rustls, and
//! keys come only from the raw traffic secrets of another TLS stack.
//!
//! # Crypto backend
//!
//! Packet protection, header protection, HKDF and `default_provider` run on aws-lc-rs or ring,
//! chosen by Cargo feature. The `aws-lc-rs` feature is on by default, and aws-lc-rs is used
//! whenever it is on, even with `ring` on too. With only `ring` on, ring is used. For Cargo, at
//! least one of the two must be on. The default provider offers post-quantum key exchange only
//! with aws-lc-rs. Builds for Android or iOS that do not have aws-lc-rs can turn on `ring` instead.
//!
//! A third backend, the `openssl` feature, runs everything on mvfstr's own binding to the OpenSSL
//! libcrypto that an app already links, so that the build does not add a second library. It is
//! used when `aws-lc-rs` and `ring` are both off. The Cargo manifest does not have the feature.
//! Buck turns it on for the crate's OpenSSL tests and for Android and iOS builds that set the
//! `rustls` constraint to `off`, where TLS runs on Fizz, except under Fizz's mnscrypto-only
//! profile, which stays on `ring`.

mod algorithm;
mod backend;
mod header;
mod hkdf;
mod initial;
mod keys;
#[cfg(all(feature = "openssl", not(any(feature = "aws-lc-rs", feature = "ring"))))]
mod native;
mod packet;
mod random;
mod retry;
pub mod seal;
mod secrets;
#[cfg(any(
    all(
        feature = "openssl",
        not(any(feature = "aws-lc-rs", feature = "ring")),
        feature = "rustls"
    ),
    all(test, feature = "rustls")
))]
mod spki;
#[cfg(feature = "rustls")]
pub mod suite;
#[cfg(all(test, feature = "rustls"))]
mod testcerts;
#[cfg(test)]
mod testdata;
mod token;
#[cfg(feature = "rustls")]
mod verify;

pub use algorithm::AES_128_GCM;
pub use algorithm::AES_256_GCM;
pub use algorithm::CHACHA20_POLY1305;
pub use algorithm::KeyLengthError;
pub use algorithm::MAX_KEY_LEN;
pub use algorithm::QuicAlgorithm;
#[cfg(feature = "rustls")]
pub use backend::default_provider;
pub use header::AeadHeaderKey;
pub use header::HeaderKeyError;
pub use header::HeaderProtectionError;
pub use header::HeaderProtectionKey;
pub use header::MASK_LEN;
pub use header::SAMPLE_LEN;
pub use header::protect_header;
pub use header::unprotect_header;
pub use hkdf::ExpandLabelError;
pub use hkdf::SHA256_LEN;
pub use hkdf::hkdf_expand_label;
pub use hkdf::hkdf_expand_sha256;
pub use hkdf::hkdf_extract_sha256;
pub use initial::INITIAL_SALT_MVFST;
pub use initial::INITIAL_SALT_V1;
pub use initial::InitialSecrets;
pub use initial::UnsupportedVersion;
pub use initial::initial_keys;
pub use initial::initial_salt;
pub use initial::initial_secrets;
pub use keys::KeyMaterial;
pub use keys::KeySet;
pub use keys::KeyUpdater;
pub use keys::PacketKeys;
pub use keys::UnsupportedKeyError;
pub use packet::AeadPacketKey;
pub use packet::NONCE_LEN;
pub use packet::PacketKey;
pub use packet::PacketKeyError;
pub use packet::TAG_LEN;
pub use packet::Tag;
pub use random::RandomError;
pub use random::SystemRandom;
pub use retry::RETRY_TAG_LEN;
pub use retry::retry_integrity_tag;
pub use retry::verify_retry_integrity;
pub use seal::InlineSealer;
pub use seal::SealError;
pub use seal::SealJob;
pub use seal::Sealer;
pub use seal::SlotId;
pub use secrets::SecretHash;
pub use secrets::SecretLengthError;
pub use secrets::TrafficSecret;
#[cfg(feature = "rustls")]
pub use suite::cipher_suite;
#[cfg(feature = "rustls")]
pub use suite::derive_suite;
#[cfg(feature = "rustls")]
pub use suite::quic_algorithm;
#[cfg(feature = "rustls")]
pub use suite::with_quic_suites;
pub use token::TOKEN_HEADER_LEN;
pub use token::TOKEN_SALT_LEN;
pub use token::TOKEN_TAG_LEN;
pub use token::TokenKey;
#[cfg(feature = "rustls")]
pub use verify::verify_tls13_certificate_signature;
