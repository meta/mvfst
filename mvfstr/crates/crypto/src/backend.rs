/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The crypto library behind packet protection, header protection, HKDF, random bytes and the
//! rustls provider: aws-lc-rs when the `aws-lc-rs` feature is on, else ring when `ring` is on, else
//! mvfstr's own binding to the OpenSSL libcrypto an app already links (`crate::native`) when
//! `openssl` is on.
//!
//! The other modules reach the library only through the names re-exported here, whose APIs the
//! libraries share, so the choice is made at compile time.

#[cfg(not(any(feature = "aws-lc-rs", feature = "ring", feature = "openssl")))]
compile_error!("mvfstr_crypto needs the `aws-lc-rs`, `ring` or `openssl` feature");

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs as library;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use ring as library;
#[cfg(feature = "rustls")]
use rustls::CipherSuite;
#[cfg(all(feature = "aws-lc-rs", feature = "rustls"))]
use rustls::crypto::aws_lc_rs as provider;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs"), feature = "rustls"))]
use rustls::crypto::ring as provider;

pub(crate) use self::library::aead;
pub(crate) use self::library::digest;
pub(crate) use self::library::hkdf;
pub(crate) use self::library::hmac;
#[cfg(feature = "rustls")]
pub(crate) use self::provider::cipher_suite;
#[cfg(all(feature = "openssl", not(any(feature = "aws-lc-rs", feature = "ring"))))]
use crate::native as library;
#[cfg(all(
    feature = "openssl",
    not(any(feature = "aws-lc-rs", feature = "ring")),
    feature = "rustls"
))]
use crate::native::provider;
#[cfg(all(feature = "openssl", not(any(feature = "aws-lc-rs", feature = "ring"))))]
pub(crate) use crate::native::sys::fill_random;

/// Fills `dest` from the library's system random number generator. Returns false if it failed.
#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
pub(crate) fn fill_random(dest: &mut [u8]) -> bool {
    use self::library::rand::SecureRandom;

    self::library::rand::SystemRandom::new().fill(dest).is_ok()
}

/// Returns the default rustls `CryptoProvider` of the library that protects packets: aws-lc-rs
/// when the `aws-lc-rs` feature is on, as it is by default, even if another is on too, ring when
/// `ring` is on without it, and mvfstr's provider over OpenSSL when only `openssl` is on.
///
/// Its cipher suites are the library provider's with TLS_AES_128_GCM_SHA256 moved to the front,
/// so the TLS 1.3 suites come in the order AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, and a
/// client and a rustls server on this provider negotiate AES-128-GCM. AES-128-GCM takes fewer AES
/// rounds per packet than AES-256-GCM, and mvfst offers it first too.
///
/// The aws-lc-rs provider offers the post-quantum X25519MLKEM768 key exchange first, and the
/// others do not have it. The cipher suites of the aws-lc-rs and ring providers are rustls's own,
/// which [`with_quic_suites`](crate::with_quic_suites) replaces with suites carrying mvfstr's
/// packet protection; the OpenSSL provider's suites already carry it.
#[cfg(feature = "rustls")]
pub fn default_provider() -> rustls::crypto::CryptoProvider {
    #[warn(warnings)]
    let mut provider = provider::default_provider();
    provider
        .cipher_suites
        .sort_by_key(|suite| suite.suite() != CipherSuite::TLS13_AES_128_GCM_SHA256);
    provider
}

#[cfg(all(test, feature = "rustls"))]
mod tests {
    use rustls::CipherSuite;
    use rustls::NamedGroup;
    use rustls::crypto::CryptoProvider;

    use super::*;

    /// Returns a provider's cipher suites and key exchange groups, in its order of preference.
    fn suites_and_groups(provider: &CryptoProvider) -> (Vec<CipherSuite>, Vec<NamedGroup>) {
        (
            provider.cipher_suites.iter().map(|s| s.suite()).collect(),
            provider.kx_groups.iter().map(|g| g.name()).collect(),
        )
    }

    /// Returns a provider's cipher suites in code point order, which ignores its preference
    /// among them, and its key exchange groups in its order of preference.
    #[cfg(feature = "ring")]
    fn suite_set_and_groups(provider: &CryptoProvider) -> (Vec<CipherSuite>, Vec<NamedGroup>) {
        let (mut suites, groups) = suites_and_groups(provider);
        suites.sort_by_key(|suite| u16::from(*suite));
        (suites, groups)
    }

    /// Asserts that `ours` offers `backend`'s cipher suites with TLS_AES_128_GCM_SHA256 first and
    /// the others in `backend`'s order, and `backend`'s key exchange groups in its order.
    fn assert_aes_128_first(ours: &CryptoProvider, backend: &CryptoProvider) {
        let aes_128 = CipherSuite::TLS13_AES_128_GCM_SHA256;
        let (suites, groups) = suites_and_groups(ours);
        let (backend_suites, backend_groups) = suites_and_groups(backend);
        let expected: Vec<CipherSuite> = std::iter::once(aes_128)
            .chain(backend_suites.into_iter().filter(|suite| *suite != aes_128))
            .collect();
        assert_eq!(
            suites, expected,
            "AES-128-GCM first, the other suites in the backend's order"
        );
        assert_eq!(groups, backend_groups, "the backend's key exchange order");
    }

    #[cfg(all(feature = "aws-lc-rs", feature = "ring"))]
    #[test]
    #[warn(warnings)]
    fn aws_lc_rs_is_used_when_both_backends_are_built() {
        use std::any::TypeId;

        assert_eq!(
            TypeId::of::<aead::Algorithm>(),
            TypeId::of::<aws_lc_rs::aead::Algorithm>(),
            "packet protection runs on aws-lc-rs",
        );
        assert_ne!(
            TypeId::of::<aead::Algorithm>(),
            TypeId::of::<ring::aead::Algorithm>()
        );
        let provider = suite_set_and_groups(&default_provider());
        assert_eq!(
            provider,
            suite_set_and_groups(&rustls::crypto::aws_lc_rs::default_provider()),
            "the default provider is aws-lc-rs's",
        );
        assert_ne!(
            provider,
            suite_set_and_groups(&rustls::crypto::ring::default_provider())
        );
    }

    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn default_provider_offers_aes_128_first() {
        assert_aes_128_first(
            &default_provider(),
            &rustls::crypto::aws_lc_rs::default_provider(),
        );
    }

    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn the_aws_lc_rs_provider_offers_post_quantum_key_exchange_first() {
        assert_eq!(
            suites_and_groups(&default_provider()).1.first(),
            Some(&NamedGroup::X25519MLKEM768)
        );
    }

    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    #[test]
    #[warn(warnings)]
    fn ring_is_used_without_aws_lc_rs() {
        use std::any::TypeId;

        assert_eq!(
            TypeId::of::<aead::Algorithm>(),
            TypeId::of::<ring::aead::Algorithm>(),
            "packet protection runs on ring",
        );
        assert_eq!(
            suite_set_and_groups(&default_provider()),
            suite_set_and_groups(&rustls::crypto::ring::default_provider()),
            "the default provider is ring's",
        );
    }

    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    #[test]
    #[warn(warnings)]
    fn default_provider_offers_aes_128_first() {
        assert_aes_128_first(
            &default_provider(),
            &rustls::crypto::ring::default_provider(),
        );
    }

    #[cfg(all(feature = "openssl", not(any(feature = "aws-lc-rs", feature = "ring"))))]
    #[test]
    fn openssl_is_used_without_aws_lc_rs_or_ring() {
        use std::any::TypeId;

        assert_eq!(
            TypeId::of::<aead::Algorithm>(),
            TypeId::of::<crate::native::aead::Algorithm>(),
            "packet protection runs on mvfstr's OpenSSL binding",
        );
        assert_eq!(
            suites_and_groups(&default_provider()).0,
            [
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            "the default provider is mvfstr's OpenSSL provider",
        );
    }

    #[cfg(all(feature = "openssl", not(any(feature = "aws-lc-rs", feature = "ring"))))]
    #[test]
    fn default_provider_offers_aes_128_first() {
        assert_aes_128_first(
            &default_provider(),
            &crate::native::provider::default_provider(),
        );
    }
}
