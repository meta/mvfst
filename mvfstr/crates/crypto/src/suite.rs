/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The bridge to rustls: `rustls::quic::Algorithm` for the mvfstr algorithms, TLS 1.3 cipher
//! suites that carry them, and the rewrite of a caller's `CryptoProvider` to use those suites.
//!
//! rustls runs the TLS 1.3 key schedule with the negotiated suite's hash, then hands each
//! traffic secret's key and IV to the suite's `quic` algorithm. With the suites here, every
//! Handshake and 1-RTT key (key updates included) is an mvfstr key.
//!
//! mvfstr's keys implement rustls's `PacketKey` and `HeaderProtectionKey` here too, and rustls's
//! key trait objects implement mvfstr's traits of the same names, so that a connection holds every
//! key as a rustls key and uses it through mvfstr's traits.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;

use rustls::CipherSuite;
use rustls::CipherSuiteCommon;
use rustls::SupportedCipherSuite;
use rustls::Tls13CipherSuite;
use rustls::crypto::CryptoProvider;
use rustls::crypto::cipher::AeadKey;
use rustls::crypto::cipher::Iv;
use rustls::quic;

use crate::algorithm::AES_128_GCM;
use crate::algorithm::AES_256_GCM;
use crate::algorithm::CHACHA20_POLY1305;
use crate::algorithm::QuicAlgorithm;
use crate::header::AeadHeaderKey;
use crate::header::HeaderKeyError;
use crate::header::HeaderProtectionKey;
use crate::packet::AeadPacketKey;
use crate::packet::NONCE_LEN;
use crate::packet::PacketKey;
use crate::packet::PacketKeyError;
use crate::packet::TAG_LEN;
use crate::packet::Tag;

impl quic::Algorithm for QuicAlgorithm {
    // rustls derives keys of `aead_key_len()` bytes and IVs of `NONCE_LEN` bytes, so both
    // constructors succeed, and the trait cannot report a failure.
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let iv: [u8; NONCE_LEN] = iv.as_ref().try_into().expect("rustls IVs are 12 bytes");
        Box::new(
            AeadPacketKey::new(self, key.as_ref(), iv).expect("rustls sizes keys by aead_key_len"),
        )
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(AeadHeaderKey::new(self, key.as_ref()).expect("rustls sizes keys by aead_key_len"))
    }

    fn aead_key_len(&self) -> usize {
        self.key_len()
    }
}

impl quic::PacketKey for AeadPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        let tag = PacketKey::encrypt_in_place(self, packet_number, header, payload);
        Ok(quic::Tag::from(tag.map_err(rustls_error)?.as_ref()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        PacketKey::decrypt_in_place(self, packet_number, header, payload).map_err(rustls_error)
    }

    fn tag_len(&self) -> usize {
        PacketKey::tag_len(self)
    }

    fn confidentiality_limit(&self) -> u64 {
        PacketKey::confidentiality_limit(self)
    }

    fn integrity_limit(&self) -> u64 {
        PacketKey::integrity_limit(self)
    }
}

/// Returns the rustls error for a packet key's failure.
fn rustls_error(error: PacketKeyError) -> rustls::Error {
    match error {
        PacketKeyError::Encrypt => rustls::Error::EncryptError,
        PacketKeyError::Decrypt => rustls::Error::DecryptError,
    }
}

impl quic::HeaderProtectionKey for AeadHeaderKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        HeaderProtectionKey::encrypt_in_place(self, sample, first, packet_number)
            .map_err(|error| rustls::Error::General(error.to_string()))
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        HeaderProtectionKey::decrypt_in_place(self, sample, first, packet_number)
            .map_err(|error| rustls::Error::General(error.to_string()))
    }

    fn sample_len(&self) -> usize {
        HeaderProtectionKey::sample_len(self)
    }
}

/// rustls's packet keys as mvfstr keys, which is how [`PacketKeys`](crate::PacketKeys) returns the
/// keys it holds.
impl PacketKey for dyn quic::PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, PacketKeyError> {
        let tag = quic::PacketKey::encrypt_in_place(self, packet_number, header, payload);
        let tag = tag.map_err(|_| PacketKeyError::Encrypt)?;
        let bytes = <[u8; TAG_LEN]>::try_from(tag.as_ref()).map_err(|_| PacketKeyError::Encrypt)?;
        Ok(Tag::from(bytes))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], PacketKeyError> {
        let plain = quic::PacketKey::decrypt_in_place(self, packet_number, header, payload);
        plain.map_err(|_| PacketKeyError::Decrypt)
    }

    fn tag_len(&self) -> usize {
        quic::PacketKey::tag_len(self)
    }

    fn confidentiality_limit(&self) -> u64 {
        quic::PacketKey::confidentiality_limit(self)
    }

    fn integrity_limit(&self) -> u64 {
        quic::PacketKey::integrity_limit(self)
    }
}

/// rustls's header-protection keys as mvfstr keys, as for packet keys.
impl HeaderProtectionKey for dyn quic::HeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), HeaderKeyError> {
        let masked =
            quic::HeaderProtectionKey::encrypt_in_place(self, sample, first, packet_number);
        masked.map_err(header_key_error)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), HeaderKeyError> {
        let unmasked =
            quic::HeaderProtectionKey::decrypt_in_place(self, sample, first, packet_number);
        unmasked.map_err(header_key_error)
    }

    fn sample_len(&self) -> usize {
        quic::HeaderProtectionKey::sample_len(self)
    }
}

/// Returns the mvfstr error for a rustls header-protection key's failure. A refusal of mvfstr's
/// keys reaches rustls as its text and maps back; any other failure is `Refused`.
fn header_key_error(error: rustls::Error) -> HeaderKeyError {
    let rustls::Error::General(text) = error else {
        return HeaderKeyError::Refused;
    };
    [
        HeaderKeyError::PacketNumberTooLong,
        HeaderKeyError::SampleLength,
        HeaderKeyError::PacketNumberTruncated,
    ]
    .into_iter()
    .find(|own| own.to_string() == text)
    .unwrap_or(HeaderKeyError::Refused)
}

/// An mvfstr key behind a pointer, as a rustls key.
pub(crate) struct MvfstrKey<P>(pub(crate) P);

impl quic::PacketKey for MvfstrKey<Box<dyn PacketKey>> {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        let tag = self.0.encrypt_in_place(packet_number, header, payload);
        Ok(quic::Tag::from(tag.map_err(rustls_error)?.as_ref()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        let plain = self.0.decrypt_in_place(packet_number, header, payload);
        plain.map_err(rustls_error)
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

impl quic::HeaderProtectionKey for MvfstrKey<Arc<dyn HeaderProtectionKey>> {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        let masked = self.0.encrypt_in_place(sample, first, packet_number);
        masked.map_err(|error| rustls::Error::General(error.to_string()))
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        let unmasked = self.0.decrypt_in_place(sample, first, packet_number);
        unmasked.map_err(|error| rustls::Error::General(error.to_string()))
    }

    fn sample_len(&self) -> usize {
        self.0.sample_len()
    }
}

/// Returns a copy of the TLS 1.3 suite `base` whose QUIC algorithm is `alg`. Everything TLS uses
/// (hash, HKDF, record AEAD) stays the base suite's.
///
/// This is a `const fn`, so the result can be a `static` built from a provider's suite statics.
/// It panics, at compile time in a `static`, if `base` is not a TLS 1.3 suite.
pub const fn derive_suite(
    base: SupportedCipherSuite,
    alg: &'static QuicAlgorithm,
) -> Tls13CipherSuite {
    let Some(base) = base.tls13() else {
        panic!("QUIC needs a TLS 1.3 cipher suite");
    };
    derive_tls13(base, alg)
}

const fn derive_tls13(base: &Tls13CipherSuite, alg: &'static QuicAlgorithm) -> Tls13CipherSuite {
    Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: base.common.suite,
            hash_provider: base.common.hash_provider,
            confidentiality_limit: base.common.confidentiality_limit,
        },
        hkdf_provider: base.hkdf_provider,
        aead_alg: base.aead_alg,
        quic: Some(alg),
    }
}

/// The TLS 1.3 suites of [`default_provider`](crate::default_provider) with mvfstr's QUIC
/// algorithms.
pub mod cipher_suite {
    use rustls::Tls13CipherSuite;

    use super::derive_suite;
    use crate::algorithm::AES_128_GCM;
    use crate::algorithm::AES_256_GCM;
    use crate::algorithm::CHACHA20_POLY1305;
    use crate::backend::cipher_suite as rustls_suite;

    /// TLS_AES_128_GCM_SHA256 with mvfstr AES-128-GCM packet protection.
    pub static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite =
        derive_suite(rustls_suite::TLS13_AES_128_GCM_SHA256, &AES_128_GCM);

    /// TLS_AES_256_GCM_SHA384 with mvfstr AES-256-GCM packet protection.
    pub static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite =
        derive_suite(rustls_suite::TLS13_AES_256_GCM_SHA384, &AES_256_GCM);

    /// TLS_CHACHA20_POLY1305_SHA256 with mvfstr ChaCha20-Poly1305 packet protection.
    pub static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = derive_suite(
        rustls_suite::TLS13_CHACHA20_POLY1305_SHA256,
        &CHACHA20_POLY1305,
    );
}

/// Rewrites a provider so that every QUIC connection built from it protects packets with
/// mvfstr's keys.
///
/// Each TLS 1.3 suite whose AEAD mvfstr implements is replaced, in place, by a copy carrying
/// the mvfstr algorithm and the base suite's hash, HKDF and record AEAD (see
/// [`derive_suite`]); other suites, TLS 1.2 ones included, are dropped. Suites that already
/// carry an mvfstr algorithm, such as those of [`cipher_suite`], are kept. Key exchange,
/// signature verification, randomness and key loading stay the caller's.
pub fn with_quic_suites(provider: CryptoProvider) -> CryptoProvider {
    let cipher_suites = provider
        .cipher_suites
        .iter()
        .filter_map(|suite| suite.tls13())
        .filter_map(quic_suite)
        .map(SupportedCipherSuite::Tls13)
        .collect();
    CryptoProvider {
        cipher_suites,
        ..provider
    }
}

/// Returns the mvfstr algorithm a suite carries, or `None` if its QUIC algorithm is not mvfstr's.
pub fn quic_algorithm(suite: &Tls13CipherSuite) -> Option<&'static QuicAlgorithm> {
    let quic = suite.quic? as *const dyn quic::Algorithm;
    [&AES_128_GCM, &AES_256_GCM, &CHACHA20_POLY1305]
        .into_iter()
        .find(|ours| std::ptr::addr_eq(quic, *ours as *const QuicAlgorithm))
}

/// Returns the mvfstr algorithm for a TLS 1.3 suite's AEAD.
fn algorithm_for(suite: CipherSuite) -> Option<&'static QuicAlgorithm> {
    match suite {
        CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(&AES_128_GCM),
        CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(&AES_256_GCM),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => Some(&CHACHA20_POLY1305),
        _ => None,
    }
}

/// Returns the suite to use in place of `base`, or `None` if mvfstr does not implement its AEAD.
fn quic_suite(base: &'static Tls13CipherSuite) -> Option<&'static Tls13CipherSuite> {
    let alg = algorithm_for(base.common.suite)?;
    if quic_algorithm(base).is_some_and(|quic| std::ptr::eq(quic, alg)) {
        return Some(base);
    }
    Some(derived_suite(base, alg))
}

/// Derives a suite from a provider's suite. rustls requires `&'static` suites, so each derived
/// suite is leaked, once per distinct base suite for the life of the process.
///
/// The base cannot be matched to the statics in [`cipher_suite`] by address: rustc gives the
/// suites inside rustls's default provider different addresses from rustls's public suite
/// statics, down to their HKDF and AEAD objects.
fn derived_suite(
    base: &'static Tls13CipherSuite,
    alg: &'static QuicAlgorithm,
) -> &'static Tls13CipherSuite {
    type Derived = Vec<(&'static Tls13CipherSuite, &'static Tls13CipherSuite)>;
    static DERIVED: Mutex<Derived> = Mutex::new(Vec::new());
    let mut derived = DERIVED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, ours)) = derived.iter().find(|(seen, _)| std::ptr::eq(*seen, base)) {
        return ours;
    }
    let ours: &'static Tls13CipherSuite = Box::leak(Box::new(derive_tls13(base, alg)));
    derived.push((base, ours));
    ours
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::Instant;

    use mvfstr_wire::Side;
    use mvfstr_wire::Version;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::pki_types::ServerName;
    use rustls::pki_types::UnixTime;
    use rustls::time_provider::TimeProvider;

    use super::*;
    use crate::backend::cipher_suite as rustls_suite;
    use crate::default_provider;
    use crate::header::unprotect_header;
    use crate::hkdf::SHA256_LEN;
    use crate::initial::initial_keys;
    use crate::keys::PacketKeys;
    use crate::packet::TAG_LEN;
    use crate::seal::InlineSealer;
    use crate::seal::SealJob;
    use crate::seal::Sealer;
    use crate::seal::SlotId;
    use crate::testdata::RFC9001_DCID;
    use crate::testdata::TEST_CERT;
    use crate::testdata::TEST_KEY;
    use crate::testdata::unhex;

    /// Seals a short packet with `tx` and opens it with `rx`.
    fn seal_open(tx: &(impl PacketKey + ?Sized), rx: &(impl PacketKey + ?Sized)) -> Vec<u8> {
        let header = [0x41, 0xaa, 0xbb];
        let mut packet = b"mvfstr payload".to_vec();
        let tag = tx.encrypt_in_place(7, &header, &mut packet).unwrap();
        packet.extend_from_slice(tag.as_ref());
        let sealed = packet.clone();
        let plain = rx.decrypt_in_place(7, &header, &mut packet).unwrap();
        assert_eq!(plain, b"mvfstr payload");
        sealed
    }

    #[test]
    fn rustls_builds_mvfstr_keys_that_match_mvfstr_initial_keys() {
        let suite = rustls_suite::TLS13_AES_128_GCM_SHA256.tls13().unwrap();
        let rustls_keys = quic::Keys::initial(
            quic::Version::V1,
            suite,
            &AES_128_GCM,
            &RFC9001_DCID,
            rustls::Side::Client,
        );
        let ours = initial_keys(Version::V1, &RFC9001_DCID, Side::Server).unwrap();
        let sealed = seal_open(&*rustls_keys.local.packet, ours.remote.packet());
        let resealed = seal_open(ours.remote.packet(), &*rustls_keys.local.packet);
        assert_eq!(
            sealed, resealed,
            "both derivations give the same key and IV"
        );
        assert_eq!(rustls_keys.local.header.sample_len(), 16);
        let mut first = 0xc3;
        let mut pn = [0, 0, 0, 2];
        rustls_keys
            .local
            .header
            .encrypt_in_place(&[5; 16], &mut first, &mut pn)
            .unwrap();
        ours.remote
            .header()
            .decrypt_in_place(&[5; 16], &mut first, &mut pn)
            .unwrap();
        assert_eq!((first, pn), (0xc3, [0, 0, 0, 2]));
    }

    #[test]
    fn mvfstr_keys_return_rustls_errors_through_rustls_traits() {
        let suite = rustls_suite::TLS13_AES_128_GCM_SHA256.tls13().unwrap();
        let keys = quic::Keys::initial(
            quic::Version::V1,
            suite,
            &AES_128_GCM,
            &RFC9001_DCID,
            rustls::Side::Client,
        );
        let general = |text: &str| Err(rustls::Error::General(text.into()));
        // A long header whose first byte gives a 4-byte packet number.
        let mut first = 0xc3;
        let header = &keys.local.header;
        let too_long = header.encrypt_in_place(&[5; 16], &mut first, &mut [0; 5]);
        assert_eq!(too_long, general("packet number field too long"));
        let short_sample = header.decrypt_in_place(&[5; 15], &mut first, &mut [0; 4]);
        assert_eq!(short_sample, general("header protection sample length"));
        let truncated = header.encrypt_in_place(&[5; 16], &mut first, &mut [0; 2]);
        assert_eq!(truncated, general("packet number field truncated"));
        assert_eq!(first, 0xc3, "a refused header is left as it was");

        let mut packet = b"mvfstr payload".to_vec();
        let packet_key = &keys.local.packet;
        let tag = packet_key
            .encrypt_in_place(7, &[0x41], &mut packet)
            .unwrap();
        packet.extend_from_slice(tag.as_ref());
        let opened = packet_key.decrypt_in_place(8, &[0x41], &mut packet);
        assert_eq!(opened, Err(rustls::Error::DecryptError));
    }

    /// Keys held as rustls keys keep the refusals of mvfstr's header key, however they came in. A
    /// key of rustls's own ring suite refuses with `Refused`.
    #[test]
    fn held_keys_keep_the_refusals_of_mvfstr_header_keys() {
        let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap();
        let built = |alg: &'static dyn quic::Algorithm| {
            let keys = quic::Keys::initial(
                quic::Version::V1,
                suite,
                alg,
                &RFC9001_DCID,
                rustls::Side::Client,
            );
            PacketKeys::from_rustls(keys.local).unwrap()
        };
        let packet = AeadPacketKey::new(&AES_128_GCM, &[1; 16], [2; NONCE_LEN]).unwrap();
        let header = AeadHeaderKey::new(&AES_128_GCM, &[3; 16]).unwrap();
        let held = [
            PacketKeys::from_secret(&AES_128_GCM, &[4; SHA256_LEN]),
            built(&AES_128_GCM),
            PacketKeys::new(Box::new(packet), Box::new(header)),
        ];
        for keys in held {
            let header = keys.header();
            // A long header whose first byte gives a 4-byte packet number.
            let mut first = 0xc3;
            let too_long = header.encrypt_in_place(&[5; 16], &mut first, &mut [0; 5]);
            assert_eq!(too_long, Err(HeaderKeyError::PacketNumberTooLong));
            let short_sample = header.decrypt_in_place(&[5; 15], &mut first, &mut [0; 4]);
            assert_eq!(short_sample, Err(HeaderKeyError::SampleLength));
            let truncated = header.encrypt_in_place(&[5; 16], &mut first, &mut [0; 2]);
            assert_eq!(truncated, Err(HeaderKeyError::PacketNumberTruncated));
        }

        let rustls_own = built(suite.quic.unwrap());
        let refused = rustls_own
            .header()
            .decrypt_in_place(&[5; 15], &mut 0xc3, &mut [0; 4]);
        assert_eq!(refused, Err(HeaderKeyError::Refused));
    }

    #[test]
    fn every_algorithm_reports_the_rfc9001_limits_on_its_keys() {
        let cases = [
            (
                rustls_suite::TLS13_AES_128_GCM_SHA256,
                &AES_128_GCM,
                1 << 23,
                1 << 52,
            ),
            (
                rustls_suite::TLS13_AES_256_GCM_SHA384,
                &AES_256_GCM,
                1 << 23,
                1 << 52,
            ),
            (
                rustls_suite::TLS13_CHACHA20_POLY1305_SHA256,
                &CHACHA20_POLY1305,
                u64::MAX,
                1 << 36,
            ),
        ];
        for (suite, alg, confidentiality, integrity) in cases {
            let suite = suite.tls13().unwrap();
            let keys = |side| quic::Keys::initial(quic::Version::V1, suite, alg, &[1; 8], side);
            let (client, server) = (keys(rustls::Side::Client), keys(rustls::Side::Server));
            seal_open(&*client.local.packet, &*server.remote.packet);
            seal_open(&*server.local.packet, &*client.remote.packet);
            for key in [&client.local.packet, &client.remote.packet] {
                assert_eq!(key.confidentiality_limit(), confidentiality, "{alg:?}");
                assert_eq!(key.integrity_limit(), integrity, "{alg:?}");
                assert_eq!(key.tag_len(), 16, "{alg:?}");
            }
            assert_eq!(client.local.header.sample_len(), 16, "{alg:?}");
        }
    }

    #[test]
    fn the_static_suites_are_built_on_the_default_providers_suites() {
        let cases = [
            (
                &cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls_suite::TLS13_AES_128_GCM_SHA256,
                &AES_128_GCM,
            ),
            (
                &cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls_suite::TLS13_AES_256_GCM_SHA384,
                &AES_256_GCM,
            ),
            (
                &cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls_suite::TLS13_CHACHA20_POLY1305_SHA256,
                &CHACHA20_POLY1305,
            ),
        ];
        // Only the hash is compared by address. It is a static of the provider, while the HKDF
        // and record AEAD objects of a suite copied at compile time may be duplicated elsewhere.
        for (ours, theirs, alg) in cases {
            let theirs = theirs.tls13().unwrap();
            assert_eq!(ours.common.suite, theirs.common.suite);
            assert!(
                std::ptr::addr_eq(ours.common.hash_provider, theirs.common.hash_provider),
                "{alg:?} hash"
            );
            assert!(quic_algorithm(ours).is_some_and(|quic| std::ptr::eq(quic, alg)));
        }
    }

    fn mvfstr_algorithm(suite: &Tls13CipherSuite) -> Option<&'static str> {
        quic_algorithm(suite).map(QuicAlgorithm::name)
    }

    #[test]
    fn the_default_provider_is_rewritten_to_mvfstr_suites_in_its_order() {
        let base = default_provider();
        let base_suites: Vec<&'static Tls13CipherSuite> = base
            .cipher_suites
            .iter()
            .filter_map(|s| s.tls13())
            .collect();
        let (kx_groups, sig_schemes) = (
            base.kx_groups.len(),
            base.signature_verification_algorithms.supported_schemes(),
        );
        let rewritten = with_quic_suites(base);
        let suites: Vec<&'static Tls13CipherSuite> = rewritten
            .cipher_suites
            .iter()
            .map(|s| s.tls13().expect("only TLS 1.3 suites remain"))
            .collect();
        let names: Vec<_> = suites.iter().map(|s| mvfstr_algorithm(s)).collect();
        assert_eq!(
            names,
            [
                Some("AES-128-GCM"),
                Some("AES-256-GCM"),
                Some("ChaCha20-Poly1305")
            ]
        );
        assert_eq!(suites.len(), base_suites.len());
        for (suite, base) in suites.iter().zip(&base_suites) {
            assert_eq!(suite.common.suite, base.common.suite);
            assert!(std::ptr::addr_eq(suite.hkdf_provider, base.hkdf_provider));
            assert!(std::ptr::addr_eq(suite.aead_alg, base.aead_alg));
        }
        assert_eq!(rewritten.kx_groups.len(), kx_groups);
        assert_eq!(
            rewritten
                .signature_verification_algorithms
                .supported_schemes(),
            sig_schemes
        );

        // The static suites already carry mvfstr algorithms and pass through unchanged.
        let statics = [
            &cipher_suite::TLS13_AES_128_GCM_SHA256,
            &cipher_suite::TLS13_AES_256_GCM_SHA384,
            &cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ];
        let provider = CryptoProvider {
            cipher_suites: statics
                .into_iter()
                .map(SupportedCipherSuite::Tls13)
                .collect(),
            ..default_provider()
        };
        let kept = with_quic_suites(provider);
        for (suite, expected) in kept.cipher_suites.iter().zip(statics) {
            assert!(std::ptr::eq(suite.tls13().unwrap(), expected));
        }
    }

    #[test]
    fn other_providers_suites_keep_their_tls_parts_and_are_derived_once() {
        let base_suite = rustls_suite::TLS13_AES_128_GCM_SHA256.tls13().unwrap();
        // A suite of some other provider: its own static, without a QUIC algorithm.
        let foreign: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
            common: CipherSuiteCommon {
                confidentiality_limit: 12_345,
                ..base_suite.common
            },
            quic: None,
            ..*base_suite
        }));
        let provider = || CryptoProvider {
            cipher_suites: vec![SupportedCipherSuite::Tls13(foreign)],
            ..default_provider()
        };
        let first = with_quic_suites(provider());
        let derived = first.cipher_suites[0].tls13().unwrap();
        assert_eq!(derived.common.suite, CipherSuite::TLS13_AES_128_GCM_SHA256);
        assert_eq!(derived.common.confidentiality_limit, 12_345);
        assert_eq!(mvfstr_algorithm(derived), Some("AES-128-GCM"));

        let again = with_quic_suites(provider());
        assert!(std::ptr::eq(
            again.cipher_suites[0].tls13().unwrap(),
            derived
        ));
        let rewritten_twice = with_quic_suites(first);
        assert!(std::ptr::eq(
            rewritten_twice.cipher_suites[0].tls13().unwrap(),
            derived
        ));
    }

    /// A fixed clock inside [`TEST_CERT`]'s validity.
    #[derive(Debug)]
    struct FixedTime;

    impl TimeProvider for FixedTime {
        fn current_time(&self) -> Option<UnixTime> {
            Some(UnixTime::since_unix_epoch(Duration::from_secs(
                1_790_000_000,
            )))
        }
    }

    /// Passes the handshake bytes `from` writes to `to`, one encryption level per read as rustls
    /// requires; true if there were any.
    #[warn(warnings)]
    fn deliver(from: &mut quic::Connection, to: &mut quic::Connection) -> bool {
        let mut delivered = false;
        loop {
            let mut level = Vec::new();
            let change = from.write_hs(&mut level);
            if !level.is_empty() {
                to.read_hs(&level).unwrap();
                delivered = true;
            }
            if change.is_none() {
                return delivered;
            }
        }
    }

    /// Runs an in-memory rustls QUIC handshake between a client and a server that both use
    /// `provider`, and returns the suites the client and the server negotiated, in that order.
    fn negotiated_suites(provider: CryptoProvider) -> [&'static Tls13CipherSuite; 2] {
        // The provider over an app's OpenSSL does not load private keys. Key loading does not
        // affect which suite is negotiated.
        #[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
        let provider = CryptoProvider {
            key_provider: rustls::crypto::ring::default_provider().key_provider,
            ..provider
        };
        let provider = Arc::new(provider);
        let time: Arc<dyn TimeProvider> = Arc::new(FixedTime);
        let tls13 = &[&rustls::version::TLS13];
        let cert = CertificateDer::from(unhex(TEST_CERT));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_details(provider.clone(), time.clone())
            .with_protocol_versions(tls13)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let key = PrivatePkcs8KeyDer::from(unhex(TEST_KEY));
        let server = rustls::ServerConfig::builder_with_details(provider, time)
            .with_protocol_versions(tls13)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();

        let name = ServerName::try_from("localhost").unwrap();
        let version = quic::Version::V1;
        let client = quic::ClientConnection::new(Arc::new(client), version, name, Vec::new());
        let server = quic::ServerConnection::new(Arc::new(server), version, Vec::new());
        let mut client = quic::Connection::Client(client.unwrap());
        let mut server = quic::Connection::Server(server.unwrap());
        while deliver(&mut client, &mut server) | deliver(&mut server, &mut client) {}
        assert!(!client.is_handshaking() && !server.is_handshaking());
        [&client, &server].map(|conn| {
            conn.negotiated_cipher_suite()
                .and_then(|suite| suite.tls13())
                .expect("a TLS 1.3 suite")
        })
    }

    #[test]
    fn a_client_and_a_server_on_the_default_provider_negotiate_aes_128_gcm() {
        for suite in negotiated_suites(with_quic_suites(default_provider())) {
            assert_eq!(suite.common.suite, CipherSuite::TLS13_AES_128_GCM_SHA256);
            assert_eq!(mvfstr_algorithm(suite), Some("AES-128-GCM"));
        }
    }

    #[test]
    fn a_callers_own_suite_order_is_kept_and_negotiated() {
        let provider = CryptoProvider {
            cipher_suites: vec![
                rustls_suite::TLS13_AES_256_GCM_SHA384,
                rustls_suite::TLS13_AES_128_GCM_SHA256,
                rustls_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            ..default_provider()
        };
        let rewritten = with_quic_suites(provider);
        let names: Vec<_> = rewritten
            .cipher_suites
            .iter()
            .map(|s| mvfstr_algorithm(s.tls13().unwrap()))
            .collect();
        assert_eq!(
            names,
            [
                Some("AES-256-GCM"),
                Some("AES-128-GCM"),
                Some("ChaCha20-Poly1305")
            ],
            "the caller's order"
        );
        for suite in negotiated_suites(rewritten) {
            assert_eq!(mvfstr_algorithm(suite), Some("AES-256-GCM"));
        }
    }

    /// Seals and opens 1,452-byte short-header packets with each suite's mvfstr keys, as a
    /// connection does with each packet it sends and receives, and prints the wall time per
    /// packet for each suite. `MVFSTR_CRYPTO_LOOP_ITERATIONS` sets the packets per suite
    /// (100,000 by default), and `MVFSTR_CRYPTO_LOOP_SUITE`, an algorithm name such as
    /// `AES-128-GCM`, runs that suite alone. Under an instruction counter, the cost of one packet
    /// is the difference between two runs of one suite divided by the difference of their counts.
    #[test]
    #[ignore = "a microbenchmark, run alone under an instruction counter"]
    #[expect(
        clippy::disallowed_methods,
        reason = "a microbenchmark that times its own loop and runs only when asked"
    )]
    fn seals_and_opens_full_packets_with_each_suite() {
        const PACKET_LEN: usize = 1452;
        // A 1-RTT short header: the first byte, which gives a 2-byte packet number, an 8-byte
        // connection ID and the packet number.
        const HEADER: [u8; 11] = [0x41, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0];
        let iterations = std::env::var("MVFSTR_CRYPTO_LOOP_ITERATIONS")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(100_000u64);
        let only = std::env::var("MVFSTR_CRYPTO_LOOP_SUITE").ok();
        let hdr_len = HEADER.len();
        let suites = [
            &cipher_suite::TLS13_AES_128_GCM_SHA256,
            &cipher_suite::TLS13_AES_256_GCM_SHA384,
            &cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ];
        for suite in suites {
            let alg = quic_algorithm(suite).expect("the static suites carry mvfstr algorithms");
            if only.as_deref().is_some_and(|name| name != alg.name()) {
                continue;
            }
            let keys = PacketKeys::from_secret(alg, &[0x5a; SHA256_LEN]);
            let mut packet = [0x42; PACKET_LEN];
            packet[..hdr_len].copy_from_slice(&HEADER);
            let start = Instant::now();
            for pn in 0..iterations {
                let job = SealJob {
                    slot: SlotId(0),
                    keys: &keys,
                    pn,
                    hdr_len: hdr_len as u16,
                    len: PACKET_LEN as u16,
                };
                InlineSealer
                    .seal(job, &mut packet)
                    .expect("the packet fits");
                unprotect_header(keys.header(), &mut packet, hdr_len - 2).expect("a sample");
                let (header, payload) = packet.split_at_mut(hdr_len);
                keys.packet()
                    .decrypt_in_place(pn, header, payload)
                    .expect("the packet opens");
            }
            let elapsed = start.elapsed();
            assert_eq!(packet[..hdr_len], HEADER, "the header opens as it was");
            assert!(
                packet[hdr_len..PACKET_LEN - TAG_LEN]
                    .iter()
                    .all(|&b| b == 0x42),
                "the payload opens as it was"
            );
            println!(
                "crypto_seal_open suite={} packet_bytes={PACKET_LEN} packets={iterations} ns_per_packet={:.1}",
                alg.name(),
                elapsed.as_nanos() as f64 / iterations as f64
            );
        }
    }
}
