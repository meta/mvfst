/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! rustls configs for QUIC (RFC 9001).
//!
//! The helpers allow TLS 1.3 only, rewrite the caller's crypto provider so that every packet key
//! is an mvfstr key ([`mvfstr_crypto::with_quic_suites`]), and take the time from the caller's
//! [`TimeProvider`] instead of the system clock. Client certificates are off unless the server
//! and client configs are built with them.

use std::fmt;
use std::sync::Arc;

use rustls::ClientConfig;
use rustls::DigitallySignedStruct;
use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::SignatureScheme;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::client::danger::ServerCertVerified;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::UnixTime;
use rustls::server::StoresServerSessions;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::time_provider::TimeProvider;

/// Builds a server config for QUIC with one certificate chain and its key.
///
/// `alpn` lists the application protocols the server accepts, in preference order. With an empty
/// list the server does not negotiate an application protocol and accepts only clients that do
/// not offer one, the mode that mvfst tperf clients use. With a non-empty list, a client that does
/// not offer any of them fails with CRYPTO_ERROR 0x0178.
///
/// Fails with a [`rustls::Error`] when the rewritten provider does not have a TLS 1.3 suite or a
/// key exchange group, when the provider cannot load `key`, or when `key` does not match the first
/// certificate of `cert_chain`.
pub fn server_config(
    provider: CryptoProvider,
    time: Arc<dyn TimeProvider>,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Result<ServerConfig, rustls::Error> {
    let provider = Arc::new(mvfstr_crypto::with_quic_suites(provider));
    let verifier = WebPkiClientVerifier::no_client_auth();
    build_server_config(provider, time, verifier, cert_chain, key, alpn)
}

/// Builds a server config for QUIC, like [`server_config`], under which the server also requests a
/// certificate from each client.
///
/// webpki verifies a certificate the client presents against `client_roots`, and a chain that
/// does not lead to one of them fails the handshake with a TLS alert, such as unknown_ca. A
/// client that does not present a certificate is accepted.
/// [`TlsSession::peer_certificates`](crate::TlsSession::peer_certificates) then returns the
/// client's chain, or `None`.
///
/// Fails as [`server_config`] does, and also when `client_roots` is empty.
pub fn server_config_with_client_auth(
    provider: CryptoProvider,
    time: Arc<dyn TimeProvider>,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
    client_roots: Arc<RootCertStore>,
) -> Result<ServerConfig, rustls::Error> {
    let provider = Arc::new(mvfstr_crypto::with_quic_suites(provider));
    let verifier = WebPkiClientVerifier::builder_with_provider(client_roots, provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|error| rustls::Error::General(format!("client certificate roots: {error}")))?;
    build_server_config(provider, time, verifier, cert_chain, key, alpn)
}

/// Builds a TLS 1.3-only server config on `provider` whose client certificate policy is `verifier`.
fn build_server_config(
    provider: Arc<CryptoProvider>,
    time: Arc<dyn TimeProvider>,
    verifier: Arc<dyn ClientCertVerifier>,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Result<ServerConfig, rustls::Error> {
    let mut config = ServerConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// Returns a copy of `config` that accepts 0-RTT (RFC 9001): early data of the one size rustls's
/// QUIC server allows, at least one session ticket per handshake, and a [`SingleUseTicketStore`]
/// around the config's session store, which the copy shares with `config`.
///
/// rustls accepts early data only on a session it resumes from its store, never under a ticketer
/// that issues stateless tickets, which the caller leaves disabled. The store lets a ticket resume
/// one connection, so replayed early data is accepted at most once by the process whose store
/// holds the ticket, and a process that does not share the store does not resume the ticket at all
/// (RFC 8446).
pub fn early_data_server_config(config: &ServerConfig) -> ServerConfig {
    let mut config = config.clone();
    config.max_early_data_size = u32::MAX;
    config.send_tls13_tickets = config.send_tls13_tickets.max(1);
    config.session_storage = Arc::new(SingleUseTicketStore::new(config.session_storage.clone()));
    config
}

/// A server session store that hands out each session once: looking a session up removes it,
/// through [`get`](StoresServerSessions::get) as through [`take`](StoresServerSessions::take).
///
/// It wraps the store that keeps the sessions, and keeps its promise only if that store's `take`
/// removes what it returns, as rustls's in-memory default does.
#[derive(Debug)]
pub struct SingleUseTicketStore {
    inner: Arc<dyn StoresServerSessions>,
}

impl SingleUseTicketStore {
    /// Wraps `inner`, which keeps the sessions.
    pub fn new(inner: Arc<dyn StoresServerSessions>) -> SingleUseTicketStore {
        SingleUseTicketStore { inner }
    }
}

impl StoresServerSessions for SingleUseTicketStore {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.inner.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.take(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.take(key)
    }

    fn can_cache(&self) -> bool {
        self.inner.can_cache()
    }
}

/// How a client checks the server's certificate.
#[derive(Clone, Debug)]
pub enum ServerVerification {
    /// Verify the chain and the server name against these roots with webpki.
    Roots(Arc<RootCertStore>),
    /// Accept any chain for any name, but still check the CertificateVerify signature, which
    /// proves the server holds the certificate's key. For benchmarks and tests only; mvfst tperf
    /// clients do the same.
    AcceptAnyCertificate,
}

/// Builds a client config for QUIC.
///
/// `alpn` lists the application protocols to offer, in preference order; with an empty list the
/// client does not offer any.
///
/// Fails with a [`rustls::Error`] when the rewritten provider does not have a TLS 1.3 suite or a
/// key exchange group.
pub fn client_config(
    provider: CryptoProvider,
    time: Arc<dyn TimeProvider>,
    verification: ServerVerification,
    alpn: &[&[u8]],
) -> Result<ClientConfig, rustls::Error> {
    build_client_config(provider, time, verification, alpn, None)
}

/// Builds a client config for QUIC, like [`client_config`], under which the client presents
/// `cert_chain` and proves that it holds `key` when the server requests a certificate.
///
/// Fails as [`client_config`] does, and also when the provider cannot load `key` or `key` does
/// not match the first certificate of `cert_chain`.
pub fn client_config_with_cert(
    provider: CryptoProvider,
    time: Arc<dyn TimeProvider>,
    verification: ServerVerification,
    alpn: &[&[u8]],
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, rustls::Error> {
    build_client_config(provider, time, verification, alpn, Some((cert_chain, key)))
}

/// Builds a TLS 1.3-only client config under which the client presents `cert`, a chain and its
/// key, when the server requests a certificate; without `cert`, it does not present one.
fn build_client_config(
    provider: CryptoProvider,
    time: Arc<dyn TimeProvider>,
    verification: ServerVerification,
    alpn: &[&[u8]],
    cert: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, rustls::Error> {
    let provider = Arc::new(mvfstr_crypto::with_quic_suites(provider));
    let builder = ClientConfig::builder_with_details(provider.clone(), time)
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match verification {
        ServerVerification::Roots(roots) => builder.with_root_certificates(roots),
        ServerVerification::AcceptAnyCertificate => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert::new(&provider))),
    };
    let mut config = match cert {
        Some((cert_chain, key)) => builder.with_client_auth_cert(cert_chain, key)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// A certificate verifier that accepts any chain and name but checks the CertificateVerify
/// signature with the provider's algorithms.
pub struct AcceptAnyServerCert {
    algorithms: WebPkiSupportedAlgorithms,
}

impl AcceptAnyServerCert {
    /// Builds a verifier that checks signatures with `provider`'s verification algorithms.
    pub fn new(provider: &CryptoProvider) -> AcceptAnyServerCert {
        AcceptAnyServerCert {
            algorithms: provider.signature_verification_algorithms,
        }
    }
}

impl fmt::Debug for AcceptAnyServerCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptAnyServerCert")
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustls::pki_types::PrivatePkcs8KeyDer;

    use super::*;
    use crate::time::ManualTimeProvider;

    fn self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        (vec![certified.cert.der().clone()], key.into())
    }

    fn only_mvfstr_tls13_suites(provider: &CryptoProvider) -> bool {
        !provider.cipher_suites.is_empty()
            && provider.cipher_suites.iter().all(|suite| {
                suite
                    .tls13()
                    .is_some_and(|suite| mvfstr_crypto::quic_algorithm(suite).is_some())
            })
    }

    #[test]
    fn configs_use_mvfstr_suites_the_alpn_list_and_the_callers_time() {
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_790_000_000));
        let time = Arc::new(ManualTimeProvider::new(now));
        let (chain, key) = self_signed();
        let server = server_config(
            mvfstr_crypto::default_provider(),
            time.clone(),
            chain,
            key,
            &[b"h3", b"hq-interop"],
        )
        .unwrap();
        assert_eq!(
            server.alpn_protocols,
            [b"h3".to_vec(), b"hq-interop".to_vec()]
        );
        assert!(only_mvfstr_tls13_suites(server.crypto_provider()));
        assert_eq!(server.time_provider.current_time(), Some(now));
        assert_eq!(server.max_early_data_size, 0);

        let client = client_config(
            mvfstr_crypto::default_provider(),
            time.clone(),
            ServerVerification::AcceptAnyCertificate,
            &[],
        )
        .unwrap();
        assert!(client.alpn_protocols.is_empty());
        assert!(only_mvfstr_tls13_suites(client.crypto_provider()));
        let later = UnixTime::since_unix_epoch(Duration::from_secs(1_790_000_100));
        time.set(later);
        assert_eq!(client.time_provider.current_time(), Some(later));
        assert!(!client.enable_early_data);
    }

    #[test]
    fn an_early_data_config_takes_0rtt_and_resumes_each_ticket_once() {
        let time = Arc::new(ManualTimeProvider::new(UnixTime::since_unix_epoch(
            Duration::from_secs(1_790_000_000),
        )));
        let (chain, key) = self_signed();
        let server =
            server_config(mvfstr_crypto::default_provider(), time, chain, key, &[]).unwrap();
        let early = early_data_server_config(&server);
        assert_eq!(early.max_early_data_size, u32::MAX);
        assert!(early.send_tls13_tickets >= 1);
        assert!(!early.ticketer.enabled());
        assert_eq!(
            server.max_early_data_size, 0,
            "the plain config is unchanged"
        );

        // A session stored through either config is handed out once, by a lookup of either kind.
        assert!(
            server
                .session_storage
                .put(b"first".to_vec(), b"one".to_vec())
        );
        assert_eq!(early.session_storage.get(b"first"), Some(b"one".to_vec()));
        assert_eq!(early.session_storage.take(b"first"), None);
        assert_eq!(server.session_storage.get(b"first"), None);
        assert!(
            early
                .session_storage
                .put(b"second".to_vec(), b"two".to_vec())
        );
        assert_eq!(early.session_storage.take(b"second"), Some(b"two".to_vec()));
        assert_eq!(early.session_storage.get(b"second"), None);
    }

    #[test]
    fn a_server_that_asks_for_client_certificates_needs_a_root_to_verify_them() {
        let time = Arc::new(ManualTimeProvider::new(UnixTime::since_unix_epoch(
            Duration::from_secs(1_790_000_000),
        )));
        let (chain, key) = self_signed();
        let refused = server_config_with_client_auth(
            mvfstr_crypto::default_provider(),
            time,
            chain,
            key,
            &[b"h3"],
            Arc::new(RootCertStore::empty()),
        );
        assert!(
            matches!(refused, Err(rustls::Error::General(_))),
            "{refused:?}"
        );
    }
}
