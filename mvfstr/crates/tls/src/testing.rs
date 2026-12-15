/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Test support: a [`TlsHost`] that runs each handshake on rustls. Not for production use.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;

use mvfstr_crypto::TrafficSecret;
use mvfstr_wire::Side;
use rustls::AlertDescription;
use rustls::ClientConfig;
use rustls::KeyLog;
use rustls::ServerConfig;
use rustls::pki_types::ServerName;
use rustls::quic;

use crate::external::SecretPair;
use crate::external::TlsConnId;
use crate::external::TlsHost;
use crate::external::TlsInput;
use crate::external::TlsPoll;
use crate::external::TlsStep;
use crate::external::TlsSuite;
use crate::session::Level;
use crate::session::rustls_version;

/// A [`TlsHost`] that runs each connection's handshake on rustls's QUIC state machine, as an
/// External session's host, so that tests can compare the External backend with the rustls one.
///
/// rustls hands out built packet keys rather than traffic secrets, so the host runs its
/// connections on a copy of its config whose key log collects the secrets, and delivers those.
pub struct RustlsHost {
    server: Option<Arc<ServerConfig>>,
    client: Option<Arc<ClientConfig>>,
    /// The key log of the config the host's connections run on.
    log: Arc<SecretLog>,
    conns: HashMap<TlsConnId, Hosted>,
    /// Whether each step waits in `held` until [`poll_ready`](TlsHost::poll_ready).
    deferred: bool,
    held: VecDeque<(TlsConnId, TlsStep)>,
}

/// One connection's rustls state.
struct Hosted {
    conn: quic::Connection,
    /// The level of the bytes rustls writes next.
    level: Level,
    /// Whether the peer's transport parameters and the ALPN went out in a step.
    params_reported: bool,
    /// Whether a step reported the handshake's success, and early data accepted.
    success_reported: bool,
    early_reported: bool,
    /// Whether a step carried the client's early secret, which rustls logs once.
    early_delivered: bool,
}

impl RustlsHost {
    /// Builds a host for server connections.
    pub fn server(config: Arc<ServerConfig>) -> RustlsHost {
        let log = Arc::new(SecretLog::new(config.key_log.clone()));
        let mut config = ServerConfig::clone(&config);
        config.key_log = log.clone();
        RustlsHost {
            server: Some(Arc::new(config)),
            client: None,
            log,
            conns: HashMap::new(),
            deferred: false,
            held: VecDeque::new(),
        }
    }

    /// Builds a host for client connections.
    pub fn client(config: Arc<ClientConfig>) -> RustlsHost {
        let log = Arc::new(SecretLog::new(config.key_log.clone()));
        let mut config = ClientConfig::clone(&config);
        config.key_log = log.clone();
        RustlsHost {
            server: None,
            client: Some(Arc::new(config)),
            log,
            conns: HashMap::new(),
            deferred: false,
            held: VecDeque::new(),
        }
    }

    /// Makes the host answer every later input with [`TlsPoll::Pending`] and return its step from
    /// the next [`poll_ready`](TlsHost::poll_ready), as a host whose work completes
    /// asynchronously does.
    pub fn set_deferred(&mut self, deferred: bool) {
        self.deferred = deferred;
    }

    /// Returns the number of connections whose rustls state the host holds.
    pub fn connections(&self) -> usize {
        self.conns.len()
    }

    /// Creates the rustls connection for `conn` and puts what it writes first into `step`.
    /// Returns `None` if the host cannot create it.
    fn start(&mut self, conn: TlsConnId, start: Start<'_>, step: &mut TlsStep) -> Option<()> {
        let version = rustls_version(start.version).ok()?;
        let rustls_conn: quic::Connection = match (start.side, &self.server, &self.client) {
            (Side::Server, Some(config), _) => {
                let params = start.transport_params.to_vec();
                quic::ServerConnection::new(config.clone(), version, params)
                    .ok()?
                    .into()
            }
            (Side::Client, _, Some(config)) => {
                let name = start.server_name.unwrap_or_default().to_string();
                let name = ServerName::try_from(name).ok()?;
                let params = start.transport_params.to_vec();
                quic::ClientConnection::new(config.clone(), version, name, params)
                    .ok()?
                    .into()
            }
            _ => return None,
        };
        let mut hosted = Hosted {
            conn: rustls_conn,
            level: Level::Initial,
            params_reported: false,
            success_reported: false,
            early_reported: false,
            early_delivered: false,
        };
        hosted.write(&self.log, step);
        self.conns.insert(conn, hosted);
        Some(())
    }
}

/// The fields of [`TlsInput::Start`].
struct Start<'a> {
    side: Side,
    version: mvfstr_wire::Version,
    transport_params: &'a [u8],
    server_name: Option<&'a str>,
}

impl Hosted {
    /// Feeds rustls the bytes and puts what it writes into `step`, with the secrets from `log`.
    fn read(&mut self, log: &SecretLog, data: &[bytes::Bytes], step: &mut TlsStep) {
        for chunk in data {
            #[warn(warnings)]
            if let Err(error) = self.conn.read_hs(chunk) {
                step.alert = Some(u8::from(self.alert_for(&error)));
                return;
            }
        }
        self.write(log, step);
        // A resuming client holds the parameters stored with the session until the server's
        // EncryptedExtensions replace them, which happens before its 1-RTT keys.
        let current = match self.conn {
            quic::Connection::Client(_) => self.level == Level::OneRtt,
            quic::Connection::Server(_) => true,
        };
        if !self.params_reported
            && current
            && let Some(params) = self.conn.quic_transport_parameters()
        {
            step.peer_transport_params = Some(params.to_vec());
            step.alpn = self.conn.alpn_protocol().map(<[u8]>::to_vec);
            self.params_reported = true;
        }
        if let quic::Connection::Client(conn) = &self.conn
            && !self.early_reported
            && conn.is_early_data_accepted()
        {
            step.early_success = true;
            self.early_reported = true;
        }
        if !self.success_reported && !self.conn.is_handshaking() {
            step.handshake_success = true;
            self.success_reported = true;
        }
    }

    /// Returns the alert for a rustls failure: the one rustls raised, decode_error for a message
    /// it refused without one (as the rustls backend reports it), and internal_error otherwise,
    /// since a step carries a failure only as an alert.
    fn alert_for(&self, error: &rustls::Error) -> AlertDescription {
        match (self.conn.alert(), error) {
            (Some(alert), _) => alert,
            (None, rustls::Error::InvalidMessage(_)) => AlertDescription::DecodeError,
            (None, _) => AlertDescription::InternalError,
        }
    }

    /// Drains what rustls writes into `step`, replacing its keys with the secrets from `log`.
    fn write(&mut self, log: &SecretLog, step: &mut TlsStep) {
        // rustls has 0-RTT keys once a client offers early data or a server accepts it.
        if !self.early_delivered
            && self.conn.zero_rtt_keys().is_some()
            && let Some(early) = log.take(CLIENT_EARLY)
        {
            self.early_delivered = true;
            step.client_early = Some(early);
            step.suite = self.suite();
            match self.conn {
                // A server has the keys only once it accepts early data.
                quic::Connection::Server(_) => {
                    step.early_success = true;
                    self.early_reported = true;
                }
                // Until the server's own arrive, rustls returns the parameters stored with the
                // session.
                quic::Connection::Client(_) => {
                    step.resumed_transport_params =
                        self.conn.quic_transport_parameters().map(<[u8]>::to_vec);
                }
            }
        }
        while let Some(change) = self.conn.write_hs(&mut step.crypto[self.level as usize]) {
            match change {
                quic::KeyChange::Handshake { .. } => {
                    self.level = Level::Handshake;
                    step.handshake = Some(log.pair(CLIENT_HANDSHAKE, SERVER_HANDSHAKE));
                }
                quic::KeyChange::OneRtt { .. } => {
                    self.level = Level::OneRtt;
                    step.app = Some(log.pair(CLIENT_APP, SERVER_APP));
                    step.exporter = log.take(EXPORTER);
                }
            }
            step.suite = self.suite();
        }
    }

    /// Returns the negotiated suite, or the suite of the session a client resumes.
    fn suite(&self) -> Option<TlsSuite> {
        let suite = self.conn.negotiated_cipher_suite()?;
        TlsSuite::from_codepoint(u16::from(suite.suite()))
    }
}

const CLIENT_EARLY: &str = "CLIENT_EARLY_TRAFFIC_SECRET";
const CLIENT_HANDSHAKE: &str = "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
const SERVER_HANDSHAKE: &str = "SERVER_HANDSHAKE_TRAFFIC_SECRET";
const CLIENT_APP: &str = "CLIENT_TRAFFIC_SECRET_0";
const SERVER_APP: &str = "SERVER_TRAFFIC_SECRET_0";
const EXPORTER: &str = "EXPORTER_SECRET";

/// The labels of the secrets the host delivers.
const LABELS: [&str; 6] = [
    CLIENT_EARLY,
    CLIENT_HANDSHAKE,
    SERVER_HANDSHAKE,
    CLIENT_APP,
    SERVER_APP,
    EXPORTER,
];

/// A key log that keeps the secrets the host delivers, by connection and label, and passes every
/// secret on to the key log of the config it replaced. rustls logs only while the host handles a
/// connection's input, so a secret belongs to the connection [`enter`](Self::enter) named last.
struct SecretLog {
    forward: Arc<dyn KeyLog>,
    state: Mutex<LogState>,
}

#[derive(Default)]
struct LogState {
    current: Option<TlsConnId>,
    secrets: Vec<(TlsConnId, &'static str, TrafficSecret)>,
}

impl SecretLog {
    fn new(forward: Arc<dyn KeyLog>) -> SecretLog {
        SecretLog {
            forward,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, LogState> {
        self.state.lock().expect("should not be poisoned")
    }

    /// Makes `conn` the connection whose secrets rustls logs and the host takes.
    fn enter(&self, conn: TlsConnId) {
        self.state().current = Some(conn);
    }

    /// Drops the secrets of `conn` the host did not take.
    fn forget(&self, conn: TlsConnId) {
        self.state()
            .secrets
            .retain(|(logged, _, _)| *logged != conn);
    }

    /// Removes and returns the current connection's secret logged under `label`.
    fn take(&self, label: &str) -> Option<TrafficSecret> {
        let mut state = self.state();
        let current = state.current?;
        let at = state
            .secrets
            .iter()
            .position(|(conn, logged, _)| *conn == current && *logged == label)?;
        let (_, _, secret) = state.secrets.swap_remove(at);
        Some(secret)
    }

    /// Removes and returns the current connection's client and server secrets logged under
    /// `client` and `server`.
    fn pair(&self, client: &str, server: &str) -> SecretPair {
        let take = |label: &str| {
            self.take(label)
                .expect("rustls logs a secret before it installs its keys")
        };
        SecretPair {
            client: take(client),
            server: take(server),
        }
    }
}

impl KeyLog for SecretLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        if self.forward.will_log(label) {
            self.forward.log(label, client_random, secret);
        }
        let Some(label) = LABELS.into_iter().find(|known| *known == label) else {
            return;
        };
        let Ok(secret) = TrafficSecret::new(secret) else {
            return;
        };
        let mut state = self.state();
        if let Some(conn) = state.current {
            state.secrets.push((conn, label, secret));
        }
    }
}

impl fmt::Debug for SecretLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretLog").finish_non_exhaustive()
    }
}

impl TlsHost for RustlsHost {
    fn handle(&mut self, conn: TlsConnId, input: TlsInput<'_>) -> TlsPoll {
        let mut step = TlsStep::default();
        self.log.enter(conn);
        match input {
            TlsInput::Start {
                side,
                version,
                transport_params,
                server_name,
                ..
            } => {
                self.log.forget(conn);
                let start = Start {
                    side,
                    version,
                    transport_params,
                    server_name,
                };
                if self.start(conn, start, &mut step).is_none() {
                    self.log.forget(conn);
                    step.alert = Some(u8::from(AlertDescription::InternalError));
                }
            }
            TlsInput::Crypto { data, .. } => match self.conns.get_mut(&conn) {
                Some(hosted) => hosted.read(&self.log, data, &mut step),
                None => step.alert = Some(u8::from(AlertDescription::InternalError)),
            },
            TlsInput::WriteTicket { .. } => {}
            TlsInput::Finish => {
                self.conns.remove(&conn);
                self.log.forget(conn);
            }
        }
        if self.deferred {
            self.held.push_back((conn, step));
            return TlsPoll::Pending;
        }
        TlsPoll::Ready(step)
    }

    fn poll_ready(&mut self) -> Option<(TlsConnId, TlsStep)> {
        self.held.pop_front()
    }

    fn cancel(&mut self, conn: TlsConnId) {
        self.conns.remove(&conn);
        self.log.forget(conn);
        self.held.retain(|(held, _)| *held != conn);
    }
}

/// Test fixtures shared by the crate's unit tests: a deterministic crypto provider, so that two
/// handshakes with the same inputs write the same bytes, configs over it, and an in-memory
/// handshake harness.
#[cfg(test)]
pub(crate) mod fixtures {
    use std::sync::Arc;
    use std::time::Duration;

    use mvfstr_crypto::KeySet;
    use mvfstr_crypto::PacketKey;
    use mvfstr_crypto::PacketKeys;
    use mvfstr_crypto::protect_header;
    use mvfstr_wire::Side;
    use mvfstr_wire::Version;
    use rustls::NamedGroup;
    use rustls::crypto::ActiveKeyExchange;
    use rustls::crypto::CryptoProvider;
    use rustls::crypto::GetRandomFailed;
    use rustls::crypto::SecureRandom;
    use rustls::crypto::SharedSecret;
    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::pki_types::ServerName;
    use rustls::pki_types::UnixTime;

    use super::RustlsHost;
    use crate::ServerVerification;
    use crate::external::TlsConnId;
    use crate::external::TlsHost;
    use crate::external::TlsPoll;
    use crate::session::KeyChange;
    use crate::session::Level;
    use crate::session::TlsError;
    use crate::session::TlsSession;
    use crate::time::ManualTimeProvider;

    /// 2026-09-21, the Unix time the tests run at.
    pub(crate) const NOW: u64 = 1_790_000_000;

    /// A random source that returns the same bytes every time.
    #[derive(Debug)]
    struct FixedRandom;

    impl SecureRandom for FixedRandom {
        fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
            for (i, byte) in buf.iter_mut().enumerate() {
                *byte = 0x5a ^ i as u8;
            }
            Ok(())
        }
    }

    /// A stand-in key exchange whose key share is fixed and whose shared secret is the two shares
    /// in order. It is not secure at all; it makes handshakes repeatable byte for byte.
    #[derive(Debug)]
    pub(crate) struct FixedKx(NamedGroup, u8);

    struct FixedShare {
        group: NamedGroup,
        share: [u8; 32],
    }

    impl SupportedKxGroup for FixedKx {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
            Ok(Box::new(FixedShare {
                group: self.0,
                share: [self.1; 32],
            }))
        }

        fn name(&self) -> NamedGroup {
            self.0
        }
    }

    impl ActiveKeyExchange for FixedShare {
        fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
            let (low, high) = if self.share[..] <= *peer {
                (&self.share[..], peer)
            } else {
                (peer, &self.share[..])
            };
            Ok(SharedSecret::from(&[low, high].concat()[..]))
        }

        fn pub_key(&self) -> &[u8] {
            &self.share
        }

        fn group(&self) -> NamedGroup {
            self.group
        }
    }

    /// A stand-in for X25519, which clients offer first.
    pub(crate) static X25519: FixedKx = FixedKx(NamedGroup::X25519, 0x25);
    /// A stand-in for P-384, which clients offer second, so a server with only this group answers
    /// with a HelloRetryRequest.
    pub(crate) static P384: FixedKx = FixedKx(NamedGroup::secp384r1, 0x38);

    /// Returns the default provider with a fixed random source and stand-in key exchange groups.
    fn provider(groups: &[&'static FixedKx]) -> CryptoProvider {
        let mut provider = mvfstr_crypto::default_provider();
        provider.secure_random = &FixedRandom;
        provider.kx_groups = groups
            .iter()
            .map(|&group| group as &'static dyn SupportedKxGroup)
            .collect();
        provider
    }

    /// An Ed25519 certificate for localhost and its key. Ed25519 signatures are deterministic.
    pub(crate) struct Cert {
        chain: Vec<CertificateDer<'static>>,
        key: PrivatePkcs8KeyDer<'static>,
    }

    impl Cert {
        pub(crate) fn new() -> Cert {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let cert = params.self_signed(&key).unwrap();
            Cert {
                chain: vec![cert.der().clone()],
                key: PrivatePkcs8KeyDer::from(key.serialize_der()),
            }
        }
    }

    fn time() -> Arc<ManualTimeProvider> {
        Arc::new(ManualTimeProvider::new(UnixTime::since_unix_epoch(
            Duration::from_secs(NOW),
        )))
    }

    /// Returns a server config with a fresh session cache.
    pub(crate) fn server_config(
        cert: &Cert,
        alpn: &[&[u8]],
        groups: &[&'static FixedKx],
    ) -> Arc<rustls::ServerConfig> {
        let key = PrivateKeyDer::from(cert.key.clone_key());
        let config =
            crate::server_config(provider(groups), time(), cert.chain.clone(), key, alpn).unwrap();
        Arc::new(config)
    }

    /// Returns a client config with a fresh ticket store, offering X25519 then P-384.
    pub(crate) fn client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        client_config_with(ServerVerification::AcceptAnyCertificate, alpn)
    }

    /// Returns a fresh client config that checks the server's certificate with `verification`.
    pub(crate) fn client_config_with(
        verification: ServerVerification,
        alpn: &[&[u8]],
    ) -> Arc<rustls::ClientConfig> {
        let config =
            crate::client_config(provider(&[&X25519, &P384]), time(), verification, alpn).unwrap();
        Arc::new(config)
    }

    pub(crate) fn localhost() -> ServerName<'static> {
        ServerName::try_from("localhost").unwrap()
    }

    pub(crate) const CLIENT_PARAMS: &[u8] = b"client transport parameters";
    pub(crate) const SERVER_PARAMS: &[u8] = b"server transport parameters";

    /// Seals a fixed short-header packet with `keys`, header protection included, so that two key
    /// sets can be compared by what they produce.
    pub(crate) fn sealed(keys: &PacketKeys) -> Vec<u8> {
        let header = [0x41, 0xd1, 0xd1, 0xd1, 0xd1, 0x00, 0x05];
        let mut packet = [&header[..], &[0x42; 32]].concat();
        let tag = keys
            .packet()
            .encrypt_in_place(5, &header, &mut packet[header.len()..])
            .unwrap();
        packet.extend_from_slice(tag.as_ref());
        protect_header(keys.header(), &mut packet, header.len() - 2).unwrap();
        packet
    }

    /// Seals the packet [`sealed`] seals, with rustls's keys.
    pub(crate) fn rustls_sealed(keys: &rustls::quic::DirectionalKeys) -> Vec<u8> {
        let header = [0x41, 0xd1, 0xd1, 0xd1, 0xd1, 0x00, 0x05];
        let mut packet = [&header[..], &[0x42; 32]].concat();
        let tag = keys
            .packet
            .encrypt_in_place(5, &header, &mut packet[header.len()..])
            .unwrap();
        packet.extend_from_slice(tag.as_ref());
        let pn_offset = header.len() - 2;
        let sample = packet[pn_offset + 4..][..keys.header.sample_len()].to_vec();
        let (first, rest) = packet.split_first_mut().unwrap();
        let pn = &mut rest[pn_offset - 1..pn_offset + 1];
        keys.header.encrypt_in_place(&sample, first, pn).unwrap();
        packet
    }

    /// Returns what a key set produces in each direction.
    pub(crate) fn key_set_fingerprint(keys: &KeySet) -> String {
        format!("{:?}/{:?}", sealed(&keys.local), sealed(&keys.remote))
    }

    /// Returns what a key change produces, for comparing two handshakes.
    pub(crate) fn fingerprint(change: &KeyChange) -> String {
        match change {
            KeyChange::Handshake(keys) => format!("Handshake {}", key_set_fingerprint(keys)),
            KeyChange::OneRtt { keys, .. } => format!("OneRtt {}", key_set_fingerprint(keys)),
            KeyChange::ZeroRtt(keys) => format!("ZeroRtt {:?}", sealed(keys)),
        }
    }

    /// One input a peer handed its host: its kind, its level, and its chunk lengths.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Handed {
        Start(Side),
        Crypto(Level, Vec<usize>),
        WriteTicket(Vec<u8>),
        Finish,
    }

    /// One endpoint of an in-memory handshake: its session, the host of an External session,
    /// CRYPTO bytes received per level and not yet read, and what TLS produced.
    pub(crate) struct Peer {
        pub(crate) tls: TlsSession,
        pub(crate) host: Option<RustlsHost>,
        pub(crate) inbox: [Vec<u8>; 3],
        /// Each chunk of CRYPTO bytes sent, with its level, in order.
        pub(crate) sent: Vec<(Level, Vec<u8>)>,
        /// Each key change, in order.
        pub(crate) keys: Vec<KeyChange>,
        /// Each input handed to the host, in order.
        pub(crate) handed: Vec<Handed>,
    }

    pub(crate) const CONN: TlsConnId = TlsConnId(7);

    impl Peer {
        pub(crate) fn inline(tls: TlsSession) -> Peer {
            Peer {
                tls,
                host: None,
                inbox: Default::default(),
                sent: Vec::new(),
                keys: Vec::new(),
                handed: Vec::new(),
            }
        }

        pub(crate) fn external(tls: TlsSession, host: RustlsHost) -> Peer {
            Peer {
                host: Some(host),
                ..Peer::inline(tls)
            }
        }

        pub(crate) fn rustls_client(version: Version, alpn: &[&[u8]]) -> Peer {
            let config = client_config(alpn);
            let tls = TlsSession::client(config, version, localhost(), CLIENT_PARAMS.to_vec());
            Peer::inline(tls.unwrap())
        }

        pub(crate) fn rustls_server(config: Arc<rustls::ServerConfig>, version: Version) -> Peer {
            let tls = TlsSession::server(config, version, SERVER_PARAMS.to_vec());
            Peer::inline(tls.unwrap())
        }

        pub(crate) fn external_server(config: Arc<rustls::ServerConfig>, version: Version) -> Peer {
            let peer = std::net::Ipv4Addr::LOCALHOST.into();
            let tls = TlsSession::external_server(version, SERVER_PARAMS.to_vec(), peer);
            Peer::external(tls.unwrap(), RustlsHost::server(config))
        }

        pub(crate) fn external_client(version: Version, alpn: &[&[u8]]) -> Peer {
            let tls = TlsSession::external_client(version, "localhost", CLIENT_PARAMS.to_vec());
            Peer::external(tls.unwrap(), RustlsHost::client(client_config(alpn)))
        }

        /// Delivers a step the host completed later, then hands the session's inputs to the host
        /// and delivers the steps it returns at once. Returns whether a step was delivered.
        pub(crate) fn run_host(&mut self) -> Result<bool, TlsError> {
            let Some(host) = &mut self.host else {
                return Ok(false);
            };
            let mut delivered = false;
            if let Some((conn, step)) = host.poll_ready() {
                assert_eq!(conn, CONN);
                self.tls.deliver(step)?;
                delivered = true;
            }
            loop {
                let due = self.tls.has_tls_input();
                let Some(input) = self.tls.tls_input() else {
                    assert!(
                        !due,
                        "has_tls_input saw an input tls_input does not hand out"
                    );
                    break;
                };
                assert!(due, "has_tls_input missed an input");
                self.handed.push(Handed::of(&input));
                match host.handle(CONN, input) {
                    TlsPoll::Ready(step) => self.tls.deliver(step)?,
                    TlsPoll::Pending => break,
                }
                delivered = true;
            }
            Ok(delivered)
        }

        /// Feeds TLS the bytes waiting at its read level, as QUIC would once it can decrypt them,
        /// and lets the host work on them.
        pub(crate) fn read(&mut self) -> Result<bool, TlsError> {
            let level = self.tls.read_level();
            let data = std::mem::take(&mut self.inbox[level as usize]);
            if data.is_empty() {
                return Ok(false);
            }
            self.tls.read_crypto(level, &data)?;
            self.run_host()?;
            Ok(true)
        }

        /// Drains TLS output into `to`'s inboxes and records it.
        pub(crate) fn write(&mut self, to: &mut Peer) -> Result<bool, TlsError> {
            let mut progressed = self.run_host()?;
            let mut buf = Vec::new();
            while let Some(out) = self.tls.write_crypto(&mut buf)? {
                progressed = true;
                let bytes = buf.split_off(buf.len() - out.len);
                if !bytes.is_empty() {
                    to.inbox[out.level as usize].extend_from_slice(&bytes);
                    self.sent.push((out.level, bytes));
                }
                self.keys.extend(out.keys);
            }
            Ok(progressed)
        }

        pub(crate) fn fingerprints(&self) -> Vec<String> {
            self.keys.iter().map(fingerprint).collect()
        }
    }

    impl Handed {
        pub(crate) fn of(input: &crate::external::TlsInput<'_>) -> Handed {
            use crate::external::TlsInput;
            match input {
                TlsInput::Start { side, .. } => Handed::Start(*side),
                TlsInput::Crypto { level, data } => {
                    Handed::Crypto(*level, data.iter().map(|chunk| chunk.len()).collect())
                }
                TlsInput::WriteTicket { app_token } => Handed::WriteTicket(app_token.to_vec()),
                TlsInput::Finish => Handed::Finish,
            }
        }
    }

    /// Runs the handshake while either side makes progress. Returns the first error, with the
    /// side that raised it.
    pub(crate) fn run(client: &mut Peer, server: &mut Peer) -> Result<(), (Side, TlsError)> {
        let client_err = |e| (Side::Client, e);
        let server_err = |e| (Side::Server, e);
        loop {
            let mut progressed = client.write(server).map_err(client_err)?;
            progressed |= server.read().map_err(server_err)?;
            progressed |= server.write(client).map_err(server_err)?;
            progressed |= client.read().map_err(client_err)?;
            if !progressed {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use mvfstr_crypto::KeySet;
    use mvfstr_crypto::PacketKeys;
    use mvfstr_wire::Side;
    use mvfstr_wire::Version;

    use super::fixtures::*;
    use super::*;
    use crate::external::TlsSuite;
    use crate::session::Level;
    use crate::session::TlsSession;

    fn ready(poll: TlsPoll) -> TlsStep {
        match poll {
            TlsPoll::Ready(step) => step,
            TlsPoll::Pending => panic!("the host answered later"),
        }
    }

    #[test]
    fn a_server_host_answers_a_client_hello_as_an_inline_rustls_server_does() {
        let cert = Cert::new();
        let mut client = Peer::rustls_client(Version::V1, &[b"h3"]);
        let mut server =
            Peer::rustls_server(server_config(&cert, &[b"h3"], &[&X25519]), Version::V1);
        client.write(&mut server).unwrap();
        let hello = server.inbox[Level::Initial as usize].clone();
        server.read().unwrap();
        server.write(&mut client).unwrap();

        let mut host = RustlsHost::server(server_config(&cert, &[b"h3"], &[&X25519]));
        let start = TlsInput::Start {
            side: Side::Server,
            version: Version::V1,
            transport_params: SERVER_PARAMS,
            server_name: None,
            peer: None,
        };
        let started = ready(host.handle(CONN, start));
        assert!(started.crypto.iter().all(Vec::is_empty));
        let data = [Bytes::from(hello)];
        let input = TlsInput::Crypto {
            level: Level::Initial,
            data: &data,
        };
        let step = ready(host.handle(CONN, input));

        let inline_bytes = |level: Level| -> Vec<u8> {
            let chunks = server.sent.iter().filter(|(at, _)| *at == level);
            chunks.flat_map(|(_, bytes)| bytes.clone()).collect()
        };
        assert_eq!(step.crypto[0], inline_bytes(Level::Initial), "ServerHello");
        assert_eq!(
            step.crypto[1],
            inline_bytes(Level::Handshake),
            "EncryptedExtensions to Finished"
        );
        assert!(step.crypto[2].is_empty());
        let suite = server
            .tls
            .rustls()
            .unwrap()
            .negotiated_cipher_suite()
            .unwrap();
        let suite = TlsSuite::from_codepoint(u16::from(suite.suite())).unwrap();
        assert_eq!(step.suite, Some(suite));
        assert_eq!(step.peer_transport_params.as_deref(), Some(CLIENT_PARAMS));
        assert_eq!(step.alpn.as_deref(), Some(&b"h3"[..]));
        assert!(!step.handshake_success && step.alert.is_none() && step.client_early.is_none());
        assert!(step.exporter.is_some());

        // The secrets give the keys the inline server installed.
        let alg = suite.algorithm();
        let handshake = step.handshake.as_ref().unwrap();
        let app = step.app.as_ref().unwrap();
        let ours = [
            format!(
                "Handshake {}",
                key_set_fingerprint(&KeySet::from_secrets(
                    alg,
                    &handshake.server,
                    &handshake.client
                ))
            ),
            format!(
                "OneRtt {}",
                key_set_fingerprint(&KeySet::from_secrets(alg, &app.server, &app.client))
            ),
        ];
        assert_eq!(server.fingerprints(), ours);
    }

    /// Returns every CRYPTO byte `peer` sent at `level`.
    fn sent_at(peer: &Peer, level: Level) -> Vec<u8> {
        let chunks = peer.sent.iter().filter(|(at, _)| *at == level);
        chunks.flat_map(|(_, bytes)| bytes.clone()).collect()
    }

    #[test]
    fn a_client_host_writes_the_flights_of_an_inline_rustls_client() {
        let cert = Cert::new();
        let mut client = Peer::rustls_client(Version::V1, &[b"h3"]);
        let mut server =
            Peer::rustls_server(server_config(&cert, &[b"h3"], &[&X25519]), Version::V1);
        run(&mut client, &mut server).unwrap();

        let mut host = RustlsHost::client(client_config(&[b"h3"]));
        let start = TlsInput::Start {
            side: Side::Client,
            version: Version::V1,
            transport_params: CLIENT_PARAMS,
            server_name: Some("localhost"),
            peer: None,
        };
        let hello = ready(host.handle(CONN, start));
        assert_eq!(
            hello.crypto[0],
            sent_at(&client, Level::Initial),
            "ClientHello"
        );
        assert!(hello.crypto[1].is_empty() && hello.handshake.is_none() && hello.app.is_none());

        let data = [Bytes::from(sent_at(&server, Level::Initial))];
        let input = TlsInput::Crypto {
            level: Level::Initial,
            data: &data,
        };
        let handshake = ready(host.handle(CONN, input));
        assert!(handshake.crypto.iter().all(Vec::is_empty));
        assert!(handshake.peer_transport_params.is_none() && !handshake.handshake_success);
        let data = [Bytes::from(sent_at(&server, Level::Handshake))];
        let input = TlsInput::Crypto {
            level: Level::Handshake,
            data: &data,
        };
        let finished = ready(host.handle(CONN, input));
        assert_eq!(
            finished.crypto[1],
            sent_at(&client, Level::Handshake),
            "Finished"
        );
        assert!(finished.crypto[0].is_empty() && finished.crypto[2].is_empty());
        assert_eq!(
            finished.peer_transport_params.as_deref(),
            Some(SERVER_PARAMS)
        );
        assert_eq!(finished.alpn.as_deref(), Some(&b"h3"[..]));
        assert!(finished.handshake_success && finished.exporter.is_some());

        let suite = finished.suite.unwrap();
        assert_eq!(handshake.suite, Some(suite));
        let alg = suite.algorithm();
        let handshake = handshake.handshake.as_ref().unwrap();
        let app = finished.app.as_ref().unwrap();
        let ours = [
            format!(
                "Handshake {}",
                key_set_fingerprint(&KeySet::from_secrets(
                    alg,
                    &handshake.client,
                    &handshake.server
                ))
            ),
            format!(
                "OneRtt {}",
                key_set_fingerprint(&KeySet::from_secrets(alg, &app.client, &app.server))
            ),
        ];
        assert_eq!(client.fingerprints(), ours);
    }

    #[test]
    fn a_resuming_client_host_delivers_the_remembered_parameters_with_the_early_secret() {
        let cert = Cert::new();
        let mut server_tls = ServerConfig::clone(&server_config(&cert, &[b"h3"], &[&X25519]));
        server_tls.max_early_data_size = u32::MAX;
        let mut client_tls = ClientConfig::clone(&client_config(&[b"h3"]));
        client_tls.enable_early_data = true;
        let client_tls = Arc::new(client_tls);
        let start = || TlsInput::Start {
            side: Side::Client,
            version: Version::V1,
            transport_params: CLIENT_PARAMS,
            server_name: Some("localhost"),
            peer: None,
        };

        let first = ready(RustlsHost::client(client_tls.clone()).handle(CONN, start()));
        assert!(first.client_early.is_none() && first.resumed_transport_params.is_none());
        // A full handshake leaves the client config a ticket that allows early data.
        let tls = TlsSession::client(
            client_tls.clone(),
            Version::V1,
            localhost(),
            CLIENT_PARAMS.to_vec(),
        );
        let mut client = Peer::inline(tls.unwrap());
        let mut server = Peer::rustls_server(Arc::new(server_tls), Version::V1);
        run(&mut client, &mut server).unwrap();

        let resumed = ready(RustlsHost::client(client_tls).handle(CONN, start()));
        assert!(resumed.client_early.is_some());
        assert_eq!(
            resumed.resumed_transport_params.as_deref(),
            Some(SERVER_PARAMS)
        );
        assert!(resumed.peer_transport_params.is_none());
    }

    #[test]
    fn a_host_that_cannot_run_a_connection_answers_with_internal_error() {
        let mut host = RustlsHost::client(client_config(&[b"h3"]));
        let mut start = |conn, side, version, server_name| {
            let start = TlsInput::Start {
                side,
                version,
                transport_params: CLIENT_PARAMS,
                server_name,
                peer: None,
            };
            ready(host.handle(TlsConnId(conn), start)).alert
        };
        let no_config = start(1, Side::Server, Version::V1, None);
        let draft_29 = start(2, Side::Client, Version(0xff00_001d), Some("localhost"));
        let bad_name = start(3, Side::Client, Version::V1, Some(""));
        let data = [Bytes::from_static(b"hello")];
        let input = TlsInput::Crypto {
            level: Level::Initial,
            data: &data,
        };
        let unknown = ready(host.handle(TlsConnId(4), input)).alert;
        // internal_error (80).
        let alerts = [no_config, draft_29, bad_name, unknown];
        assert_eq!(alerts, [Some(80); 4]);
        assert_eq!(host.connections(), 0);
    }

    #[test]
    fn cancelling_a_connection_drops_its_state_and_any_step_held_for_it() {
        let mut host = RustlsHost::client(client_config(&[b"h3"]));
        host.set_deferred(true);
        let start = |host: &mut RustlsHost, conn| {
            let start = TlsInput::Start {
                side: Side::Client,
                version: Version::V1,
                transport_params: CLIENT_PARAMS,
                server_name: Some("localhost"),
                peer: None,
            };
            assert!(matches!(host.handle(conn, start), TlsPoll::Pending));
        };
        start(&mut host, CONN);
        start(&mut host, TlsConnId(8));
        assert_eq!(host.connections(), 2);
        host.cancel(CONN);
        assert_eq!(host.connections(), 1);
        let (conn, _) = host.poll_ready().unwrap();
        assert_eq!(conn, TlsConnId(8));
        assert!(host.poll_ready().is_none());
    }

    /// Hands `host` the start of connection `conn` on `side`.
    fn start(host: &mut RustlsHost, conn: TlsConnId, side: Side) -> TlsStep {
        let start = TlsInput::Start {
            side,
            version: Version::V1,
            transport_params: match side {
                Side::Client => CLIENT_PARAMS,
                Side::Server => SERVER_PARAMS,
            },
            server_name: Some("localhost"),
            peer: None,
        };
        ready(host.handle(conn, start))
    }

    #[test]
    fn a_hosts_connections_run_on_its_one_config_until_they_end() {
        let cert = Cert::new();
        let hosts = [
            (
                Side::Server,
                RustlsHost::server(server_config(&cert, &[b"h3"], &[&X25519])),
            ),
            (Side::Client, RustlsHost::client(client_config(&[b"h3"]))),
        ];
        for (side, mut host) in hosts {
            // The host and each connection running on its config hold the config.
            let holders = |host: &RustlsHost| match side {
                Side::Server => Arc::strong_count(host.server.as_ref().unwrap()),
                Side::Client => Arc::strong_count(host.client.as_ref().unwrap()),
            };
            let alone = holders(&host);
            start(&mut host, TlsConnId(1), side);
            let one = holders(&host);
            start(&mut host, TlsConnId(2), side);
            let two = holders(&host);
            assert!(
                one > alone && two - one == one - alone,
                "{side:?}: every connection runs on the host's config (holders {alone}, {one}, {two})"
            );
            ready(host.handle(TlsConnId(1), TlsInput::Finish));
            host.cancel(TlsConnId(2));
            assert_eq!(holders(&host), alone, "{side:?}");
        }
    }

    #[test]
    fn a_server_host_hands_over_an_early_secret_once_and_keeps_no_secret_of_an_ended_connection() {
        let cert = Cert::new();
        let config = Arc::new(crate::early_data_server_config(&server_config(
            &cert,
            &[b"h3"],
            &[&X25519],
        )));
        let client = |early_data| {
            let mut config = ClientConfig::clone(&client_config(&[b"h3"]));
            config.enable_early_data = early_data;
            let config = Arc::new(config);
            move || {
                let tls = TlsSession::client(
                    config.clone(),
                    Version::V1,
                    localhost(),
                    CLIENT_PARAMS.to_vec(),
                );
                Peer::inline(tls.unwrap())
            }
        };
        let mut host = RustlsHost::server(config.clone());
        let (early, late) = (TlsConnId(1), TlsConnId(2));
        // The fixtures' fixed random source names every ticket alike in the server's single-use
        // store, so each client resumes before the next one's full handshake stores its ticket.
        let mut resume = |conn, connect: &dyn Fn() -> Peer| {
            let mut server = Peer::rustls_server(config.clone(), Version::V1);
            run(&mut connect(), &mut server).unwrap();
            let mut server = Peer::rustls_server(config.clone(), Version::V1);
            connect().write(&mut server).unwrap();
            let data = [Bytes::from(server.inbox[Level::Initial as usize].clone())];
            start(&mut host, conn, Side::Server);
            let input = TlsInput::Crypto {
                level: Level::Initial,
                data: &data,
            };
            ready(host.handle(conn, input))
        };
        let late_step = resume(late, &client(false));
        let early_step = resume(early, &client(true));
        assert!(early_step.client_early.is_some() && early_step.early_success);
        assert!(late_step.client_early.is_none() && late_step.app.is_some());
        for conn in [early, late] {
            let kind = host.conns[&conn].conn.handshake_kind();
            assert_eq!(kind, Some(rustls::HandshakeKind::Resumed), "{conn:?}");
        }
        // The early secret went out once, and the host stops asking rustls for 0-RTT keys.
        assert!(host.conns[&early].early_delivered);
        assert!(!host.conns[&late].early_delivered);

        // rustls logs the early secret of every resumption, so the connection that did not offer
        // early data leaves its secret in the log until it ends.
        let kept = |host: &RustlsHost, conn| {
            let state = host.log.state();
            state.secrets.iter().filter(|(of, ..)| *of == conn).count()
        };
        assert_eq!([kept(&host, early), kept(&host, late)], [0, 1]);
        ready(host.handle(early, TlsInput::Finish));
        assert_eq!(kept(&host, late), 1);
        host.cancel(late);
        assert!(host.log.state().secrets.is_empty());
    }

    #[test]
    fn a_connection_started_under_a_reused_id_without_a_cancel_takes_its_own_early_secret() {
        let cert = Cert::new();
        let config = Arc::new(crate::early_data_server_config(&server_config(
            &cert,
            &[b"h3"],
            &[&X25519],
        )));
        let mut host = RustlsHost::server(config.clone());
        let conn = TlsConnId(1);
        // As in the test above, each resumption follows its own full handshake.
        let resume = |host: &mut RustlsHost, early_data| {
            let mut client = ClientConfig::clone(&client_config(&[b"h3"]));
            client.enable_early_data = early_data;
            let client = Arc::new(client);
            let connect = || {
                let tls = TlsSession::client(
                    client.clone(),
                    Version::V1,
                    localhost(),
                    CLIENT_PARAMS.to_vec(),
                );
                Peer::inline(tls.unwrap())
            };
            let mut server = Peer::rustls_server(config.clone(), Version::V1);
            run(&mut connect(), &mut server).unwrap();
            let mut server = Peer::rustls_server(config.clone(), Version::V1);
            connect().write(&mut server).unwrap();
            let data = [Bytes::from(server.inbox[Level::Initial as usize].clone())];
            start(host, conn, Side::Server);
            let input = TlsInput::Crypto {
                level: Level::Initial,
                data: &data,
            };
            ready(host.handle(conn, input))
        };

        // A resumption without early data leaves its early secret in the log, and the ID starts
        // again with neither Finish nor cancel.
        resume(&mut host, false);
        let kept = host
            .log
            .state()
            .secrets
            .iter()
            .filter(|(of, ..)| *of == conn)
            .count();
        assert_eq!(kept, 1, "the first connection's early secret is left");
        let step = resume(&mut host, true);
        let suite = step.suite.expect("the step names its suite");
        let early = step.client_early.expect("the host accepted 0-RTT");
        let ours = PacketKeys::from_traffic_secret(suite.algorithm(), &early);
        let theirs = host.conns[&conn]
            .conn
            .zero_rtt_keys()
            .expect("rustls accepted 0-RTT");
        assert_eq!(
            sealed(&ours),
            rustls_sealed(&theirs),
            "the early secret is the one rustls derived for the connection now under the ID"
        );
    }
}
