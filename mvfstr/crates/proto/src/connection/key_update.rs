/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Key updates and the AEAD limits (RFC 9001).
//!
//! The connection holds the current 1-RTT keys in its Data space, the next phase's read keys,
//! derived in advance, and the previous phase's read keys for three PTOs after the first packet
//! under the new ones. The next phase's write keys come with its read keys when the TLS backend
//! derives both at once, and are derived when the connection moves to that phase otherwise. A
//! packet whose Key Phase bit differs from the current one opens with the previous keys if its
//! packet number is below every one received in the current phase, else with the next keys, which
//! then become current in both directions. Version 1 connections initiate once the handshake
//! is confirmed and the packets sealed with one key reach the configured interval or 0.8 times the
//! AEAD confidentiality limit, whichever is lower. They also wait until the peer has acknowledged a
//! packet sent with the current keys and, from the second update on, until three PTOs have passed
//! since that acknowledgment. MVFST connections never initiate, following mvfst, and close with
//! AEAD_LIMIT_REACHED at 0.8 times the limit instead.

use std::time::Instant;

use mvfstr_crypto::KeySet;
use mvfstr_crypto::KeyUpdater;
use mvfstr_crypto::PacketKeys;

/// Which read keys open a 1-RTT packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReadKey {
    /// The previous phase's, for a delayed packet.
    Previous,
    /// The current phase's.
    Current,
    /// The next phase's: the peer updated.
    Next,
}

/// The previous phase's read keys.
struct Previous {
    remote: PacketKeys,
    /// When they go: three PTOs after the first packet opened with the current keys.
    discard_at: Option<Instant>,
}

/// The 1-RTT key phases of a connection.
pub(super) struct KeyPhases {
    updater: KeyUpdater,
    /// The Key Phase bit of the current keys.
    pub(super) phase: bool,
    /// The number of updates so far.
    pub(super) generation: u64,
    /// The next phase's read keys.
    next_remote: PacketKeys,
    /// The next phase's write keys, when the TLS backend derived them with its read keys.
    next_local: Option<PacketKeys>,
    previous: Option<Previous>,
    /// The lowest packet number sent with the current keys.
    first_sent: Option<u64>,
    /// The lowest packet number opened with the current keys.
    first_recv: Option<u64>,
    /// The highest packet number opened with the current keys.
    largest_recv: Option<u64>,
    /// When an acknowledgment first covered a packet sent with the current keys.
    acked_at: Option<Instant>,
    /// Packets sealed with the current write key.
    pub(super) sealed: u64,
    /// The current write key's confidentiality limit (RFC 9001).
    pub(super) confidentiality_limit: u64,
}

impl KeyPhases {
    /// Returns the phases of 1-RTT keys `current`, which `updater` came with.
    pub(super) fn new(mut updater: KeyUpdater, current: &KeySet) -> Self {
        let (next_remote, next_local) = updater.next_remote();
        Self {
            updater,
            phase: false,
            generation: 0,
            next_remote,
            next_local,
            previous: None,
            first_sent: None,
            first_recv: None,
            largest_recv: None,
            acked_at: None,
            sealed: 0,
            confidentiality_limit: current.local.confidentiality_limit(),
        }
    }

    /// Returns the keys that open a 1-RTT packet with Key Phase bit `phase` and packet number `pn`
    /// (RFC 9001).
    pub(super) fn read_key(&self, phase: bool, pn: u64) -> ReadKey {
        if phase == self.phase {
            return ReadKey::Current;
        }
        let delayed = self.first_recv.is_none_or(|first| pn < first);
        if self.previous.is_some() && delayed {
            ReadKey::Previous
        } else {
            ReadKey::Next
        }
    }

    /// Returns the read keys `key` names, if held; `current` are the current ones.
    pub(super) fn remote<'a>(
        &'a self,
        key: ReadKey,
        current: &'a PacketKeys,
    ) -> Option<&'a PacketKeys> {
        match key {
            ReadKey::Previous => self.previous.as_ref().map(|previous| &previous.remote),
            ReadKey::Current => Some(current),
            ReadKey::Next => Some(&self.next_remote),
        }
    }

    /// Moves to the next phase in both directions; `current` are the current keys, which
    /// become the previous read keys. `discard_at` is when those go, if a packet under the new
    /// keys arrived already.
    pub(super) fn advance(&mut self, current: &mut KeySet, discard_at: Option<Instant>) {
        let local = self
            .next_local
            .take()
            .or_else(|| self.updater.next_local())
            .expect("raw secrets derive the write keys that rustls's give with the read keys");
        let (next_remote, next_local) = self.updater.next_remote();
        let remote = std::mem::replace(&mut self.next_remote, next_remote);
        self.next_local = next_local;
        let old = std::mem::replace(current, KeySet { local, remote });
        self.previous = Some(Previous {
            remote: old.remote,
            discard_at,
        });
        self.phase = !self.phase;
        self.generation += 1;
        self.first_sent = None;
        self.first_recv = None;
        self.largest_recv = None;
        self.acked_at = None;
        self.sealed = 0;
        self.confidentiality_limit = current.local.confidentiality_limit();
    }

    /// Records that a packet with number `pn` was sealed with the current write key.
    pub(super) fn on_sealed(&mut self, pn: u64) {
        self.sealed += 1;
        self.first_sent.get_or_insert(pn);
    }

    /// Records that the peer acknowledged 1-RTT packets up to `largest` at `now`.
    pub(super) fn on_acked(&mut self, largest: u64, now: Instant) {
        if self.acked_at.is_none() && self.first_sent.is_some_and(|first| largest >= first) {
            self.acked_at = Some(now);
        }
    }

    /// Returns whether a packet opened with `read` keys sets the discard time of the previous read
    /// keys: a packet under the next keys does, and so does the first under the current ones while
    /// previous keys are held.
    pub(super) fn sets_discard_time(&self, read: ReadKey) -> bool {
        match read {
            ReadKey::Previous => false,
            ReadKey::Current => self.first_recv.is_none() && self.previous.is_some(),
            ReadKey::Next => true,
        }
    }

    /// Records that a packet with number `pn` opened with the current keys; the previous keys go at
    /// `discard_at` if this is the first. `discard_at` is `None` only where `sets_discard_time` is
    /// false.
    pub(super) fn on_received(&mut self, pn: u64, discard_at: Option<Instant>) {
        if self.first_recv.is_none()
            && let Some(previous) = &mut self.previous
        {
            debug_assert!(
                previous.discard_at.is_some() || discard_at.is_some(),
                "the first packet under the current keys came without a discard time"
            );
            previous.discard_at = previous.discard_at.or(discard_at);
        }
        self.first_recv = Some(self.first_recv.map_or(pn, |first| first.min(pn)));
        self.largest_recv = Some(self.largest_recv.map_or(pn, |largest| largest.max(pn)));
    }

    /// Returns the largest packet number opened with the current keys.
    pub(super) fn largest_recv(&self) -> Option<u64> {
        self.largest_recv
    }

    /// Returns whether RFC 9001 lets this endpoint initiate an update at `now`: a packet sent with
    /// the current keys was acknowledged, `wait` ago for any update after the first.
    pub(super) fn may_initiate(&self, now: Instant, wait: std::time::Duration) -> bool {
        self.acked_at
            .is_some_and(|at| self.generation == 0 || now >= at + wait)
    }

    /// Returns when the previous read keys go, if they are held.
    pub(super) fn discard_at(&self) -> Option<Instant> {
        self.previous.as_ref()?.discard_at
    }

    /// Drops the previous read keys if they are due at `now`.
    pub(super) fn discard_due(&mut self, now: Instant) {
        if self.discard_at().is_some_and(|at| now >= at) {
            self.previous = None;
        }
    }

    /// Returns whether the previous read keys are held.
    #[cfg(test)]
    pub(super) fn has_previous(&self) -> bool {
        self.previous.is_some()
    }

    /// Returns whether the next phase's write keys are held.
    #[cfg(test)]
    pub(super) fn holds_next_write_keys(&self) -> bool {
        self.next_local.is_some()
    }
}

// The next phase's write keys cost no room as an option, so the next phase takes what a key set
// takes.
const _: () =
    assert!(size_of::<PacketKeys>() + size_of::<Option<PacketKeys>>() == size_of::<KeySet>());

impl std::fmt::Debug for KeyPhases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPhases")
            .field("phase", &self.phase)
            .field("generation", &self.generation)
            .field("sealed", &self.sealed)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "rustls"))]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::time::Duration;
    use std::time::Instant;

    use mvfstr_crypto::AES_128_GCM;
    use mvfstr_crypto::AES_256_GCM;
    use mvfstr_crypto::AeadHeaderKey;
    use mvfstr_crypto::AeadPacketKey;
    use mvfstr_crypto::CHACHA20_POLY1305;
    use mvfstr_crypto::HeaderProtectionKey;
    use mvfstr_crypto::PacketKey;
    use mvfstr_crypto::QuicAlgorithm;
    use mvfstr_tls::testing::RustlsHost;
    use mvfstr_wire::Side;
    use rustls::CipherSuite;
    use rustls::Tls13CipherSuite;
    use rustls::crypto::tls13::OkmBlock;

    use super::ReadKey;
    use crate::ClientTls;
    use crate::InlineSealer;
    use crate::ServerTls;
    use crate::TxLimits;
    use crate::connection::Connection;
    use crate::connection::tests::LIMIT;
    use crate::connection::tests::client_addr;
    use crate::connection::tests::deliver;
    use crate::connection::tests::server_addr;
    use crate::connection::tests::start;
    use crate::recovery::Space;
    use crate::testing::Pair;
    use crate::testing::VecSink;
    use crate::testing::fixtures::Setup;

    /// The secrets rustls logs, by label.
    #[derive(Debug, Default)]
    struct SecretLog(Mutex<Vec<(String, Vec<u8>)>>);

    impl rustls::KeyLog for SecretLog {
        fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
            let entry = (label.to_owned(), secret.to_vec());
            self.0.lock().unwrap().push(entry);
        }
    }

    impl SecretLog {
        /// Returns the first 1-RTT traffic secret of `side`.
        fn one_rtt(&self, side: Side) -> Vec<u8> {
            let label = match side {
                Side::Client => "CLIENT_TRAFFIC_SECRET_0",
                Side::Server => "SERVER_TRAFFIC_SECRET_0",
            };
            let entries = self.0.lock().unwrap();
            let (_, secret) = entries.iter().find(|(logged, _)| logged == label).unwrap();
            secret.clone()
        }
    }

    /// Returns a confirmed pair whose `external` side runs its handshake on a [`RustlsHost`] and
    /// so builds its keys from raw secrets, while the other side's rustls builds them and logs the
    /// traffic secrets.
    fn raw_and_rustls(external: Side) -> (Pair, Arc<SecretLog>) {
        let setup = Setup::default();
        let (server_tls, client_tls) = setup.rustls();
        let log = Arc::new(SecretLog::default());
        let config = match external {
            Side::Server => {
                let mut client = rustls::ClientConfig::clone(&client_tls);
                client.key_log = log.clone();
                setup.pair_with(ServerTls::External, ClientTls::Rustls(Arc::new(client)))
            }
            Side::Client => {
                let mut server = rustls::ServerConfig::clone(&server_tls);
                server.key_log = log.clone();
                setup.pair_with(ServerTls::Rustls(Arc::new(server)), ClientTls::External)
            }
        };
        let (epoch, mut pair) = start(config);
        let host = match external {
            Side::Server => RustlsHost::server(server_tls),
            Side::Client => RustlsHost::client(client_tls),
        };
        pair.set_tls_host(external, Box::new(host), Duration::ZERO);
        assert!(pair.handshake(epoch + LIMIT), "no handshake");
        let quiet = pair.now + Duration::from_millis(500);
        pair.run(quiet);
        (pair, log)
    }

    /// Returns the cipher suite that the handshake of a pair from [`raw_and_rustls`] negotiated,
    /// as the side that is not `external` reports it, from the default provider.
    fn negotiated_suite(pair: &Pair, external: Side) -> &'static Tls13CipherSuite {
        let inline = match external {
            Side::Server => pair.client.conn(),
            Side::Client => pair.server.conn(),
        };
        let negotiated = inline
            .tls_info()
            .and_then(|info| info.suite)
            .expect("rustls reports the negotiated suite");
        mvfstr_crypto::default_provider()
            .cipher_suites
            .into_iter()
            .find(|suite| suite.suite() == negotiated)
            .and_then(|suite| suite.tls13())
            .expect("the default provider has the negotiated suite")
    }

    /// Returns the AEAD that protects QUIC packets under `suite` (RFC 9001).
    fn algorithm(suite: &Tls13CipherSuite) -> &'static QuicAlgorithm {
        match suite.common.suite {
            CipherSuite::TLS13_AES_128_GCM_SHA256 => &AES_128_GCM,
            CipherSuite::TLS13_AES_256_GCM_SHA384 => &AES_256_GCM,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => &CHACHA20_POLY1305,
            other => panic!("no QUIC AEAD for {other:?}"),
        }
    }

    /// Has `conn` send a PING at `now`; returns its datagrams.
    fn ping(conn: &mut Connection, now: Instant) -> Vec<Vec<u8>> {
        conn.ping();
        let mut sink = VecSink::new(1500);
        let limits = TxLimits {
            now,
            max_segments: 16,
            max_datagram: 1500,
            max_bytes: u32::MAX,
            epoch: None,
        };
        conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        sink.take()
            .into_iter()
            .map(|datagram| datagram.data)
            .collect()
    }

    /// Delivers what `from` sends at `now` to `to`; `src` is the address of `from`.
    fn exchange(from: &mut Connection, to: &mut Connection, src: SocketAddr, now: Instant) {
        for datagram in ping(from, now) {
            deliver(to, now, src, datagram);
        }
    }

    /// Has `initiator` update its keys at `now` and send a packet under the new ones, which moves
    /// the peer to them, and the peer answer under them.
    fn update(initiator: Side, client: &mut Connection, server: &mut Connection, now: Instant) {
        match initiator {
            Side::Client => {
                client.initiate_key_update();
                exchange(client, server, client_addr(), now);
                exchange(server, client, server_addr(), now);
            }
            Side::Server => {
                server.initiate_key_update();
                exchange(server, client, server_addr(), now);
                exchange(client, server, client_addr(), now);
            }
        }
    }

    /// Fills `out` with HKDF-Expand-Label of a secret of `suite`, with the suite's rustls HKDF
    /// (RFC 8446).
    fn expand_label(suite: &Tls13CipherSuite, secret: &[u8], label: &[u8], out: &mut [u8]) {
        let label = [&b"tls13 "[..], label].concat();
        let len = u16::try_from(out.len()).unwrap().to_be_bytes();
        let label_len = [u8::try_from(label.len()).unwrap()];
        suite
            .hkdf_provider
            .expander_for_okm(&OkmBlock::new(secret))
            .expand_slice(&[&len, &label_len, &label, &[0]], out)
            .unwrap();
    }

    /// Returns the packet key of key phase `generation` for the first 1-RTT traffic secret
    /// `secret` of `suite`, derived apart from mvfstr's key schedule: "quic ku" `generation` times,
    /// then "quic key" and "quic iv" (RFC 9001).
    fn packet_key(suite: &Tls13CipherSuite, secret: &[u8], generation: u64) -> AeadPacketKey {
        let mut secret = secret.to_vec();
        for _ in 0..generation {
            let mut next = vec![0; secret.len()];
            expand_label(suite, &secret, b"quic ku", &mut next);
            secret = next;
        }
        let aead = algorithm(suite);
        let (mut key, mut iv) = (vec![0; aead.key_len()], [0; 12]);
        expand_label(suite, &secret, b"quic key", &mut key);
        expand_label(suite, &secret, b"quic iv", &mut iv);
        AeadPacketKey::new(aead, &key, iv).unwrap()
    }

    /// Returns the header-protection key of the first 1-RTT traffic secret `secret` of `suite`,
    /// which every key phase keeps.
    fn header_key(suite: &Tls13CipherSuite, secret: &[u8]) -> AeadHeaderKey {
        let aead = algorithm(suite);
        let mut hp = vec![0; aead.key_len()];
        expand_label(suite, secret, b"quic hp", &mut hp);
        AeadHeaderKey::new(aead, &hp).unwrap()
    }

    /// Seals a fixed payload under a fixed short header with `key`.
    fn sealed(key: &(impl PacketKey + ?Sized)) -> Vec<u8> {
        let header = [0x43, 0xd1, 0xd1, 0xd1, 0xd1, 0x00, 0x00, 0x00, 0x05];
        let mut payload = [0x42; 32];
        let tag = key.encrypt_in_place(5, &header, &mut payload).unwrap();
        [&payload[..], tag.as_ref()].concat()
    }

    /// Masks a fixed short-header first byte and packet number with `key`.
    fn masked(key: &(impl HeaderProtectionKey + ?Sized)) -> Vec<u8> {
        let (mut first, mut pn) = (0x43, [0; 4]);
        key.encrypt_in_place(&[0x5a; 16], &mut first, &mut pn)
            .unwrap();
        [&[first][..], &pn].concat()
    }

    /// Checks that the current 1-RTT keys of `conn`, the endpoint of `side`, and the next read keys
    /// it holds are those of key phase `generation`, as derived with `suite`, the negotiated one,
    /// from the logged secrets.
    fn check_keys(
        conn: &Connection,
        side: Side,
        log: &SecretLog,
        suite: &Tls13CipherSuite,
        generation: u64,
    ) {
        let (local, remote) = match side {
            Side::Client => (log.one_rtt(Side::Client), log.one_rtt(Side::Server)),
            Side::Server => (log.one_rtt(Side::Server), log.one_rtt(Side::Client)),
        };
        let name = suite.common.suite;
        let hash_len = suite.common.hash_provider.output_len();
        assert_eq!(local.len(), hash_len, "a {name:?} secret");
        let context = format!("{side:?} in key phase {generation}");
        let phases = conn.key_phases.as_ref().unwrap();
        assert_eq!(phases.generation, generation, "{context}");
        let keys = conn.spaces[Space::Data.index()].keys.as_ref().unwrap();
        let next = phases.remote(ReadKey::Next, &keys.remote).unwrap();
        let held = [&keys.local, &keys.remote, next].map(|keys| sealed(keys.packet()));
        let derived = [
            packet_key(suite, &local, generation),
            packet_key(suite, &remote, generation),
            packet_key(suite, &remote, generation + 1),
        ]
        .map(|key| sealed(&key));
        assert_eq!(
            held, derived,
            "{context}: write, read and next read packet keys"
        );
        let held = [&keys.local, &keys.remote, next].map(|keys| masked(keys.header()));
        let derived = [&local, &remote, &remote].map(|secret| masked(&header_key(suite, secret)));
        assert_eq!(held, derived, "{context}: header-protection keys");
    }

    #[test]
    fn key_updates_from_either_side_derive_the_keys_of_raw_and_rustls_secrets_alike() {
        // Each side initiates three updates and follows three, twice in a row and alternately.
        let initiators = [
            Side::Client,
            Side::Client,
            Side::Server,
            Side::Server,
            Side::Client,
            Side::Server,
        ];
        for external in [Side::Server, Side::Client] {
            let (mut pair, log) = raw_and_rustls(external);
            let suite = negotiated_suite(&pair, external);
            let now = pair.now;
            let (client, server) = (
                pair.client.conn.as_mut().unwrap(),
                pair.server.conn.as_mut().unwrap(),
            );
            check_keys(client, Side::Client, &log, suite, 0);
            check_keys(server, Side::Server, &log, suite, 0);
            for (generation, initiator) in (1..).zip(initiators) {
                update(initiator, client, server, now);
                check_keys(client, Side::Client, &log, suite, generation);
                check_keys(server, Side::Server, &log, suite, generation);
            }
        }
    }

    #[test]
    fn a_connection_on_raw_secrets_derives_the_next_write_keys_only_when_it_moves_to_them() {
        for external in [Side::Server, Side::Client] {
            let (mut pair, _) = raw_and_rustls(external);
            let now = pair.now;
            let (client, server) = (
                pair.client.conn.as_mut().unwrap(),
                pair.server.conn.as_mut().unwrap(),
            );
            let initiators = [None, Some(Side::Client), Some(Side::Server)];
            for (generation, initiator) in (0..).zip(initiators) {
                if let Some(initiator) = initiator {
                    update(initiator, client, server, now);
                }
                let (raw, inline) = match external {
                    Side::Client => (&*client, &*server),
                    Side::Server => (&*server, &*client),
                };
                let holds = |conn: &Connection| {
                    let phases = conn.key_phases.as_ref().unwrap();
                    assert_eq!(phases.generation, generation);
                    phases.holds_next_write_keys()
                };
                let context = format!("{external:?} on raw secrets, key phase {generation}");
                assert!(!holds(raw), "{context}: the raw side's next write keys");
                assert!(
                    holds(inline),
                    "{context}: rustls derives the next write keys with the read keys"
                );
            }
        }
    }
}
