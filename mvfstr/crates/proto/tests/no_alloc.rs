/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Buffering packets until their keys arrive does not allocate once the endpoint's pool holds
//! buffers, on a server, 0-RTT included, or a client, and replaying a server's buffered 0-RTT
//! allocates nothing per packet. Neither does queuing and sealing a datagram from shared parts or
//! an attempt that seals a PING. Once warm, a server endpoint also keeps, evicts and replays 0-RTT
//! datagrams for connection IDs it does not know yet without allocating. Census tests count what
//! one side of a connected pair allocates on a steady path after a warm-up: bulk send with ACK
//! processing, also with BBRv3 and pacing, on 64 incremental streams and with a SCONE packet ahead
//! of every datagram, bulk receive with consume,
//! also under one percent loss, a paced send through a burst program's switch under a pacing cap
//! and a throttle bucket, DATAGRAM receive, ACKs with receive timestamps, and a loss and retransmit
//! cycle with spurious losses, plus a forged Initial through route and accept. Stream censuses
//! count what a receive buffer allocates for in-order read cycles, published at each insert or once
//! per batch, and for a short request, whose bytes the application either drops or holds, and what
//! a send buffer allocates for in-order ACKs and for a first push after a reaped stream. Key
//! censuses count what one level's key set and one key update built from raw traffic secrets
//! allocate. The census of a path that is already clean asserts 0, the short-request and first-push
//! censuses pin their count, and the other censuses assert their count as an upper bound. A global
//! allocator counts every allocation on each test's thread, and the binary holds only these tests.
//!
//! Bulk send is counted under the version 2 connection ID layout too, where route misses that
//! drop allocate nothing.
//!
//! The pairs run their handshakes on rustls, so the tests build only with the `rustls` feature.

#![cfg(feature = "rustls")]

use std::alloc::GlobalAlloc;
use std::alloc::Layout;
use std::alloc::System;
use std::cell::Cell;
use std::num::NonZeroU64;
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use mvfstr_crypto::AES_128_GCM;
use mvfstr_crypto::KeySet;
use mvfstr_crypto::KeyUpdater;
use mvfstr_crypto::TrafficSecret;
use mvfstr_proto::AcceptError;
use mvfstr_proto::BurstProgram;
use mvfstr_proto::Bytes;
use mvfstr_proto::CidLayout;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::CongestionControl;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::ConnKey;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::Connection;
use mvfstr_proto::DatagramSize;
use mvfstr_proto::Dir;
use mvfstr_proto::Ecn;
use mvfstr_proto::Endpoint;
use mvfstr_proto::EndpointConfig;
use mvfstr_proto::InlineSealer;
use mvfstr_proto::Inputs;
use mvfstr_proto::LossRecoveryRules;
use mvfstr_proto::PacketDrop;
use mvfstr_proto::Random;
use mvfstr_proto::ReceiveTimestamps;
use mvfstr_proto::Route;
use mvfstr_proto::RxDatagram;
use mvfstr_proto::RxMeta;
use mvfstr_proto::RxTime;
use mvfstr_proto::SegmentSink;
use mvfstr_proto::SendOrder;
use mvfstr_proto::ServerConfig;
use mvfstr_proto::ServerTls;
use mvfstr_proto::Side;
use mvfstr_proto::SlotId;
use mvfstr_proto::Stop;
use mvfstr_proto::StreamId;
use mvfstr_proto::TapBuf;
use mvfstr_proto::ThrottleBucket;
use mvfstr_proto::TimestampRequest;
use mvfstr_proto::TransportConfig;
use mvfstr_proto::TxClass;
use mvfstr_proto::TxLimits;
use mvfstr_proto::TxMeta;
use mvfstr_proto::config::TransportConfigBuilder;
use mvfstr_proto::streams::recv_buf::PagePool;
use mvfstr_proto::streams::recv_buf::RecvBuffer;
use mvfstr_proto::streams::send_buf::FrameKind;
use mvfstr_proto::streams::send_buf::FrameWriter;
use mvfstr_proto::streams::send_buf::SendBuffer;
use mvfstr_proto::tap;
use mvfstr_proto::tap::TapRecord;
use mvfstr_proto::testing::Loss;
use mvfstr_proto::testing::Pair;
use mvfstr_proto::testing::PairConfig;
use mvfstr_proto::testing::TestRng;
use mvfstr_proto::testing::VecSink;
use mvfstr_proto::testing::forge_one_rtt;
use mvfstr_proto::testing::next_one_rtt_pn;
use mvfstr_tls::ManualTimeProvider;
use mvfstr_tls::ServerVerification;
use mvfstr_tls::TlsConnId;
use mvfstr_tls::TlsHost;
use mvfstr_tls::TlsPoll;
use mvfstr_tls::testing::RustlsHost;
use mvfstr_wire::Header;
use mvfstr_wire::PacketType;
use mvfstr_wire::VarInt;
use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::UnixTime;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract, which `System` shares.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System.alloc` with this `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        // SAFETY: `ptr` came from `System.alloc` with this `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The copies of a packet each connection buffers.
const COPIES: usize = 8;
/// How long a handshake may take.
const LIMIT: Duration = Duration::from_secs(10);

/// Returns a pair config whose client's second datagram, which carries its Finished, is lost.
fn config() -> PairConfig {
    let mut config = lossless();
    config.to_server.loss = Loss::Drop(vec![1]);
    config
}

/// Returns a pair config whose server's first datagram, which carries its Initial and Handshake
/// packets, is lost.
fn client_config() -> PairConfig {
    let mut config = lossless();
    config.to_client.loss = Loss::Drop(vec![0]);
    config
}

fn lossless() -> PairConfig {
    lossless_with(Arc::new(TransportConfig::default()))
}

/// Returns a lossless pair config whose two sides take DATAGRAM frames.
fn datagram_config() -> PairConfig {
    let transport = TransportConfig::builder()
        .max_datagram_frame_size(65535)
        .build()
        .expect("a transport config");
    lossless_with(transport)
}

fn lossless_with(transport: Arc<TransportConfig>) -> PairConfig {
    // RFC 8410: a PKCS #8 v1 document with the id-Ed25519 algorithm around the seed.
    const PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let key = PrivatePkcs8KeyDer::from([&PREFIX[..], b"mvfstr no-alloc test key 0000001"].concat());
    let signing_key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ED25519)
        .expect("rcgen takes the Ed25519 key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .and_then(|params| params.self_signed(&signing_key))
        .expect("rcgen makes a certificate");
    let time = Arc::new(ManualTimeProvider::new(unix_now()));
    // One key share keeps the ClientHello in one datagram.
    let mut provider: CryptoProvider = mvfstr_crypto::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    let server_tls = mvfstr_tls::server_config(
        provider.clone(),
        time.clone(),
        vec![cert.der().clone()],
        key.into(),
        &[b"h3"],
    )
    .expect("a server TLS config");
    let client_tls = mvfstr_tls::client_config(
        provider,
        time,
        ServerVerification::AcceptAnyCertificate,
        &[b"h3"],
    )
    .expect("a client TLS config");
    let server = ServerConfig::builder(Arc::new(server_tls))
        .transport(transport.clone())
        .build()
        .expect("a server config");
    let client = ClientConfig::builder(Arc::new(client_tls))
        .transport(transport)
        .build()
        .expect("a client config");
    let endpoint = EndpointConfig::builder([7; 32])
        .build()
        .expect("an endpoint config");
    PairConfig::new(client, server, endpoint)
}

fn unix_now() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(1_790_000_000))
}

/// Returns the first packet of type `ty` in `datagram`.
fn packet_of(datagram: &[u8], ty: PacketType) -> Vec<u8> {
    let mut offset = 0;
    while offset < datagram.len() {
        let Ok(Header::Protected(header)) = Header::parse(&datagram[offset..], 8) else {
            panic!("an unparsable packet");
        };
        let len = header.packet_len();
        if header.ty() == ty {
            return datagram[offset..offset + len].to_vec();
        }
        offset += len;
    }
    panic!("no {ty:?} packet");
}

/// Runs the handshake of the pair's connection until the client's Finished is lost, feeds the
/// server [`COPIES`] copies of the 1-RTT PING that followed it, which the server buffers since
/// its handshake is not complete, then completes the handshake. Returns the allocations made
/// while the server buffered the copies.
fn buffer_copies(pair: &mut Pair) -> usize {
    pair.client.conn_mut().ping();
    let limit = pair.now + LIMIT;
    assert!(pair.run_until(limit, |pair| pair.to_server.lost() == 1));
    let packet = packet_of(&pair.client.sent[1].1.data, PacketType::OneRtt);
    let mut copies = vec![packet; COPIES];
    let meta = RxMeta {
        src: pair.client.addr,
        dst_ip: Some(pair.server.addr.ip()),
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(pair.now),
    };
    let now = pair.now;
    let server = pair.server.conn_mut();
    let before = ALLOCATIONS.with(Cell::get);
    for data in &mut copies {
        let summary = server.recv_batch(now, &mut [RxDatagram { meta: &meta, data }], None);
        assert_eq!((summary.buffered, summary.packets), (1, 0));
    }
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    assert!(pair.handshake(limit), "the client sends its Finished again");
    allocations
}

/// Runs the handshake of the pair's connection until the server's first datagram is lost, feeds
/// the client [`COPIES`] copies of the Handshake packet in it, which the client buffers since it
/// does not have Handshake keys yet, then completes the handshake. Returns the allocations made
/// while the client buffered the copies.
fn buffer_client_copies(pair: &mut Pair) -> usize {
    let limit = pair.now + LIMIT;
    assert!(pair.run_until(limit, |pair| pair.to_client.lost() == 1));
    let packet = packet_of(&pair.server.sent[0].1.data, PacketType::Handshake);
    let mut copies = vec![packet; COPIES];
    let meta = RxMeta {
        src: pair.server.addr,
        dst_ip: Some(pair.client.addr.ip()),
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(pair.now),
    };
    let now = pair.now;
    let client = pair.client.conn_mut();
    let before = ALLOCATIONS.with(Cell::get);
    for data in &mut copies {
        let summary = client.recv_batch(now, &mut [RxDatagram { meta: &meta, data }], None);
        assert_eq!((summary.buffered, summary.packets), (1, 0));
    }
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    assert!(pair.handshake(limit), "the server sends its flight again");
    allocations
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test needs one real Instant as the epoch of the pair's virtual clock"
)]
fn epoch() -> Instant {
    Instant::now()
}

#[test]
fn buffered_packets_allocate_nothing_once_the_endpoints_pool_holds_buffers() {
    let mut pair = Pair::new(epoch(), unix_now(), config());
    assert!(
        buffer_copies(&mut pair) > 0,
        "the first connection fills the pool"
    );
    pair.reconnect();
    assert_eq!(buffer_copies(&mut pair), 0, "a second connection reuses it");
}

/// Returns a lossless pair config whose client sends 0-RTT when it resumes and whose server's
/// handshakes run on a TLS host, and the early-data rustls config for the host.
fn early_data_config() -> (PairConfig, Arc<rustls::ServerConfig>) {
    let plain = lossless();
    let server_tls = plain.server.tls().rustls().expect("a rustls server");
    let host = Arc::new(mvfstr_tls::early_data_server_config(server_tls));
    let mut client_tls =
        rustls::ClientConfig::clone(plain.client.tls().rustls().expect("a rustls client"));
    client_tls.enable_early_data = true;
    let client = ClientConfig::builder(Arc::new(client_tls))
        .build()
        .expect("a client config");
    let server = ServerConfig::builder(ServerTls::External)
        .build()
        .expect("a server config");
    let config = PairConfig {
        client,
        server,
        ..plain
    };
    (config, host)
}

/// Resumes the pair's session on a new connection whose client sends a request in 0-RTT. Feeds the
/// server `copies` copies of the client's 0-RTT packet before its TLS host, running `host`, reads
/// the ClientHello, which the server keeps with the first 0-RTT packet until the host accepts the
/// early data. Then delivers the host's steps, the last of which replays the kept packets, and
/// completes the handshake. Returns the allocations made while the server kept the copies and
/// while it took the host's steps; the host's own work is not counted.
fn resume_with_0rtt_copies(
    pair: &mut Pair,
    host: &Arc<rustls::ServerConfig>,
    copies: usize,
) -> (usize, usize) {
    pair.reconnect();
    // The test hands the server's inputs to the host itself, to count only the connection's work.
    pair.server.tls = None;
    let mut tls: Box<dyn TlsHost> = Box::new(RustlsHost::server(host.clone()));
    let conn_id = TlsConnId(u64::from(pair.server.key.index));
    let client = pair.client.conn_mut();
    let id = client
        .open_stream(Dir::Bi, ORDER)
        .expect("0-RTT opens a stream");
    let mut stream = client.stream(id).expect("an open stream");
    assert_eq!(stream.send(&mut Bytes::from_static(b"GET /")), Ok(5));
    let limit = pair.now + LIMIT;
    assert!(pair.run_until(limit, |pair| pair.server.conn.is_some()));
    let packet = packet_of(&pair.client.sent[0].1.data, PacketType::ZeroRtt);
    let mut datagrams = vec![packet; copies];
    let meta = RxMeta {
        src: pair.client.addr,
        dst_ip: Some(pair.server.addr.ip()),
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(pair.now),
    };
    let now = pair.now;
    let server = pair.server.conn_mut();
    let kept = server.take_counters().buffered_zero_rtt;
    let before = ALLOCATIONS.with(Cell::get);
    for data in &mut datagrams {
        let summary = server.recv_batch(now, &mut [RxDatagram { meta: &meta, data }], None);
        assert_eq!(
            (summary.buffered, summary.packets, summary.dropped()),
            (0, 0, 0)
        );
    }
    let buffering = ALLOCATIONS.with(Cell::get) - before;
    assert_eq!(
        (kept, server.take_counters().buffered_zero_rtt),
        (1, copies as u32),
        "the first 0-RTT packet, then each copy, is kept"
    );
    let mut replay = 0;
    while let Some(input) = server.tls_input() {
        let TlsPoll::Ready(step) = tls.handle(conn_id, input) else {
            panic!("the host answers at once");
        };
        let before = ALLOCATIONS.with(Cell::get);
        server
            .tls_deliver(now, step, None)
            .expect("the server takes the host's step");
        replay += ALLOCATIONS.with(Cell::get) - before;
    }
    // A copy is found to repeat the first packet only once the 0-RTT keys open it.
    assert_eq!(
        server.take_counters().duplicates,
        copies as u32,
        "each copy is opened at the replay"
    );
    pair.set_tls_host(Side::Server, tls, Duration::ZERO);
    assert!(pair.handshake(limit), "the handshake completes");
    assert!(
        pair.server
            .has_event(&ConnEvent::EarlyData { accepted: true }),
        "the host accepts the early data"
    );
    let quiet = pair.now + Duration::from_millis(200);
    pair.run(quiet);
    (buffering, replay)
}

#[test]
fn buffered_0rtt_allocates_nothing_once_the_endpoints_pool_holds_buffers() {
    let (config, host) = early_data_config();
    let mut pair = Pair::new(epoch(), unix_now(), config);
    pair.set_tls_host(
        Side::Server,
        Box::new(RustlsHost::server(host.clone())),
        Duration::ZERO,
    );
    let limit = pair.now + LIMIT;
    assert!(
        pair.handshake(limit),
        "a full handshake leaves the client tickets"
    );
    let quiet = pair.now + Duration::from_millis(200);
    pair.run(quiet);
    let (buffering, _) = resume_with_0rtt_copies(&mut pair, &host, COPIES);
    assert!(buffering > 0, "the first resumption fills the pool");
    let (buffering, replay) = resume_with_0rtt_copies(&mut pair, &host, COPIES);
    assert_eq!(buffering, 0, "a second resumption reuses it");
    // The steps install keys and the replay of the first packet opens its stream, the same work
    // with or without copies, so the difference is what replaying and recycling the copies costs.
    let (_, replay_alone) = resume_with_0rtt_copies(&mut pair, &host, 0);
    assert_eq!(
        replay, replay_alone,
        "replaying the copies allocates nothing"
    );
}

/// Returns a 0-RTT packet with the connection IDs of `initial`, a client's first Initial. Its
/// payload is not encrypted, so a server without early data drops it when it is replayed.
fn zero_rtt_like(initial: &[u8]) -> Vec<u8> {
    let dcid_len = usize::from(initial[5]);
    let scid_len = usize::from(initial[6 + dcid_len]);
    // The long header form, the fixed bit and the 0-RTT type, then the Initial's version and
    // connection IDs, a Length of 40 and the rest of the packet.
    let mut datagram = vec![0xd0];
    datagram.extend_from_slice(&initial[1..7 + dcid_len + scid_len]);
    datagram.extend_from_slice(&[0x40, 40]);
    datagram.resize(datagram.len() + 40, 0x33);
    datagram
}

/// Returns the first datagram of a new client of `config`, whose connection IDs come from `seed`.
fn client_initial(config: &PairConfig, now: Instant, seed: u64) -> Vec<u8> {
    let mut endpoint = Endpoint::new(config.endpoint.clone(), None);
    let mut rng = TestRng::new(seed);
    let mut cx = Inputs {
        now,
        unix_now: unix_now(),
        rng: &mut rng,
    };
    let key = ConnKey {
        index: 1,
        generation: 1,
    };
    let mut conn = endpoint
        .connect(
            &mut cx,
            key,
            "10.0.0.2:4433".parse().expect("an address"),
            ServerName::try_from("localhost").expect("a server name"),
            &config.client,
            ConnOptions::default(),
        )
        .expect("a client connection");
    let limits = TxLimits {
        now,
        max_segments: 1,
        max_datagram: 1500,
        max_bytes: u32::MAX,
        epoch: None,
    };
    let mut sink = VecSink::new(1500);
    conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    sink.take().remove(0).data
}

/// What one round of [`early_round`] allocated.
struct EarlyRound {
    /// While the endpoint buffered and evicted.
    buffering: usize,
    /// While it accepted the Initial whose datagrams it replayed.
    replaying: usize,
    /// While a twin endpoint that buffered nothing accepted the same Initial.
    alone: usize,
}

/// Has `endpoint` buffer 20 0-RTT datagrams for each client of `initials`, of which the last
/// evicts the oldest ID it holds, then accept the last client's Initial as connection `index`,
/// which replays its datagrams. `twin`, which buffers nothing, accepts the same Initial.
fn early_round(
    endpoint: &mut Endpoint,
    twin: &mut Endpoint,
    config: &PairConfig,
    now: Instant,
    initials: &[Vec<u8>],
    index: u32,
) -> EarlyRound {
    let meta = RxMeta {
        src: "10.0.0.1:50000".parse().expect("an address"),
        dst_ip: Some("10.0.0.2".parse().expect("an address")),
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    };
    let early: Vec<Vec<u8>> = initials
        .iter()
        .map(|initial| zero_rtt_like(initial))
        .collect();
    let before = ALLOCATIONS.with(Cell::get);
    for datagram in &early {
        for _ in 0..20 {
            assert!(endpoint.buffer_early(&meta, datagram));
        }
    }
    let buffering = ALLOCATIONS.with(Cell::get) - before;
    let counters = endpoint.take_counters();
    assert_eq!(counters.zero_rtt_buffered as usize, 20 * initials.len());
    assert!(counters.zero_rtt_buffered_pruned > 0, "an ID is evicted");
    let last = initials.last().expect("an Initial");
    let accept = |endpoint: &mut Endpoint| {
        let Route::Accept(incoming) = endpoint.route(now, &meta, last) else {
            panic!("the endpoint offers the Initial for acceptance");
        };
        let mut rng = TestRng::new(7);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let key = ConnKey {
            index,
            generation: 1,
        };
        let before = ALLOCATIONS.with(Cell::get);
        let conn = endpoint
            .accept(
                &mut cx,
                key,
                incoming,
                &config.server,
                ConnOptions::default(),
            )
            .expect("the endpoint accepts the Initial");
        let allocations = ALLOCATIONS.with(Cell::get) - before;
        drop(conn);
        allocations
    };
    let replaying = accept(endpoint);
    let alone = accept(twin);
    assert_eq!(
        endpoint.take_counters().accept_drops[PacketDrop::DecryptionError0Rtt.index()],
        20,
        "the last ID's datagrams are replayed"
    );
    EarlyRound {
        buffering,
        replaying,
        alone,
    }
}

#[test]
fn early_datagrams_are_buffered_evicted_and_replayed_without_allocating_once_warm() {
    let config = lossless();
    let server = || Endpoint::new(config.endpoint.clone(), Some(config.server.clone()));
    let (mut endpoint, mut twin) = (server(), server());
    let now = epoch();
    let first: Vec<Vec<u8>> = (0..21)
        .map(|seed| client_initial(&config, now, seed))
        .collect();
    let second: Vec<Vec<u8>> = (100..121)
        .map(|seed| client_initial(&config, now, seed))
        .collect();
    let warm = early_round(&mut endpoint, &mut twin, &config, now, &first, 1);
    assert!(
        warm.buffering > 0,
        "the first round fills the pool and the slots"
    );
    let round = early_round(&mut endpoint, &mut twin, &config, now, &second, 2);
    assert_eq!(round.buffering, 0, "buffering and evicting reuse them");
    assert_eq!(round.replaying, round.alone, "replaying allocates nothing");
}

#[test]
fn a_clients_buffered_packets_allocate_nothing_once_its_endpoints_pool_holds_buffers() {
    let mut pair = Pair::new(epoch(), unix_now(), client_config());
    assert!(
        buffer_client_copies(&mut pair) > 0,
        "the first connection fills the pool"
    );
    pair.reconnect();
    assert_eq!(
        buffer_client_copies(&mut pair),
        0,
        "a second connection reuses it"
    );
}

/// A sink over one reused slot that keeps only the length of each datagram, so it does not
/// allocate.
struct FixedSink {
    slot: [u8; 1500],
    lens: Vec<u16>,
}

impl SegmentSink for FixedSink {
    fn next_segment(&mut self, max_len: u16, _class: TxClass) -> Option<(SlotId, &mut [u8])> {
        let len = usize::from(max_len).min(self.slot.len());
        Some((SlotId(0), &mut self.slot[..len]))
    }

    fn end_segment(&mut self, len: u16) {
        if len > 0 {
            self.lens.push(len);
        }
    }

    fn end_run(&mut self, _meta: TxMeta) {}
}

#[test]
fn a_datagram_from_shared_parts_is_queued_and_sealed_without_allocating() {
    let mut pair = Pair::new(epoch(), unix_now(), datagram_config());
    let limit = pair.now + LIMIT;
    assert!(pair.handshake(limit));
    pair.run(pair.now + Duration::from_millis(200));
    let order = SendOrder {
        class: 1,
        urgency: 3,
        incremental: false,
        order: 0,
    };
    let header = Bytes::from(vec![0x48; 40]);
    let payload = Bytes::from(vec![0x50; 1000]);
    let parts = [
        Bytes::from_static(&[0x01, 0x2a]),
        header,
        payload.slice(..300),
        payload.slice(500..800),
    ];
    let limits = pair.limits();
    let mut sink = FixedSink {
        slot: [0; 1500],
        lens: Vec::with_capacity(16),
    };
    let client = pair.client.conn_mut();
    // A first datagram warms up the queue and the sent-packet records.
    client.send_datagram(&parts, order, None).unwrap();
    client.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    // An attempt that seals a PING does not allocate, even with a debug build's checks.
    client.ping();
    let before = ALLOCATIONS.with(Cell::get);
    client.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    let ping = ALLOCATIONS.with(Cell::get) - before;
    assert_eq!(ping, 0, "an attempt that seals a PING does not allocate");
    sink.lens.clear();
    let before = ALLOCATIONS.with(Cell::get);
    client.send_datagram(&parts, order, None).unwrap();
    assert_eq!(
        ALLOCATIONS.with(Cell::get) - before,
        0,
        "queuing keeps the parts"
    );
    let before = ALLOCATIONS.with(Cell::get);
    let outcome = client.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    let datagram = ALLOCATIONS.with(Cell::get) - before;
    assert_eq!(outcome.datagrams, 1);
    assert!(usize::from(sink.lens[0]) > 2 + 40 + 600, "{:?}", sink.lens);
    assert_eq!(
        datagram, 0,
        "sealing writes the parts straight into the slot"
    );
}

/// The most datagrams a census attempt builds, and the most datagrams a census receive batch
/// holds.
const BATCH: usize = 64;
/// The bytes the census streams and datagrams carry. Static bytes are shared without a reference
/// count, so the applications' handles on them do not allocate.
static PAYLOAD: [u8; 1 << 16] = [0x5a; 1 << 16];
/// The length of each census datagram.
const DATAGRAM_LEN: usize = 1200;
const ORDER: SendOrder = SendOrder {
    class: 1,
    urgency: 3,
    incremental: false,
    order: 0,
};
/// The order of streams that take turns of one packet.
const INCREMENTAL: SendOrder = SendOrder {
    incremental: true,
    ..ORDER
};

/// Returns a lossless pair config for the census runs: the congestion window stops at [`BATCH`]
/// datagrams, so after the warm-up the data in flight and the batch size do not grow on either
/// side, and the stream window holds more than a window of data.
fn census_config() -> PairConfig {
    census_config_with(TransportConfig::builder())
}

fn census_config_with(transport: TransportConfigBuilder) -> PairConfig {
    let transport = transport
        .max_window(BATCH as u32)
        .max_stream_data_uni(1 << 20)
        .build()
        .expect("a transport config");
    lossless_with(transport)
}

/// Counts what one side's calls allocate once switched on.
struct Census {
    side: Side,
    on: bool,
    allocations: usize,
}

impl Census {
    /// Runs `f` for `side`, counting its allocations if the census is on and counts `side`.
    fn count<R>(&mut self, side: Side, f: impl FnOnce() -> R) -> R {
        if !self.on || side != self.side {
            return f();
        }
        let before = ALLOCATIONS.with(Cell::get);
        let out = f();
        self.allocations += ALLOCATIONS.with(Cell::get) - before;
        out
    }
}

/// A sink over slots allocated up front, so that building datagrams into it does not allocate.
struct SlotSink {
    slots: Vec<[u8; 1500]>,
    lens: Vec<u16>,
}

impl SlotSink {
    fn new() -> Self {
        Self {
            slots: vec![[0; 1500]; BATCH],
            lens: Vec::with_capacity(BATCH),
        }
    }
}

impl SegmentSink for SlotSink {
    fn next_segment(&mut self, max_len: u16, _class: TxClass) -> Option<(SlotId, &mut [u8])> {
        let index = self.lens.len();
        let slot = self.slots.get_mut(index)?;
        let len = usize::from(max_len).min(slot.len());
        Some((SlotId(index as u32), &mut slot[..len]))
    }

    fn end_segment(&mut self, len: u16) {
        if len > 0 {
            self.lens.push(len);
        }
    }

    fn end_run(&mut self, _meta: TxMeta) {}
}

/// Drives a connected pair by hand, one instant at a time, as a driver would: each side routes
/// and receives what arrived in batches of up to [`BATCH`] datagrams, fires a due deadline,
/// drains its events, and then runs its application and transmits until an attempt sends
/// nothing. A paced side transmits again when its pacer releases the next run. The server's calls
/// take its instrumentation buffer, which is drained at the end of each instant. Its census counts
/// those calls on one side; the links and the copies between them and the sinks are not counted.
struct Driver {
    census: Census,
    /// The client's sink, then the server's.
    sinks: [SlotSink; 2],
    /// When the client's pacer, then the server's, releases its next run, as the last attempt
    /// reported.
    pacing: [Option<Instant>; 2],
    /// The largest receive batch of the counted side while the census was on.
    largest_batch: usize,
    /// The attempts of the counted side that the pacer stopped while the census was on.
    paced: usize,
    /// The server's instrumentation buffer.
    tap: TapBuf,
    /// The groups drained from it.
    drained: usize,
    /// The records drained from it of runs an ACK frame deferred.
    deferred: usize,
    /// Which of the server's datagrams arrive late, if any.
    late: Option<Late>,
    /// The datagrams the server has sent.
    server_datagrams: usize,
}

/// Makes every `every`th datagram the server sends, from its first, take `extra` longer than the
/// link's delay. The client acknowledges the packets sent after it first, so the server declares
/// it lost and then sees it acknowledged: a spurious loss.
#[derive(Clone, Copy)]
struct Late {
    every: usize,
    extra: Duration,
}

impl Driver {
    fn new(side: Side) -> Self {
        Self {
            census: Census {
                side,
                on: false,
                allocations: 0,
            },
            sinks: [SlotSink::new(), SlotSink::new()],
            pacing: [None; 2],
            largest_batch: 0,
            paced: 0,
            tap: TapBuf::default(),
            drained: 0,
            deferred: 0,
            late: None,
            server_datagrams: 0,
        }
    }

    /// Returns the buffer `side`'s calls take.
    fn tap(tap: &mut TapBuf, side: Side) -> Option<&mut TapBuf> {
        (side == Side::Server).then_some(tap)
    }

    /// Runs instant after instant until `done` holds after one.
    fn run_until(
        &mut self,
        pair: &mut Pair,
        app: &mut dyn FnMut(Side, &mut Connection),
        done: impl Fn(&Pair) -> bool,
    ) {
        let limit = pair.now + LIMIT;
        let mut same_instant = 0;
        loop {
            self.instant(pair, app);
            if done(pair) {
                return;
            }
            let next = [
                pair.to_server.next_arrival(),
                pair.to_client.next_arrival(),
                pair.client.conn().next_deadline(),
                pair.server.conn().next_deadline(),
            ]
            .into_iter()
            .chain(self.pacing)
            .flatten()
            .min()
            .expect("the pair has a next event");
            assert!(next <= limit, "the run did not finish by {limit:?}");
            if next > pair.now {
                pair.now = next;
                same_instant = 0;
            } else {
                same_instant += 1;
                assert!(same_instant < 1000, "no progress at {:?}", pair.now);
            }
        }
    }

    fn instant(&mut self, pair: &mut Pair, app: &mut dyn FnMut(Side, &mut Connection)) {
        for side in [Side::Server, Side::Client] {
            self.receive(pair, side);
        }
        let now = pair.now;
        for side in [Side::Server, Side::Client] {
            let peer = match side {
                Side::Client => &mut pair.client,
                Side::Server => &mut pair.server,
            };
            let (conn, endpoint, key) = (
                peer.conn.as_mut().expect("the peer has a connection"),
                &mut peer.endpoint,
                peer.key,
            );
            let tap = Self::tap(&mut self.tap, side);
            self.census.count(side, || {
                if conn.next_deadline().is_some_and(|at| at <= now) {
                    conn.on_deadline(now, tap);
                }
                while conn.poll_event().is_some() {}
                while let Some(event) = conn.poll_endpoint_event() {
                    endpoint.handle_event(key, event);
                }
            });
            loop {
                let conn = match side {
                    Side::Client => pair.client.conn_mut(),
                    Side::Server => pair.server.conn_mut(),
                };
                self.census.count(side, || app(side, conn));
                if !self.transmit(pair, side) {
                    break;
                }
            }
        }
        let (tap, drained, deferred) = (&mut self.tap, &mut self.drained, &mut self.deferred);
        self.census.count(Side::Server, || {
            tap.drain(|records, _| {
                for group in tap::groups(records) {
                    *drained += 1;
                    if group.header.kind == tap::kind::STREAM_ACK {
                        *deferred += deferred_records(group.payload);
                    }
                }
            });
        });
    }

    /// Hands `side` the datagrams that have arrived.
    fn receive(&mut self, pair: &mut Pair, side: Side) {
        let now = pair.now;
        let (link, peer, src) = match side {
            Side::Client => (&mut pair.to_client, &mut pair.client, pair.server.addr),
            Side::Server => (&mut pair.to_server, &mut pair.server, pair.client.addr),
        };
        let mut datagrams = link.deliver(now);
        let metas: Vec<RxMeta> = datagrams
            .iter()
            .map(|data| RxMeta {
                src,
                dst_ip: Some(peer.addr.ip()),
                ecn: Ecn::NotEct,
                ttl: None,
                stride: u16::try_from(data.len()).expect("a datagram fits a u16"),
                rx_time: RxTime::at(now),
            })
            .collect();
        for (batch, metas) in datagrams.chunks_mut(BATCH).zip(metas.chunks(BATCH)) {
            if self.census.on && side == self.census.side {
                self.largest_batch = self.largest_batch.max(batch.len());
            }
            let (endpoint, key) = (&mut peer.endpoint, peer.key);
            self.census.count(side, || {
                for (data, meta) in batch.iter().zip(metas) {
                    let route = endpoint.route(now, meta, data);
                    assert!(
                        matches!(route, Route::Existing(existing) if existing == key),
                        "a datagram for another connection"
                    );
                }
            });
            let mut rx: Vec<RxDatagram<'_>> = batch
                .iter_mut()
                .zip(metas)
                .map(|(data, meta)| RxDatagram { meta, data })
                .collect();
            let conn = peer.conn.as_mut().expect("the peer has a connection");
            let tap = Self::tap(&mut self.tap, side);
            self.census
                .count(side, || conn.recv_batch(now, &mut rx, tap));
        }
    }

    /// Runs `side`'s transmit attempts until one stops for a reason other than a full batch, and
    /// sends what they built into the link. Returns whether they built a datagram.
    fn transmit(&mut self, pair: &mut Pair, side: Side) -> bool {
        let now = pair.now;
        let limits = TxLimits {
            now,
            max_segments: BATCH as u16,
            max_datagram: 1500,
            max_bytes: u32::MAX,
            epoch: None,
        };
        let (peer, link, index) = match side {
            Side::Client => (&mut pair.client, &mut pair.to_server, 0),
            Side::Server => (&mut pair.server, &mut pair.to_client, 1),
        };
        let sink = &mut self.sinks[index];
        let conn = peer.conn.as_mut().expect("the peer has a connection");
        let mut sent = false;
        loop {
            let tap = Self::tap(&mut self.tap, side);
            let outcome = self.census.count(side, || {
                conn.poll_transmit(&limits, sink, &mut InlineSealer, tap)
            });
            self.pacing[index] = outcome.pacing_at;
            if self.census.on && side == self.census.side && matches!(outcome.stop, Stop::Pacing(_))
            {
                self.paced += 1;
            }
            for (slot, &len) in sink.slots.iter().zip(&sink.lens) {
                let data = slot[..usize::from(len)].to_vec();
                match self.late {
                    Some(late) if side == Side::Server => {
                        if self.server_datagrams.is_multiple_of(late.every) {
                            link.send_at(now, now + late.extra, data);
                        } else {
                            link.send(now, data);
                        }
                        self.server_datagrams += 1;
                    }
                    _ => link.send(now, data),
                }
            }
            sent |= !sink.lens.is_empty();
            sink.lens.clear();
            if outcome.stop != Stop::BatchFull {
                return sent;
            }
        }
    }
}

/// The application of a bulk transfer from the server to the client: the server keeps its streams
/// topped up, and the client consumes every readable byte.
struct Bulk {
    streams: Vec<BulkStream>,
    /// The server's last listing of pull-ready streams and their allowances when it polls its
    /// streams' producers, `None` when it pushes to its streams.
    pulled: Option<Vec<(StreamId, usize)>>,
    /// Which of the server's datagrams arrive late, if any.
    late: Option<Late>,
}

/// A stream of a [`Bulk`] transfer.
struct BulkStream {
    id: StreamId,
    /// What the server has yet to push of its current chunk.
    chunk: Bytes,
    /// The bytes the client consumed.
    consumed: usize,
}

impl Bulk {
    /// Opens a stream on the server, which pushes to it while it has room.
    fn start(pair: &mut Pair) -> Self {
        Self {
            streams: open_bulk_streams(pair, 1, ORDER),
            pulled: None,
            late: None,
        }
    }

    /// Makes the server's datagrams arrive late as `late` says.
    fn with_late(mut self, late: Late) -> Self {
        self.late = Some(late);
        self
    }

    /// Opens `count` streams on the server, each with `order` and a producer that always has
    /// bytes: the server hands each pull-ready stream its allowance, as a driver polls them.
    fn start_pulled(pair: &mut Pair, count: usize, order: SendOrder) -> Self {
        let streams = open_bulk_streams(pair, count, order);
        let conn = pair.server.conn_mut();
        for bulk in &streams {
            conn.stream(bulk.id)
                .expect("the server's stream is open")
                .wake_producer();
        }
        Self {
            streams,
            pulled: Some(Vec::with_capacity(count)),
            late: None,
        }
    }

    /// Returns the bytes the client consumed from each stream.
    fn consumed(&self) -> Vec<usize> {
        self.streams.iter().map(|bulk| bulk.consumed).collect()
    }

    fn run(&mut self, side: Side, conn: &mut Connection) {
        for _edge in conn.readiness() {}
        match (side, &mut self.pulled) {
            (Side::Server, None) => {
                for bulk in &mut self.streams {
                    let mut stream = conn.stream(bulk.id).expect("the server's stream is open");
                    while stream.send_capacity() > 0 {
                        if bulk.chunk.is_empty() {
                            bulk.chunk = Bytes::from_static(&PAYLOAD);
                        }
                        if stream.send(&mut bulk.chunk).expect("the stream takes data") == 0 {
                            break;
                        }
                    }
                }
            }
            (Side::Server, Some(pulled)) => {
                pulled.clear();
                pulled.extend(conn.pull_ready());
                for &(id, allowance) in pulled.iter() {
                    let mut chunk = Bytes::from_static(&PAYLOAD[..allowance.min(PAYLOAD.len())]);
                    conn.stream(id)
                        .expect("the server's stream is open")
                        .send(&mut chunk)
                        .expect("the stream takes data");
                }
            }
            (Side::Client, _) => {
                for bulk in &mut self.streams {
                    if let Ok(mut stream) = conn.stream(bulk.id) {
                        let n = stream.readable().chain_length();
                        if n > 0 {
                            stream.consume(n).expect("the readable bytes are consumed");
                            bulk.consumed += n;
                        }
                    }
                }
            }
        }
    }

    /// Runs the transfer until the server has sent `warm_up` packets, then counts what `side`
    /// allocates until the server has sent `counted` more.
    fn census(mut self, mut pair: Pair, side: Side, warm_up: u64, counted: u64) -> Window {
        let mut driver = Driver::new(side);
        driver.late = self.late;
        let sent = |pair: &Pair| pair.server.conn().stats().sent_packets;
        let start = sent(&pair);
        driver.run_until(&mut pair, &mut |side, conn| self.run(side, conn), |pair| {
            sent(pair) >= start + warm_up
        });
        driver.census.on = true;
        driver.drained = 0;
        driver.deferred = 0;
        pair.server.conn_mut().take_counters();
        let (start, consumed, before) = (sent(&pair), self.consumed(), pair.server.conn().stats());
        let begun = pair.now;
        driver.run_until(&mut pair, &mut |side, conn| self.run(side, conn), |pair| {
            sent(pair) >= start + counted
        });
        let streams_read = self
            .consumed()
            .iter()
            .zip(&consumed)
            .filter(|(after, before)| after > before)
            .count();
        assert!(streams_read > 0, "the client consumed data");
        let after = pair.server.conn().stats();
        let counters = pair.server.conn_mut().take_counters();
        Window {
            allocations: driver.census.allocations,
            largest_batch: driver.largest_batch,
            paced: driver.paced,
            streams_read,
            acks: after.acks_received - before.acks_received,
            lost: after.lost_packets - before.lost_packets,
            spurious: counters.spurious_losses,
            elapsed: pair.now - begun,
            drained: driver.drained,
            deferred: driver.deferred,
            scone_sent: counters.scone_packets_sent,
        }
    }
}

/// Opens `count` unidirectional streams on the server, each with `order`.
fn open_bulk_streams(pair: &mut Pair, count: usize, order: SendOrder) -> Vec<BulkStream> {
    let conn = pair.server.conn_mut();
    (0..count)
        .map(|_| BulkStream {
            id: conn
                .open_stream(Dir::Uni, order)
                .expect("the server opens a stream"),
            chunk: Bytes::new(),
            consumed: 0,
        })
        .collect()
}

/// Returns the StreamAck records in `payload` with the retransmission bit, of packets newly
/// acknowledged: the records of runs that their ACK frame deferred.
fn deferred_records(payload: &[u8]) -> usize {
    let (records, _) = payload.as_chunks::<{ tap::StreamAck::SIZE }>();
    records
        .iter()
        .filter(|record| {
            let flags = tap::StreamAck::decode(*record).flags;
            flags & (tap::stream::RETX | tap::stream::AFTER_LOSS) == tap::stream::RETX
        })
        .count()
}

/// Returns a pair whose handshake is complete and whose connections have gone quiet.
fn connected(config: PairConfig) -> Pair {
    let mut pair = Pair::new(epoch(), unix_now(), config);
    let limit = pair.now + LIMIT;
    assert!(pair.handshake(limit));
    pair.run(pair.now + Duration::from_millis(200));
    pair
}

/// What a bulk census counted while it was on.
struct Window {
    allocations: usize,
    /// The largest receive batch of the counted side.
    largest_batch: usize,
    /// The attempts of the counted side that the pacer stopped.
    paced: usize,
    /// The streams the client consumed bytes from.
    streams_read: usize,
    /// The ACK frames the server received.
    acks: u64,
    /// The packets the server declared lost.
    lost: u64,
    /// The packets the server declared lost and then saw acknowledged.
    spurious: u32,
    /// How long the counted window lasted.
    elapsed: Duration,
    /// The instrumentation groups drained while it was on.
    drained: usize,
    /// The records drained while it was on of runs an ACK frame deferred.
    deferred: usize,
    /// The SCONE packets the server sent while it was on.
    scone_sent: u32,
}

/// The mask of the census with instrumentation: the recovery bits and the send bit.
const TAP_MASK: u16 = tap::mask::RECOVERY | tap::mask::SENT;
/// [`TAP_MASK`] with the stream records.
const STREAM_MASK: u16 = TAP_MASK | tap::mask::STREAM_PROGRESS | tap::mask::VERBOSE;
/// Every record bit: [`STREAM_MASK`] with the receive timestamps, the TxSummary records, the
/// DETAIL extensions and the AckSample records.
const FULL_MASK: u16 = STREAM_MASK
    | tap::mask::RECV_TS
    | tap::mask::TX_SUMMARY
    | tap::mask::DETAIL
    | tap::mask::ACK_SAMPLE;
/// The masks of the bulk censuses.
const CENSUS_MASKS: [u16; 5] = [0, tap::mask::ACK_SAMPLE, TAP_MASK, STREAM_MASK, FULL_MASK];

/// Whether the server writes records at a census mask: at any mask but 0, except that bit 11
/// writes only in builds that write AckSample records.
fn writes_records(mask: u16) -> bool {
    let unwritten = if tap::WRITES_ACK_SAMPLES {
        0
    } else {
        tap::mask::ACK_SAMPLE
    };
    mask & !unwritten != 0
}

/// Runs the census of a bulk transfer on one stream, as [`Bulk::census`] does, with the server's
/// instrumentation mask at `mask`.
fn bulk_census(mut pair: Pair, side: Side, warm_up: u64, counted: u64, mask: u16) -> Window {
    let now = pair.now;
    pair.server.conn_mut().set_tap_mask(mask, now);
    Bulk::start(&mut pair).census(pair, side, warm_up, counted)
}

/// Makes the server lose one datagram in every 100 from its 50th from now, for the next 10,000.
fn lose_one_in_100(pair: &mut Pair) {
    let first = pair.to_client.sent() + 50;
    pair.to_client
        .set_loss(Loss::Drop((first..first + 10_000).step_by(100).collect()));
}

#[test]
fn census_bulk_send_with_ack_processing_allocates_nothing() {
    for mask in CENSUS_MASKS {
        let window = bulk_census(connected(census_config()), Side::Server, 2000, 2000, mask);
        assert!(window.acks > 0, "the server processes ACKs");
        assert_eq!(
            window.drained > 0,
            writes_records(mask),
            "records with mask {mask:#x}"
        );
        assert_eq!(
            window.allocations, 0,
            "bulk send with ACK processing, mask {mask:#x}"
        );
    }
}

#[test]
fn census_bulk_send_with_a_scone_packet_ahead_of_every_datagram_allocates_nothing() {
    let scone_supported = (VarInt::from_u32(0x219e), Bytes::new());
    for mask in [0, FULL_MASK] {
        let config = census_config_with(
            TransportConfig::builder()
                .scone_send_interval(Some(Duration::ZERO))
                .extra_params(vec![scone_supported.clone()]),
        );
        let window = bulk_census(connected(config), Side::Server, 2000, 2000, mask);
        assert!(window.acks > 0, "the server processes ACKs");
        assert!(
            window.scone_sent >= 2000,
            "a SCONE packet leads each datagram, mask {mask:#x}: {}",
            window.scone_sent
        );
        assert_eq!(
            window.allocations, 0,
            "bulk send with SCONE packets, mask {mask:#x}"
        );
    }
}

#[test]
fn census_bulk_receive_with_consume_in_batches_of_64() {
    let window = bulk_census(connected(census_config()), Side::Client, 2000, 2048, 0);
    assert_eq!(
        window.largest_batch, BATCH,
        "the client receives full batches"
    );
    // Each read cycle gives its pages back to the endpoint's pool, and the next takes them again.
    assert_eq!(window.allocations, 0, "bulk receive with consume");
}

#[test]
fn census_a_loss_and_retransmit_cycle_allocates_nothing() {
    loss_and_retransmit_census(TransportConfig::builder);
}

#[test]
fn census_a_loss_and_retransmit_cycle_under_mvfst_rules_allocates_nothing() {
    // Under these rules each ACK frame also records what it newly acknowledges, in a buffer the
    // connection reserves once.
    loss_and_retransmit_census(|| {
        TransportConfig::builder().loss_recovery_rules(LossRecoveryRules::Mvfst)
    });
}

/// Runs the census of a loss and retransmit cycle on a connection built from `transport()`.
fn loss_and_retransmit_census(transport: impl Fn() -> TransportConfigBuilder) {
    for mask in CENSUS_MASKS {
        // The time threshold stays fixed: raised by the first late arrivals, it would stop
        // declaring the later ones lost.
        let mut pair = connected(census_config_with(
            transport().adaptive_time_threshold(false),
        ));
        // The losses run through the warm-up and the counted packets.
        lose_one_in_100(&mut pair);
        let now = pair.now;
        pair.server.conn_mut().set_tap_mask(mask, now);
        // So do late arrivals, whose losses prove spurious: the first raise the packet threshold
        // in the warm-up, and in the counted packets each late acknowledgment checks it again.
        let late = Late {
            every: 100,
            extra: Duration::from_millis(8),
        };
        let window = Bulk::start(&mut pair)
            .with_late(late)
            .census(pair, Side::Server, 2000, 2000);
        assert!(
            window.lost >= 10,
            "the server declares packets lost: {}",
            window.lost
        );
        assert!(
            window.spurious >= 10,
            "the server sees late acknowledgments of lost packets: {}",
            window.spurious
        );
        assert_eq!(
            window.drained > 0,
            writes_records(mask),
            "records with mask {mask:#x}"
        );
        assert_eq!(
            window.deferred > 0,
            mask & tap::mask::VERBOSE != 0,
            "retransmitted runs deferred and recorded, mask {mask:#x}"
        );
        assert_eq!(
            window.allocations, 0,
            "a loss and retransmit cycle, mask {mask:#x}"
        );
    }
}

#[test]
fn census_bulk_send_bbr3_paced_allocates_nothing() {
    let config = census_config_with(
        TransportConfig::builder()
            .congestion_control(CongestionControl::Bbr3)
            .pacing(true),
    );
    let window = bulk_census(connected(config), Side::Server, 2000, 11_000, 0);
    assert!(window.acks > 0, "the server processes ACKs");
    assert!(window.paced > 0, "the pacer holds the server's runs");
    // BBRv3 probes for bandwidth 2 to 3 s after its probe cycle starts, which is early in the
    // warm-up, so a window of more than 3 s holds a whole probe: REFILL, UP and the DOWN after it.
    assert!(
        window.elapsed > Duration::from_secs(3),
        "the window holds a bandwidth probe: {:?}",
        window.elapsed
    );
    assert_eq!(window.allocations, 0, "bulk send with BBRv3 and pacing");
}

#[test]
fn census_bulk_send_on_64_incremental_streams() {
    let mut pair = connected(census_config());
    // A ready producer gives its stream demand, so each stream holds an equal part of the staging
    // budget. A server that pushed to a stream only while it had room would leave the whole budget
    // to the first streams.
    let bulk = Bulk::start_pulled(&mut pair, 64, INCREMENTAL);
    let window = bulk.census(pair, Side::Server, 2000, 2000);
    assert!(window.acks > 0, "the server processes ACKs");
    assert_eq!(window.streams_read, 64, "the streams take turns");
    assert_eq!(window.allocations, 0, "bulk send on 64 incremental streams");
}

#[test]
fn census_bulk_receive_under_one_percent_loss() {
    // A loss does not cut the server's window below `BATCH` datagrams, so the client keeps
    // receiving full batches.
    let mut pair = connected(census_config_with(
        TransportConfig::builder().min_window(BATCH as u32),
    ));
    // The bytes after each lost datagram arrive before its retransmission, so the client
    // reassembles them out of order.
    lose_one_in_100(&mut pair);
    let window = bulk_census(pair, Side::Client, 2000, 2048, 0);
    assert!(
        window.lost >= 10,
        "the server declares packets lost: {}",
        window.lost
    );
    assert_eq!(
        window.largest_batch, BATCH,
        "the client receives full batches"
    );
    // Each lost datagram leaves a gap in the client's received packet numbers, so the ranges
    // between the gaps accumulate. In the counted window their deque grows once more, to its cap
    // of one more than the ranges kept per space, and it does not grow after that.
    assert!(
        window.allocations <= 1,
        "bulk receive with consume under one percent loss: {}",
        window.allocations
    );
}

/// The host ID of a census server that issues version 2 connection IDs.
const V2_HOST: u32 = 0x0a_0b0c;

/// Returns a census config whose server is worker 0 of 2 and issues version 2 connection IDs of
/// [`V2_HOST`] and process 0, and whose client keeps the default layout.
fn v2_census_config() -> PairConfig {
    let mut config = census_config();
    config.client_endpoint = Some(config.endpoint.clone());
    config.endpoint = EndpointConfig::builder([7; 32])
        .worker(0, 2)
        .cid_layout(CidLayout::MvfstV2 {
            host_id: V2_HOST,
            prev_host_id: 0,
            process: false,
        })
        .build()
        .expect("an endpoint config");
    config
}

#[test]
fn census_bulk_send_under_the_version_2_layout_allocates_nothing() {
    // The server routes each of the client's short headers to its connection on the way.
    let window = bulk_census(connected(v2_census_config()), Side::Server, 2000, 2000, 0);
    assert!(window.acks > 0, "the server processes ACKs");
    assert_eq!(
        window.allocations, 0,
        "bulk send under the version 2 layout"
    );
}

/// Returns a short header of 100 bytes for the connection ID `dcid`.
fn short_header(dcid: [u8; 8]) -> Vec<u8> {
    let mut out = vec![0x41];
    out.extend_from_slice(&dcid);
    out.resize(100, 0x5a);
    out
}

/// Returns a version 1 Handshake packet for the connection ID `dcid`, whose payload is not
/// encrypted, since routing reads only the header.
fn handshake(dcid: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0xe0,
        0,
        0,
        0,
        1,
        u8::try_from(dcid.len()).expect("a short ID"),
    ];
    out.extend_from_slice(dcid);
    out.extend_from_slice(&[8, 2, 2, 2, 2, 2, 2, 2, 2]);
    out.extend_from_slice(&(0x4000_u16 | 40).to_be_bytes());
    out.resize(out.len() + 40, 0x33);
    out
}

#[test]
fn route_misses_that_drop_allocate_nothing_under_the_version_2_layout() {
    let mut pair = connected(v2_census_config());
    let now = pair.now;
    let meta = RxMeta {
        src: pair.client.addr,
        dst_ip: Some(pair.server.addr.ip()),
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    };
    let [_, h1, h2, h3] = V2_HOST.to_be_bytes();
    let misses = [
        (
            "version bits 0",
            short_header([0x05, h1, h2, h3, 0, 0, 1, 2]),
        ),
        (
            "another worker",
            short_header([0x85, h1, h2, h3, 1, 0, 1, 2]),
        ),
        (
            "a version 1 Handshake",
            handshake(&[0x45, 1, 2, 3, 4, 5, 6, 7]),
        ),
        (
            "a Handshake of another host",
            handshake(&[0x85, 9, 9, 9, 0, 0, 1, 2]),
        ),
        (
            "a Handshake of the other process",
            handshake(&[0x85, h1, h2, h3, 0, 0x80, 1, 2]),
        ),
        (
            "an unknown Handshake",
            handshake(&[0x85, h1, h2, h3, 0, 0, 1, 2]),
        ),
        ("a Handshake with a 3-byte ID", handshake(&[0x85, h1, h2])),
    ];
    for (case, datagram) in misses {
        let before = ALLOCATIONS.with(Cell::get);
        let route = pair.server.endpoint.route(now, &meta, &datagram);
        let allocations = ALLOCATIONS.with(Cell::get) - before;
        assert_eq!(allocations, 0, "{case}: {route:?}");
        assert!(
            matches!(route, Route::Drop(_) | Route::OtherWorker(_)),
            "{case}: {route:?}"
        );
    }
}

#[test]
fn a_host_id_change_allocates_nothing_at_the_endpoint_or_a_connection() {
    let mut pair = connected(v2_census_config());
    let before = ALLOCATIONS.with(Cell::get);
    let changed = pair.server.endpoint.set_host_id(0x0d_0e0f);
    pair.server.conn_mut().set_host_id(0x0d_0e0f);
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    assert!(changed);
    assert_eq!(allocations, 0);
}

/// Returns `fields` as variable-length integers.
fn varints(fields: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    for &field in fields {
        let value = VarInt::from_u64(field).expect("a field that fits a varint");
        let at = out.len();
        out.resize(at + value.encoded_size(), 0);
        value.encode(&mut out[at..]).expect("room for the field");
    }
    out
}

#[test]
fn census_an_advertised_ack_with_receive_timestamps_allocates_nothing() {
    let timestamps = ReceiveTimestamps {
        legacy: true,
        ietf: true,
        request: Some(TimestampRequest {
            max: 30,
            exponent: 0,
        }),
        extended_ack_features: 3,
    };
    let mut pair = connected(census_config_with(
        TransportConfig::builder().receive_timestamps(timestamps),
    ));
    let mut census = Census {
        side: Side::Server,
        on: false,
        allocations: 0,
    };
    let mut sink = SlotSink::new();
    let src = pair.client.addr;
    for round in 0..200 {
        census.on = round >= 100;
        pair.now += Duration::from_millis(1);
        let now = pair.now;
        let limits = TxLimits {
            now,
            max_segments: 1,
            max_datagram: 1500,
            max_bytes: u32::MAX,
            epoch: None,
        };
        let server = pair.server.conn_mut();
        let pn = next_one_rtt_pn(server);
        server.ping();
        server.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        assert_eq!(sink.lens.len(), 1, "the PING goes out");
        sink.lens.clear();
        // An ACK_RECEIVE_TIMESTAMPS of the PING, with a timestamp for it.
        let frame = varints(&[0xb0, pn, 0, 0, 0, pn, 0, 1, 0, 1, 1_000]);
        let mut data = forge_one_rtt(pair.client.conn(), round, &frame);
        let meta = RxMeta {
            src,
            dst_ip: None,
            ecn: Ecn::NotEct,
            ttl: None,
            stride: u16::try_from(data.len()).expect("a datagram fits a u16"),
            rx_time: RxTime::at(now),
        };
        let server = pair.server.conn_mut();
        let summary = census.count(Side::Server, || {
            server.recv_batch(
                now,
                &mut [RxDatagram {
                    meta: &meta,
                    data: &mut data,
                }],
                None,
            )
        });
        assert_eq!(summary.packets, 1);
    }
    let server = pair.server.conn_mut();
    assert_eq!(
        server.take_counters().ack_timestamps_legacy,
        200,
        "each ACK maps its timestamp"
    );
    assert_eq!(census.allocations, 0, "an ACK with receive timestamps");
}

#[test]
fn census_an_ack_with_receive_timestamps_under_the_recv_ts_bit_allocates_nothing() {
    let timestamps = ReceiveTimestamps {
        legacy: true,
        ietf: false,
        request: Some(TimestampRequest {
            max: 30,
            exponent: 0,
        }),
        extended_ack_features: 0,
    };
    let mut pair = connected(census_config_with(
        TransportConfig::builder().receive_timestamps(timestamps),
    ));
    let now = pair.now;
    pair.server.conn_mut().set_tap_mask(tap::mask::RECV_TS, now);
    let mut buf = TapBuf::default();
    let mut recv_ts = 0;
    let mut census = Census {
        side: Side::Server,
        on: false,
        allocations: 0,
    };
    let mut sink = SlotSink::new();
    let src = pair.client.addr;
    for round in 0..200 {
        census.on = round >= 100;
        pair.now += Duration::from_millis(1);
        let now = pair.now;
        let limits = TxLimits {
            now,
            max_segments: 1,
            max_datagram: 1500,
            max_bytes: u32::MAX,
            epoch: None,
        };
        let server = pair.server.conn_mut();
        let first = next_one_rtt_pn(server);
        for _ in 0..3 {
            server.ping();
            server.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(&mut buf));
        }
        assert_eq!(sink.lens.len(), 3, "the PINGs go out");
        sink.lens.clear();
        // An ACK_RECEIVE_TIMESTAMPS of the three PINGs, with a timestamp for each.
        let last = first + 2;
        let frame = varints(&[0xb0, last, 0, 0, 2, last, 0, 1, 0, 3, 1_000, 10, 10]);
        let mut data = forge_one_rtt(pair.client.conn(), round, &frame);
        let meta = RxMeta {
            src,
            dst_ip: None,
            ecn: Ecn::NotEct,
            ttl: None,
            stride: u16::try_from(data.len()).expect("a datagram fits a u16"),
            rx_time: RxTime::at(now),
        };
        let server = pair.server.conn_mut();
        let summary = census.count(Side::Server, || {
            let summary = server.recv_batch(
                now,
                &mut [RxDatagram {
                    meta: &meta,
                    data: &mut data,
                }],
                Some(&mut buf),
            );
            buf.drain(|records, _| {
                recv_ts += tap::groups(records)
                    .filter(|group| group.header.kind == tap::kind::RECV_TS)
                    .count();
            });
            summary
        });
        assert_eq!(summary.packets, 1);
    }
    assert_eq!(recv_ts, 200, "each ACK writes its RecvTs group");
    let server = pair.server.conn_mut();
    assert_eq!(server.take_counters().ack_timestamps_legacy, 600);
    assert_eq!(
        census.allocations, 0,
        "an ACK with receive timestamps under the RecvTs bit"
    );
}

/// The paced census's rates in bytes per second: its pacing cap and burst program ceiling, the
/// program's refill and tail rates, and its throttle bucket's rate, which binds during the burst.
const PACED_CAP: u64 = 3_000_000;
const PACED_REFILL: u64 = 500_000;
const PACED_TAIL: u64 = 750_000;
const PACED_BUCKET: u64 = 2_000_000;
/// The paced census's burst program's burst and its throttle bucket's burst, in bytes.
const PACED_BURST: u64 = 150_000;
const PACED_BUCKET_BURST: u64 = 30_000;

#[test]
fn census_a_capped_throttled_paced_send_through_a_burst_switch_allocates_nothing() {
    let mut pair = connected(census_config_with(TransportConfig::builder().pacing(true)));
    let mut bulk = Bulk::start(&mut pair);
    let mut driver = Driver::new(Side::Server);
    let sent = |pair: &Pair| pair.server.conn().stats().sent_packets;
    let start = sent(&pair);
    driver.run_until(&mut pair, &mut |side, conn| bulk.run(side, conn), |pair| {
        sent(pair) >= start + 2000
    });
    // Setting the program and the bucket boxes them.
    let bucket = |at| ThrottleBucket {
        rate: PACED_BUCKET,
        tokens: PACED_BUCKET_BURST,
        at,
        burst: PACED_BUCKET_BURST,
    };
    let now = pair.now;
    let conn = pair.server.conn_mut();
    let program = BurstProgram::new(PACED_CAP, PACED_BURST, PACED_REFILL, 28, PACED_TAIL)
        .expect("a valid program");
    conn.set_pacing_cap(NonZeroU64::new(PACED_CAP))
        .expect("the server paces");
    conn.set_burst_program(Some(program))
        .expect("the server paces");
    conn.set_throttle_bucket(Some(bucket(now)));
    // A first burst and tail warm the stream's send buffer up to what the application queues at
    // each rate.
    let bytes = |pair: &Pair| pair.server.conn().stats().sent_bytes;
    let base = bytes(&pair);
    driver.run_until(&mut pair, &mut |side, conn| bulk.run(side, conn), |pair| {
        bytes(pair) - base >= 3 * PACED_BURST
    });
    driver.census.on = true;
    // Setting the program and the bucket again re-arms them in their boxes.
    let now = pair.now;
    let conn = pair.server.conn_mut();
    driver.census.count(Side::Server, || {
        conn.set_burst_program(Some(program))
            .expect("the server paces");
        conn.set_throttle_bucket(Some(bucket(now)));
    });
    // The burst is timed over its first half, and the tail from twice the burst's bytes, which
    // the burst and its refill do not reach, for 200 ms.
    let (begin, base) = (pair.now, bytes(&pair));
    let (half, tail) = (Cell::new(None), Cell::new(None));
    driver.run_until(&mut pair, &mut |side, conn| bulk.run(side, conn), |pair| {
        let sent = bytes(pair) - base;
        if half.get().is_none() && sent >= PACED_BURST / 2 {
            half.set(Some((pair.now, sent)));
        }
        if tail.get().is_none() && sent >= 2 * PACED_BURST {
            tail.set(Some((pair.now, sent)));
        }
        tail.get()
            .is_some_and(|(at, _)| pair.now >= at + Duration::from_millis(200))
    });
    let rate = |(from, from_bytes): (Instant, u64), (to, to_bytes): (Instant, u64)| {
        (to_bytes - from_bytes) as f64 / (to - from).as_secs_f64()
    };
    let (half, tail) = (half.get().expect("timed"), tail.get().expect("timed"));
    let end = (pair.now, bytes(&pair) - base);
    let (burst, tail) = (rate((begin, 0), half), rate(tail, end));
    assert!(
        burst > 2.0 * PACED_TAIL as f64
            && (PACED_TAIL as f64 / 2.0..PACED_TAIL as f64 * 1.15).contains(&tail),
        "the burst left at {burst:.0} B/s and the tail at {tail:.0} B/s"
    );
    assert_eq!(
        driver.census.allocations, 0,
        "a paced send through the switch, the program and the bucket set again"
    );
}

/// The STREAM frames of a census read cycle.
const CYCLE_FRAMES: u64 = 48;
/// The length of each census STREAM frame.
const FRAME_LEN: usize = 1200;

/// Inserts [`CYCLE_FRAMES`] in-order frames into `buf` from `offset`, then consumes every byte.
/// Returns what that allocated and the offset after the cycle.
fn read_cycle(buf: &mut RecvBuffer, pool: &PagePool, offset: u64) -> (usize, u64) {
    let before = ALLOCATIONS.with(Cell::get);
    for k in 0..CYCLE_FRAMES {
        let at = offset + k * FRAME_LEN as u64;
        let got = buf
            .insert(at, &PAYLOAD[..FRAME_LEN], false, pool)
            .expect("an in-order frame");
        assert_eq!(got.readable, FRAME_LEN);
    }
    let n = buf.readable().chain_length();
    buf.consume(n, pool)
        .expect("the readable bytes are consumed");
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    (allocations, offset + CYCLE_FRAMES * FRAME_LEN as u64)
}

#[test]
fn census_in_order_read_cycles_allocate_nothing_once_warm() {
    // The pool keeps every page a cycle gives back, so page reuse is not what is counted.
    let pool = PagePool::new();
    let mut buf = RecvBuffer::new();
    let mut offset = 0;
    let mut counts = [0; 4];
    for count in &mut counts {
        (*count, offset) = read_cycle(&mut buf, &pool, offset);
    }
    // A cycle spans 4 and 5 pages in turn, so the first two warm up.
    assert_eq!(pool.pages_allocated(), 5);
    assert_eq!(counts[2..], [0, 0], "in-order read cycles: {counts:?}");
}

/// Inserts [`CYCLE_FRAMES`] in-order frames into `buf` from `offset` as a receive batch does,
/// publishing them once at its end, then consumes every byte. Returns what that allocated, the
/// readable segments the batch published and the offset after the cycle.
fn batch_read_cycle(buf: &mut RecvBuffer, pool: &PagePool, offset: u64) -> (usize, usize, u64) {
    let before = ALLOCATIONS.with(Cell::get);
    for k in 0..CYCLE_FRAMES {
        let at = offset + k * FRAME_LEN as u64;
        let got = buf
            .insert_deferred(at, &PAYLOAD[..FRAME_LEN], false, pool)
            .expect("an in-order frame");
        assert_eq!(got.readable, FRAME_LEN);
    }
    buf.flush();
    let segments = buf.readable().segment_count();
    let n = buf.readable().chain_length();
    buf.consume(n, pool)
        .expect("the readable bytes are consumed");
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    (
        allocations,
        segments,
        offset + CYCLE_FRAMES * FRAME_LEN as u64,
    )
}

#[test]
fn census_in_order_read_cycles_published_once_per_batch_allocate_nothing_once_warm() {
    let pool = PagePool::new();
    let mut buf = RecvBuffer::new();
    let mut offset = 0;
    let mut counts = [0; 4];
    let mut segments = [0; 4];
    for (count, published) in counts.iter_mut().zip(&mut segments) {
        (*count, *published, offset) = batch_read_cycle(&mut buf, &pool, offset);
    }
    assert_eq!(
        segments,
        [4, 5, 4, 5],
        "the readable segments of each cycle: one per page it spans"
    );
    assert_eq!(pool.pages_allocated(), 5);
    assert_eq!(
        counts[2..],
        [0, 0],
        "in-order read cycles published once per batch: {counts:?}"
    );
}

/// Receives a short request, one frame of `request` with the FIN, on a new receive buffer, and
/// consumes it. Returns what that allocated.
fn short_request(request: &[u8], pool: &PagePool) -> usize {
    let before = ALLOCATIONS.with(Cell::get);
    let mut buf = RecvBuffer::new();
    let got = buf
        .insert(0, request, true, pool)
        .expect("a frame with the FIN");
    assert!(got.complete);
    buf.consume(request.len(), pool)
        .expect("the request is consumed");
    assert!(buf.is_finished());
    drop(buf);
    ALLOCATIONS.with(Cell::get) - before
}

#[test]
fn census_a_short_request_with_its_fin_is_copied_without_a_page() {
    let request = &PAYLOAD[..200];
    let pool = PagePool::new();
    let allocations = [short_request(request, &pool), short_request(request, &pool)];
    assert_eq!(
        (pool.pages_allocated(), allocations),
        (0, [1, 1]),
        "(pages allocated, allocations of each request): each short request with its FIN \
         allocates only its copy"
    );
}

/// Receives a short request as [`short_request`] does, while the application keeps slices of the
/// readable segments past the consume, as an HTTP/3 session keeps the frames it parsed until its
/// next read. Returns what that allocated.
fn held_short_request(request: &[u8], pool: &PagePool) -> usize {
    // The application's list has room beforehand.
    let mut held: Vec<Bytes> = Vec::with_capacity(4);
    let before = ALLOCATIONS.with(Cell::get);
    let mut buf = RecvBuffer::new();
    let got = buf
        .insert(0, request, true, pool)
        .expect("a frame with the FIN");
    assert!(got.complete);
    held.extend(buf.readable().segments().map(|segment| segment.slice(0..)));
    buf.consume(request.len(), pool)
        .expect("the request is consumed");
    assert!(buf.is_finished());
    drop(buf);
    assert!(
        held.iter().flat_map(|slice| slice.iter()).eq(request),
        "the held slices keep the request"
    );
    held.clear();
    ALLOCATIONS.with(Cell::get) - before
}

#[test]
fn census_a_short_request_whose_bytes_the_app_holds_allocates_only_its_copy() {
    let pool = PagePool::new();
    let allocations = held_short_request(&PAYLOAD[..200], &pool);
    assert_eq!(
        (allocations, pool.pages_allocated()),
        (1, 0),
        "(allocations, pages allocated): the copy of a short request is shared from birth, so the \
         application's slice of it does not allocate"
    );
}

#[test]
fn census_a_held_short_request_allocates_only_its_copy_at_each_size_class_edge() {
    let pool = PagePool::new();
    let lengths = [1, 33, 513, 1024];
    let allocations = lengths.map(|len| held_short_request(&PAYLOAD[..len], &pool));
    assert_eq!(
        (allocations, pool.pages_allocated()),
        ([1; 4], 0),
        "(allocations of each request, pages allocated) for requests of {lengths:?} bytes: each \
         copy is shared from birth, so the application's slice of it does not allocate"
    );
}

/// A frame writer over a fixed buffer, so that emitting into it does not allocate.
struct FixedWriter {
    buf: [u8; 1500],
    len: usize,
}

impl FrameWriter for FixedWriter {
    fn remaining(&self) -> usize {
        self.buf.len() - self.len
    }

    fn put_slice(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn put_payload(&mut self, data: &Bytes, range: Range<usize>) {
        self.put_slice(&data[range]);
    }
}

#[test]
fn census_a_send_buffer_acknowledged_in_order_allocates_nothing() {
    let id = StreamId::try_from(0).expect("a stream ID");
    let mut buf = SendBuffer::new();
    for _ in 0..3 {
        buf.push(Bytes::from_static(&PAYLOAD[..1000]))
            .expect("the buffer takes a chunk");
    }
    buf.finish().expect("the stream ends");
    // One frame per chunk.
    let frames = [1000, 2000, 3000].map(|credit_end| {
        let mut w = FixedWriter {
            buf: [0; 1500],
            len: 0,
        };
        buf.emit(FrameKind::Stream(id), &mut w, usize::MAX, credit_end)
            .expect("a frame")
    });
    assert_eq!(
        frames.map(|f| (f.offset, f.len, f.fin)),
        [(0, 1000, false), (1000, 1000, false), (2000, 1000, true)]
    );
    let before = ALLOCATIONS.with(Cell::get);
    for f in &frames {
        buf.on_ack(f.offset, f.len, f.fin);
    }
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    assert!(buf.is_acked());
    assert_eq!(allocations, 0, "three chunks acknowledged in order");
}

/// Pushes `pairs` of a header and a body and the FIN into `buf`, sends them in one frame and
/// acknowledges it, as a request stream's response is before the stream is reaped.
fn respond_and_acknowledge(buf: &mut SendBuffer, pairs: usize) {
    let id = StreamId::try_from(0).expect("a stream ID");
    for _ in 0..pairs {
        buf.push_parts(
            Bytes::from_static(&PAYLOAD[..2]),
            Bytes::from_static(&PAYLOAD[..100]),
        )
        .expect("the buffer takes a header and a body");
    }
    buf.finish().expect("the stream ends");
    let mut w = FixedWriter {
        buf: [0; 1500],
        len: 0,
    };
    let frame = buf
        .emit(FrameKind::Stream(id), &mut w, usize::MAX, u64::MAX)
        .expect("one frame carries the response");
    assert!(frame.fin, "the frame carries the whole response");
    buf.on_ack(frame.offset, frame.len, frame.fin);
    assert!(buf.is_acked());
}

/// Returns what a first push of a header and a body into `buf` allocates.
fn first_push(buf: &mut SendBuffer) -> usize {
    let before = ALLOCATIONS.with(Cell::get);
    buf.push_parts(
        Bytes::from_static(&PAYLOAD[..2]),
        Bytes::from_static(&PAYLOAD[..100]),
    )
    .expect("the buffer takes a header and a body");
    ALLOCATIONS.with(Cell::get) - before
}

#[test]
fn census_a_first_push_after_a_reaped_stream_allocates_nothing() {
    // On a new thread, whose kept send containers start empty.
    let (after_reaped, after_grown) = std::thread::spawn(|| {
        let mut reaped = SendBuffer::new();
        respond_and_acknowledge(&mut reaped, 1);
        drop(reaped);
        let mut next = SendBuffer::new();
        let after_reaped = first_push(&mut next);
        // While `next` holds the reaped stream's container, three pairs grow this buffer's own
        // container past its first growth size.
        let mut grown = SendBuffer::new();
        respond_and_acknowledge(&mut grown, 3);
        drop(grown);
        let mut after = SendBuffer::new();
        let after_grown = first_push(&mut after);
        assert_eq!((next.staged(), after.staged()), (102, 102));
        (after_reaped, after_grown)
    })
    .join()
    .expect("the census thread completes");
    assert_eq!(
        (after_reaped, after_grown),
        (0, 1),
        "(allocations of a first push after a reaped stream, after a stream whose container grew): \
         an emptied container of the first growth size is kept on the thread for the next first \
         push, and a grown one is freed"
    );
}

/// The application of a DATAGRAM transfer from the server to the client: the server queues
/// datagrams of [`DATAGRAM_LEN`] bytes while its window has room, up to `target` in all, and the
/// client reads and drops every datagram.
struct Datagrams {
    target: usize,
    queued: usize,
    read: usize,
}

impl Datagrams {
    fn run(&mut self, side: Side, conn: &mut Connection) {
        match side {
            Side::Server => {
                while self.queued < self.target && conn.datagram_allowance() >= DATAGRAM_LEN {
                    let parts = [Bytes::from_static(&PAYLOAD[..DATAGRAM_LEN])];
                    conn.send_datagram(&parts, ORDER, None)
                        .expect("the server queues a datagram");
                    self.queued += 1;
                }
            }
            Side::Client => {
                while let Some(datagram) = conn.read_datagram() {
                    assert_eq!(datagram.len(), DATAGRAM_LEN);
                    self.read += 1;
                }
            }
        }
    }
}

#[test]
fn census_datagram_receive() {
    // Packets at the peer's maximum size carry a 1,200-byte datagram.
    let config = census_config_with(
        TransportConfig::builder()
            .max_datagram_frame_size(65535)
            .datagram_size(DatagramSize::PeerMaximum {
                initial: 1200,
                cap: 1452,
            }),
    );
    let mut pair = connected(config);
    let mut app = Datagrams {
        target: 200,
        queued: 0,
        read: 0,
    };
    let mut driver = Driver::new(Side::Client);
    let quiet = |pair: &Pair| pair.server.conn().stats().bytes_in_flight == 0;
    driver.run_until(&mut pair, &mut |side, conn| app.run(side, conn), |pair| {
        quiet(pair)
    });
    assert_eq!(app.read, 200, "the warm-up datagrams arrive");
    driver.census.on = true;
    app.target += 1000;
    driver.run_until(&mut pair, &mut |side, conn| app.run(side, conn), |pair| {
        quiet(pair)
    });
    assert_eq!(app.read, 1200, "every datagram arrives");
    // The receive queue copies each datagram into a 16 KiB page, which holds 13 of them, and reuses
    // a used-up page once the application has dropped all of its datagrams. The client reads only
    // after all of an instant's datagrams are queued, about six pages of them, so a page used up
    // during an instant still holds unread datagrams. 76 of the 77 used-up pages are replaced by a
    // new page and its shared header; the one used up by an instant's last datagram is reused.
    assert!(
        driver.census.allocations <= 152,
        "DATAGRAM receive: {}",
        driver.census.allocations
    );
}

/// Returns a datagram that carries an Initial with a valid header, for a connection ID chosen by
/// `id`, and a random payload, so that its packet does not open.
fn forged_initial(id: u8, rng: &mut TestRng) -> Vec<u8> {
    let mut out = vec![0xc0, 0, 0, 0, 1, 8, 0xf0, id, 1, 1, 1, 1, 1, 1];
    out.extend_from_slice(&[8, 2, 2, 2, 2, 2, 2, 2, 2, 0]);
    let rest = u16::try_from(1200 - out.len() - 2).expect("the length fits");
    out.extend_from_slice(&(0x4000 | rest).to_be_bytes());
    let mut payload = vec![0; 1200 - out.len()];
    rng.fill(&mut payload);
    out.extend_from_slice(&payload);
    out
}

#[test]
fn census_a_forged_initial_through_route_and_accept() {
    let config = census_config();
    let mut endpoint = Endpoint::new(config.endpoint.clone(), Some(config.server.clone()));
    let now = epoch();
    let meta = RxMeta {
        src: "10.0.0.1:50000".parse().expect("an address"),
        dst_ip: Some("10.0.0.2".parse().expect("an address")),
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 1200,
        rx_time: RxTime::at(now),
    };
    let key = ConnKey {
        index: 1,
        generation: 1,
    };
    let (unix_now, mut rng) = (unix_now(), TestRng::new(5));
    let mut forge = |id: u8, rng: &mut TestRng| {
        let datagram = forged_initial(id, rng);
        let before = ALLOCATIONS.with(Cell::get);
        let Route::Accept(incoming) = endpoint.route(now, &meta, &datagram) else {
            panic!("the endpoint offers the Initial for acceptance");
        };
        let mut cx = Inputs { now, unix_now, rng };
        let accepted = endpoint.accept(
            &mut cx,
            key,
            incoming,
            &config.server,
            ConnOptions::default(),
        );
        let allocations = ALLOCATIONS.with(Cell::get) - before;
        assert!(matches!(accepted, Err(AcceptError::Undecryptable)));
        allocations
    };
    // The first forged Initial warms up what an endpoint sets up once.
    forge(0, &mut rng);
    let allocations = forge(1, &mut rng);
    // The route copies the datagram. The accept then builds the whole connection, its rustls
    // session and its Initial keys before it finds that the packet does not open. aws-lc-rs keeps
    // HKDF keys and AES key schedules in heap allocations of their own.
    assert!(
        allocations <= 20,
        "a forged Initial through route and accept: {allocations}"
    );
}

/// Returns the raw traffic secrets of a SHA-256 suite for the two directions of one level.
fn traffic_secrets() -> (TrafficSecret, TrafficSecret) {
    let secret = |byte| TrafficSecret::new(&[byte; 32]).expect("a 32-byte secret");
    (secret(0x11), secret(0x22))
}

#[test]
fn census_a_key_set_from_raw_secrets_allocates_a_packet_key_and_a_header_key_per_direction() {
    let (local, remote) = traffic_secrets();
    // The first key set warms up what the crypto library sets up once.
    drop(KeySet::from_secrets(&AES_128_GCM, &local, &remote));
    let before = ALLOCATIONS.with(Cell::get);
    let keys = KeySet::from_secrets(&AES_128_GCM, &local, &remote);
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    drop(keys);
    // aws-lc-rs keeps HKDF keys and AES key schedules in heap allocations of their own.
    assert!(
        allocations <= 8,
        "a key set from raw secrets: {allocations}"
    );
}

#[test]
fn census_a_key_update_from_raw_secrets_allocates_only_its_two_packet_keys() {
    let (local, remote) = traffic_secrets();
    let current = KeySet::from_secrets(&AES_128_GCM, &local, &remote);
    let mut updater = KeyUpdater::from_secrets(&AES_128_GCM, local, remote, &current);
    drop(updater.next_keys());
    let before = ALLOCATIONS.with(Cell::get);
    let next = updater.next_keys();
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    drop(next);
    // The header-protection keys stay those of the first key set. aws-lc-rs keeps HKDF keys in
    // heap allocations of their own.
    assert!(
        allocations <= 6,
        "a key update from raw secrets: {allocations}"
    );
}
