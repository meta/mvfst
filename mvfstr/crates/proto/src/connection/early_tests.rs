/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of a server's 0-RTT (RFC 9001) on both TLS backends: rustls inside the connection, and an
//! External session whose host, a [`RustlsHost`], runs rustls with an early-data config. 0-RTT
//! packets with frames a client must not send come from the injector,
//! [`seal_zero_rtt`].

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_tls::app_token::Rejection;
use mvfstr_tls::app_token::Verdict;
use mvfstr_tls::testing::RustlsHost;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Frames;
use mvfstr_wire::PacketType;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::TransportErrorCode;
use mvfstr_wire::VarInt;

use super::Connection;
use super::stream_tests::ORDER;
use super::stream_tests::config;
use super::tests::LIMIT;
use super::tests::client_addr;
use super::tests::deliver;
use super::tests::local_close;
use super::tests::open_own_one_rtt;
use super::tests::packet_types;
use super::tls_tests::Rewriting;
use crate::ClientTls;
use crate::ConnCounters;
use crate::ConnEvent;
use crate::ConnOptions;
use crate::Endpoint;
use crate::EndpointCounters;
use crate::Inputs;
use crate::PacketDrop;
use crate::Route;
use crate::RxDropReason;
use crate::RxMeta;
use crate::ServerConfig;
use crate::ServerTls;
use crate::TlsHost;
use crate::TlsStep;
use crate::testing::Pair;
use crate::testing::PairConfig;
use crate::testing::TestRng;
use crate::testing::fixtures::Setup;
use crate::testing::fixtures::seal_zero_rtt;
use crate::testing::fixtures::unix_now;

/// Where a server runs its handshakes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    /// On rustls, inside the connection.
    Inline,
    /// On a [`RustlsHost`], as an External session.
    External,
}

const BACKENDS: [Backend; 2] = [Backend::Inline, Backend::External];

const ACCEPTED: ConnEvent = ConnEvent::EarlyData { accepted: true };

/// The one-way delay of the pair's links.
const LINK: Duration = Duration::from_millis(10);

/// The configs of a pair whose client holds session tickets that allow early data, from a full
/// handshake with a server on one backend.
struct Resumable {
    backend: Backend,
    setup: Setup,
    config: PairConfig,
    /// The server's rustls config without early data.
    plain: Arc<rustls::ServerConfig>,
    /// The early-data config that an External server's host runs, which shares the plain config's
    /// session store.
    early: Arc<rustls::ServerConfig>,
}

impl Resumable {
    /// Runs a full handshake on a pair from `setup` with a server on `backend`, whose tickets the
    /// client keeps. A server that holds its sends at its write keys is released.
    fn new(backend: Backend, setup: &Setup) -> Resumable {
        let setup = Setup {
            early_data: true,
            ..setup.clone()
        };
        let (plain, client) = setup.rustls();
        // A ticket for each resumption of a test, which may end before the handshake completes
        // and so before more tickets come; the client keeps eight.
        let mut plain = rustls::ServerConfig::clone(&plain);
        plain.send_tls13_tickets = 8;
        let plain = Arc::new(plain);
        let early = Arc::new(mvfstr_tls::early_data_server_config(&plain));
        let server = match backend {
            Backend::Inline => ServerTls::Rustls(plain.clone()),
            Backend::External => ServerTls::External,
        };
        let resumable = Resumable {
            backend,
            config: setup.pair_with(server, ClientTls::Rustls(client)),
            setup,
            plain,
            early,
        };
        let (epoch, mut pair) = resumable.start();
        assert!(pair.run_until(epoch + LIMIT, |pair| {
            pair.server.has_event(&ConnEvent::WriteKeysReady)
        }));
        pair.server.conn_mut().release_write_keys_hold();
        assert!(
            pair.handshake(epoch + LIMIT),
            "no full handshake on {backend:?}"
        );
        let quiet = pair.now + Duration::from_millis(200);
        pair.run(quiet);
        resumable
    }

    /// Starts a pair that resumes, the client holding 0-RTT keys.
    fn start(&self) -> (Instant, Pair) {
        self.start_with(Box::new(RustlsHost::server(self.early.clone())))
    }

    /// Starts a pair that resumes, an External server running its handshakes on `host`.
    fn start_with(&self, host: Box<dyn TlsHost>) -> (Instant, Pair) {
        self.start_on(self.config.clone(), host)
    }

    fn start_on(&self, config: PairConfig, host: Box<dyn TlsHost>) -> (Instant, Pair) {
        let epoch = crate::recovery::test_epoch();
        let mut pair = Pair::new(epoch, unix_now(), config);
        if self.backend == Backend::External {
            pair.set_tls_host(Side::Server, host, Duration::ZERO);
        }
        (epoch, pair)
    }

    /// Starts a pair that resumes with a server that rejects the client's early data. On rustls,
    /// the server accepts early data but has not stored the ticket, so it runs a full handshake.
    /// On External, the host resumes the ticket without early data and refuses its app token.
    fn start_rejecting(&self) -> (Instant, Pair) {
        match self.backend {
            Backend::Inline => {
                let (other, _) = self.setup.rustls();
                let server = ServerConfig::builder(other)
                    .transport(self.setup.server_transport.clone())
                    .accept_early_data(true)
                    .build()
                    .unwrap();
                let config = PairConfig {
                    server,
                    ..self.config.clone()
                };
                self.start_on(config, Box::new(RustlsHost::server(self.plain.clone())))
            }
            Backend::External => {
                let host = Rewriting(
                    RustlsHost::server(self.plain.clone()),
                    |step: &mut TlsStep| {
                        if step.handshake.is_some() {
                            step.app_token = Some(Verdict {
                                rejection: Some(Rejection::IdleTimeoutChanged),
                                transport_params_matching: false,
                                source_token_matching: false,
                                client_address_verified: false,
                                limit_writable_bytes: false,
                                source_addresses: Vec::new(),
                            });
                        }
                    },
                );
                self.start_with(Box::new(host))
            }
        }
    }
}

/// Opens a bidirectional stream on `client`, which holds 0-RTT keys, and queues `request` and the
/// FIN on it.
fn request(client: &mut Connection, request: &'static [u8]) -> StreamId {
    let id = client
        .open_stream(Dir::Bi, ORDER)
        .expect("0-RTT opens a stream");
    let mut stream = client.stream(id).unwrap();
    assert_eq!(
        stream.send(&mut Bytes::from_static(request)),
        Ok(request.len())
    );
    stream.finish().unwrap();
    id
}

/// Consumes the readable bytes of stream `id`, and returns them and whether its FIN came; nothing
/// for a stream that is not open.
fn read(conn: &mut Connection, id: StreamId) -> (Vec<u8>, bool) {
    let Ok(mut stream) = conn.stream(id) else {
        return (Vec::new(), false);
    };
    let bytes: Vec<u8> = stream
        .readable()
        .segments()
        .flat_map(|segment| segment.iter().copied())
        .collect();
    stream.consume(bytes.len()).unwrap();
    (bytes, stream.peer_finished())
}

/// Runs `pair` until its server has accepted early data, and returns whether it did.
fn until_accepted(pair: &mut Pair, epoch: Instant) -> bool {
    pair.run_until(epoch + LIMIT, |pair| pair.server.has_event(&ACCEPTED))
}

/// Returns when the server drops its 0-RTT keys, once set.
fn discard_at(pair: &Pair) -> Option<Instant> {
    pair.server.conn.as_ref()?.early.as_ref()?.discard_at
}

/// Returns whether the server holds 0-RTT read keys.
fn has_early_keys(pair: &Pair) -> bool {
    pair.server
        .conn
        .as_ref()
        .and_then(|server| server.early.as_ref())
        .is_some_and(|early| early.keys.is_some())
}

/// Returns the 0-RTT packets the client has sent.
fn zero_rtt_sent(pair: &Pair) -> usize {
    pair.client
        .sent
        .iter()
        .flat_map(|(_, datagram)| packet_types(&datagram.data))
        .filter(|ty| *ty == PacketType::ZeroRtt)
        .count()
}

/// Takes the counters of the server's connection and endpoint, and returns them with the packets
/// the server dropped as `reason`: in its receive batches, in the datagram its endpoint accepted,
/// and in the replays after its host's steps.
fn server_counts(pair: &mut Pair, reason: PacketDrop) -> (ConnCounters, EndpointCounters, u32) {
    let counters = pair.server.conn_mut().take_counters();
    let endpoint = pair.server.endpoint.take_counters();
    let batches: u32 = pair
        .server
        .recvs
        .iter()
        .map(|summary| u32::from(summary.dropped_for(reason)))
        .sum();
    let dropped =
        batches + endpoint.accept_drops[reason.index()] + u32::from(counters.dropped_for(reason));
    (counters, endpoint, dropped)
}

/// Returns the frames of the 1-RTT packets the server sent from its datagram `from` on, each
/// formatted.
fn server_one_rtt_frames(pair: &Pair, from: usize) -> Vec<String> {
    let server = pair.server.conn();
    pair.server.sent[from..]
        .iter()
        .flat_map(|(_, datagram)| open_own_one_rtt(server, &datagram.data))
        .flat_map(|plaintext| {
            Frames::new(&plaintext)
                .map(|frame| format!("{:?}", frame.unwrap()))
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn a_0rtt_request_is_read_before_connected_after_the_early_data_event() {
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start();
        let id = request(pair.client.conn_mut(), b"GET /early");
        assert!(
            until_accepted(&mut pair, epoch),
            "{backend:?}: {:?}",
            pair.server.events
        );
        assert_eq!(
            pair.server.events,
            [ConnEvent::WriteKeysReady, ACCEPTED],
            "{backend:?}"
        );
        assert_eq!(
            read(pair.server.conn_mut(), id),
            (b"GET /early".to_vec(), true),
            "{backend:?}: the request is read before Connected"
        );
    }
}

#[test]
fn write_keys_ready_comes_before_the_early_data_event_and_both_before_what_0rtt_brings() {
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start();
        let client = pair.client.conn_mut();
        request(client, b"GET /");
        client.ping();
        assert!(
            pair.run_until(epoch + LIMIT, |pair| {
                pair.server.has_event(&ConnEvent::PingReceived)
            }),
            "{backend:?}: {:?}",
            pair.server.events
        );
        let at = |wanted: &ConnEvent| pair.server.events.iter().position(|event| event == wanted);
        let order = [
            at(&ConnEvent::WriteKeysReady),
            at(&ACCEPTED),
            at(&ConnEvent::PingReceived),
        ];
        assert!(
            order.iter().all(Option::is_some) && order.is_sorted(),
            "{backend:?}: {:?}",
            pair.server.events
        );
        assert!(
            !pair.server.has_event(&ConnEvent::Connected),
            "{backend:?}: the 0-RTT PING is read before Connected"
        );
        assert!(pair.handshake(epoch + LIMIT));
        let early = pair
            .server
            .events
            .iter()
            .filter(|event| matches!(event, ConnEvent::EarlyData { .. }))
            .count();
        assert_eq!(early, 1, "{backend:?}: {:?}", pair.server.events);
    }
}

#[test]
fn the_response_to_a_0rtt_request_leaves_in_1rtt_before_the_handshake_completes() {
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start();
        let id = request(pair.client.conn_mut(), b"GET /");
        assert!(until_accepted(&mut pair, epoch), "{backend:?}");
        let from = pair.server.sent.len();
        let server = pair.server.conn_mut();
        assert_eq!(read(server, id), (b"GET /".to_vec(), true), "{backend:?}");
        let mut stream = server.stream(id).unwrap();
        assert_eq!(stream.send(&mut Bytes::from_static(b"200 OK")), Ok(6));
        stream.finish().unwrap();
        pair.step();
        assert!(
            !pair.server.has_event(&ConnEvent::Connected),
            "{backend:?}: sent before the client's Finished"
        );
        let response = format!(
            "{:?}",
            Frame::Stream {
                id,
                offset: VarInt::ZERO,
                data: b"200 OK",
                fin: true
            }
        );
        let frames = server_one_rtt_frames(&pair, from);
        assert!(frames.contains(&response), "{backend:?}: {frames:?}");
    }
}

/// Each frame a client must not send in 0-RTT (RFC 9000), encoded, with its frame type.
const FORBIDDEN: [(&str, &[u8], u32); 6] = [
    ("ACK", &[0x02, 0x00, 0x00, 0x00, 0x00], 0x02),
    ("CRYPTO", &[0x06, 0x00, 0x01, 0x00], 0x06),
    ("HANDSHAKE_DONE", &[0x1e], 0x1e),
    ("NEW_TOKEN", &[0x07, 0x01, 0xaa], 0x07),
    ("PATH_RESPONSE", &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0], 0x1b),
    ("RETIRE_CONNECTION_ID", &[0x19, 0x00], 0x19),
];

#[test]
fn a_frame_forbidden_in_0rtt_closes_the_connection_with_protocol_violation() {
    let mut wrong = Vec::new();
    for backend in BACKENDS {
        let resumable = Resumable::new(backend, &Setup::default());
        for (name, frame, ty) in FORBIDDEN {
            let (epoch, mut pair) = resumable.start();
            assert!(pair.run_until(epoch + LIMIT, |pair| {
                pair.server.has_event(&ConnEvent::WriteKeysReady)
            }));
            let packet = seal_zero_rtt(pair.client.conn(), 0, frame);
            let now = pair.now;
            let server = pair.server.conn_mut();
            deliver(server, now, client_addr(), packet);
            let close = local_close(server);
            let expected = (
                TransportErrorCode::PROTOCOL_VIOLATION,
                Some(VarInt::from_u32(ty)),
            );
            if close != Some(expected) {
                wrong.push(format!("{backend:?} {name}: {close:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn rejected_0rtt_is_dropped_unread_and_counted() {
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start_rejecting();
        let client = pair.client.conn_mut();
        let id = request(client, b"GET /");
        client.ping();
        assert!(pair.handshake(epoch + LIMIT), "{backend:?}");
        let quiet = pair.now + Duration::from_millis(200);
        pair.run(quiet);
        assert!(
            pair.client
                .has_event(&ConnEvent::EarlyData { accepted: false }),
            "{backend:?}: {:?}",
            pair.client.events
        );
        assert!(!pair.server.has_event(&ACCEPTED), "{backend:?}");
        assert!(
            !pair.server.has_event(&ConnEvent::PingReceived),
            "{backend:?}: the 0-RTT PING is not read"
        );
        assert!(
            pair.server.conn_mut().stream(id).is_err(),
            "{backend:?}: the 0-RTT stream is not opened"
        );
        let sent = zero_rtt_sent(&pair);
        let (counters, _, dropped) = server_counts(&mut pair, PacketDrop::DecryptionError0Rtt);
        assert!(sent > 0, "{backend:?}");
        assert_eq!(
            dropped as usize, sent,
            "{backend:?}: each 0-RTT packet is dropped"
        );
        let rejected = u32::from(backend == Backend::External);
        assert_eq!(
            (counters.zero_rtt_accepted, counters.zero_rtt_rejected),
            (0, rejected),
            "{backend:?}: only a host's app-token refusal counts as rejected"
        );
    }
}

/// Checks that the server of `pair`, which has just accepted early data, read the 0-RTT request
/// on stream `id` from the client's first flight, and that its buffered packets are the client's
/// `kept` 0-RTT packets and none of the others.
fn check_read_from_buffer(
    backend: Backend,
    epoch: Instant,
    pair: &mut Pair,
    id: StreamId,
    kept: usize,
) {
    assert_eq!(
        pair.now,
        epoch + LINK,
        "{backend:?}: accepted as the first flight arrives"
    );
    assert!(!pair.server.has_event(&ConnEvent::Connected));
    assert_eq!(
        read(pair.server.conn_mut(), id),
        (b"GET /".to_vec(), true),
        "{backend:?}: the request is read without being sent again"
    );
    let (counters, endpoint, _) = server_counts(pair, PacketDrop::DecryptionError0Rtt);
    assert_eq!(counters.buffered_zero_rtt as usize, kept, "{backend:?}");
    let buffered: u32 = pair
        .server
        .recvs
        .iter()
        .map(|summary| summary.buffered)
        .sum();
    assert_eq!(
        (buffered, endpoint.accept_buffered),
        (0, 0),
        "{backend:?}: 0-RTT is not counted as a packet buffered for other keys"
    );
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn a_0rtt_packet_ahead_of_the_end_of_a_client_hello_is_kept_and_read_once_its_keys_arrive() {
    // A post-quantum key share makes the ClientHello longer than one datagram, and the 0-RTT
    // packet joins the first one.
    let setup = Setup {
        pq: true,
        ..Setup::default()
    };
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &setup).start();
        let id = request(pair.client.conn_mut(), b"GET /");
        assert!(until_accepted(&mut pair, epoch), "{backend:?}");
        let first = &pair.client.sent[0].1.data;
        assert_eq!(
            packet_types(first),
            [PacketType::Initial, PacketType::ZeroRtt]
        );
        check_read_from_buffer(backend, epoch, &mut pair, id, 1);
    }
}

#[test]
fn a_0rtt_packet_in_the_batch_of_an_external_servers_client_hello_is_kept_for_the_hosts_step() {
    let (epoch, mut pair) = Resumable::new(Backend::External, &Setup::default()).start();
    let id = request(pair.client.conn_mut(), b"GET /");
    assert!(until_accepted(&mut pair, epoch));
    let first = &pair.client.sent[0].1.data;
    assert_eq!(
        packet_types(first),
        [PacketType::Initial, PacketType::ZeroRtt]
    );
    check_read_from_buffer(Backend::External, epoch, &mut pair, id, 1);
}

/// Runs `pair` until its server has opened the client's first 1-RTT packet, a PING the client
/// sends once connected, and returns whether it did.
fn until_first_one_rtt(pair: &mut Pair, epoch: Instant) -> bool {
    pair.run_until(epoch + LIMIT, |pair| {
        pair.client.has_event(&ConnEvent::Connected)
    }) && {
        pair.client.conn_mut().ping();
        pair.run_until(epoch + LIMIT, |pair| discard_at(pair).is_some())
    }
}

#[test]
fn a_servers_0rtt_keys_go_three_ptos_after_its_first_1rtt_packet() {
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start();
        let late = seal_zero_rtt(pair.client.conn(), 1_000, &[0x01]);
        assert!(until_first_one_rtt(&mut pair, epoch), "{backend:?}");
        let opened = pair.now;
        let at = discard_at(&pair).unwrap();
        let server = pair.server.conn();
        assert_eq!(at, opened + 3 * server.pto_interval(), "{backend:?}");
        assert!(
            server
                .deadline(false)
                .is_some_and(|deadline| deadline <= at),
            "{backend:?}"
        );
        pair.run(at - Duration::from_nanos(1));
        assert!(
            has_early_keys(&pair),
            "{backend:?}: kept until the discard time"
        );
        pair.run(at);
        assert!(
            pair.server.conn().early.is_none(),
            "{backend:?}: the discard time is a deadline"
        );
        let now = pair.now;
        let summary = deliver(pair.server.conn_mut(), now, client_addr(), late);
        assert_eq!(
            summary.dropped_for(PacketDrop::DecryptionError0Rtt),
            1,
            "{backend:?}"
        );
    }
}

#[test]
fn a_late_0rtt_packet_inside_the_retention_window_is_read() {
    let late_id = StreamId::new(Side::Client, Dir::Bi, 1).unwrap();
    // STREAM with a length and the FIN, on stream 4.
    let frame = [&[0x0b, 0x04, 0x04][..], b"late"].concat();
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start();
        let late = seal_zero_rtt(pair.client.conn(), 1_000, &frame);
        assert!(until_first_one_rtt(&mut pair, epoch), "{backend:?}");
        assert!(pair.now < discard_at(&pair).unwrap());
        let now = pair.now;
        let server = pair.server.conn_mut();
        let summary = deliver(server, now, client_addr(), late);
        assert_eq!((summary.packets, summary.dropped()), (1, 0), "{backend:?}");
        assert_eq!(
            read(server, late_id),
            (b"late".to_vec(), true),
            "{backend:?}"
        );
    }
}

#[test]
fn a_server_held_at_its_write_keys_sends_nothing_after_reading_0rtt_until_released() {
    let setup = Setup {
        server_transport: config(|c| c.hold_at_write_keys(true)),
        ..Setup::default()
    };
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &setup).start();
        let id = request(pair.client.conn_mut(), b"GET /");
        assert!(until_accepted(&mut pair, epoch), "{backend:?}");
        assert_eq!(
            read(pair.server.conn_mut(), id),
            (b"GET /".to_vec(), true),
            "{backend:?}: the 0-RTT is read while the server is held"
        );
        // Past the delayed ACK of the 0-RTT packet.
        let quiet = pair.now + Duration::from_millis(50);
        pair.run(quiet);
        assert!(
            pair.server.sent.is_empty(),
            "{backend:?}: {} datagrams sent while held",
            pair.server.sent.len()
        );
        pair.server.conn_mut().release_write_keys_hold();
        pair.step();
        let frames = server_one_rtt_frames(&pair, 0);
        assert!(
            frames.iter().any(|frame| frame.starts_with("Ack(")),
            "{backend:?}: the 0-RTT is acknowledged once released: {frames:?}"
        );
    }
}

/// Has a new endpoint with `config`'s server accept `datagram`, a client's first, and returns
/// the connection with the endpoint's counters.
fn accept_on_new_endpoint(
    config: &PairConfig,
    now: Instant,
    datagram: &[u8],
) -> (Connection, EndpointCounters) {
    let mut endpoint = Endpoint::new(config.endpoint.clone(), Some(config.server.clone()));
    let meta = RxMeta {
        src: client_addr(),
        dst_ip: None,
        ecn: crate::Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: crate::RxTime::at(now),
    };
    let Route::Accept(incoming) = endpoint.route(now, &meta, datagram) else {
        panic!("the endpoint does not accept the datagram");
    };
    let mut rng = TestRng::new(9);
    let mut cx = Inputs {
        now,
        unix_now: unix_now(),
        rng: &mut rng,
    };
    let key = crate::ConnKey {
        index: 1,
        generation: 1,
    };
    let conn = endpoint
        .accept(
            &mut cx,
            key,
            incoming,
            &config.server,
            ConnOptions::default(),
        )
        .unwrap();
    (conn, endpoint.take_counters())
}

#[test]
fn a_rustls_servers_ticket_takes_0rtt_once() {
    let resumable = Resumable::new(Backend::Inline, &Setup::default());
    let (epoch, mut pair) = resumable.start();
    request(pair.client.conn_mut(), b"GET /");
    assert!(until_accepted(&mut pair, epoch));
    assert_eq!(pair.server.conn_mut().take_counters().zero_rtt_accepted, 1);
    // The client's first datagram again, with its ClientHello, ticket and 0-RTT: a replay.
    let first = pair.client.sent[0].1.data.clone();
    let (mut replay, endpoint) = accept_on_new_endpoint(&resumable.config, pair.now, &first);
    let events: Vec<ConnEvent> = std::iter::from_fn(|| replay.poll_event()).collect();
    assert!(!events.contains(&ACCEPTED), "{events:?}");
    assert_eq!(replay.take_counters().zero_rtt_accepted, 0);
    assert_eq!(
        endpoint.accept_drops[PacketDrop::DecryptionError0Rtt.index()],
        1,
        "the replayed 0-RTT is dropped"
    );
}

#[test]
fn an_external_server_counts_only_what_its_hosts_token_check_decided() {
    let resumable = Resumable::new(Backend::External, &Setup::default());
    let accepting = Verdict {
        rejection: None,
        transport_params_matching: true,
        source_token_matching: true,
        client_address_verified: true,
        limit_writable_bytes: false,
        source_addresses: vec![client_addr().ip()],
    };
    let with_verdict = move |step: &mut TlsStep| {
        if step.handshake.is_some() {
            step.app_token = Some(accepting.clone());
        }
    };
    let cases: [(&str, Box<dyn TlsHost>, (u32, u32)); 2] = [
        (
            "a resumption whose token check accepts",
            Box::new(Rewriting(
                RustlsHost::server(resumable.early.clone()),
                with_verdict,
            )),
            (1, 0),
        ),
        (
            "a refusal before the token check, as of a possible replay",
            Box::new(RustlsHost::server(resumable.plain.clone())),
            (0, 0),
        ),
    ];
    for (case, host, expected) in cases {
        let (epoch, mut pair) = resumable.start_with(host);
        request(pair.client.conn_mut(), b"GET /");
        assert!(pair.handshake(epoch + LIMIT), "{case}");
        let counters = pair.server.conn_mut().take_counters();
        assert_eq!(
            (counters.zero_rtt_accepted, counters.zero_rtt_rejected),
            expected,
            "{case}"
        );
    }
}

#[test]
fn accepted_and_rejected_early_data_are_counted_once() {
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start();
        request(pair.client.conn_mut(), b"GET /");
        assert!(pair.handshake(epoch + LIMIT), "{backend:?}");
        let counters = pair.server.conn_mut().take_counters();
        assert_eq!(
            (counters.zero_rtt_accepted, counters.zero_rtt_rejected),
            (1, 0),
            "{backend:?}"
        );
    }
    let resumable = Resumable::new(Backend::External, &Setup::default());
    let (epoch, mut pair) = resumable.start_rejecting();
    request(pair.client.conn_mut(), b"GET /");
    assert!(pair.handshake(epoch + LIMIT));
    let counters = pair.server.conn_mut().take_counters();
    assert_eq!(
        (counters.zero_rtt_accepted, counters.zero_rtt_rejected),
        (0, 1),
        "the host refused the app token"
    );
}

/// A STREAM frame with a length and the FIN that carries a request on stream 0.
const EARLY_REQUEST: [u8; 13] = *b"\x0b\x00\x0aGET /early";

/// Offers `datagram` from `src` to the server's endpoint as a driver does once the endpoint's route
/// drops it for an unknown connection, and returns whether the endpoint took it.
fn offer_early(pair: &mut Pair, src: SocketAddr, datagram: &[u8]) -> bool {
    let now = pair.now;
    let meta = RxMeta {
        src,
        dst_ip: None,
        ecn: crate::Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: crate::RxTime::at(now),
    };
    let endpoint = &mut pair.server.endpoint;
    assert!(matches!(
        endpoint.route(now, &meta, datagram),
        Route::Drop(RxDropReason::UnknownConnection)
    ));
    endpoint.buffer_early(&meta, datagram)
}

#[test]
fn a_0rtt_datagram_ahead_of_its_initial_is_buffered_and_read_once_the_initial_arrives() {
    let id = StreamId::new(Side::Client, Dir::Bi, 0).unwrap();
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start();
        let early = seal_zero_rtt(pair.client.conn(), 0, &EARLY_REQUEST);
        let taken = offer_early(&mut pair, client_addr(), &early);
        assert!(until_accepted(&mut pair, epoch), "{backend:?}");
        assert_eq!(
            read(pair.server.conn_mut(), id),
            (b"GET /early".to_vec(), true),
            "{backend:?}: the request is read without the client sending it again"
        );
        assert!(taken, "{backend:?}");
        assert_eq!(zero_rtt_sent(&pair), 0, "{backend:?}");
        let (_, endpoint, dropped) = server_counts(&mut pair, PacketDrop::DecryptionError0Rtt);
        assert_eq!((endpoint.zero_rtt_buffered, dropped), (1, 0), "{backend:?}");
        assert_eq!(pair.server.endpoint.early_datagrams(), 0, "{backend:?}");
    }
}

#[test]
fn a_buffered_0rtt_datagram_from_another_address_than_the_initials_is_dropped() {
    let id = StreamId::new(Side::Client, Dir::Bi, 0).unwrap();
    let other_id = StreamId::new(Side::Client, Dir::Bi, 1).unwrap();
    // STREAM with a length and the FIN, on stream 4.
    let other = [&[0x0b, 0x04, 0x05][..], b"other"].concat();
    let elsewhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 50_000);
    for backend in BACKENDS {
        let (epoch, mut pair) = Resumable::new(backend, &Setup::default()).start();
        let first = seal_zero_rtt(pair.client.conn(), 0, &EARLY_REQUEST);
        let moved = seal_zero_rtt(pair.client.conn(), 1, &other);
        assert!(offer_early(&mut pair, client_addr(), &first), "{backend:?}");
        assert!(offer_early(&mut pair, elsewhere, &moved), "{backend:?}");
        assert!(until_accepted(&mut pair, epoch), "{backend:?}");
        let (_, endpoint, _) = server_counts(&mut pair, PacketDrop::PeerAddressChange);
        assert_eq!(
            endpoint.accept_drops[PacketDrop::PeerAddressChange.index()],
            1,
            "{backend:?}"
        );
        let server = pair.server.conn_mut();
        assert_eq!(
            read(server, id),
            (b"GET /early".to_vec(), true),
            "{backend:?}"
        );
        assert_eq!(read(server, other_id), (Vec::new(), false), "{backend:?}");
    }
}
