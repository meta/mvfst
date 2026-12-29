/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the read-only accessors over the pair harness: the latest RTT, the openable streams,
//! the peer's transport parameters, the count of packets sent and the creation time.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Dir;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;
use rustls::pki_types::ServerName;

use super::ConnSetup;
use super::Connection;
use super::DatagramPool;
use super::stream_tests::ORDER;
use super::stream_tests::RTT;
use super::tests::LIMIT;
use super::tests::handshake;
use super::tests::packet_types;
use super::tests::start;
use crate::AckPolicy;
use crate::AppCode;
use crate::ConnEvent;
use crate::OpenError;
use crate::StreamReady;
use crate::TransportConfig;
use crate::streams::recv_buf::PagePool;
use crate::testing::Link;
use crate::testing::LinkConfig;
use crate::testing::Pair;
use crate::testing::PairConfig;
use crate::testing::Peer;
use crate::testing::fixtures::Setup;

const MS: Duration = Duration::from_millis(1);

/// Returns `value` as a variable-length integer.
fn varint(value: u64) -> Vec<u8> {
    let mut out = [0; 8];
    let len = VarInt::from_u64(value).unwrap().encode(&mut out).unwrap();
    out[..len].to_vec()
}

/// Encodes transport parameters in the order given.
fn encode_params(params: &[(u64, Vec<u8>)]) -> Vec<u8> {
    params
        .iter()
        .flat_map(|(id, value)| [varint(*id), varint(value.len() as u64), value.clone()].concat())
        .collect()
}

/// Returns transport parameters a client with Initial Source Connection ID `scid` may send, out
/// of id order and with ids that RFC 9000 does not define among those it does.
fn client_params(scid: ConnectionId) -> Vec<(u64, Vec<u8>)> {
    vec![
        // A reserved id, 31 * N + 27 (RFC 9000).
        (0x1b, b"grease".to_vec()),
        // mvfst's ack_receive_timestamps_enabled.
        (0xff0a001, varint(1)),
        // max_datagram_frame_size (RFC 9221).
        (0x20, varint(65_535)),
        // initial_source_connection_id.
        (0x0f, scid.to_vec()),
        // initial_max_streams_uni and _bidi.
        (0x09, varint(10)),
        (0x08, varint(10)),
        // initial_max_stream_data_uni, _bidi_remote and _bidi_local.
        (0x07, varint(1 << 16)),
        (0x06, varint(1 << 16)),
        (0x05, varint(1 << 16)),
        // initial_max_data.
        (0x04, varint(1 << 20)),
        // max_idle_timeout.
        (0x01, varint(30_000)),
    ]
}

/// Starts a pair whose client sends, in place of its own transport parameters, the encoding that
/// `params` returns for the client's Initial Source Connection ID.
fn start_sending(
    config: PairConfig,
    params: impl FnOnce(ConnectionId) -> Vec<u8>,
) -> (Instant, Pair) {
    let tls = config.client.tls().clone();
    let (epoch, mut pair) = start(config);
    let own = pair.client.conn();
    let setup = ConnSetup {
        now: epoch,
        version: own.version,
        transport: own.config.clone(),
        alpn: own.alpn_policy,
        remote: own.remote,
        local_ip: None,
        local_cid: own.local_cid,
        remote_cid: own.original_dcid,
        original_dcid: own.original_dcid,
        cids: own.cid_gen.clone(),
        rng_seed: [3; 32],
        horizon: Duration::ZERO,
        src_ports: None,
        pool: DatagramPool::default(),
        pages: PagePool::new(),
        address_validated: false,
        retry_original: None,
        tokens: None,
    };
    let raw = params(own.local_cid);
    let name = ServerName::try_from("localhost").unwrap();
    let conn = Connection::client_with_params(setup, &tls, name, raw).unwrap();
    pair.client.conn = Some(conn);
    (epoch, pair)
}

/// Returns how many bidirectional and unidirectional streams `conn` may open.
fn openable(conn: &Connection) -> [u64; 2] {
    [Dir::Bi, Dir::Uni].map(|dir| conn.openable_streams(dir))
}

/// Returns how many packets each datagram that `peer` sent coalesces, in sending order.
fn packets_per_datagram(peer: &Peer) -> Vec<usize> {
    peer.sent
        .iter()
        .map(|(_, datagram)| packet_types(&datagram.data).len())
        .collect()
}

#[test]
fn the_latest_rtt_is_the_newest_sample_rather_than_the_smoothed_rtt() {
    // The server acknowledges each ack-eliciting packet at once, so a sample is the round trip.
    let immediate = AckPolicy {
        before_init: 1,
        after_init: 1,
        ..AckPolicy::default()
    };
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .ack_policy(immediate)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let (epoch, mut pair) = start(setup.pair());
    assert_eq!(
        pair.client.conn().latest_rtt(),
        Duration::ZERO,
        "no sample yet"
    );
    assert!(pair.handshake(epoch + LIMIT));
    let settled = pair.now + Duration::from_secs(1);
    pair.run(settled);
    // The links take 10 ms each way.
    assert_eq!(pair.client.conn().latest_rtt(), 20 * MS);

    // The way to the server slows to 70 ms, and a PING takes one 80 ms sample.
    pair.to_server = Link::new(
        LinkConfig {
            delay: 70 * MS,
            ..LinkConfig::default()
        },
        9,
    );
    pair.client.conn_mut().ping();
    let settled = pair.now + Duration::from_secs(1);
    pair.run(settled);
    let conn = pair.client.conn();
    assert_eq!(conn.latest_rtt(), 80 * MS);
    let smoothed = conn.stats().smoothed_rtt;
    assert!(
        smoothed < 80 * MS,
        "one sample moves the smoothed RTT only part of the way: {smoothed:?}"
    );
}

#[test]
fn openable_streams_are_the_peers_limit_less_the_streams_opened() {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .max_streams_bidi(3)
            .max_streams_uni(2)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let (epoch, mut pair) = start(setup.pair());
    assert_eq!(
        openable(pair.client.conn()),
        [0, 0],
        "the server's limits have not arrived"
    );
    assert!(pair.handshake(epoch + LIMIT));
    assert_eq!(openable(pair.client.conn()), [3, 2]);

    let client = pair.client.conn_mut();
    client.open_stream(Dir::Bi, ORDER).unwrap();
    assert_eq!(openable(client), [2, 2]);
    client.open_stream(Dir::Uni, ORDER).unwrap();
    client.open_stream(Dir::Uni, ORDER).unwrap();
    assert_eq!(openable(client), [2, 0]);
    assert_eq!(
        client.open_stream(Dir::Uni, ORDER),
        Err(OpenError::StreamLimit)
    );
    assert_eq!(openable(client), [2, 0], "a refused open opens nothing");

    // The server opens under the client's limits, the defaults.
    let defaults = TransportConfig::default();
    assert_eq!(
        openable(pair.server.conn()),
        [defaults.max_streams_bidi(), defaults.max_streams_uni()]
    );
}

#[test]
fn no_streams_are_openable_after_shutdown() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn_mut();
    assert_eq!(openable(client), [100, 100], "the default limits");
    client.shutdown(now);
    assert_eq!(client.open_stream(Dir::Bi, ORDER), Err(OpenError::Closed));
    assert_eq!(openable(client), [0, 0]);
}

#[test]
fn no_streams_are_openable_once_the_connection_closes() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let server = pair.server.conn_mut();
    server.close(now, AppCode::from_u32(1), Bytes::new());
    assert_eq!(server.open_stream(Dir::Uni, ORDER), Err(OpenError::Closed));
    assert_eq!(openable(server), [0, 0]);

    // The client drains once the close reaches it.
    assert_eq!(openable(pair.client.conn()), [100, 100]);
    pair.run(now + 20 * MS);
    let client = pair.client.conn_mut();
    assert_eq!(client.open_stream(Dir::Bi, ORDER), Err(OpenError::Closed));
    assert_eq!(openable(client), [0, 0]);
}

#[test]
fn each_side_keeps_the_peers_transport_parameters_as_sent() {
    let mut sent = Vec::new();
    let (epoch, mut pair) = start_sending(Setup::default().pair(), |scid| {
        sent = encode_params(&client_params(scid));
        sent.clone()
    });
    assert_eq!(
        pair.client.conn().peer_transport_params(),
        None,
        "nothing from the server yet"
    );
    assert!(pair.handshake(epoch + LIMIT));
    let server = pair.server.conn();
    assert_eq!(
        server
            .peer_transport_params()
            .map(|params| params.as_bytes()),
        Some(&sent[..])
    );

    // The client keeps the server's as its TLS session delivered them.
    let client = pair.client.conn();
    let delivered = client.tls.peer_transport_params();
    assert!(delivered.is_some());
    assert_eq!(
        client
            .peer_transport_params()
            .map(|params| params.as_bytes()),
        delivered
    );
}

#[test]
fn the_peers_transport_parameters_iterate_in_wire_order() {
    let mut sent = Vec::new();
    let (epoch, mut pair) = start_sending(Setup::default().pair(), |scid| {
        sent = client_params(scid);
        encode_params(&sent)
    });
    assert!(pair.handshake(epoch + LIMIT));
    let params = pair.server.conn().peer_transport_params().unwrap();
    let received = params
        .iter()
        .map(|(id, value)| (id.into_inner(), value.to_vec()))
        .collect::<Vec<_>>();
    assert_eq!(received, sent, "every parameter, in the order sent");
    assert_eq!(params.into_iter().count(), sent.len());
}

#[test]
fn the_peers_max_datagram_frame_size_is_the_value_it_sent() {
    let (epoch, mut pair) = start_sending(Setup::default().pair(), |scid| {
        encode_params(&client_params(scid))
    });
    assert!(pair.handshake(epoch + LIMIT));
    assert_eq!(pair.server.conn().peer_max_datagram_frame_size(), 65_535);
    // The server does not send it, which means 0 (RFC 9221).
    assert_eq!(pair.client.conn().peer_max_datagram_frame_size(), 0);
}

/// Returns a transport config that lists scone_supported (draft-ietf-scone-protocol), with an empty
/// value, among its extra transport parameters.
fn advertising_scone() -> Arc<TransportConfig> {
    TransportConfig::builder()
        .extra_params(vec![(VarInt::from_u32(0x219e), Bytes::new())])
        .build()
        .unwrap()
}

#[test]
fn a_server_reports_scone_support_when_its_client_sends_scone_supported() {
    let (_, pair) = handshake(
        Setup {
            client_transport: advertising_scone(),
            ..Setup::default()
        }
        .pair(),
    );
    assert!(pair.server.conn().peer_scone_supported());
    // The server does not send it.
    assert!(!pair.client.conn().peer_scone_supported());
}

#[test]
fn a_server_reports_no_scone_support_when_its_client_does_not_send_scone_supported() {
    let (_, pair) = handshake(Setup::default().pair());
    assert!(!pair.server.conn().peer_scone_supported());
    assert!(!pair.client.conn().peer_scone_supported());
}

#[test]
fn scone_support_is_not_reported_before_the_peers_transport_parameters_arrive() {
    let (epoch, mut pair) = start(
        Setup {
            server_transport: advertising_scone(),
            ..Setup::default()
        }
        .pair(),
    );
    assert!(!pair.client.conn().peer_scone_supported());
    assert!(pair.handshake(epoch + LIMIT));
    assert!(pair.client.conn().peer_scone_supported());
    assert!(!pair.server.conn().peer_scone_supported());
}

#[test]
fn each_end_keeps_the_time_its_connection_was_created() {
    let (epoch, mut pair) = handshake(Setup::default().pair());
    let settled = pair.now + Duration::from_secs(1);
    pair.run(settled);
    // The client connects at the epoch. The server accepts the client's first Initial, which the
    // link takes 10 ms to carry.
    assert_eq!(pair.client.conn().created_at(), epoch);
    assert_eq!(pair.server.conn().created_at(), epoch + 10 * MS);
}

#[test]
fn the_sent_packet_count_is_the_stats_count_through_coalesced_handshake_datagrams() {
    let (epoch, mut pair) = start(Setup::default().pair());
    let confirmed = pair.run_until(epoch + LIMIT, |pair| {
        for (side, peer) in [("client", &pair.client), ("server", &pair.server)] {
            let Some(conn) = &peer.conn else {
                continue;
            };
            let at = pair.now - epoch;
            let stats = conn.stats().sent_packets;
            assert_eq!(conn.sent_packets(), stats, "the {side} at {at:?}");
            let packets = packets_per_datagram(peer);
            assert_eq!(
                stats,
                packets.iter().sum::<usize>() as u64,
                "the {side} at {at:?} counts each packet of its datagrams: {packets:?}"
            );
        }
        pair.client.has_event(&ConnEvent::Confirmed) && pair.server.has_event(&ConnEvent::Confirmed)
    });
    assert!(confirmed, "the handshake completes");
    // The client's second datagram coalesces Initial, Handshake and 1-RTT packets, and the
    // server's first its Initial and Handshake packets.
    assert_eq!(packets_per_datagram(&pair.client), [1, 3]);
    assert_eq!(packets_per_datagram(&pair.server), [2, 1]);
}

#[test]
fn the_received_bytes_bytes_in_flight_and_smoothed_rtt_are_the_stats_values_at_every_step() {
    let (epoch, mut pair) = start(Setup::default().pair());
    let mut seen = Vec::new();
    let confirmed = pair.run_until(epoch + LIMIT, |pair| {
        for (side, peer) in [("client", &pair.client), ("server", &pair.server)] {
            let Some(conn) = &peer.conn else {
                continue;
            };
            let at = pair.now - epoch;
            let stats = conn.stats();
            let read = (
                conn.recv_bytes(),
                conn.bytes_in_flight(),
                conn.smoothed_rtt(),
            );
            assert_eq!(
                read,
                (stats.recv_bytes, stats.bytes_in_flight, stats.smoothed_rtt),
                "the {side} at {at:?}"
            );
            seen.push(read);
        }
        pair.client.has_event(&ConnEvent::Confirmed) && pair.server.has_event(&ConnEvent::Confirmed)
    });
    assert!(confirmed, "the handshake completes");
    // Each value changes during the handshake, so the steps check more than one of each.
    let steps = || seen.windows(2);
    assert!(
        steps().any(|w| w[0].0 != w[1].0),
        "received bytes: {seen:?}"
    );
    assert!(
        steps().any(|w| w[0].1 != w[1].1),
        "bytes in flight: {seen:?}"
    );
    assert!(steps().any(|w| w[0].2 != w[1].2), "smoothed RTT: {seen:?}");
}

#[test]
fn a_streams_readable_bytes_are_read_through_a_shared_borrow() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let client = pair.client.conn_mut();
    let id = client.open_stream(Dir::Bi, ORDER).unwrap();
    let mut stream = client.stream(id).unwrap();
    assert_eq!(stream.send(&mut Bytes::from_static(b"hello")), Ok(5));
    pair.run(pair.now + RTT);
    let server = pair.server.conn_mut();
    let bytes: Vec<u8> = server
        .readable(id)
        .segments()
        .flat_map(|segment| segment.to_vec())
        .collect();
    assert_eq!(bytes, b"hello");
    // A stream that is not open here has no readable bytes.
    let unknown = StreamId::new(Side::Client, Dir::Bi, 40).unwrap();
    assert!(server.readable(unknown).is_empty());
    // The client's own stream has received nothing.
    assert!(pair.client.conn().readable(id).is_empty());
}

#[test]
fn a_reaped_streams_receive_final_size_is_kept_after_its_closed_edge() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let client = pair.client.conn_mut();
    let id = client.open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = client.stream(id).unwrap();
    assert_eq!(stream.send(&mut Bytes::from_static(b"hello")), Ok(5));
    assert_eq!(stream.finish(), Ok(()));
    pair.run(pair.now + RTT);
    let server = pair.server.conn_mut();
    let edges: Vec<_> = server.readiness().collect();
    // The stream is open while its bytes are unread, and has no reaped size yet.
    assert!(!edges.contains(&(id, StreamReady::Closed)));
    assert_eq!(server.reaped_final_size(id), None);
    server.stream(id).unwrap().consume(5).unwrap();
    let edges: Vec<_> = server.readiness().collect();
    assert!(edges.contains(&(id, StreamReady::Closed)));
    assert!(
        server.stream(id).is_err(),
        "the Closed edge reaped the stream"
    );
    assert_eq!(server.reaped_final_size(id), Some(5));
    // A stream that never opened has none.
    let unknown = StreamId::new(Side::Client, Dir::Uni, 40).unwrap();
    assert_eq!(server.reaped_final_size(unknown), None);
}

#[test]
fn a_streams_send_progress_and_peer_fin_read_through_a_shared_borrow() {
    // At each step, the shared-borrow reads agree with the stream's own.
    let (_, mut pair) = handshake(Setup::default().pair());
    let client = pair.client.conn_mut();
    let id = client.open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = client.stream(id).unwrap();
    assert_eq!(stream.send(&mut Bytes::from_static(b"hello")), Ok(5));
    assert_eq!(stream.finish(), Ok(()));
    let progress = |conn: &mut Connection| {
        let shared = (conn.acked_end(id), conn.sent_end(id), conn.buffered(id));
        let stream = conn.stream(id).unwrap();
        let own = (stream.acked_end(), stream.sent_end(), stream.buffered());
        assert_eq!(shared, own);
        shared
    };
    assert_eq!(progress(pair.client.conn_mut()), (0, 0, 5), "staged");
    pair.step();
    assert_eq!(progress(pair.client.conn_mut()), (0, 5, 5), "sent");
    pair.run(pair.now + RTT);
    assert_eq!(progress(pair.client.conn_mut()), (5, 5, 0), "acknowledged");
    let server = pair.server.conn_mut();
    assert!(server.peer_finished(id));
    assert!(server.stream(id).unwrap().peer_finished());
    assert!(
        !pair.client.conn().peer_finished(id),
        "the client's own stream"
    );
    // A stream that is not open here reads as one without a send half or a FIN.
    let unknown = StreamId::new(Side::Client, Dir::Uni, 40).unwrap();
    let client = pair.client.conn();
    assert_eq!(client.acked_end(unknown), 0);
    assert_eq!(client.sent_end(unknown), 0);
    assert_eq!(client.buffered(unknown), 0);
    assert!(!pair.server.conn().peer_finished(unknown));
}

#[test]
fn the_local_stream_limits_are_those_the_peer_is_held_to() {
    let (_, pair) = handshake(Setup::default().pair());
    let (server, client) = (pair.server.conn(), pair.client.conn());
    for dir in [Dir::Bi, Dir::Uni] {
        assert!(server.local_max_streams(dir) > 0, "{dir:?}");
        assert_eq!(
            server.local_max_streams(dir),
            client.peer_max_streams(dir),
            "{dir:?}"
        );
    }
}
