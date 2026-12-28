/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Connection management tests over the pair harness: connection IDs, stateless resets, Version
//! Negotiation, the address policy before confirmation, path validation and key updates.

use std::collections::BTreeSet;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::ops::Range;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_crypto::TAG_LEN;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Frames;
use mvfstr_wire::Header;
use mvfstr_wire::HeaderSpec;
use mvfstr_wire::PacketWriter;
use mvfstr_wire::ResetToken;
use mvfstr_wire::StreamId;
use mvfstr_wire::TransportErrorCode;
use mvfstr_wire::VarInt;
use mvfstr_wire::Version;
use mvfstr_wire::encode_version_negotiation;
use mvfstr_wire::scone_len;
use rustls::pki_types::ServerName;

use super::Connection;
use super::MIN_DATAGRAM;
use super::State;
use super::scone_tests::check_scone_led;
use super::scone_tests::prefix_len;
use super::scone_tests::sending_scone;
use super::tests::Forge;
use super::tests::LIMIT;
use super::tests::client_addr;
use super::tests::deliver;
use super::tests::every_other_packet;
use super::tests::handshake;
use super::tests::open_own_one_rtt;
use super::tests::server_addr;
use super::tests::start;
use crate::AppCode;
use crate::CID_ATTEMPTS;
use crate::CidChain;
use crate::CidLayout;
use crate::ClockEpoch;
use crate::CloseReason;
use crate::CongestionControl;
use crate::ConnCounters;
use crate::ConnEvent;
use crate::ConnKey;
use crate::ConnOptions;
use crate::DatagramSize;
use crate::Ecn;
use crate::Endpoint;
use crate::EndpointConfig;
use crate::EndpointEvent;
use crate::Initiator;
use crate::InlineSealer;
use crate::Inputs;
use crate::KeyUpdatePolicy;
use crate::MemberId;
use crate::PacketDrop;
use crate::PathEvent;
use crate::PathId;
use crate::Random;
use crate::ResetContext;
use crate::ResetScheme;
use crate::Route;
use crate::RxMeta;
use crate::RxTime;
use crate::SealJob;
use crate::Sealer;
use crate::SendOrder;
use crate::SlotId;
use crate::SrcPortBlocklist;
use crate::Stop;
use crate::StreamReady;
use crate::ThrottleBucket;
use crate::Tick;
use crate::TransportConfig;
use crate::TxLimits;
use crate::TxOutcome;
use crate::cc::Bbr3Config;
use crate::cc::Bbr3Rules;
use crate::cc::Cc;
use crate::cc::CcConfig;
use crate::cc::CongestionSignal;
use crate::cid::CidGenerator;
use crate::cid::MvfstCid;
use crate::cid::PeerCids;
use crate::cid::parse_v2;
use crate::pacer::BurstProgram;
use crate::pacer::Bursts;
use crate::pacer::Pacer;
use crate::recovery::Space;
use crate::recovery::test_epoch;
use crate::sources::path::CHALLENGES;
use crate::sources::path::CURRENT;
use crate::testing::Pair;
use crate::testing::PairConfig;
use crate::testing::Peer;
use crate::testing::SentDatagram;
use crate::testing::TestRng;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;
use crate::testing::fixtures::unix_now;

fn transport(active_connection_id_limit: u64) -> Arc<TransportConfig> {
    TransportConfig::builder()
        .active_connection_id_limit(active_connection_id_limit)
        .build()
        .unwrap()
}

/// Returns a pair past the handshake that has had time to exchange its connection IDs.
fn settled(setup: &Setup) -> Pair {
    settled_pair(setup.pair())
}

/// Returns a pair of `config` past the handshake that has had time to exchange its connection IDs.
fn settled_pair(config: PairConfig) -> Pair {
    let (_, mut pair) = handshake(config);
    let quiet = pair.now + Duration::from_millis(500);
    pair.run(quiet);
    pair
}

/// Returns the generator of the pair harness's endpoints.
fn generator() -> CidGenerator {
    CidGenerator::new(&Setup::default().pair().endpoint)
}

fn meta(src: std::net::SocketAddr, now: std::time::Instant) -> RxMeta {
    RxMeta {
        src,
        dst_ip: None,
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    }
}

/// Returns a short-header datagram for `cid`, padded with zeros: enough to route, not to open.
fn short_header(cid: &ConnectionId) -> Vec<u8> {
    let mut out = vec![0x40];
    out.extend_from_slice(cid);
    out.resize(60, 0);
    out
}

fn endpoint_events(conn: &mut Connection) -> Vec<EndpointEvent> {
    std::iter::from_fn(|| conn.poll_endpoint_event()).collect()
}

/// The events `conn` reported, less the `PingReceived` of the PINGs these tests send to make a
/// packet non-probing.
fn events(conn: &mut Connection) -> Vec<ConnEvent> {
    std::iter::from_fn(|| conn.poll_event())
        .filter(|event| *event != ConnEvent::PingReceived)
        .collect()
}

/// Returns whether `conn` reported a stateless reset since its events were last read.
fn was_reset(conn: &mut Connection) -> bool {
    events(conn).iter().any(|event| {
        matches!(
            event,
            ConnEvent::Closed {
                initiator: Initiator::StatelessReset,
                ..
            }
        )
    })
}

fn transport_close(code: TransportErrorCode) -> impl Fn(&ConnEvent) -> bool {
    move |event| {
        matches!(
            event,
            ConnEvent::Closed {
                reason: CloseReason::Transport { code: c, .. },
                initiator: Initiator::Local,
            } if *c == code
        )
    }
}

/// Returns the frames of the 1-RTT packets `conn` sends now.
fn sent_frames(conn: &mut Connection) -> Vec<(ConnectionId, Vec<String>)> {
    let now = conn.now;
    let mut sink = VecSink::new(1500);
    let limits = TxLimits {
        now,
        max_segments: 16,
        max_datagram: 1500,
        max_bytes: u32::MAX,
        epoch: None,
    };
    conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    frames_of(conn, &sink.take())
}

/// Returns the frames of the 1-RTT packets of `sent`, datagrams `conn` sent.
fn frames_of(conn: &Connection, sent: &[SentDatagram]) -> Vec<(ConnectionId, Vec<String>)> {
    let mut out = Vec::new();
    for datagram in sent {
        let Ok(header) = Header::parse(&datagram.data, 8) else {
            continue;
        };
        let dcid = ConnectionId::new(header.dcid()).unwrap();
        for plaintext in open_own_one_rtt(conn, &datagram.data) {
            let frames = Frames::new(&plaintext)
                .map(|frame| format!("{:?}", frame.unwrap()))
                .collect();
            out.push((dcid, frames));
        }
    }
    out
}

#[test]
fn both_sides_issue_connection_ids_up_to_the_peer_limit() {
    let mut pair = settled(&Setup::default().transport(transport(4)));
    let now = pair.now;
    let generator = generator();
    for issued_by_server in [true, false] {
        let (holder, issuer) = if issued_by_server {
            (&pair.client, &mut pair.server)
        } else {
            (&pair.server, &mut pair.client)
        };
        let ids = holder.conn().sources.cids.peer.ids();
        assert_eq!(ids.len(), 4, "{:?}", holder.conn().side());
        assert_eq!(issuer.conn().sources.cids.local.active(), 4);
        for (seq, cid, token) in ids {
            let route = issuer
                .endpoint
                .route(now, &meta(holder.addr, now), &short_header(&cid));
            assert!(
                matches!(route, Route::Existing(key) if key == issuer.key),
                "{seq}: {route:?}"
            );
            // A client does not send the stateless_reset_token parameter, so its handshake ID lacks
            // a token; every other ID has its token.
            if seq > 0 || issued_by_server {
                assert_eq!(token, Some(generator.reset_token(&cid)), "{seq}");
            }
        }
    }
}

/// Returns the token that mvfst's StatelessResetGenerator derives for `cid` from `secret` and
/// `context`.
fn mvfst_token(secret: &[u8; 32], context: &[u8], cid: &[u8]) -> ResetToken {
    let prk = mvfstr_crypto::hkdf_extract_sha256(b"Stateless reset", secret);
    let mut token = [0; ResetToken::LEN];
    mvfstr_crypto::hkdf_expand_sha256(&prk, &[cid, context], &mut token).unwrap();
    ResetToken(token)
}

#[test]
fn the_tokens_a_server_issues_end_its_resets_once_the_connection_is_gone() {
    let compat = ResetScheme::MvfstCompat {
        context: ResetContext::new(b"10.0.0.2").unwrap(),
    };
    for scheme in [ResetScheme::Mvfstr, compat] {
        let mut config = Setup::default().transport(transport(4)).pair();
        config.client_endpoint = Some(config.endpoint.clone());
        config.endpoint = config
            .endpoint
            .to_builder()
            .reset_scheme(scheme)
            .build()
            .unwrap();
        let mut pair = settled_pair(config);
        // The handshake's ID, with the token of the server's transport parameters, and those of
        // its NEW_CONNECTION_ID frames.
        let ids = pair.client.conn().sources.cids.peer.ids();
        assert_eq!(ids.len(), 4, "{scheme:?}");
        let now = pair.now;
        let from = meta(pair.client.addr, now);
        let server = &mut pair.server;
        server.conn = None;
        server
            .endpoint
            .handle_event(server.key, EndpointEvent::Drained);
        for (seq, cid, token) in ids {
            let token = token.expect("the server gives each of its IDs a token");
            let route = server.endpoint.route(now, &from, &short_header(&cid));
            let Route::Stateless(reset) = route else {
                panic!("{scheme:?} {seq}: {route:?}");
            };
            let datagram = reset.datagram();
            assert_eq!(
                &datagram[datagram.len() - ResetToken::LEN..],
                &token.0,
                "{scheme:?} {seq}"
            );
            if let ResetScheme::MvfstCompat { context } = scheme {
                assert_eq!(
                    token,
                    mvfst_token(&[7; 32], context.as_bytes(), &cid),
                    "{seq}"
                );
            }
        }
    }
}

#[test]
fn each_side_derives_the_reset_token_of_its_handshake_id_once() {
    let derived = || crate::cid::RESET_TOKENS.with(std::cell::Cell::get);
    let before = derived();
    let (epoch, mut pair) = start(Setup::default().pair());
    assert_eq!(
        derived() - before,
        1,
        "a client derives the token once, for its own IDs"
    );
    let before = derived();
    assert!(pair.run_until(epoch + LIMIT, |pair| pair.server.conn.is_some()));
    assert_eq!(
        derived() - before,
        1,
        "a server derives the token once, for its transport parameters and its own IDs"
    );

    let mut config = Setup::default().pair();
    config.client_endpoint = Some(config.endpoint.clone());
    config.endpoint = EndpointConfig::builder([7; 32])
        .local_cid_len(0)
        .build()
        .unwrap();
    let (epoch, mut pair) = start(config);
    let before = derived();
    assert!(pair.run_until(epoch + LIMIT, |pair| pair.server.conn.is_some()));
    assert!(
        derived() - before <= 1,
        "a server with zero-length IDs derives the token at most once"
    );
    assert!(pair.handshake(epoch + LIMIT));
    let params = pair.client.conn().handshake.peer_params.as_ref().unwrap();
    assert_eq!(
        params.decoded.stateless_reset_token, None,
        "with zero-length IDs every connection would share one token, so the server leaves it out"
    );
}

#[test]
fn both_ends_report_the_client_and_server_ids_and_the_clients_first_destination() {
    let pair = settled(&Setup::default());
    let (client, server) = (pair.client.conn(), pair.server.conn());
    let ids = server.conn_ids();
    assert_eq!(ids.client, Some(client.local_cid));
    assert_eq!(ids.server, Some(server.local_cid));
    assert_eq!(ids.client_chosen_dest, Some(client.original_dcid));
    assert_ne!(
        ids.server, ids.client_chosen_dest,
        "the server chose its own ID"
    );
    assert_eq!(client.conn_ids(), ids, "the client reports the same IDs");
}

#[test]
fn the_reported_ids_follow_each_peer_moving_to_another_of_its_ids() {
    let mut pair = settled(&Setup::default());
    let (first_client, first_server) = (pair.client.conn().local_cid, pair.server.conn().local_cid);
    let client = pair.client.conn_mut();
    assert!(client.sources.cids.peer.move_current(false));
    let next_server = client.remote_cid();
    assert_ne!(next_server, first_server);
    client.sources.ping.queue();
    let now = pair.now;
    pair.run(now + Duration::from_millis(100));
    let ids = pair.server.conn().conn_ids();
    assert_eq!(ids.server, Some(next_server), "the ID the client sends to");
    assert_eq!(ids.client, Some(first_client), "the ID the server sends to");
    assert_eq!(
        pair.client.conn().conn_ids(),
        ids,
        "the client reports the same IDs"
    );

    let server = pair.server.conn_mut();
    assert!(server.sources.cids.peer.move_current(false));
    let next_client = server.remote_cid();
    assert_ne!(next_client, first_client);
    server.sources.ping.queue();
    let now = pair.now;
    pair.run(now + Duration::from_millis(100));
    let ids = pair.client.conn().conn_ids();
    assert_eq!(ids.client, Some(next_client), "the ID the server sends to");
    assert_eq!(ids.server, Some(next_server), "the ID the client sends to");
    assert_eq!(
        pair.server.conn().conn_ids(),
        ids,
        "the server reports the same IDs"
    );
}

#[test]
fn after_a_move_under_a_new_connection_id_the_server_reports_the_clients_id_on_the_new_path() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let new_dcid = spare_server_id(&pair);
    let first_client = pair.server.conn().conn_ids().client;
    let moved = client_packet(
        &pair,
        10,
        Some(new_dcid),
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    let in_use = server.remote_cid();
    assert_ne!(
        Some(in_use),
        first_client,
        "the new path has its own peer ID"
    );
    let ids = server.conn_ids();
    // As mvfst's server, which takes the new path's peer ID as the client's when it moves there.
    assert_eq!(ids.client, Some(in_use), "the ID the server sends to");
    assert_eq!(ids.server, Some(new_dcid), "the ID the client sends to");
}

#[test]
fn a_client_with_zero_length_ids_is_reported_with_an_empty_id() {
    let pair = settled_with_zero_length_client_ids();
    assert_eq!(
        pair.server.conn().conn_ids().client,
        Some(ConnectionId::EMPTY),
        "an ID of no bytes, not a missing one"
    );
}

#[test]
fn a_retired_connection_id_is_replaced_and_no_longer_routed() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let ids = pair.client.conn().sources.cids.peer.ids();
    assert_eq!(ids.len(), 2);
    let (_, retired, _) = ids[1];
    let frames = [Frame::RetireConnectionId {
        seq: VarInt::from_u32(1),
    }];
    let datagram =
        Forge::of(pair.client.conn(), Space::Data, 1000, &frames).seal(pair.client.conn());
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), datagram);
    let events = endpoint_events(server);
    assert!(
        events.contains(&EndpointEvent::RetiredLocalCid { cid: retired }),
        "{events:?}"
    );
    let replacement = events.iter().find_map(|event| match event {
        EndpointEvent::NewLocalCid { cid, .. } => Some(*cid),
        _ => None,
    });
    assert!(replacement.is_some(), "{events:?}");
    assert_eq!(server.sources.cids.local.active(), 2);
    for event in events {
        pair.server.endpoint.handle_event(pair.server.key, event);
    }
    let mut route = |cid| {
        pair.server
            .endpoint
            .route(now, &meta(client_addr(), now), &short_header(&cid))
    };
    assert!(!matches!(route(retired), Route::Existing(_)));
    assert!(matches!(route(replacement.unwrap()), Route::Existing(_)));
}

#[test]
fn two_connection_ids_retired_in_one_packet_are_both_replaced_and_no_longer_routed() {
    let mut pair = settled(&Setup::default().transport(transport(4)));
    let now = pair.now;
    let ids = pair.client.conn().sources.cids.peer.ids();
    assert_eq!(ids.len(), 4);
    let retired = [ids[1].1, ids[2].1];
    let frames = [
        Frame::RetireConnectionId {
            seq: VarInt::from_u32(1),
        },
        Frame::RetireConnectionId {
            seq: VarInt::from_u32(2),
        },
    ];
    let datagram =
        Forge::of(pair.client.conn(), Space::Data, 1000, &frames).seal(pair.client.conn());
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), datagram);
    let events = endpoint_events(server);
    for cid in retired {
        assert!(
            events.contains(&EndpointEvent::RetiredLocalCid { cid }),
            "{events:?}"
        );
    }
    let replacements: Vec<ConnectionId> = events
        .iter()
        .filter_map(|event| match event {
            EndpointEvent::NewLocalCid { cid, .. } => Some(*cid),
            _ => None,
        })
        .collect();
    assert_eq!(replacements.len(), 2, "{events:?}");
    assert_eq!(server.sources.cids.local.active(), 4);
    for event in events {
        pair.server.endpoint.handle_event(pair.server.key, event);
    }
    let mut route = |cid| {
        pair.server
            .endpoint
            .route(now, &meta(client_addr(), now), &short_header(&cid))
    };
    for cid in retired {
        assert!(!matches!(route(cid), Route::Existing(_)), "{cid:?}");
    }
    for cid in replacements {
        assert!(matches!(route(cid), Route::Existing(_)), "{cid:?}");
    }
}

#[test]
fn after_a_host_id_change_a_connection_issues_ids_of_the_new_host_and_its_old_ids_still_route() {
    let host_of = |cid: &ConnectionId| match parse_v2(cid) {
        Some(MvfstCid::V2(fields)) => fields.host_id,
        other => panic!("{cid}: {other:?}"),
    };
    let mut config = Setup::default().pair();
    config.client_endpoint = Some(Arc::clone(&config.endpoint));
    config.endpoint = EndpointConfig::builder([7; 32])
        .cid_layout(CidLayout::MvfstV2 {
            host_id: 0x0a_0a0a,
            prev_host_id: 0,
            process: false,
        })
        .build()
        .unwrap();
    let mut pair = settled_pair(config);
    let now = pair.now;
    let ids = pair.client.conn().sources.cids.peer.ids();
    assert_eq!(ids.len(), 2);
    pair.server.conn_mut().set_host_id(0x0b_0b0b);
    retire_server_ids(&mut pair, 1000, [1]);
    let events = endpoint_events(pair.server.conn_mut());
    let replacement = events.iter().find_map(|event| match event {
        EndpointEvent::NewLocalCid { cid, .. } => Some(*cid),
        _ => None,
    });
    let replacement = replacement.unwrap_or_else(|| panic!("{events:?}"));
    assert_eq!(host_of(&replacement), 0x0b_0b0b, "{replacement}");
    for event in events {
        pair.server.endpoint.handle_event(pair.server.key, event);
    }
    let mut route = |cid| {
        pair.server
            .endpoint
            .route(now, &meta(client_addr(), now), &short_header(&cid))
    };
    let (_, kept, _) = ids[0];
    assert_eq!(host_of(&kept), 0x0a_0a0a, "{kept}");
    for cid in [kept, replacement] {
        assert!(matches!(route(cid), Route::Existing(_)), "{cid}");
    }
}

/// A key no connection of a pair has.
const OTHER: ConnKey = ConnKey {
    index: 77,
    generation: 1,
};

/// Returns the next `n` connection IDs `conn` would draw.
fn next_draws(conn: &Connection, n: usize) -> Vec<ConnectionId> {
    let mut rng = conn.rng.clone();
    (0..n).map(|_| conn.cid_gen.generate(&mut rng)).collect()
}

/// Routes `cid` to [`OTHER`] on `peer`'s endpoint, as another connection's ID.
fn route_elsewhere(peer: &mut Peer, cid: ConnectionId) {
    let event = EndpointEvent::NewLocalCid {
        seq: 1,
        cid,
        reset_token: ResetToken([7; 16]),
        draws: 1,
    };
    assert_eq!(peer.endpoint.handle_event(OTHER, event), None);
}

/// Applies the endpoint events of `peer`'s connection as the driver does, replacing each new ID
/// the endpoint refuses before the next event; returns the events.
fn vet(peer: &mut Peer) -> Vec<EndpointEvent> {
    let mut events = Vec::new();
    while let Some(event) = peer.conn_mut().poll_endpoint_event() {
        events.push(event);
        if let Some(taken) = peer.endpoint.handle_event(peer.key, event) {
            peer.conn_mut().replace_pending_cid(taken.seq).unwrap();
        }
    }
    events
}

/// Returns the key `peer`'s endpoint routes a short header for `cid` to, if any.
fn routed_to(peer: &mut Peer, now: Instant, cid: ConnectionId) -> Option<ConnKey> {
    match peer
        .endpoint
        .route(now, &meta(client_addr(), now), &short_header(&cid))
    {
        Route::Existing(key) => Some(key),
        _ => None,
    }
}

/// Has the server's connection receive, in a packet numbered `pn`, the client's retirement of the
/// server's IDs with sequence numbers `seqs`.
fn retire_server_ids(pair: &mut Pair, pn: u64, seqs: impl IntoIterator<Item = u64>) {
    let frames: Vec<Frame<'static>> = seqs
        .into_iter()
        .map(|seq| Frame::RetireConnectionId {
            seq: VarInt::from_u64(seq).unwrap(),
        })
        .collect();
    let datagram = Forge::of(pair.client.conn(), Space::Data, pn, &frames).seal(pair.client.conn());
    let now = pair.now;
    deliver(pair.server.conn_mut(), now, client_addr(), datagram);
}

#[test]
fn a_new_id_another_connection_routes_is_replaced_under_the_same_sequence_number() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let taken = next_draws(pair.server.conn(), 1)[0];
    route_elsewhere(&mut pair.server, taken);
    retire_server_ids(&mut pair, 1000, [1]);
    let events = vet(&mut pair.server);
    let ids = pair.server.conn().sources.cids.local.ids();
    let (seq, cid, token) = *ids.last().unwrap();
    assert_eq!(seq, 2, "{ids:?}");
    assert_ne!(cid, taken, "{events:?}");
    assert_eq!(token, generator().reset_token(&cid));
    assert!(
        events.contains(&EndpointEvent::NewLocalCid {
            seq: 2,
            cid,
            reset_token: token,
            draws: 2,
        }),
        "{events:?}"
    );
    let server_key = pair.server.key;
    assert_eq!(routed_to(&mut pair.server, now, cid), Some(server_key));
    assert_eq!(routed_to(&mut pair.server, now, taken), Some(OTHER));
    let sent = sent_frames(pair.server.conn_mut());
    let issued: Vec<&String> = sent
        .iter()
        .flat_map(|(_, frames)| frames)
        .filter(|frame| frame.starts_with("NewConnectionId"))
        .collect();
    assert_eq!(issued.len(), 1, "{sent:?}");
    assert!(issued[0].contains(&format!("{cid:?}")), "{issued:?}");
}

/// A random source whose 32-byte draws, the seeds [`Endpoint::accept`] gives connections, are all
/// the same, so that the connections an endpoint accepts with it draw the same connection IDs.
struct SameSeeds(TestRng);

impl Random for SameSeeds {
    fn fill(&mut self, dest: &mut [u8]) {
        if dest.len() == 32 {
            dest.fill(0x5a);
        } else {
            self.0.fill(dest);
        }
    }
}

/// Clients of one server endpoint exchanging datagrams without delay, whose server connections
/// all draw the same connection IDs. The server's endpoint events are applied as the driver
/// applies them, after each datagram, and its routes are checked after each event.
struct Crowd {
    now: Instant,
    config: PairConfig,
    server: Endpoint,
    rng: SameSeeds,
    /// Each client's connection and its server connection, both under the key of its index.
    members: Vec<(Connection, Option<Connection>)>,
    /// The server connections' endpoint events, in the order applied.
    applied: Vec<EndpointEvent>,
    /// The new IDs the server's endpoint refused.
    refused: usize,
}

fn crowd_key(index: usize) -> ConnKey {
    ConnKey {
        index: u32::try_from(index).unwrap(),
        generation: 1,
    }
}

fn crowd_addr(index: usize) -> SocketAddr {
    SocketAddr::from(([10, 0, 1, u8::try_from(index + 1).unwrap()], 50_000))
}

/// Returns the datagrams `conn` sends now.
fn datagrams_sent(conn: &mut Connection, now: Instant) -> Vec<Vec<u8>> {
    let mut sink = VecSink::new(1500);
    let limits = TxLimits {
        now,
        max_segments: 16,
        max_datagram: 1500,
        max_bytes: u32::MAX,
        epoch: None,
    };
    conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    sink.take().into_iter().map(|sent| sent.data).collect()
}

impl Crowd {
    fn new(setup: &Setup, clients: usize) -> Self {
        let config = setup.pair();
        let now = test_epoch();
        let server = Endpoint::new(config.endpoint.clone(), Some(config.server.clone()));
        let mut client_endpoint = Endpoint::new(config.endpoint.clone(), None);
        let mut rng = TestRng::new(9);
        let members = (0..clients)
            .map(|index| {
                let mut cx = Inputs {
                    now,
                    unix_now: unix_now(),
                    rng: &mut rng,
                };
                let client = client_endpoint
                    .connect(
                        &mut cx,
                        crowd_key(index),
                        server_addr(),
                        ServerName::try_from("localhost").unwrap(),
                        &config.client,
                        ConnOptions::default(),
                    )
                    .unwrap();
                (client, None)
            })
            .collect();
        Self {
            now,
            config,
            server,
            rng: SameSeeds(TestRng::new(10)),
            members,
            applied: Vec::new(),
            refused: 0,
        }
    }

    /// Routes `cid` to [`OTHER`] on the server's endpoint, as a connection outside the crowd.
    fn route_elsewhere(&mut self, cid: ConnectionId) {
        let event = EndpointEvent::NewLocalCid {
            seq: 1,
            cid,
            reset_token: ResetToken([7; 16]),
            draws: 1,
        };
        assert_eq!(self.server.handle_event(OTHER, event), None);
    }

    /// Exchanges datagrams until none is sent.
    fn run(&mut self) {
        for _ in 0..100 {
            if !self.round() {
                return;
            }
        }
        panic!("the crowd keeps sending");
    }

    /// Has each client send, then its server connection; returns whether any datagram was sent.
    fn round(&mut self) -> bool {
        let now = self.now;
        let mut sent = false;
        for index in 0..self.members.len() {
            for data in datagrams_sent(&mut self.members[index].0, now) {
                sent = true;
                self.to_server(index, data);
            }
            let (client, server) = &mut self.members[index];
            if let Some(server) = server {
                for data in datagrams_sent(server, now) {
                    sent = true;
                    deliver(client, now, server_addr(), data);
                }
            }
        }
        sent
    }

    fn to_server(&mut self, index: usize, data: Vec<u8>) {
        let (now, src, key) = (self.now, crowd_addr(index), crowd_key(index));
        match self.server.route(now, &meta(src, now), &data) {
            Route::Accept(incoming) => {
                let mut cx = Inputs {
                    now,
                    unix_now: unix_now(),
                    rng: &mut self.rng,
                };
                let conn = self
                    .server
                    .accept(
                        &mut cx,
                        key,
                        incoming,
                        &self.config.server,
                        ConnOptions::default(),
                    )
                    .unwrap();
                self.members[index].1 = Some(conn);
            }
            Route::Existing(routed) => {
                assert_eq!(routed, key);
                deliver(self.server_conn(index), now, src, data);
            }
            route => panic!("{route:?}"),
        }
        self.vet(index);
    }

    fn server_conn(&mut self, index: usize) -> &mut Connection {
        self.members[index].1.as_mut().expect("accepted")
    }

    /// Applies the server connection's endpoint events as the driver does, checking the routes
    /// after each; once they are applied, checks that no ID is issued by two connections.
    fn vet(&mut self, index: usize) {
        let key = crowd_key(index);
        while let Some(event) = self.server_conn(index).poll_endpoint_event() {
            self.applied.push(event);
            if let Some(taken) = self.server.handle_event(key, event) {
                self.refused += 1;
                self.server_conn(index)
                    .replace_pending_cid(taken.seq)
                    .unwrap();
            }
            self.check_routes();
        }
        self.check_issued_once();
    }

    /// Checks that each route names a connection that holds the ID: one it issued, or the
    /// Destination Connection ID of its client's first Initial.
    fn check_routes(&self) {
        for (cid, key) in self.server.route_table() {
            assert!(self.server.routed_by(key).contains(&cid), "{cid:?}");
            let Some((_, Some(conn))) = self.members.get(key.index as usize) else {
                assert_eq!(
                    key, OTHER,
                    "{cid:?} routes to {key:?}, which is no connection"
                );
                continue;
            };
            let held = conn
                .sources
                .cids
                .local
                .ids()
                .iter()
                .any(|(_, id, _)| *id == cid)
                || conn.conn_ids().client_chosen_dest == Some(cid);
            assert!(held, "{cid:?} routes to {key:?}, which does not hold it");
        }
    }

    fn check_issued_once(&self) {
        let mut seen = HashSet::new();
        for conn in self
            .members
            .iter()
            .filter_map(|(_, server)| server.as_ref())
        {
            for (_, cid, _) in conn.sources.cids.local.ids() {
                assert!(seen.insert(cid), "{cid:?} is issued by two connections");
            }
        }
    }
}

#[test]
fn no_route_names_a_connection_that_does_not_hold_its_id() {
    let mut crowd = Crowd::new(&Setup::default().transport(transport(4)), 5);
    crowd.run();
    assert!(crowd.refused > 0, "no collision was forced");
    for (client, server) in &crowd.members {
        let issued: Vec<(u64, ConnectionId)> = server
            .as_ref()
            .unwrap()
            .sources
            .cids
            .local
            .ids()
            .into_iter()
            .map(|(seq, cid, _)| (seq, cid))
            .collect();
        let held: Vec<(u64, ConnectionId)> = client
            .sources
            .cids
            .peer
            .ids()
            .into_iter()
            .map(|(seq, cid, _)| (seq, cid))
            .collect();
        assert_eq!(issued.len(), 4);
        assert_eq!(held, issued);
    }
}

/// Returns the sequence numbers of the IDs `conn` issued and the peer has not retired.
fn issued_seqs(conn: &Connection) -> Vec<u64> {
    let ids = conn.sources.cids.local.ids();
    ids.into_iter().map(|(seq, ..)| seq).collect()
}

#[test]
fn a_sequence_number_out_of_draws_is_withdrawn_with_those_after_it() {
    let mut crowd = Crowd::new(&Setup::default().transport(transport(8)), 1);
    // The server accepts and answers; its handshake completes, issuing 1-4, in the next round.
    assert!(crowd.round());
    let server = crowd.members[0].1.as_ref().unwrap();
    assert_eq!(issued_seqs(server), [0]);
    let draws = next_draws(server, 4 + CID_ATTEMPTS);
    // Sequence number 2's ID and each of its redraws are taken; 1, 3 and 4 are not.
    crowd.route_elsewhere(draws[1]);
    for cid in &draws[4..4 + CID_ATTEMPTS - 1] {
        crowd.route_elsewhere(*cid);
    }
    crowd.run();
    let (client, server) = &crowd.members[0];
    let server = server.as_ref().unwrap();
    assert_eq!(issued_seqs(server), [0, 1]);
    assert_eq!(
        server.sources.cids.local.seqs(),
        (2, 1),
        "next and largest sent"
    );
    assert_eq!(crowd.refused, CID_ATTEMPTS);
    let routed_later = crowd.applied.iter().any(|event| {
        matches!(event, EndpointEvent::NewLocalCid { seq, cid, .. }
            if *seq > 2 || (*seq == 2 && !draws.contains(cid)))
    });
    assert!(!routed_later, "{:?}", crowd.applied);
    let held: Vec<u64> = client
        .sources
        .cids
        .peer
        .ids()
        .into_iter()
        .map(|(seq, ..)| seq)
        .collect();
    assert_eq!(held, [0, 1], "no NEW_CONNECTION_ID for 2-4 went out");
    assert_eq!(crowd.server.take_counters().cid_exhausted, 1);
    crowd.server_conn(0).issue_cids();
    crowd.vet(0);
    let server = crowd.members[0].1.as_ref().unwrap();
    assert_eq!(issued_seqs(server), [0, 1, 2, 3, 4]);
    assert_eq!(crowd.server.take_counters().cid_exhausted, 0);
}

/// Has the server's connection receive, at `at` in a packet numbered `pn`, the client's
/// retirement of its ID `seq`, apply its endpoint events and send.
fn retire_and_send(pair: &mut Pair, at: Instant, pn: u64, seq: u64) {
    pair.now = at;
    retire_server_ids(pair, pn, [seq]);
    vet(&mut pair.server);
    sent_frames(pair.server.conn_mut());
}

#[test]
fn the_sixty_fourth_retirement_ends_issuing_for_the_connection() {
    let mut pair = settled(&Setup::default().transport(transport(8)));
    let start = pair.now;
    pair.server.endpoint.take_counters();
    // Each retirement of 1-63 issues one ID in its place, 5-67.
    for seq in 1..64 {
        retire_and_send(
            &mut pair,
            start + Duration::from_millis(seq),
            1000 + seq,
            seq,
        );
        assert_eq!(
            pair.server.conn().sources.cids.local.seqs(),
            (seq + 5, seq + 4)
        );
    }
    assert_eq!(issued_seqs(pair.server.conn()), [0, 64, 65, 66, 67]);
    assert_eq!(pair.server.endpoint.take_counters().cid_exhausted, 0);
    retire_and_send(&mut pair, start + Duration::from_millis(64), 1064, 64);
    assert_eq!(pair.server.endpoint.take_counters().cid_exhausted, 1);
    let server = pair.server.conn();
    assert_eq!(issued_seqs(server), [0, 65, 66, 67], "none issued");
    let (len, capacity, buffer) = server.sources.cids.local.retired_list();
    assert_eq!((len, capacity), (64, 64));
    // The peer retires every ID it holds but the one its packets use.
    let held = server.sources.cids.local.ids();
    for (seq, cid, _) in held.into_iter().skip(1) {
        let at = start + Duration::from_millis(seq);
        retire_and_send(&mut pair, at, 1000 + seq, seq);
        assert_eq!(routed_to(&mut pair.server, at, cid), None, "{seq}");
    }
    let server = pair.server.conn_mut();
    assert_eq!(issued_seqs(server), [0]);
    assert_eq!(
        server.sources.cids.local.retired_list(),
        (64, 64, buffer),
        "the list neither grows nor moves"
    );
    assert_eq!(pair.server.endpoint.take_counters().cid_exhausted, 0);
    // The connection still delivers on its last ID.
    let at = start + Duration::from_millis(80);
    let frames = [Frame::Ping];
    let datagram =
        Forge::of(pair.client.conn(), Space::Data, 1100, &frames).seal(pair.client.conn());
    let server = pair.server.conn_mut();
    assert_eq!(deliver(server, at, client_addr(), datagram).packets, 1);
    assert!(!sent_frames(server).is_empty());
    assert!(
        !events(server)
            .iter()
            .any(|event| matches!(event, ConnEvent::Closed { .. })),
        "the connection stays open"
    );
}

#[test]
fn a_redraw_due_when_the_sixty_fourth_retirement_arrives_is_withdrawn() {
    let mut pair = settled(&Setup::default().transport(transport(8)));
    let start = pair.now;
    for seq in 1..63 {
        retire_and_send(
            &mut pair,
            start + Duration::from_millis(seq),
            1000 + seq,
            seq,
        );
    }
    assert_eq!(issued_seqs(pair.server.conn()), [0, 63, 64, 65, 66]);
    pair.server.endpoint.take_counters();
    let taken = next_draws(pair.server.conn(), 1)[0];
    route_elsewhere(&mut pair.server, taken);
    // In one packet, the 63rd retirement issues 67, whose first draw is taken, and the 64th
    // follows it.
    pair.now = start + Duration::from_millis(63);
    retire_server_ids(&mut pair, 1063, [63, 64]);
    let events = vet(&mut pair.server);
    let server = pair.server.conn_mut();
    assert_eq!(issued_seqs(server), [0, 65, 66], "{events:?}");
    assert_eq!(server.sources.cids.local.seqs().0, 67);
    let sent = sent_frames(server);
    assert!(
        sent.iter()
            .flat_map(|(_, frames)| frames)
            .all(|frame| !frame.starts_with("NewConnectionId")),
        "{sent:?}"
    );
    assert_eq!(pair.server.endpoint.take_counters().cid_exhausted, 1);
    let now = pair.now;
    assert_eq!(routed_to(&mut pair.server, now, taken), Some(OTHER));
}

#[test]
fn a_sequence_number_out_of_draws_at_its_issue_is_counted_and_issued_later() {
    let mut pair = settled(&Setup::default().transport(transport(8)));
    let start = pair.now;
    let rewound = pair.server.conn().rng.clone();
    let draws = next_draws(pair.server.conn(), CID_ATTEMPTS);
    // Retiring 1-16 issues 5-20 from the next 16 draws, and 5-16 are retired with them.
    for seq in 1..=16 {
        retire_and_send(
            &mut pair,
            start + Duration::from_millis(seq),
            1000 + seq,
            seq,
        );
    }
    let ids = pair.server.conn().sources.cids.local.ids();
    let held: Vec<ConnectionId> = ids.into_iter().map(|(_, cid, _)| cid).collect();
    assert_eq!(held[1..], draws[12..], "17-20 hold the last 4 draws");
    pair.server.endpoint.take_counters();
    // Drawn again, each of the 16 is an ID issued or retired.
    pair.server.conn_mut().rng = rewound;
    retire_and_send(&mut pair, start + Duration::from_millis(17), 1017, 17);
    let server = pair.server.conn();
    assert_eq!(issued_seqs(server), [0, 18, 19, 20]);
    assert_eq!(server.sources.cids.local.seqs().0, 21, "no number is spent");
    assert_eq!(pair.server.endpoint.take_counters().cid_exhausted, 1);
    // The next retirement draws past them.
    retire_and_send(&mut pair, start + Duration::from_millis(18), 1018, 18);
    assert_eq!(issued_seqs(pair.server.conn()), [0, 19, 20, 21, 22]);
    assert_eq!(pair.server.endpoint.take_counters().cid_exhausted, 0);
}

#[test]
fn each_routed_id_counts_its_draws() {
    let mut crowd = Crowd::new(&Setup::default().transport(transport(8)), 1);
    assert!(crowd.round());
    let mut handshake = [0; CID_ATTEMPTS];
    handshake[0] = 1;
    assert_eq!(crowd.server.take_counters().cid_draws, handshake);
    let draws = next_draws(crowd.members[0].1.as_ref().unwrap(), 6);
    // Sequence number 2's ID and its first redraw are taken, so it draws 3 IDs.
    crowd.route_elsewhere(draws[1]);
    crowd.route_elsewhere(draws[4]);
    crowd.server.take_counters();
    crowd.run();
    let counters = crowd.server.take_counters();
    // With the handshake's, 4 IDs took one draw.
    let mut issued = [0; CID_ATTEMPTS];
    issued[0] = 3;
    issued[2] = 1;
    assert_eq!(counters.cid_draws, issued);
    assert_eq!(counters.cid_collisions, 2);
}

/// A chain that routes one connection ID.
struct Claims(ConnectionId);

impl CidChain for Claims {
    fn routes(&self, cid: &ConnectionId) -> Option<MemberId> {
        (*cid == self.0).then_some(MemberId::new(7))
    }
}

#[test]
fn a_new_id_the_chain_routes_is_replaced() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let claimed = next_draws(pair.server.conn(), 1)[0];
    pair.server
        .endpoint
        .set_cid_chain(Some(Box::new(Claims(claimed))));
    pair.server.endpoint.take_counters();
    retire_server_ids(&mut pair, 1000, [1]);
    let events = vet(&mut pair.server);
    let (seq, cid, _) = *pair.server.conn().sources.cids.local.ids().last().unwrap();
    assert_eq!(seq, 2);
    assert_ne!(cid, claimed, "{events:?}");
    let server_key = pair.server.key;
    assert_eq!(routed_to(&mut pair.server, now, cid), Some(server_key));
    assert_eq!(routed_to(&mut pair.server, now, claimed), None);
    assert_eq!(pair.server.endpoint.take_counters().cid_collisions, 1);
}

#[test]
fn retiring_the_id_a_packet_was_sent_to_closes_the_connection() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let frames = [Frame::RetireConnectionId { seq: VarInt::ZERO }];
    let datagram =
        Forge::of(pair.client.conn(), Space::Data, 1000, &frames).seal(pair.client.conn());
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), datagram);
    let events = events(server);
    assert!(
        events
            .iter()
            .any(transport_close(TransportErrorCode::PROTOCOL_VIOLATION)),
        "{events:?}"
    );
}

#[test]
fn retire_prior_to_moves_the_client_to_a_new_server_id() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let new = ConnectionId::new(&[42; 8]).unwrap();
    let token = ResetToken([42; 16]);
    let frames = [Frame::NewConnectionId {
        seq: VarInt::from_u32(2),
        retire_prior_to: VarInt::from_u32(2),
        cid: new,
        reset_token: token,
    }];
    let datagram =
        Forge::of(pair.server.conn(), Space::Data, 1000, &frames).seal(pair.server.conn());
    let client = pair.client.conn_mut();
    deliver(client, now, server_addr(), datagram);
    assert_eq!(client.remote_cid(), new);
    let sent = sent_frames(client);
    let events = endpoint_events(client);
    assert!(
        events.contains(&EndpointEvent::PeerResetTokens {
            current: Some((server_addr(), token)),
            alternate: None,
        }),
        "{events:?}"
    );
    let retired: Vec<_> = sent
        .iter()
        .flat_map(|(dcid, frames)| {
            assert_eq!(*dcid, new);
            frames
                .iter()
                .filter(|frame| frame.starts_with("RetireConnectionId"))
        })
        .collect();
    assert_eq!(retired.len(), 2, "{sent:?}");
}

#[test]
fn endpoint_events_after_the_handshake_leave_no_heap_once_drained() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let mut held = Vec::new();
    // The client retires one of the server's IDs, so the server reports the retired ID and the
    // one that replaces it.
    let frames = [Frame::RetireConnectionId {
        seq: VarInt::from_u32(1),
    }];
    let datagram =
        Forge::of(pair.client.conn(), Space::Data, 1000, &frames).seal(pair.client.conn());
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), datagram);
    let events = endpoint_events(server);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, EndpointEvent::RetiredLocalCid { .. }))
            && events
                .iter()
                .any(|event| matches!(event, EndpointEvent::NewLocalCid { .. })),
        "{events:?}"
    );
    held.push((
        "server after a retirement",
        server.endpoint_events.capacity(),
    ));
    // The server moves the client to a new ID. Once a packet went out with it, the poll itself
    // queues the client's new reset token.
    let token = ResetToken([42; 16]);
    let frames = [Frame::NewConnectionId {
        seq: VarInt::from_u32(2),
        retire_prior_to: VarInt::from_u32(2),
        cid: ConnectionId::new(&[42; 8]).unwrap(),
        reset_token: token,
    }];
    let datagram =
        Forge::of(pair.server.conn(), Space::Data, 1000, &frames).seal(pair.server.conn());
    let client = pair.client.conn_mut();
    deliver(client, now, server_addr(), datagram);
    assert!(
        !sent_frames(client).is_empty(),
        "the client sends with the new ID"
    );
    let events = endpoint_events(client);
    assert_eq!(
        events,
        [EndpointEvent::PeerResetTokens {
            current: Some((server_addr(), token)),
            alternate: None,
        }]
    );
    held.push((
        "client after a new reset token",
        client.endpoint_events.capacity(),
    ));
    let none: Vec<_> = held.iter().map(|&(case, _)| (case, 0)).collect();
    assert_eq!(
        held, none,
        "the capacity of the drained endpoint event queues"
    );
}

#[test]
fn a_reset_token_counts_only_once_a_packet_went_out_with_its_id() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let token = ResetToken([42; 16]);
    let frames = [Frame::NewConnectionId {
        seq: VarInt::from_u32(2),
        retire_prior_to: VarInt::from_u32(2),
        cid: ConnectionId::new(&[42; 8]).unwrap(),
        reset_token: token,
    }];
    let datagram =
        Forge::of(pair.server.conn(), Space::Data, 1000, &frames).seal(pair.server.conn());
    let client = pair.client.conn_mut();
    deliver(client, now, server_addr(), datagram);
    let mut reset = vec![0x5f; 30];
    reset.extend_from_slice(&token.0);
    let learned = |events: &[EndpointEvent]| {
        events.contains(&EndpointEvent::PeerResetTokens {
            current: Some((server_addr(), token)),
            alternate: None,
        })
    };
    let events = endpoint_events(client);
    assert!(!learned(&events), "{events:?}");
    deliver(client, now, server_addr(), reset.clone());
    assert!(
        !was_reset(client),
        "not before a packet went out with its ID, as RFC 9000 requires"
    );
    client.ping();
    assert!(!transmit(client, now).is_empty());
    let events = endpoint_events(client);
    assert!(learned(&events), "{events:?}");
    deliver(client, now, server_addr(), reset);
    assert!(was_reset(client));
}

#[test]
fn a_new_connection_id_that_fails_after_moving_the_id_in_use_closes_on_the_new_id() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    // Each frame retires every earlier ID and the client's retirements stay unacknowledged, so the
    // fourth goes past twice the active_connection_id_limit of 2.
    let frames: Vec<_> = (2..=5u8)
        .map(|seq| Frame::NewConnectionId {
            seq: VarInt::from_u32(seq.into()),
            retire_prior_to: VarInt::from_u32(seq.into()),
            cid: ConnectionId::new(&[seq; 8]).unwrap(),
            reset_token: ResetToken([seq; 16]),
        })
        .collect();
    let datagram =
        Forge::of(pair.server.conn(), Space::Data, 1000, &frames).seal(pair.server.conn());
    let client = pair.client.conn_mut();
    deliver(client, now, server_addr(), datagram);
    let events = events(client);
    assert!(
        events
            .iter()
            .any(transport_close(TransportErrorCode::PROTOCOL_VIOLATION)),
        "{events:?}"
    );
    let sent = sent_frames(client);
    assert!(!sent.is_empty(), "the CLOSE");
    for (dcid, frames) in sent {
        assert_eq!(dcid, ConnectionId::new(&[5; 8]).unwrap(), "{frames:?}");
    }
}

#[test]
fn a_server_that_lost_its_state_resets_the_client() {
    let mut pair = settled(&Setup::default());
    // The server restarts with the same reset key but without its connections.
    let config = Setup::default().pair();
    pair.server.endpoint = Endpoint::new(config.endpoint, Some(config.server));
    pair.server.conn = None;
    pair.client.conn_mut().ping();
    let reset = ConnEvent::Closed {
        reason: CloseReason::Silent,
        initiator: Initiator::StatelessReset,
    };
    let limit = pair.now + LIMIT;
    assert!(
        pair.run_until(limit, |pair| pair.client.has_event(&reset)),
        "{:?}",
        pair.client.events
    );
    let sent = pair.client.sent.len();
    let limit = pair.now + LIMIT;
    pair.run(limit);
    assert_eq!(
        pair.client.sent.len(),
        sent,
        "a reset connection sends nothing"
    );
    assert!(pair.client.has_event(&ConnEvent::Drained));
}

#[test]
fn a_reset_counts_only_from_the_peers_address() {
    let pair = settled(&Setup::default());
    let token = pair
        .client
        .conn()
        .sources
        .cids
        .peer
        .current()
        .unwrap()
        .1
        .unwrap();
    let mut reset = vec![0x5f; 30];
    reset.extend_from_slice(&token.0);
    let reset_event = |conn: &mut Connection| {
        events(conn).iter().any(|event| {
            matches!(
                event,
                ConnEvent::Closed {
                    initiator: Initiator::StatelessReset,
                    ..
                }
            )
        })
    };
    let mut client = pair.client.conn.unwrap();
    let now = client.now;
    let stranger = std::net::SocketAddr::new(server_addr().ip(), 4434);
    deliver(&mut client, now, stranger, reset.clone());
    assert!(!reset_event(&mut client), "not from the server's address");
    deliver(&mut client, now, server_addr(), reset);
    assert!(reset_event(&mut client));
    let mut sink = VecSink::new(1500);
    client.ping();
    let limits = TxLimits {
        now,
        max_segments: 16,
        max_datagram: 1500,
        max_bytes: u32::MAX,
        epoch: None,
    };
    client.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    assert!(sink.take().is_empty(), "a reset connection drains silently");
}

#[test]
fn a_server_holding_a_client_token_counts_a_reset_only_from_the_clients_address() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let token = ResetToken([8; 16]);
    let frames = [Frame::NewConnectionId {
        seq: VarInt::from_u32(2),
        retire_prior_to: VarInt::from_u32(2),
        cid: ConnectionId::new(&[8; 8]).unwrap(),
        reset_token: token,
    }];
    let datagram = client_packet(&pair, 10, None, None, &frames);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), datagram);
    assert_eq!(server.sources.cids.peer.current().unwrap().1, Some(token));
    server.ping();
    assert!(
        !transmit(server, now).is_empty(),
        "a packet under the new ID"
    );
    let mut reset = vec![0x5f; 30];
    reset.extend_from_slice(&token.0);
    let reset_event = |conn: &mut Connection| {
        events(conn).iter().any(|event| {
            matches!(
                event,
                ConnEvent::Closed {
                    initiator: Initiator::StatelessReset,
                    ..
                }
            )
        })
    };
    deliver(server, now, stranger(), reset.clone());
    assert!(!reset_event(server), "not from the client's address");
    deliver(server, now, client_addr(), reset);
    assert!(reset_event(server));
}

/// Returns a Version Negotiation packet in answer to `client`'s Initial, listing `versions`.
fn version_negotiation(client: &Connection, versions: &[Version]) -> Vec<u8> {
    version_negotiation_for(&client.local_cid, &client.original_dcid, versions)
}

fn version_negotiation_for(dcid: &[u8], scid: &[u8], versions: &[Version]) -> Vec<u8> {
    let mut out = vec![0; 100];
    let len = encode_version_negotiation(&mut out, 0x2a, dcid, scid, versions).unwrap();
    out.truncate(len);
    out
}

#[test]
fn a_client_abandons_the_attempt_when_the_server_shares_no_version() {
    let (now, mut pair) = start(Setup::default().pair());
    let client = pair.client.conn_mut();
    let vn = version_negotiation(client, &[Version(0x1a2a_3a4a), Version::MVFST]);
    deliver(client, now, server_addr(), vn);
    assert_eq!(
        events(client),
        [
            ConnEvent::Closed {
                reason: CloseReason::NoCommonVersion,
                initiator: Initiator::Peer,
            },
            ConnEvent::Drained,
        ]
    );
    assert_eq!(endpoint_events(client), [EndpointEvent::Drained]);
}

#[test]
fn version_negotiation_is_ignored_unless_it_answers_the_first_initial() {
    let (now, mut pair) = start(Setup::default().pair());
    let other = [Version(0x1a2a_3a4a)];
    let client = pair.client.conn_mut();
    let (dcid, scid) = (client.local_cid, client.original_dcid);
    for (why, vn) in [
        (
            "it lists the version in use",
            version_negotiation(client, &[Version(0x1a2a_3a4a), Version::V1]),
        ),
        (
            "it does not echo the client's IDs",
            version_negotiation_for(&scid, &dcid, &other),
        ),
    ] {
        let summary = deliver(client, now, server_addr(), vn);
        assert_eq!(events(client), [], "{why}");
        assert_eq!(summary.dropped_for(PacketDrop::InvalidPacketVn), 1, "{why}");
    }
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let client = pair.client.conn_mut();
    let vn = version_negotiation(client, &other);
    let summary = deliver(client, now, server_addr(), vn);
    assert_eq!(events(client), [], "packets were processed before");
    assert_eq!(summary.dropped_for(PacketDrop::InvalidPacketVn), 1);
    let server = pair.server.conn_mut();
    let vn = version_negotiation_for(&server.local_cid, &server.remote_cid(), &other);
    let summary = deliver(server, now, client_addr(), vn);
    assert_eq!(events(server), [], "a server ignores Version Negotiation");
    assert_eq!(summary.dropped_for(PacketDrop::InvalidPacketVn), 1);
}

#[test]
fn a_version_negotiation_ending_in_the_peer_token_resets_an_established_client() {
    let pair = settled(&Setup::default());
    let mut client = pair.client.conn.unwrap();
    let now = client.now;
    let token = client.sources.cids.peer.current().unwrap().1.unwrap();
    let mut datagram = version_negotiation(&client, &[Version(0x1a2a_3a4a)]);
    datagram.extend_from_slice(&token.0);
    deliver(&mut client, now, server_addr(), datagram);
    let reset = ConnEvent::Closed {
        reason: CloseReason::Silent,
        initiator: Initiator::StatelessReset,
    };
    assert!(events(&mut client).contains(&reset));
}

pub(super) fn stranger() -> std::net::SocketAddr {
    std::net::SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        50_000,
    )
}

/// Returns the client's address after a NAT rebinding that kept its IP.
fn rebound_port() -> SocketAddr {
    SocketAddr::new(client_addr().ip(), 50_001)
}

/// Returns the datagrams `conn` sends now, to a backend with release support, which a connection
/// with a build horizon needs.
fn transmit(conn: &mut Connection, now: Instant) -> Vec<SentDatagram> {
    transmit_outcome(conn, now).1
}

/// Returns the outcome of the attempt [`transmit`] makes, and its datagrams.
fn transmit_outcome(conn: &mut Connection, now: Instant) -> (TxOutcome, Vec<SentDatagram>) {
    let mut sink = VecSink::new(1500);
    let limits = TxLimits {
        now,
        max_segments: 16,
        max_datagram: 1500,
        max_bytes: u32::MAX,
        epoch: Some(ClockEpoch {
            instant: crate::recovery::test_epoch(),
            tick: Tick(0),
        }),
    };
    let outcome = conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    (outcome, sink.take())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathFrame {
    Challenge([u8; 8]),
    Response([u8; 8]),
}

/// Returns the PATH_CHALLENGE and PATH_RESPONSE frames of a datagram `conn` sent.
fn path_frames(conn: &Connection, datagram: &[u8]) -> Vec<PathFrame> {
    let mut out = Vec::new();
    for plaintext in open_own_one_rtt(conn, datagram) {
        for frame in Frames::new(&plaintext) {
            match frame.unwrap() {
                Frame::PathChallenge(data) => out.push(PathFrame::Challenge(data)),
                Frame::PathResponse(data) => out.push(PathFrame::Response(data)),
                _ => {}
            }
        }
    }
    out
}

/// Returns the data of the first PATH_CHALLENGE among `sent` that went to `to`.
pub(super) fn challenge_to(
    conn: &Connection,
    sent: &[SentDatagram],
    to: SocketAddr,
) -> Option<[u8; 8]> {
    sent.iter()
        .filter(|datagram| datagram.meta.dst == to)
        .flat_map(|datagram| path_frames(conn, &datagram.data))
        .find_map(|frame| match frame {
            PathFrame::Challenge(data) => Some(data),
            PathFrame::Response(_) => None,
        })
}

/// Returns a 1-RTT datagram the client could send with `frames`, `ahead` packet numbers past the
/// next one it would use.
fn from_client(pair: &Pair, ahead: u64, frames: &[Frame<'_>]) -> Vec<u8> {
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn() + ahead;
    Forge::of(client, Space::Data, pn, frames).seal(client)
}

/// Returns a 1-RTT datagram the client could send `ahead` packet numbers past the next one it would
/// use, to `dcid` (its current one if `None`), with an ACK of the server's `acked` packets first if
/// any, then `frames`.
fn client_packet(
    pair: &Pair,
    ahead: u64,
    dcid: Option<ConnectionId>,
    acked: Option<RangeInclusive<u64>>,
    frames: &[Frame<'_>],
) -> Vec<u8> {
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn() + ahead;
    let mut buf = vec![0; 1500];
    let header = HeaderSpec::OneRtt {
        dcid: dcid.unwrap_or(client.remote_cid()),
        spin: false,
        key_phase: false,
    };
    let mut w = PacketWriter::new(&mut buf, header, pn, 4, TAG_LEN).unwrap();
    if let Some(range) = acked {
        w.ack(range, std::iter::empty(), VarInt::ZERO, None)
            .unwrap();
    }
    for frame in frames {
        w.frame(frame).unwrap();
    }
    let layout = w.finish();
    let keys = &client.spaces[Space::Data.index()]
        .keys
        .as_ref()
        .unwrap()
        .local;
    let job = SealJob {
        slot: SlotId(0),
        keys,
        pn,
        hdr_len: u16::try_from(layout.hdr_len).unwrap(),
        len: u16::try_from(layout.len).unwrap(),
    };
    InlineSealer.seal(job, &mut buf).unwrap();
    buf.truncate(layout.len);
    buf
}

#[test]
fn a_path_challenge_is_answered_on_its_path_in_a_full_size_datagram() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let challenge = from_client(&pair, 10, &[Frame::PathChallenge([7; 8])]);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), challenge);
    let sent = transmit(server, now);
    let answers: Vec<_> = sent
        .iter()
        .filter(|datagram| {
            path_frames(server, &datagram.data).contains(&PathFrame::Response([7; 8]))
        })
        .collect();
    assert_eq!(answers.len(), 1, "{} datagrams", sent.len());
    assert_eq!(answers[0].meta.dst, client_addr());
    assert_eq!(answers[0].meta.path, PathId(0));
    assert!(answers[0].data.len() >= 1200, "{}", answers[0].data.len());
}

#[test]
fn only_the_latest_challenge_on_a_path_is_answered() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let first = from_client(&pair, 10, &[Frame::PathChallenge([1; 8])]);
    let second = from_client(&pair, 11, &[Frame::PathChallenge([2; 8])]);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), first);
    deliver(server, now, client_addr(), second);
    let sent = transmit(server, now);
    let frames: Vec<_> = sent
        .iter()
        .flat_map(|datagram| path_frames(server, &datagram.data))
        .collect();
    assert_eq!(frames, [PathFrame::Response([2; 8])]);
}

#[test]
fn a_probe_from_a_new_address_is_answered_there_without_migrating() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let probe = from_client(
        &pair,
        10,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), probe);
    let sent = transmit(server, now);
    let there: Vec<_> = sent
        .iter()
        .filter(|datagram| datagram.meta.dst == stranger())
        .collect();
    assert_eq!(there.len(), 1, "{} datagrams", sent.len());
    assert_eq!(there[0].meta.path, PathId(1));
    assert_eq!(
        path_frames(server, &there[0].data),
        [PathFrame::Response([3; 8])]
    );
    assert!(there[0].data.len() >= 1200, "{}", there[0].data.len());
    assert_eq!(server.remote_address(), client_addr());
}

#[test]
fn an_attempt_that_sends_an_alternate_path_response_into_a_full_window_counts_as_cwnd_blocked() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let (mut data, mut finished) = (Bytes::from(pattern(1 << 16)), false);
    push(server, id, &mut data, &mut finished);
    let (filled, _) = transmit_outcome(server, now);
    assert_eq!(filled.stop, Stop::Cwnd, "{filled:?}");
    // The probe is the client's next packet, so it does not make an ACK due at once.
    let probe = from_client(
        &pair,
        0,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), probe);
    let (check, sent) = transmit_outcome(server, now);
    let to: Vec<_> = sent.iter().map(|d| (d.meta.dst, d.meta.path)).collect();
    assert_eq!(to, [(stranger(), PathId(1))]);
    assert_eq!(check.stop, Stop::Cwnd);
    assert!(check.cwnd_blocked, "{check:?}");
}

/// Returns the sizes of the datagrams among `sent` that went to `to` and carry a path frame that
/// `wanted` matches.
fn path_datagram_sizes(
    conn: &Connection,
    sent: &[SentDatagram],
    to: SocketAddr,
    wanted: impl Fn(&PathFrame) -> bool,
) -> Vec<usize> {
    sent.iter()
        .filter(|datagram| {
            datagram.meta.dst == to && path_frames(conn, &datagram.data).iter().any(&wanted)
        })
        .map(|datagram| datagram.data.len())
        .collect()
}

#[test]
fn path_probing_datagrams_take_a_fixed_size_within_the_credit() {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .datagram_size(DatagramSize::Fixed(1252))
            .build()
            .unwrap(),
        ..Setup::default()
    };

    let mut pair = settled(&setup);
    let now = pair.now;
    let challenge = from_client(&pair, 10, &[Frame::PathChallenge([7; 8])]);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), challenge);
    let sent = transmit(server, now);
    let on_path = path_datagram_sizes(server, &sent, client_addr(), |frame| {
        *frame == PathFrame::Response([7; 8])
    });

    // The new path's credit is three times the padded probe.
    let probe = from_client(
        &pair,
        11,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), probe);
    let sent = transmit(server, now);
    let new_path = path_datagram_sizes(server, &sent, stranger(), |frame| {
        *frame == PathFrame::Response([3; 8])
    });

    // The client moves with a padded packet.
    let mut pair = settled(&setup);
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, third_address(), moved);
    let sent = transmit(server, now);
    let challenge = path_datagram_sizes(server, &sent, third_address(), |frame| {
        matches!(frame, PathFrame::Challenge(_))
    });
    // A response on the path in use and on a new path, and a challenge to a client that moved.
    assert_eq!(
        (on_path, new_path, challenge),
        (vec![1252], vec![1252], vec![1252])
    );
}

#[test]
fn a_probe_under_a_new_connection_id_is_answered_with_an_unused_peer_id_or_not_at_all() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let new_dcid = Some(spare_server_id(&pair));
    let in_use = pair.server.conn().remote_cid();
    let probe = client_packet(
        &pair,
        10,
        new_dcid,
        None,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), probe.clone());
    let sent = transmit(server, now);
    let answer = dcids_to(&sent, stranger());
    assert_eq!(answer.len(), 1, "{answer:?}");
    assert!(
        !answer.contains(&in_use),
        "one ID per destination address, as RFC 9000 requires"
    );
    assert_eq!(server.remote_address(), client_addr());
    let mut pair = settled(&Setup::default());
    let server = pair.server.conn_mut();
    server.sources.cids.peer = PeerCids::new(in_use, 2);
    deliver(server, now, stranger(), probe);
    let sent = transmit(server, now);
    assert!(
        dcids_to(&sent, stranger()).is_empty(),
        "no unused ID to answer with"
    );
}

#[test]
fn a_reset_from_the_alternate_paths_address_ending_in_its_token_is_detected_and_routed() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let probe = client_packet(
        &pair,
        10,
        Some(spare_server_id(&pair)),
        None,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), probe);
    let alt_id = *dcids_to(&transmit(server, now), stranger())
        .first()
        .expect("an answer on the alternate path");
    let token = server
        .sources
        .cids
        .peer
        .ids()
        .into_iter()
        .find_map(|(_, cid, token)| token.filter(|_| cid == alt_id))
        .expect("the token of the alternate path's ID");
    let mut reset = vec![0x5f; 30];
    reset.extend_from_slice(&token.0);
    let events = endpoint_events(server);
    deliver(server, now, client_addr(), reset.clone());
    assert!(!was_reset(server), "not from the current path's address");
    deliver(server, now, stranger(), reset);
    assert!(
        was_reset(server),
        "every token in use counts from its own address, as RFC 9000 requires"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            EndpointEvent::PeerResetTokens {
                alternate: Some(entry),
                ..
            } if *entry == (stranger(), token)
        )),
        "{events:?}"
    );
}

#[test]
fn after_a_rebinding_a_reset_from_the_previous_address_ending_in_the_shared_token_is_detected() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let token = ResetToken([8; 16]);
    let frames = [Frame::NewConnectionId {
        seq: VarInt::from_u32(2),
        retire_prior_to: VarInt::from_u32(2),
        cid: ConnectionId::new(&[8; 8]).unwrap(),
        reset_token: token,
    }];
    let tokened = client_packet(&pair, 10, None, None, &frames);
    let rebound = from_client(&pair, 11, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), tokened);
    deliver(server, now, rebound_port(), rebound);
    assert_eq!(server.remote_address(), rebound_port());
    assert!(
        !dcids_to(&transmit(server, now), client_addr()).is_empty(),
        "a challenge to the previous address under the shared ID"
    );
    let mut reset = vec![0x5f; 30];
    reset.extend_from_slice(&token.0);
    deliver(server, now, client_addr(), reset);
    assert!(
        was_reset(server),
        "the previous path shares the ID in use and so its token"
    );
}

#[test]
fn a_server_does_not_move_to_a_blocklisted_source_port() {
    let (epoch, mut pair) = start(Setup::default().pair());
    let blocked = rebound_port();
    let blocklist = SrcPortBlocklist::new(1024, [blocked.port()]);
    pair.server
        .endpoint
        .set_src_port_blocklist(Some(Arc::new(blocklist)));
    assert!(pair.handshake(epoch + LIMIT), "no handshake");
    let quiet = pair.now + Duration::from_millis(500);
    pair.run(quiet);
    let now = pair.now;
    let padding = Frame::Padding { len: 1200 };
    let rebound = from_client(&pair, 10, &[Frame::Ping, padding]);
    let probe = from_client(&pair, 11, &[Frame::PathChallenge([7; 8]), padding]);
    let moved = from_client(&pair, 12, &[Frame::Ping, padding]);
    let server = pair.server.conn_mut();
    for datagram in [rebound, probe] {
        let summary = deliver(server, now, blocked, datagram);
        assert_eq!((summary.packets, summary.dropped()), (0, 1));
        assert_eq!(summary.dropped_for(PacketDrop::InvalidSrcPort), 1);
    }
    assert_eq!(server.remote_address(), client_addr());
    assert!(
        dcids_to(&transmit(server, now), blocked).is_empty(),
        "nothing goes to the blocked port"
    );
    let elsewhere = SocketAddr::new(client_addr().ip(), 50_002);
    deliver(server, now, elsewhere, moved);
    assert_eq!(
        server.remote_address(),
        elsewhere,
        "a port the list does not block"
    );
}

#[test]
fn a_server_checks_a_move_against_the_blocklist_posted_last() {
    let (epoch, mut pair) = start(Setup::default().pair());
    let first = SrcPortBlocklist::new(1024, [rebound_port().port()]);
    pair.server
        .endpoint
        .set_src_port_blocklist(Some(Arc::new(first)));
    assert!(pair.handshake(epoch + LIMIT), "no handshake");
    let quiet = pair.now + Duration::from_millis(500);
    pair.run(quiet);
    let later = SocketAddr::new(client_addr().ip(), 50_002);
    let second = SrcPortBlocklist::new(1024, [later.port()]);
    pair.server
        .endpoint
        .set_src_port_blocklist(Some(Arc::new(second)));
    let now = pair.now;
    let padding = Frame::Padding { len: 1200 };
    let to_later = from_client(&pair, 10, &[Frame::Ping, padding]);
    let to_rebound = from_client(&pair, 11, &[Frame::Ping, padding]);
    let server = pair.server.conn_mut();
    let summary = deliver(server, now, later, to_later);
    assert_eq!(
        (summary.packets, summary.dropped()),
        (0, 1),
        "the list posted after the accept blocks the port"
    );
    assert_eq!(server.remote_address(), client_addr());
    deliver(server, now, rebound_port(), to_rebound);
    assert_eq!(
        server.remote_address(),
        rebound_port(),
        "the list in force at the accept no longer applies"
    );
}

#[test]
fn datagrams_refused_a_move_for_their_source_port_are_counted() {
    let mut pair = settled(&Setup::default());
    let ports = [rebound_port().port(), client_addr().port()];
    pair.server
        .endpoint
        .set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::new(1024, ports))));
    let now = pair.now;
    let padding = Frame::Padding { len: 1200 };
    let rebound = from_client(&pair, 10, &[Frame::Ping, padding]);
    let probe = from_client(&pair, 11, &[Frame::PathChallenge([7; 8]), padding]);
    let current = from_client(&pair, 12, &[Frame::Ping, padding]);
    let server = pair.server.conn_mut();
    for datagram in [rebound, probe] {
        deliver(server, now, rebound_port(), datagram);
    }
    let summary = deliver(server, now, client_addr(), current);
    assert_eq!(summary.packets, 1, "the current address is not checked");
    assert_eq!(
        pair.server.endpoint.src_port_drops().get(),
        2,
        "the two from the new address"
    );
}

#[test]
fn after_a_migration_the_previous_address_is_challenged_on_its_own_path() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    let sent = transmit(server, now);
    let old: Vec<_> = sent
        .iter()
        .filter(|datagram| datagram.meta.dst == client_addr())
        .collect();
    assert_eq!(old.len(), 1, "{} datagrams", sent.len());
    assert_eq!(old[0].meta.path, PathId(1));
    assert!(matches!(
        path_frames(server, &old[0].data)[..],
        [PathFrame::Challenge(_)]
    ));
    assert!(old[0].data.len() >= 1200, "{}", old[0].data.len());
}

/// mvfst's default SCONE interval.
const SCONE_INTERVAL: Duration = Duration::from_secs(20);

/// Returns when the server of `pair` sent its first SCONE packet.
fn first_scone_at(pair: &Pair) -> Instant {
    pair.server
        .sent
        .iter()
        .find(|(_, datagram)| prefix_len(&datagram.data) > 0)
        .map(|(at, _)| *at)
        .expect("the server sent a SCONE packet")
}

/// Returns the plaintexts of the 1-RTT packets of `datagram`, which `conn` sent, behind the SCONE
/// packet that leads it, if any.
fn one_rtt_behind_scone(conn: &Connection, datagram: &[u8]) -> Vec<Vec<u8>> {
    open_own_one_rtt(conn, &datagram[prefix_len(datagram)..])
}

#[test]
fn after_a_rebinding_the_new_address_gets_a_scone_packet_and_the_challenge_to_the_old_one_none() {
    let mut pair = settled(&sending_scone(Some(SCONE_INTERVAL)));
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, rebound_port(), moved);
    assert_eq!(server.remote_address(), rebound_port());
    let sent = transmit(server, now);
    let to_old = sent
        .iter()
        .position(|datagram| datagram.meta.dst == client_addr())
        .expect("the challenge to the previous address");
    let to_new = sent
        .iter()
        .position(|datagram| datagram.meta.dst == rebound_port())
        .expect("a datagram to the new address");
    assert!(to_old < to_new, "the alternate path's challenge goes first");
    let old = &sent[to_old];
    assert_eq!(
        prefix_len(&old.data),
        0,
        "the challenge to the previous address carries no SCONE packet"
    );
    assert_eq!(old.meta.path, PathId(1));
    assert!(matches!(
        path_frames(server, &old.data)[..],
        [PathFrame::Challenge(_)]
    ));
    check_scone_led(server, &sent[to_new].data);
    assert_eq!(
        sent.iter()
            .filter(|datagram| prefix_len(&datagram.data) > 0)
            .count(),
        1
    );

    // The client comes back to its validated address before the server validates the new one.
    let back = from_client(&pair, 11, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), back);
    assert_eq!(server.remote_address(), client_addr());
    server.ping();
    let sent = transmit(server, now);
    let first = sent
        .iter()
        .find(|datagram| datagram.meta.dst == client_addr())
        .expect("a datagram to the address it came back to");
    check_scone_led(server, &first.data);
    // Both moves came less than 20 s after the server's first SCONE packet.
    assert!(now < first_scone_at(&pair) + SCONE_INTERVAL);
}

#[test]
fn with_the_longest_interval_a_rebinding_still_gets_a_scone_packet_on_the_new_address() {
    let mut pair = settled(&sending_scone(Some(Duration::MAX)));
    let before = pair
        .server
        .sent
        .iter()
        .filter(|(_, datagram)| prefix_len(&datagram.data) > 0)
        .count();
    assert_eq!(before, 1, "one SCONE packet before the move");
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, rebound_port(), moved);
    assert_eq!(server.remote_address(), rebound_port());
    let sent = transmit(server, now);
    let to_new = sent
        .iter()
        .find(|datagram| datagram.meta.dst == rebound_port())
        .expect("a datagram to the new address");
    check_scone_led(server, &to_new.data);
    let after = sent
        .iter()
        .filter(|datagram| prefix_len(&datagram.data) > 0)
        .count();
    assert_eq!(after, 1, "one SCONE packet after the move");
}

#[test]
fn returning_to_the_previous_address_after_a_failed_validation_sends_no_scone_packet_again() {
    let mut pair = settled(&sending_scone(Some(SCONE_INTERVAL)));
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let sent = transmit(server, now);
    let to_new = sent
        .iter()
        .find(|datagram| datagram.meta.dst == stranger())
        .expect("a datagram to the new address");
    check_scone_led(server, &to_new.data);
    // The new address never answers, so its validation fails and the server goes back.
    let mut at = now;
    for _ in 0..100 {
        if server.remote_address() == client_addr() {
            break;
        }
        at = server.next_deadline().expect("the validation's deadline");
        server.on_deadline(at, None);
        for datagram in transmit(server, at) {
            assert_eq!(
                prefix_len(&datagram.data),
                0,
                "a datagram to {} at {:?}",
                datagram.meta.dst,
                at - now
            );
        }
    }
    assert_eq!(server.remote_address(), client_addr());
    assert!(
        events(server).contains(&ConnEvent::Path(PathEvent::ValidationFailed {
            remote: stranger()
        }))
    );
    assert!(at < now + SCONE_INTERVAL);
    server.ping();
    let sent = transmit(server, at);
    let back = sent
        .iter()
        .find(|datagram| datagram.meta.dst == client_addr())
        .expect("a datagram to the previous address");
    assert_eq!(
        prefix_len(&back.data),
        0,
        "the return is not a move that sends a SCONE packet again"
    );
}

#[test]
fn a_new_paths_credit_too_small_for_a_scone_packet_and_a_packet_holds_the_scone_packet() {
    // With an interval of zero, every datagram the credit allows carries a SCONE packet.
    let mut pair = settled(&sending_scone(Some(Duration::ZERO)));
    let now = pair.now;
    let server = pair.server.conn();
    let len = scone_len(server.remote_cid().len(), server.local_cid.len());
    // The room of a 1-RTT packet that holds only a PING.
    let smallest = server.packet_room(Space::Data, PathId(0), 1);
    // The client moves with a datagram whose credit leaves, after the 1,200-byte challenge
    // datagram, room for a PING but not for a SCONE packet ahead of it.
    let overhead = from_client(&pair, 10, &[Frame::Ping]).len();
    let target = (1200 + smallest + len / 2).div_ceil(3);
    let moved = from_client(
        &pair,
        10,
        &[
            Frame::Ping,
            Frame::Padding {
                len: target - overhead,
            },
        ],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let sent = transmit(server, now);
    let challenges: Vec<_> = sent
        .iter()
        .filter(|datagram| datagram.meta.dst == stranger())
        .collect();
    assert_eq!(challenges.len(), 1, "one datagram to the new address");
    assert_eq!(challenges[0].data.len(), 1200);
    let credit = server.credit_of(PathId(0));
    assert!(
        (smallest as u64..(smallest + len) as u64).contains(&credit),
        "a credit of {credit} bytes, for a smallest packet of {smallest} and a SCONE packet of \
         {len}"
    );
    server.ping();
    let sent = transmit(server, now);
    let [pinged] = &sent[..] else {
        panic!("{} datagrams for a PING", sent.len());
    };
    assert_eq!(pinged.meta.dst, stranger());
    assert_eq!(
        prefix_len(&pinged.data),
        0,
        "the credit holds only the PING"
    );
    assert!(
        one_rtt_behind_scone(server, &pinged.data)
            .iter()
            .any(|plaintext| Frames::new(plaintext).any(|frame| matches!(frame, Ok(Frame::Ping))))
    );
    // Another datagram from the new address raises the credit.
    let more = from_client(&pair, 11, &[Frame::Ping, Frame::Padding { len: 100 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), more);
    server.ping();
    let sent = transmit(server, now);
    let first = sent
        .iter()
        .find(|datagram| datagram.meta.dst == stranger())
        .expect("a datagram to the new address");
    check_scone_led(server, &first.data);
}

/// Collapses the server's window, then moves the client to `to` and has it answer the server's
/// challenge there; returns the server's window and smoothed RTT before the move, and the pair
/// after it.
fn migrate_after_congestion(to: SocketAddr) -> (u64, Duration, Pair) {
    migrate_after_congestion_in(&Setup::default(), to, |_| {})
}

/// Runs the steps of [`migrate_after_congestion`] for a pair of `setup`, with `before` run on the
/// server just after the collapse.
fn migrate_after_congestion_in(
    setup: &Setup,
    to: SocketAddr,
    before: impl FnOnce(&mut Connection),
) -> (u64, Duration, Pair) {
    migrate_after_congestion_with(setup.pair(), to, before)
}

/// Does what [`migrate_after_congestion_in`] does, on a pair of `config`.
fn migrate_after_congestion_with(
    config: PairConfig,
    to: SocketAddr,
    before: impl FnOnce(&mut Connection),
) -> (u64, Duration, Pair) {
    let mut pair = settled_pair(config);
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    server.cc.on_persistent_congestion();
    before(server);
    let (cwnd, srtt) = (server.cc.cwnd(), server.recovery.rtt().smoothed());
    deliver(server, now, to, moved);
    assert_eq!(
        server.remote_address(),
        to,
        "the server follows the newest packet"
    );
    let sent = transmit(server, now);
    let data = challenge_to(server, &sent, to).expect("a challenge to the new address");
    assert!(
        events(server).is_empty(),
        "nothing is reported before validation"
    );
    let response = from_client(
        &pair,
        11,
        &[Frame::PathResponse(data), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, to, response);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::Migrated { remote: to })]
    );
    (cwnd, srtt, pair)
}

/// Returns the Destination Connection IDs of the datagrams among `sent` that went to `to`.
fn dcids_to(sent: &[SentDatagram], to: SocketAddr) -> BTreeSet<ConnectionId> {
    sent.iter()
        .filter(|datagram| datagram.meta.dst == to)
        .map(|datagram| {
            let header = Header::parse(&datagram.data, 8).unwrap();
            ConnectionId::new(header.dcid()).unwrap()
        })
        .collect()
}

/// Returns a server connection ID the client holds but does not use.
fn spare_server_id(pair: &Pair) -> ConnectionId {
    let client = pair.client.conn();
    let ids = client.sources.cids.peer.ids();
    ids.into_iter()
        .map(|(_, cid, _)| cid)
        .find(|cid| *cid != client.remote_cid())
        .expect("a spare server ID")
}

#[test]
fn a_move_under_a_new_connection_id_gets_an_unused_peer_id_and_the_old_one_is_retired() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let new_dcid = Some(spare_server_id(&pair));
    let old_id = pair.server.conn().remote_cid();
    let moved = client_packet(
        &pair,
        10,
        new_dcid,
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    let sent = transmit(server, now);
    let to_new = dcids_to(&sent, stranger());
    assert_eq!(to_new.len(), 1, "{to_new:?}");
    let new_id = *to_new.first().unwrap();
    assert_ne!(
        new_id, old_id,
        "one ID per destination address, as RFC 9000 requires"
    );
    assert_eq!(
        dcids_to(&sent, client_addr()),
        BTreeSet::from([old_id]),
        "the old path's challenge"
    );
    let data = challenge_to(server, &sent, stranger()).expect("a challenge");
    let response = client_packet(
        &pair,
        11,
        new_dcid,
        None,
        &[Frame::PathResponse(data), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::Migrated { remote: stranger() })]
    );
    let sent = sent_frames(server);
    assert!(sent.iter().all(|(dcid, _)| *dcid == new_id), "{sent:?}");
    assert!(
        sent.iter()
            .flat_map(|(_, frames)| frames)
            .any(|frame| frame == "RetireConnectionId { seq: VarInt(0) }"),
        "{sent:?}"
    );
}

#[test]
fn after_a_rebinding_a_move_under_a_new_connection_id_leaves_the_old_path_its_own_id() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let new_dcid = Some(spare_server_id(&pair));
    let old_id = pair.server.conn().remote_cid();
    let rebound = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let moved = client_packet(
        &pair,
        11,
        new_dcid,
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, rebound_port(), rebound);
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    let sent = transmit(server, now);
    let to_new = dcids_to(&sent, stranger());
    assert_eq!(to_new.len(), 1, "{to_new:?}");
    assert_eq!(
        dcids_to(&sent, client_addr()),
        BTreeSet::from([old_id]),
        "the validated old path keeps its ID, and RFC 9000 forbids reusing it for the new one"
    );
    assert!(!to_new.contains(&old_id));
}

#[test]
fn a_failed_move_under_a_new_connection_id_returns_to_the_old_id_and_retires_the_new_one() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let new_dcid = Some(spare_server_id(&pair));
    let old_id = pair.server.conn().remote_cid();
    let moved = client_packet(
        &pair,
        10,
        new_dcid,
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let new_id = *dcids_to(&transmit(server, now), stranger())
        .first()
        .expect("a datagram to the new address");
    let limit = now + LIMIT;
    let mut at = now;
    while server.remote_address() == stranger() {
        at = server.next_deadline().expect("a deadline");
        assert!(at <= limit, "validation never failed");
        server.on_deadline(at, None);
        if server.remote_address() == stranger() {
            transmit(server, at);
        }
    }
    assert_eq!(server.remote_cid(), old_id);
    assert_ne!(new_id, old_id);
    let datagrams = transmit(server, at);
    let sent = frames_of(server, &datagrams);
    assert!(sent.iter().all(|(dcid, _)| *dcid == old_id), "{sent:?}");
    assert!(
        sent.iter()
            .flat_map(|(_, frames)| frames)
            .any(|frame| frame == "RetireConnectionId { seq: VarInt(1) }"),
        "{sent:?}"
    );
}

#[test]
fn an_alternate_path_whose_own_id_the_peer_retires_takes_the_next_fresh_one() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let new_dcid = Some(spare_server_id(&pair));
    let old_id = pair.server.conn().remote_cid();
    let moved = client_packet(
        &pair,
        10,
        new_dcid,
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    // Retire Prior To 1 retires the ID the server used before the move, now the old path's.
    let retire = client_packet(
        &pair,
        11,
        new_dcid,
        None,
        &[Frame::NewConnectionId {
            seq: VarInt::from_u32(2),
            retire_prior_to: VarInt::from_u32(1),
            cid: ConnectionId::new(&[2; 8]).unwrap(),
            reset_token: ResetToken([2; 16]),
        }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let in_use = server.remote_cid();
    deliver(server, now, stranger(), retire);
    assert_eq!(server.remote_address(), stranger());
    assert_eq!(server.remote_cid(), in_use);
    assert_ne!(in_use, old_id);
    let sent = transmit(server, now);
    assert_eq!(
        dcids_to(&sent, client_addr()),
        BTreeSet::from([ConnectionId::new(&[2; 8]).unwrap()]),
        "the old path is still challenged, under neither the retired ID nor the one in use"
    );
}

#[test]
fn a_move_under_a_new_connection_id_waits_until_the_peer_provides_an_unused_one() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let new_dcid = Some(spare_server_id(&pair));
    let server = pair.server.conn_mut();
    let in_use = server.remote_cid();
    // The server holds only the client ID it uses.
    server.sources.cids.peer = PeerCids::new(in_use, 2);
    let moved = client_packet(
        &pair,
        10,
        new_dcid,
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), client_addr());
    let sent = transmit(server, now);
    assert!(dcids_to(&sent, stranger()).is_empty());
    let spare = ConnectionId::new(&[7; 8]).unwrap();
    let provided = client_packet(
        &pair,
        11,
        None,
        None,
        &[Frame::NewConnectionId {
            seq: VarInt::from_u32(1),
            retire_prior_to: VarInt::ZERO,
            cid: spare,
            reset_token: ResetToken([7; 16]),
        }],
    );
    let moved = client_packet(
        &pair,
        12,
        new_dcid,
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), provided);
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    let sent = transmit(server, now);
    assert_eq!(dcids_to(&sent, stranger()), BTreeSet::from([spare]));
    assert_eq!(dcids_to(&sent, client_addr()), BTreeSet::from([in_use]));
}

/// Returns a pair whose client uses zero-length connection IDs, past the handshake and the exchange
/// of the server's IDs.
fn settled_with_zero_length_client_ids() -> Pair {
    let mut config = Setup::default().pair();
    config.client_endpoint = Some(
        EndpointConfig::builder([7; 32])
            .local_cid_len(0)
            .build()
            .unwrap(),
    );
    let (_, mut pair) = handshake(config);
    let quiet = pair.now + Duration::from_millis(500);
    pair.run(quiet);
    pair
}

#[test]
fn a_probe_under_a_new_server_id_from_a_client_with_zero_length_ids_is_answered() {
    let mut pair = settled_with_zero_length_client_ids();
    let now = pair.now;
    let probe = client_packet(
        &pair,
        10,
        Some(spare_server_id(&pair)),
        None,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), probe);
    let sent = transmit(server, now);
    // The answer opens only with the zero-length ID in its header.
    let answers: Vec<_> = sent
        .iter()
        .filter(|datagram| datagram.meta.dst == stranger())
        .flat_map(|datagram| path_frames(server, &datagram.data))
        .collect();
    assert_eq!(
        answers,
        [PathFrame::Response([3; 8])],
        "the probe is answered there, as RFC 9000 requires, under the shared zero-length ID"
    );
    assert_eq!(server.remote_address(), client_addr());
}

#[test]
fn a_client_with_zero_length_ids_that_moves_under_a_new_server_id_is_followed_and_validated() {
    let mut pair = settled_with_zero_length_client_ids();
    let now = pair.now;
    let new_dcid = Some(spare_server_id(&pair));
    let moved = client_packet(
        &pair,
        10,
        new_dcid,
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(
        server.remote_address(),
        stranger(),
        "the server follows the newest packet"
    );
    let sent = transmit(server, now);
    let data = challenge_to(server, &sent, stranger()).expect("a challenge to the new address");
    assert!(
        challenge_to(server, &sent, client_addr()).is_some(),
        "and one to the validated old address, as RFC 9000 requires"
    );
    let response = client_packet(
        &pair,
        11,
        new_dcid,
        None,
        &[Frame::PathResponse(data), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::Migrated { remote: stranger() })]
    );
}

/// Returns the client's address after a second NAT rebinding.
fn third_address() -> SocketAddr {
    SocketAddr::new(stranger().ip(), 50_002)
}

/// Leaves the server of `pair` without a client ID to send with on either path: the client probes
/// under a spare server ID, which gives the alternate path the client's ID 1, then probes from a
/// third address under the ID in use, which replaces that path and retires ID 1, then repeats
/// ID 1's NEW_CONNECTION_ID with Retire Prior To 1, which retires ID 0 in use.
fn leave_the_server_waiting(pair: &mut Pair) {
    let now = pair.now;
    let probe = client_packet(
        pair,
        10,
        Some(spare_server_id(pair)),
        None,
        &[Frame::PathChallenge([1; 8]), Frame::Padding { len: 1200 }],
    );
    let other_probe = from_client(
        pair,
        11,
        &[Frame::PathChallenge([2; 8]), Frame::Padding { len: 1200 }],
    );
    let (seq, id, token) = pair.server.conn().sources.cids.peer.ids()[1];
    assert_eq!(seq, 1);
    let repeat = client_packet(
        pair,
        12,
        None,
        None,
        &[Frame::NewConnectionId {
            seq: VarInt::from_u32(1),
            retire_prior_to: VarInt::from_u32(1),
            cid: id,
            reset_token: token.unwrap(),
        }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), probe);
    deliver(server, now, third_address(), other_probe);
    deliver(server, now, client_addr(), repeat);
}

#[test]
fn a_repeat_that_retires_every_usable_id_makes_the_server_wait_for_the_next_one() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    leave_the_server_waiting(&mut pair);
    let server = pair.server.conn_mut();
    let inconsistent = server.stats().tx_inconsistent;
    assert!(
        transmit(server, now).is_empty(),
        "no ID to send with on either path"
    );
    assert_eq!(
        server.stats().tx_inconsistent,
        inconsistent,
        "and no packet tried"
    );
    let closed = events(server)
        .iter()
        .any(|event| matches!(event, ConnEvent::Closed { .. }));
    assert!(!closed, "not a connection error");
    // The next NEW_CONNECTION_ID gives the current path an ID, and the pending retirements go out.
    let fresh = ConnectionId::new(&[9; 8]).unwrap();
    let next = client_packet(
        &pair,
        13,
        None,
        None,
        &[Frame::NewConnectionId {
            seq: VarInt::from_u32(2),
            retire_prior_to: VarInt::from_u32(1),
            cid: fresh,
            reset_token: ResetToken([9; 16]),
        }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), next);
    let sent = transmit(server, now);
    assert_eq!(dcids_to(&sent, client_addr()), BTreeSet::from([fresh]));
    assert!(
        dcids_to(&sent, third_address()).is_empty(),
        "the third address waits for an ID of its own, as RFC 9000 requires"
    );
    let frames = frames_of(server, &sent);
    for seq in [0, 1] {
        let retire = format!("RetireConnectionId {{ seq: VarInt({seq}) }}");
        assert!(
            frames.iter().flat_map(|(_, f)| f).any(|f| *f == retire),
            "{retire}: {frames:?}"
        );
    }
}

#[test]
fn a_return_to_an_address_waiting_for_an_id_does_not_take_the_other_addresss_id() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let rebound = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let (_, spare, token) = pair.server.conn().sources.cids.peer.ids()[1];
    // Retire Prior To 1 retires ID 0, which both addresses shared: the new address takes ID 1
    // and the previous one waits.
    let retire = from_client(
        &pair,
        11,
        &[Frame::NewConnectionId {
            seq: VarInt::from_u32(1),
            retire_prior_to: VarInt::from_u32(1),
            cid: spare,
            reset_token: token.unwrap(),
        }],
    );
    let back = from_client(&pair, 12, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, rebound_port(), rebound);
    deliver(server, now, rebound_port(), retire);
    let sent = transmit(server, now);
    assert_eq!(dcids_to(&sent, rebound_port()), BTreeSet::from([spare]));
    assert!(dcids_to(&sent, client_addr()).is_empty());
    deliver(server, now, client_addr(), back);
    assert_eq!(server.remote_address(), client_addr());
    server.ping();
    assert!(
        dcids_to(&transmit(server, now), client_addr()).is_empty(),
        "ID 1 went to the other address, and RFC 9000 forbids reusing it for this one"
    );
}

/// Returns NEW_CONNECTION_ID frames of which the first three each retire every ID before them,
/// leaving the server IDs 4 and 5 and four retirements the client has not acknowledged: as many as
/// twice the active_connection_id_limit of 2.
fn four_retirements() -> Vec<Frame<'static>> {
    [(2u8, 2u8), (3, 3), (4, 4), (5, 4)]
        .into_iter()
        .map(|(seq, retire_prior_to)| Frame::NewConnectionId {
            seq: VarInt::from_u32(seq.into()),
            retire_prior_to: VarInt::from_u32(retire_prior_to.into()),
            cid: ConnectionId::new(&[seq; 8]).unwrap(),
            reset_token: ResetToken([seq; 16]),
        })
        .collect()
}

#[test]
fn a_path_change_that_retires_past_the_bound_closes_the_connection() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let issued = client_packet(&pair, 10, None, None, &four_retirements());
    // A probe under a spare server ID gives the alternate path ID 5, and a probe from a third
    // address under the ID in use replaces that path, which retires ID 5: a fifth retirement.
    let probe = client_packet(
        &pair,
        11,
        Some(spare_server_id(&pair)),
        None,
        &[Frame::PathChallenge([1; 8]), Frame::Padding { len: 1200 }],
    );
    let other_probe = from_client(
        &pair,
        12,
        &[Frame::PathChallenge([2; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), issued);
    deliver(server, now, stranger(), probe);
    let before = events(server);
    assert!(
        !before
            .iter()
            .any(|event| matches!(event, ConnEvent::Closed { .. })),
        "{before:?}"
    );
    deliver(server, now, third_address(), other_probe);
    let after = events(server);
    assert!(
        after
            .iter()
            .any(transport_close(TransportErrorCode::PROTOCOL_VIOLATION)),
        "every retirement counts: {after:?}"
    );
}

#[test]
fn a_failed_validation_that_retires_past_the_bound_closes_the_connection() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let issued = client_packet(&pair, 10, None, None, &four_retirements());
    // A move under a spare server ID gives the new address ID 5 and leaves ID 4 to the old path.
    let moved = client_packet(
        &pair,
        11,
        Some(spare_server_id(&pair)),
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), issued);
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    // The challenges go unanswered, so the connection goes back and retires ID 5: a fifth.
    let limit = now + LIMIT;
    while server.remote_address() == stranger() {
        let at = server.next_deadline().expect("a deadline");
        assert!(at <= limit, "validation never failed");
        server.on_deadline(at, None);
        transmit(server, at);
    }
    let events = events(server);
    assert!(
        events
            .iter()
            .any(transport_close(TransportErrorCode::PROTOCOL_VIOLATION)),
        "every retirement counts: {events:?}"
    );
}

/// Returns the peer IDs `conn` holds, with their tokens, the ID its current path sends with, and
/// the addresses of its paths.
fn peer_id_state(
    conn: &Connection,
) -> (
    Vec<(u64, ConnectionId, Option<ResetToken>)>,
    ConnectionId,
    SocketAddr,
    Option<SocketAddr>,
) {
    (
        conn.sources.cids.peer.ids(),
        conn.remote_cid(),
        conn.remote_address(),
        conn.alt.map(|alt| alt.remote),
    )
}

/// Returns the `PeerResetTokens` events among the endpoint events `conn` has now.
fn token_events(conn: &mut Connection) -> Vec<EndpointEvent> {
    endpoint_events(conn)
        .into_iter()
        .filter(|event| matches!(event, EndpointEvent::PeerResetTokens { .. }))
        .collect()
}

/// Returns a `PeerResetTokens` event.
fn tokens(
    current: Option<(SocketAddr, ResetToken)>,
    alternate: Option<(SocketAddr, ResetToken)>,
) -> EndpointEvent {
    EndpointEvent::PeerResetTokens { current, alternate }
}

/// Returns a NEW_CONNECTION_ID frame from the client for its ID `seq`, whose bytes and token are
/// `seq` repeated.
fn client_id(seq: u8, retire_prior_to: u8) -> Frame<'static> {
    Frame::NewConnectionId {
        seq: VarInt::from_u32(seq.into()),
        retire_prior_to: VarInt::from_u32(retire_prior_to.into()),
        cid: ConnectionId::new(&[seq; 8]).unwrap(),
        reset_token: ResetToken([seq; 16]),
    }
}

#[test]
fn peer_reset_tokens_are_not_looked_up_again_without_a_peer_id_or_path_change() {
    let mut pair = settled(&Setup::default());
    let state = [
        peer_id_state(pair.client.conn()),
        peer_id_state(pair.server.conn()),
    ];
    let recvs = [pair.client.recvs.len(), pair.server.recvs.len()];
    let attempts = [pair.client.outcomes.len(), pair.server.outcomes.len()];
    for peer in [&pair.client, &pair.server] {
        peer.conn().peer_token_computations.set(0);
    }
    // Each round, the client pings and the server acknowledges: receive batches and attempts on
    // both sides, each followed by the endpoint event polls the driver makes.
    for _ in 0..100 {
        pair.client.conn_mut().ping();
        let quiet = pair.now + Duration::from_millis(100);
        pair.run(quiet);
    }
    let batches = [
        pair.client.recvs.len() - recvs[0],
        pair.server.recvs.len() - recvs[1],
    ];
    let tried = [
        pair.client.outcomes.len() - attempts[0],
        pair.server.outcomes.len() - attempts[1],
    ];
    assert!(
        batches.iter().all(|&n| n >= 100) && tried.iter().all(|&n| n >= 100),
        "receive batches {batches:?} and attempts {tried:?} of the client and the server"
    );
    assert_eq!(
        [
            peer_id_state(pair.client.conn()),
            peer_id_state(pair.server.conn()),
        ],
        state,
        "no peer ID or path changed"
    );
    assert_eq!(
        [
            pair.client.conn().peer_token_computations.get(),
            pair.server.conn().peer_token_computations.get(),
        ],
        [0, 0],
        "lookups of the client's and the server's peer reset tokens over {batches:?} receive \
         batches and {tried:?} attempts"
    );
    // A change of the ID in use is looked up and reported: Retire Prior To 1 moves the server to
    // the client's ID 1, whose token counts once a packet went out with it.
    let now = pair.now;
    let (seq, _, token) = pair.server.conn().sources.cids.peer.ids()[1];
    assert_eq!(seq, 1);
    let retire = client_packet(&pair, 10, None, None, &[client_id(2, 1)]);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), retire);
    assert!(!transmit(server, now).is_empty());
    assert_eq!(
        token_events(server),
        [tokens(Some((client_addr(), token.unwrap())), None)]
    );
    assert!(
        server.peer_token_computations.get() > 0,
        "the change was looked up"
    );
}

#[test]
fn served_ack_deadlines_do_not_check_the_retire_bound_without_a_retirement() {
    let mut pair = settled(&Setup::default());
    let mut now = pair.now;
    let mut checks = 0;
    // In order after the client's own packets, so that each ping waits for the ACK timer. The
    // first deadline is not counted: it may check what the settling changed after the last one.
    for ahead in 0..=100 {
        let ping = client_packet(&pair, ahead, None, None, &[Frame::Ping]);
        let server = pair.server.conn_mut();
        deliver(server, now, client_addr(), ping);
        transmit(server, now);
        let at = server.next_deadline().expect("the ACK deadline");
        let due = server.due_timers(at);
        assert!(
            due.ack && !due.loss && !due.other,
            "only the ACK timer is due at {at:?}: {due:?}"
        );
        let before = server.retire_bound_checks;
        server.on_deadline(at, None);
        if ahead > 0 {
            checks += server.retire_bound_checks - before;
        }
        assert!(!transmit(server, at).is_empty(), "the ACK goes out");
        now = at;
    }
    assert_eq!(
        checks, 0,
        "checks of the retire bound in 100 served ACK deadlines"
    );
    // A retirement in a served deadline is checked in that deadline: the move's validation
    // fails, and the connection returns to the old path and retires the new path's ID.
    let moved = client_packet(
        &pair,
        101,
        Some(spare_server_id(&pair)),
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    transmit(server, now);
    let limit = now + LIMIT;
    loop {
        let at = server.next_deadline().expect("a deadline");
        assert!(at <= limit, "validation never failed");
        let before = server.retire_bound_checks;
        server.on_deadline(at, None);
        if server.remote_address() == client_addr() {
            assert!(
                server.retire_bound_checks > before,
                "the bound is checked in the deadline that retired an ID"
            );
            break;
        }
        transmit(server, at);
    }
}

#[test]
fn a_migration_to_a_new_path_and_back_reports_each_change_of_the_peer_reset_tokens() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (seq, _, token) = pair.server.conn().sources.cids.peer.ids()[1];
    assert_eq!(seq, 1);
    let first = (client_addr(), token.unwrap());
    let ids = [pair.client.conn().remote_cid(), spare_server_id(&pair)];
    let mut reported = Vec::new();
    // Retire Prior To 1 moves the server to the client's ID 1.
    let retire = client_packet(&pair, 10, None, None, &[client_id(2, 1)]);
    // The client moves under another server ID; the old path, validated, becomes the alternate
    // path and keeps ID 1, and the new one takes ID 2.
    let moved = client_packet(
        &pair,
        11,
        Some(ids[1]),
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    // Before the new path is validated, the client comes back to the old one, which the
    // connection returns to without validating it again: it drops the new path and retires ID 2.
    let back = client_packet(
        &pair,
        12,
        Some(ids[0]),
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    // The client gives the server ID 3 and moves again; this time it answers the challenge, and
    // the validation drops the old path, which retires ID 1.
    let again = client_packet(
        &pair,
        13,
        Some(ids[1]),
        None,
        &[client_id(3, 1), Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), retire);
    reported.extend(token_events(server));
    transmit(server, now);
    reported.extend(token_events(server));
    deliver(server, now, stranger(), moved);
    reported.extend(token_events(server));
    transmit(server, now);
    reported.extend(token_events(server));
    deliver(server, now, client_addr(), back);
    assert_eq!(server.remote_address(), client_addr());
    assert!(server.alt.is_none(), "the new path is dropped");
    reported.extend(token_events(server));
    transmit(server, now);
    reported.extend(token_events(server));
    deliver(server, now, stranger(), again);
    reported.extend(token_events(server));
    let sent = transmit(server, now);
    reported.extend(token_events(server));
    let data = challenge_to(server, &sent, stranger()).expect("a challenge to the new address");
    let response = client_packet(
        &pair,
        14,
        Some(ids[1]),
        None,
        &[Frame::PathResponse(data), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::Migrated { remote: stranger() })]
    );
    assert!(server.alt.is_none(), "the old path is dropped");
    reported.extend(token_events(server));
    transmit(server, now);
    reported.extend(token_events(server));
    let second = (stranger(), ResetToken([2; 16]));
    let third = (stranger(), ResetToken([3; 16]));
    assert_eq!(
        reported,
        [
            // ID 1 counts once a packet went out with it.
            tokens(Some(first), None),
            // The move: ID 2 does not count yet, ID 1 goes on at the old address.
            tokens(None, Some(first)),
            tokens(Some(second), Some(first)),
            // Back on the old path, without the new one.
            tokens(Some(first), None),
            // The second move, then its validation drops the old path.
            tokens(None, Some(first)),
            tokens(Some(third), Some(first)),
            tokens(Some(third), None),
        ]
    );
}

#[test]
fn a_move_to_a_probed_address_reports_the_swapped_peer_reset_tokens() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (seq, _, token) = pair.server.conn().sources.cids.peer.ids()[1];
    assert_eq!(seq, 1);
    let first = (client_addr(), token.unwrap());
    let second = (stranger(), ResetToken([2; 16]));
    let spare = spare_server_id(&pair);
    // Retire Prior To 1 moves the server to the client's ID 1 and leaves ID 2 unused.
    let retire = client_packet(&pair, 10, None, None, &[client_id(2, 1)]);
    // A probe under a spare server ID makes the new address the alternate path, with ID 2.
    let probe = client_packet(
        &pair,
        11,
        Some(spare),
        None,
        &[Frame::PathChallenge([7; 8]), Frame::Padding { len: 1200 }],
    );
    // The client then moves there before the server validated it: the connection swaps the two
    // paths and their IDs, and the old path, validated, stays as the alternate one.
    let moved = client_packet(
        &pair,
        12,
        Some(spare),
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let mut reported = Vec::new();
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), retire);
    transmit(server, now);
    reported.extend(token_events(server));
    deliver(server, now, stranger(), probe);
    assert_eq!(server.alt.map(|alt| alt.remote), Some(stranger()));
    reported.extend(token_events(server));
    transmit(server, now);
    reported.extend(token_events(server));
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    assert_eq!(server.alt.map(|alt| alt.remote), Some(client_addr()));
    reported.extend(token_events(server));
    let sent = transmit(server, now);
    reported.extend(token_events(server));
    let data = challenge_to(server, &sent, stranger()).expect("a challenge to the new address");
    let response = client_packet(
        &pair,
        13,
        Some(spare),
        None,
        &[Frame::PathResponse(data), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    assert!(server.alt.is_none(), "the old path is dropped");
    reported.extend(token_events(server));
    assert_eq!(
        reported,
        [
            tokens(Some(first), None),
            // ID 2 counts once the answer to the probe went out with it.
            tokens(Some(first), Some(second)),
            // The move swaps the paths, each with the ID it already used.
            tokens(Some(second), Some(first)),
            // The validation drops the old path.
            tokens(Some(second), None),
        ]
    );
}

#[test]
fn a_rebinding_before_a_move_is_validated_reports_the_new_address_with_the_same_token() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (seq, _, token) = pair.server.conn().sources.cids.peer.ids()[1];
    assert_eq!(seq, 1);
    let first = (client_addr(), token.unwrap());
    let second = |at| (at, ResetToken([2; 16]));
    let spare = spare_server_id(&pair);
    // Retire Prior To 1 moves the server to the client's ID 1 and leaves ID 2 unused.
    let retire = client_packet(&pair, 10, None, None, &[client_id(2, 1)]);
    // A move under a spare server ID gives the new address ID 2, and the old path, validated,
    // keeps ID 1 as the alternate path.
    let moved = client_packet(
        &pair,
        11,
        Some(spare),
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    // Before the server validated it, a NAT rebinding moves the client again under the same
    // server ID: the new address keeps ID 2, and the validated old path stays the alternate one.
    let rebound = client_packet(
        &pair,
        12,
        Some(spare),
        None,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let mut reported = Vec::new();
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), retire);
    transmit(server, now);
    reported.extend(token_events(server));
    deliver(server, now, stranger(), moved);
    reported.extend(token_events(server));
    transmit(server, now);
    reported.extend(token_events(server));
    deliver(server, now, third_address(), rebound);
    assert_eq!(server.remote_address(), third_address());
    assert_eq!(
        server.alt.map(|alt| alt.remote),
        Some(client_addr()),
        "the old path stays the alternate one"
    );
    reported.extend(token_events(server));
    let sent = transmit(server, now);
    reported.extend(token_events(server));
    let data =
        challenge_to(server, &sent, third_address()).expect("a challenge to the new address");
    let response = client_packet(
        &pair,
        13,
        Some(spare),
        None,
        &[Frame::PathResponse(data), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, third_address(), response);
    assert!(server.alt.is_none(), "the old path is dropped");
    reported.extend(token_events(server));
    assert_eq!(
        reported,
        [
            tokens(Some(first), None),
            // The move: ID 2 does not count yet, ID 1 goes on at the old address.
            tokens(None, Some(first)),
            tokens(Some(second(stranger())), Some(first)),
            // The rebinding changes only the address of ID 2.
            tokens(Some(second(third_address())), Some(first)),
            // The validation drops the old path.
            tokens(Some(second(third_address())), None),
        ]
    );
}

#[test]
fn retirements_by_path_changes_close_the_connection_in_the_deadline_that_passes_the_bound() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    // The client alternates between two server IDs and two addresses, so each move is under a new
    // ID: the server moves to the client's next ID and keeps the old one for the old path.
    let ids = [pair.client.conn().remote_cid(), spare_server_id(&pair)];
    let addrs = [client_addr(), stranger()];
    // Four moves, each validated, whose validations drop the old paths and retire the client's
    // IDs 0 to 3: as many retirements without acknowledgment as twice the
    // active_connection_id_limit of 2. Each move but the first carries the client's next ID.
    for round in 1..=4u8 {
        let to = addrs[usize::from(round % 2)];
        let dcid = ids[usize::from(round % 2)];
        let mut frames = vec![Frame::Ping, Frame::Padding { len: 1200 }];
        if round > 1 {
            frames.insert(0, client_id(round, 0));
        }
        let ahead = u64::from(round) * 2;
        let moved = client_packet(&pair, ahead, Some(dcid), None, &frames);
        let server = pair.server.conn_mut();
        deliver(server, now, to, moved);
        assert_eq!(server.remote_address(), to, "move {round}");
        let sent = transmit(server, now);
        let data = challenge_to(server, &sent, to).expect("a challenge to the new address");
        let response = client_packet(
            &pair,
            ahead + 1,
            Some(dcid),
            None,
            &[Frame::PathResponse(data), Frame::Padding { len: 1200 }],
        );
        let server = pair.server.conn_mut();
        deliver(server, now, to, response);
        assert_eq!(
            events(server),
            [ConnEvent::Path(PathEvent::Migrated { remote: to })],
            "move {round}"
        );
        assert_eq!(server.state, State::Open, "move {round}");
        transmit(server, now);
    }
    // A fifth move, to the client's ID 5, goes unanswered: the deadline that fails its validation
    // returns the connection to the old path and retires ID 5, a fifth retirement.
    let moved = client_packet(
        &pair,
        10,
        Some(ids[1]),
        None,
        &[client_id(5, 0), Frame::Ping, Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    let fails_at = server.sources.path.slots[CURRENT]
        .validation
        .expect("the new path is validated")
        .deadline;
    transmit(server, now);
    let mut served = Vec::new();
    while server.remote_address() == stranger() {
        let at = server.next_deadline().expect("a deadline");
        assert!(at <= now + LIMIT, "validation never failed: {served:?}");
        assert_eq!(server.state, State::Open, "closed early: {served:?}");
        server.on_deadline(at, None);
        served.push(at);
        if server.remote_address() == stranger() {
            transmit(server, at);
        }
    }
    assert_eq!(served.last(), Some(&fails_at), "{served:?}");
    assert_ne!(
        server.state,
        State::Open,
        "the deadline that returns to the old path and retires ID 5 closes the connection"
    );
    assert!(
        events(server)
            .iter()
            .any(transport_close(TransportErrorCode::PROTOCOL_VIOLATION)),
        "too many connection IDs retired without acknowledgment"
    );
}

#[test]
fn a_connection_that_closes_while_waiting_for_a_peer_id_drains_without_a_close() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    leave_the_server_waiting(&mut pair);
    let server = pair.server.conn_mut();
    server.close(now, AppCode(VarInt::from_u32(7)), Bytes::new());
    assert!(
        matches!(server.state, State::Draining { .. }),
        "no ID to put in a CONNECTION_CLOSE: {:?}",
        server.state
    );
    assert_eq!(
        server.next_deadline(),
        Some(now + 3 * server.pto_interval())
    );
    assert!(transmit(server, now).is_empty());
    assert!(events(server).contains(&ConnEvent::Closed {
        reason: CloseReason::Application {
            code: AppCode(VarInt::from_u32(7)),
            reason: Bytes::new(),
        },
        initiator: Initiator::Local,
    }));
}

#[test]
fn a_validated_move_that_changed_only_the_port_keeps_the_window_and_the_rtt() {
    let (cwnd, srtt, pair) = migrate_after_congestion(rebound_port());
    let server = pair.server.conn();
    assert_eq!(server.cc.cwnd(), cwnd);
    assert_eq!(server.recovery.rtt().smoothed(), srtt);
}

#[test]
fn a_validated_move_to_a_new_ip_resets_the_window_and_the_rtt() {
    let (cwnd, srtt, pair) = migrate_after_congestion(stranger());
    let server = pair.server.conn();
    let initial = Cc::new(
        server.config.congestion_control(),
        &CcConfig::default(),
        server.mtu,
    )
    .unwrap()
    .cwnd();
    let initial_rtt = TransportConfig::default().initial_rtt();
    assert!(cwnd < initial, "{cwnd} after the collapse");
    assert_ne!(srtt, initial_rtt);
    assert_eq!(server.cc.cwnd(), initial);
    assert_eq!(server.recovery.rtt().smoothed(), initial_rtt);
}

#[test]
fn a_bbr3_controller_rebuilt_on_a_move_to_a_new_ip_is_seeded_and_ready_to_pace_at_once() {
    // A two-datagram initial window, which the handshake's bytes exceed.
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .initial_window(2)
            .bbr3(Bbr3Config {
                pace_initial_window: false,
                ..Bbr3Config::default()
            })
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let rebuilt = || {
        let mut before = 0;
        let (_, _, pair) = migrate_after_congestion_in(&setup, stranger(), |server| {
            before = server.cc.bbr3().rng();
        });
        let cc = &pair.server.conn().cc;
        // C.total_sent survives the move, so the new controller is ready to pace at once; the
        // connection paces from the new path's first RTT sample, as mvfst does from the rebuilt
        // controller's first control update.
        assert!(cc.pacing_ready());
        (before, cc.bbr3().rng())
    };
    let (before, after) = rebuilt();
    assert_ne!(
        after, before,
        "a fresh draw from the connection's generator"
    );
    assert_eq!(
        rebuilt(),
        (before, after),
        "reproducible from the connection's seed"
    );
}

#[test]
fn a_bbr3_controller_rebuilt_on_a_move_paces_before_the_new_paths_first_sample() {
    // The setup above, at the default and with the initial window unpaced.
    let moved = |pace_initial_window| {
        let setup = Setup {
            server_transport: TransportConfig::builder()
                .congestion_control(CongestionControl::Bbr3)
                .pacing(true)
                .initial_window(2)
                .bbr3(Bbr3Config {
                    pace_initial_window,
                    ..Bbr3Config::default()
                })
                .build()
                .unwrap(),
            ..Setup::default()
        };
        let (_, _, pair) = migrate_after_congestion_in(&setup, stranger(), |_| {});
        pair
    };
    let pair = moved(true);
    let server = pair.server.conn();
    assert_eq!(server.recovery.rtt().first_sample_time(), None);
    assert!(
        server.pacing_active(),
        "the rebuilt controller paces at once"
    );
    // Unpaced, the connection waits for the new path's first RTT sample, though the controller
    // is ready.
    let pair = moved(false);
    let server = pair.server.conn();
    assert_eq!(server.recovery.rtt().first_sample_time(), None);
    assert!(server.cc.pacing_ready());
    assert!(!server.pacing_active());
}

#[test]
fn a_bbr3_controller_rebuilt_on_a_move_to_a_new_ip_keeps_its_switches() {
    let switches = Bbr3Config {
        spurious_undo: false,
        startup_loss_exit: true,
        inflight_longterm_cap: false,
        short_term_model: true,
        pace_initial_window: false,
        ack_aggregation_in_startup: false,
        reno_coexistence: false,
        precautionary_probing: false,
        rules: Bbr3Rules::Mvfst,
    };
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .bbr3(switches)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let mut before = None;
    let mut seed = None;
    let (_, _, pair) = migrate_after_congestion_in(&setup, stranger(), |server| {
        before = Some(server.cc.bbr3().config());
        seed = Some(server.cc.bbr3().rng());
    });
    let cc = &pair.server.conn().cc;
    assert_ne!(Some(cc.bbr3().rng()), seed, "a rebuilt controller");
    assert_eq!(before, Some(switches));
    assert_eq!(cc.bbr3().config(), switches);
}

#[test]
fn bbr3_takes_the_pacing_granularity_and_the_build_horizon_at_creation_and_after_a_move() {
    let tick = Duration::from_micros(200);
    let horizon = Duration::from_millis(2);
    let setup = Setup::default().transport(
        TransportConfig::builder()
            .congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .pacing_granularity(tick)
            .build()
            .unwrap(),
    );
    let mut config = setup.pair();
    config.endpoint = EndpointConfig::builder([7; 32])
        .build_horizon(horizon)
        .build()
        .unwrap();
    config.release_horizon = horizon;
    let mut created = None;
    let (_, _, pair) = migrate_after_congestion_with(config, stranger(), |server| {
        let bbr = server.cc.bbr3();
        // The offload budget: three send quanta plus the pacing rate times the 2 ms horizon.
        let rate = server.cc.pacing_rate(Duration::ZERO).get();
        assert_eq!(
            bbr.offload_budget(),
            3 * bbr.send_quantum() + rate * 2 / 1000
        );
        created = Some(bbr.pacing_inputs());
    });
    assert_eq!(created, Some((tick, horizon)));
    assert_eq!(
        pair.server.conn().cc.bbr3().pacing_inputs(),
        (tick, horizon),
        "the rebuilt controller"
    );
}

#[test]
fn a_validated_move_to_a_new_ip_restarts_the_configured_window_and_the_pacer() {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .initial_window(4)
            .min_window(3)
            .pacing(true)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let (cwnd, _, pair) = migrate_after_congestion_in(&setup, stranger(), |server| {
        // The old path's pacer runs a megabyte ahead of now.
        server.pacer.on_paced(server.now, 1 << 20);
    });
    let server = pair.server.conn();
    let mss = u64::from(server.mtu);
    assert_eq!(
        cwnd,
        3 * mss,
        "the configured minimum window after the collapse"
    );
    assert_eq!(server.cc.cwnd(), 4 * mss, "the configured initial window");
    assert_eq!(server.pacer.next_release(pair.now), pair.now);
    // The idle server's last attempt before the move left the old window underused, which does
    // not carry over to the new one.
    assert_eq!(server.app_limited, 0);
}

#[test]
fn a_validated_move_to_a_new_ip_keeps_the_pacing_cap_the_burst_program_and_the_bursts() {
    let setup = Setup {
        server_transport: TransportConfig::builder().pacing(true).build().unwrap(),
        ..Setup::default()
    };
    let cap = NonZeroU64::new(20_000).unwrap();
    let program = BurstProgram::new(30_000, 100_000, 1, 28, 10_000).unwrap();
    let (_, _, pair) = migrate_after_congestion_in(&setup, stranger(), |server| {
        assert_eq!(server.set_pacing_cap(Some(cap)), Ok(()));
        assert_eq!(server.set_burst_program(Some(program)), Ok(()));
        assert_eq!(server.set_pacing_bursts(7, 9), Ok(()));
    });
    let server = pair.server.conn();
    let rate = server.cc.pacing_rate(server.recovery.rtt().smoothed());
    assert!(rate > cap, "the new controller's {rate} B/s");
    let bursts = Bursts {
        granularity: server.config.pacing_granularity(),
        min: 7,
        max: 9,
        credit: server.config.pacing_burst_credit(),
    };
    let capped = Pacer::new(server.mtu, bursts, cap);
    let runs = |p: &Pacer| (p.burst(), p.run_time());
    assert_eq!(runs(&server.pacer), runs(&capped));
    assert!(server.pacer.balance().is_some());
}

#[test]
fn a_bbr3_controller_rebuilt_on_a_move_to_a_new_ip_keeps_the_throttle_buckets_bound() {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let (_, _, pair) = migrate_after_congestion_in(&setup, stranger(), |server| {
        let bucket = ThrottleBucket {
            rate: 50_000,
            tokens: 0,
            at: server.now,
            burst: 100_000,
        };
        server.set_throttle_bucket(Some(bucket));
    });
    assert_eq!(pair.server.conn().cc.bbr3().bw_cap(), 50_000);
}

#[test]
fn after_the_reset_the_old_paths_acknowledgments_and_losses_leave_the_new_window_alone() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let (mut data, mut finished) = (Bytes::from(pattern(1 << 16)), false);
    push(server, id, &mut data, &mut finished);
    let first_old = server.recovery.space(Space::Data).next_pn();
    let old = transmit(server, now);
    assert!(old.len() > 4, "{} datagrams on the old path", old.len());

    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let sent = transmit(server, now);
    let challenge =
        challenge_to(server, &sent, stranger()).expect("a challenge to the new address");
    let response = from_client(
        &pair,
        11,
        &[Frame::PathResponse(challenge), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::Migrated { remote: stranger() })]
    );
    let first_new = server.recovery.space(Space::Data).next_pn();
    let new = transmit(server, now);
    let last_new = server.recovery.space(Space::Data).next_pn() - 1;
    let fresh = server.cc.cwnd();
    let new_bytes: u64 = new.iter().map(|datagram| datagram.data.len() as u64).sum();

    // As RFC 9000 requires, an acknowledgment of the old path's first packets alone does not grow
    // the new window.
    let ack = client_packet(&pair, 12, None, Some(first_old..=first_old + 2), &[]);
    let server = pair.server.conn_mut();
    deliver(server, now + Duration::from_millis(10), stranger(), ack);
    assert_eq!(server.cc.cwnd(), fresh);

    // Once the client acknowledges the new packets, the rest of the old flight is declared lost,
    // which is not a congestion event on the new path: its window grows in slow start by the new
    // packets alone.
    let lost = server.stats().lost_packets;
    let ack = client_packet(&pair, 13, None, Some(first_new..=last_new), &[]);
    let server = pair.server.conn_mut();
    deliver(server, now + Duration::from_millis(20), stranger(), ack);
    assert!(server.stats().lost_packets > lost, "the old flight is lost");
    assert_eq!(server.cc.ssthresh(), u64::MAX);
    assert_eq!(server.cc.cwnd(), fresh + new_bytes);
}

#[test]
fn after_the_reset_an_acknowledgment_of_a_packet_sent_on_the_old_path_gives_no_rtt_sample() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let server = pair.server.conn_mut();
    server.ping();
    let old = transmit(server, now);
    assert!(
        old.iter()
            .all(|datagram| datagram.meta.dst == client_addr())
    );
    let old_pn = server.recovery.space(Space::Data).next_pn() - 1;
    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let sent = transmit(server, now);
    let data = challenge_to(server, &sent, stranger()).expect("a challenge to the new address");
    let response = from_client(
        &pair,
        11,
        &[Frame::PathResponse(data), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    let initial_rtt = TransportConfig::default().initial_rtt();
    assert_eq!(server.recovery.rtt().smoothed(), initial_rtt, "reset");
    let ack = client_packet(&pair, 12, None, Some(old_pn..=old_pn), &[]);
    let server = pair.server.conn_mut();
    deliver(server, now + Duration::from_millis(50), stranger(), ack);
    assert_eq!(server.recovery.rtt().smoothed(), initial_rtt);
}

/// Returns the stream byte ranges of the STREAM frames among `sent` that went to `to`, in order.
fn stream_data_to(conn: &Connection, sent: &[SentDatagram], to: SocketAddr) -> Vec<Range<u64>> {
    sent.iter()
        .filter(|datagram| datagram.meta.dst == to)
        .flat_map(|datagram| open_own_one_rtt(conn, &datagram.data))
        .flat_map(|plaintext| {
            Frames::new(&plaintext)
                .filter_map(|frame| match frame.unwrap() {
                    Frame::Stream { offset, data, .. } => {
                        let start = offset.into_inner();
                        Some(start..start + data.len() as u64)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn after_the_reset_packets_still_in_flight_on_the_old_path_do_not_hold_back_the_new_window() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let (mut data, mut finished) = (Bytes::from(pattern(1 << 16)), false);
    push(server, id, &mut data, &mut finished);
    assert!(finished, "the stream stages every byte");
    let old = transmit(server, now);
    let old_data = stream_data_to(server, &old, client_addr());
    let old_end = old_data.last().expect("stream data on the old path").end;
    let window = server.cc.cwnd();
    assert!(
        server.recovery.bytes_in_flight() >= window,
        "the old path's window is full"
    );

    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let sent = transmit(server, now);
    assert!(
        stream_data_to(server, &sent, stranger()).is_empty(),
        "no data goes before validation while the window is full"
    );
    let challenge =
        challenge_to(server, &sent, stranger()).expect("a challenge to the new address");
    let response = from_client(
        &pair,
        11,
        &[Frame::PathResponse(challenge), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::Migrated { remote: stranger() })]
    );

    // As RFC 9000 requires, the old path's unacknowledged flight does not count against the new
    // path's window.
    let first_new = server.recovery.space(Space::Data).next_pn();
    let new = transmit(server, now);
    let fresh = server.cc.cwnd();
    let to_new: u64 = new
        .iter()
        .filter(|datagram| datagram.meta.dst == stranger())
        .map(|datagram| datagram.data.len() as u64)
        .sum();
    assert!(
        to_new + u64::from(MIN_DATAGRAM) > fresh && to_new < fresh + u64::from(MIN_DATAGRAM),
        "{to_new} bytes went to the new address under a fresh window of {fresh}"
    );
    let new_data = stream_data_to(server, &new, stranger());
    assert_eq!(new_data.first().map(|range| range.start), Some(old_end));

    // The old flight is still tracked: once the client acknowledges only the new packets, it is
    // declared lost and its data goes again, on the new path.
    let last_new = server.recovery.space(Space::Data).next_pn() - 1;
    let ack = client_packet(&pair, 12, None, Some(first_new..=last_new), &[]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), ack);
    let again = transmit(server, now);
    assert_eq!(
        stream_data_to(server, &again, stranger())
            .first()
            .map(|range| range.start),
        Some(0)
    );
    assert!(again.iter().all(|datagram| datagram.meta.dst == stranger()));
}

#[test]
fn after_the_reset_responses_sent_to_the_old_address_count_neither_in_flight_nor_for_the_rtt() {
    let (_, _, mut pair) = migrate_after_congestion(stranger());
    let now = pair.now;
    let server = pair.server.conn_mut();
    transmit(server, now);
    let in_flight = server.recovery.bytes_in_flight();
    let tracked = server.recovery.space(Space::Data).bytes_in_flight();
    let initial_rtt = TransportConfig::default().initial_rtt();
    assert_eq!(server.recovery.rtt().smoothed(), initial_rtt, "reset");

    // The client probes from its old address, and the server answers there first.
    let probe = from_client(
        &pair,
        12,
        &[Frame::PathChallenge([9; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), probe);
    let response_pn = server.recovery.space(Space::Data).next_pn();
    let sent = transmit(server, now);
    assert_eq!(sent[0].meta.dst, client_addr());
    assert_eq!(
        path_frames(server, &sent[0].data),
        [PathFrame::Response([9; 8])]
    );
    let size = sent[0].data.len() as u64;
    assert!(size >= u64::from(MIN_DATAGRAM), "{size}");
    // It goes on the old path, so the new path's window and RTT estimate do not count it, as
    // RFC 9000 requires, though loss detection tracks it.
    assert_eq!(server.recovery.bytes_in_flight(), in_flight);
    assert_eq!(
        server.recovery.space(Space::Data).bytes_in_flight(),
        tracked + size
    );
    let ack = client_packet(&pair, 13, None, Some(response_pn..=response_pn), &[]);
    let server = pair.server.conn_mut();
    deliver(server, now + Duration::from_millis(5), stranger(), ack);
    assert_eq!(server.recovery.rtt().smoothed(), initial_rtt);

    // A second response, never acknowledged, is declared lost once four later packets to the
    // new address are acknowledged, after which both counts of bytes in flight are zero.
    let probe = from_client(
        &pair,
        14,
        &[Frame::PathChallenge([10; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), probe);
    let sent = transmit(server, now);
    assert_eq!(
        path_frames(server, &sent[0].data),
        [PathFrame::Response([10; 8])]
    );
    let first_ping = server.recovery.space(Space::Data).next_pn();
    for _ in 0..4 {
        server.ping();
        transmit(server, now);
    }
    let last_ping = server.recovery.space(Space::Data).next_pn() - 1;
    assert_eq!(last_ping - first_ping, 3, "one packet per ping");
    let ack = client_packet(&pair, 15, None, Some(first_ping..=last_ping), &[]);
    let server = pair.server.conn_mut();
    deliver(server, now + Duration::from_millis(10), stranger(), ack);
    assert_eq!(server.recovery.space(Space::Data).bytes_in_flight(), 0);
    assert_eq!(server.recovery.bytes_in_flight(), 0);
}

#[test]
fn after_the_reset_an_acknowledged_response_to_the_old_address_takes_nothing_from_window_growth() {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .congestion_control(CongestionControl::NewReno)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let (_, _, mut pair) = migrate_after_congestion_in(&setup, stranger(), |_| {});
    let now = pair.now;
    let server = pair.server.conn_mut();
    transmit(server, now);
    assert_eq!(
        server.recovery.bytes_in_flight(),
        0,
        "nothing on the new path yet"
    );

    // The client probes from its old address, and the server answers there.
    let probe = from_client(
        &pair,
        12,
        &[Frame::PathChallenge([9; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), probe);
    let response_pn = server.recovery.space(Space::Data).next_pn();
    let sent = transmit(server, now);
    assert_eq!(sent[0].meta.dst, client_addr());
    assert_eq!(
        path_frames(server, &sent[0].data),
        [PathFrame::Response([9; 8])]
    );
    assert_eq!(server.recovery.bytes_in_flight(), 0, "an ACK at most");

    // A recovery period on the new path begins after the response went, and a window of new
    // data follows it there.
    let start = now + Duration::from_millis(1);
    server
        .cc
        .on_congestion_event(start, now, CongestionSignal::Loss);
    let window = server.cc.cwnd();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let (mut data, mut finished) = (Bytes::from(pattern(1 << 16)), false);
    push(server, id, &mut data, &mut finished);
    let new = transmit(server, now + Duration::from_millis(2));
    let last_new = server.recovery.space(Space::Data).next_pn() - 1;
    let new_bytes: u64 = new.iter().map(|datagram| datagram.data.len() as u64).sum();
    assert_eq!(new_bytes, window, "the new data fills the window exactly");

    // One ACK covers the response, sent within the recovery period, and the new data, sent
    // after it. Only packets on the new path count, so the new data alone grows the window by
    // one datagram.
    let ack = client_packet(&pair, 13, None, Some(response_pn..=last_new), &[]);
    let server = pair.server.conn_mut();
    deliver(server, now + Duration::from_millis(10), stranger(), ack);
    assert_eq!(server.cc.cwnd(), window + u64::from(server.mtu));
}

#[test]
fn after_the_reset_a_response_sent_to_the_old_address_leaves_the_bbr3_controller_alone() {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let (_, _, mut pair) = migrate_after_congestion_in(&setup, stranger(), |_| {});
    let now = pair.now;
    let server = pair.server.conn_mut();
    transmit(server, now);
    assert_eq!(
        server.recovery.bytes_in_flight(),
        0,
        "nothing on the new path yet"
    );

    // The client probes from its old address a little later, and the server answers there in a
    // full-size datagram, which is in flight on the old path.
    let later = now + Duration::from_millis(5);
    let probe = from_client(
        &pair,
        12,
        &[Frame::PathChallenge([9; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, later, client_addr(), probe);
    let before = format!("{:?}", server.cc);
    let sent = transmit(server, later);
    let old: Vec<_> = sent
        .iter()
        .filter(|datagram| datagram.meta.dst == client_addr())
        .collect();
    assert_eq!(old.len(), 1, "{} datagrams", sent.len());
    assert_eq!(
        path_frames(server, &old[0].data),
        [PathFrame::Response([9; 8])]
    );
    assert!(old[0].data.len() >= 1200, "{}", old[0].data.len());
    assert_eq!(
        server.recovery.bytes_in_flight(),
        0,
        "nothing went in flight on the new path"
    );
    // RFC 9000 keeps packets sent on the old path out of the new path's congestion control, so
    // the response does not reach the controller, as a send or as a restart from idle.
    assert_eq!(format!("{:?}", server.cc), before);
}

#[test]
fn a_challenge_the_credit_kept_short_is_followed_by_a_full_size_one_once_validated() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping]);
    let credit = 3 * moved.len();
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let sent = transmit(server, now);
    let to_new: Vec<_> = sent
        .iter()
        .filter(|datagram| datagram.meta.dst == stranger())
        .collect();
    let bytes: usize = to_new.iter().map(|datagram| datagram.data.len()).sum();
    assert!(bytes <= credit, "{bytes} sent for {credit} of credit");
    let data = challenge_to(server, &sent, stranger()).expect("a challenge within the credit");
    let response = from_client(&pair, 11, &[Frame::PathResponse(data)]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::Migrated { remote: stranger() })]
    );
    let sent = transmit(server, now);
    let full = sent.iter().find(|datagram| {
        datagram.meta.dst == stranger()
            && path_frames(server, &datagram.data)
                .iter()
                .any(|frame| matches!(frame, PathFrame::Challenge(_)))
    });
    let full = full.expect("a second challenge");
    assert!(full.data.len() >= 1200, "{}", full.data.len());
}

#[test]
fn a_full_size_datagram_with_only_a_response_does_not_make_a_short_challenge_full_size() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let sent = transmit(server, now);
    let data = challenge_to(server, &sent, stranger()).expect("a challenge within the credit");
    assert!(
        sent.iter()
            .filter(|datagram| datagram.meta.dst == stranger())
            .all(|datagram| datagram.data.len() < 1200)
    );
    let challenge = from_client(
        &pair,
        11,
        &[Frame::PathChallenge([9; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), challenge);
    let sent = transmit(server, now);
    let answers: Vec<_> = sent
        .iter()
        .map(|datagram| (datagram.data.len(), path_frames(server, &datagram.data)))
        .filter(|(_, frames)| frames.contains(&PathFrame::Response([9; 8])))
        .collect();
    assert!(
        matches!(answers[..], [(len, ref frames)] if len >= 1200 && frames.len() == 1),
        "{answers:?}"
    );
    let response = from_client(&pair, 12, &[Frame::PathResponse(data)]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), response);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::Migrated { remote: stranger() })]
    );
    let sent = transmit(server, now);
    let full = sent.iter().find(|datagram| {
        datagram.meta.dst == stranger()
            && path_frames(server, &datagram.data)
                .iter()
                .any(|frame| matches!(frame, PathFrame::Challenge(_)))
    });
    let full = full.expect("a second challenge");
    assert!(full.data.len() >= 1200, "{}", full.data.len());
}

#[test]
fn an_unanswered_challenge_goes_again_after_a_pto_even_once_acknowledged_three_at_most() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let first_pn = server.recovery.space(Space::Data).next_pn();
    let pto = server.pto_interval();
    let sent = transmit(server, now);
    let first = challenge_to(server, &sent, stranger()).expect("a challenge");
    let largest = server.recovery.space(Space::Data).next_pn() - 1;
    // The client acknowledges the challenge's packet, and its PATH_RESPONSE is lost.
    let ack = client_packet(&pair, 11, None, Some(first_pn..=largest), &[]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), ack);
    let mut challenges = vec![(now, first)];
    let limit = now + LIMIT;
    while server.remote_address() == stranger() {
        let at = server.next_deadline().expect("a deadline");
        assert!(at <= limit, "validation never failed");
        server.on_deadline(at, None);
        let sent = transmit(server, at);
        challenges.extend(
            sent.iter()
                .filter(|datagram| datagram.meta.dst == stranger())
                .flat_map(|datagram| path_frames(server, &datagram.data))
                .filter_map(|frame| match frame {
                    PathFrame::Challenge(data) => Some((at, data)),
                    PathFrame::Response(_) => None,
                }),
        );
    }
    assert_eq!(challenges.len(), 3, "{challenges:?}");
    assert!(
        challenges[1].0 <= now + pto,
        "{challenges:?} with a PTO of {pto:?}"
    );
    let data: BTreeSet<_> = challenges.iter().map(|(_, data)| *data).collect();
    assert_eq!(data.len(), 3, "each challenge has its own data");
}

#[test]
fn eight_chances_to_challenge_send_three_distinct_challenges_within_one_deadline_any_one_answers() {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .ack_policy(every_other_packet())
            .build()
            .expect("a transport config"),
        ..Setup::default()
    };
    let mut pair = settled(&setup);
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    let validation = |server: &Connection| {
        server.sources.path.slots[CURRENT]
            .validation
            .expect("the new path is being validated")
    };
    let deadline = validation(server).deadline;
    // Eight transmits to the new address, spread over the validation's time: after the first,
    // each follows two full-size PINGs from the client, which the server acknowledges at once,
    // and the deadlines due by then, among them the challenges' retries.
    let mut challenges = Vec::new();
    let mut at = now;
    for chance in 0..8u32 {
        at = now + (deadline - now) * chance / 8;
        if chance > 0 {
            let pings = [0, 1].map(|n| {
                from_client(
                    &pair,
                    10 + 2 * u64::from(chance) + n,
                    &[Frame::Ping, Frame::Padding { len: 1200 }],
                )
            });
            let server = pair.server.conn_mut();
            for ping in pings {
                deliver(server, at, stranger(), ping);
            }
            if server.next_deadline().is_some_and(|due| due <= at) {
                server.on_deadline(at, None);
            }
        }
        let server = pair.server.conn_mut();
        let sent: Vec<_> = transmit(server, at)
            .into_iter()
            .filter(|datagram| datagram.meta.dst == stranger())
            .collect();
        assert!(!sent.is_empty(), "chance {chance} sent nothing");
        challenges.extend(
            sent.iter()
                .flat_map(|datagram| path_frames(server, &datagram.data))
                .filter_map(|frame| match frame {
                    PathFrame::Challenge(data) => Some(data),
                    PathFrame::Response(_) => None,
                }),
        );
        assert_eq!(
            validation(server).deadline,
            deadline,
            "after chance {chance}"
        );
    }
    assert_eq!(challenges.len(), CHALLENGES, "{challenges:?}");
    let data: BTreeSet<_> = challenges.iter().collect();
    assert_eq!(data.len(), CHALLENGES, "each challenge has its own data");

    let answer = from_client(&pair, 30, &[Frame::PathResponse(challenges[0])]);
    let server = pair.server.conn_mut();
    deliver(server, at, stranger(), answer);
    assert!(server.path.validated);
    assert_eq!(server.remote_address(), stranger());
    assert!(
        events(server).contains(&ConnEvent::Path(PathEvent::Migrated { remote: stranger() })),
        "the first challenge's answer validated the path"
    );
}

#[test]
fn a_new_address_that_fails_validation_sends_the_connection_back_to_the_validated_one() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    let limit = now + LIMIT;
    let mut at = now;
    while server.remote_address() == stranger() {
        transmit(server, at);
        at = server.next_deadline().expect("a deadline");
        assert!(at <= limit, "validation never failed");
        server.on_deadline(at, None);
    }
    assert_eq!(server.remote_address(), client_addr());
    assert!(server.path.validated);
    assert_eq!(
        events(server),
        [ConnEvent::Path(PathEvent::ValidationFailed {
            remote: stranger()
        })]
    );
}

/// Returns the path events of `counters`: paths added, validations that succeeded and failed,
/// and migrations.
fn path_counts(counters: ConnCounters) -> (u32, u32, u32, u32) {
    (
        counters.paths_added,
        counters.path_validations_succeeded,
        counters.path_validations_failed,
        counters.migrations,
    )
}

#[test]
fn each_side_counts_its_first_path() {
    let mut pair = settled(&Setup::default());
    assert_eq!(
        path_counts(pair.client.conn_mut().take_counters()),
        (1, 0, 0, 0)
    );
    assert_eq!(
        path_counts(pair.server.conn_mut().take_counters()),
        (1, 0, 0, 0)
    );
}

#[test]
fn a_move_counts_the_new_path_its_validation_and_the_migration() {
    let (_, _, mut pair) = migrate_after_congestion(stranger());
    assert_eq!(
        path_counts(pair.server.conn_mut().take_counters()),
        (2, 1, 0, 1),
        "the first path and the new one"
    );
}

#[test]
fn a_move_whose_validation_fails_counts_the_failure() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    server.take_counters();
    deliver(server, now, stranger(), moved);
    let limit = now + LIMIT;
    let mut at = now;
    while server.remote_address() == stranger() {
        transmit(server, at);
        at = server.next_deadline().expect("a deadline");
        assert!(at <= limit, "validation never failed");
        server.on_deadline(at, None);
    }
    // The previous address, challenged when the client left it, was validated already.
    assert_eq!(path_counts(server.take_counters()), (1, 0, 1, 1));
}

#[test]
fn a_probe_from_a_new_address_counts_a_path_without_a_migration() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let probe = from_client(
        &pair,
        10,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let server = pair.server.conn_mut();
    server.take_counters();
    deliver(server, now, stranger(), probe);
    assert_eq!(path_counts(server.take_counters()), (1, 0, 0, 0));
}

#[test]
fn a_move_to_a_probed_address_counts_the_migration_but_not_the_path_again() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let probe = from_client(
        &pair,
        10,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let moved = from_client(&pair, 11, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    server.take_counters();
    deliver(server, now, stranger(), probe);
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    assert_eq!(path_counts(server.take_counters()), (1, 0, 0, 1));
}

#[test]
fn a_move_back_to_the_previous_validated_address_counts_a_second_migration() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping]);
    let back = from_client(&pair, 11, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    server.take_counters();
    deliver(server, now, stranger(), moved);
    deliver(server, now, client_addr(), back);
    assert_eq!(server.remote_address(), client_addr());
    assert_eq!(path_counts(server.take_counters()), (1, 0, 0, 2));
}

#[test]
fn a_second_move_before_validation_keeps_the_last_validated_address_to_return_to() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let rebound = from_client(&pair, 10, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let moved = from_client(&pair, 11, &[Frame::Ping, Frame::Padding { len: 1200 }]);
    let server = pair.server.conn_mut();
    deliver(server, now, rebound_port(), rebound);
    transmit(server, now);
    // The client moves on a PTO later, so the old path's challenge times out first, and every
    // challenge goes unanswered.
    let later = now + server.pto_interval();
    deliver(server, later, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    let limit = later + LIMIT;
    let mut at = later;
    while server.remote_address() == stranger() {
        transmit(server, at);
        let Some(next) = server.next_deadline() else {
            break;
        };
        at = next;
        assert!(at <= limit, "validation never failed");
        server.on_deadline(at, None);
    }
    assert_eq!(
        server.remote_address(),
        client_addr(),
        "back to the last validated address, as RFC 9000 requires"
    );
    assert!(
        events(server).contains(&ConnEvent::Path(PathEvent::ValidationFailed {
            remote: stranger()
        }))
    );
}

#[test]
fn a_reordered_packet_from_the_previous_address_does_not_move_the_connection_back() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let late = from_client(&pair, 5, &[Frame::Ping]);
    let moved = from_client(&pair, 10, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    assert_eq!(deliver(server, now, client_addr(), late).packets, 1);
    assert_eq!(server.remote_address(), stranger());
}

#[test]
fn the_connection_follows_the_highest_non_probing_packet_whatever_probes_came_between() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let ping = from_client(&pair, 10, &[Frame::Ping]);
    let probe = from_client(
        &pair,
        30,
        &[Frame::PathChallenge([3; 8]), Frame::Padding { len: 1200 }],
    );
    let moved = from_client(&pair, 20, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), ping);
    deliver(server, now, stranger(), probe);
    assert_eq!(
        server.remote_address(),
        client_addr(),
        "a probe moves nothing"
    );
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
}

#[test]
fn the_newest_packet_from_the_previous_validated_address_moves_the_connection_back_at_once() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let moved = from_client(&pair, 10, &[Frame::Ping]);
    let back = from_client(&pair, 11, &[Frame::Ping]);
    let server = pair.server.conn_mut();
    deliver(server, now, stranger(), moved);
    assert_eq!(server.remote_address(), stranger());
    deliver(server, now, client_addr(), back);
    assert_eq!(server.remote_address(), client_addr());
    assert!(server.path.validated);
    let sent = transmit(server, now);
    assert_eq!(challenge_to(server, &sent, client_addr()), None);
    assert!(
        sent.iter()
            .all(|datagram| datagram.meta.dst == client_addr())
    );
    assert!(events(server).is_empty());
}

#[test]
fn a_transfer_survives_a_nat_rebinding_of_the_client() {
    let mut pair = settled(&Setup::default());
    bulk_both_ways(&mut pair, 1 << 16);
    pair.client.addr = rebound_port();
    bulk_both_ways(&mut pair, 1 << 18);
    assert_eq!(pair.server.conn().remote_address(), rebound_port());
    assert!(
        pair.server.has_event(&ConnEvent::Path(PathEvent::Migrated {
            remote: rebound_port()
        })),
        "{:?}",
        pair.server.events
    );
}

/// Parses a packet's `plaintext` into frames, each with its first byte, which holds a STREAM
/// frame's type bits.
fn typed_frames(plaintext: &[u8]) -> Vec<(u8, Frame<'_>)> {
    let mut out = Vec::new();
    let mut rest = plaintext;
    while let Some(&ty) = rest.first() {
        let frame = Frames::new(rest)
            .next()
            .expect("a frame")
            .expect("a frame it wrote");
        let len = match frame {
            // A STREAM frame ends with its data, whether or not it has a Length field.
            Frame::Stream { data, .. } => data.as_ptr().addr() + data.len() - rest.as_ptr().addr(),
            ref other => other.encoded_len(),
        };
        out.push((ty, frame));
        rest = &rest[len..];
    }
    out
}

#[test]
fn full_packets_end_in_a_stream_frame_without_its_length_and_nothing_follows_one() {
    let mut pair = settled(&Setup::default());
    bulk_both_ways(&mut pair, 1 << 16);
    // After a NAT rebinding the server validates the new path with PATH_CHALLENGE frames among
    // its STREAM frames, in datagrams it pads to 1,200 bytes.
    pair.client.addr = rebound_port();
    bulk_both_ways(&mut pair, 1 << 16);
    let sent_bytes = pattern(1 << 16);
    let mut padded = 0;
    for (side, peer) in [("client", &pair.client), ("server", &pair.server)] {
        let conn = peer.conn();
        let mut full = 0;
        for (_, datagram) in &peer.sent {
            let size = datagram.data.len();
            let path = !path_frames(conn, &datagram.data).is_empty();
            for plaintext in open_own_one_rtt(conn, &datagram.data) {
                let frames = typed_frames(&plaintext);
                for (ty, frame) in &frames {
                    let Frame::Stream { offset, data, .. } = frame else {
                        continue;
                    };
                    // A frame without its length takes the rest of the packet as data, so
                    // anything written after it, PADDING included, would fail this comparison.
                    let at = usize::try_from(offset.into_inner()).unwrap();
                    assert!(
                        *data == &sent_bytes[at..at + data.len()],
                        "{side}: the STREAM frame at {at} carries other bytes than the stream's"
                    );
                    if ty & 0x02 == 0 {
                        assert!(!data.is_empty(), "{side}: no length and no data at {at}");
                        padded += usize::from(path && size == usize::from(MIN_DATAGRAM));
                    }
                }
                // The stream's last bytes may end before the end of the packet.
                let last_stream = frames
                    .iter()
                    .rev()
                    .find(|(_, frame)| matches!(frame, Frame::Stream { .. }));
                if size == usize::from(MIN_DATAGRAM)
                    && let Some((ty, Frame::Stream { fin: false, .. })) = last_stream
                {
                    assert_eq!(
                        ty & 0x02,
                        0,
                        "{side}: a full packet's last STREAM frame has its length"
                    );
                    full += 1;
                }
            }
        }
        assert!(full > 50, "{side}: only {full} full packets");
    }
    assert!(
        padded > 0,
        "no padded datagram holds a STREAM frame without its length"
    );
}

#[test]
fn before_confirmation_packets_from_a_stranger_address_are_dropped() {
    let (epoch, mut pair) = start(Setup::default().pair());
    assert!(pair.run_until(epoch + LIMIT, |pair| {
        pair.client.conn().has_keys(Space::Handshake)
    }));
    assert!(!pair.server.conn().handshake.confirmed);
    let now = pair.now;
    let frames = [Frame::Ping];
    let from_client =
        Forge::of(pair.client.conn(), Space::Handshake, 50, &frames).seal(pair.client.conn());
    let from_server =
        Forge::of(pair.server.conn(), Space::Handshake, 50, &frames).seal(pair.server.conn());
    let server = pair.server.conn_mut();
    let summary = deliver(server, now, stranger(), from_client.clone());
    assert_eq!((summary.packets, summary.dropped()), (0, 1), "server");
    assert_eq!(summary.dropped_for(PacketDrop::PeerAddressChange), 1);
    assert_eq!(deliver(server, now, client_addr(), from_client).packets, 1);
    let client = pair.client.conn_mut();
    let summary = deliver(client, now, stranger(), from_server.clone());
    assert_eq!((summary.packets, summary.dropped()), (0, 1), "client");
    assert_eq!(summary.dropped_for(PacketDrop::PeerAddressChange), 1);
    assert_eq!(deliver(client, now, server_addr(), from_server).packets, 1);
}

#[test]
fn a_client_never_takes_packets_from_another_address_than_the_servers() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let frames = [Frame::Ping];
    let packet = Forge::of(pair.server.conn(), Space::Data, 1000, &frames).seal(pair.server.conn());
    let client = pair.client.conn_mut();
    assert!(client.handshake.confirmed);
    assert_eq!(deliver(client, now, stranger(), packet.clone()).packets, 0);
    assert_eq!(deliver(client, now, server_addr(), packet).packets, 1);
}

fn key_update(policy: KeyUpdatePolicy) -> Arc<TransportConfig> {
    TransportConfig::builder()
        .key_update(policy)
        .build()
        .unwrap()
}

fn generation(conn: &Connection) -> u64 {
    conn.key_phases
        .as_ref()
        .map_or(0, |phases| phases.generation)
}

/// Returns a 1-RTT packet numbered `pn` that `sender` could send with its current write keys, under
/// Key Phase bit `phase`.
fn one_rtt(sender: &Connection, pn: u64, phase: bool) -> Vec<u8> {
    let mut buf = vec![0; 1500];
    let header = HeaderSpec::OneRtt {
        dcid: sender.remote_cid(),
        spin: false,
        key_phase: phase,
    };
    let mut w = PacketWriter::new(&mut buf, header, pn, 4, TAG_LEN).unwrap();
    w.frame(&Frame::Ping).unwrap();
    w.frame(&Frame::Padding { len: 30 }).unwrap();
    let layout = w.finish();
    let keys = &sender.spaces[Space::Data.index()]
        .keys
        .as_ref()
        .unwrap()
        .local;
    let job = SealJob {
        slot: SlotId(0),
        keys,
        pn,
        hdr_len: u16::try_from(layout.hdr_len).unwrap(),
        len: u16::try_from(layout.len).unwrap(),
    };
    InlineSealer.seal(job, &mut buf).unwrap();
    buf.truncate(layout.len);
    buf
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

fn closed_by(conn: &mut Connection, code: TransportErrorCode) -> bool {
    events(conn).iter().any(transport_close(code))
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

const ORDER: SendOrder = SendOrder {
    class: 1,
    urgency: 3,
    incremental: false,
    order: 0,
};

/// Pushes what the stream takes of `data`, then the FIN.
fn push(conn: &mut Connection, id: StreamId, data: &mut Bytes, finished: &mut bool) {
    if *finished {
        return;
    }
    let Ok(mut stream) = conn.stream(id) else {
        return;
    };
    if stream.send(data).is_ok() && data.is_empty() {
        stream.finish().unwrap();
        *finished = true;
    }
}

/// Reads every readable byte into `got`; returns whether a stream finished.
fn pull(conn: &mut Connection, got: &mut Vec<u8>) -> bool {
    let mut finished = false;
    while let Some((id, edge)) = conn.readiness().next() {
        if matches!(
            edge,
            StreamReady::Opened | StreamReady::Readable | StreamReady::Finished
        ) && let Ok(mut stream) = conn.stream(id)
        {
            let bytes: Vec<u8> = stream
                .readable()
                .segments()
                .flat_map(|segment| segment.to_vec())
                .collect();
            stream.consume(bytes.len()).unwrap();
            got.extend(bytes);
        }
        finished |= edge == StreamReady::Finished;
    }
    finished
}

/// Sends `len` bytes each way and runs the pair until both arrive whole.
fn bulk_both_ways(pair: &mut Pair, len: usize) {
    let up = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let down = pair.server.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let (mut to_server, mut to_client) = (Bytes::from(pattern(len)), Bytes::from(pattern(len)));
    let (mut up_sent, mut down_sent) = (false, false);
    let (mut at_server, mut at_client) = (Vec::new(), Vec::new());
    let (mut up_done, mut down_done) = (false, false);
    let limit = pair.now + 60 * LIMIT;
    while !(up_done && down_done) {
        push(pair.client.conn_mut(), up, &mut to_server, &mut up_sent);
        push(pair.server.conn_mut(), down, &mut to_client, &mut down_sent);
        pair.step();
        up_done |= pull(pair.server.conn_mut(), &mut at_server);
        down_done |= pull(pair.client.conn_mut(), &mut at_client);
        match pair.next_event() {
            Some(at) if at <= limit => pair.now = pair.now.max(at),
            _ => panic!("the transfer stalled"),
        }
    }
    assert!(at_server == pattern(len), "the upload arrived altered");
    assert!(at_client == pattern(len), "the download arrived altered");
}

/// Runs a bulk transfer each way with the sides' key update policies; returns the pair after
/// it went quiet.
fn bulk_with_updates(client: KeyUpdatePolicy, server: KeyUpdatePolicy) -> Pair {
    let setup = Setup {
        client_transport: key_update(client),
        server_transport: key_update(server),
        ..Setup::default()
    };
    let (_, mut pair) = handshake(setup.pair());
    bulk_both_ways(&mut pair, 1 << 20);
    let quiet = pair.now + Duration::from_secs(1);
    pair.run(quiet);
    for peer in [&pair.client, &pair.server] {
        assert!(
            !peer
                .events
                .iter()
                .any(|event| matches!(event, ConnEvent::Closed { .. })),
            "{:?}",
            peer.events
        );
    }
    pair
}

#[test]
fn the_client_updates_keys_in_the_middle_of_bulk_data_and_the_server_follows() {
    let pair = bulk_with_updates(KeyUpdatePolicy::Every(200), KeyUpdatePolicy::AtLimit);
    let (client, server) = (
        generation(pair.client.conn()),
        generation(pair.server.conn()),
    );
    assert!(client >= 2, "{client} updates");
    assert_eq!(server, client);
}

#[test]
fn the_server_updates_keys_in_the_middle_of_bulk_data_and_the_client_follows() {
    let pair = bulk_with_updates(KeyUpdatePolicy::AtLimit, KeyUpdatePolicy::Every(200));
    let (client, server) = (
        generation(pair.client.conn()),
        generation(pair.server.conn()),
    );
    assert!(server >= 2, "{server} updates");
    assert_eq!(client, server);
}

#[test]
fn a_key_update_waits_for_an_acknowledgment_in_the_current_phase_then_three_ptos() {
    let setup = Setup {
        client_transport: key_update(KeyUpdatePolicy::Every(1000)),
        ..Setup::default()
    };
    let mut pair = settled(&setup);
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    let set_sealed = |conn: &mut Connection, sealed| {
        conn.key_phases.as_mut().unwrap().sealed = sealed;
    };
    set_sealed(client, 998);
    let mut to_server = ping(client, now);
    assert_eq!(generation(client), 0, "999 sealed");
    to_server.extend(ping(client, now));
    assert_eq!(generation(client), 1, "1,000 sealed");
    set_sealed(client, 998);
    for _ in 0..3 {
        to_server.extend(ping(client, now));
    }
    assert_eq!(
        generation(client),
        1,
        "nothing sent with the new keys is acknowledged"
    );
    for datagram in to_server {
        deliver(server, now, client_addr(), datagram);
    }
    assert_eq!(generation(server), 1, "the server follows");
    for datagram in ping(server, now) {
        deliver(client, now, server_addr(), datagram);
    }
    set_sealed(client, 998);
    for _ in 0..3 {
        ping(client, now);
    }
    assert_eq!(generation(client), 1, "three PTOs after the acknowledgment");
    let later = now + 3 * client.pto_interval();
    ping(client, later);
    assert_eq!(generation(client), 2);
}

#[test]
fn a_version_1_connection_updates_at_0_8_of_the_confidentiality_limit() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let client = pair.client.conn_mut();
    let phases = client.key_phases.as_mut().unwrap();
    phases.confidentiality_limit = 100;
    phases.sealed = 78;
    ping(client, now);
    assert_eq!(generation(client), 0);
    ping(client, now);
    assert_eq!(generation(client), 1, "80 packets sealed");
    // Not allowed to update again before an acknowledgment, it closes short of the limit.
    let phases = client.key_phases.as_mut().unwrap();
    phases.confidentiality_limit = 100;
    phases.sealed = 89;
    ping(client, now);
    assert!(closed_by(client, TransportErrorCode::AEAD_LIMIT_REACHED));
}

fn mvfst() -> Setup {
    Setup {
        client_versions: vec![mvfstr_wire::Version::MVFST],
        server_versions: vec![mvfstr_wire::Version::V1, mvfstr_wire::Version::MVFST],
        client_transport: key_update(KeyUpdatePolicy::Every(5)),
        ..Setup::default()
    }
}

#[test]
fn an_mvfst_connection_never_updates_first_and_closes_at_the_limit_instead() {
    let mut pair = settled(&mvfst());
    let now = pair.now;
    let client = pair.client.conn_mut();
    assert_eq!(client.version, mvfstr_wire::Version::MVFST);
    for _ in 0..20 {
        ping(client, now);
    }
    assert_eq!(generation(client), 0);
    let phases = client.key_phases.as_mut().unwrap();
    phases.confidentiality_limit = 100;
    phases.sealed = 79;
    ping(client, now);
    assert!(closed_by(client, TransportErrorCode::AEAD_LIMIT_REACHED));
}

#[test]
fn a_connection_of_mvfsts_alias_updates_keys_as_version_1_does() {
    // As in mvfst, the restriction on initiating key updates covers MVFST but not its alias.
    let setup = Setup {
        client_versions: vec![mvfstr_wire::Version::MVFST_ALIAS],
        server_versions: vec![mvfstr_wire::Version::V1, mvfstr_wire::Version::MVFST_ALIAS],
        ..Setup::default()
    };
    let mut pair = settled(&setup);
    let now = pair.now;
    let client = pair.client.conn_mut();
    assert_eq!(client.version, mvfstr_wire::Version::MVFST_ALIAS);
    let phases = client.key_phases.as_mut().unwrap();
    phases.confidentiality_limit = 100;
    phases.sealed = 79;
    ping(client, now);
    assert_eq!(generation(client), 1);
    assert!(!closed_by(client, TransportErrorCode::AEAD_LIMIT_REACHED));
}

#[test]
fn an_mvfst_connection_follows_the_peers_update() {
    let mut pair = settled(&mvfst());
    let now = pair.now;
    let client = pair.client.conn.as_mut().unwrap();
    client.initiate_key_update();
    let datagrams = ping(client, now);
    let server = pair.server.conn_mut();
    for datagram in datagrams {
        deliver(server, now, client_addr(), datagram);
    }
    assert_eq!(generation(server), 1);
}

/// A server's first update after 40 packets, then one every 100: small stand-ins for a VIP's
/// first_key_update_packet_count of 10,000 and interval of 1,000,000.
const FIRST_THEN_EVERY: KeyUpdatePolicy = KeyUpdatePolicy::FirstThenEvery {
    first: 40,
    every: 100,
};

fn set_sealed(conn: &mut Connection, sealed: u64) {
    conn.key_phases.as_mut().unwrap().sealed = sealed;
}

/// Delivers `datagrams` to `to` from `from` at `now`.
fn deliver_all(to: &mut Connection, now: Instant, from: SocketAddr, datagrams: Vec<Vec<u8>>) {
    for datagram in datagrams {
        deliver(to, now, from, datagram);
    }
}

#[test]
fn a_server_updates_first_after_the_first_count_then_after_each_interval() {
    let setup = Setup {
        server_transport: key_update(FIRST_THEN_EVERY),
        ..Setup::default()
    };
    let mut pair = settled(&setup);
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    set_sealed(server, 38);
    let mut to_client = ping(server, now);
    assert_eq!(generation(server), 0, "39 sealed");
    to_client.extend(ping(server, now));
    assert_eq!(generation(server), 1, "40 sealed with the first generation");
    to_client.extend(ping(server, now));
    deliver_all(client, now, server_addr(), to_client);
    assert_eq!(generation(client), 1, "the client follows");
    deliver_all(server, now, client_addr(), ping(client, now));
    let later = now + 3 * server.pto_interval();
    set_sealed(server, 38);
    for _ in 0..2 {
        ping(server, later);
    }
    assert_eq!(
        generation(server),
        1,
        "40 sealed with the second generation"
    );
    set_sealed(server, 98);
    ping(server, later);
    assert_eq!(generation(server), 1, "99 sealed");
    ping(server, later);
    assert_eq!(
        generation(server),
        2,
        "100 sealed with the second generation"
    );
}

#[test]
fn a_client_update_before_the_first_count_moves_the_server_to_the_interval() {
    let setup = Setup {
        server_transport: key_update(FIRST_THEN_EVERY),
        ..Setup::default()
    };
    let mut pair = settled(&setup);
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    client.initiate_key_update();
    deliver_all(server, now, client_addr(), ping(client, now));
    assert_eq!(generation(server), 1, "the server follows");
    deliver_all(client, now, server_addr(), ping(server, now));
    deliver_all(server, now, client_addr(), ping(client, now));
    let later = now + 3 * server.pto_interval();
    set_sealed(server, 38);
    for _ in 0..2 {
        ping(server, later);
    }
    assert_eq!(generation(server), 1, "40 sealed after the client's update");
    set_sealed(server, 98);
    ping(server, later);
    assert_eq!(generation(server), 1, "99 sealed");
    ping(server, later);
    assert_eq!(generation(server), 2, "100 sealed");
}

#[test]
fn an_mvfst_server_with_a_first_count_initiates_none_and_follows_the_client() {
    let setup = Setup {
        client_versions: vec![mvfstr_wire::Version::MVFST],
        server_versions: vec![mvfstr_wire::Version::V1, mvfstr_wire::Version::MVFST],
        server_transport: key_update(FIRST_THEN_EVERY),
        ..Setup::default()
    };
    let mut pair = settled(&setup);
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    assert_eq!(server.version, mvfstr_wire::Version::MVFST);
    for sealed in [38, 98] {
        set_sealed(server, sealed);
        for _ in 0..3 {
            deliver_all(client, now, server_addr(), ping(server, now));
        }
    }
    assert_eq!(generation(server), 0, "101 sealed");
    client.initiate_key_update();
    deliver_all(server, now, client_addr(), ping(client, now));
    assert_eq!(generation(server), 1, "the server follows");
    deliver_all(client, now, server_addr(), ping(server, now));
    deliver_all(server, now, client_addr(), ping(client, now));
    let later = now + 3 * server.pto_interval();
    set_sealed(server, 98);
    for _ in 0..3 {
        ping(server, later);
    }
    assert_eq!(
        generation(server),
        1,
        "101 sealed with the second generation"
    );
}

#[test]
fn the_previous_read_keys_stay_for_three_ptos_after_the_first_packet_under_the_new_ones() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    let next = server.recovery.space(Space::Data).next_pn();
    let (old_a, old_b) = (
        one_rtt(server, next + 10, false),
        one_rtt(server, next + 11, false),
    );
    client.initiate_key_update();
    let pn = client.recovery.space(Space::Data).next_pn() + 10;
    deliver(server, now, client_addr(), one_rtt(client, pn, true));
    assert_eq!(generation(server), 1);
    deliver(client, now, server_addr(), one_rtt(server, next + 20, true));
    assert_eq!(
        deliver(client, now, server_addr(), old_a).packets,
        1,
        "a delayed packet under the old keys"
    );
    let later = now + 3 * client.pto_interval();
    assert_eq!(client.next_deadline().map(|at| at <= later), Some(true));
    client.on_deadline(later, None);
    assert!(!client.key_phases.as_ref().unwrap().has_previous());
    assert_eq!(deliver(client, later, server_addr(), old_b).packets, 0);
}

#[test]
fn a_newer_key_phase_below_the_largest_packet_number_is_a_key_update_error() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    let next = client.recovery.space(Space::Data).next_pn();
    assert_eq!(
        deliver(
            server,
            now,
            client_addr(),
            one_rtt(client, next + 100, false)
        )
        .packets,
        1
    );
    client.initiate_key_update();
    deliver(server, now, client_addr(), one_rtt(client, next + 50, true));
    assert!(closed_by(server, TransportErrorCode::KEY_UPDATE_ERROR));
}

#[test]
fn the_previous_keys_open_only_packets_below_every_one_under_the_current_keys() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    let next = client.recovery.space(Space::Data).next_pn();
    let old = one_rtt(client, next + 90, false);
    client.initiate_key_update();
    for pn in [next + 100, next + 80] {
        let summary = deliver(server, now, client_addr(), one_rtt(client, pn, true));
        assert_eq!(summary.packets, 1, "{pn} under the new keys");
    }
    assert_eq!(generation(server), 1);
    // 90 is above a packet number of the current phase, so under RFC 9001 it needs the next keys.
    assert_eq!(deliver(server, now, client_addr(), old).packets, 0);
}

#[test]
fn in_order_one_rtt_packets_do_not_search_the_ranges_or_compute_a_key_discard_time() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    assert!(!server.key_phases.as_ref().unwrap().has_previous());
    let phase = client.key_phases.as_ref().unwrap().phase;
    let received = server.sources.ack[Space::Data.index()].received();
    let first = received
        .largest()
        .expect("a 1-RTT packet from the client")
        .0
        + 1;
    let (searches, discard_times) = (received.searches(), server.key_discard_times);
    for pn in first..first + 100 {
        let summary = deliver(server, now, client_addr(), one_rtt(client, pn, phase));
        assert_eq!(summary.packets, 1, "{pn}");
    }
    let received = server.sources.ack[Space::Data.index()].received();
    assert_eq!(received.largest().map(|(pn, _)| pn), Some(first + 99));
    assert_eq!(
        (
            received.searches() - searches,
            server.key_discard_times - discard_times
        ),
        (0, 0),
        "range searches and key discard times computed without previous keys"
    );
}

#[test]
fn after_a_peer_key_update_the_previous_keys_go_three_ptos_after_its_first_packet() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    let next = client.recovery.space(Space::Data).next_pn();
    client.initiate_key_update();
    let discard_at = now + 3 * server.pto_interval();
    let discard_times = server.key_discard_times;
    assert_eq!(
        deliver(server, now, client_addr(), one_rtt(client, next, true)).packets,
        1
    );
    assert_eq!(generation(server), 1);
    // Later packets under the new keys leave the discard time as it was.
    let later = now + Duration::from_millis(10);
    for pn in next + 1..=next + 10 {
        let summary = deliver(server, later, client_addr(), one_rtt(client, pn, true));
        assert_eq!(summary.packets, 1, "{pn}");
    }
    assert_eq!(
        server.key_phases.as_ref().unwrap().discard_at(),
        Some(discard_at)
    );
    assert_eq!(
        server.key_discard_times - discard_times,
        1,
        "discard times computed"
    );
}

#[test]
fn a_key_update_counts_as_initiated_received_and_succeeded() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    client.take_counters();
    server.take_counters();
    let key_updates = |counters: ConnCounters| {
        (
            counters.key_updates_initiated,
            counters.key_updates_received,
            counters.key_updates_succeeded,
        )
    };
    let server_next = server.recovery.space(Space::Data).next_pn();
    client.initiate_key_update();
    let client_next = client.recovery.space(Space::Data).next_pn();
    for pn in client_next..client_next + 3 {
        let packet = one_rtt(client, pn, true);
        assert_eq!(deliver(server, now, client_addr(), packet).packets, 1);
    }
    assert_eq!(
        key_updates(server.take_counters()),
        (0, 1, 1),
        "the peer's update, on its first packet"
    );
    for pn in server_next..server_next + 3 {
        let packet = one_rtt(server, pn, true);
        assert_eq!(deliver(client, now, server_addr(), packet).packets, 1);
    }
    assert_eq!(
        key_updates(client.take_counters()),
        (1, 0, 1),
        "the update succeeds with the peer's first packet in the new phase"
    );
}

#[test]
fn after_a_local_key_update_the_previous_keys_go_three_ptos_after_the_first_new_packet() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    let next = server.recovery.space(Space::Data).next_pn();
    let delayed = one_rtt(server, next, false);
    client.initiate_key_update();
    let pn = client.recovery.space(Space::Data).next_pn();
    deliver(server, now, client_addr(), one_rtt(client, pn, true));
    assert_eq!(generation(server), 1, "the server follows");
    assert_eq!(client.key_phases.as_ref().unwrap().discard_at(), None);
    let discard_times = client.key_discard_times;
    let first = now + Duration::from_millis(5);
    let discard_at = first + 3 * client.pto_interval();
    assert_eq!(
        deliver(
            client,
            first,
            server_addr(),
            one_rtt(server, next + 1, true)
        )
        .packets,
        1
    );
    let later = first + Duration::from_millis(5);
    for pn in next + 2..=next + 11 {
        let summary = deliver(client, later, server_addr(), one_rtt(server, pn, true));
        assert_eq!(summary.packets, 1, "{pn}");
    }
    assert_eq!(
        deliver(client, later, server_addr(), delayed).packets,
        1,
        "a delayed packet under the old keys"
    );
    assert_eq!(
        client.key_phases.as_ref().unwrap().discard_at(),
        Some(discard_at)
    );
    assert_eq!(
        client.key_discard_times - discard_times,
        1,
        "discard times computed"
    );
}

#[test]
fn a_connection_without_key_updates_computes_no_key_discard_time() {
    let pair = settled(&Setup::default());
    for conn in [&pair.client.conn, &pair.server.conn] {
        let conn = conn.as_ref().unwrap();
        let received = conn.sources.ack[Space::Data.index()].received();
        assert!(received.largest().is_some(), "1-RTT packets arrived");
        assert_eq!(
            (generation(conn), conn.key_discard_times),
            (0, 0),
            "key generation and discard times computed"
        );
    }
}

#[test]
fn a_delayed_packet_before_the_first_under_new_keys_computes_no_key_discard_time() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    let next = server.recovery.space(Space::Data).next_pn();
    let delayed = one_rtt(server, next, false);
    client.initiate_key_update();
    let discard_times = client.key_discard_times;
    assert_eq!(
        deliver(client, now, server_addr(), delayed).packets,
        1,
        "a delayed packet under the old keys"
    );
    assert_eq!(client.key_phases.as_ref().unwrap().discard_at(), None);
    assert_eq!(
        client.key_discard_times - discard_times,
        0,
        "discard times computed"
    );
}

#[test]
fn packets_failing_authentication_past_the_integrity_limit_close_the_connection() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    server.integrity_limit = 2;
    let next = client.recovery.space(Space::Data).next_pn();
    let mut forged = one_rtt(client, next, false);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    for _ in 0..2 {
        let summary = deliver(server, now, client_addr(), forged.clone());
        assert_eq!(summary.dropped_for(PacketDrop::DecryptionError), 1);
    }
    assert!(!closed_by(server, TransportErrorCode::AEAD_LIMIT_REACHED));
    deliver(server, now, client_addr(), forged);
    assert!(closed_by(server, TransportErrorCode::AEAD_LIMIT_REACHED));
}

#[test]
fn past_the_integrity_limit_no_packet_is_opened_or_answered() {
    let mut pair = settled(&Setup::default());
    let now = pair.now;
    let (client, server) = (
        pair.client.conn.as_mut().unwrap(),
        pair.server.conn.as_mut().unwrap(),
    );
    server.integrity_limit = 0;
    let next = client.recovery.space(Space::Data).next_pn();
    let mut forged = one_rtt(client, next, false);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    deliver(server, now, client_addr(), forged);
    assert!(closed_by(server, TransportErrorCode::AEAD_LIMIT_REACHED));
    assert_eq!(transmit(server, now).len(), 1, "the CLOSE");
    client.initiate_key_update();
    let update = one_rtt(client, next + 1, true);
    let summary = deliver(server, now, client_addr(), update);
    assert_eq!(summary.packets, 0);
    assert_eq!(summary.dropped_for(PacketDrop::IntegrityLimit), 1);
    assert_eq!(generation(server), 0);
    assert!(
        transmit(server, now).is_empty(),
        "only stateless resets answer packets past the integrity limit, as RFC 9001 requires"
    );
}

#[test]
fn a_peer_that_allows_eight_connection_ids_receives_four_new_ones() {
    // Each side keeps at most five of its IDs issued, as mvfst does: the handshake's and four
    // sent in NEW_CONNECTION_ID frames.
    let pair = settled(&Setup::default().transport(transport(8)));
    for issued_by_server in [true, false] {
        let (holder, issuer) = if issued_by_server {
            (&pair.client, &pair.server)
        } else {
            (&pair.server, &pair.client)
        };
        let side = issuer.conn().side();
        let mut sent = Vec::new();
        for (_, datagram) in &issuer.sent {
            for plaintext in open_own_one_rtt(issuer.conn(), &datagram.data) {
                for frame in Frames::new(&plaintext) {
                    if let Frame::NewConnectionId { seq, .. } = frame.unwrap() {
                        sent.push(seq.into_inner());
                    }
                }
            }
        }
        assert_eq!(sent, [1, 2, 3, 4], "{side:?}");
        assert_eq!(holder.conn().sources.cids.peer.ids().len(), 5, "{side:?}");
        assert_eq!(issuer.conn().sources.cids.local.active(), 5, "{side:?}");
    }
}
