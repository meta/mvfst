/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! How a connection receives SCONE packets (draft-ietf-scone-protocol): an open connection skips
//! each one without reading its rate signal or checking its connection IDs and goes on to the
//! packets behind it, and a closed one ends the datagram there. Also how a server counts the flow
//! indicator a SCONE client appends to the datagrams of its first flight, apart from drops, and how
//! either side counts any other long header after the first packet that does not parse. The helpers
//! at the end serve the tests of the SCONE packets a server sends, which live with the send path,
//! path migration and the counters.

use std::iter;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Frame;
use mvfstr_wire::Header;
use mvfstr_wire::PacketType;
use mvfstr_wire::SCONE_NO_ADVICE;
use mvfstr_wire::SconeHeader;
use mvfstr_wire::VarInt;
use mvfstr_wire::Version;
use mvfstr_wire::encode_scone;
use mvfstr_wire::scone_len;

use super::Connection;
use super::State;
use super::tests::Accepted;
use super::tests::Forge;
use super::tests::accepted;
use super::tests::client_addr;
use super::tests::deliver;
use super::tests::flight;
use super::tests::handshake;
use super::tests::server_addr;
use crate::AppCode;
use crate::ConnEvent;
use crate::Ecn;
use crate::PacketDrop;
use crate::RecvSummary;
use crate::Route;
use crate::RxMeta;
use crate::RxTime;
use crate::TransportConfig;
use crate::config::TransportConfigBuilder;
use crate::recovery::Space;
use crate::testing::fixtures::Setup;
use crate::testing::forge_one_rtt;

/// The frames of the 1-RTT packets these tests send: a PING, with PADDING that keeps the packet
/// above the smallest that draws a stateless reset.
fn ping() -> [u8; 40] {
    let mut frames = [0; 40];
    frames[0] = 0x01;
    frames
}

/// Returns a SCONE packet with no rate advice, from `scid` to `dcid`.
fn scone(dcid: &ConnectionId, scid: &ConnectionId) -> Vec<u8> {
    let mut out = vec![0; 64];
    let len = encode_scone(&mut out, SCONE_NO_ADVICE, dcid, scid).unwrap();
    out.truncate(len);
    out
}

/// Returns a SCONE packet with rate signal `rate`, from `scid` to `dcid`, connection IDs that may
/// be longer than any QUIC version allows.
fn raw_scone(rate: u8, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let version = 0x6f7d_c0fd_u32 | u32::from(rate & 1) << 31;
    let mut out = vec![0xc0 | (rate >> 1 & 0x3f)];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(u8::try_from(dcid.len()).unwrap());
    out.extend_from_slice(dcid);
    out.push(u8::try_from(scid.len()).unwrap());
    out.extend_from_slice(scid);
    out
}

/// Returns how many `PingReceived` events `conn` reported since they were last taken.
fn pings(conn: &mut Connection) -> usize {
    iter::from_fn(|| conn.poll_event())
        .filter(|event| *event == ConnEvent::PingReceived)
        .count()
}

/// Returns the packets processed, the packets and datagrams dropped, and those dropped for
/// `reason` in `summary`.
fn counts(summary: &RecvSummary, reason: PacketDrop) -> (u32, u32, u16) {
    (
        summary.packets,
        summary.dropped(),
        summary.dropped_for(reason),
    )
}

#[test]
fn a_server_skips_a_scone_packet_and_processes_the_1rtt_packet_behind_it() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let datagram = [
        scone(&client.remote_cid(), &client.local_cid),
        forge_one_rtt(client, 0, &ping()),
    ]
    .concat();
    let server = pair.server.conn_mut();
    let summary = deliver(server, now, client_addr(), datagram);
    assert_eq!((summary.packets, summary.dropped()), (1, 0));
    assert_eq!(pings(server), 1, "the PING behind the SCONE packet arrives");
}

#[test]
fn a_server_does_not_check_the_connection_ids_of_a_scone_packet() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let unknown = ConnectionId::new(&[7; 8]).unwrap();
    let datagram = [scone(&unknown, &unknown), forge_one_rtt(client, 0, &ping())].concat();
    let server = pair.server.conn_mut();
    let summary = deliver(server, now, client_addr(), datagram);
    assert_eq!(counts(&summary, PacketDrop::ParseErrorDcid), (1, 0, 0));
    assert_eq!(pings(server), 1);
}

#[test]
fn a_server_processes_a_1rtt_packet_behind_five_scone_packets() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let mut datagram = scone(&client.remote_cid(), &client.local_cid).repeat(5);
    datagram.extend_from_slice(&forge_one_rtt(client, 0, &ping()));
    let server = pair.server.conn_mut();
    let summary = deliver(server, now, client_addr(), datagram);
    assert_eq!((summary.packets, summary.dropped()), (1, 0));
    assert_eq!(pings(server), 1);
}

/// Returns a client and server mid-handshake: the server has sent its first flight, and the
/// client, which processed it, holds Handshake keys.
fn mid_handshake() -> Accepted {
    let Accepted {
        now,
        mut client,
        mut server,
    } = accepted(&Setup::default());
    for datagram in flight(&mut server, now).0 {
        deliver(&mut client, now, server_addr(), datagram);
    }
    Accepted {
        now,
        client,
        server,
    }
}

/// Returns a Handshake packet holding a PING that `client` could send with packet number `pn`.
fn handshake_ping(client: &Connection, pn: u64) -> Vec<u8> {
    Forge::of(client, Space::Handshake, pn, &[Frame::Ping]).seal(client)
}

#[test]
fn during_the_handshake_a_server_skips_a_scone_packet_between_two_handshake_packets() {
    let Accepted {
        now,
        client,
        mut server,
    } = mid_handshake();
    let datagram = [
        handshake_ping(&client, 0),
        scone(&client.remote_cid(), &client.local_cid),
        handshake_ping(&client, 1),
    ]
    .concat();
    let summary = deliver(&mut server, now, client_addr(), datagram);
    assert_eq!((summary.packets, summary.dropped()), (2, 0));
}

#[test]
fn a_scone_packet_with_a_connection_id_over_20_bytes_after_the_first_packet_counts_once() {
    let Accepted {
        now,
        client,
        mut server,
    } = mid_handshake();
    let ids: [(&str, Vec<u8>, Vec<u8>); 2] = [
        ("Destination", vec![1; 21], client.local_cid.to_vec()),
        ("Source", client.remote_cid().to_vec(), vec![2; 21]),
    ];
    for (pn, (which, dcid, scid)) in (0..).step_by(2).zip(ids) {
        let datagram = [
            handshake_ping(&client, pn),
            raw_scone(SCONE_NO_ADVICE, &dcid, &scid),
            handshake_ping(&client, pn + 1),
        ]
        .concat();
        let summary = deliver(&mut server, now, client_addr(), datagram);
        assert_eq!(
            counts(&summary, PacketDrop::ParseErrorLongHeader),
            (2, 1, 1),
            "a {which} Connection ID of 21 bytes: the packets around it are processed"
        );
    }
}

#[test]
fn a_truncated_scone_packet_ends_its_datagram_counted_once() {
    let Accepted {
        now,
        client,
        mut server,
    } = mid_handshake();
    let whole = scone(&client.remote_cid(), &client.local_cid);
    // Each cut leaves the version whole, so the bytes read as a SCONE packet cut short.
    for (pn, cut) in (0..).step_by(2).zip(5..whole.len()) {
        let truncated = &whole[..cut];
        let alone = [handshake_ping(&client, pn), truncated.to_vec()].concat();
        let summary = deliver(&mut server, now, client_addr(), alone);
        assert_eq!(
            counts(&summary, PacketDrop::ParseErrorLongHeader),
            (1, 1, 1),
            "{cut} bytes"
        );
        let skipped_first = [
            handshake_ping(&client, pn + 1),
            whole.clone(),
            truncated.to_vec(),
        ]
        .concat();
        let summary = deliver(&mut server, now, client_addr(), skipped_first);
        assert_eq!(
            counts(&summary, PacketDrop::ParseErrorLongHeader),
            (1, 1, 1),
            "{cut} bytes behind a whole SCONE packet"
        );
    }
}

#[test]
fn a_closing_server_ends_a_datagram_at_a_scone_packet_without_a_count_or_its_close() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let led = [
        scone(&client.remote_cid(), &client.local_cid),
        forge_one_rtt(client, 0, &ping()),
    ]
    .concat();
    let bare = forge_one_rtt(client, 1, &ping());
    let server = pair.server.conn_mut();
    server.close(now, AppCode(VarInt::from_u32(1)), Bytes::new());
    assert!(!flight(server, now).0.is_empty(), "the CONNECTION_CLOSE");
    let summary = deliver(server, now, client_addr(), led);
    assert_eq!((summary.packets, summary.dropped()), (0, 0));
    assert!(
        matches!(server.state, State::Closing { received: 0, .. }),
        "{:?}",
        server.state
    );
    assert!(
        flight(server, now).0.is_empty(),
        "the CONNECTION_CLOSE does not go again"
    );
    // A 1-RTT packet alone draws the CONNECTION_CLOSE again, so the check above can fail.
    deliver(server, now, client_addr(), bare);
    assert!(!flight(server, now).0.is_empty());
}

#[test]
fn a_draining_server_counts_a_datagram_led_by_a_scone_packet_once_as_closed() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let lone = scone(&client.remote_cid(), &client.local_cid);
    let led = [lone.clone(), forge_one_rtt(client, 0, &ping())].concat();
    let client = pair.client.conn_mut();
    client.close(now, AppCode(VarInt::from_u32(1)), Bytes::new());
    let (closes, _) = flight(client, now);
    let server = pair.server.conn_mut();
    for close in closes {
        deliver(server, now, client_addr(), close);
    }
    assert!(
        matches!(server.state, State::Draining { .. }),
        "{:?}",
        server.state
    );
    for (case, datagram) in [("alone", lone), ("ahead of a 1-RTT packet", led)] {
        let summary = deliver(server, now, client_addr(), datagram);
        assert_eq!(
            counts(&summary, PacketDrop::ServerStateClosed),
            (0, 1, 1),
            "a SCONE packet {case}"
        );
    }
}

/// Returns the metadata of a datagram from the server that arrived at `now`.
fn from_server(now: Instant) -> RxMeta {
    RxMeta {
        src: server_addr(),
        dst_ip: None,
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    }
}

#[test]
fn a_client_skips_a_scone_packet_from_its_server_and_processes_the_1rtt_packet_behind_it() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let server = pair.server.conn();
    let (dcid, scid) = (server.remote_cid(), server.local_cid);
    // Rate 0x10 has the type bits that are an Initial's in version 1. As mvfst's does, a client
    // reads a SCONE packet of any rate in a datagram of any size.
    for (ahead, rate) in [(0, SCONE_NO_ADVICE), (1, 0x10)] {
        let datagram = [
            raw_scone(rate, &dcid, &scid),
            forge_one_rtt(pair.server.conn(), ahead, &ping()),
        ]
        .concat();
        assert!(datagram.len() < 1200);
        let route = pair
            .client
            .endpoint
            .route(now, &from_server(now), &datagram);
        assert!(
            matches!(route, Route::Existing(key) if key == pair.client.key),
            "{rate:#x}: {route:?}"
        );
        let client = pair.client.conn_mut();
        let summary = deliver(client, now, server_addr(), datagram);
        assert_eq!((summary.packets, summary.dropped()), (1, 0), "{rate:#x}");
        assert_eq!(pings(client), 1, "{rate:#x}");
    }
}

#[test]
fn a_client_counts_a_leading_scone_packet_with_a_source_id_over_20_bytes_once_and_goes_on() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let server = pair.server.conn();
    let datagram = [
        raw_scone(SCONE_NO_ADVICE, &server.remote_cid(), &[2; 21]),
        forge_one_rtt(server, 0, &ping()),
    ]
    .concat();
    // Only a server's endpoint drops the whole datagram for it.
    let route = pair
        .client
        .endpoint
        .route(now, &from_server(now), &datagram);
    assert!(
        matches!(route, Route::Existing(key) if key == pair.client.key),
        "{route:?}"
    );
    let client = pair.client.conn_mut();
    let summary = deliver(client, now, server_addr(), datagram);
    assert_eq!(
        counts(&summary, PacketDrop::ParseErrorLongHeader),
        (1, 1, 1)
    );
    assert_eq!(pings(client), 1);
}

/// The flow indicator a SCONE client that advertises `scone_supported` appends to the long-header
/// datagrams of its first flight: on its own it reads as a long header that does not parse.
const FLOW_INDICATOR: [u8; 2] = [0xc8, 0x13];

/// Returns the version-independent fields of a long header (RFC 8999): `first`, `version` and
/// the connection IDs, which may be longer than any version allows.
fn invariant(first: u8, version: u32, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(u8::try_from(dcid.len()).unwrap());
    out.extend_from_slice(dcid);
    out.push(u8::try_from(scid.len()).unwrap());
    out.extend_from_slice(scid);
    out
}

#[test]
fn a_server_counts_the_scone_flow_indicator_after_a_client_initial_apart_from_drops() {
    let Accepted {
        now,
        client,
        mut server,
    } = accepted(&Setup::default());
    let mut initial = Forge::of(&client, Space::Initial, 1, &[Frame::Ping]);
    initial.len = 1200;
    let datagram = [initial.seal(&client), FLOW_INDICATOR.to_vec()].concat();
    let summary = deliver(&mut server, now, client_addr(), datagram);
    assert_eq!(
        (
            summary.packets,
            summary.dropped(),
            summary.scone_flow_indicators
        ),
        (1, 0, 1),
        "the Initial is processed, and the two bytes after it counted as mvfst's server counts them"
    );
    assert_eq!(summary.dropped_for(PacketDrop::ParseErrorLongHeader), 0);
}

#[test]
fn a_client_counts_the_flow_indicator_after_a_packet_from_its_server_as_unexpected_nothing() {
    let Accepted {
        now,
        mut client,
        server,
    } = mid_handshake();
    let pn = server.recovery.space(Space::Handshake).next_pn();
    let packet = Forge::of(&server, Space::Handshake, pn, &[Frame::Ping]).seal(&server);
    let datagram = [packet, FLOW_INDICATOR.to_vec()].concat();
    let summary = deliver(&mut client, now, server_addr(), datagram);
    assert_eq!(counts(&summary, PacketDrop::UnexpectedNothing), (1, 1, 1));
    assert_eq!(summary.scone_flow_indicators, 0);
}

#[test]
fn a_long_header_too_short_for_its_version_after_the_first_packet_counts_as_unexpected_nothing() {
    let Accepted {
        now,
        client,
        mut server,
    } = mid_handshake();
    let datagram = [handshake_ping(&client, 0), vec![0xc0, 0x00, 0x00]].concat();
    let summary = deliver(&mut server, now, client_addr(), datagram);
    assert_eq!(counts(&summary, PacketDrop::UnexpectedNothing), (1, 1, 1));
    assert_eq!(summary.dropped_for(PacketDrop::ParseErrorLongHeader), 0);
}

#[test]
fn a_version_1_long_header_that_does_not_parse_after_the_first_packet_is_unexpected_nothing() {
    let Accepted {
        now,
        client,
        mut server,
    } = mid_handshake();
    let (dcid, scid) = (client.remote_cid(), client.local_cid);
    // A Handshake header, version 1, with the long header form, the fixed bit and type 10.
    let handshake = |dcid: &[u8]| invariant(0xe0, 1, dcid, &scid);
    let cases: [(&str, Vec<u8>, bool); 6] = [
        (
            "the flow indicator with its last bit changed",
            vec![0xc8, 0x12],
            false,
        ),
        (
            "the flow indicator with a byte after it",
            vec![0xc8, 0x13, 0x00],
            false,
        ),
        (
            "a header cut off in its Destination Connection ID",
            vec![0xc0, 0, 0, 0, 1, 20, 1, 2],
            false,
        ),
        (
            "a Destination Connection ID of 21 bytes",
            [handshake(&[1; 21]), vec![0x40, 32], vec![0; 32]].concat(),
            true,
        ),
        (
            "a Length past the end of the datagram",
            [handshake(&dcid), vec![0x7f, 0xff], vec![0; 32]].concat(),
            true,
        ),
        (
            "a Length too short for a header protection sample",
            [handshake(&dcid), vec![4], vec![0; 4]].concat(),
            true,
        ),
    ];
    for (pn, (case, remnant, followed)) in (0..).step_by(2).zip(cases) {
        let mut datagram = [handshake_ping(&client, pn), remnant].concat();
        if followed {
            datagram.extend_from_slice(&handshake_ping(&client, pn + 1));
        }
        let summary = deliver(&mut server, now, client_addr(), datagram);
        assert_eq!(
            counts(&summary, PacketDrop::UnexpectedNothing),
            (1, 1, 1),
            "{case}: the packet after it, if any, goes with it"
        );
        assert_eq!(summary.scone_flow_indicators, 0, "{case}");
    }
}

#[test]
fn other_reasons_stay_after_the_first_packet_and_a_leading_long_header_stays_a_parse_error() {
    let Accepted {
        now,
        client,
        mut server,
    } = mid_handshake();
    let (dcid, scid) = (client.remote_cid(), client.local_cid);
    let after_a_packet: [(&str, Vec<u8>, PacketDrop); 4] = [
        (
            "a short header too short for a header protection sample",
            vec![0x40; 12],
            PacketDrop::ParseErrorShortHeader,
        ),
        (
            "a Retry",
            [invariant(0xf0, 1, &dcid, &scid), vec![7; 8], vec![0; 16]].concat(),
            PacketDrop::UnexpectedRetry,
        ),
        (
            "a Version Negotiation packet",
            [invariant(0x80, 0, &dcid, &scid), vec![0, 0, 0, 1]].concat(),
            PacketDrop::InvalidPacketVn,
        ),
        (
            "a long header of an unknown version",
            [invariant(0xc0, 0x1a2a_3a4a, &dcid, &scid), vec![0; 32]].concat(),
            PacketDrop::InvalidPacketVersion,
        ),
    ];
    for (pn, (case, packet, reason)) in (0..).zip(after_a_packet) {
        let datagram = [handshake_ping(&client, pn), packet].concat();
        let summary = deliver(&mut server, now, client_addr(), datagram);
        assert_eq!(counts(&summary, reason), (1, 1, 1), "{case}: {reason:?}");
    }
    for (case, alone) in [
        ("the flow indicator", FLOW_INDICATOR.to_vec()),
        ("a header too short for its version", vec![0xc0, 0x00, 0x00]),
    ] {
        let summary = deliver(&mut server, now, client_addr(), alone);
        assert_eq!(
            counts(&summary, PacketDrop::ParseErrorLongHeader),
            (0, 1, 1),
            "{case} leading a datagram"
        );
        assert_eq!(
            summary.scone_flow_indicators, 0,
            "{case} leading a datagram"
        );
    }
}

/// The id of scone_supported (draft-ietf-scone-protocol).
const SCONE_SUPPORTED: u32 = 0x219e;

/// Returns the transport config of `builder` for a server that sends a SCONE packet at most every
/// `interval`.
pub(super) fn scone_server(
    interval: Option<Duration>,
    builder: TransportConfigBuilder,
) -> Arc<TransportConfig> {
    builder.scone_send_interval(interval).build().unwrap()
}

/// Returns the transport config of `builder` for a client that lists scone_supported, with the
/// empty value SCONE clients send.
pub(super) fn scone_client(builder: TransportConfigBuilder) -> Arc<TransportConfig> {
    builder
        .extra_params(vec![(VarInt::from_u32(SCONE_SUPPORTED), Bytes::new())])
        .build()
        .unwrap()
}

/// Returns a setup whose server sends a SCONE packet at most every `interval` to its client, which
/// lists scone_supported.
pub(super) fn sending_scone(interval: Option<Duration>) -> Setup {
    Setup {
        server_transport: scone_server(interval, TransportConfig::builder()),
        client_transport: scone_client(TransportConfig::builder()),
        ..Setup::default()
    }
}

/// Returns the SCONE packet that leads `datagram`, if one does.
pub(super) fn scone_prefix(datagram: &[u8]) -> Option<SconeHeader<'_>> {
    match Header::parse(datagram, 8) {
        Ok(Header::Scone(scone)) => Some(scone),
        _ => None,
    }
}

/// Returns the length of the SCONE packet that leads `datagram`, or 0 if none does.
pub(super) fn prefix_len(datagram: &[u8]) -> usize {
    scone_prefix(datagram).map_or(0, |scone| scone.packet_len())
}

/// Returns whether the first packet of `datagram` after a SCONE packet, if any, is a 1-RTT packet.
pub(super) fn one_rtt_led(datagram: &[u8]) -> bool {
    datagram[prefix_len(datagram)] & 0x80 == 0
}

/// Checks that a SCONE packet carrying no rate advice leads `datagram`, which `server` sent: as
/// mvfst writes it, first byte 0xff and version 0xef7dc0fd, to the Destination Connection ID of
/// the 1-RTT packet behind it and from the server's own connection ID, the one its long headers
/// carry, with exactly that one packet behind it. Returns the SCONE packet's length.
pub(super) fn check_scone_led(server: &Connection, datagram: &[u8]) -> usize {
    assert_eq!(
        datagram.get(..5),
        Some(&[0xff, 0xef, 0x7d, 0xc0, 0xfd][..]),
        "a SCONE packet with rate 127 leads the datagram"
    );
    let scone = scone_prefix(datagram).expect("the SCONE packet parses");
    assert_eq!(
        (scone.rate(), scone.version()),
        (SCONE_NO_ADVICE, Version::SCONE_V2)
    );
    let len = scone.packet_len();
    let behind = Header::parse(&datagram[len..], scone.dcid().len()).expect("a packet behind it");
    assert!(
        matches!(behind, Header::Protected(packet) if packet.ty() == PacketType::OneRtt),
        "a 1-RTT packet follows the SCONE packet: {behind:?}"
    );
    assert_eq!(
        behind.packet_len(),
        datagram.len() - len,
        "exactly one packet follows the SCONE packet"
    );
    assert_eq!(scone.dcid(), behind.dcid());
    assert_eq!(scone.scid(), server.local_cid.as_slice());
    assert_eq!(len, scone_len(scone.dcid().len(), server.local_cid.len()));
    len
}
