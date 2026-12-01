/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the events a connection counts for the QUIC stats ([`super::ConnCounters`]).

use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_crypto::InlineSealer;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;

use super::stream_tests::App;
use super::stream_tests::ORDER;
use super::stream_tests::RTT;
use super::stream_tests::config;
use super::stream_tests::pattern;
use super::stream_tests::run_apps;
use super::tests::Forge;
use super::tests::client_addr;
use super::tests::deliver;
use super::tests::handshake;
use super::tests::limits;
use super::tests::server_addr;
use crate::AppCode;
use crate::ConnCounters;
use crate::PacketDrop;
use crate::RecvSummary;
use crate::recovery::Space;
use crate::streams::guard::StreamCounters;
use crate::testing::Pair;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;

#[test]
fn a_duplicate_counts_as_a_duplicate_and_a_duplicate_packet_drop() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn();
    let packet = Forge::of(client, Space::Data, pn, &[Frame::Ping]).seal(client);
    let server = pair.server.conn_mut();
    assert_eq!(
        deliver(server, now, client_addr(), packet.clone()).packets,
        1
    );
    server.take_counters();
    let summary = deliver(server, now, client_addr(), packet);
    assert_eq!(summary.dropped_for(PacketDrop::DuplicatePacket), 1);
    assert_eq!(server.take_counters().duplicates, 1);
}

#[test]
fn the_duplicate_count_stays_at_its_maximum() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn();
    let packet = Forge::of(client, Space::Data, pn, &[Frame::Ping]).seal(client);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), packet.clone());
    server.counters.duplicates = u32::MAX;
    deliver(server, now, client_addr(), packet);
    assert_eq!(server.take_counters().duplicates, u32::MAX);
}

#[test]
fn take_counters_returns_the_counts_and_starts_again_from_zero() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn();
    let packet = Forge::of(client, Space::Data, pn, &[Frame::Ping]).seal(client);
    let server = pair.server.conn_mut();
    deliver(server, now, client_addr(), packet.clone());
    deliver(server, now, client_addr(), packet);
    assert_eq!(server.take_counters().duplicates, 1);
    assert_eq!(server.take_counters(), ConnCounters::default());
}

#[test]
fn take_counters_hands_over_each_stream_count_once() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let server = pair.server.conn_mut();
    server.take_counters();
    server.sources.streams.streams.counters = StreamCounters {
        opened: 1,
        closed: 2,
        saturated: [3, 4],
        retransmissions: 5,
        conn_flow_updates: 6,
        stream_flow_updates: 7,
        conn_flow_blocked: 8,
        stream_flow_blocked: 9,
    };
    let expected = ConnCounters {
        streams_opened: 1,
        streams_closed: 2,
        bidi_limit_saturated: 3,
        uni_limit_saturated: 4,
        retransmissions: 5,
        conn_flow_updates: 6,
        stream_flow_updates: 7,
        conn_flow_blocked: 8,
        stream_flow_blocked: 9,
        ..ConnCounters::default()
    };
    assert_eq!(server.take_counters(), expected);
    assert_eq!(server.take_counters(), ConnCounters::default());
}

#[test]
fn the_replayed_drop_counts_stay_at_their_maximum() {
    let mut counters = ConnCounters::default();
    counters.drops[PacketDrop::MaxBuffered.index()] = u16::MAX;
    let mut summary = RecvSummary::default();
    summary.count_drop(PacketDrop::MaxBuffered);
    counters.count_replay(&summary);
    assert_eq!(counters.dropped_for(PacketDrop::MaxBuffered), u16::MAX);
}

#[test]
fn a_packet_number_gap_counts_out_of_order() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn();
    let in_order = Forge::of(client, Space::Data, pn, &[Frame::Ping]).seal(client);
    let past_gap = Forge::of(client, Space::Data, pn + 2, &[Frame::Ping]).seal(client);
    let server = pair.server.conn_mut();
    server.take_counters();
    assert_eq!(deliver(server, now, client_addr(), in_order).packets, 1);
    assert_eq!(server.take_counters().out_of_order, 0, "in order");
    assert_eq!(deliver(server, now, client_addr(), past_gap).packets, 1);
    assert_eq!(server.take_counters().out_of_order, 1, "past a gap");
}

#[test]
fn a_connection_has_counts_from_its_first_count_until_they_are_taken() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let now = pair.now;
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn();
    let past_gap = Forge::of(client, Space::Data, pn + 1, &[Frame::Ping]).seal(client);
    let server = pair.server.conn_mut();
    server.take_counters();
    assert!(!server.has_counts());
    // The packet's space counts it out of order, and the streams count the stream.
    assert_eq!(deliver(server, now, client_addr(), past_gap).packets, 1);
    assert!(server.has_counts(), "a packet out of order");
    server.take_counters();
    assert!(!server.has_counts());
    server.open_stream(Dir::Uni, ORDER).unwrap();
    assert!(server.has_counts(), "a stream opened");
    assert_eq!(server.take_counters().streams_opened, 1);
    assert!(!server.has_counts());
}

/// Returns a pair past the handshake, run until every packet in flight is acknowledged.
fn settled() -> Pair {
    let (_, mut pair) = handshake(Setup::default().pair());
    let quiet = pair.now + Duration::from_millis(500);
    pair.run(quiet);
    pair
}

/// Has the server of `pair` send one ack-eliciting packet at `now`, and returns its number.
fn server_ping(pair: &mut Pair, now: Instant) -> u64 {
    let server = pair.server.conn_mut();
    let pn = server.recovery.space(Space::Data).next_pn();
    server.sources.ping.queue();
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer);
    assert_eq!(
        server.recovery.space(Space::Data).next_pn(),
        pn + 1,
        "one packet"
    );
    pn
}

/// Hands the server of `pair` an ACK of its packets `acked` at `now`, in a packet the client
/// could send `ahead` packet numbers past its next one.
fn ack_to_server(pair: &mut Pair, now: Instant, ahead: u64, acked: std::ops::RangeInclusive<u64>) {
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn() + ahead;
    let mut forge = Forge::of(client, Space::Data, pn, &[]);
    forge.ack = Some(acked);
    let packet = forge.seal(client);
    let summary = deliver(pair.server.conn_mut(), now, client_addr(), packet);
    assert_eq!(summary.packets, 1);
}

/// Returns the losses of `counters`: in all, by time and by reordering.
fn losses(counters: &ConnCounters) -> (u32, u32, u32) {
    (
        counters.lost,
        counters.lost_by_time,
        counters.lost_by_reorder,
    )
}

#[test]
fn a_loss_past_both_thresholds_counts_under_both() {
    let mut pair = settled();
    let now = pair.now;
    let first = server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    let later = now + Duration::from_secs(1);
    let last = server_ping(&mut pair, later);
    assert_eq!(last, first + 3);
    pair.server.conn_mut().take_counters();
    // The three earlier packets are a time threshold old, and only the first is three below the
    // packet acknowledged.
    ack_to_server(&mut pair, later + Duration::from_millis(1), 0, last..=last);
    assert_eq!(losses(&pair.server.conn_mut().take_counters()), (3, 3, 1));
}

#[test]
fn a_loss_the_timer_finds_counts_by_time_and_its_late_ack_as_spurious() {
    let mut pair = settled();
    let now = pair.now;
    let first = server_ping(&mut pair, now);
    let second = server_ping(&mut pair, now);
    pair.server.conn_mut().take_counters();
    ack_to_server(
        &mut pair,
        now + Duration::from_millis(1),
        0,
        second..=second,
    );
    let server = pair.server.conn_mut();
    assert_eq!(losses(&server.take_counters()), (0, 0, 0));
    let at = server
        .recovery
        .space(Space::Data)
        .loss_time()
        .expect("should wait for the time threshold");
    server.on_deadline(at);
    assert_eq!(losses(&server.take_counters()), (1, 1, 0));
    ack_to_server(&mut pair, at, 1, first..=second);
    assert_eq!(pair.server.conn_mut().take_counters().spurious_losses, 1);
}

#[test]
fn a_probe_timeout_counts_a_pto() {
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let server = pair.server.conn_mut();
    server.take_counters();
    let mut ptos = 0;
    for _ in 0..10 {
        let at = server
            .next_deadline()
            .expect("should wait for the probe timeout");
        server.on_deadline(at);
        ptos += server.take_counters().ptos;
        if ptos > 0 {
            break;
        }
    }
    assert_eq!(ptos, 1);
}

#[test]
fn stream_bytes_a_probe_carries_again_do_not_count_as_retransmissions() {
    let mut pair = settled();
    let now = pair.now;
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = server.stream(id).unwrap();
    assert_eq!(stream.send(&mut Bytes::from_static(b"tail")), Ok(4));
    stream.finish().unwrap();
    let first = server.recovery.space(Space::Data).next_pn();
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer);
    server.take_counters();
    // The client does not acknowledge the packet, so the probe timeout fires and a probe carries
    // the bytes again.
    let mut counted = ConnCounters::default();
    let mut at = now;
    for _ in 0..10 {
        at = server
            .next_deadline()
            .expect("should wait for the probe timeout");
        server.on_deadline(at);
        server.poll_transmit(&limits(at), &mut sink, &mut InlineSealer);
        let counters = server.take_counters();
        counted.ptos += counters.ptos;
        counted.retransmissions += counters.retransmissions;
        if counted.ptos > 0 {
            break;
        }
    }
    assert_eq!(counted.ptos, 1);
    let last = server.recovery.space(Space::Data).next_pn() - 1;
    assert!(last > first, "a probe went");
    ack_to_server(&mut pair, at + Duration::from_millis(1), 0, first..=last);
    counted.retransmissions += pair.server.conn_mut().take_counters().retransmissions;
    assert_eq!(counted.retransmissions, 0);
}

#[test]
fn crypto_bytes_sent_again_after_a_loss_count_as_a_retransmission() {
    let mut pair = settled();
    let now = pair.now;
    let server = pair.server.conn_mut();
    server.sources.crypto[Space::Data.index()]
        .push(Bytes::from(vec![7; 100]))
        .unwrap();
    let first = server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    let last = server_ping(&mut pair, now);
    assert_eq!(last, first + 3);
    pair.server.conn_mut().take_counters();
    // The first packet, which carried the CRYPTO bytes, is three below the packet acknowledged.
    let later = now + Duration::from_millis(1);
    ack_to_server(&mut pair, later, 0, last..=last);
    let server = pair.server.conn_mut();
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(later), &mut sink, &mut InlineSealer);
    let counters = server.take_counters();
    assert_eq!((counters.lost, counters.retransmissions), (1, 1));
}

/// Returns the streams `counters` counted as opened and as closed.
fn opened_closed(counters: ConnCounters) -> (u32, u32) {
    (counters.streams_opened, counters.streams_closed)
}

#[test]
fn streams_still_open_when_the_connection_ends_count_as_closed_once() {
    let mut pair = settled();
    let now = pair.now;
    let client = pair.client.conn_mut();
    let open = client.open_stream(Dir::Bi, ORDER).unwrap();
    let mut stream = client.stream(open).unwrap();
    assert_eq!(stream.send(&mut Bytes::from_static(b"open")), Ok(4));
    let unread = client.open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = client.stream(unread).unwrap();
    assert_eq!(stream.send(&mut Bytes::from_static(b"done")), Ok(4));
    stream.finish().unwrap();
    pair.run(now + Duration::from_millis(500));
    // The applications do not take the streams' edges or read them, so both stay on each side.
    for conn in [pair.client.conn_mut(), pair.server.conn_mut()] {
        conn.abort();
        assert_eq!(
            opened_closed(conn.take_counters()),
            (2, 2),
            "{:?}",
            conn.side
        );
    }
    // Reading the finished stream to its end once the connection ended removes it, which does
    // not count again.
    let server = pair.server.conn_mut();
    let mut stream = server.stream(unread).unwrap();
    let len = stream.readable().chain_length();
    assert_eq!(len, 4);
    stream.consume(len).unwrap();
    while server.readiness().next().is_some() {}
    assert!(server.stream(unread).is_err(), "the stream is gone");
    assert_eq!(opened_closed(server.take_counters()), (0, 0));
}

/// Hands the server of `pair` a STREAM frame for the client's second bidirectional stream, which
/// opens the first one implicitly, and returns the first one.
fn open_one_implicitly(pair: &mut Pair) -> StreamId {
    let now = pair.now;
    let named = StreamId::new(Side::Client, Dir::Bi, 1).unwrap();
    let frame = Frame::Stream {
        id: named,
        offset: VarInt::ZERO,
        data: b"x",
        fin: false,
    };
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn();
    let packet = Forge::of(client, Space::Data, pn, &[frame]).seal(client);
    let server = pair.server.conn_mut();
    assert_eq!(deliver(server, now, client_addr(), packet).packets, 1);
    StreamId::new(Side::Client, Dir::Bi, 0).unwrap()
}

#[test]
fn an_implicitly_opened_stream_counts_as_opened_when_looked_up() {
    let mut pair = settled();
    pair.server.conn_mut().take_counters();
    let implicit = open_one_implicitly(&mut pair);
    let server = pair.server.conn_mut();
    assert_eq!(
        opened_closed(server.take_counters()),
        (1, 0),
        "the stream the frame names"
    );
    assert!(
        server.stream(implicit).is_ok(),
        "the lookup materializes it"
    );
    assert_eq!(
        opened_closed(server.take_counters()),
        (1, 0),
        "the stream looked up"
    );
    server.abort();
    assert_eq!(
        opened_closed(server.take_counters()),
        (0, 2),
        "both close with the connection"
    );
}

#[test]
fn a_stream_looked_up_once_the_connection_ended_is_not_counted() {
    let mut pair = settled();
    let implicit = open_one_implicitly(&mut pair);
    let server = pair.server.conn_mut();
    server.abort();
    assert_eq!(opened_closed(server.take_counters()), (1, 1));
    assert!(
        server.stream(implicit).is_ok(),
        "the lookup materializes it"
    );
    assert_eq!(opened_closed(server.take_counters()), (0, 0));
}

#[test]
fn a_stream_counts_as_opened_then_closed_on_each_side() {
    let mut pair = settled();
    pair.client.conn_mut().take_counters();
    pair.server.conn_mut().take_counters();
    let (mut client, mut server) = (App::default(), App::default());
    let id = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    client.write(id, &b"done"[..], true);
    let quiet = pair.now + Duration::from_millis(500);
    run_apps(&mut pair, quiet, &mut client, &mut server);
    assert_eq!(server.data.get(&id).map(Vec::as_slice), Some(&b"done"[..]));
    assert_eq!(
        opened_closed(pair.client.conn_mut().take_counters()),
        (1, 1)
    );
    assert_eq!(
        opened_closed(pair.server.conn_mut().take_counters()),
        (1, 1)
    );
}

#[test]
fn the_peer_opening_up_to_its_stream_limit_counts_a_saturation_once() {
    for dir in [Dir::Bi, Dir::Uni] {
        let mut pair = settled();
        let now = pair.now;
        let limit = match dir {
            Dir::Bi => pair.server.conn().config.max_streams_bidi(),
            Dir::Uni => pair.server.conn().config.max_streams_uni(),
        };
        let mut ahead = 0;
        let mut open = |pair: &mut Pair, index: u64| {
            let id = StreamId::new(Side::Client, dir, index).unwrap();
            let frame = Frame::Stream {
                id,
                offset: VarInt::ZERO,
                data: b"x",
                fin: false,
            };
            let client = pair.client.conn();
            let pn = client.recovery.space(Space::Data).next_pn() + ahead;
            ahead += 1;
            let packet = Forge::of(client, Space::Data, pn, &[frame]).seal(client);
            let server = pair.server.conn_mut();
            assert_eq!(deliver(server, now, client_addr(), packet).packets, 1);
            server.take_counters()
        };
        let saturated = |counters: ConnCounters| match dir {
            Dir::Bi => (counters.bidi_limit_saturated, counters.uni_limit_saturated),
            Dir::Uni => (counters.uni_limit_saturated, counters.bidi_limit_saturated),
        };
        pair.server.conn_mut().take_counters();
        assert_eq!(saturated(open(&mut pair, limit - 2)), (0, 0), "{dir:?}");
        assert_eq!(saturated(open(&mut pair, limit - 1)), (1, 0), "{dir:?}");
        assert_eq!(
            saturated(open(&mut pair, 0)),
            (0, 0),
            "{dir:?}: a stream the last one opened implicitly"
        );
    }
}

/// Returns the codes and counts of the RESET_STREAM frames that `counters` holds.
fn local_resets(counters: &ConnCounters) -> Vec<(u64, u32)> {
    counters
        .local_resets
        .iter()
        .map(|(code, count)| (code.0.into_inner(), count))
        .collect()
}

#[test]
fn a_reset_the_application_sends_counts_under_its_code_once() {
    let mut pair = settled();
    let server = pair.server.conn_mut();
    server.take_counters();
    let code = AppCode::from_u32(0x10c);
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    assert_eq!(server.stream(id).unwrap().reset(code), Ok(()));
    assert!(
        server.stream(id).unwrap().reset(code).is_err(),
        "a reset send half does not reset again"
    );
    assert_eq!(local_resets(&server.take_counters()), [(0x10c, 1)]);
}

/// Has the client of `pair` send 3,000 bytes on a new bidirectional stream and the server answer
/// with STOP_SENDING carrying 5, after the counters of both are taken; returns the stream.
fn stopped_by_the_server(pair: &mut Pair) -> StreamId {
    let (mut client, mut server) = (App::default(), App::default());
    let id = pair.client.conn_mut().open_stream(Dir::Bi, ORDER).unwrap();
    client.write(id, pattern(3_000), false);
    let until = pair.now + RTT;
    run_apps(pair, until, &mut client, &mut server);
    pair.client.conn_mut().take_counters();
    pair.server.conn_mut().take_counters();
    let mut stream = pair.server.conn_mut().stream(id).unwrap();
    assert_eq!(stream.stop_sending(AppCode::from_u32(5)), Ok(()));
    let until = pair.now + RTT;
    run_apps(pair, until, &mut client, &mut server);
    id
}

#[test]
fn a_reset_that_answers_the_peer_s_stop_sending_counts_under_the_peer_s_code() {
    let mut pair = settled();
    stopped_by_the_server(&mut pair);
    assert_eq!(
        local_resets(&pair.client.conn_mut().take_counters()),
        [(5, 1)]
    );
    assert_eq!(
        local_resets(&pair.server.conn_mut().take_counters()),
        [],
        "the server only asked for it"
    );
}

#[test]
fn a_held_reset_counts_once_under_the_application_s_code() {
    let setup = Setup {
        client_transport: config(|c| c.hold_stop_sending_reset(true)),
        ..Setup::default()
    };
    let (_, mut pair) = handshake(setup.pair());
    let id = stopped_by_the_server(&mut pair);
    let client = pair.client.conn_mut();
    assert_eq!(
        local_resets(&client.take_counters()),
        [],
        "the reset waits for the application"
    );
    assert_eq!(
        client.stream(id).unwrap().reset(AppCode::from_u32(9)),
        Ok(())
    );
    assert_eq!(local_resets(&client.take_counters()), [(9, 1)]);
}

#[test]
fn reset_codes_past_the_capacity_count_as_overflow() {
    let mut codes = super::ResetCodes::default();
    let capacity = super::ResetCodes::CAPACITY as u32;
    for code in 0..capacity + 2 {
        codes.add(AppCode::from_u32(code));
    }
    codes.add(AppCode::from_u32(0));
    assert_eq!(codes.iter().next(), Some((AppCode::from_u32(0), 2)));
    assert_eq!(codes.iter().count(), super::ResetCodes::CAPACITY);
    assert_eq!(codes.overflow(), 2);
}

/// A microbenchmark of the in-order 1-RTT receive path: each iteration hands the client a
/// datagram holding a PING under the next packet number. `MVFSTR_RECV_LOOP_ITERATIONS` sets the
/// number of iterations, 10,000 by default, so the cost of one iteration is the difference between
/// two runs divided by the difference of their counts.
#[test]
#[ignore = "a microbenchmark, run alone under an instruction counter"]
fn in_order_1rtt_receive() {
    let iterations = std::env::var("MVFSTR_RECV_LOOP_ITERATIONS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(10_000u64);
    let mut pair = settled();
    let now = pair.now;
    let first = pair.server.conn().recovery.space(Space::Data).next_pn();
    for pn in first..first + iterations {
        let server = pair.server.conn();
        let packet = Forge::of(server, Space::Data, pn, &[Frame::Ping]).seal(server);
        let client = pair.client.conn_mut();
        assert_eq!(deliver(client, now, server_addr(), packet).packets, 1);
    }
}
