/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the events a connection counts for the QUIC stats ([`super::ConnCounters`]).

use std::ops::Range;
use std::ops::RangeInclusive;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_crypto::InlineSealer;
use mvfstr_wire::AckForm;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Frames;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;

use super::Connection;
use super::receive_timestamp_tests::Server;
use super::receive_timestamp_tests::TimestampRange;
use super::receive_timestamp_tests::everything;
use super::receive_timestamp_tests::frame;
use super::receive_timestamp_tests::handshake_in_flight;
use super::receive_timestamp_tests::handshake_packet;
use super::receive_timestamp_tests::has_ecn;
use super::receive_timestamp_tests::held_finished;
use super::receive_timestamp_tests::plain;
use super::scone_tests::prefix_len;
use super::scone_tests::sending_scone;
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
use super::tests::open_own_one_rtt;
use super::tests::server_addr;
use crate::AppCode;
use crate::ConnCounters;
use crate::ConnStats;
use crate::DropReason;
use crate::Ecn;
use crate::PacketDrop;
use crate::ReceiveTimestamps;
use crate::RecvSummary;
use crate::RxDatagram;
use crate::RxMeta;
use crate::RxTime;
use crate::SendError;
use crate::StreamSendCounts;
use crate::TransportConfig;
use crate::TxReport;
use crate::TxSeqRange;
use crate::recovery::Space;
use crate::recovery::sent::SentFlags;
use crate::recovery::sent::SentFrame;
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
fn a_server_counts_each_scone_packet_it_sends_once() {
    // With an interval of zero, every 1-RTT-led datagram carries a SCONE packet.
    let (_, mut pair) = handshake(sending_scone(Some(Duration::ZERO)).pair());
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(10_000));
    assert_eq!(server.stream(id).unwrap().send(&mut data), Ok(10_000));
    pair.run(pair.now + Duration::from_secs(1));
    let sent = pair
        .server
        .sent
        .iter()
        .filter(|(_, datagram)| prefix_len(&datagram.data) > 0)
        .count();
    // 10,000 bytes take at least 9 datagrams.
    assert!(sent >= 9, "{sent} datagrams with a SCONE packet");
    let server = pair.server.conn_mut();
    assert_eq!(server.take_counters().scone_packets_sent as usize, sent);
    assert_eq!(server.take_counters().scone_packets_sent, 0, "counted once");
    assert_eq!(pair.client.conn_mut().take_counters().scone_packets_sent, 0);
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

/// Queues `data` on the client's send queue, and hands the server a DATAGRAM frame of `data` in
/// a 1-RTT packet numbered `pn`.
fn queue_datagram_on_both(pair: &mut Pair, pn: u64, data: &'static [u8]) {
    let client = pair.client.conn_mut();
    client
        .send_datagram(&[Bytes::from_static(data)], ORDER, None)
        .unwrap();
    let frame = [Frame::Datagram {
        data,
        with_length: true,
    }];
    let packet = Forge::of(client, Space::Data, pn, &frame).seal(client);
    let summary = deliver(pair.server.conn_mut(), pair.now, client_addr(), packet);
    assert_eq!(summary.packets, 1);
}

/// Takes the counters of both sides, and returns the datagrams the client dropped unsent and those
/// the server dropped unread.
fn take_datagram_drops(pair: &mut Pair) -> (u32, u32) {
    (
        pair.client.conn_mut().take_counters().datagram_send_dropped,
        pair.server.conn_mut().take_counters().datagram_recv_dropped,
    )
}

#[test]
fn take_counters_hands_over_each_datagram_drop_once() {
    let transport = config(|c| {
        c.max_datagram_frame_size(65535)
            .datagram_send_queue(1)
            .datagram_recv_queue(1)
    });
    let (_, mut pair) = handshake(Setup::default().transport(transport).pair());
    let pn = pair.client.conn().recovery.space(Space::Data).next_pn();
    // The client does not send and the server does not read, so each datagram after the first
    // overflows both one-datagram queues.
    queue_datagram_on_both(&mut pair, pn, b"one");
    assert_eq!(take_datagram_drops(&mut pair), (0, 0));
    queue_datagram_on_both(&mut pair, pn + 1, b"two");
    assert_eq!(take_datagram_drops(&mut pair), (1, 1));
    assert_eq!(take_datagram_drops(&mut pair), (0, 0), "already taken");
    queue_datagram_on_both(&mut pair, pn + 2, b"three");
    assert_eq!(
        take_datagram_drops(&mut pair),
        (1, 1),
        "the drop since the last take, not the total"
    );
    let client = pair.client.conn().datagram_stats().send_dropped;
    let server = pair.server.conn().datagram_stats().recv_dropped;
    assert_eq!((client, server), (2, 2), "the queues' totals");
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
pub(super) fn settled() -> Pair {
    settled_with(&Setup::default())
}

/// [`settled`] for a pair of `setup`.
fn settled_with(setup: &Setup) -> Pair {
    let (_, mut pair) = handshake(setup.pair());
    let quiet = pair.now + Duration::from_millis(500);
    pair.run(quiet);
    pair
}

/// Has the server of `pair` send one ack-eliciting packet at `now`, and returns its number.
pub(super) fn server_ping(pair: &mut Pair, now: Instant) -> u64 {
    let server = pair.server.conn_mut();
    let pn = server.recovery.space(Space::Data).next_pn();
    server.sources.ping.queue();
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    assert_eq!(
        server.recovery.space(Space::Data).next_pn(),
        pn + 1,
        "one packet"
    );
    pn
}

/// Hands the server of `pair` an ACK of its packets `acked` at `now`, in a packet the client
/// could send `ahead` packet numbers past its next one.
pub(super) fn ack_to_server(
    pair: &mut Pair,
    now: Instant,
    ahead: u64,
    acked: std::ops::RangeInclusive<u64>,
) {
    delayed_ack_to_server(pair, now, ahead, acked, 0);
}

/// [`ack_to_server`] with `ack_delay` in the frame's ACK Delay field, which the client's default
/// ack_delay_exponent of 3 scales to `ack_delay * 8` microseconds.
fn delayed_ack_to_server(
    pair: &mut Pair,
    now: Instant,
    ahead: u64,
    acked: std::ops::RangeInclusive<u64>,
    ack_delay: u32,
) {
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn() + ahead;
    let mut forge = Forge::of(client, Space::Data, pn, &[]);
    forge.ack = Some(acked);
    forge.ack_delay = VarInt::from(ack_delay);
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

/// Returns the lifetime losses by time and by reordering in the stats of the server of `pair`,
/// once its counters are taken.
fn lifetime_losses(pair: &mut Pair) -> (u64, u64) {
    let server = pair.server.conn_mut();
    server.take_counters();
    let stats = server.stats();
    (stats.lost_by_time, stats.lost_by_reorder)
}

#[test]
fn losses_count_in_the_stats_by_threshold_over_the_connections_life() {
    let mut pair = settled();
    let ms = Duration::from_millis(1);
    // Past the time threshold alone: one below the packet acknowledged, and a second older.
    let start = pair.now;
    server_ping(&mut pair, start);
    let later = start + Duration::from_secs(1);
    let acked = server_ping(&mut pair, later);
    ack_to_server(&mut pair, later + ms, 0, acked..=acked);
    assert_eq!(lifetime_losses(&mut pair), (1, 0), "by time");

    // Past the packet threshold alone: four below the newest packet acknowledged, all recent.
    let recent = later + 2 * ms;
    let first = server_ping(&mut pair, recent);
    server_ping(&mut pair, recent);
    server_ping(&mut pair, recent);
    server_ping(&mut pair, recent);
    let last = server_ping(&mut pair, recent);
    ack_to_server(&mut pair, recent + ms, 1, first + 1..=last);
    assert_eq!(lifetime_losses(&mut pair), (1, 1), "by reordering");

    // Past both: four below the newest packet acknowledged, and a second older.
    let old = recent + 2 * ms;
    let first = server_ping(&mut pair, old);
    let newer = old + Duration::from_secs(1);
    server_ping(&mut pair, newer);
    server_ping(&mut pair, newer);
    server_ping(&mut pair, newer);
    let last = server_ping(&mut pair, newer);
    ack_to_server(&mut pair, newer + ms, 2, first + 1..=last);
    assert_eq!(lifetime_losses(&mut pair), (2, 2), "by both");

    // A loss the loss timer finds counts too.
    let at = newer + 2 * ms;
    server_ping(&mut pair, at);
    let second = server_ping(&mut pair, at);
    ack_to_server(&mut pair, at + ms, 3, second..=second);
    assert_eq!(lifetime_losses(&mut pair), (2, 2), "not yet lost");
    let server = pair.server.conn_mut();
    let lost_at = server
        .recovery
        .space(Space::Data)
        .loss_time()
        .expect("should wait for the time threshold");
    server.on_deadline(lost_at, None);
    assert_eq!(lifetime_losses(&mut pair), (3, 2), "by the loss timer");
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
    server.on_deadline(at, None);
    assert_eq!(losses(&server.take_counters()), (1, 1, 0));
    ack_to_server(&mut pair, at, 1, first..=second);
    assert_eq!(pair.server.conn_mut().take_counters().spurious_losses, 1);
}

#[test]
fn a_late_ack_of_a_time_threshold_loss_raises_the_connections_time_threshold_by_default() {
    let fixed = Setup {
        server_transport: TransportConfig::builder()
            .adaptive_time_threshold(false)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    // The first PING is declared lost under 9/8, and its late ACK disproves that threshold once:
    // one step of an eighth of the RTT by default, none with the switch off.
    for (case, setup, raised) in [
        ("default", Setup::default(), (10, 8)),
        ("switched off", fixed, (9, 8)),
    ] {
        let mut pair = settled_with(&setup);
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
        let at = server
            .recovery
            .space(Space::Data)
            .loss_time()
            .expect("should wait for the time threshold");
        server.on_deadline(at, None);
        assert_eq!(losses(&server.take_counters()), (1, 1, 0), "{case}");
        assert_eq!(server.recovery.time_threshold(), (9, 8), "{case}");
        ack_to_server(&mut pair, at, 1, first..=second);
        let server = pair.server.conn_mut();
        assert_eq!(server.take_counters().spurious_losses, 1, "{case}");
        assert_eq!(server.recovery.time_threshold(), raised, "{case}");
    }
}

/// Has the server of `pair` send two PINGs at the pair's time, and the client acknowledge only the
/// second 1 ms later, which leaves the first waiting for the time threshold. Returns when the PINGs
/// went, the larger of the server's smoothed and latest RTT after that ACK, and the server's loss
/// time for the first PING.
fn a_hole_waiting_for_the_time_threshold(pair: &mut Pair) -> (Instant, Duration, Instant) {
    let sent = pair.now;
    server_ping(pair, sent);
    let second = server_ping(pair, sent);
    pair.server.conn_mut().take_counters();
    ack_to_server(pair, sent + Duration::from_millis(1), 0, second..=second);
    let server = pair.server.conn_mut();
    assert_eq!(
        losses(&server.take_counters()),
        (0, 0, 0),
        "nothing lost yet"
    );
    let rtt = server.recovery.rtt();
    let rtt = rtt.smoothed().max(rtt.latest());
    let at = server
        .recovery
        .space(Space::Data)
        .loss_time()
        .expect("should wait for the time threshold");
    (sent, rtt, at)
}

#[test]
fn a_hole_waits_nine_eighths_of_the_rtt_before_it_is_lost_by_time() {
    let mut pair = settled();
    let (sent, rtt, at) = a_hole_waiting_for_the_time_threshold(&mut pair);
    // RFC 9002's recommended 9/8.
    assert_eq!(at, sent + rtt * 9 / 8);
    let server = pair.server.conn_mut();
    server.on_deadline(at - Duration::from_nanos(1), None);
    assert_eq!(losses(&server.take_counters()), (0, 0, 0), "1 ns early");
    server.on_deadline(at, None);
    assert_eq!(
        losses(&server.take_counters()),
        (1, 1, 0),
        "at the loss time"
    );
}

#[test]
fn the_time_threshold_comes_from_the_transport_config() {
    for (numerator, denominator) in [(5, 4), (3, 2)] {
        let setup = Setup {
            server_transport: TransportConfig::builder()
                .time_threshold(numerator, denominator)
                .build()
                .unwrap(),
            ..Setup::default()
        };
        let mut pair = settled_with(&setup);
        let (sent, rtt, at) = a_hole_waiting_for_the_time_threshold(&mut pair);
        assert_eq!(
            at,
            sent + rtt * numerator / denominator,
            "{numerator}/{denominator} of {rtt:?}"
        );
    }
}

/// Has the server of `pair` send `count` PINGs at `at`, and returns the number of the first.
fn server_pings(pair: &mut Pair, at: Instant, count: u64) -> u64 {
    let first = server_ping(pair, at);
    for _ in 1..count {
        server_ping(pair, at);
    }
    first
}

#[test]
fn a_fresh_connection_declares_reordering_loss_three_packets_below_the_largest_acknowledged() {
    let mut pair = settled();
    let ms = Duration::from_millis(1);
    let now = pair.now;
    let first = server_pings(&mut pair, now, 4);
    pair.server.conn_mut().take_counters();
    // RFC 9002's packet threshold of 3: the first PING is lost once the largest acknowledged is
    // 3 above it. Over a 20 ms RTT it is far from the time threshold at both ACKs.
    ack_to_server(&mut pair, now + ms, 0, first + 1..=first + 2);
    assert_eq!(
        losses(&pair.server.conn_mut().take_counters()),
        (0, 0, 0),
        "2 below"
    );
    ack_to_server(&mut pair, now + 2 * ms, 1, first + 3..=first + 3);
    assert_eq!(
        losses(&pair.server.conn_mut().take_counters()),
        (1, 0, 1),
        "3 below"
    );
}

#[test]
fn a_packet_threshold_of_four_declares_reordering_loss_four_packets_below_the_largest_acknowledged()
{
    // 4 is mvfst's threshold of 3 under mvfst's rule that the largest acknowledged must be more
    // than 3 above.
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .packet_threshold(4)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let mut pair = settled_with(&setup);
    let ms = Duration::from_millis(1);
    let now = pair.now;
    let first = server_pings(&mut pair, now, 4);
    pair.server.conn_mut().take_counters();
    ack_to_server(&mut pair, now + ms, 0, first + 1..=first + 3);
    assert_eq!(
        losses(&pair.server.conn_mut().take_counters()),
        (0, 0, 0),
        "3 below"
    );
    let fifth = server_ping(&mut pair, now + ms);
    ack_to_server(&mut pair, now + 2 * ms, 1, fifth..=fifth);
    assert_eq!(
        losses(&pair.server.conn_mut().take_counters()),
        (1, 0, 1),
        "4 below"
    );
}

#[test]
fn a_late_ack_of_a_reordering_loss_raises_the_connections_packet_threshold() {
    let ms = Duration::from_millis(1);
    for (start, adaptive) in [(3, true), (3, false), (4, true), (4, false)] {
        let mut builder = TransportConfig::builder().adaptive_packet_threshold(adaptive);
        // 3 is the default.
        if start != 3 {
            builder = builder.packet_threshold(start);
        }
        let setup = Setup {
            server_transport: builder.build().unwrap(),
            ..Setup::default()
        };
        let case = format!("start {start}, adaptive {adaptive}");
        let mut pair = settled_with(&setup);
        let now = pair.now;
        let lost = server_pings(&mut pair, now, 5);
        pair.server.conn_mut().take_counters();
        ack_to_server(&mut pair, now + ms, 0, lost + 1..=lost + 4);
        assert_eq!(
            losses(&pair.server.conn_mut().take_counters()),
            (1, 0, 1),
            "lost 4 below, {case}"
        );
        // 1 ms later, well within mvfst's reap age of the packet.
        ack_to_server(&mut pair, now + 2 * ms, 1, lost..=lost + 4);
        let server = pair.server.conn_mut();
        assert_eq!(server.take_counters().spurious_losses, 1, "{case}");
        // The raise goes one past the distance the packet was lost at, 4, from either start.
        assert_eq!(
            server.recovery.packet_threshold(),
            if adaptive { 5 } else { start },
            "{case}"
        );

        let at = now + 3 * ms;
        let hole = server_pings(&mut pair, at, 5);
        ack_to_server(&mut pair, at + ms, 2, hole + 1..=hole + 4);
        let four_below = losses(&pair.server.conn_mut().take_counters());
        if !adaptive {
            assert_eq!(four_below, (1, 0, 1), "a hole 4 below, {case}");
            continue;
        }
        assert_eq!(four_below, (0, 0, 0), "a hole 4 below survives, {case}");
        let sixth = server_ping(&mut pair, at + ms);
        ack_to_server(&mut pair, at + 2 * ms, 3, sixth..=sixth);
        assert_eq!(
            losses(&pair.server.conn_mut().take_counters()),
            (1, 0, 1),
            "a hole 5 below is lost, {case}"
        );
    }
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
        server.on_deadline(at, None);
        ptos += server.take_counters().ptos;
        if ptos > 0 {
            break;
        }
    }
    assert_eq!(ptos, 1);
}

#[test]
fn a_probe_timeout_and_its_probe_packets_stay_in_the_stats_after_the_counters_are_taken() {
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let server = pair.server.conn_mut();
    let period = server.recovery.pto_period(Space::Data);
    let mut at = now;
    for _ in 0..10 {
        at = server
            .next_deadline()
            .expect("should wait for the probe timeout");
        server.on_deadline(at, None);
        if server.recovery.pto_count() > 0 {
            break;
        }
    }
    assert_eq!(server.recovery.pto_count(), 1);
    let data = |server: &Connection| server.recovery.space(Space::Data).next_pn();
    let before_probes = data(server);
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(at), &mut sink, &mut InlineSealer, None);
    let probes = data(server) - before_probes;
    assert_eq!(server.recovery.probes_due(Space::Data), 0);
    assert_eq!(probes, 2, "the default pto_probes, each probe a PING");
    // An ack-eliciting packet once no probe is due is not a probe.
    server.sources.ping.queue();
    server.poll_transmit(&limits(at), &mut sink, &mut InlineSealer, None);
    assert_eq!(data(server), before_probes + probes + 1);
    drop(sink.take());
    server.take_counters();

    let stats = server.stats();
    assert_eq!(
        (
            stats.total_ptos,
            stats.pto_count,
            stats.pto_probe_packets,
            stats.pto_period
        ),
        (1, 1, probes, period),
        "the period reported is the one before the timeout, without the backoff"
    );
    assert_eq!(server.recovery.pto_period(Space::Data), period * 2);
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
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    server.take_counters();
    let retransmitted = server.stats().retransmitted_bytes;
    // The client does not acknowledge the packet, so the probe timeout fires and a probe carries
    // the bytes again.
    let mut counted = ConnCounters::default();
    let mut at = now;
    for _ in 0..10 {
        at = server
            .next_deadline()
            .expect("should wait for the probe timeout");
        server.on_deadline(at, None);
        server.poll_transmit(&limits(at), &mut sink, &mut InlineSealer, None);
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
    assert_eq!(
        pair.server.conn().stats().retransmitted_bytes,
        retransmitted,
        "nor as retransmitted bytes"
    );
}

#[test]
fn packets_loss_detection_declares_lost_count_as_retransmitted_for_the_connections_life() {
    let mut pair = settled();
    let now = pair.now;
    let first = server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    let later = now + Duration::from_secs(1);
    let last = server_ping(&mut pair, later);
    let before = pair.server.conn().stats().retransmitted_packets;
    // The three earlier packets are a time threshold old when the last is acknowledged.
    ack_to_server(&mut pair, later + Duration::from_millis(1), 0, last..=last);
    let server = pair.server.conn_mut();
    server.take_counters();
    assert_eq!(server.stats().retransmitted_packets - before, 3);
    // Taking the per-interval counters leaves the lifetime count alone, and a loss the timer
    // finds adds to it.
    let at = later + Duration::from_secs(1);
    let early = server_ping(&mut pair, at);
    let acked = server_ping(&mut pair, at);
    assert_eq!(early + 1, acked);
    ack_to_server(&mut pair, at + Duration::from_millis(1), 1, acked..=acked);
    let server = pair.server.conn_mut();
    let deadline = server
        .recovery
        .space(Space::Data)
        .loss_time()
        .expect("should wait for the time threshold");
    server.on_deadline(deadline, None);
    assert_eq!(server.stats().retransmitted_packets - before, 4);
    assert!(first < last);
}

#[test]
fn bytes_acked_counts_each_in_flight_packet_once_when_newly_acknowledged() {
    let mut pair = settled();
    let now = pair.now;
    let before = pair.server.conn().stats();
    let first = server_ping(&mut pair, now);
    let second = server_ping(&mut pair, now);
    let sent = pair.server.conn().stats().sent_bytes - before.sent_bytes;
    ack_to_server(&mut pair, now + Duration::from_millis(1), 0, first..=second);
    let acked = pair.server.conn().stats().bytes_acked - before.bytes_acked;
    assert_eq!(
        acked, sent,
        "both one-packet datagrams, header and tag included"
    );
    ack_to_server(&mut pair, now + Duration::from_millis(2), 1, first..=second);
    let again = pair.server.conn().stats().bytes_acked - before.bytes_acked;
    assert_eq!(again, sent, "an ACK of acknowledged packets adds nothing");
}

#[test]
fn min_rtt_is_the_smallest_sample_and_latest_rtt_the_last() {
    let mut pair = settled();
    let mut at = pair.now;
    for (ahead, rtt) in [5, 8].into_iter().enumerate() {
        let pn = server_ping(&mut pair, at);
        at += Duration::from_millis(rtt);
        ack_to_server(&mut pair, at, ahead as u64, pn..=pn);
        at += Duration::from_millis(50);
    }
    let stats = pair.server.conn().stats();
    // The handshake's samples took the links' 20 ms round trip.
    assert_eq!(
        (stats.min_rtt, stats.latest_rtt),
        (Duration::from_millis(5), Duration::from_millis(8))
    );
}

#[test]
fn latest_ack_delay_is_the_delay_of_the_frame_that_gave_the_latest_rtt_sample() {
    let mut pair = settled();
    let now = pair.now;
    let pn = server_ping(&mut pair, now);
    // 250 * 8 microseconds.
    delayed_ack_to_server(&mut pair, now + Duration::from_millis(10), 0, pn..=pn, 250);
    let latest = |pair: &Pair| pair.server.conn().stats().latest_ack_delay;
    assert_eq!(latest(&pair), Duration::from_millis(2));
    delayed_ack_to_server(&mut pair, now + Duration::from_millis(11), 1, pn..=pn, 500);
    assert_eq!(
        latest(&pair),
        Duration::from_millis(2),
        "an ACK that gives no RTT sample leaves it"
    );
    let at = now + Duration::from_millis(50);
    let pn = server_ping(&mut pair, at);
    delayed_ack_to_server(&mut pair, at + Duration::from_millis(1), 2, pn..=pn, 1_000);
    assert_eq!(
        latest(&pair),
        Duration::from_millis(8),
        "taken as the frame carried it, larger than the sample"
    );
}

#[test]
fn min_rtt_no_ack_delay_is_the_smallest_sample_less_its_delay_among_samples_not_below_it() {
    let mut pair = settled();
    let mut at = pair.now;
    // Samples of 10 ms less 2 ms, 9 ms less nothing, and 7 ms with a larger delay of 7.5 ms,
    // which mvfst leaves out.
    for (ahead, (rtt, ack_delay)) in [(10, 250), (9, 0), (7, 937)].into_iter().enumerate() {
        let pn = server_ping(&mut pair, at);
        at += Duration::from_millis(rtt);
        delayed_ack_to_server(&mut pair, at, ahead as u64, pn..=pn, ack_delay);
        at += Duration::from_millis(50);
    }
    let stats = pair.server.conn().stats();
    assert_eq!(stats.min_rtt_no_ack_delay, Some(Duration::from_millis(8)));
    assert_eq!(
        stats.min_rtt,
        Duration::from_millis(7),
        "min_rtt keeps every sample"
    );
}

#[test]
fn stream_bytes_sent_again_after_a_detected_loss_count_as_retransmitted_bytes() {
    let mut pair = settled();
    let now = pair.now;
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(vec![7; 100]);
    assert_eq!(server.stream(id).unwrap().send(&mut data), Ok(100));
    let lost = server.recovery.space(Space::Data).next_pn();
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    let before = server.stats().retransmitted_bytes;
    server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    let last = server_ping(&mut pair, now);
    assert_eq!(last, lost + 4);
    let later = now + Duration::from_millis(1);
    // The packet threshold declares the stream's packet lost.
    ack_to_server(&mut pair, later, 0, last..=last);
    let server = pair.server.conn_mut();
    server.poll_transmit(&limits(later), &mut sink, &mut InlineSealer, None);
    assert_eq!(server.stats().retransmitted_bytes - before, 100);
}

#[test]
fn a_stream_counts_the_frames_that_carried_its_new_bytes_or_its_fin_once() {
    let mut pair = settled();
    let now = pair.now;
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(vec![7; 3_000]);
    assert_eq!(server.stream(id).unwrap().send(&mut data), Ok(3_000));
    let new_data = |server: &mut Connection| {
        let counts = server.stream(id).unwrap().send_counts().unwrap();
        u64::from(counts.new_data_packets)
    };
    let first = server.recovery.space(Space::Data).next_pn();
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    let packets = server.recovery.space(Space::Data).next_pn() - first;
    assert!(packets > 1, "3,000 bytes take more than one packet");
    assert_eq!(new_data(server), packets);
    server.stream(id).unwrap().finish().unwrap();
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    assert_eq!(new_data(server), packets + 1, "the FIN alone");
    server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    let last = server_ping(&mut pair, now);
    let later = now + Duration::from_millis(1);
    // The packet threshold declares the first packets lost, and they go again.
    ack_to_server(&mut pair, later, 0, last..=last);
    let server = pair.server.conn_mut();
    let before = server.stats().retransmitted_bytes;
    server.poll_transmit(&limits(later), &mut sink, &mut InlineSealer, None);
    assert!(server.stats().retransmitted_bytes > before);
    assert_eq!(
        new_data(server),
        packets + 1,
        "retransmissions do not count"
    );
}

#[test]
fn a_stream_counts_the_packets_loss_detection_declared_lost_with_its_bytes() {
    let mut pair = settled();
    let now = pair.now;
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(vec![7; 100]);
    assert_eq!(server.stream(id).unwrap().send(&mut data), Ok(100));
    let losses = |server: &mut Connection| server.stream(id).unwrap().send_counts().unwrap().losses;
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    server_ping(&mut pair, now);
    let last = server_ping(&mut pair, now);
    let mut at = now + Duration::from_millis(1);
    // The packet threshold declares the stream's packet lost.
    ack_to_server(&mut pair, at, 0, last..=last);
    let server = pair.server.conn_mut();
    assert_eq!(losses(server), 1);
    server.poll_transmit(&limits(at), &mut sink, &mut InlineSealer, None);

    // Nothing more is acknowledged, so a probe carries the bytes again without a loss.
    let mut ptos = 0;
    for _ in 0..10 {
        at = server
            .next_deadline()
            .expect("should wait for the probe timeout");
        server.on_deadline(at, None);
        server.poll_transmit(&limits(at), &mut sink, &mut InlineSealer, None);
        ptos += server.take_counters().ptos;
        if ptos > 0 {
            break;
        }
    }
    assert_eq!(ptos, 1);
    assert_eq!(losses(server), 1, "a probe does not count");

    let mut more = Bytes::from(vec![8; 100]);
    assert_eq!(server.stream(id).unwrap().send(&mut more), Ok(100));
    let start = server.tx_seq;
    let sent = server.poll_transmit(&limits(at), &mut sink, &mut InlineSealer, None);
    assert!(sent.datagrams > 0);
    let tx = TxSeqRange {
        start,
        end: start + u64::from(sent.datagrams),
    };
    server.on_tx_report(
        at,
        TxReport::Dropped {
            tx,
            reason: DropReason::LocalQueue,
        },
        None,
    );
    assert_eq!(losses(server), 1, "a dropped datagram does not count");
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
    server.poll_transmit(&limits(later), &mut sink, &mut InlineSealer, None);
    let counters = server.take_counters();
    assert_eq!((counters.lost, counters.retransmissions), (1, 1));
}

/// What a server's send path counted for its streams `a` and `b`: what each stream's send half
/// counted, the counts that `take_counters` handed over since the last reading, and the
/// retransmitted bytes since the first reading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SendCountsRead {
    a: StreamSendCounts,
    b: StreamSendCounts,
    retransmissions: u32,
    stream_flow_blocked: u32,
    conn_flow_blocked: u32,
    retransmitted_bytes: u64,
}

/// A server with streams `a` and `b` that sends into a sink: a packet reaches the client only as
/// far as the client's forged packets acknowledge it.
struct TwoStreams {
    pair: Pair,
    a: StreamId,
    b: StreamId,
    /// The packets the client forged, so that each takes a packet number of its own.
    forged: u64,
    /// The counts taken from the server since the last reading.
    taken: ConnCounters,
    first_retransmitted: u64,
}

impl TwoStreams {
    /// Opens `a` and `b` on the server of `pair`, after taking its counts.
    fn new(mut pair: Pair) -> Self {
        let server = pair.server.conn_mut();
        let a = server.open_stream(Dir::Uni, ORDER).unwrap();
        let b = server.open_stream(Dir::Uni, ORDER).unwrap();
        server.take_counters();
        let first_retransmitted = server.stats().retransmitted_bytes;
        Self {
            pair,
            a,
            b,
            forged: 0,
            taken: ConnCounters::default(),
            first_retransmitted,
        }
    }

    fn server(&mut self) -> &mut Connection {
        self.pair.server.conn_mut()
    }

    /// Offers `len` bytes to stream `id` and returns how many it took.
    fn send(&mut self, id: StreamId, len: usize) -> usize {
        let mut data = Bytes::from(vec![7; len]);
        self.server().stream(id).unwrap().send(&mut data).unwrap()
    }

    fn finish(&mut self, id: StreamId) {
        self.server().stream(id).unwrap().finish().unwrap();
    }

    /// Lets the server send at `at` and returns the numbers of the packets it sent.
    fn transmit(&mut self, at: Instant) -> Range<u64> {
        let server = self.server();
        let first = server.recovery.space(Space::Data).next_pn();
        let mut sink = VecSink::new(1500);
        server.poll_transmit(&limits(at), &mut sink, &mut InlineSealer, None);
        first..server.recovery.space(Space::Data).next_pn()
    }

    /// Has the server send four PINGs at `at`; returns the number of the last.
    fn pings(&mut self, at: Instant) -> u64 {
        server_ping(&mut self.pair, at);
        server_ping(&mut self.pair, at);
        server_ping(&mut self.pair, at);
        server_ping(&mut self.pair, at)
    }

    /// Hands the server, at `at`, a client packet with an ACK of `acked`.
    fn ack(&mut self, at: Instant, acked: RangeInclusive<u64>) {
        ack_to_server(&mut self.pair, at, self.forged, acked);
        self.forged += 1;
    }

    /// Hands the server, at `at`, a client packet that carries `frame`.
    fn from_client(&mut self, at: Instant, frame: Frame<'_>) {
        let client = self.pair.client.conn();
        let pn = client.recovery.space(Space::Data).next_pn() + self.forged;
        let packet = Forge::of(client, Space::Data, pn, &[frame]).seal(client);
        self.forged += 1;
        assert_eq!(deliver(self.server(), at, client_addr(), packet).packets, 1);
    }

    /// Takes the server's counts and adds them to those taken since the last reading.
    fn take(&mut self) -> ConnCounters {
        let counters = self.server().take_counters();
        self.taken.retransmissions += counters.retransmissions;
        self.taken.stream_flow_blocked += counters.stream_flow_blocked;
        self.taken.conn_flow_blocked += counters.conn_flow_blocked;
        counters
    }

    /// Fires the server's timers until a probe timeout, and lets the server send after each;
    /// returns the time of the probe timeout and the packets sent after it.
    fn probe_timeout(&mut self) -> (Instant, Range<u64>) {
        for _ in 0..10 {
            let at = self
                .server()
                .next_deadline()
                .expect("should wait for the probe timeout");
            self.server().on_deadline(at, None);
            let sent = self.transmit(at);
            if self.take().ptos > 0 {
                return (at, sent);
            }
        }
        panic!("no probe timeout");
    }

    fn read(&mut self) -> SendCountsRead {
        self.take();
        let taken = std::mem::take(&mut self.taken);
        let (a, b) = (self.a, self.b);
        let server = self.server();
        SendCountsRead {
            a: server.stream(a).unwrap().send_counts().unwrap(),
            b: server.stream(b).unwrap().send_counts().unwrap(),
            retransmissions: taken.retransmissions,
            stream_flow_blocked: taken.stream_flow_blocked,
            conn_flow_blocked: taken.conn_flow_blocked,
            retransmitted_bytes: server.stats().retransmitted_bytes - self.first_retransmitted,
        }
    }

    /// Returns the STREAM frames of stream `id` that the server's packet `pn` carried, as
    /// `(offset, len, fin)`, and whether the packet was a probe.
    fn frames_of(&mut self, pn: u64, id: StreamId) -> (Vec<(u64, u16, bool)>, bool) {
        let space = self.server().recovery.space(Space::Data);
        let packet = space.get(pn).expect("a packet in flight");
        let frames = packet
            .frames()
            .filter_map(|frame| match *frame {
                SentFrame::Stream {
                    id: of,
                    offset,
                    len,
                    fin,
                    ..
                } if of == id => Some((offset, len, fin)),
                _ => None,
            })
            .collect();
        (frames, packet.flags.contains(SentFlags::PROBE))
    }
}

/// Returns a stream's send counts.
fn sent(new_data_packets: u32, losses: u32) -> StreamSendCounts {
    StreamSendCounts {
        new_data_packets,
        losses,
    }
}

#[test]
fn two_streams_count_each_new_frame_loss_retransmission_and_block_once() {
    // Each server stream may take 4,000 bytes, and the connection 6,000.
    let setup = Setup {
        client_transport: config(|c| c.max_stream_data_uni(4_000).max_data(6_000)),
        ..Setup::default()
    };
    let (_, mut pair) = handshake(setup.pair());
    let quiet = pair.now + Duration::from_millis(500);
    pair.run(quiet);
    let now = pair.now;
    let mut s = TwoStreams::new(pair);
    let (a, b) = (s.a, s.b);

    // New bytes on both streams, interleaved, until `a` spends its stream credit with a byte
    // more to send.
    assert_eq!(s.send(a, 2_500), 2_500);
    assert_eq!(s.send(b, 400), 400);
    let first = s.transmit(now);
    assert_eq!(s.send(a, 1_501), 1_500, "a's stream limit refuses a byte");
    s.transmit(now);
    let (tail, _) = s.frames_of(first.end - 1, a);
    let (head, _) = s.frames_of(first.end - 1, b);
    assert!(
        !tail.is_empty() && head == [(0, 400, false)],
        "a packet carries the tail of a and all of b"
    );
    let expected = SendCountsRead {
        a: sent(5, 0),
        b: sent(1, 0),
        stream_flow_blocked: 1,
        ..SendCountsRead::default()
    };
    assert_eq!(s.read(), expected, "new bytes up to a's stream limit");

    assert_eq!(s.send(a, 100), 0, "a's stream credit is spent");
    let expected = SendCountsRead {
        stream_flow_blocked: 0,
        ..expected
    };
    assert_eq!(s.read(), expected, "a refused at the same limit");

    // The packet threshold declares the first two packets lost, and they go again outside a
    // probe while a is still at its stream limit.
    let lost: u64 = (first.start..first.start + 2)
        .flat_map(|pn| s.frames_of(pn, a).0)
        .map(|(_, len, _)| u64::from(len))
        .sum();
    let last = s.pings(now);
    let later = now + Duration::from_millis(1);
    s.ack(later, first.start + 2..=last);
    let resent = s.transmit(later);
    let expected = SendCountsRead {
        a: sent(5, 2),
        retransmissions: 2,
        retransmitted_bytes: lost,
        ..expected
    };
    assert_eq!(s.read(), expected, "the first packets lost and sent again");

    // The probes carry the bytes in flight again, and the first of b's new bytes ride in the
    // last probe, the rest in the packet after it.
    assert_eq!(s.send(b, 200), 200);
    let (at, probes) = s.probe_timeout();
    let carried_b = probes.clone().any(|pn| {
        let (frames, probe) = s.frames_of(pn, b);
        probe && !frames.is_empty()
    });
    assert!(carried_b, "b's new bytes went in a probe");
    let expected = SendCountsRead {
        b: sent(3, 0),
        retransmissions: 0,
        ..expected
    };
    assert_eq!(s.read(), expected, "a probe timeout");

    // Once every packet in flight is acknowledged, a takes more bytes at a raised limit.
    let at = at + Duration::from_millis(1);
    s.ack(at, resent.start..=probes.end - 1);
    s.from_client(
        at,
        Frame::MaxStreamData {
            id: a,
            max: VarInt::from_u32(5_000),
        },
    );
    assert_eq!(s.send(a, 1_001), 1_000, "the raised limit refuses a byte");
    let raised = s.transmit(at);
    let expected = SendCountsRead {
        a: sent(6, 2),
        stream_flow_blocked: 1,
        ..expected
    };
    assert_eq!(s.read(), expected, "a blocked at a raised limit");

    // b's bytes spend the connection credit with bytes still staged.
    assert_eq!(s.send(b, 1_000), 1_000);
    let blocked = s.transmit(at);
    let expected = SendCountsRead {
        b: sent(4, 0),
        stream_flow_blocked: 0,
        conn_flow_blocked: 1,
        ..expected
    };
    assert_eq!(s.read(), expected, "the connection blocked");

    // a's FIN goes alone; b's goes with its last bytes once the connection credit rises.
    let at = at + Duration::from_millis(1);
    s.ack(at, raised.start..=blocked.end - 1);
    s.finish(a);
    let fin_alone = s.transmit(at);
    assert_eq!(s.frames_of(fin_alone.start, a).0, [(5_000, 0, true)]);
    let expected = SendCountsRead {
        a: sent(7, 2),
        conn_flow_blocked: 0,
        ..expected
    };
    assert_eq!(s.read(), expected, "a's FIN alone");
    s.finish(b);
    s.from_client(at, Frame::MaxData(VarInt::from_u32(7_000)));
    let last_bytes = s.transmit(at);
    assert_eq!(s.frames_of(last_bytes.start, b).0, [(1_000, 600, true)]);
    let expected = SendCountsRead {
        b: sent(5, 0),
        ..expected
    };
    assert_eq!(s.read(), expected, "b's FIN with its last bytes");

    // The packet threshold declares the packet with a's FIN alone lost, and the FIN goes again.
    let last = s.pings(at);
    let later = at + Duration::from_millis(1);
    s.ack(later, last_bytes.start..=last);
    let again = s.transmit(later);
    assert_eq!(s.frames_of(again.start, a).0, [(5_000, 0, true)]);
    let expected = SendCountsRead {
        a: sent(7, 3),
        retransmissions: 1,
        ..expected
    };
    assert_eq!(s.read(), expected, "a's lost FIN alone sent again");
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

/// Returns a pair past the handshake whose two sides advertise reset_stream_at and whose client
/// holds the RESET_STREAM that answers a STOP_SENDING if `hold`
/// ([`hold_stop_sending_reset`](crate::TransportConfig::hold_stop_sending_reset)), with the
/// client's counters taken.
fn reliable_resets(hold: bool) -> Pair {
    let setup = Setup {
        client_transport: config(|c| c.reset_stream_at(true).hold_stop_sending_reset(hold)),
        server_transport: config(|c| c.reset_stream_at(true)),
        ..Setup::default()
    };
    let (_, mut pair) = handshake(setup.pair());
    pair.client.conn_mut().take_counters();
    pair
}

/// Opens a unidirectional stream on `conn` with 3,000 bytes staged.
fn staged_stream(conn: &mut Connection) -> StreamId {
    let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = conn.stream(id).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(3_000))), Ok(3_000));
    id
}

#[test]
fn a_reliable_reset_counts_under_its_code_once() {
    let mut pair = reliable_resets(false);
    let client = pair.client.conn_mut();
    let id = staged_stream(client);
    let mut stream = client.stream(id).unwrap();
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 1_000), Ok(()));
    assert_eq!(
        stream.reset_at(AppCode::from_u32(9), 1_000),
        Err(SendError::Ended),
        "a reset send half does not reset again"
    );
    assert_eq!(local_resets(&client.take_counters()), [(9, 1)]);
}

#[test]
fn a_reset_after_reset_at_counts_under_the_first_code() {
    let mut pair = reliable_resets(false);
    let client = pair.client.conn_mut();
    let id = staged_stream(client);
    let mut stream = client.stream(id).unwrap();
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 1_000), Ok(()));
    assert_eq!(stream.reset(AppCode::from_u32(5)), Ok(()));
    assert_eq!(local_resets(&client.take_counters()), [(9, 2)]);
}

#[test]
fn a_stop_sending_after_reset_at_counts_its_reset_stream_under_the_first_code() {
    let mut pair = reliable_resets(true);
    let (mut client, mut server) = (App::default(), App::default());
    let id = pair.client.conn_mut().open_stream(Dir::Bi, ORDER).unwrap();
    client.write(id, pattern(3_000), false);
    let until = pair.now + RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    pair.client.conn_mut().take_counters();
    let mut stream = pair.client.conn_mut().stream(id).unwrap();
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 1_000), Ok(()));
    let mut stream = pair.server.conn_mut().stream(id).unwrap();
    assert_eq!(stream.stop_sending(AppCode::from_u32(5)), Ok(()));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(
        local_resets(&pair.client.conn_mut().take_counters()),
        [(9, 2)]
    );
}

#[test]
fn a_reliable_reset_with_no_reliable_bytes_counts_once() {
    let mut pair = reliable_resets(false);
    let client = pair.client.conn_mut();
    let id = staged_stream(client);
    let mut stream = client.stream(id).unwrap();
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 0), Ok(()));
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

/// Returns the receive timestamps `counters` holds: legacy, extended ACK and draft-02.
fn timestamps(counters: &ConnCounters) -> (u32, u32, u32) {
    (
        counters.ack_timestamps_legacy,
        counters.ack_timestamps_extended,
        counters.ack_timestamps_draft,
    )
}

/// Five timestamps from Largest Acknowledged down.
const FIVE: [TimestampRange<'static>; 1] = [(0, &[1_000, 10, 10, 10, 10])];

#[test]
fn an_advertised_form_counts_the_timestamps_that_name_outstanding_packets_under_its_type() {
    let cases = [
        (AckForm::ReceiveTimestamps, (3, 0, 0)),
        (AckForm::Extended { features: 2 }, (0, 3, 0)),
        (AckForm::Extended { features: 3 }, (0, 3, 0)),
        (AckForm::Draft02, (0, 0, 3)),
        (AckForm::Draft02Ecn, (0, 0, 3)),
    ];
    for (form, counted) in cases {
        let mut server = Server::new(everything());
        let first = *server.sent.start();
        assert_eq!(server.receive(&plain(&(first..=first + 1), false)), None);
        server.server().take_counters();
        // The timestamps name the five packets, of which the first two are acknowledged.
        let sent = server.sent.clone();
        assert_eq!(server.receive(&frame(form, &sent, &FIVE)), None, "{form:?}");
        assert_eq!(
            timestamps(&server.server().take_counters()),
            counted,
            "{form:?}"
        );
    }
}

#[test]
fn a_form_whose_timestamps_are_not_mapped_counts_nothing() {
    let ecn_only = AckForm::Extended { features: 1 };
    let timestamps_only = AckForm::Extended { features: 2 };
    let unrequested = ReceiveTimestamps {
        request: None,
        ..everything()
    };
    for (form, config) in [(ecn_only, everything()), (timestamps_only, unrequested)] {
        let mut server = Server::new(config);
        server.server().take_counters();
        let sent = server.sent.clone();
        assert_eq!(server.receive(&frame(form, &sent, &FIVE)), None, "{form:?}");
        assert_eq!(server.outstanding(), [], "{form:?}");
        assert_eq!(
            timestamps(&server.server().take_counters()),
            (0, 0, 0),
            "{form:?}"
        );
    }
    // Timestamps are mapped in the application data space only.
    for form in [
        AckForm::ReceiveTimestamps,
        AckForm::Extended { features: 3 },
    ] {
        let mut pair = held_finished(everything());
        let acked = handshake_in_flight(&pair);
        pair.server.conn_mut().take_counters();
        assert_eq!(
            handshake_packet(&mut pair, &frame(form, &acked, &FIVE)),
            None
        );
        let counters = pair.server.conn_mut().take_counters();
        assert_eq!(timestamps(&counters), (0, 0, 0), "{form:?}");
    }
}

#[test]
fn each_form_acknowledges_as_the_plain_ack_with_its_fields() {
    let forms = [
        AckForm::ReceiveTimestamps,
        AckForm::Extended { features: 0 },
        AckForm::Extended { features: 1 },
        AckForm::Extended { features: 2 },
        AckForm::Extended { features: 3 },
        AckForm::Draft02,
        AckForm::Draft02Ecn,
    ];
    // What the server holds once it took the ACK that `bytes` builds: the packets still in
    // flight, and its stats but for the bytes received.
    let outcome = |bytes: &dyn Fn(&RangeInclusive<u64>) -> Vec<u8>| {
        let mut server = Server::new(everything());
        let first = *server.sent.start();
        // The ACK leaves out the first two packets, which reordering declares lost.
        assert_eq!(server.receive(&bytes(&(first + 2..=first + 4))), None);
        let stats = server.server().stats();
        let stats = ConnStats {
            recv_bytes: 0,
            ..stats
        };
        (server.outstanding(), stats)
    };
    for form in forms {
        let twin = outcome(&|acked| plain(acked, has_ecn(form)));
        let taken = outcome(&|acked| frame(form, acked, &FIVE));
        assert_eq!(taken, twin, "{form:?}");
    }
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

/// Returns the frames of each 1-RTT packet in `datagram`, which `conn` sent, PADDING left out.
fn frames_sent(conn: &Connection, datagram: &[u8]) -> Vec<Vec<String>> {
    open_own_one_rtt(conn, datagram)
        .iter()
        .map(|plaintext| {
            Frames::new(plaintext)
                .map(|frame| frame.expect("a frame"))
                .filter(|frame| !matches!(frame, Frame::Padding { .. }))
                .map(|frame| match frame {
                    Frame::Ping => "PING".to_owned(),
                    Frame::Ack(_) => "ACK".to_owned(),
                    Frame::Stream { .. } => "STREAM".to_owned(),
                    other => format!("{other:?}"),
                })
                .collect()
        })
        .collect()
}

#[test]
fn a_probe_timeout_with_one_packet_in_flight_sends_one_ping_only_probe() {
    let mut pair = settled();
    let now = pair.now;
    let server = pair.server.conn_mut();
    // One packet of stream data, which the client never receives.
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(100));
    assert_eq!(server.stream(id).unwrap().send(&mut data), Ok(100));
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    assert_eq!(sink.take().len(), 1, "the stream takes one datagram");
    let pto = server
        .loss_deadline()
        .expect("the packet arms the probe timeout");
    server.on_deadline(pto, None);
    server.take_counters();
    server.poll_transmit(&limits(pto), &mut sink, &mut InlineSealer, None);
    let probes: Vec<Vec<Vec<String>>> = sink
        .take()
        .iter()
        .map(|datagram| frames_sent(server, &datagram.data))
        .collect();
    // The first probe carries the packet's STREAM frame again, and the second has nothing but a
    // PING to carry.
    assert_eq!(probes.len(), 2, "{probes:?}");
    assert!(
        probes[0].iter().flatten().any(|frame| frame == "STREAM"),
        "{probes:?}"
    );
    assert_eq!(probes[1], [["PING"]], "{probes:?}");
    assert_eq!(server.take_counters().ping_only_probes, 1);
}

/// Hands `conn` `datagrams` from `src` in one receive batch at `now`.
fn deliver_batch(
    conn: &mut Connection,
    now: Instant,
    src: std::net::SocketAddr,
    mut datagrams: Vec<Vec<u8>>,
) -> RecvSummary {
    let meta = RxMeta {
        src,
        dst_ip: None,
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    };
    let mut batch: Vec<RxDatagram<'_>> = datagrams
        .iter_mut()
        .map(|data| RxDatagram {
            meta: &meta,
            data: data.as_mut_slice(),
        })
        .collect();
    conn.recv_batch(now, &mut batch, None)
}

/// Returns a 1-RTT packet from `peer` numbered `pn` with an ACK frame of its peer's packet
/// `acked`, then `frames`, padded to `len` bytes.
fn acking(peer: &Connection, pn: u64, acked: u64, frames: &[Frame<'_>], len: usize) -> Vec<u8> {
    let mut forge = Forge::of(peer, Space::Data, pn, frames);
    forge.ack = Some(acked..=acked);
    forge.len = len;
    forge.seal(peer)
}

#[test]
fn received_packets_of_only_ack_and_padding_count_as_ack_only() {
    let mut pair = settled();
    let now = pair.now;
    let ping = server_ping(&mut pair, now);
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn();
    // An ACK alone, an ACK padded, an ACK with a PING, and an ACK alone again.
    let packets = vec![
        acking(client, pn, ping, &[], 0),
        acking(client, pn + 1, ping, &[], 200),
        acking(client, pn + 2, ping, &[Frame::Ping], 0),
        acking(client, pn + 3, ping, &[], 0),
    ];
    let server = pair.server.conn_mut();
    server.take_counters();
    let summary = deliver_batch(server, now, client_addr(), packets);
    assert_eq!(summary.packets, 4, "{summary:?}");
    assert_eq!(server.take_counters().ack_only_received, 3);
}
