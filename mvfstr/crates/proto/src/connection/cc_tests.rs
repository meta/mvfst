/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Congestion control, pacing and retransmission tests over the pair harness of
//! [`crate::testing`].

use std::num::NonZeroU64;
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Frames;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;

use super::Connection;
use super::stream_tests::App;
use super::stream_tests::ORDER;
use super::stream_tests::RTT;
use super::stream_tests::config;
use super::stream_tests::pattern;
use super::stream_tests::run_apps;
use super::tests::Forge;
use super::tests::deliver;
use super::tests::handshake;
use super::tests::limits;
use super::tests::open_own;
use super::tests::server_addr;
use super::tests::start;
use crate::AckPolicy;
use crate::AppCode;
use crate::CongestionControl;
use crate::CreditDue;
use crate::DatagramSize;
use crate::DropReason;
use crate::InlineSealer;
use crate::LossRecoveryRules;
use crate::Release;
use crate::SendOrder;
use crate::Stop;
use crate::ThrottleBucket;
use crate::TransportConfig;
use crate::TxClass;
use crate::TxLimits;
use crate::TxOutcome;
use crate::TxReport;
use crate::TxSeqRange;
use crate::cc::Bbr3Config;
use crate::cc::Bbr3Rules;
use crate::cc::bbr3::State;
use crate::cc::bbr3::tests::up_and_idle;
use crate::cc::bbr3::tests::up_and_idle_at;
use crate::config::TransportConfigBuilder;
use crate::pacer::BurstProgram;
use crate::pacer::Bursts;
use crate::pacer::Pacer;
use crate::pacer::PacingUnavailable;
use crate::recovery::Space;
use crate::testing::Loss;
use crate::testing::Pair;
use crate::testing::PairConfig;
use crate::testing::Peer;
use crate::testing::SentDatagram;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;

const CONTROLLERS: [CongestionControl; 2] = [CongestionControl::NewReno, CongestionControl::Cubic];

/// Sets up a pair whose client sends with `client` into flow-control windows too wide to limit it.
pub(super) fn setup(client: Arc<TransportConfig>) -> Setup {
    Setup {
        client_transport: client,
        server_transport: config(|c| c.max_data(1 << 40).max_stream_data_uni(1 << 30)),
        ..Setup::default()
    }
}

/// A client sending `len` bytes on a unidirectional stream, ended with the FIN, to a server
/// that reads everything.
pub(super) struct Bulk {
    id: StreamId,
    client: App,
    server: App,
}

impl Bulk {
    pub(super) fn start(pair: &mut Pair, len: usize) -> Self {
        let id = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
        let mut client = App::default();
        client.write(id, pattern(len), true);
        Self {
            id,
            client,
            server: App::default(),
        }
    }

    /// Runs the pair until `until`.
    pub(super) fn run(&mut self, pair: &mut Pair, until: Instant) {
        self.run_with(pair, until, |_| {});
    }

    /// Runs the pair until `until`, calling `each` once everything due at an instant has run.
    pub(super) fn run_with(
        &mut self,
        pair: &mut Pair,
        until: Instant,
        mut each: impl FnMut(&Pair),
    ) {
        loop {
            // The application tops its stream up for as long as the client sends, so the stream's
            // staging cap does not limit the client.
            loop {
                let (now, sent) = (pair.now, pair.client.sent.len());
                run_apps(pair, now, &mut self.client, &mut self.server);
                if pair.client.sent.len() == sent {
                    break;
                }
            }
            each(pair);
            match pair.next_event() {
                Some(at) if at <= until => pair.now = at,
                _ => {
                    pair.now = pair.now.max(until);
                    return;
                }
            }
        }
    }

    /// Returns how many bytes the server has read.
    pub(super) fn received(&self) -> usize {
        self.server.data.get(&self.id).map_or(0, Vec::len)
    }
}

#[test]
fn acknowledgments_grow_the_window_of_a_sender_the_window_limits() {
    for cc in CONTROLLERS {
        let (_, mut pair) = handshake(setup(config(|c| c.congestion_control(cc))).pair());
        let initial = pair.client.conn().stats().cwnd;
        let mut bulk = Bulk::start(&mut pair, 1 << 20);
        let until = pair.now + 5 * RTT;
        bulk.run(&mut pair, until);
        assert!(bulk.received() > 0, "{cc:?}");
        let cwnd = pair.client.conn().stats().cwnd;
        assert!(cwnd > 2 * initial, "{cc:?}: cwnd {cwnd}, initial {initial}");
    }
}

#[test]
fn the_window_starts_at_the_configured_initial_window_and_stops_at_the_maximum() {
    for cc in CONTROLLERS {
        let client = config(|c| c.congestion_control(cc).initial_window(4).max_window(30));
        let (_, pair) = start(setup(client.clone()).pair());
        assert_eq!(pair.client.conn().stats().cwnd, 4 * 1200, "{cc:?}");
        let (_, mut pair) = handshake(setup(client).pair());
        let mut bulk = Bulk::start(&mut pair, 4 << 20);
        let mut largest = 0;
        for _ in 0..20 {
            let until = pair.now + RTT;
            bulk.run(&mut pair, until);
            largest = largest.max(pair.client.conn().stats().cwnd);
        }
        assert_eq!(largest, 30 * 1200, "{cc:?}");
    }
}

/// Returns the datagrams `peer` sent at the first instant at or after `at`, as indices into its
/// sent list, which are also its link's indices.
fn burst(peer: &Peer, at: Instant) -> Range<usize> {
    let first = peer
        .sent
        .iter()
        .position(|(sent, _)| *sent >= at)
        .expect("a datagram sent at or after `at`");
    let instant = peer.sent[first].0;
    let len = peer.sent[first..]
        .iter()
        .take_while(|(sent, _)| *sent == instant)
        .count();
    first..first + len
}

/// Runs a bulk transfer over `config` with the client's datagrams `dropped` lost, for `rounds`
/// round trips of the test RTT, and returns the pair and how often the slow start threshold
/// changed between instants.
fn reductions(mut config: PairConfig, dropped: Vec<usize>, rounds: u32) -> (Pair, usize) {
    config.to_server.loss = Loss::Drop(dropped);
    let (_, mut pair) = handshake(config);
    let mut bulk = Bulk::start(&mut pair, 8 << 20);
    let mut last = pair.client.conn().cc.ssthresh();
    let mut changes = 0;
    let until = pair.now + rounds * RTT;
    bulk.run_with(&mut pair, until, |pair| {
        let ssthresh = pair.client.conn().cc.ssthresh();
        changes += usize::from(ssthresh != last);
        last = ssthresh;
    });
    (pair, changes)
}

#[test]
fn losses_in_one_recovery_period_reduce_the_window_once() {
    for cc in CONTROLLERS {
        let config = setup(config(|c| c.congestion_control(cc))).pair();
        let (probe, _) = reductions(config.clone(), Vec::new(), 1);
        // The first loss is found by the next ACK, the last only later, because it ends its flight.
        let flight = burst(&probe.client, probe.client.sent[0].0 + RTT / 2);
        assert!(flight.len() >= 5, "{cc:?}: a flight of {flight:?}");
        let dropped = vec![flight.start, flight.end - 1];
        let (pair, changes) = reductions(config, dropped, 3);
        assert_eq!(pair.client.conn().stats().lost_packets, 2, "{cc:?}");
        assert_eq!(changes, 1, "{cc:?}");
    }
}

#[test]
fn a_loss_the_loss_timer_finds_reduces_the_window() {
    for cc in CONTROLLERS {
        // A message of two datagrams whose first is lost: the second is acknowledged before the
        // first is a time threshold old, and the client then stays quiet, so the timer finds it.
        let round = |dropped| {
            let mut config = setup(config(|c| c.congestion_control(cc))).pair();
            config.to_server.loss = Loss::Drop(dropped);
            let (_, mut pair) = handshake(config);
            pair.run(pair.now + RTT);
            let first = pair.client.sent.len();
            let mut bulk = Bulk::start(&mut pair, 2_000);
            let until = pair.now + 2 * RTT;
            bulk.run(&mut pair, until);
            assert_eq!(bulk.received(), 2_000, "{cc:?}");
            (pair, first)
        };
        let (probe, first) = round(Vec::new());
        assert_eq!(probe.client.sent[first].0, probe.client.sent[first + 1].0);
        let (pair, _) = round(vec![first]);
        assert_eq!(pair.client.conn().stats().lost_packets, 1, "{cc:?}");
        assert!(pair.client.conn().cc.ssthresh() < u64::MAX, "{cc:?}");
    }
}

/// Loses every datagram.
const BLACKOUT: Loss = Loss::Seeded {
    seed: 0,
    per_mille: 1000,
};

#[test]
fn persistent_congestion_collapses_the_window_to_the_minimum() {
    for (rules, cc) in [LossRecoveryRules::Rfc9002, LossRecoveryRules::Mvfst]
        .into_iter()
        .flat_map(|rules| CONTROLLERS.map(|cc| (rules, cc)))
    {
        let client = config(|c| {
            c.congestion_control(cc)
                .min_window(4)
                .loss_recovery_rules(rules)
        });
        let (_, mut pair) = handshake(setup(client).pair());
        let mut bulk = Bulk::start(&mut pair, 8 << 20);
        let until = pair.now + RTT;
        bulk.run(&mut pair, until);
        // Every packet sent for a second is lost, PTO probes included, which spans well over the
        // persistent congestion duration of three PTOs.
        pair.client.conn_mut().take_counters();
        pair.to_server.set_loss(BLACKOUT);
        let until = pair.now + 10 * RTT;
        bulk.run(&mut pair, until);
        pair.to_server.set_loss(Loss::None);
        let mut smallest = u64::MAX;
        let until = pair.now + 20 * RTT;
        bulk.run_with(&mut pair, until, |pair| {
            smallest = smallest.min(pair.client.conn().stats().cwnd);
        });
        // The losses of the ACK that establishes persistent congestion reach the controller
        // before its acknowledgments, as in RFC 9002, so the window restarts from the minimum and
        // grows in slow start by the two PTO probes the ACK acknowledges.
        assert!(
            (4 * 1200..=6 * 1200).contains(&smallest),
            "{rules:?}, {cc:?}: smallest window {smallest}"
        );
        // Under mvfst's rules persistent congestion is judged only on an acknowledgment; under RFC
        // 9002's a loss timer pass may judge it too. The server receives nothing in the blackout,
        // so no ACK raises the largest acknowledged above the packets sent before it, and the
        // client's loss timer has nothing to declare. The first ACK after it acknowledges the
        // probes that got through and declares lost every earlier packet: those sent in the
        // blackout, a span far longer than three PTOs, with no packet acknowledged between them.
        // Under mvfst's rules no packet that ACK acknowledges was sent inside that span either. So
        // that one ACK establishes persistent congestion under both.
        let counters = pair.client.conn_mut().take_counters();
        assert_eq!(counters.persistent_congestion, 1, "{rules:?}, {cc:?}");
        assert!(counters.ptos > 0, "{rules:?}, {cc:?}");
    }
}

#[test]
fn cubic_does_not_count_idle_time_as_time_to_grow_the_window() {
    // A transfer with one early loss, which leaves CUBIC in congestion avoidance.
    let round = |dropped| {
        let mut config = setup(config(|c| c.congestion_control(CongestionControl::Cubic))).pair();
        config.to_server.loss = Loss::Drop(dropped);
        let (_, mut pair) = handshake(config);
        let mut bulk = Bulk::start(&mut pair, 1 << 20);
        let until = pair.now + 10 * RTT;
        bulk.run(&mut pair, until);
        assert_eq!(bulk.received(), 1 << 20);
        pair
    };
    let probe = round(Vec::new());
    let flight = burst(&probe.client, probe.client.sent[0].0 + RTT / 2);
    let mut pair = round(vec![flight.start]);
    assert!(pair.client.conn().cc.ssthresh() < u64::MAX);
    pair.run(pair.now + 100 * RTT);
    let before = pair.client.conn().stats().cwnd;
    let mut bulk = Bulk::start(&mut pair, 8 << 20);
    let until = pair.now + RTT;
    bulk.run(&mut pair, until);
    // Ten idle seconds counted on the cubic curve would grow the window by half each round
    // trip; near the curve's plateau it grows by a few datagrams in the five that follow.
    let after = pair.client.conn().stats().cwnd;
    assert!(after * 4 < before * 5, "cwnd {before} grew to {after}");
}

#[test]
fn cubic_undoes_a_reduction_whose_losses_prove_spurious() {
    let cubic = config(|c| c.congestion_control(CongestionControl::Cubic));
    let (_, mut pair) = handshake(setup(cubic).pair());
    pair.run(pair.now + RTT);
    let now = pair.now;
    let Pair { client, server, .. } = &mut pair;
    let (client, server) = (client.conn_mut(), server.conn());
    let first = client.recovery.space(Space::Data).next_pn();
    let id = client.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(6_000));
    client.stream(id).unwrap().send(&mut data).unwrap();
    client.poll_transmit(
        &limits(now),
        &mut VecSink::new(1500),
        &mut InlineSealer,
        None,
    );
    let last = client.recovery.space(Space::Data).next_pn() - 1;
    assert!(last >= first + 3, "packets {first}..={last}");
    let cwnd = client.stats().cwnd;
    // Hand-built ACKs from the server, whose packet numbers it never used.
    let pn = server.recovery.space(Space::Data).next_pn() + 10;
    let ack = |range, pn| {
        let mut forge = Forge::of(server, Space::Data, pn, &[]);
        forge.ack = Some(range);
        forge.seal(server)
    };
    let rtt = Duration::from_millis(20);
    deliver(client, now + rtt, server_addr(), ack(first + 1..=last, pn));
    assert!(
        client.stats().cwnd < cwnd,
        "the first packet was declared lost"
    );
    deliver(
        client,
        now + 2 * rtt,
        server_addr(),
        ack(first..=last, pn + 1),
    );
    assert_eq!(client.stats().cwnd, cwnd);
}

/// Queues `len` more bytes on stream `id` of `conn` and makes one attempt at `now`, its
/// datagrams discarded.
fn send_more(conn: &mut Connection, id: StreamId, len: usize, now: Instant) -> TxOutcome {
    let mut data = Bytes::from(pattern(len));
    assert_eq!(conn.stream(id).unwrap().send(&mut data), Ok(len));
    conn.poll_transmit(
        &limits(now),
        &mut VecSink::new(1500),
        &mut InlineSealer,
        None,
    )
}

#[test]
fn an_ack_reaching_back_into_the_recovery_period_grows_the_window_only_for_later_packets() {
    for cc in CONTROLLERS {
        // The ACK of packet 3 of a flight of four declares packet 0 lost and starts a recovery
        // period, with 1 and 2 still in flight; packets sent after that fill the window. One ACK
        // of 1 and 2 with the later packets grows the window as much as acknowledging 1 and 2
        // alone first, at the same instant, as RFC 9002 ties growth to each packet's send time.
        let window = |together: bool| {
            let (_, mut pair) = handshake(setup(config(|c| c.congestion_control(cc))).pair());
            pair.run(pair.now + RTT);
            let t0 = pair.now;
            let rtt = Duration::from_millis(20);
            let Pair { client, server, .. } = &mut pair;
            let (client, server) = (client.conn_mut(), server.conn());
            let id = client.open_stream(Dir::Uni, ORDER).unwrap();
            let first = client.recovery.space(Space::Data).next_pn();
            send_more(client, id, 4_000, t0);
            assert_eq!(client.recovery.space(Space::Data).next_pn(), first + 4);
            // Hand-built ACKs from the server, whose packet numbers it never used.
            let pn = server.recovery.space(Space::Data).next_pn() + 10;
            let ack = |range, pn| {
                let mut forge = Forge::of(server, Space::Data, pn, &[]);
                forge.ack = Some(range);
                forge.seal(server)
            };
            let cwnd = client.stats().cwnd;
            let loss = ack(first + 3..=first + 3, pn);
            deliver(client, t0 + rtt, server_addr(), loss);
            assert!(client.stats().cwnd < cwnd, "{cc:?}: packet 0 is lost");
            let after = t0 + rtt + Duration::from_millis(1);
            let refill = send_more(client, id, 20_000, after);
            assert_eq!(refill.stop, Stop::Cwnd, "{cc:?}");
            let last = client.recovery.space(Space::Data).next_pn() - 1;
            let at = t0 + 2 * rtt;
            if together {
                deliver(client, at, server_addr(), ack(first + 1..=last, pn + 1));
            } else {
                // Packet 3 is acknowledged already, so this ACK does not produce an RTT sample.
                let early = ack(first + 1..=first + 3, pn + 1);
                deliver(client, at, server_addr(), early);
                deliver(client, at, server_addr(), ack(first + 4..=last, pn + 2));
            }
            client.stats().cwnd
        };
        assert_eq!(window(true), window(false), "{cc:?}");
    }
}

/// Sends `len` bytes on the client's stream `id` once every test RTT, `rounds` times, and
/// returns the client's window before and after.
fn trickle(pair: &mut Pair, id: StreamId, len: usize, rounds: u32) -> (u64, u64) {
    let before = pair.client.conn().stats().cwnd;
    for _ in 0..rounds {
        let mut data = Bytes::from(pattern(len));
        let sent = pair.client.conn_mut().stream(id).unwrap().send(&mut data);
        assert_eq!(sent, Ok(len));
        pair.run(pair.now + RTT);
    }
    (before, pair.client.conn().stats().cwnd)
}

#[test]
fn an_application_limited_sender_does_not_grow_the_window() {
    for cc in CONTROLLERS {
        let (_, mut pair) = handshake(setup(config(|c| c.congestion_control(cc))).pair());
        pair.run(pair.now + RTT);
        let id = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
        let (before, after) = trickle(&mut pair, id, 2_000, 20);
        assert_eq!(after, before, "{cc:?}");
    }
}

#[test]
fn a_sender_with_a_producer_ready_to_be_polled_is_not_application_limited() {
    for cc in CONTROLLERS {
        let (_, mut pair) = handshake(setup(config(|c| c.congestion_control(cc))).pair());
        pair.run(pair.now + RTT);
        let conn = pair.client.conn_mut();
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        let ready = conn.open_stream(Dir::Uni, ORDER).unwrap();
        conn.stream(ready).unwrap().wake_producer();
        let (before, after) = trickle(&mut pair, id, 2_000, 20);
        assert!(after > before, "{cc:?}: cwnd {before} became {after}");
    }
}

#[test]
fn a_sender_the_connection_flow_control_limits_does_not_grow_the_window() {
    for cc in CONTROLLERS {
        let setup = Setup {
            client_transport: config(|c| c.congestion_control(cc)),
            server_transport: config(|c| c.max_data(6_000).max_stream_data_uni(1 << 30)),
            ..Setup::default()
        };
        let (_, mut pair) = handshake(setup.pair());
        pair.run(pair.now + RTT);
        let before = pair.client.conn().stats().cwnd;
        let mut bulk = Bulk::start(&mut pair, 1 << 20);
        let until = pair.now + 10 * RTT;
        bulk.run(&mut pair, until);
        assert!(
            bulk.received() > 100_000,
            "{cc:?}: {} bytes",
            bulk.received()
        );
        assert_eq!(pair.client.conn().stats().cwnd, before, "{cc:?}");
    }
}

#[test]
fn a_sender_that_leaves_less_than_a_datagram_of_the_window_is_not_application_limited() {
    for cc in CONTROLLERS {
        let (_, mut pair) = handshake(setup(config(|c| c.congestion_control(cc))).pair());
        pair.run(pair.now + RTT);
        let before = pair.client.conn().stats().cwnd;
        assert_eq!(before, 10 * 1200, "{cc:?}");
        // Nine full datagrams and a part of a tenth.
        let conn = pair.client.conn_mut();
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        let mut data = Bytes::from(pattern(11_000));
        conn.stream(id).unwrap().send(&mut data).unwrap();
        pair.step();
        let stats = pair.client.conn().stats();
        let left = stats.cwnd - stats.bytes_in_flight;
        assert!(
            (1..1200).contains(&left),
            "{cc:?}: {left} bytes of the window left"
        );
        assert_eq!(pair.client.outcomes.last().unwrap().stop, Stop::Idle);
        pair.run(pair.now + RTT);
        let after = pair.client.conn().stats().cwnd;
        assert!(after > before, "{cc:?}: cwnd {before} became {after}");
    }
}

#[test]
fn lossy_transfers_complete_with_either_controller() {
    let len = 1 << 20;
    for cc in CONTROLLERS {
        let mut config = setup(config(|c| c.congestion_control(cc))).pair();
        for (link, seed) in [(&mut config.to_server, 11), (&mut config.to_client, 12)] {
            link.loss = Loss::Seeded {
                seed,
                per_mille: 30,
            };
        }
        let (start, mut pair) = handshake(config);
        let mut bulk = Bulk::start(&mut pair, len);
        while bulk.received() < len {
            assert!(pair.now < start + 600 * RTT, "{cc:?}: no progress");
            let until = pair.now + RTT;
            bulk.run(&mut pair, until);
        }
        assert!(
            bulk.server.data[&bulk.id] == pattern(len),
            "{cc:?}: altered"
        );
        assert!(pair.to_server.lost() > 0 && pair.to_client.lost() > 0);
        assert!(pair.client.conn().cc.ssthresh() < u64::MAX, "{cc:?}");
    }
}

/// A frame of a datagram the client sent, as these tests tell them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Stream {
        id: StreamId,
        offset: u64,
        len: usize,
    },
    MaxStreamData {
        id: StreamId,
        limit: u64,
    },
    StopSending {
        id: StreamId,
    },
    Ping,
    Other,
}

/// Returns the frames of `peer`'s datagram `index`.
fn seen(peer: &Peer, index: usize) -> Vec<Seen> {
    frames_in(peer.conn(), &peer.sent[index].1.data)
}

/// Returns the frames of a datagram `conn` sent.
fn frames_in(conn: &Connection, datagram: &[u8]) -> Vec<Seen> {
    open_own(conn, datagram)
        .iter()
        .flat_map(|(_, plaintext)| {
            Frames::new(plaintext)
                .map(|frame| match frame.expect("a frame it wrote") {
                    Frame::Stream {
                        id, offset, data, ..
                    } => Seen::Stream {
                        id,
                        offset: offset.into_inner(),
                        len: data.len(),
                    },
                    Frame::MaxStreamData { id, max } => Seen::MaxStreamData {
                        id,
                        limit: max.into_inner(),
                    },
                    Frame::StopSending { id, .. } => Seen::StopSending { id },
                    Frame::Ping => Seen::Ping,
                    _ => Seen::Other,
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Runs a quiet connection whose client then sends a 500-byte message, with the client's
/// datagrams `dropped` lost, and returns the pair after ten test RTTs, the stream and the
/// message's first datagram.
fn message_round(dropped: Vec<usize>) -> (Pair, StreamId, usize) {
    message_round_of(500, dropped)
}

/// Runs the same round as [`message_round`] with a message of `len` bytes.
fn message_round_of(len: usize, dropped: Vec<usize>) -> (Pair, StreamId, usize) {
    let mut config = Setup::default().pair();
    config.to_server.loss = Loss::Drop(dropped);
    let (_, mut pair) = handshake(config);
    pair.run(pair.now + RTT);
    let first = pair.client.sent.len();
    let conn = pair.client.conn_mut();
    let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(len));
    conn.stream(id).unwrap().send(&mut data).unwrap();
    pair.run(pair.now + 10 * RTT);
    (pair, id, first)
}

#[test]
fn a_probe_carries_the_oldest_unacknowledged_data() {
    let (_, _, first) = message_round(Vec::new());
    let (pair, id, first) = message_round(vec![first]);
    assert_eq!(
        seen(&pair.client, first),
        [Seen::Stream {
            id,
            offset: 0,
            len: 500
        }]
    );
    // Only the PTO's probe follows the lost datagram.
    let probe = first + 1;
    assert!(pair.client.sent[probe].0 > pair.client.sent[first].0);
    assert!(
        seen(&pair.client, probe).contains(&Seen::Stream {
            id,
            offset: 0,
            len: 500
        }),
        "{:?}",
        seen(&pair.client, probe)
    );
}

#[test]
fn a_probe_that_carries_data_carries_no_ping() {
    let (_, _, first) = message_round(Vec::new());
    let (pair, _, first) = message_round(vec![first]);
    let probe = seen(&pair.client, first + 1);
    assert!(
        probe.iter().any(|f| matches!(f, Seen::Stream { .. })),
        "{probe:?}"
    );
    assert!(!probe.contains(&Seen::Ping), "{probe:?}");
}

#[test]
fn the_two_probes_of_a_pto_carry_the_two_oldest_packets_in_flight() {
    let (_, _, first) = message_round_of(2_000, Vec::new());
    let (pair, id, first) = message_round_of(2_000, vec![first, first + 1]);
    let stream = |index| -> Vec<Seen> {
        seen(&pair.client, index)
            .into_iter()
            .filter(|f| matches!(f, Seen::Stream { .. }))
            .collect()
    };
    let lost = [stream(first), stream(first + 1)].concat();
    assert_eq!(lost.len(), 2, "{lost:?}");
    let probes = [stream(first + 2), stream(first + 3)].concat();
    assert_eq!(probes, lost);
    assert!(
        lost.iter()
            .all(|f| matches!(f, Seen::Stream { id: of, .. } if *of == id))
    );
}

#[test]
fn a_probe_carries_the_oldest_data_before_new_data_of_a_more_urgent_stream() {
    let (_, mut pair) = handshake(setup(config(|c| c)).pair());
    pair.run(pair.now + RTT);
    pair.to_server.set_loss(BLACKOUT);
    let later = SendOrder {
        urgency: 5,
        ..ORDER
    };
    let sooner = SendOrder {
        urgency: 1,
        ..ORDER
    };
    let conn = pair.client.conn_mut();
    let old = conn.open_stream(Dir::Uni, later).unwrap();
    let mut data = Bytes::from(pattern(20_000));
    conn.stream(old).unwrap().send(&mut data).unwrap();
    pair.step();
    assert_eq!(pair.client.outcomes.last().unwrap().stop, Stop::Cwnd);
    // A more urgent stream then has new data, which the full window holds back until the PTO.
    let conn = pair.client.conn_mut();
    let urgent = conn.open_stream(Dir::Uni, sooner).unwrap();
    let mut data = Bytes::from(pattern(20_000));
    conn.stream(urgent).unwrap().send(&mut data).unwrap();
    let probe = pair.client.sent.len();
    assert!(pair.run_until(pair.now + 10 * RTT, |pair| pair.client.sent.len() > probe));
    let frames = seen(&pair.client, probe);
    assert!(
        frames
            .iter()
            .any(|f| matches!(f, Seen::Stream { id, offset: 0, .. } if *id == old)),
        "{frames:?}"
    );
}

/// Makes one attempt by the client at `now`, outside the pair's links, and returns the frames of
/// each datagram it sent.
fn sent_at(pair: &mut Pair, now: Instant) -> Vec<Vec<Seen>> {
    let mut sink = VecSink::new(1500);
    let conn = pair.client.conn_mut();
    conn.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    sink.take()
        .iter()
        .map(|d| frames_in(conn, &d.data))
        .collect()
}

/// Fires the client's timers, sending at each, until a PTO makes 1-RTT probes due; returns the
/// time it fired.
fn until_probes(pair: &mut Pair) -> Instant {
    loop {
        let conn = pair.client.conn_mut();
        let at = conn.next_deadline().expect("a timer");
        conn.on_deadline(at, None);
        if conn.recovery.probes_due(Space::Data) > 0 {
            return at;
        }
        attempt(pair, at);
    }
}

#[test]
fn a_probe_passes_over_the_packets_of_a_reset_stream_to_the_oldest_data_still_owed() {
    let (_, mut pair) = handshake(setup(config(|c| c)).pair());
    pair.run(pair.now + RTT);
    let now = pair.now;
    let conn = pair.client.conn_mut();
    let reset = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(2_000));
    conn.stream(reset).unwrap().send(&mut data).unwrap();
    assert_eq!(sent_at(&mut pair, now).len(), 2);
    // Once the stream is reset, the frames of the two oldest packets in flight do not go again.
    let conn = pair.client.conn_mut();
    conn.stream(reset)
        .unwrap()
        .reset(AppCode::from_u32(1))
        .unwrap();
    assert_eq!(sent_at(&mut pair, now).len(), 1);
    let conn = pair.client.conn_mut();
    let owed = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(500));
    conn.stream(owed).unwrap().send(&mut data).unwrap();
    let message = Seen::Stream {
        id: owed,
        offset: 0,
        len: 500,
    };
    let sent = sent_at(&mut pair, now);
    assert!(sent.len() == 1 && sent[0].contains(&message), "{sent:?}");
    let pto = until_probes(&mut pair);
    let probes = sent_at(&mut pair, pto);
    assert!(
        probes.first().is_some_and(|probe| probe.contains(&message)),
        "{probes:?}"
    );
}

#[test]
fn a_probe_passes_over_window_updates_a_later_one_replaced_to_the_oldest_data_still_owed() {
    let client = config(|c| c.max_stream_data_uni(1_000).max_stream_data_autotune(None));
    let (_, mut pair) = handshake(setup(client).pair());
    pair.run(pair.now + RTT);
    let now = pair.now;
    let incoming = StreamId::new(Side::Server, Dir::Uni, 0).unwrap();
    let data = pattern(600);
    let mut pn = pair.server.conn().recovery.space(Space::Data).next_pn() + 10;
    // The client reads the server's next 600 bytes at once, which makes a larger
    // MAX_STREAM_DATA due: the one in flight no longer needs to be sent again.
    let mut read = |pair: &mut Pair, offset: u32| -> Vec<Seen> {
        let frames = [Frame::Stream {
            id: incoming,
            offset: VarInt::from_u32(offset),
            data: &data,
            fin: false,
        }];
        let packet =
            Forge::of(pair.server.conn(), Space::Data, pn, &frames).seal(pair.server.conn());
        pn += 1;
        let client = pair.client.conn_mut();
        deliver(client, now, server_addr(), packet);
        let due = client.stream(incoming).unwrap().consume(data.len());
        assert_eq!(due, Ok(CreditDue::Due));
        sent_at(pair, now).concat()
    };
    let update = |limit| Seen::MaxStreamData {
        id: incoming,
        limit,
    };
    assert!(read(&mut pair, 0).contains(&update(1_600)));
    assert!(read(&mut pair, 600).contains(&update(2_200)));
    let conn = pair.client.conn_mut();
    let owed = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut message = Bytes::from(pattern(500));
    conn.stream(owed).unwrap().send(&mut message).unwrap();
    let message = Seen::Stream {
        id: owed,
        offset: 0,
        len: 500,
    };
    let sent = sent_at(&mut pair, now);
    assert!(sent.len() == 1 && sent[0].contains(&message), "{sent:?}");
    assert!(read(&mut pair, 1_200).contains(&update(2_800)));
    let pto = until_probes(&mut pair);
    let probes = sent_at(&mut pair, pto);
    assert!(
        probes.first().is_some_and(|probe| probe.contains(&message)),
        "{probes:?}"
    );
}

#[test]
fn a_probe_passes_over_stop_sending_of_ended_receive_halves_to_the_oldest_data_still_owed() {
    let (_, mut pair) = handshake(setup(config(|c| c)).pair());
    pair.run(pair.now + RTT);
    let now = pair.now;
    let data = pattern(100);
    let mut pn = pair.server.conn().recovery.space(Space::Data).next_pn() + 10;
    let mut from_server = |pair: &mut Pair, frames: &[Frame<'_>]| {
        let packet =
            Forge::of(pair.server.conn(), Space::Data, pn, frames).seal(pair.server.conn());
        pn += 1;
        deliver(pair.client.conn_mut(), now, server_addr(), packet);
    };
    let stream = |id, offset, fin| Frame::Stream {
        id,
        offset: VarInt::from_u32(offset),
        data: &data,
        fin,
    };
    // The client stops reading two of the server's streams, each STOP_SENDING in a packet of its
    // own, and then sends a message.
    let [ended, reset] = [0, 1].map(|n| StreamId::new(Side::Server, Dir::Uni, n).unwrap());
    for id in [ended, reset] {
        from_server(&mut pair, &[stream(id, 0, false)]);
        let conn = pair.client.conn_mut();
        conn.stream(id)
            .unwrap()
            .stop_sending(AppCode::from_u32(1))
            .unwrap();
        let sent = sent_at(&mut pair, now);
        assert!(
            sent.len() == 1 && sent[0].contains(&Seen::StopSending { id }),
            "{sent:?}"
        );
    }
    let conn = pair.client.conn_mut();
    let owed = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut message = Bytes::from(pattern(500));
    conn.stream(owed).unwrap().send(&mut message).unwrap();
    let message = Seen::Stream {
        id: owed,
        offset: 0,
        len: 500,
    };
    let sent = sent_at(&mut pair, now);
    assert!(sent.len() == 1 && sent[0].contains(&message), "{sent:?}");
    // The server's FIN on one stream and its RESET_STREAM on the other end both receive halves,
    // so the client may not send either STOP_SENDING again.
    let reset_frame = Frame::ResetStream {
        id: reset,
        error_code: VarInt::from_u32(2),
        final_size: VarInt::from_u32(100),
    };
    from_server(&mut pair, &[stream(ended, 100, true), reset_frame]);
    for id in [ended, reset] {
        let streams = &pair.client.conn().sources.streams.streams;
        let recv = streams.get(id).and_then(|s| s.recv_state());
        assert!(
            recv.is_some_and(|r| !r.may_send_stop_sending()),
            "{id:?}: {recv:?}"
        );
    }
    let pto = until_probes(&mut pair);
    let probes = sent_at(&mut pair, pto);
    assert!(
        probes.first().is_some_and(|probe| probe.contains(&message)),
        "{probes:?}"
    );
}

/// Makes one attempt by the client at `now` and discards its datagrams.
fn attempt(pair: &mut Pair, now: Instant) -> TxOutcome {
    let conn = pair.client.conn_mut();
    conn.poll_transmit(
        &limits(now),
        &mut VecSink::new(1500),
        &mut InlineSealer,
        None,
    )
}

/// Returns a pair whose paced client has `f`'s settings and a window of 100 datagrams, one RTT
/// after the handshake, with `len` bytes queued on as many streams as their staging cap needs.
fn backlogged(
    f: impl FnOnce(TransportConfigBuilder) -> TransportConfigBuilder,
    len: usize,
) -> Pair {
    let client = config(|c| f(c.pacing(true).initial_window(100)));
    let (_, mut pair) = handshake(setup(client).pair());
    pair.run(pair.now + RTT);
    let conn = pair.client.conn_mut();
    let mut data = Bytes::from(pattern(len));
    while !data.is_empty() {
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        conn.stream(id).unwrap().send(&mut data).unwrap();
    }
    pair
}

/// Runs one attempt by the client at `now` with room for 44 datagrams, as in tperf, and returns
/// its outcome and the datagrams of each run.
fn attempt_runs(pair: &mut Pair, now: Instant) -> (TxOutcome, Vec<Vec<SentDatagram>>) {
    let conn = pair.client.conn_mut();
    let mut sink = VecSink::new(1500);
    let limits = TxLimits {
        max_segments: 44,
        ..limits(now)
    };
    let outcome = conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
    let mut runs: Vec<Vec<SentDatagram>> = Vec::new();
    for datagram in sink.take() {
        match runs.last_mut() {
            Some(run) if run[0].meta.tx == datagram.meta.tx => run.push(datagram),
            _ => runs.push(vec![datagram]),
        }
    }
    (outcome, runs)
}

fn sizes(runs: &[Vec<SentDatagram>]) -> Vec<usize> {
    runs.iter().map(Vec::len).collect()
}

#[test]
fn a_backlogged_paced_sender_builds_one_full_run_per_wake_with_one_release() {
    let mut pair = backlogged(|c| c, 100_000);
    let pacer = &pair.client.conn().pacer;
    let (burst, t) = (usize::from(pacer.burst()), pacer.run_time());
    assert!(burst >= 5, "{pacer:?}");
    // After idle, the credit's run and one more leave together.
    let mut now = pair.now;
    let (first, runs) = attempt_runs(&mut pair, now);
    assert_eq!(sizes(&runs), [burst, burst], "{first:?}");
    assert_eq!(first.stop, Stop::Pacing(now + t));
    // Then one run of N datagrams per wake, T apart, each run with one release.
    for _ in 0..5 {
        now += t;
        let (outcome, runs) = attempt_runs(&mut pair, now);
        assert_eq!(sizes(&runs), [burst], "at {now:?}: {outcome:?}");
        assert_eq!(runs[0][0].meta.release, Release::Asap);
        assert_eq!(outcome.stop, Stop::Pacing(now + t), "{outcome:?}");
    }
}

#[test]
fn without_the_burst_credit_a_paced_sender_starts_with_one_run_then_one_every_run_time() {
    let mut pair = backlogged(|c| c.pacing_burst_credit(false), 100_000);
    let pacer = &pair.client.conn().pacer;
    let (burst, t) = (usize::from(pacer.burst()), pacer.run_time());
    assert!(burst >= 5, "{pacer:?}");
    // After idle one run leaves, without the credit's run beside it.
    let mut now = pair.now;
    let (first, runs) = attempt_runs(&mut pair, now);
    assert_eq!(sizes(&runs), [burst], "{first:?}");
    assert_eq!(first.stop, Stop::Pacing(now + t));
    // Then one run of N datagrams per wake, T apart, each run with one release.
    for _ in 0..5 {
        now += t;
        let (outcome, runs) = attempt_runs(&mut pair, now);
        assert_eq!(sizes(&runs), [burst], "at {now:?}: {outcome:?}");
        assert_eq!(runs[0][0].meta.release, Release::Asap);
        assert_eq!(outcome.stop, Stop::Pacing(now + t), "{outcome:?}");
    }
}

/// Returns how many datagrams the client sends in attempts at `now` until one stops for anything
/// but a full batch, as the driver requeues it, and the last outcome.
fn wake(pair: &mut Pair, now: Instant) -> (u16, TxOutcome) {
    let mut sent = 0;
    loop {
        let (outcome, _) = attempt_runs(pair, now);
        sent += outcome.datagrams;
        if outcome.stop != Stop::BatchFull {
            return (sent, outcome);
        }
    }
}

#[test]
fn no_wake_releases_more_paced_datagrams_than_the_maximum_burst() {
    let n = backlogged(|c| c, 0).client.conn().pacer.burst();
    // Full runs leave one per wake with a credit of 3 datagrams, and two after a late wake
    // with the credit of a full run.
    for max in [n + 3, 2 * n, 44] {
        let mut pair = backlogged(|c| c.pacing_max_burst(max), 150_000);
        let t = pair.client.conn().pacer.run_time();
        let (mut now, mut most) = (pair.now, 0);
        // Wakes on time, and late by T / 2, T, 3T / 2 and 10T.
        for late in [0, 1, 2, 3, 20, 0] {
            let (sent, outcome) = wake(&mut pair, now);
            assert!(
                sent <= max,
                "{sent} datagrams with a maximum of {max}: {outcome:?}"
            );
            most = most.max(sent);
            let Stop::Pacing(release) = outcome.stop else {
                panic!("not paced: {outcome:?}");
            };
            now = release + late * t / 2;
        }
        assert_eq!(most, if max < 2 * n { n } else { 2 * n }, "maximum {max}");
    }
}

#[test]
fn without_the_burst_credit_every_wake_releases_one_run_and_the_next_follows_it_by_a_run_time() {
    let n = backlogged(|c| c, 0).client.conn().pacer.burst();
    // The credit would be 3 datagrams, then a full run. Without it every wake sends one run,
    // however late, and the next run is due T after it.
    for max in [n + 3, 2 * n, 44] {
        let mut pair = backlogged(
            |c| c.pacing_max_burst(max).pacing_burst_credit(false),
            150_000,
        );
        let t = pair.client.conn().pacer.run_time();
        let mut now = pair.now;
        // Wakes on time, and late by T / 2, T, 3T / 2 and 10T, which leaves the clock stale.
        for late in [0, 1, 2, 3, 20, 0] {
            let (sent, outcome) = wake(&mut pair, now);
            assert_eq!(sent, n, "maximum {max}, at {now:?}: {outcome:?}");
            let Stop::Pacing(release) = outcome.stop else {
                panic!("not paced: {outcome:?}");
            };
            assert_eq!(release, now + t, "maximum {max}: {outcome:?}");
            now = release + late * t / 2;
        }
    }
}

#[test]
fn an_unpaced_sender_fills_each_attempt_with_one_run_up_to_the_window() {
    let mut pair = backlogged(|c| c.pacing(false), 150_000);
    let now = pair.now;
    let mut seen = Vec::new();
    loop {
        let (outcome, runs) = attempt_runs(&mut pair, now);
        assert!(
            runs.iter()
                .flatten()
                .all(|d| d.meta.release == Release::Asap)
        );
        seen.push((sizes(&runs), outcome.stop));
        if outcome.stop != Stop::BatchFull {
            break;
        }
    }
    let full = || (vec![44], Stop::BatchFull);
    assert_eq!(seen, [full(), full(), (vec![12], Stop::Cwnd)]);
}

/// Returns a pair whose unpaced client has filled its window of 100 datagrams from a backlog of
/// more than the window, at the pair's instant.
fn window_full() -> Pair {
    let mut pair = backlogged(|c| c.pacing(false), 150_000);
    let now = pair.now;
    let (_, filled) = wake(&mut pair, now);
    assert_eq!(filled.stop, Stop::Cwnd, "{filled:?}");
    pair
}

#[test]
fn a_write_check_that_finds_the_window_full_with_data_waiting_counts_as_cwnd_blocked() {
    let mut pair = window_full();
    let now = pair.now;
    let check = attempt(&mut pair, now);
    assert_eq!((check.datagrams, check.stop), (0, Stop::Cwnd));
    assert!(check.cwnd_blocked, "{check:?}");
}

/// Returns a pair whose unpaced client has a window of 100 datagrams, one RTT after the handshake,
/// with a stream of each of `lens` bytes queued, and those streams.
fn queued(lens: &[u64]) -> (Pair, Vec<StreamId>) {
    let client = config(|c| c.pacing(false).initial_window(100));
    let (_, mut pair) = handshake(setup(client).pair());
    pair.run(pair.now + RTT);
    let conn = pair.client.conn_mut();
    let ids = lens
        .iter()
        .map(|&len| {
            let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
            let len = usize::try_from(len).unwrap();
            let mut data = Bytes::from(pattern(len));
            assert_eq!(conn.stream(id).unwrap().send(&mut data), Ok(len));
            id
        })
        .collect();
    (pair, ids)
}

#[test]
fn a_write_check_that_finds_the_window_full_with_nothing_waiting_counts_as_cwnd_blocked() {
    // The streams of a backlog larger than the window, queued again with only the bytes that
    // filled it, leave nothing waiting once they fill it.
    let (mut backlog, ids) = queued(&[65_536, 65_536, 20_000]);
    let now = backlog.now;
    assert_eq!(wake(&mut backlog, now).1.stop, Stop::Cwnd);
    let conn = backlog.client.conn_mut();
    let sent: Vec<u64> = ids
        .iter()
        .map(|&id| conn.stream(id).unwrap().sent_end())
        .filter(|&end| end > 0)
        .collect();
    let (mut pair, _) = queued(&sent);
    // The new pair's virtual clock starts at its own epoch, later than the backlog's.
    let now = pair.now;
    let (_, filled) = wake(&mut pair, now);
    let conn = pair.client.conn();
    assert_eq!(filled.stop, Stop::Idle, "{filled:?}");
    assert!(
        conn.bytes_in_flight() >= conn.stats().cwnd,
        "{:?}",
        conn.stats()
    );
    let check = attempt(&mut pair, now);
    assert_eq!((check.datagrams, check.stop), (0, Stop::Idle));
    assert!(check.cwnd_blocked, "{check:?}");
}

#[test]
fn an_attempt_that_sends_a_due_ack_into_a_full_window_counts_as_cwnd_blocked() {
    let mut pair = window_full();
    let now = pair.now;
    // The packets follow a gap in the packet numbers, which makes an ACK due at once.
    from_server(&mut pair, now, &[&[Frame::Ping], &[Frame::Ping]]);
    let check = attempt(&mut pair, now);
    assert_eq!((check.datagrams, check.stop), (1, Stop::Cwnd));
    assert!(check.cwnd_blocked, "{check:?}");
}

#[test]
fn only_the_attempt_that_sends_the_last_due_probe_counts_as_cwnd_blocked() {
    let mut pair = window_full();
    let conn = pair.client.conn_mut();
    let pto = conn.next_deadline().unwrap();
    conn.on_deadline(pto, None);
    assert_eq!(conn.recovery.probes_due(Space::Data), 2);
    let one = TxLimits {
        max_segments: 1,
        ..limits(pto)
    };
    let mut probe = || conn.poll_transmit(&one, &mut VecSink::new(1500), &mut InlineSealer, None);
    let first = probe();
    assert_eq!((first.datagrams, first.stop), (1, Stop::BatchFull));
    assert!(!first.cwnd_blocked, "with a probe still due: {first:?}");
    let last = probe();
    assert_eq!((last.datagrams, last.stop), (1, Stop::Cwnd));
    assert!(last.cwnd_blocked, "{last:?}");
}

#[test]
fn an_attempt_that_sends_and_then_stops_on_the_window_counts_as_cwnd_blocked() {
    let mut pair = backlogged(|c| c.pacing(false), 150_000);
    let now = pair.now;
    let (sent, last) = wake(&mut pair, now);
    assert_eq!((sent, last.datagrams, last.stop), (100, 12, Stop::Cwnd));
    assert!(last.cwnd_blocked, "{last:?}");
}

#[test]
fn an_attempt_that_sends_and_leaves_the_window_open_does_not_count_as_cwnd_blocked() {
    let (mut pair, _) = queued(&[10_000]);
    let now = pair.now;
    let open = attempt(&mut pair, now);
    let conn = pair.client.conn();
    assert_eq!(open.stop, Stop::Idle, "{open:?}");
    assert!(open.datagrams > 0 && conn.bytes_in_flight() < conn.stats().cwnd);
    assert!(!open.cwnd_blocked, "{open:?}");
    // With more than the rest of the window queued, the attempt that fills it counts.
    let conn = pair.client.conn_mut();
    let mut data = Bytes::from(pattern(150_000));
    while !data.is_empty() {
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        conn.stream(id).unwrap().send(&mut data).unwrap();
    }
    let (_, filled) = wake(&mut pair, now);
    assert_eq!(filled.stop, Stop::Cwnd, "{filled:?}");
    assert!(filled.cwnd_blocked, "{filled:?}");
}

#[test]
fn the_attempts_of_a_closing_connection_do_not_count_as_cwnd_blocked() {
    let mut pair = window_full();
    let now = pair.now;
    pair.client
        .conn_mut()
        .close(now, AppCode::from_u32(1), Bytes::new());
    let close = attempt(&mut pair, now);
    let after = attempt(&mut pair, now);
    let conn = pair.client.conn();
    assert!(
        conn.bytes_in_flight() >= conn.stats().cwnd,
        "{:?}",
        conn.stats()
    );
    assert_eq!((close.datagrams, after.datagrams), (1, 0));
    assert!(!close.cwnd_blocked, "{close:?}");
    assert!(!after.cwnd_blocked, "{after:?}");
}

#[test]
fn a_paced_sender_stops_until_its_next_release_and_sends_nothing_before_it() {
    let mut pair = backlogged(|c| c, 100_000);
    let mut now = pair.now;
    let (first, _) = attempt_runs(&mut pair, now);
    let Stop::Pacing(release) = first.stop else {
        panic!("not paced: {first:?}");
    };
    assert!(first.datagrams > 0 && release > now, "{first:?}");
    assert_eq!(first.pacing_at, Some(release));
    let mut sent = u32::from(first.datagrams);
    let mut next = release;
    while sent < 36 {
        for early in [now, next - Duration::from_nanos(1)] {
            let (outcome, _) = attempt_runs(&mut pair, early);
            assert_eq!(outcome.datagrams, 0, "at {early:?}: {outcome:?}");
            assert_eq!(outcome.stop, Stop::Pacing(next));
        }
        now = next;
        let (outcome, _) = attempt_runs(&mut pair, now);
        assert!(outcome.datagrams > 0, "at its release: {outcome:?}");
        sent += u32::from(outcome.datagrams);
        let Stop::Pacing(release) = outcome.stop else {
            panic!("not paced: {outcome:?}");
        };
        assert!(release > now);
        next = release;
    }
}

#[test]
fn paced_datagrams_are_spaced_at_the_controllers_pacing_rate() {
    let mut pair = backlogged(|c| c, 100_000);
    let conn = pair.client.conn();
    let rate = conn.cc.pacing_rate(conn.recovery.rtt().smoothed()).get();
    let now = pair.now;
    let Stop::Pacing(release) = attempt_runs(&mut pair, now).0.stop else {
        panic!("not paced");
    };
    let (one, runs) = attempt_runs(&mut pair, release);
    let burst = pair.client.conn().pacer.burst();
    assert_eq!((one.datagrams, runs.len()), (burst, 1), "{one:?}");
    let Stop::Pacing(next) = one.stop else {
        panic!("not paced: {one:?}");
    };
    // The pacer's clock advances by the run's bytes at its rate, N datagrams per T, which is
    // the controller's rate up to mvfst's rounding of T to whole microseconds.
    let paced = u128::from(one.bytes) * 1_000_000_000 / (next - release).as_nanos();
    let rate = u128::from(rate);
    assert!(
        paced.abs_diff(rate) * 100 <= rate,
        "{paced} B/s paced at {rate} B/s"
    );
}

#[test]
fn a_paced_flight_leaves_spread_out_in_virtual_time() {
    let mut pair = backlogged(|c| c, 100_000);
    let (start, from) = (pair.now, pair.client.sent.len());
    let pacer = &pair.client.conn().pacer;
    let (burst, t) = (usize::from(pacer.burst()), pacer.run_time());
    pair.run(pair.now + RTT);
    let times: Vec<Instant> = pair.client.sent[from..from + 5 * burst]
        .iter()
        .map(|(sent, _)| *sent)
        .collect();
    // Two runs leave at once, then one every T, all before the first ACK could arrive 20 ms
    // later.
    assert!(
        times[..2 * burst].iter().all(|&at| at == start),
        "{times:?}"
    );
    for (k, run) in times[2 * burst..].chunks(burst).enumerate() {
        let at = start + (k as u32 + 1) * t;
        assert!(run.iter().all(|&sent| sent == at), "{times:?}");
    }
    assert!(
        times[5 * burst - 1] < start + Duration::from_millis(20),
        "{times:?}"
    );
}

/// Hands the client hand-built 1-RTT packets from the server, one per frame list, at `now`.
/// The pair must not run afterwards: the server never sent these packet numbers.
fn from_server(pair: &mut Pair, now: Instant, packets: &[&[Frame<'_>]]) {
    let Pair { client, server, .. } = pair;
    let pn = server.conn().recovery.space(Space::Data).next_pn() + 10;
    for (pn, frames) in (pn..).zip(packets) {
        let packet = Forge::of(server.conn(), Space::Data, pn, frames).seal(server.conn());
        deliver(client.conn_mut(), now, server_addr(), packet);
    }
}

#[test]
fn an_ack_only_datagram_takes_no_pacing_tokens() {
    let mut pair = backlogged(|c| c, 100_000);
    let now = pair.now;
    let Stop::Pacing(release) = attempt_runs(&mut pair, now).0.stop else {
        panic!("not paced");
    };
    // The packets follow a gap in the packet numbers, which makes an ACK due at once.
    from_server(&mut pair, now, &[&[Frame::Ping], &[Frame::Ping]]);
    let (ack, runs) = attempt_runs(&mut pair, now);
    assert_eq!((ack.datagrams, runs.len()), (1, 1), "{ack:?}");
    assert_eq!(ack.stop, Stop::Pacing(release));
}

#[test]
fn probe_datagrams_take_no_pacing_tokens() {
    let mut pair = backlogged(|c| c, 100_000);
    let pacer = &pair.client.conn().pacer;
    let (burst, t) = (usize::from(pacer.burst()), pacer.run_time());
    let now = pair.now;
    assert_eq!(sizes(&attempt_runs(&mut pair, now).1), [burst, burst]);
    // The discarded datagrams are not acknowledged, so the PTO comes long after the pacer's clock.
    let conn = pair.client.conn_mut();
    let pto = conn.next_deadline().unwrap();
    conn.on_deadline(pto, None);
    assert_eq!(conn.recovery.probes_due(Space::Data), 2);
    let (outcome, runs) = attempt_runs(&mut pair, pto);
    // The two full-size probes in an unpaced run, then the data after them in runs of its
    // own, the credit's and one more, debited once each.
    assert_eq!(sizes(&runs), [2, burst, burst], "{outcome:?}");
    assert_eq!(outcome.stop, Stop::Pacing(pto + t));
}

/// Makes `wakes` attempts by the client, the first `from` after the pair's time and each later
/// one at the previous one's pacing stop, and returns the bytes each sent and its stop as an
/// offset from the pair's time. Each pair takes its epoch from the real clock, so only such
/// offsets compare across pairs.
fn paced_wakes(pair: &mut Pair, from: Duration, wakes: usize) -> Vec<(u32, Duration)> {
    let start = pair.now;
    let mut now = start + from;
    (0..wakes)
        .map(|_| {
            let (outcome, _) = attempt_runs(pair, now);
            let Stop::Pacing(next) = outcome.stop else {
                panic!("not paced: {outcome:?}");
            };
            now = next;
            (outcome.bytes, next - start)
        })
        .collect()
}

/// Returns the bytes per second of the wakes after the first: each sends a run that its stop
/// ends.
fn paced_rate(wakes: &[(u32, Duration)]) -> u128 {
    let bytes: u128 = wakes[1..].iter().map(|&(bytes, _)| u128::from(bytes)).sum();
    let span = wakes[wakes.len() - 1].1 - wakes[0].1;
    bytes * 1_000_000_000 / span.as_nanos()
}

/// Returns the bytes and the spacing of the last of `wakes`.
fn last_run(wakes: &[(u32, Duration)]) -> (u32, Duration) {
    let [.., before, last] = wakes else {
        panic!("fewer than two wakes");
    };
    (last.0, last.1 - before.1)
}

#[test]
fn a_pacing_cap_below_the_controllers_rate_slows_the_releases_and_one_above_does_not() {
    let mut pair = backlogged(|c| c, 150_000);
    let conn = pair.client.conn();
    let rate = conn.cc.pacing_rate(conn.recovery.rtt().smoothed()).get();
    let uncapped = paced_wakes(&mut pair, Duration::ZERO, 6);
    assert!(paced_rate(&uncapped).abs_diff(u128::from(rate)) * 100 <= u128::from(rate));
    // Twice the controller's rate: exactly the uncapped releases.
    let mut pair = backlogged(|c| c, 150_000);
    let conn = pair.client.conn_mut();
    assert_eq!(conn.set_pacing_cap(NonZeroU64::new(2 * rate)), Ok(()));
    assert_eq!(paced_wakes(&mut pair, Duration::ZERO, 6), uncapped);
    // A quarter of it: a quarter of the bytes per second.
    let mut pair = backlogged(|c| c, 150_000);
    let conn = pair.client.conn_mut();
    assert_eq!(conn.set_pacing_cap(NonZeroU64::new(rate / 4)), Ok(()));
    let capped = paced_wakes(&mut pair, Duration::ZERO, 6);
    let quarter = u128::from(rate / 4);
    assert!(
        paced_rate(&capped).abs_diff(quarter) * 100 <= quarter,
        "{} B/s with a cap of {quarter} B/s",
        paced_rate(&capped)
    );
    // Without the cap the runs are the uncapped ones again, after the capped run's time.
    let conn = pair.client.conn_mut();
    assert_eq!(conn.set_pacing_cap(None), Ok(()));
    let after = paced_wakes(&mut pair, capped[capped.len() - 1].1, 4);
    assert_eq!(last_run(&after), last_run(&uncapped));
}

/// Returns `outcome` with its times moved `by` later.
fn later(outcome: TxOutcome, by: Duration) -> TxOutcome {
    let stop = match outcome.stop {
        Stop::Pacing(at) => Stop::Pacing(at + by),
        stop => stop,
    };
    TxOutcome {
        stop,
        pacing_at: outcome.pacing_at.map(|at| at + by),
        ahead: outcome.ahead.map(|at| at + by),
        ..outcome
    }
}

#[test]
fn a_connection_without_pacing_refuses_a_cap_and_a_program_and_does_not_change() {
    let unpaced = |c: TransportConfigBuilder| c.pacing(false);
    let mut pair = backlogged(unpaced, 100_000);
    let conn = pair.client.conn_mut();
    #[cfg(debug_assertions)]
    let before = conn.digest();
    let program = BurstProgram::new(1_000_000, 10_000, 1, 28, 100_000).unwrap();
    let refused = Err(PacingUnavailable);
    assert_eq!(conn.set_pacing_cap(NonZeroU64::new(10_000)), refused);
    assert_eq!(conn.set_pacing_cap(None), refused);
    assert_eq!(conn.set_burst_program(Some(program)), refused);
    assert_eq!(conn.set_burst_program(None), refused);
    #[cfg(debug_assertions)]
    assert_eq!(conn.digest(), before);
    // The next attempt is the one of a twin without the calls, at the same offset from the twin's
    // own epoch; the outcome's times are compared moved by the difference of the epochs.
    let now = pair.now;
    let (outcome, runs) = attempt_runs(&mut pair, now);
    let mut twin = backlogged(unpaced, 100_000);
    let twin_now = twin.now;
    let (twin_outcome, twin_runs) = attempt_runs(&mut twin, twin_now);
    assert_eq!(later(outcome, twin_now - now), twin_outcome);
    let datagrams = |runs: &[Vec<SentDatagram>]| -> Vec<_> {
        runs.iter()
            .flatten()
            .map(|datagram| (datagram.meta, datagram.data.len()))
            .collect()
    };
    assert_eq!(datagrams(&runs), datagrams(&twin_runs));
}

#[test]
fn a_burst_program_charges_probe_datagrams_and_not_ack_only_ones() {
    let mut pair = backlogged(|c| c, 100_000);
    let conn = pair.client.conn_mut();
    // A ceiling above any rate and a balance the test does not use up, refilled at 1 B/s.
    let program = BurstProgram::new(u64::MAX, 1_000_000, 1, 28, 1).unwrap();
    assert_eq!(conn.set_burst_program(Some(program)), Ok(()));
    let balance = |pair: &Pair| pair.client.conn().pacer.balance().unwrap();
    let now = pair.now;
    attempt_runs(&mut pair, now);
    // An ACK-only datagram leaves the balance as it was.
    let before = balance(&pair);
    from_server(&mut pair, now, &[&[Frame::Ping], &[Frame::Ping]]);
    let (ack, _) = attempt_runs(&mut pair, now);
    assert_eq!(ack.datagrams, 1, "{ack:?}");
    assert_eq!(balance(&pair), before);
    // The PTO's two probes, which carry data, are charged their bytes and the overhead.
    let conn = pair.client.conn_mut();
    let pto = conn.next_deadline().unwrap();
    conn.on_deadline(pto, None);
    assert_eq!(conn.recovery.probes_due(Space::Data), 2);
    let (before, refilled) = balance(&pair);
    let mut sink = VecSink::new(1500);
    let probes = TxLimits {
        max_segments: 2,
        ..limits(pto)
    };
    let conn = pair.client.conn_mut();
    let outcome = conn.poll_transmit(&probes, &mut sink, &mut InlineSealer, None);
    assert_eq!(outcome.datagrams, 2, "{outcome:?}");
    let charged: usize = sink.take().iter().map(|d| d.data.len() + 28).sum();
    let (after, at) = balance(&pair);
    let refill = (at.unwrap() - refilled.unwrap()).as_nanos() as i128;
    assert_eq!(after, before + refill - charged as i128 * 1_000_000_000);
}

#[test]
fn a_burst_program_charges_the_datagrams_bbr3_sends_before_it_paces() {
    // BBR3 configured to send its initial window unpaced; the program charges it all the same.
    let bbr3 = config(|c| {
        c.congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .bbr3(unpaced_initial_window())
    });
    let (_, mut pair) = handshake(setup(bbr3).pair());
    pair.run(pair.now + RTT);
    let conn = pair.client.conn_mut();
    assert!(!conn.cc.pacing_ready());
    let program = BurstProgram::new(u64::MAX, 1_000_000, 1, 28, 1).unwrap();
    assert_eq!(conn.set_burst_program(Some(program)), Ok(()));
    let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(100_000));
    conn.stream(id).unwrap().send(&mut data).unwrap();
    let now = pair.now;
    let (outcome, runs) = attempt_runs(&mut pair, now);
    assert_eq!(outcome.stop, Stop::Cwnd, "{outcome:?}");
    let charged: usize = runs.iter().flatten().map(|d| d.data.len() + 28).sum();
    let (balance, _) = pair.client.conn().pacer.balance().unwrap();
    assert_eq!(balance, (1_000_000 - charged as i128) * 1_000_000_000);
}

/// Returns `backlogged`'s pair, paced if `paced`, whose client has a throttle bucket of `rate`
/// B/s and `burst` B holding `tokens` at the pair's time.
fn throttled(paced: bool, rate: u64, tokens: u64, burst: u64) -> Pair {
    let mut pair = backlogged(|c| c.pacing(paced), 150_000);
    let at = pair.now;
    let bucket = ThrottleBucket {
        rate,
        tokens,
        at,
        burst,
    };
    pair.client.conn_mut().set_throttle_bucket(Some(bucket));
    pair
}

/// Makes attempts by the client at `now` until one stops for anything but a full batch, and
/// returns the datagrams they sent and the last outcome.
fn until_stopped(pair: &mut Pair, now: Instant) -> (u16, TxOutcome) {
    let mut sent = 0;
    loop {
        let (outcome, _) = attempt_runs(pair, now);
        sent += outcome.datagrams;
        if outcome.stop != Stop::BatchFull {
            return (sent, outcome);
        }
    }
}

#[test]
fn a_throttle_bucket_lets_an_attempt_send_its_level_rounded_up_to_a_datagram() {
    // 10,000 B at the start and 1,000,000 B/s: 15,000 B 5 ms later, 12.5 datagrams of 1,200 B.
    let mut pair = throttled(false, 1_000_000, 10_000, 100_000);
    let now = pair.now + Duration::from_millis(5);
    let (outcome, _) = attempt_runs(&mut pair, now);
    assert_eq!(
        (outcome.datagrams, outcome.bytes),
        (13, 15_600),
        "{outcome:?}"
    );
    // The level is then -600 B, above 0 again 600 µs and a nanosecond later.
    let refill = now + Duration::from_nanos(600_001);
    assert_eq!(
        (outcome.stop, outcome.pacing_at),
        (Stop::Pacing(refill), Some(refill))
    );
    // In a paced run too: 3,000 B are two and a half datagrams, and at 1,000 B/s the 600 B
    // short take 600 ms.
    let mut pair = throttled(true, 1_000, 3_000, 100_000);
    let now = pair.now;
    let (outcome, _) = attempt_runs(&mut pair, now);
    let refill = now + Duration::from_nanos(600_000_001);
    assert_eq!(
        (outcome.datagrams, outcome.stop),
        (3, Stop::Pacing(refill)),
        "{outcome:?}"
    );
    // With the level above the window's room, the window binds.
    let mut pair = throttled(false, 1_000_000, 1_000_000, 1_000_000);
    let now = pair.now;
    let (sent, last) = until_stopped(&mut pair, now);
    assert_eq!((sent, last.stop, last.pacing_at), (100, Stop::Cwnd, None));
    // After a long idle the level is the burst, 6,000 B, five datagrams.
    let mut pair = throttled(false, 1_000_000, 0, 6_000);
    let now = pair.now + Duration::from_secs(1);
    let (outcome, _) = attempt_runs(&mut pair, now);
    assert_eq!(outcome.datagrams, 5, "{outcome:?}");
}

#[test]
fn a_throttle_bucket_that_never_refills_refuses_data_without_a_wake() {
    // At 0 B/s the level stays at -200 B after the first datagram, and the connection waits for
    // new input.
    let mut pair = throttled(false, 0, 1_000, 100_000);
    let now = pair.now;
    let (outcome, _) = attempt_runs(&mut pair, now);
    assert_eq!(
        (outcome.datagrams, outcome.stop, outcome.pacing_at),
        (1, Stop::Idle, None),
        "{outcome:?}"
    );
    // With a burst of 0 the level is never above 0, however long the bucket fills.
    let mut pair = throttled(false, 1_000_000, 0, 0);
    let now = pair.now + Duration::from_secs(1);
    let (outcome, _) = attempt_runs(&mut pair, now);
    assert_eq!(
        (outcome.datagrams, outcome.stop, outcome.pacing_at),
        (0, Stop::Idle, None),
        "{outcome:?}"
    );
}

#[test]
fn a_throttle_bucket_falls_by_each_sealed_datagram_and_ack_only_ones_still_go() {
    let mut pair = throttled(false, 1_000, 2_000, 100_000);
    let now = pair.now;
    let level = |pair: &Pair| pair.client.conn().throttle_level().unwrap().0 / 1_000_000_000;
    let one = TxLimits {
        max_segments: 1,
        ..limits(now)
    };
    // One datagram per attempt, with no time to refill: 2,000 B pay for two.
    for expected in [800, -400] {
        let conn = pair.client.conn_mut();
        let outcome = conn.poll_transmit(&one, &mut VecSink::new(1500), &mut InlineSealer, None);
        assert_eq!(outcome.bytes, 1200, "{outcome:?}");
        assert_eq!(level(&pair), expected);
    }
    // At or below 0, data does not start, but an ACK-only datagram goes, and is subtracted too.
    from_server(&mut pair, now, &[&[Frame::Ping], &[Frame::Ping]]);
    let (ack, _) = attempt_runs(&mut pair, now);
    assert_eq!(ack.datagrams, 1, "{ack:?}");
    assert_eq!(level(&pair), -400 - i128::from(ack.bytes));
    assert!(matches!(ack.stop, Stop::Pacing(_)), "{ack:?}");
}

#[test]
fn a_throttle_bucket_refills_and_an_attempt_before_then_changes_nothing() {
    let mut pair = throttled(false, 1_000_000, 1_000, 100_000);
    let now = pair.now;
    let (first, _) = attempt_runs(&mut pair, now);
    assert_eq!(first.datagrams, 1, "{first:?}");
    // 200 B short at 1,000,000 B/s.
    let refill = now + Duration::from_nanos(200_001);
    assert_eq!(first.pacing_at, Some(refill));
    #[cfg(debug_assertions)]
    let before = pair.client.conn().digest();
    let (early, _) = attempt_runs(&mut pair, refill - Duration::from_nanos(1));
    assert_eq!((early.datagrams, early.stop), (0, Stop::Pacing(refill)));
    #[cfg(debug_assertions)]
    assert_eq!(pair.client.conn().digest(), before);
    let (due, _) = attempt_runs(&mut pair, refill);
    assert_eq!(due.datagrams, 1, "{due:?}");
}

#[test]
fn a_throttle_bucket_turned_off_stops_limiting() {
    let mut pair = throttled(false, 1_000, 1_000, 100_000);
    let now = pair.now;
    let (first, _) = attempt_runs(&mut pair, now);
    assert_eq!(first.datagrams, 1, "{first:?}");
    assert!(first.pacing_at.is_some());
    pair.client.conn_mut().set_throttle_bucket(None);
    let (sent, last) = until_stopped(&mut pair, now);
    assert_eq!((sent, last.stop, last.pacing_at), (99, Stop::Cwnd, None));
}

#[test]
fn a_throttle_bucket_level_beyond_32_bits_of_bytes_lets_the_window_bind() {
    // 4 GiB and 6,000 B: a level kept in 32 bits would wrap to 5 datagrams.
    let level = (1 << 32) + 6_000;
    let mut pair = throttled(false, 1_000_000, level, level);
    let now = pair.now;
    let (sent, last) = until_stopped(&mut pair, now);
    assert_eq!((sent, last.stop, last.pacing_at), (100, Stop::Cwnd, None));
}

#[test]
fn an_explained_attempt_names_an_empty_throttle_bucket_as_the_limit_and_else_the_pacer() {
    // After one datagram the level is 200 B short, above 0 again at 1,000,000 B/s 200 µs and a
    // nanosecond later.
    let mut pair = throttled(false, 1_000_000, 1_000, 100_000);
    let now = pair.now;
    attempt_runs(&mut pair, now);
    let refill = now + Duration::from_nanos(200_001);
    let explain = pair.client.conn().explain_transmit(&limits(now));
    assert_eq!(
        (explain.stop, explain.pacing_at),
        (Stop::Pacing(refill), Some(refill)),
        "{explain:?}"
    );
    assert!(
        explain.detail.contains("Blocked(Throttled(Some("),
        "{explain:?}"
    );
    assert!(!explain.detail.contains("Pacing("), "{explain:?}");
    // A bucket that never refills refuses data without a time.
    let mut pair = throttled(false, 0, 1_000, 100_000);
    let now = pair.now;
    attempt_runs(&mut pair, now);
    let explain = pair.client.conn().explain_transmit(&limits(now));
    assert_eq!((explain.stop, explain.pacing_at), (Stop::Idle, None));
    assert!(
        explain.detail.contains("Blocked(Throttled(None))"),
        "{explain:?}"
    );
    // Without a bucket, the pacer is the limit.
    let mut pair = backlogged(|c| c, 150_000);
    let now = pair.now;
    let (first, _) = attempt_runs(&mut pair, now);
    let explain = pair.client.conn().explain_transmit(&limits(now));
    assert!(matches!(first.stop, Stop::Pacing(_)), "{first:?}");
    assert_eq!(explain.stop, first.stop, "{explain:?}");
    assert!(explain.detail.contains("Blocked(Pacing("), "{explain:?}");
    assert!(!explain.detail.contains("Throttled"), "{explain:?}");
}

#[test]
fn an_empty_throttle_bucket_holds_a_paced_connection_until_it_refills_before_the_pacers_release() {
    let mut pair = backlogged(|c| c, 150_000);
    let now = pair.now;
    let (first, _) = attempt_runs(&mut pair, now);
    let Stop::Pacing(release) = first.stop else {
        panic!("not paced: {first:?}");
    };
    // At 1,000,000 B/s an empty bucket is above 0 a nanosecond later, before the pacer's
    // release; until then it holds data ahead of the pacer.
    let bucket = ThrottleBucket {
        rate: 1_000_000,
        tokens: 0,
        at: now,
        burst: 100_000,
    };
    pair.client.conn_mut().set_throttle_bucket(Some(bucket));
    let refill = now + Duration::from_nanos(1);
    assert!(refill < release, "{first:?}");
    let (held, _) = attempt_runs(&mut pair, now);
    assert_eq!(
        (held.datagrams, held.stop, held.pacing_at),
        (0, Stop::Pacing(refill), Some(refill)),
        "{held:?}"
    );
    // Refilled, the pacer holds data until its release.
    let (paced, _) = attempt_runs(&mut pair, refill);
    assert_eq!(
        (paced.datagrams, paced.stop, paced.pacing_at),
        (0, Stop::Pacing(release), Some(release)),
        "{paced:?}"
    );
    let (due, _) = attempt_runs(&mut pair, release);
    assert!(due.datagrams > 0, "{due:?}");
}

#[test]
fn a_throttle_bucket_bounds_bbr3s_bandwidth_and_leaves_cubics_state_as_it_was() {
    // BBR3 on a 1,250,000 B/s link is in ProbeBW with about that bandwidth by 400 ms.
    let bbr3 = config(|c| c.congestion_control(CongestionControl::Bbr3).pacing(true));
    let mut config = setup(bbr3).pair();
    config.to_server.rate = Some(1_250_000);
    let (_, mut pair) = handshake(config);
    pair.run(pair.now + RTT);
    let mut bulk = Bulk::start(&mut pair, 16 << 20);
    let until = pair.now + Duration::from_millis(400);
    bulk.run(&mut pair, until);
    let bw = |pair: &Pair| pair.client.conn().cc.bandwidth().unwrap();
    assert!(bw(&pair) > 1_000_000, "{} B/s", bw(&pair));
    // A bucket at 500,000 B/s bounds it from the next ACK on, and the pacing rate with it, at
    // most UP's gain of 1.25 times the bound.
    let bucket = ThrottleBucket {
        rate: 500_000,
        tokens: 1 << 20,
        at: pair.now,
        burst: 1 << 20,
    };
    pair.client.conn_mut().set_throttle_bucket(Some(bucket));
    let until = pair.now + Duration::from_millis(30);
    bulk.run(&mut pair, until);
    assert!(bw(&pair) <= 500_000, "{} B/s", bw(&pair));
    let conn = pair.client.conn();
    let pacing = conn.cc.pacing_rate(conn.recovery.rtt().smoothed()).get();
    assert!(pacing <= 625_000, "{pacing} B/s");
    // Without the bucket, the next ACKs raise it again.
    pair.client.conn_mut().set_throttle_bucket(None);
    let until = pair.now + Duration::from_millis(30);
    bulk.run(&mut pair, until);
    assert!(bw(&pair) > 500_000, "{} B/s", bw(&pair));
    // CUBIC's state does not change.
    let mut pair = backlogged(|c| c.congestion_control(CongestionControl::Cubic), 0);
    let bucket = ThrottleBucket {
        at: pair.now,
        ..bucket
    };
    let conn = pair.client.conn_mut();
    let before = format!("{:?}", conn.cc);
    conn.set_throttle_bucket(Some(bucket));
    assert_eq!(format!("{:?}", conn.cc), before);
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn a_handshake_flight_is_not_paced_before_the_first_rtt_sample() {
    let paced = config(|c| c.pacing(true));
    // A two-datagram ClientHello lets the server send six datagrams before validating the path,
    // and a large certificate makes it use them.
    let setup = Setup {
        pq: true,
        cert_names: 60,
        ..Setup::default()
    }
    .transport(paced);
    let (_, pair) = handshake(setup.pair());
    let flight = burst(&pair.server, pair.server.sent[0].0);
    assert!(flight.len() >= 4, "a first flight of {flight:?}");
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn initial_and_handshake_packets_are_not_paced_before_the_one_rtt_keys() {
    use super::tests::LIMIT;

    let setup = Setup {
        pq: true,
        ..Setup::default()
    }
    .transport(config(|c| c.pacing(true)));
    let mut config = setup.pair();
    // The first half of the ClientHello is lost; the server acknowledges the second at once,
    // which gives the client an RTT sample long before any 1-RTT key.
    config.to_server.loss = Loss::Drop(vec![0]);
    let (epoch, mut pair) = start(config);
    let sampled = |pair: &Pair| {
        let rtt = pair.client.conn().recovery.rtt();
        rtt.first_sample_time().is_some()
    };
    assert!(pair.run_until(epoch + LIMIT, sampled));
    let now = pair.now;
    let conn = pair.client.conn_mut();
    assert!(!conn.has_keys(Space::Data));
    // A clock this far ahead would hold any paced datagram back for seconds.
    conn.pacer.on_paced(now, 1 << 20);
    assert!(conn.pacer.next_release(now) > now + Duration::from_secs(1));
    let lost = |pair: &Pair| pair.client.conn().stats().lost_packets > 0;
    assert!(pair.run_until(epoch + LIMIT, lost));
    // The lost half goes again as soon as it is declared lost.
    assert_eq!(pair.client.sent.last().unwrap().0, pair.now);
}

#[test]
fn the_pacing_burst_follows_the_datagram_size_the_peer_allows() {
    let mut pair = backlogged(
        |c| {
            c.datagram_size(DatagramSize::PeerMaximum {
                initial: 1200,
                cap: 1452,
            })
        },
        100_000,
    );
    let now = pair.now;
    let conn = pair.client.conn();
    assert_eq!(conn.mtu, 1452);
    // N and T are those of 1,452-byte datagrams at the controller's rate.
    let rate = conn.cc.pacing_rate(conn.recovery.rtt().smoothed());
    let bursts = Bursts {
        granularity: Duration::from_millis(1),
        min: 5,
        max: 44,
        credit: true,
    };
    let expected = Pacer::new(1452, bursts, rate);
    let (burst, t) = (conn.pacer.burst(), conn.pacer.run_time());
    assert_eq!((burst, t), (expected.burst(), expected.run_time()));
    assert_ne!(burst, Pacer::new(1200, bursts, rate).burst());
    // Two runs of N 1,452-byte datagrams.
    let (first, runs) = attempt_runs(&mut pair, now);
    let n = u32::from(burst);
    assert_eq!((first.bytes, runs.len()), (2 * n * 1452, 2), "{first:?}");
    assert_eq!(first.stop, Stop::Pacing(now + t));
}

#[test]
fn datagrams_the_backend_dropped_are_lost_with_no_congestion_response() {
    for cc in CONTROLLERS {
        let (_, mut pair) = handshake(setup(config(|c| c.congestion_control(cc))).pair());
        pair.run(pair.now + RTT);
        let now = pair.now;
        let conn = pair.client.conn_mut();
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        let mut data = Bytes::from(pattern(5_000));
        conn.stream(id).unwrap().send(&mut data).unwrap();
        let (cwnd, start) = (conn.stats().cwnd, conn.tx_seq);
        let sent = attempt(&mut pair, now);
        let conn = pair.client.conn_mut();
        let tx = TxSeqRange {
            start,
            end: start + u64::from(sent.datagrams),
        };
        let reason = DropReason::LocalQueue;
        conn.on_tx_report(now, TxReport::Dropped { tx, reason }, None);
        let stats = conn.stats();
        assert_eq!(
            (stats.tx_dropped_packets, stats.lost_packets),
            (u64::from(sent.datagrams), 0),
            "{cc:?}: dropped packets are not counted as lost"
        );
        assert_eq!(conn.stats().cwnd, cwnd, "{cc:?}");
        assert_eq!(conn.cc.ssthresh(), u64::MAX, "{cc:?}");
    }
}

#[test]
fn bbr3_reports_its_bandwidth_estimate_and_the_window_controllers_none() {
    for cc in [
        CongestionControl::NewReno,
        CongestionControl::Cubic,
        CongestionControl::Bbr3,
    ] {
        let bbr3 = cc == CongestionControl::Bbr3;
        let (_, mut pair) =
            handshake(setup(config(|c| c.congestion_control(cc).pacing(bbr3))).pair());
        pair.run(pair.now + RTT);
        let conn = pair.client.conn_mut();
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        let mut data = Bytes::from(pattern(100_000));
        conn.stream(id).unwrap().send(&mut data).unwrap();
        pair.run(pair.now + 10 * RTT);
        let conn = pair.client.conn();
        let want = bbr3.then(|| conn.cc.bbr3().bw());
        assert_eq!(conn.stats().bandwidth, want, "{cc:?}");
        assert!(
            want.is_none_or(|bw| bw > 0),
            "{cc:?}: the transfer gave rate samples"
        );
    }
}

#[test]
fn bbr3_sends_its_initial_window_unpaced_and_paces_from_the_next_ack() {
    let bbr3 = config(|c| {
        c.congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .bbr3(unpaced_initial_window())
    });
    let (_, mut pair) = handshake(setup(bbr3).pair());
    pair.run(pair.now + RTT);
    let conn = pair.client.conn_mut();
    let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(100_000));
    conn.stream(id).unwrap().send(&mut data).unwrap();
    // The congestion window, not the pacer, stops the initial window.
    let now = pair.now;
    let first = attempt(&mut pair, now);
    assert_eq!(first.stop, Stop::Cwnd, "{first:?}");
    let from = pair.client.outcomes.len();
    pair.run(now + RTT);
    assert!(pair.client.conn().cc.pacing_ready());
    let paced = pair.client.outcomes[from..]
        .iter()
        .any(|o| matches!(o.stop, Stop::Pacing(_)));
    assert!(paced);
}

/// Returns BBR3's switches with the initial window sent unpaced.
fn unpaced_initial_window() -> Bbr3Config {
    Bbr3Config {
        pace_initial_window: false,
        ..Bbr3Config::default()
    }
}

/// Returns a pair whose paced BBR3 client has `bbr3`'s switches and an initial window of 20
/// datagrams, one RTT after the handshake, with 100,000 bytes queued on a stream.
fn bbr3_initial_window_of_20(bbr3: Bbr3Config) -> Pair {
    let client = config(|c| {
        c.congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .initial_window(20)
            .bbr3(bbr3)
    });
    let (_, mut pair) = handshake(setup(client).pair());
    pair.run(pair.now + RTT);
    let conn = pair.client.conn_mut();
    let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(100_000));
    conn.stream(id).unwrap().send(&mut data).unwrap();
    pair
}

#[test]
fn bbr3_paces_its_initial_window_in_runs_after_the_first_rtt_sample() {
    let mut pair = bbr3_initial_window_of_20(Bbr3Config::default());
    let conn = pair.client.conn();
    assert!(conn.recovery.rtt().first_sample_time().is_some());
    let (burst, t) = (usize::from(conn.pacer.burst()), conn.pacer.run_time());
    // At 2.77 times the initial window per min_rtt and a 1 ms tick, a run is the minimum burst.
    assert!(2 * burst < 20, "{:?}", conn.pacer);
    let now = pair.now;
    let (outcome, runs) = attempt_runs(&mut pair, now);
    // At a build horizon of 0 a run leaves when it is built, so the pacer's credit and one run,
    // two runs of N, leave at the attempt, and the pacer stops the rest of the window until one
    // run time later. An unpaced ACK-only run would start Urgent.
    let paced: Vec<&Vec<SentDatagram>> = runs
        .iter()
        .filter(|run| run[0].meta.class == TxClass::Data)
        .collect();
    assert_eq!(
        paced.iter().map(|run| run.len()).collect::<Vec<_>>(),
        [burst, burst],
        "{outcome:?}"
    );
    assert_eq!(outcome.stop, Stop::Pacing(now + t), "{outcome:?}");
    assert!(outcome.datagrams < 20, "{outcome:?}");
    // With the initial window unpaced, the window stops the attempt, not the pacer.
    let mut pair = bbr3_initial_window_of_20(unpaced_initial_window());
    let now = pair.now;
    let (outcome, _) = attempt_runs(&mut pair, now);
    assert_eq!(outcome.stop, Stop::Cwnd, "{outcome:?}");
}

/// Returns whether the server of a pair with `server`'s settings paces once it holds the 1-RTT
/// keys, before its first RTT sample.
fn server_paces_before_its_first_rtt_sample(server: Arc<TransportConfig>) -> bool {
    use super::tests::LIMIT;

    let setup = Setup {
        server_transport: server,
        ..Setup::default()
    };
    let (epoch, mut pair) = start(setup.pair());
    let keyed = |pair: &Pair| {
        let server = pair.server.conn.as_ref();
        server.is_some_and(|conn| conn.has_keys(Space::Data))
    };
    assert!(pair.run_until(epoch + LIMIT, keyed));
    let server = pair.server.conn();
    assert_eq!(server.recovery.rtt().first_sample_time(), None);
    server.pacing_active()
}

#[test]
fn a_bbr3_connection_paces_before_its_first_rtt_sample_unless_its_initial_window_is_unpaced() {
    let bbr3 = |switches| {
        config(|c| {
            c.congestion_control(CongestionControl::Bbr3)
                .pacing(true)
                .bbr3(switches)
        })
    };
    assert!(server_paces_before_its_first_rtt_sample(bbr3(
        Bbr3Config::default()
    )));
    assert!(!server_paces_before_its_first_rtt_sample(bbr3(
        unpaced_initial_window()
    )));
}

#[test]
fn newreno_and_cubic_connections_do_not_pace_before_their_first_rtt_sample() {
    for cc in CONTROLLERS {
        let paced = config(|c| c.congestion_control(cc).pacing(true));
        assert!(!server_paces_before_its_first_rtt_sample(paced), "{cc:?}");
    }
}

#[test]
fn bbr3_restarting_probe_bw_from_idle_paces_the_attempt_at_the_restart_rate() {
    let bbr3 = config(|c| c.congestion_control(CongestionControl::Bbr3).pacing(true));
    let (_, mut pair) = handshake(setup(bbr3).pair());
    let (cc, idle) = up_and_idle();
    pair.run(idle.max(pair.now + RTT));
    let conn = pair.client.conn_mut();
    assert_eq!(conn.recovery.bytes_in_flight(), 0);
    conn.cc = cc;
    conn.refresh_pacing_rate();
    let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(pattern(100_000));
    conn.stream(id).unwrap().send(&mut data).unwrap();
    // The first datagram restarts UP from idle at 1 MB/s, and the pacer takes that rate before
    // it debits the run, without an ACK or timeout in between.
    let mut pacer = conn.pacer.clone();
    pacer.set_rate(NonZeroU64::new(1_000_000).unwrap());
    let now = pair.now;
    let mut sink = VecSink::new(1500);
    let outcome = conn.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    let mut runs: Vec<(TxSeqRange, u64)> = Vec::new();
    for datagram in sink.take() {
        match runs.last_mut() {
            Some((tx, bytes)) if *tx == datagram.meta.tx => *bytes += datagram.data.len() as u64,
            _ => runs.push((datagram.meta.tx, datagram.data.len() as u64)),
        }
    }
    for (_, bytes) in runs {
        pacer.on_paced(now, bytes);
    }
    assert_eq!(
        outcome.stop,
        Stop::Pacing(pacer.next_release(now)),
        "{outcome:?}"
    );
}

#[test]
fn bbr3_restarting_probe_bw_from_idle_sizes_the_attempts_runs_at_the_restart_rate() {
    let bbr3 = config(|c| {
        c.congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .pacing_granularity(Duration::from_micros(200))
    });
    let (_, mut pair) = handshake(setup(bbr3).pair());
    let (cc, idle) = up_and_idle_at(125_000_000, 100 * 1200);
    pair.run(idle.max(pair.now + RTT));
    let conn = pair.client.conn_mut();
    assert_eq!(conn.recovery.bytes_in_flight(), 0);
    conn.cc = cc;
    conn.refresh_pacing_rate();
    // UP at 1.25 Gbit/s gives runs of N = 27 1,200-byte datagrams per 200 µs tick.
    assert_eq!(conn.pacer.burst(), 27);
    let mut data = Bytes::from(pattern(100_000));
    while !data.is_empty() {
        let id = conn.open_stream(Dir::Uni, ORDER).unwrap();
        conn.stream(id).unwrap().send(&mut data).unwrap();
    }
    // The first datagram restarts UP from idle at 1 Gbit/s, N = 21 and T = 201 µs, which sizes
    // the run it opens as well as the next.
    let now = pair.now;
    let (outcome, runs) = attempt_runs(&mut pair, now);
    assert_eq!(sizes(&runs), [21, 21], "{outcome:?}");
    assert_eq!(outcome.stop, Stop::Pacing(now + Duration::from_micros(201)));
}

/// 10 Mbit/s with a 20 ms round trip, a BDP of 25,000 bytes.
const FIXED_RATE: u64 = 1_250_000;
const FIXED_RATE_BDP: u64 = FIXED_RATE / 50;

/// Runs a paced BBR3 client with `bbr3`'s switches over the `FIXED_RATE` link with a drop-tail
/// buffer of one BDP for 3.5 s, and checks that it fills the link within a few round trips and
/// probes. Returns the time average of the queue in ProbeBW.
fn bbr3_queue_on_a_fixed_rate_link(bbr3: Bbr3Config) -> u128 {
    const ROUND_TRIP: Duration = Duration::from_millis(20);
    let client = config(|c| {
        c.congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .bbr3(bbr3)
    });
    let mut config = setup(client).pair();
    config.to_server.rate = Some(FIXED_RATE);
    config.to_server.buffer = Some(FIXED_RATE_BDP as usize);
    let (_, mut pair) = handshake(config);
    pair.run(pair.now + RTT);
    let start = pair.now;
    let mut bulk = Bulk::start(&mut pair, 16 << 20);
    // Startup fills the pipe in two round trips and ends after three more without growth, and
    // Drain empties the queue in one or two, all well within ten.
    bulk.run(&mut pair, start + 10 * ROUND_TRIP);
    let (from, early) = (pair.now, bulk.received());
    let link_bytes = |pair: &Pair| pair.server.conn().stats().recv_bytes;
    let early_link = link_bytes(&pair);
    let (mut weighted, mut probing, mut probed) = (0, Duration::ZERO, false);
    let mut last: Option<(Instant, u64)> = None;
    let mut sample = |pair: &Pair| {
        let state = pair.client.conn().cc.bbr3().state();
        probed |= state == State::ProbeBwUp;
        // The queue only drains between events, so its size after one bounds it until the next.
        if let Some((at, queued)) = last {
            weighted += u128::from(queued) * (pair.now - at).as_nanos();
            probing += pair.now - at;
        }
        let probe_bw = matches!(
            state,
            State::ProbeBwDown | State::ProbeBwCruise | State::ProbeBwRefill | State::ProbeBwUp
        );
        last = probe_bw.then(|| (pair.now, pair.to_server.queued(pair.now)));
    };
    // The link is busy 90% of the next ten round trips or more, which leaves room for at most
    // one idle round trip. This counts the bytes the link delivers, since the stream bytes the
    // server reads here also include those held back behind Startup's losses.
    bulk.run_with(&mut pair, start + 20 * ROUND_TRIP, &mut sample);
    let busy =
        u128::from(link_bytes(&pair) - early_link) * 1_000_000_000 / (pair.now - from).as_nanos();
    assert!(
        busy * 10 >= u128::from(FIXED_RATE) * 9,
        "the link delivered {busy} bytes per second in round trips 10 to 20"
    );
    // And the stream gets 90% of the link rate or more from then on, over long enough for one
    // bandwidth probe: the probe wait after DOWN is below 3 s.
    bulk.run_with(&mut pair, start + Duration::from_millis(3500), &mut sample);
    let delivered = (bulk.received() - early) as u128;
    let rate = delivered * 1_000_000_000 / (pair.now - from).as_nanos();
    assert!(
        rate * 10 >= u128::from(FIXED_RATE) * 9,
        "{rate} bytes per second"
    );
    assert!(probed, "no bandwidth probe");
    weighted / probing.as_nanos()
}

#[test]
fn bbr3_fills_a_fixed_rate_link_within_a_few_round_trips_and_keeps_its_queue_small() {
    // ProbeBW paces at bw in CRUISE and REFILL. UP paces at 1.25 times bw for a few round trips,
    // and DOWN drains what UP queued by pacing at 0.9 times bw. The Reno-coexistence bound starts
    // a probe every target-inflight rounds, about 21 here, rather than once in a 2-3 s cycle, so
    // UP's queue recurs about four times as often. The queue's time average must still stay below
    // a third of a BDP, far below the buffer's one BDP.
    let average = bbr3_queue_on_a_fixed_rate_link(Bbr3Config::default());
    assert!(
        average * 3 < u128::from(FIXED_RATE_BDP),
        "an average queue of {average} bytes"
    );
}

#[test]
fn bbr3_fills_a_fixed_rate_link_and_keeps_its_queue_smaller_with_the_reno_bound_off() {
    // ProbeBW paces at bw in CRUISE and REFILL. UP paces at 1.25 times bw for a few round trips of
    // a 2-3 s cycle, and DOWN drains what UP queued by pacing at 0.9 times bw. So the queue's time
    // average must stay below a quarter of a BDP, far below the buffer's one BDP.
    let average = bbr3_queue_on_a_fixed_rate_link(Bbr3Config {
        reno_coexistence: false,
        ..Bbr3Config::default()
    });
    assert!(
        average * 4 < u128::from(FIXED_RATE_BDP),
        "an average queue of {average} bytes"
    );
}

/// Runs a paced BBR3 client with `bbr3`'s switches over a 10 Mbit/s link of 40 ms round trip and
/// an unbounded buffer, to a server that acknowledges only every 60 ms, until Startup ends. Returns
/// the largest cwnd in Startup and max_bw when Startup ended.
fn bbr3_startup_through_aggregated_acks(bbr3: Bbr3Config) -> (u64, u64) {
    let client = config(|c| {
        c.congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .bbr3(bbr3)
    });
    // The ACK timer is max_ack_delay less 1 ms, and the thresholds are never reached.
    let server = config(|c| {
        c.max_data(1 << 40)
            .max_stream_data_uni(1 << 30)
            .ack_policy(AckPolicy {
                before_init: u16::MAX,
                after_init: u16::MAX,
                max_ack_delay: Duration::from_millis(61),
                rtt_timer: false,
                ..AckPolicy::default()
            })
    });
    let mut config = Setup {
        client_transport: client,
        server_transport: server,
        ..Setup::default()
    }
    .pair();
    config.to_server.rate = Some(1_250_000);
    config.to_server.delay = Duration::from_millis(20);
    config.to_client.delay = Duration::from_millis(20);
    let (_, mut pair) = handshake(config);
    let start = pair.now;
    let mut bulk = Bulk::start(&mut pair, 16 << 20);
    let (mut largest, mut max_bw) = (0, None);
    while max_bw.is_none() && pair.now < start + Duration::from_secs(10) {
        let until = pair.now + Duration::from_millis(10);
        bulk.run_with(&mut pair, until, |pair| {
            let cc = &pair.client.conn().cc;
            if cc.bbr3().state() == State::Startup {
                largest = largest.max(cc.cwnd());
            } else {
                max_bw.get_or_insert(cc.bbr3().max_bw());
            }
        });
    }
    (largest, max_bw.expect("Startup ends within 10 s"))
}

#[test]
fn bbr3_reaches_the_link_rate_in_startup_through_ack_aggregation() {
    // With ACKs 60 ms apart on a 40 ms path, a sender needs more than twice the 50,000-byte BDP in
    // flight to keep the link busy. extra_acked in Startup's max_inflight gives it that, so max_bw
    // reaches the link rate before Startup ends.
    const RATE: u64 = 1_250_000;
    const BDP: u64 = RATE * 40 / 1000;
    let (largest, max_bw) = bbr3_startup_through_aggregated_acks(Bbr3Config::default());
    assert!(
        largest > 2 * BDP,
        "the largest Startup cwnd is {largest} bytes"
    );
    assert!(
        max_bw * 100 >= RATE * 95,
        "max_bw {max_bw} bytes per second"
    );
    // With extra_acked left out until the pipe is full, Startup's cwnd stays smaller.
    let (without, _) = bbr3_startup_through_aggregated_acks(Bbr3Config {
        ack_aggregation_in_startup: false,
        ..Bbr3Config::default()
    });
    assert!(
        without < largest,
        "the largest Startup cwnd is {without} bytes without extra_acked and {largest} with it"
    );
}

/// Runs a paced BBR3 client with `bbr3`'s switches over a link of `rate` bytes per second, a
/// propagation round trip of `round_trip` split evenly between the two directions, and an
/// unbounded buffer, until its first REFILL, within 15 s. Returns the time from the first DOWN
/// entry to that REFILL and the round starts between them.
fn bbr3_first_probe(bbr3: Bbr3Config, rate: u64, round_trip: Duration) -> (Duration, u64) {
    let client = config(|c| {
        c.congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .bbr3(bbr3)
    });
    let mut config = setup(client).pair();
    config.to_server.rate = Some(rate);
    config.to_server.delay = round_trip / 2;
    config.to_client.delay = round_trip / 2;
    let (_, mut pair) = handshake(config);
    let start = pair.now;
    let mut bulk = Bulk::start(&mut pair, 16 << 20);
    let (mut down, mut refill) = (None, None);
    while refill.is_none() && pair.now < start + Duration::from_secs(15) {
        let until = pair.now + Duration::from_millis(10);
        bulk.run_with(&mut pair, until, |pair| {
            let bbr = pair.client.conn().cc.bbr3();
            let state = bbr.state();
            let probe_bw = matches!(
                state,
                State::ProbeBwDown | State::ProbeBwCruise | State::ProbeBwRefill | State::ProbeBwUp
            );
            if probe_bw && down.is_none() {
                // DOWN was entered at this instant, which may also have left it.
                assert_eq!(bbr.cycle_stamp(), Some(pair.now), "{state:?}");
                down = Some((pair.now, bbr.round_count()));
            }
            if state == State::ProbeBwRefill && refill.is_none() {
                let (at, _) = down.expect("REFILL follows DOWN");
                assert_eq!(bbr.cycle_stamp(), Some(at), "the first ProbeBW cycle");
                refill = Some((pair.now, bbr.round_count()));
            }
        });
    }
    let (down_at, down_round) = down.expect("DOWN within 15 s");
    let (refill_at, refill_round) = refill.expect("REFILL within 15 s");
    (refill_at - down_at, refill_round - down_round)
}

#[test]
fn bbr3_probes_within_a_second_on_a_2_mbit_link() {
    // A Reno flow on a 2 Mbit/s path of 40 ms round trip fills its BDP of about 9 datagrams in as
    // many rounds, so the Reno bound starts the probe well within a second of DOWN, before the
    // 2-3 s probe wait.
    let (wait, rounds) =
        bbr3_first_probe(Bbr3Config::default(), 250_000, Duration::from_millis(40));
    assert!(
        wait < Duration::from_secs(1),
        "REFILL {wait:?} and {rounds} rounds after DOWN"
    );
}

#[test]
fn bbr3_waits_for_the_probe_timer_on_a_2_mbit_link_with_the_reno_bound_off() {
    let (wait, rounds) = bbr3_first_probe(
        Bbr3Config {
            reno_coexistence: false,
            ..Bbr3Config::default()
        },
        250_000,
        Duration::from_millis(40),
    );
    assert!(
        wait >= Duration::from_secs(2),
        "REFILL {wait:?} and {rounds} rounds after DOWN"
    );
}

/// 1 Mbit/s with a propagation round trip of 5 ms, a BDP of 625 bytes, below one datagram. The
/// 9.6 ms a datagram takes to serialize also counts in min_rtt, so the controller's BDP is 1,825
/// bytes, one datagram and a half.
const BELOW_ONE_DATAGRAM: (u64, Duration) = (125_000, Duration::from_millis(5));

#[test]
fn bbr3_probes_within_one_round_for_reno_below_one_datagram() {
    // The draft's target is the BDP, one datagram counted whole, so the bound needs at most one
    // round start after DOWN, none when the counter starts at 1.
    let (rate, round_trip) = BELOW_ONE_DATAGRAM;
    let (wait, rounds) = bbr3_first_probe(Bbr3Config::default(), rate, round_trip);
    assert!(
        rounds <= 1 && wait < Duration::from_secs(1),
        "REFILL {wait:?} and {rounds} rounds after DOWN"
    );
}

#[test]
fn bbr3_waits_several_rounds_for_reno_below_one_datagram_under_mvfst_rules() {
    // mvfst's target adds the quantization budget, three 2-MSS send quanta here, so the bound
    // waits five or six rounds, still well within a second.
    let (rate, round_trip) = BELOW_ONE_DATAGRAM;
    let (wait, rounds) = bbr3_first_probe(
        Bbr3Config {
            rules: Bbr3Rules::Mvfst,
            ..Bbr3Config::default()
        },
        rate,
        round_trip,
    );
    assert!(
        rounds >= 4 && wait < Duration::from_secs(1),
        "REFILL {wait:?} and {rounds} rounds after DOWN"
    );
}

/// Returns the stream's goodput from 3 s to 6 s after it starts, with `cc` pacing over a 10 Mbit/s
/// link of 100 ms round trip, a BDP of 125,000 bytes, with a 1-BDP buffer and 0.5% of the client's
/// datagrams lost at random.
fn goodput_with_random_loss(cc: CongestionControl) -> u128 {
    let mut config = setup(config(|c| c.congestion_control(cc).pacing(true))).pair();
    config.to_server.rate = Some(1_250_000);
    config.to_server.buffer = Some(125_000);
    config.to_server.delay = Duration::from_millis(50);
    config.to_client.delay = Duration::from_millis(50);
    config.to_server.loss = Loss::Seeded {
        seed: 7,
        per_mille: 5,
    };
    let (_, mut pair) = handshake(config);
    let start = pair.now;
    let mut bulk = Bulk::start(&mut pair, 16 << 20);
    bulk.run(&mut pair, start + Duration::from_secs(3));
    let early = bulk.received();
    bulk.run(&mut pair, start + Duration::from_secs(6));
    assert!(pair.to_server.lost() > 0, "{cc:?}: no loss");
    (bulk.received() - early) as u128 / 3
}

#[test]
fn bbr3_keeps_most_of_a_randomly_lossy_link_and_far_more_than_cubic() {
    // A probe responds to loss only above 2% of a round's bytes in two loss events, and the
    // short-term bounds drop no lower than a loss round's delivery, so 0.5% keeps BBR3 near the
    // link rate. 85% leaves room for DOWN's round at 0.9 times bw and retransmissions.
    const RATE: u128 = 1_250_000;
    let bbr3 = goodput_with_random_loss(CongestionControl::Bbr3);
    assert!(bbr3 * 100 >= RATE * 85, "BBR3: {bbr3} bytes per second");
    // CUBIC's Reno-friendly window averages sqrt(3 / (2p)) datagrams (RFC 9438), 17 per round trip
    // here, about 210,000 bytes per second, a sixth of BBR3's. The buffer bounds the queue CUBIC's
    // slow start builds, so by 3 s CUBIC is cut by the random loss whichever datagrams it picks:
    // with seeds 1 to 12, BBR3 kept at least 93% of the link and 3.3 to 6.9 times CUBIC's goodput.
    // Two and a half times leaves margin for that.
    let cubic = goodput_with_random_loss(CongestionControl::Cubic);
    assert!(
        bbr3 * 2 >= 5 * cubic,
        "BBR3: {bbr3}, CUBIC: {cubic} bytes per second"
    );
}
