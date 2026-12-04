/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the loss detection timer apart from a connection's other timers:
//! [`Connection::loss_deadline`], [`Connection::next_deadline_except_loss`], and the two halves
//! that [`Connection::on_deadline`] runs in order.

use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::Frame;

use super::Connection;
use super::counter_tests::ack_to_server;
use super::counter_tests::server_ping;
use super::counter_tests::settled;
use super::tests::Forge;
use super::tests::client_addr;
use super::tests::deliver;
use crate::AppCode;
use crate::ConnEvent;
use crate::recovery::Space;
use crate::testing::Pair;

/// Hands the server of `pair` a client packet with a PING at `now`, which the server acknowledges
/// after its ACK delay, and returns when that ACK is due.
fn client_ping(pair: &mut Pair, now: Instant) -> Instant {
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn();
    let packet = Forge::of(client, Space::Data, pn, &[Frame::Ping]).seal(client);
    let server = pair.server.conn_mut();
    assert_eq!(deliver(server, now, client_addr(), packet).packets, 1);
    server.sources.ack[Space::Data.index()]
        .deadline()
        .expect("the ACK of a lone PING waits for the ACK delay")
}

/// Returns the probes due in each space, in space order.
fn probes(conn: &Connection) -> [u8; 3] {
    Space::ALL.map(|space| conn.recovery.probes_due(space))
}

/// Returns the events `conn` has queued, in order.
fn events(conn: &mut Connection) -> Vec<ConnEvent> {
    std::iter::from_fn(|| conn.poll_event()).collect()
}

#[test]
fn the_loss_deadline_is_the_loss_detection_timer_until_the_connection_closes() {
    let mut pair = settled();
    let now = pair.now;
    assert_eq!(
        pair.server.conn().loss_deadline(),
        None,
        "the timer waits for a packet in flight"
    );
    server_ping(&mut pair, now);
    let server = pair.server.conn_mut();
    let timer = server
        .recovery
        .loss_detection_timer(server.amplification_blocked())
        .map(|(at, _)| at);
    assert!(timer.is_some(), "the ping arms the probe timeout");
    assert_eq!(server.loss_deadline(), timer);
    server.close(now, AppCode::from_u32(1), Bytes::new());
    assert!(
        server
            .recovery
            .loss_detection_timer(server.amplification_blocked())
            .is_some(),
        "the ping is still in flight"
    );
    assert_eq!(
        server.loss_deadline(),
        None,
        "a closing connection does not run its loss step"
    );
}

#[test]
fn the_deadline_except_loss_is_the_next_deadline_without_the_loss_detection_timer() {
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let server = pair.server.conn();
    let loss_at = server
        .loss_deadline()
        .expect("the ping arms the probe timeout");
    assert_eq!(server.next_deadline(), Some(loss_at));
    assert_eq!(
        server.next_deadline_except_loss(),
        server.idle_deadline(),
        "the idle timeout is the other timer armed"
    );
    let ack_at = client_ping(&mut pair, now);
    let server = pair.server.conn();
    assert!(ack_at < loss_at, "the ACK delay is shorter than the PTO");
    assert_eq!(server.next_deadline(), Some(ack_at));
    assert_eq!(server.next_deadline_except_loss(), Some(ack_at));
}

#[test]
fn the_first_half_serves_the_other_timers_and_leaves_a_due_probe_timeout_to_the_second() {
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let ack_at = client_ping(&mut pair, now);
    let server = pair.server.conn_mut();
    let loss_at = server
        .loss_deadline()
        .expect("the ping arms the probe timeout");
    let at = ack_at.max(loss_at);
    server.take_counters();
    server.on_deadline_except_loss(at);
    assert_eq!(
        server.sources.ack[Space::Data.index()].deadline(),
        None,
        "the delayed ACK is due now"
    );
    assert_eq!(server.take_counters().ptos, 0);
    assert_eq!(
        probes(server),
        [0; 3],
        "the first half leaves the probes to the second"
    );
    assert_eq!(
        server.loss_deadline(),
        Some(loss_at),
        "the probe timeout is still armed"
    );
    server.on_loss_deadline(at, None);
    assert_eq!(server.take_counters().ptos, 1);
    assert!(
        probes(server)[Space::Data.index()] > 0,
        "a 1-RTT probe is due"
    );
}

#[test]
fn the_two_halves_in_order_do_what_on_deadline_does() {
    // Two pairs set up alike, one served by `on_deadline` and one by the two halves, with an ACK
    // timer and a probe timeout due together.
    let run = |halves: bool| {
        let mut pair = settled();
        let base = pair.now;
        server_ping(&mut pair, base);
        let ack_at = client_ping(&mut pair, base);
        let server = pair.server.conn_mut();
        let at = ack_at.max(server.loss_deadline().expect("a probe timeout"));
        events(server);
        server.take_counters();
        if halves {
            server.on_deadline_except_loss(at);
            server.on_loss_deadline(at, None);
        } else {
            server.on_deadline(at, None);
        }
        let since = |deadline: Option<Instant>| deadline.map(|d| d - base);
        (
            server.take_counters(),
            probes(server),
            since(server.sources.ack[Space::Data.index()].deadline()),
            since(server.loss_deadline()),
            since(server.next_deadline()),
            events(server),
        )
    };
    assert_eq!(run(true), run(false));
}

#[test]
fn the_second_half_reads_the_timer_again_when_it_runs() {
    let mut pair = settled();
    let now = pair.now;
    let ping = server_ping(&mut pair, now);
    let at = pair
        .server
        .conn()
        .loss_deadline()
        .expect("the ping arms the probe timeout");
    let server = pair.server.conn_mut();
    server.take_counters();
    server.on_deadline_except_loss(at);
    // The acknowledgment is processed between the halves, as one already waiting in a socket is.
    ack_to_server(&mut pair, at, 0, ping..=ping);
    let server = pair.server.conn_mut();
    server.on_loss_deadline(at, None);
    assert_eq!(
        server.take_counters().ptos,
        0,
        "the acknowledgment disarmed the timer"
    );
    assert_eq!(probes(server), [0; 3]);
    assert_eq!(server.loss_deadline(), None);
    // A later packet arms the timer again, and the second half serves it once it is due.
    let later = at + Duration::from_millis(1);
    server_ping(&mut pair, later);
    let server = pair.server.conn_mut();
    let again = server
        .loss_deadline()
        .expect("the ping arms the probe timeout");
    server.on_loss_deadline(again, None);
    assert_eq!(server.take_counters().ptos, 1);
}
