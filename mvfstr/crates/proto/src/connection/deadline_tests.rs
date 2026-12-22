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
use super::TimerKind;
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

/// Returns the instants around each timer of `conn` and at `now`: just before, at and just
/// after each.
fn instants_around(conn: &Connection, now: Instant) -> Vec<Instant> {
    let us = Duration::from_micros(1);
    let ack = conn.sources.ack[Space::Data.index()].deadline();
    [
        conn.next_deadline(),
        conn.next_deadline_except_loss(),
        conn.loss_deadline(),
        ack,
        Some(now),
    ]
    .into_iter()
    .flatten()
    .flat_map(|at| [at - us, at, at + us])
    .collect()
}

/// Asserts that, at each instant around the timers of `conn`, `due_timers` finds a timer due
/// exactly when `next_deadline` has passed.
fn assert_due_agrees(conn: &Connection, now: Instant, state: &str) {
    for at in instants_around(conn, now) {
        assert_eq!(
            conn.due_timers(at).any(),
            conn.next_deadline().is_some_and(|deadline| deadline <= at),
            "{state}, at {:?} from now",
            at.checked_duration_since(now)
        );
    }
}

#[test]
fn due_timers_find_a_timer_due_exactly_when_the_next_deadline_has_passed() {
    // The states the tests above set up, in their order.
    let mut pair = settled();
    let now = pair.now;
    assert_due_agrees(pair.server.conn(), now, "settled");
    let ping = server_ping(&mut pair, now);
    assert_due_agrees(pair.server.conn(), now, "a PING in flight");
    let ack_at = client_ping(&mut pair, now);
    assert_due_agrees(
        pair.server.conn(),
        now,
        "an ACK waiting and a PING in flight",
    );
    let server = pair.server.conn_mut();
    let loss_at = server.loss_deadline().expect("a probe timeout");
    server.on_deadline_except_loss(ack_at.max(loss_at));
    assert_due_agrees(server, now, "the first half served");
    // One packet number past the client's PING, which took the client's next one.
    ack_to_server(&mut pair, ack_at.max(loss_at), 1, ping..=ping);
    assert_due_agrees(pair.server.conn(), now, "the PING acknowledged");
    let server = pair.server.conn_mut();
    server.on_loss_deadline(ack_at.max(loss_at), None);
    assert_due_agrees(server, now, "the second half served");
    server.close(now, AppCode::from_u32(1), Bytes::new());
    assert_due_agrees(server, now, "closing");
}

#[test]
fn due_timers_name_the_kind_of_each_timer_due() {
    // The PING arms the probe timeout, and the client's PING an ACK timer, which comes first.
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let ack_at = client_ping(&mut pair, now);
    let server = pair.server.conn();
    let loss_at = server.loss_deadline().expect("a probe timeout");
    let idle_at = server.idle_deadline().expect("an idle timeout");
    assert!(ack_at < loss_at && loss_at < idle_at, "the timers in order");
    let us = Duration::from_micros(1);
    // Each case: what it shows, the instant, and the flags of the loss detection timer, the ACK
    // timer and the other timers.
    let cases = [
        ("nothing due", now, (false, false, false)),
        ("the ACK timer", ack_at, (false, true, false)),
        ("both", loss_at, (true, true, false)),
        ("all three", idle_at, (true, true, true)),
    ];
    for (what, at, flags) in cases {
        let due = server.due_timers(at);
        assert_eq!((due.loss, due.ack, due.other), flags, "{what}");
        assert_eq!(due.any(), flags != (false, false, false), "{what}");
    }
    // The loss detection timer alone, once the ACK has gone.
    let server = pair.server.conn_mut();
    server.on_deadline_except_loss(ack_at);
    let mut sink = crate::testing::VecSink::new(1500);
    server.poll_transmit(
        &super::tests::limits(ack_at),
        &mut sink,
        &mut crate::InlineSealer,
        None,
    );
    assert_eq!(server.sources.ack[Space::Data.index()].deadline(), None);
    let due = server.due_timers(loss_at);
    assert_eq!(
        (due.loss, due.ack, due.other),
        (true, false, false),
        "the loss timer"
    );
    let due = server.due_timers(loss_at - us);
    assert!(!due.any(), "just before the loss timer");
    // The idle timeout alone, on a settled connection with nothing in flight.
    let pair = settled();
    let server = pair.server.conn();
    assert_eq!(server.loss_deadline(), None);
    let idle_at = server.idle_deadline().expect("an idle timeout");
    let due = server.due_timers(idle_at);
    assert_eq!(
        (due.loss, due.ack, due.other),
        (false, false, true),
        "the idle timeout"
    );
    // The end of the closing period, with the PING still in flight.
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let server = pair.server.conn_mut();
    server.close(now, AppCode::from_u32(1), Bytes::new());
    let closed_at = server.next_deadline().expect("the closing period");
    let due = server.due_timers(closed_at);
    assert_eq!(
        (due.loss, due.ack, due.other),
        (false, false, true),
        "closing"
    );
    assert!(
        !server.due_timers(closed_at - us).any(),
        "just before the end of closing"
    );
}

#[test]
fn due_timers_name_the_earliest_timer_due() {
    // The PING arms the probe timeout, and the client's PING an ACK timer, which comes first.
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let ack_at = client_ping(&mut pair, now);
    let server = pair.server.conn();
    let loss_at = server.loss_deadline().expect("a probe timeout");
    let idle_at = server.idle_deadline().expect("an idle timeout");
    assert!(ack_at < loss_at && loss_at < idle_at, "the timers in order");
    let earliest = |at| server.due_timers(at).earliest;
    let first = [
        ("nothing due", earliest(now)),
        ("the ACK timer alone", earliest(ack_at)),
        ("the ACK timer, then the probe timeout", earliest(loss_at)),
        ("all three", earliest(idle_at)),
    ];
    // The client's PING arrives as the probe timeout comes due, so its ACK timer comes after it.
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let loss_at = pair.server.conn().loss_deadline().expect("a probe timeout");
    let ack_at = client_ping(&mut pair, loss_at);
    let server = pair.server.conn();
    assert!(loss_at < ack_at, "the timers in order");
    let then = server.due_timers(ack_at);
    // The idle timeout alone.
    let pair = settled();
    let server = pair.server.conn();
    let idle = server.due_timers(server.idle_deadline().expect("an idle timeout"));
    assert_eq!(
        [
            first.as_slice(),
            &[
                ("the probe timeout, then the ACK timer", then.earliest),
                ("the idle timeout", idle.earliest),
            ],
        ]
        .concat(),
        [
            ("nothing due", None),
            ("the ACK timer alone", Some(TimerKind::Ack)),
            (
                "the ACK timer, then the probe timeout",
                Some(TimerKind::Ack)
            ),
            ("all three", Some(TimerKind::Ack)),
            (
                "the probe timeout, then the ACK timer",
                Some(TimerKind::Loss)
            ),
            ("the idle timeout", Some(TimerKind::Other)),
        ]
    );
    assert!(then.loss && then.ack, "both are due: {then:?}");
}

#[test]
fn the_loss_step_returns_whether_it_declared_losses_or_made_probes_due() {
    let us = Duration::from_micros(1);
    // A probe timeout, and the same timer just before it is due.
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let server = pair.server.conn_mut();
    let pto = server
        .loss_deadline()
        .expect("the PING arms the probe timeout");
    server.take_counters();
    let early = server.on_loss_deadline(pto - us, None);
    let probe = server.on_loss_deadline(pto, None);
    assert_eq!(server.take_counters().ptos, 1);
    // A loss: of two packets, the second is acknowledged, and the first passes its time
    // threshold.
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let second = server_ping(&mut pair, now);
    ack_to_server(&mut pair, now, 0, second..=second);
    let server = pair.server.conn_mut();
    let lost_at = server
        .loss_deadline()
        .expect("the first packet waits its time threshold");
    server.take_counters();
    let loss = server.on_loss_deadline(lost_at, None);
    assert_eq!(server.take_counters().lost, 1, "the first packet is lost");
    // Nothing: an acknowledgment disarmed the timer.
    let mut pair = settled();
    let now = pair.now;
    let ping = server_ping(&mut pair, now);
    let pto = pair.server.conn().loss_deadline().expect("a probe timeout");
    ack_to_server(&mut pair, now, 0, ping..=ping);
    let server = pair.server.conn_mut();
    server.take_counters();
    let disarmed = server.on_loss_deadline(pto, None);
    assert_eq!(server.take_counters().ptos, 0);
    // `on_deadline` returns what its loss step returns, and a closing connection runs none.
    let mut pair = settled();
    let now = pair.now;
    server_ping(&mut pair, now);
    let server = pair.server.conn_mut();
    let pto = server.loss_deadline().expect("a probe timeout");
    let whole_early = server.on_deadline(pto - us, None);
    let whole_probe = server.on_deadline(pto, None);
    server.close(pto, AppCode::from_u32(1), Bytes::new());
    let closing = server.on_loss_deadline(pto + Duration::from_secs(1), None);
    assert_eq!(
        [
            ("not due yet", early),
            ("a probe timeout", probe),
            ("a loss", loss),
            ("disarmed", disarmed),
            ("on_deadline, not due yet", whole_early),
            ("on_deadline, a probe timeout", whole_probe),
            ("closing", closing),
        ],
        [
            ("not due yet", false),
            ("a probe timeout", true),
            ("a loss", true),
            ("disarmed", false),
            ("on_deadline, not due yet", false),
            ("on_deadline, a probe timeout", true),
            ("closing", false),
        ]
    );
}
