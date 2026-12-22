/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of when a turn serves a connection's loss detection deadline: endpoint drivers in the
//! lab, on its test clock, where a deadline comes due while the driver is away and the
//! acknowledgment that moves it may already wait in a socket. The datagrams already queued are
//! received and processed before the deadline declares losses or sends probes, while the
//! connection's other timers keep their place in the intake. A stop in the receive phase, or
//! before a held loss step, leaves the step to the next intake.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use mvfstr_io::Backend;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::ConnStats;
use mvfstr_proto::TransportConfig;
use rustls::pki_types::ServerName;

use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::StatsBlock;
use crate::StatsDelta;
use crate::UnitKind;
use crate::WorkBudget;
use crate::lab::Arrival;
use crate::lab::Bulk;
use crate::lab::Costs;
use crate::lab::DELAY;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::LabReadiness;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::NetEvent;
use crate::lab::Probe;
use crate::lab::SERVER;
use crate::lab::nth_socket;
use crate::test_support::configs_with;
use crate::turn::Limits;
use crate::turn::Mark;
use crate::turn::Phase;

type Handle = EndpointHandle<LabApp, MemBackend>;

/// The default timer granularity (RFC 9002).
const GRANULARITY: Duration = Duration::from_millis(1);

/// How long past a deadline the driver next runs.
const LATE: Duration = Duration::from_micros(500);

/// The bytes of a stream that take two datagrams.
const TWO_DATAGRAMS: usize = 2_000;

/// The slice of the work budget in the tests that stop a receive phase.
const SLICE: Duration = Duration::from_millis(1);

/// The idle timeout of [`transport`].
const IDLE: Duration = Duration::from_secs(30);

/// The longest a connection delays an acknowledgment by default.
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// The phases of a turn of a driver without a TLS host, in order.
const PHASES: [Phase; 6] = [
    Phase::Intake,
    Phase::FirstApp,
    Phase::FirstTransmit,
    Phase::Receive,
    Phase::SecondApp,
    Phase::SecondTransmit,
];

/// Returns transport settings whose initial RTT is long enough that a probe timeout does not come
/// due before the first RTT sample, with room for the tests' streams.
fn transport() -> Arc<TransportConfig> {
    TransportConfig::builder()
        .initial_rtt(Duration::from_millis(100))
        .idle_timeout(Some(IDLE))
        .max_data(1 << 30)
        .max_stream_data_uni(1 << 26)
        .max_streams_uni(1 << 20)
        .build()
        .expect("a transport config")
}

/// Returns `n` datagrams for a connection ID that was never issued, too short for a stateless
/// reset to answer, coalesced into one arrival, so the server drops them silently.
fn junk(n: usize) -> Arrival {
    let mut datagram = vec![0x40, 0xee];
    datagram.resize(21, 0xee);
    Arrival {
        src: SocketAddr::from(([127, 0, 0, 1], 9)),
        stride: 21,
        data: datagram.repeat(n),
    }
}

/// Returns whether a datagram starts with a long header, as every Initial and Handshake packet,
/// and so every handshake probe, does.
fn long_header(arrival: &Arrival) -> bool {
    arrival.data[0] & 0x80 != 0
}

/// What the connections of a driver counted that the tests look at.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    ptos: u64,
    lost: u64,
    lost_by_time: u64,
    retransmissions: u64,
}

/// Takes what the connections of `handle` counted since the last call. A take reports what a
/// connection counted after its first touch since the take before only at the take after it, so
/// this takes twice.
fn counts(handle: &Handle) -> Counts {
    let mut counts = Counts::default();
    for _ in 0..2 {
        let mut delta = StatsDelta::default();
        handle.take_stats(&mut delta);
        let conn = delta.counters.conn;
        counts.ptos += conn.ptos;
        counts.lost += conn.lost;
        counts.lost_by_time += conn.lost_by_time;
        counts.retransmissions += conn.retransmissions;
    }
    counts
}

/// Takes what the driver of `handle` counted since the last call, twice as [`counts`] does, and
/// returns both takes.
fn takes(handle: &Handle) -> [StatsBlock; 2] {
    [(), ()].map(|()| {
        let mut delta = StatsDelta::default();
        handle.take_stats(&mut delta);
        delta.counters
    })
}

/// Returns the sums of `a` and `b`, element by element.
fn sum<const N: usize>(a: [u64; N], b: [u64; N]) -> [u64; N] {
    std::array::from_fn(|i| a[i] + b[i])
}

/// Returns the phases of the first turn in `marks`, in order.
fn first_turn(marks: &[Mark]) -> Vec<Phase> {
    marks
        .iter()
        .skip_while(|&&mark| mark != Mark::Turn)
        .skip(1)
        .take_while(|&&mark| mark != Mark::Turn)
        .filter_map(|mark| match mark {
            Mark::Phase(phase) => Some(*phase),
            _ => None,
        })
        .collect()
}

/// Returns, for each transmit attempt in `marks`, the turn it ran in, counted from 1 at the first
/// turn begun in `marks`, its phase, and the datagrams it built, which `events` logged in the
/// same order.
fn attempts(marks: &[Mark], events: &[NetEvent]) -> Vec<(usize, Phase, u16)> {
    let mut built = events.iter().filter_map(|event| match event {
        NetEvent::Built(_, key, built) if key.index != u32::MAX => Some(*built),
        _ => None,
    });
    let (mut turn, mut phase) = (0, None);
    let mut attempts = Vec::new();
    for mark in marks {
        match mark {
            Mark::Turn => turn += 1,
            Mark::Phase(entered) => phase = Some(*entered),
            Mark::Attempt(_) => attempts.push((
                turn,
                phase.expect("attempts run in a phase"),
                built.next().expect("each attempt logs what it built"),
            )),
            _ => {}
        }
    }
    attempts
}

/// How a [`Scene`] is set up.
#[derive(Default)]
struct Plan {
    /// The bytes of each stream a server session opens.
    server_len: Option<usize>,
    /// The client's limits, if not the default.
    client_limits: Option<Limits>,
    /// The server's work budget.
    budget: Option<WorkBudget>,
}

/// A server driver and a client driver on one lab worker. The server socket caches its readiness
/// as a reactor does, so a test reports what it queued there with a host poll.
struct Scene {
    server: Handle,
    server_task: usize,
    client: Handle,
    client_task: usize,
    client_config: Arc<ClientConfig>,
    /// The server sessions' probes, in accept order.
    accepted: Rc<RefCell<Vec<Rc<Probe>>>>,
    /// The server's work budget.
    budget: Option<WorkBudget>,
    lab: Lab,
}

impl Scene {
    fn new(plan: Plan) -> Self {
        let lab = Lab::new();
        // A certificate with this many names makes the server's flight take two datagrams.
        let names = std::iter::once("localhost".to_owned())
            .chain((1..30).map(|i| format!("host-{i:04}.a-rather-long-name.test")))
            .collect::<Vec<_>>();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("rcgen makes a key");
        let mut params = rcgen::CertificateParams::new(names).expect("rcgen takes the names");
        params.serial_number = Some(rcgen::SerialNumber::from(1u64));
        let (client_config, server_config, endpoint) = configs_with(params, &key);
        let accepted: Rc<RefCell<Vec<Rc<Probe>>>> = Rc::default();
        let (net, probes) = (lab.net.clone(), Rc::clone(&accepted));
        let len = plan.server_len.or(Some(0));
        let app = LabApp::new(&lab.net, move |_, options| {
            options.transport = Some(transport());
            let (session, probe) = Bulk::new(&net, 0, len);
            probes.borrow_mut().push(probe);
            session
        });
        let options = MemOptions {
            net: Some(lab.net.clone()),
            readiness: LabReadiness::Cached,
            ..MemOptions::default()
        };
        let socket = MemBackend::bind(SERVER, &options).expect("the lab binds");
        let mut server = EndpointDriver::builder(Arc::clone(&endpoint), app);
        if let Some(budget) = &plan.budget {
            server = server.work_budget(budget.clone());
        }
        let server = server
            .serve(socket, server_config)
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the server starts");
        let server_task = lab.last_spawned();
        let mut client = EndpointDriver::builder(endpoint, LabApp::client(&lab.net));
        if let Some(limits) = plan.client_limits {
            client = client.limits(limits);
        }
        let client = client
            .backend_options(MemOptions {
                net: Some(lab.net.clone()),
                ..MemOptions::default()
            })
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        let client_task = lab.last_spawned();
        Self {
            server,
            server_task,
            client,
            client_task,
            client_config,
            accepted,
            budget: plan.budget,
            lab,
        }
    }

    /// Opens a client connection whose session sends `len` bytes on each stream it opens.
    fn connect(&self, len: usize) -> Rc<Probe> {
        let (session, probe) = Bulk::new(&self.lab.net, 0, Some(len));
        self.client
            .connect(
                SERVER,
                ServerName::try_from("localhost").expect("a name"),
                Arc::clone(&self.client_config),
                ConnOptions {
                    transport: Some(transport()),
                },
                session,
            )
            .expect("the client connects");
        probe
    }

    /// Runs until the connection of `client` is established at both ends and the lab is quiet;
    /// returns the server session's probe.
    fn establish(&self, client: &Probe) -> Rc<Probe> {
        let accepted = Rc::clone(&self.accepted);
        self.lab.run_until(|| {
            client.connected.get() && accepted.borrow().first().is_some_and(|p| p.connected.get())
        });
        self.lab.run_quiet(Duration::from_secs(1));
        Rc::clone(&self.accepted.borrow()[0])
    }

    /// Runs until the server has answered the client's Initial; returns the server's flight, held
    /// on its way to the client, and when it left.
    fn server_flight(&self) -> (Vec<Arrival>, Instant) {
        self.lab.settle();
        self.lab.net.hold(nth_socket(0));
        self.lab.advance(DELAY);
        self.lab.settle();
        (self.lab.net.take_held(), self.lab.net.now())
    }

    /// Hands the client `arrivals` and polls every task but the server's while any is woken;
    /// returns what the client sent the server meanwhile, held on its way.
    fn client_answer(&self, arrivals: &[Arrival]) -> Vec<Arrival> {
        self.lab.net.hold(SERVER);
        for arrival in arrivals {
            self.lab.net.inject(nth_socket(0), arrival.clone());
        }
        self.lab.settle_except(Some(self.server_task));
        self.lab.net.take_held()
    }

    /// Queues `arrivals` on the server socket and reports it readable, as a host poll does,
    /// without polling the server.
    fn queue_for_server(&self, arrivals: Vec<Arrival>) {
        for arrival in arrivals {
            self.lab.net.inject(SERVER, arrival);
        }
        self.lab.poll_io();
    }

    /// Queues `arrivals` on the server socket and polls every task but the client's while any is
    /// woken.
    fn deliver_to_server(&self, arrivals: Vec<Arrival>) {
        self.queue_for_server(arrivals);
        self.lab.settle_except(Some(self.client_task));
    }

    /// Moves the clock to `at`, firing the timers due by then without polling any task.
    fn advance_to(&self, at: Instant) {
        self.lab
            .advance(at.saturating_duration_since(self.lab.net.now()));
    }

    /// Polls the server once and returns what the poll did.
    fn poll_server(&self) -> Vec<Mark> {
        let before = self.server.tx_record().marks.len();
        assert!(self.lab.poll(self.server_task), "the server is woken");
        self.server.tx_record().marks[before..].to_vec()
    }

    /// Polls the server while it is woken; returns what the polls did.
    fn poll_server_while_woken(&self) -> Vec<Mark> {
        let before = self.server.tx_record().marks.len();
        while self.lab.poll(self.server_task) {}
        self.server.tx_record().marks[before..].to_vec()
    }

    /// Returns the deadline timer of the server's connection.
    fn server_deadline(&self) -> Option<Instant> {
        self.server.core().expect("the server runs").deadlines()[0]
    }

    /// Returns the counters of the server's connection.
    fn server_stats(&self) -> ConnStats {
        self.server.conn_stats()[0]
    }

    /// Runs the handshake until the server holds a Handshake PTO deadline for the tail of its
    /// flight, set from the RTT sample of the client's acknowledgment of the flight's first
    /// datagram. Returns the client's probe, the rest of the flight, which the client has not
    /// received, and the deadline.
    fn handshake_to_pto(&self) -> (Rc<Probe>, Vec<Arrival>, Instant) {
        let client = self.connect(0);
        let (mut flight, sent) = self.server_flight();
        assert!(flight.len() >= 2, "the flight takes two datagrams or more");
        self.lab.advance(DELAY);
        let ack = self.client_answer(&flight[..1]);
        assert!(
            !ack.is_empty(),
            "the client acknowledges the first datagram"
        );
        self.lab.advance(DELAY);
        self.deliver_to_server(ack);
        let stats = self.server_stats();
        let pto = sent + stats.smoothed_rtt + (4 * stats.rtt_var).max(GRANULARITY);
        assert_eq!(
            self.server_deadline(),
            Some(pto),
            "the server's next deadline is its Handshake PTO for the flight's tail"
        );
        flight.remove(0);
        (client, flight, pto)
    }
}

#[test]
fn a_probe_timeout_due_as_a_turn_starts_waits_for_the_acknowledgment_already_queued() {
    let scene = Scene::new(Plan::default());
    let (client, rest, pto) = scene.handshake_to_pto();
    // The client's Finished, with its acknowledgment of the flight's tail, waits in the server's
    // socket when the server next runs, past its deadline.
    let finished = scene.client_answer(&rest);
    scene.advance_to(pto + LATE);
    scene.queue_for_server(finished);
    counts(&scene.server);
    scene.lab.net.hold(nth_socket(0));
    let marks = scene.poll_server();
    let sent = scene.lab.net.take_held();
    assert_eq!(
        counts(&scene.server).ptos,
        0,
        "the acknowledgment disarmed the PTO before it fired: {marks:?}"
    );
    assert!(
        !sent.iter().any(long_header),
        "the server does not send a Handshake probe or PING: {marks:?}"
    );
    assert_eq!(first_turn(&marks), PHASES, "{marks:?}");
    for arrival in sent {
        scene.lab.net.inject(nth_socket(0), arrival);
    }
    scene.lab.settle_except(Some(scene.server_task));
    assert!(
        client.confirmed.get(),
        "the server sent HANDSHAKE_DONE in that poll"
    );
}

#[test]
fn a_probe_timeout_due_with_the_socket_empty_probes_in_the_same_turn() {
    let scene = Scene::new(Plan::default());
    let (_, _, pto) = scene.handshake_to_pto();
    scene.advance_to(pto + LATE);
    scene.lab.poll_io();
    counts(&scene.server);
    scene.lab.net.clear_events();
    let marks = scene.poll_server();
    let events = scene.lab.net.events();
    assert_eq!(counts(&scene.server).ptos, 1, "{marks:?}");
    let attempts = attempts(&marks, &events);
    assert_eq!(
        attempts
            .iter()
            .find(|&&(.., built)| built > 0)
            .map(|&(turn, phase, _)| (turn, phase)),
        Some((1, Phase::SecondTransmit)),
        "the turn's second transmit phase, after its receive phase, sends the probe: {attempts:?}"
    );
    let turns = marks.iter().filter(|&&mark| mark == Mark::Turn).count();
    let receives = events
        .iter()
        .filter(|event| matches!(event, NetEvent::Recv(SERVER, _) | NetEvent::Pending(SERVER)))
        .count();
    assert_eq!(
        receives, turns,
        "each turn's receive phase reads the server socket once and the probe does not add a \
         read: {events:?}"
    );
}

#[test]
fn a_loss_time_due_as_a_turn_starts_waits_for_the_acknowledgment_already_queued() {
    let scene = Scene::new(Plan {
        server_len: Some(TWO_DATAGRAMS),
        ..Plan::default()
    });
    let client = scene.connect(0);
    let server = scene.establish(&client);
    // The server's stream takes two packets, N and N + 1.
    scene.lab.net.hold(nth_socket(0));
    server.open_streams(1);
    scene.lab.settle_except(Some(scene.client_task));
    let sent = scene.lab.net.now();
    let stream = scene.lab.net.take_held();
    assert_eq!(stream.len(), 2, "the stream takes two datagrams");
    // N + 1 arrives first, and the client acknowledges it at once for the gap, so the server
    // waits a time threshold for N.
    scene.lab.advance(DELAY);
    let first = scene.client_answer(&stream[1..]);
    scene.lab.advance(DELAY);
    scene.deliver_to_server(first);
    let stats = scene.server_stats();
    let loss_at = sent + (stats.smoothed_rtt.max(stats.latest_rtt) * 9 / 8).max(GRANULARITY);
    assert_eq!(
        scene.server_deadline(),
        Some(loss_at),
        "the server's next deadline is N's loss time"
    );
    // N arrives late, and the client's acknowledgment of both waits in the server's socket when
    // the server next runs, past N's loss time.
    let second = scene.client_answer(&stream[..1]);
    scene.advance_to(loss_at + LATE);
    scene.queue_for_server(second);
    let before = scene.server_stats();
    counts(&scene.server);
    let marks = scene.poll_server();
    let counted = counts(&scene.server);
    let after = scene.server_stats();
    assert_eq!(
        (counted.lost, counted.lost_by_time, counted.retransmissions),
        (0, 0, 0),
        "N is not declared lost and its STREAM frame is not sent again: {marks:?}"
    );
    assert_eq!(
        (after.lost_packets, after.retransmitted_packets),
        (before.lost_packets, before.retransmitted_packets),
        "{marks:?}"
    );
    assert!(
        scene.server_deadline().is_none_or(|at| at > loss_at),
        "the acknowledgment disarmed or moved the loss timer"
    );
}

#[test]
fn a_clients_due_probe_timeout_reads_its_own_socket_first_whatever_the_intake_takes() {
    // The client's intake takes one item per turn, so it serves the deadline, which came due
    // before the turn, and leaves its socket's wake for a later turn.
    let scene = Scene::new(Plan {
        client_limits: Some(Limits {
            intake: 1,
            ..Limits::default()
        }),
        ..Plan::default()
    });
    let client = scene.connect(100);
    scene.establish(&client);
    scene.lab.net.hold(SERVER);
    client.open_streams(1);
    scene.lab.settle_except(Some(scene.server_task));
    let packet = scene.lab.net.take_held();
    assert_eq!(packet.len(), 1, "the client's stream takes one datagram");
    // The server acknowledges the packet after its ACK delay.
    scene.lab.advance(DELAY);
    scene.lab.net.hold(nth_socket(0));
    let before = scene.server.stats().sent_datagrams;
    scene.queue_for_server(packet);
    scene.lab.run_until(|| {
        scene.server.stats().sent_datagrams > before && !scene.lab.queued(scene.server_task)
    });
    let ack = scene.lab.net.take_held();
    assert_eq!(ack.len(), 1, "the server acknowledges the packet");
    let client_core = scene.client.core().expect("the client runs");
    let pto = client_core.deadlines()[0].expect("the client's packet arms its PTO");
    scene.advance_to(pto + LATE);
    scene.lab.net.inject(nth_socket(0), ack[0].clone());
    counts(&scene.client);
    assert!(scene.lab.poll(scene.client_task), "the client is woken");
    assert_eq!(
        counts(&scene.client).ptos,
        0,
        "the client read the acknowledgment before its PTO fired"
    );
}

#[test]
fn a_deadline_whose_loss_step_waits_is_served_once_in_its_intake() {
    // Under a work budget the record marks each unit of work, and so each item the intake serves.
    let scene = Scene::new(Plan {
        budget: Some(WorkBudget::per_poll(Duration::from_secs(1))),
        ..Plan::default()
    });
    let (_, _, pto) = scene.handshake_to_pto();
    scene.advance_to(pto + LATE);
    scene.lab.poll_io();
    counts(&scene.server);
    let marks = scene.poll_server();
    let serves = marks
        .iter()
        .skip_while(|&&mark| mark != Mark::Phase(Phase::Intake))
        .take_while(|&&mark| mark != Mark::Phase(Phase::FirstApp))
        .filter(|&&mark| mark == Mark::Unit(UnitKind::IntakeServe))
        .count();
    assert_eq!(
        serves, 1,
        "the deadline does not come due again before its loss step runs: {marks:?}"
    );
    assert_eq!(counts(&scene.server).ptos, 1, "{marks:?}");
}

#[test]
fn a_timer_due_with_a_loss_time_is_served_in_the_intake_and_its_output_leaves_first() {
    let scene = Scene::new(Plan {
        server_len: Some(TWO_DATAGRAMS),
        ..Plan::default()
    });
    let client = scene.connect(100);
    let server = scene.establish(&client);
    // The server's stream takes two packets, N and N + 1. N + 1 arrives first, and the client
    // acknowledges it at once for the gap, so the server waits a time threshold for N.
    scene.lab.net.hold(nth_socket(0));
    server.open_streams(1);
    scene.lab.settle_except(Some(scene.client_task));
    let stream = scene.lab.net.take_held();
    assert_eq!(stream.len(), 2, "the stream takes two datagrams");
    scene.lab.advance(DELAY);
    let mut answer = scene.client_answer(&stream[1..]);
    // The client's own stream packet comes with it, and the server acknowledges that packet after
    // its ACK delay.
    scene.lab.net.hold(SERVER);
    client.open_streams(1);
    scene.lab.settle_except(Some(scene.server_task));
    answer.extend(scene.lab.net.take_held());
    scene.lab.advance(DELAY);
    let before = scene.server.stats().sent_datagrams;
    scene.deliver_to_server(answer);
    assert_eq!(
        scene.server.stats().sent_datagrams,
        before,
        "the server's acknowledgment waits for its ACK delay"
    );
    // N's loss time and the ACK delay both pass before the server next runs, and the socket is
    // empty.
    scene.advance_to(scene.lab.net.now() + MAX_ACK_DELAY);
    scene.lab.poll_io();
    counts(&scene.server);
    scene.lab.net.clear_events();
    let marks = scene.poll_server();
    let events = scene.lab.net.events();
    assert_eq!(counts(&scene.server).lost, 1, "N is lost: {marks:?}");
    let sent = attempts(&marks, &events)
        .into_iter()
        .filter(|&(.., built)| built > 0)
        .map(|(turn, phase, _)| (turn, phase))
        .collect::<Vec<_>>();
    assert_eq!(
        sent,
        [(1, Phase::FirstTransmit), (1, Phase::SecondTransmit)],
        "the acknowledgment leaves in the first transmit phase, and N's frames after the receive \
         phase: {marks:?}"
    );
}

/// Runs the handshake until the server's Handshake PTO is due with three chunks of junk queued
/// in its socket, each of which spends the slice of its work budget, and polls it once, which
/// stops in the receive phase. Returns the scene and what the poll did.
fn stopped_with_pto_due() -> (Scene, Vec<Mark>) {
    let scene = Scene::new(Plan {
        budget: Some(WorkBudget::per_poll(SLICE)),
        ..Plan::default()
    });
    let (_, _, pto) = scene.handshake_to_pto();
    scene.advance_to(pto + LATE);
    scene.lab.net.set_costs(Costs {
        chunk: SLICE * 2,
        ..Costs::default()
    });
    scene.queue_for_server(vec![junk(64), junk(64), junk(1)]);
    counts(&scene.server);
    let first = scene.poll_server();
    assert!(
        first.contains(&Mark::Stop(Phase::Receive)),
        "the receive phase stops before its second chunk: {first:?}"
    );
    (scene, first)
}

#[test]
fn a_loss_step_left_by_a_receive_phase_that_stops_runs_in_the_next_intake() {
    let (scene, first) = stopped_with_pto_due();
    scene.lab.net.clear_events();
    let second = scene.poll_server();
    let events = scene.lab.net.events();
    assert!(
        second.contains(&Mark::Stop(Phase::Receive)),
        "the next receive phase stops too: {second:?}"
    );
    assert_eq!(
        counts(&scene.server).ptos,
        1,
        "the next intake ran the loss step: {first:?} {second:?}"
    );
    let attempts = attempts(&second, &events);
    assert_eq!(
        attempts
            .iter()
            .find(|&&(.., built)| built > 0)
            .map(|&(turn, phase, _)| (turn, phase)),
        Some((1, Phase::FirstTransmit)),
        "the probe leaves before the next receive phase: {attempts:?}"
    );
}

#[test]
fn a_timer_that_comes_due_after_a_receive_phase_stops_is_served_in_the_next_intake() {
    let (scene, first) = stopped_with_pto_due();
    // The idle timeout passes before the server next runs.
    scene.lab.advance(IDLE);
    let second = scene.poll_server();
    let session = Rc::clone(&scene.accepted.borrow()[0]);
    assert!(
        session.closed.get(),
        "the next intake served the idle timeout: {first:?} {second:?}"
    );
    assert_eq!(
        counts(&scene.server).ptos,
        0,
        "the connection closed before its loss step ran"
    );
}

#[test]
fn a_held_loss_step_waits_for_a_check_of_the_work_budget() {
    let scene = Scene::new(Plan {
        budget: Some(WorkBudget::per_poll(SLICE)),
        ..Plan::default()
    });
    let (_, _, pto) = scene.handshake_to_pto();
    scene.advance_to(pto + LATE);
    // The receive phase routes one chunk of junk, which spends the slice, and ends.
    scene.lab.net.set_costs(Costs {
        chunk: SLICE * 2,
        ..Costs::default()
    });
    scene.queue_for_server(vec![junk(1)]);
    counts(&scene.server);
    let first = scene.poll_server();
    assert_eq!(
        counts(&scene.server).ptos,
        0,
        "the poll stops before the held loss step: {first:?}"
    );
    assert!(first.contains(&Mark::Stop(Phase::Receive)), "{first:?}");
    let rest = scene.poll_server_while_woken();
    assert_eq!(
        counts(&scene.server).ptos,
        1,
        "the next intake ran the loss step: {rest:?}"
    );
}

#[test]
fn a_probe_timeout_that_moves_later_after_a_stop_waits_for_the_acknowledgment_already_queued() {
    let scene = Scene::new(Plan {
        server_len: Some(100),
        budget: Some(WorkBudget::per_poll(SLICE)),
        ..Plan::default()
    });
    let client = scene.connect(100);
    let server = scene.establish(&client);
    // The server's stream packet is lost, and its PTO comes due before the server next runs.
    scene.lab.net.hold(nth_socket(0));
    server.open_streams(1);
    scene.lab.settle_except(Some(scene.client_task));
    let sent = scene.lab.net.now();
    assert_eq!(
        scene.lab.net.take_held().len(),
        1,
        "the stream takes one datagram"
    );
    let stats = scene.server_stats();
    let pto = sent + stats.smoothed_rtt + (4 * stats.rtt_var).max(GRANULARITY) + MAX_ACK_DELAY;
    assert_eq!(
        scene.server_deadline(),
        Some(pto),
        "the server's next deadline is the PTO of its lost packet"
    );
    // The client's request waits in the server's socket then, and the server session answers it
    // with a stream of its own.
    scene.lab.net.hold(SERVER);
    client.open_streams(1);
    scene.lab.settle_except(Some(scene.server_task));
    let request = scene.lab.net.take_held();
    assert_eq!(request.len(), 1, "the request takes one datagram");
    server.answers.set(1);
    scene.advance_to(pto + LATE);
    // The receive phase routes the request, which spends the slice, so the poll stops before the
    // held loss step.
    scene.lab.net.set_costs(Costs {
        chunk: SLICE * 2,
        ..Costs::default()
    });
    scene.queue_for_server(request);
    counts(&scene.server);
    let first = scene.poll_server();
    assert!(first.contains(&Mark::Stop(Phase::Receive)), "{first:?}");
    assert_eq!(
        counts(&scene.server).ptos,
        0,
        "the poll stops before the held loss step: {first:?}"
    );
    // The next poll resumes with the application phase, which reads the request, and the answer
    // leaves before that poll's intake, which moves the PTO later.
    scene.lab.net.set_costs(Costs::default());
    scene.lab.net.hold(nth_socket(0));
    let second = scene.poll_server_while_woken();
    let answer = scene.lab.net.take_held();
    assert!(!answer.is_empty(), "the server answers: {second:?}");
    assert_eq!(
        counts(&scene.server).ptos,
        0,
        "the answer moved the PTO later before an intake served it: {second:?}"
    );
    let later = scene.server_deadline().expect("the answer is in flight");
    assert!(later > pto, "the answer moved the PTO later: {second:?}");
    // The client's acknowledgment of the answer waits in the server's socket when the server next
    // runs, past the later PTO.
    let ack = scene.client_answer(&answer);
    assert!(
        !ack.is_empty(),
        "the client acknowledges the answer at once for the gap"
    );
    scene.advance_to(later + LATE);
    scene.queue_for_server(ack);
    let third = scene.poll_server_while_woken();
    assert_eq!(
        counts(&scene.server).ptos,
        0,
        "the later PTO waited for the acknowledgment already queued: {first:?} {second:?} {third:?}"
    );
}

#[test]
fn a_loss_step_a_stop_leaves_to_the_next_intake_counts_as_held_left_late_and_acting() {
    let (scene, first) = stopped_with_pto_due();
    let second = scene.poll_server();
    let [one, two] = takes(&scene.server);
    assert_eq!(
        one.conn.ptos + two.conn.ptos,
        1,
        "the next intake ran the loss step: {first:?} {second:?}"
    );
    // Held, held then acting, held then idle, left late, late then acting.
    assert_eq!(
        sum(one.loss_steps, two.loss_steps),
        [1, 0, 0, 1, 1],
        "{first:?} {second:?}"
    );
    // The first serve finds the loss detection timer due, and the second runs the late step.
    assert_eq!(
        sum(one.deadline_serves, two.deadline_serves),
        [1, 0, 0, 0, 0, 1],
        "{first:?} {second:?}"
    );
}

#[test]
fn a_held_loss_step_that_an_acknowledgment_already_queued_disarms_counts_as_held_and_idle() {
    let scene = Scene::new(Plan::default());
    let (_, rest, pto) = scene.handshake_to_pto();
    let finished = scene.client_answer(&rest);
    scene.advance_to(pto + LATE);
    scene.queue_for_server(finished);
    takes(&scene.server);
    let marks = scene.poll_server();
    let [one, two] = takes(&scene.server);
    assert_eq!(
        one.conn.ptos + two.conn.ptos,
        0,
        "the acknowledgment disarmed the PTO before it fired: {marks:?}"
    );
    assert_eq!(
        sum(one.loss_steps, two.loss_steps),
        [1, 0, 1, 0, 0],
        "{marks:?}"
    );
    assert_eq!(
        sum(one.deadline_serves, two.deadline_serves),
        [1, 0, 0, 0, 0, 0],
        "{marks:?}"
    );
}

#[test]
fn a_stop_in_the_receive_phase_counts_under_the_refused_chunk_and_as_a_receive_cut_short() {
    let (scene, first) = stopped_with_pto_due();
    let budget = scene.budget.as_ref().expect("the server has a work budget");
    let stats = budget.stats();
    assert_eq!(stats.stops, 1, "{first:?}");
    let mut by_kind = [0; 11];
    by_kind[UnitKind::ReceiveChunk.index()] = 1;
    assert_eq!(
        stats.stops_by_kind, by_kind,
        "the stop refused the second chunk: {first:?}"
    );
    let [one, two] = takes(&scene.server);
    assert_eq!(
        one.receive_cut_short + two.receive_cut_short,
        1,
        "the stop left two chunks queued on the server socket: {first:?}"
    );
}

#[test]
fn a_held_loss_step_that_probes_counts_as_held_and_acting_and_its_probe_as_a_timer_attempt() {
    let scene = Scene::new(Plan::default());
    let (_, _, pto) = scene.handshake_to_pto();
    scene.advance_to(pto + LATE);
    scene.lab.poll_io();
    takes(&scene.server);
    let marks = scene.poll_server();
    let [one, two] = takes(&scene.server);
    assert_eq!(one.conn.ptos + two.conn.ptos, 1, "{marks:?}");
    assert_eq!(
        sum(one.loss_steps, two.loss_steps),
        [1, 1, 0, 0, 0],
        "{marks:?}"
    );
    assert_eq!(
        sum(one.deadline_serves, two.deadline_serves),
        [1, 0, 0, 0, 0, 0],
        "{marks:?}"
    );
    let attempts = sum(one.tx_attempts, two.tx_attempts);
    assert_eq!(
        (&attempts[..3], attempts[3], attempts[4] + attempts[5]),
        (&[0; 3][..], 0, 1),
        "no receive queued an attempt, and the step's probe went in one that it queued: \
         {attempts:?} {marks:?}"
    );
}
