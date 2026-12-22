/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the counts a driver keeps of its work per event: transmit attempts by what queued
//! them and what they built, deadline timers served by the kind of timer due, moves of the
//! deadline timer, datagrams per receive call, and the pull steps that find no stream waker fired,
//! with the pull step that takes a fired one. A server driver and a client driver in the lab, on
//! its test clock, where the server socket caches its readiness as a reactor does, so a test hands
//! the server what it queued there with a host poll.

use std::cell::Cell;
use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use mvfstr_io::Backend;
use mvfstr_proto::AckPolicy;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::TransportConfig;
use rustls::pki_types::ServerName;

use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::StatsBlock;
use crate::StatsDelta;
use crate::lab::Arrival;
use crate::lab::Bulk;
use crate::lab::Costs;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::LabReadiness;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::NetEvent;
use crate::lab::Probe;
use crate::lab::SERVER;
use crate::lab::lab_configs;
use crate::lab::nth_socket;
use crate::turn::Mark;
use crate::wake::STREAM_TAKE_LOCKS;

type Handle = EndpointHandle<LabApp, MemBackend>;

/// How long past a timer the driver next runs: one tick of the lab's wheel, which the host wake
/// of a deadline waits for.
const LATE: Duration = Duration::from_millis(1);

/// The longest a connection delays an acknowledgment by default.
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// Returns transport settings with room for the tests' streams, an initial window of 20 packets
/// and pacing on or off.
fn transport(pacing: bool) -> Arc<TransportConfig> {
    TransportConfig::builder()
        .initial_window(20)
        .initial_rtt(Duration::from_millis(1))
        .max_data(1 << 30)
        .max_stream_data_uni(1 << 26)
        .max_streams_uni(1 << 20)
        .pacing(pacing)
        .build()
        .expect("a transport config")
}

/// Returns [`transport`] settings, unpaced.
fn plain() -> Arc<TransportConfig> {
    transport(false)
}

/// Returns [`transport`] settings, paced.
fn paced() -> Arc<TransportConfig> {
    transport(true)
}

/// Returns [`plain`] settings that acknowledge every ack-eliciting packet at once.
fn acking_each() -> Arc<TransportConfig> {
    plain()
        .to_builder()
        .ack_policy(AckPolicy {
            before_init: 1,
            after_init: 1,
            ..AckPolicy::default()
        })
        .build()
        .expect("a transport config")
}

/// Returns [`plain`] settings without an idle timeout, so that a quiet connection arms no timer.
fn timerless() -> Arc<TransportConfig> {
    plain()
        .to_builder()
        .idle_timeout(None)
        .build()
        .expect("a transport config")
}

/// How a [`Scene`] is set up.
struct Plan {
    /// The transport settings of the server's connections.
    server: Arc<TransportConfig>,
    /// The bytes of each stream a server session opens.
    server_len: usize,
}

/// A server driver and a client driver on one lab worker.
struct Scene {
    server: Handle,
    server_task: usize,
    client: Handle,
    client_task: usize,
    client_config: Arc<ClientConfig>,
    /// The server sessions' probes, in accept order.
    accepted: Rc<RefCell<Vec<Rc<Probe>>>>,
    lab: Lab,
}

impl Scene {
    fn new(plan: Plan) -> Self {
        let lab = Lab::new();
        let (client_config, server_config, endpoint) = lab_configs();
        let accepted: Rc<RefCell<Vec<Rc<Probe>>>> = Rc::default();
        let (net, probes) = (lab.net.clone(), Rc::clone(&accepted));
        let Plan { server, server_len } = plan;
        let app = LabApp::new(&lab.net, move |_, options| {
            options.transport = Some(Arc::clone(&server));
            let (session, probe) = Bulk::new(&net, 0, Some(server_len));
            probes.borrow_mut().push(probe);
            session
        });
        let options = MemOptions {
            net: Some(lab.net.clone()),
            readiness: LabReadiness::Cached,
            ..MemOptions::default()
        };
        let socket = MemBackend::bind(SERVER, &options).expect("the lab binds");
        let server = EndpointDriver::builder(Arc::clone(&endpoint), app)
            .serve(socket, server_config)
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the server starts");
        let server_task = lab.last_spawned();
        let client = EndpointDriver::builder(endpoint, LabApp::client(&lab.net))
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
            lab,
        }
    }

    /// Opens a client connection with `transport` whose session sends `len` bytes on each stream
    /// it opens.
    fn connect(&self, transport: Arc<TransportConfig>, len: usize) -> Rc<Probe> {
        let (session, probe) = Bulk::new(&self.lab.net, 0, Some(len));
        self.client
            .connect(
                SERVER,
                ServerName::try_from("localhost").expect("a name"),
                Arc::clone(&self.client_config),
                ConnOptions {
                    transport: Some(transport),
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

    /// Queues `arrivals` on the server socket and reports it readable, as a host poll does,
    /// without polling the server.
    fn queue_for_server(&self, arrivals: Vec<Arrival>) {
        for arrival in arrivals {
            self.lab.net.inject(SERVER, arrival);
        }
        self.lab.poll_io();
    }

    /// Polls the server while it is woken; returns what the polls did.
    fn poll_server_while_woken(&self) -> Vec<Mark> {
        let before = self.server.tx_record().marks.len();
        while self.lab.poll(self.server_task) {}
        self.server.tx_record().marks[before..].to_vec()
    }

    /// Moves the clock to `at`, firing the timers due by then without polling any task.
    fn advance_to(&self, at: Instant) {
        self.lab
            .advance(at.saturating_duration_since(self.lab.net.now()));
    }

    /// Returns the deadline timer of the server's connection.
    fn server_deadline(&self) -> Option<Instant> {
        self.server.core().expect("the server runs").deadlines()[0]
    }
}

/// Takes what `handle`'s driver counted since the last take. The driver's own counts, unlike the
/// connections', reach the take at once.
fn take(handle: &Handle) -> StatsBlock {
    let mut delta = StatsDelta::default();
    handle.take_stats(&mut delta);
    delta.counters
}

/// Returns the datagrams that each transmit attempt of a connection on the socket at `addr`
/// built, in the order `events` logged them.
fn built(events: &[NetEvent], addr: SocketAddr) -> Vec<u16> {
    events
        .iter()
        .filter_map(|event| match event {
            NetEvent::Built(at, key, built) if *at == addr && key.index != u32::MAX => Some(*built),
            _ => None,
        })
        .collect()
}

/// Returns the index of the bucket of `rx_batch_datagrams` that a receive call of `datagrams`
/// datagrams counts in.
fn rx_bucket(datagrams: usize) -> usize {
    match datagrams {
        0 | 1 => 0,
        2..=3 => 1,
        4..=7 => 2,
        8..=15 => 3,
        16..=31 => 4,
        _ => 5,
    }
}

#[test]
fn a_batch_of_pure_acks_while_the_pacer_holds_data_counts_one_empty_attempt_a_receive_queued() {
    let scene = Scene::new(Plan {
        server: paced(),
        server_len: 50_000,
    });
    let client = scene.connect(acking_each(), 0);
    let server = scene.establish(&client);
    // The server's stream leaves at the pacer's rate: its first burst goes out, and the pacer
    // holds the rest. The clock does not move until the end of the test.
    scene.lab.net.hold(nth_socket(0));
    server.open_streams(1);
    scene.lab.settle_except(Some(scene.client_task));
    let burst = scene.lab.net.take_held();
    assert!(
        burst.len() >= 2,
        "the burst takes {} datagrams",
        burst.len()
    );
    // The client acknowledges each datagram of the burst alone, in a datagram of its own.
    scene.lab.net.hold(SERVER);
    for datagram in burst {
        scene.lab.net.inject(nth_socket(0), datagram);
        scene.lab.settle_except(Some(scene.server_task));
    }
    let acks = scene.lab.net.take_held();
    assert!(
        (2..=64).contains(&acks.len()),
        "the client sent {} acknowledgments",
        acks.len()
    );
    // The acknowledgments reach the server in one batch while its pacer still holds the stream.
    let batch = acks.len();
    scene.queue_for_server(acks);
    take(&scene.server);
    let calls = scene.server.stats().recv_batch_calls;
    scene.lab.net.clear_events();
    let marks = scene.poll_server_while_woken();
    let events = scene.lab.net.events();
    assert_eq!(
        built(&events, SERVER),
        [0],
        "one attempt, which the pacer leaves empty: {marks:?}"
    );
    assert_eq!(
        scene.server.stats().recv_batch_calls - calls,
        1,
        "one receive call takes the batch: {marks:?}"
    );
    let counted = take(&scene.server);
    assert_eq!(
        counted.tx_attempts,
        [1, 0, 0, 0, 0, 0, 0, 0, 0],
        "one attempt that a receive alone queued, which built nothing: {marks:?}"
    );
    let mut buckets = [0; 6];
    buckets[rx_bucket(batch)] = 1;
    assert_eq!(
        counted.rx_batch_datagrams, buckets,
        "a receive call of {batch} datagrams"
    );
}

#[test]
fn a_deadline_served_for_the_ack_timer_alone_counts_as_an_ack_timer_serve_and_a_timer_attempt() {
    let scene = Scene::new(Plan {
        server: plain(),
        server_len: 0,
    });
    let client = scene.connect(plain(), 100);
    scene.establish(&client);
    // The client's stream takes one datagram, which the server acknowledges after its ACK delay.
    scene.lab.net.hold(SERVER);
    client.open_streams(1);
    scene.lab.settle_except(Some(scene.server_task));
    let packet = scene.lab.net.take_held();
    assert_eq!(packet.len(), 1, "the client's stream takes one datagram");
    scene.lab.net.hold(nth_socket(0));
    scene.queue_for_server(packet);
    scene.poll_server_while_woken();
    assert!(
        scene.lab.net.take_held().is_empty(),
        "the server's acknowledgment waits for its ACK delay"
    );
    let now = scene.lab.net.now();
    let ack_at = scene.server_deadline().expect("the ACK timer is armed");
    assert!(
        ack_at > now && ack_at + LATE < now + MAX_ACK_DELAY,
        "the deadline is the ACK timer: {:?} from now",
        ack_at - now
    );
    take(&scene.server);
    scene.lab.net.clear_events();
    scene.advance_to(ack_at + LATE);
    let marks = scene.poll_server_while_woken();
    let events = scene.lab.net.events();
    assert_eq!(
        built(&events, SERVER),
        [1],
        "one attempt sends the acknowledgment: {marks:?}"
    );
    let counted = take(&scene.server);
    assert_eq!(
        counted.deadline_serves,
        [0, 1, 0, 0, 0, 0],
        "one serve with only the ACK timer due: {marks:?}"
    );
    assert_eq!(
        counted.tx_attempts,
        [0, 0, 0, 0, 1, 0, 0, 0, 0],
        "one attempt that the timer queued, which built one datagram: {marks:?}"
    );
}

#[test]
fn a_late_serve_counts_under_the_earliest_timer_due_though_a_later_one_is_due_too() {
    let scene = Scene::new(Plan {
        server: plain(),
        server_len: 100,
    });
    let client = scene.connect(plain(), 100);
    let server = scene.establish(&client);
    scene.lab.net.hold(SERVER);
    client.open_streams(1);
    scene.lab.settle_except(Some(scene.server_task));
    let packet = scene.lab.net.take_held();
    assert_eq!(packet.len(), 1, "the client's stream takes one datagram");
    // The server's stream arms its probe timeout, as no acknowledgment comes back; then the
    // client's stream arms its ACK timer, which comes first. The clock does not move until both
    // have passed.
    scene.lab.net.hold(nth_socket(0));
    server.open_streams(1);
    scene.lab.settle_except(Some(scene.client_task));
    assert_eq!(
        scene.lab.net.take_held().len(),
        1,
        "the server's stream takes one datagram"
    );
    scene.queue_for_server(packet);
    scene.poll_server_while_woken();
    let now = scene.lab.net.now();
    let ack_at = scene.server_deadline().expect("the ACK timer is armed");
    assert!(
        ack_at > now && ack_at + LATE < now + MAX_ACK_DELAY,
        "the deadline is the ACK timer, ahead of the probe timeout, which waits at least the peer's \
         ACK delay: {:?} from now",
        ack_at - now
    );
    take(&scene.server);
    scene.advance_to(now + 4 * MAX_ACK_DELAY);
    let marks = scene.poll_server_while_woken();
    let counted = take(&scene.server);
    assert_eq!(
        counted.loss_steps[0], 1,
        "the serve found the probe timeout due too and held its loss step: {marks:?}"
    );
    assert_eq!(
        counted.deadline_serves,
        [0, 1, 0, 0, 0, 0],
        "one serve, under the ACK timer: {marks:?}"
    );
}

#[test]
fn a_deadline_timer_left_before_the_connections_deadlines_counts_as_a_stale_serve() {
    let scene = Scene::new(Plan {
        server: plain(),
        server_len: 0,
    });
    let client = scene.connect(plain(), 0);
    scene.establish(&client);
    let deadline = scene.server_deadline();
    let stale = scene.lab.net.now() + LATE;
    assert!(
        deadline.is_none_or(|at| at > stale + LATE),
        "no timer of the connection comes due in the test"
    );
    // The timer stays where an earlier deadline had armed it, past which the connection's
    // deadlines have moved.
    scene
        .server
        .core()
        .expect("the server runs")
        .arm_deadline_at(0, stale);
    take(&scene.server);
    scene.lab.net.clear_events();
    scene.advance_to(stale + LATE);
    let marks = scene.poll_server_while_woken();
    let events = scene.lab.net.events();
    assert_eq!(
        scene.server_deadline(),
        deadline,
        "the serve moved the timer back to the connection's deadline: {marks:?}"
    );
    assert!(
        built(&events, SERVER).is_empty(),
        "nothing due queues an attempt: {marks:?}"
    );
    let counted = take(&scene.server);
    assert_eq!(
        counted.deadline_serves,
        [0, 0, 0, 0, 1, 0],
        "one serve with nothing due: {marks:?}"
    );
    assert_eq!(counted.tx_attempts, [0; 9], "{marks:?}");
}

#[test]
fn each_resync_counts_how_it_moved_the_deadline_timer() {
    let scene = Scene::new(Plan {
        server: timerless(),
        server_len: 0,
    });
    let client = scene.connect(timerless(), 0);
    let server = scene.establish(&client);
    assert_eq!(
        scene.server_deadline(),
        None,
        "the quiet connection arms no timer"
    );
    let core = scene.server.core().expect("the server runs");
    let now = scene.lab.net.now();
    let at = |ms| Some(now + Duration::from_millis(ms));
    take(&scene.server);
    let rearms = scene.server.stats().deadline_rearms;
    // The session's deadline alone sets the timer, and the driver is not polled between steps.
    // The moves are counted earlier, later, cleared, armed and unchanged.
    let steps = [
        (at(10), [0, 0, 0, 1, 0], "armed"),
        (at(5), [1, 0, 0, 0, 0], "moved earlier"),
        (at(20), [0, 1, 0, 0, 0], "moved later"),
        (None, [0, 0, 1, 0, 0], "cleared"),
        (None, [0, 0, 0, 0, 1], "left unchanged"),
    ];
    let mut counted = Vec::new();
    for (deadline, _, what) in steps {
        server.deadline.set(deadline);
        core.resync_at(0);
        assert_eq!(scene.server_deadline(), deadline, "{what}");
        counted.push((what, take(&scene.server).deadline_moves));
    }
    assert_eq!(
        scene.server.stats().deadline_rearms - rearms,
        4,
        "every resync but the unchanged one moved the timer"
    );
    assert_eq!(
        counted,
        steps.map(|(_, moves, what)| (what, moves)),
        "the moves each resync counted"
    );
}

#[test]
fn a_deadline_served_for_the_sessions_deadline_alone_counts_as_a_session_serve() {
    let scene = Scene::new(Plan {
        server: timerless(),
        server_len: 0,
    });
    let client = scene.connect(timerless(), 0);
    let server = scene.establish(&client);
    assert_eq!(
        scene.server_deadline(),
        None,
        "the quiet connection arms no timer"
    );
    let at = scene.lab.net.now() + Duration::from_millis(10);
    server.deadline.set(Some(at));
    let core = scene.server.core().expect("the server runs");
    core.resync_at(0);
    assert_eq!(scene.server_deadline(), Some(at), "the session's deadline");
    core.wake();
    take(&scene.server);
    let visits = server.visits.get();
    scene.advance_to(at + LATE);
    let marks = scene.poll_server_while_woken();
    assert_eq!(
        server.visits.get() - visits,
        1,
        "the serve polls the session: {marks:?}"
    );
    let counted = take(&scene.server);
    assert_eq!(
        counted.deadline_serves,
        [0, 0, 0, 1, 0, 0],
        "one serve with only the session's deadline due: {marks:?}"
    );
    assert_eq!(
        counted.tx_attempts[..6],
        [0; 6],
        "the session's deadline is not a timer of the connection: {marks:?}"
    );
}

#[test]
fn a_deadline_served_for_the_idle_timeout_counts_as_another_transport_timer() {
    let scene = Scene::new(Plan {
        server: plain(),
        server_len: 0,
    });
    let client = scene.connect(plain(), 0);
    let server = scene.establish(&client);
    let now = scene.lab.net.now();
    let idle_at = scene.server_deadline().expect("the idle timer is armed");
    assert!(
        idle_at > now + Duration::from_secs(1),
        "the deadline is the idle timeout: {:?} from now",
        idle_at - now
    );
    take(&scene.server);
    scene.advance_to(idle_at + LATE);
    let marks = scene.poll_server_while_woken();
    assert!(
        server.closed.get(),
        "the idle timeout closed the connection: {marks:?}"
    );
    assert_eq!(
        take(&scene.server).deadline_serves,
        [0, 0, 1, 0, 0, 0],
        "one serve with the idle timer due: {marks:?}"
    );
}

#[test]
fn a_duplicate_datagram_counts_an_empty_visit_that_a_receive_alone_queued() {
    let scene = Scene::new(Plan {
        server: plain(),
        server_len: 0,
    });
    let client = scene.connect(plain(), 100);
    let server = scene.establish(&client);
    scene.lab.net.hold(SERVER);
    client.open_streams(1);
    scene.lab.settle_except(Some(scene.server_task));
    let packet = scene.lab.net.take_held();
    assert_eq!(packet.len(), 1, "the client's stream takes one datagram");
    scene.queue_for_server(packet.clone());
    scene.poll_server_while_woken();
    assert_eq!(server.finished.get(), 1, "the server read the stream");
    // The same datagram again hands the session nothing.
    take(&scene.server);
    let empty = scene.server.stats().empty_app_visits;
    scene.queue_for_server(packet);
    let marks = scene.poll_server_while_woken();
    assert_eq!(
        scene.server.stats().empty_app_visits - empty,
        1,
        "{marks:?}"
    );
    let counted = take(&scene.server);
    assert_eq!(
        (counted.empty_receive_visits, counted.empty_stream_takes),
        (1, 1),
        "the visit that the receive queued, which found no producer woken: {marks:?}"
    );
}

#[test]
fn pull_steps_with_no_stream_waker_fired_count_as_empty_takes_and_take_no_lock() {
    const STEPS: u64 = 100;
    let scene = Scene::new(Plan {
        server: plain(),
        server_len: 0,
    });
    let client = scene.connect(plain(), 0);
    let server = scene.establish(&client);
    let handle = server
        .handle
        .borrow()
        .clone()
        .expect("the server session is connected");
    take(&scene.server);
    let visits = server.visits.get();
    STREAM_TAKE_LOCKS.with(|locks| locks.set(0));
    // Each wake of the session queues one visit, whose pull step finds no stream waker fired.
    for _ in 0..STEPS {
        handle.wake().expect("the connection is open");
        scene.poll_server_while_woken();
    }
    assert_eq!(server.visits.get() - visits, STEPS, "one visit per wake");
    assert_eq!(
        take(&scene.server).empty_stream_takes,
        STEPS,
        "every pull step counts as an empty take"
    );
    assert_eq!(
        STREAM_TAKE_LOCKS.with(Cell::get),
        0,
        "pull steps took the lock on the list of fired stream wakers with none fired"
    );
}

#[test]
fn a_stream_waker_that_a_callback_fires_is_taken_by_the_pull_step_of_its_visit() {
    let scene = Scene::new(Plan {
        server: plain(),
        server_len: 1000,
    });
    let client = scene.connect(plain(), 0);
    let server = scene.establish(&client);
    assert_eq!(server.visits_before_first_send.get(), None);
    let visits = server.visits.get();
    // The next visit's `poll_session` opens a stream and fires its waker on the driver's thread,
    // before that visit's pull step. It also wakes the session again, so the visit after it polls
    // the session before its pull step too.
    server.poke(2);
    server.open_streams(1);
    scene.poll_server_while_woken();
    assert_eq!(
        server.visits.get() - visits,
        2,
        "two visits poll the session"
    );
    assert_eq!(
        server
            .visits_before_first_send
            .get()
            .map(|before| before - visits),
        Some(1),
        "the stream's producer is first polled in the visit whose callback fired its waker"
    );
}

/// Returns the counts of [`StatsBlock::tx_attempts`] for attempts that `cause` queued and that
/// built the datagrams in `built`, one attempt each.
fn attempts_of(cause: usize, built: &[u16]) -> [u64; 9] {
    let mut counts = [0; 9];
    for &datagrams in built {
        counts[cause * 3 + usize::from(datagrams.min(2))] += 1;
    }
    counts
}

/// Returns a scene whose server connection has sent the first burst of a stream, which the lab
/// holds on its way to the client, while its pacer holds the rest; the clock has not moved since
/// the burst.
fn paced_burst() -> (Scene, Vec<Arrival>) {
    let scene = Scene::new(Plan {
        server: paced(),
        server_len: 50_000,
    });
    let client = scene.connect(acking_each(), 0);
    let server = scene.establish(&client);
    scene.lab.net.hold(nth_socket(0));
    server.open_streams(1);
    scene.lab.settle_except(Some(scene.client_task));
    let burst = scene.lab.net.take_held();
    assert!(
        burst.len() >= 2,
        "the burst takes {} datagrams",
        burst.len()
    );
    (scene, burst)
}

#[test]
fn a_pacing_wake_served_in_the_intake_counts_its_attempts_as_a_timer_s() {
    let (scene, _) = paced_burst();
    take(&scene.server);
    scene.lab.net.clear_events();
    // The pacing wake comes due, and nothing else of the connection does.
    scene.advance_to(scene.lab.net.now() + 2 * LATE);
    let marks = scene.poll_server_while_woken();
    let events = scene.lab.net.events();
    let built = built(&events, SERVER);
    assert!(
        built.iter().any(|&datagrams| datagrams >= 2),
        "an attempt builds a burst: {built:?} {marks:?}"
    );
    let counted = take(&scene.server);
    assert_eq!(counted.deadline_serves, [0; 6], "{marks:?}");
    assert_eq!(
        counted.tx_attempts,
        attempts_of(1, &built),
        "every attempt the wake queued, by the datagrams it built ({built:?}): {marks:?}"
    );
}

#[test]
fn a_receive_s_attempt_that_a_pacing_wake_takes_in_the_transmit_phase_counts_as_a_timer_s() {
    let (scene, burst) = paced_burst();
    scene.lab.net.hold(SERVER);
    for datagram in burst {
        scene.lab.net.inject(nth_socket(0), datagram);
        scene.lab.settle_except(Some(scene.server_task));
    }
    let acks = scene.lab.net.take_held();
    // The receive phase takes long enough for the pacing wake to come due before the transmit
    // phase after it, which takes the wake for the connection the receive queued.
    scene.queue_for_server(acks);
    take(&scene.server);
    let wakes = scene.server.stats().phase_pacing_wakes;
    scene.lab.net.set_costs(Costs {
        chunk: 2 * LATE,
        ..Costs::default()
    });
    scene.lab.net.clear_events();
    let marks = scene.poll_server_while_woken();
    scene.lab.net.set_costs(Costs::default());
    let events = scene.lab.net.events();
    let built = built(&events, SERVER);
    assert!(
        scene.server.stats().phase_pacing_wakes > wakes,
        "a transmit phase took the wake: {marks:?}"
    );
    assert!(!built.is_empty(), "{marks:?}");
    assert_eq!(
        take(&scene.server).tx_attempts,
        attempts_of(1, &built),
        "every attempt counts as a timer's, none as a receive's alone ({built:?}): {marks:?}"
    );
}
