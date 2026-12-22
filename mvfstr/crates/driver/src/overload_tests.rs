/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! An overload scene in the lab: a server driver under a host's work budget, refilled at each
//! iteration of the host's loop, serves responses on many paced connections over a long round
//! trip with downlink loss, to clients that acknowledge every tenth packet or at their ACK timer,
//! while each unit of the server's work charges its cost on the test clock. The scene runs below
//! and above its capacity, the lowest load at which, without the budget, enough of the server's
//! polls cost more than the budget's slice, and the tests pin the driver's counts of its work per
//! event over one simulated second of each load, once every connection has been issued a
//! response.
//! They are characterization tests: the expected counts are what the driver does today. Three
//! ignored loops at the end measure, under an instruction counter, a received acknowledgment
//! batch while the pacer holds data, a sent packet of many paced connections, and a packet of
//! many starved incremental streams.

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::fmt::Write;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_io::Backend;
use mvfstr_proto::AckPolicy;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::Dir;
use mvfstr_proto::SendOrder;
use mvfstr_proto::StreamId;
use mvfstr_proto::StreamReady;
use mvfstr_proto::TransportConfig;
use rustls::pki_types::ServerName;

use crate::BudgetStats;
use crate::Conn;
use crate::ConnHandle;
use crate::ConnInfo;
use crate::ConnectionSnapshot;
use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::EndpointStats;
use crate::QuicApplication;
use crate::QuicSession;
use crate::Refusal;
use crate::SendSink;
use crate::StatsBlock;
use crate::StatsDelta;
use crate::UnitKind;
use crate::WorkBudget;
use crate::lab::Arrival;
use crate::lab::Bulk;
use crate::lab::Costs;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::LabReadiness;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::Net;
use crate::lab::Probe;
use crate::lab::SERVER;
use crate::lab::lab_configs;
use crate::lab::nth_socket;
use crate::test_support::ORDER;
use crate::turn::Mark;

/// The scene's connections.
const CONNECTIONS: usize = 64;

/// The two sizes of the scene's responses, in bytes; each connection alternates them.
const RESPONSES: [usize; 2] = [89_000, 140_000];

/// The one-way delay of the scene's network, for a round trip of 50 ms.
const ONE_WAY: Duration = Duration::from_millis(25);

/// The network loses one datagram the server sends in this many on each connection's path, 2%.
const LOSS_EVERY: u64 = 50;

/// How often a burst of stray datagrams leaves for the server socket, which drops them.
const STRAYS_EVERY: Duration = Duration::from_millis(20);

/// The chunks of 64 stray datagrams in each burst. A receive phase checks the work budget before
/// each chunk, as in the stop setup of the loss tests, and a burst's chunks cost most of the
/// budget's slice, so a receive phase that a busy turn reaches late stops before its last.
const STRAY_CHUNKS: usize = 20;

/// Where stray datagrams come from.
const STRAYS_FROM: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));

/// How often the scene samples the server's connections for their probe timeouts.
const SAMPLE: Duration = Duration::from_millis(1);

/// The slice of the server's work budget, which the host refills at each iteration of its loop.
const SLICE: Duration = Duration::from_micros(2_500);

/// What each kind of the server's work costs on the test clock; the clients' work is free.
const COSTS: Costs = Costs {
    attempt: Duration::from_micros(100),
    chunk: Duration::from_micros(100),
    visit: Duration::ZERO,
    read: Duration::ZERO,
    flush: Duration::from_micros(100),
    recv: Duration::from_micros(25),
};

/// What each `poll_session` call of a server session costs.
const VISIT: Duration = Duration::from_micros(25);

/// The span the scene counts over.
const SECOND: Duration = Duration::from_secs(1);

/// The scene's capacity, in responses per second: the lowest load, in steps of 10, at which at
/// least 5% of the server's polls in the second counted cost more than the budget's slice, run
/// without the budget. `scene_capacity` finds it again if the scene changes.
const CAPACITY: u64 = 50;

/// The scene's loads, in tenths of its capacity.
const BELOW: u64 = 7;
const ABOVE: u64 = 15;

/// Returns the transport settings of the server's connections: paced, with room for every
/// response, and an initial RTT of the scene's round trip.
fn server_transport() -> Arc<TransportConfig> {
    TransportConfig::builder()
        .pacing(true)
        .initial_rtt(ONE_WAY * 2)
        .max_data(1 << 30)
        .max_stream_data_uni(1 << 26)
        .max_streams_uni(1 << 20)
        .build()
        .expect("a transport config")
}

/// Returns the transport settings of the clients' connections: an acknowledgment every 10
/// ack-eliciting packets or at the ACK timer, a millisecond under the max_ack_delay of 25 ms they
/// advertise, and room for every response.
fn client_transport() -> Arc<TransportConfig> {
    TransportConfig::builder()
        .ack_policy(AckPolicy {
            rtt_timer: false,
            ..AckPolicy::default()
        })
        .initial_rtt(ONE_WAY * 2)
        .max_data(1 << 30)
        .max_stream_data_uni(1 << 26)
        .max_streams_uni(1 << 20)
        .build()
        .expect("a transport config")
}

/// Zeros to send.
static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];

/// Returns a chunk of stray datagrams in one arrival: 64 short-header packets of 21 bytes for a
/// connection ID that no connection has.
fn stray_chunk() -> Arrival {
    let mut datagram = vec![0x40, 0xee];
    datagram.resize(21, 0xee);
    Arrival {
        src: STRAYS_FROM,
        stride: 21,
        data: datagram.repeat(64),
    }
}

/// What a [`Responder`] shares with its test.
#[derive(Default)]
struct Served {
    handle: RefCell<Option<ConnHandle>>,
    /// The lengths of the responses that the next `poll_session` opens, in order.
    queued: RefCell<VecDeque<usize>>,
    closed: Cell<bool>,
}

impl Served {
    /// Queues a response of `len` bytes and wakes the session to open it.
    fn respond(&self, len: usize) {
        self.queued.borrow_mut().push_back(len);
        self.handle
            .borrow()
            .as_ref()
            .expect("the connection is up")
            .wake()
            .expect("the connection is open");
    }
}

/// A server session that opens a unidirectional stream for each response its test queues and
/// sends the response's bytes and the FIN on it. Each `poll_session` charges [`VISIT`].
struct Responder {
    net: Net,
    served: Rc<Served>,
    left: HashMap<StreamId, usize>,
}

impl QuicSession for Responder {
    fn on_event(&mut self, conn: &mut Conn<'_>, event: ConnEvent) {
        match event {
            ConnEvent::Connected => *self.served.handle.borrow_mut() = Some(conn.handle()),
            ConnEvent::Closed { .. } => self.served.closed.set(true),
            _ => {}
        }
    }

    fn on_stream(&mut self, _: &mut Conn<'_>, _: StreamId, _: StreamReady) {}

    fn poll_send(
        &mut self,
        _: &mut Context<'_>,
        id: StreamId,
        sink: &mut SendSink<'_>,
    ) -> Poll<()> {
        let Some(left) = self.left.get_mut(&id) else {
            return Poll::Pending;
        };
        let push = (*left).min(sink.allowance()).min(ZEROS.len());
        if push > 0 {
            sink.push(Bytes::from_static(&ZEROS[..push]))
                .expect("within the allowance");
            *left -= push;
        }
        if *left == 0 {
            sink.finish().expect("the stream is open");
            self.left.remove(&id);
        }
        Poll::Ready(())
    }

    fn poll_session(&mut self, _: &mut Context<'_>, conn: &mut Conn<'_>) -> Poll<()> {
        self.net.charge(VISIT);
        let queued: Vec<usize> = self.served.queued.borrow_mut().drain(..).collect();
        for len in queued {
            let id = conn.open_stream(Dir::Uni, ORDER).expect("a stream opens");
            self.left.insert(id, len);
            conn.stream_waker(id).wake();
        }
        Poll::Pending
    }
}

/// The scene's server application: a [`Responder`] for each connection, found by the client's
/// address.
struct Responders {
    net: Net,
    served: Rc<RefCell<HashMap<SocketAddr, Rc<Served>>>>,
}

impl QuicApplication for Responders {
    type Session = Responder;

    fn accept(&mut self, info: &ConnInfo, options: &mut ConnOptions) -> Result<Responder, Refusal> {
        options.transport = Some(server_transport());
        let served = Rc::new(Served::default());
        self.served
            .borrow_mut()
            .insert(info.remote, Rc::clone(&served));
        Ok(Responder {
            net: self.net.clone(),
            served,
            left: HashMap::new(),
        })
    }
}

/// The datagrams the server sent on each client's path once the loss began, each with when it
/// was sent and whether the network lost it, and when the server socket got each datagram of
/// each client.
#[derive(Default)]
struct LossLog {
    paths: BTreeMap<SocketAddr, Vec<(Instant, bool)>>,
    heard: BTreeMap<SocketAddr, Vec<Instant>>,
}

impl LossLog {
    /// Notes a datagram the server sent to `dst` at `at`, and returns whether the network loses
    /// it: one in [`LOSS_EVERY`] on each path, from a place in the cycle that the path's port
    /// sets, so the paths lose their datagrams at different times.
    fn send(&mut self, dst: SocketAddr, at: Instant) -> bool {
        let sent = self.paths.entry(dst).or_default();
        let n = sent.len() as u64;
        let lost = (n + u64::from(dst.port()) * 7) % LOSS_EVERY == LOSS_EVERY - 1;
        sent.push((at, lost));
        lost
    }

    /// Returns the datagrams the network lost on the path to `dst`.
    fn lost(&self, dst: SocketAddr) -> u64 {
        self.paths.get(&dst).map_or(0, |sent| {
            sent.iter().filter(|&&(_, lost)| lost).count() as u64
        })
    }

    /// Returns what `timeout`, which the server fired on the path to `dst`, probed for: the last
    /// datagram the server sent on the path by the sample before the timeout, which must have
    /// left at least a round trip before the sample after. Returns `None` if there is no such
    /// datagram, or if the connection had nothing in flight at the sample before, when the
    /// acknowledgments it had read covered all it sent: a send after that sample arms no timeout
    /// that fires before the next.
    fn cause(&self, dst: SocketAddr, timeout: Timeout) -> Option<PtoCause> {
        if timeout.in_flight == 0 {
            return None;
        }
        let &(last, lost) = self
            .paths
            .get(&dst)?
            .iter()
            .rfind(|&&(at, _)| at <= timeout.after)?;
        if timeout.by.saturating_duration_since(last) < ONE_WAY * 2 {
            return None;
        }
        Some(if lost {
            PtoCause::Tail
        } else {
            PtoCause::Unacknowledged
        })
    }
}

/// A probe timeout that a server connection fired, as the samples around it saw it.
#[derive(Clone, Copy, Debug)]
struct Timeout {
    /// The last sample before the timeout fired.
    after: Instant,
    /// The first sample after it.
    by: Instant,
    /// The bytes the connection had in flight at `after`.
    in_flight: u64,
}

/// What a probe timeout of the server probed for, as the network saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PtoCause {
    /// The last datagram the server sent on the path, which the network lost.
    Tail,
    /// The last datagram the server sent on the path, which the network delivered, but whose
    /// ACK the server had not read by the timeout: the client sent it at its ACK timer, a
    /// millisecond under the max_ack_delay that the timeout allows for, and either the server
    /// read its socket late or a long poll of the server held the client back on the lab's one
    /// worker.
    Unacknowledged,
}

/// The counts the scene pins, over the second it counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    /// Transmit attempts by what queued them and what they built, as
    /// [`StatsBlock::tx_attempts`] orders them.
    attempts: [u64; 9],
    /// Application visits, and the clients' datagrams that reached the server socket, whose ratio
    /// is the visits per received datagram; the stray datagrams are not among them.
    visits: [u64; 2],
    /// Empty application visits: all of them, those a receive alone queued, and visits that found
    /// no stream producer woken.
    empty_visits: [u64; 3],
    /// Deadline serves by the kind of timer due, as [`StatsBlock::deadline_serves`] orders them.
    serves: [u64; 6],
    /// Deadline timer moves by direction, as [`StatsBlock::deadline_moves`] orders them.
    moves: [u64; 5],
    /// Loss steps, as [`StatsBlock::loss_steps`] orders them: held, held and acting, held and
    /// idle, left late, and late and acting.
    loss_steps: [u64; 5],
    /// ACK-only datagrams the clients sent, by what made the ACK due: at once, the threshold of
    /// ack-eliciting packets, the ACK timer, and anything else.
    client_ack_only: [u64; 4],
    /// The same for the server.
    server_ack_only: [u64; 4],
    /// Receive phases that a stop ended while datagrams were still queued for them.
    receive_cut_short: u64,
    /// The polls that the work budget stopped, by the kind of the unit it refused first, as
    /// [`BudgetStats::stops_by_kind`] orders them.
    stops: [u64; 11],
    /// The server's probe timeouts by what they probed for, as [`PtoCause`] orders them.
    ptos: [u64; 2],
}

impl Counts {
    /// Returns each count's name and values, in order.
    fn rows(&self) -> [(&'static str, &[u64]); 11] {
        [
            ("attempts", &self.attempts),
            ("visits, from clients", &self.visits),
            ("empty visits", &self.empty_visits),
            ("deadline serves", &self.serves),
            ("deadline moves", &self.moves),
            ("loss steps", &self.loss_steps),
            ("client ACK-only", &self.client_ack_only),
            ("server ACK-only", &self.server_ack_only),
            (
                "receive cut short",
                std::slice::from_ref(&self.receive_cut_short),
            ),
            ("budget stops", &self.stops),
            ("PTOs by cause", &self.ptos),
        ]
    }
}

/// What else the scene saw over the second it counts, printed beside the counts it pins.
#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    /// The server's polls, and those that cost more than the slice.
    polls: u64,
    over_slice: u64,
    turns: u64,
    slices: u64,
    stops: u64,
    sent_datagrams: u64,
    sent_packets: u64,
    timer_sets: u64,
    deadline_rearms: u64,
    ptos: u64,
    lost: u64,
    responses: u64,
}

/// What a run of the scene counted.
struct Run {
    counts: Counts,
    seen: Seen,
}

impl Run {
    /// Returns the table of every count of the run, for a later change to read its deltas from.
    fn table(&self) -> String {
        let mut table = String::new();
        for (name, values) in self.counts.rows() {
            writeln!(table, "  {name:<18} {values:?}").expect("a string takes the line");
        }
        let Seen {
            polls,
            over_slice,
            turns,
            slices,
            stops,
            sent_datagrams,
            sent_packets,
            timer_sets,
            deadline_rearms,
            ptos,
            lost,
            responses,
        } = self.seen;
        writeln!(
            table,
            "  polls {polls}, over the slice {over_slice}, turns {turns}, slices {slices}, stops \
             {stops}, sent datagrams {sent_datagrams}, sent packets {sent_packets}, timer sets \
             {timer_sets}, deadline rearms {deadline_rearms}, PTOs {ptos}, lost {lost}, responses \
             issued {responses}"
        )
        .expect("a string takes the line");
        table
    }
}

/// The server driver's cumulative counters at one instant of the scene.
struct Snapshot {
    at: Instant,
    stats: EndpointStats,
    budget: BudgetStats,
    marks: usize,
    timer_sets: u64,
}

/// The overload scene: a server driver whose socket caches its readiness as a reactor does, and a
/// client driver whose connections each have their own socket, on one lab worker.
struct Scene {
    lab: Lab,
    server: EndpointHandle<Responders, MemBackend>,
    client: EndpointHandle<LabApp, MemBackend>,
    budget: Option<WorkBudget>,
    /// Each connection's client probe and server session, in connect order.
    conns: Vec<(Rc<Probe>, Rc<Served>)>,
    log: Rc<RefCell<LossLog>>,
    /// The bytes and responses issued on each connection, in connect order.
    issued: Vec<(u64, usize)>,
    /// Each connection's place in connect order, by its client's address.
    index: HashMap<SocketAddr, usize>,
    /// Each connection's probe timeouts.
    ptos: Vec<Vec<Timeout>>,
    /// Each connection's probe timeouts and bytes in flight at the last sample, and when that
    /// was.
    sampled: (Vec<(u64, u64)>, Instant),
    /// When the next burst of stray datagrams leaves for the server socket, once the run began.
    strays_at: Option<Instant>,
}

impl Scene {
    /// Starts the drivers, with the server under a work budget if `budgeted`, and runs until
    /// every connection is established and the lab is quiet.
    fn new(budgeted: bool) -> Self {
        let lab = Lab::new();
        lab.net.set_delay(ONE_WAY);
        let (client_config, server_config, endpoint) = lab_configs();
        let served: Rc<RefCell<HashMap<SocketAddr, Rc<Served>>>> = Rc::default();
        let app = Responders {
            net: lab.net.clone(),
            served: Rc::clone(&served),
        };
        let options = MemOptions {
            net: Some(lab.net.clone()),
            readiness: LabReadiness::Cached,
            ..MemOptions::default()
        };
        let socket = MemBackend::bind(SERVER, &options).expect("the lab binds");
        let budget = budgeted.then(|| WorkBudget::new(SLICE));
        let mut server = EndpointDriver::builder(Arc::clone(&endpoint), app);
        if let Some(budget) = &budget {
            lab.refill_each_iteration(budget);
            server = server.work_budget(budget.clone());
        }
        let server = server
            .serve(socket, server_config)
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the server starts");
        lab.time_polls(lab.last_spawned());
        let client = EndpointDriver::builder(endpoint, LabApp::client(&lab.net))
            .backend_options(MemOptions {
                net: Some(lab.net.clone()),
                free: true,
                ..MemOptions::default()
            })
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        let probes: Vec<Rc<Probe>> = (0..CONNECTIONS)
            .map(|_| {
                let (session, probe) = Bulk::new(&lab.net, 0, Some(0));
                client
                    .connect(
                        SERVER,
                        ServerName::try_from("localhost").expect("a name"),
                        Arc::clone(&client_config),
                        ConnOptions {
                            transport: Some(client_transport()),
                        },
                        session,
                    )
                    .expect("the client connects");
                probe
            })
            .collect();
        lab.run_until(|| {
            let served = served.borrow();
            served.len() == CONNECTIONS
                && served
                    .values()
                    .all(|served| served.handle.borrow().is_some())
                && probes.iter().all(|probe| probe.connected.get())
        });
        lab.run_quiet(Duration::from_secs(1));
        let conns = probes
            .into_iter()
            .enumerate()
            .map(|(n, probe)| {
                let addr = nth_socket(u16::try_from(n).expect("a port"));
                let served = Rc::clone(&served.borrow()[&addr]);
                (probe, served)
            })
            .collect();
        let index = (0..CONNECTIONS)
            .map(|n| (nth_socket(u16::try_from(n).expect("a port")), n))
            .collect();
        let at = lab.net.now();
        let mut scene = Self {
            lab,
            server,
            client,
            budget,
            conns,
            log: Rc::default(),
            issued: vec![(0, 0); CONNECTIONS],
            index,
            ptos: vec![Vec::new(); CONNECTIONS],
            sampled: (vec![(0, 0); CONNECTIONS], at),
            strays_at: None,
        };
        // The probe timeouts of the handshakes, if any, are not the scene's.
        scene.sample();
        scene.ptos.iter_mut().for_each(Vec::clear);
        scene
    }

    /// Notes the probe timeouts that each connection fired since the last sample, and each
    /// connection's bytes in flight.
    fn sample(&mut self) {
        let now = self.lab.net.now();
        let mut snapshots: Vec<ConnectionSnapshot> = Vec::new();
        self.server.connection_stats(&mut snapshots);
        let (last, before) = &mut self.sampled;
        for snapshot in &snapshots {
            let n = self.index[&snapshot.remote];
            let (total, in_flight) = &mut last[n];
            for _ in *total..snapshot.stats.total_ptos {
                self.ptos[n].push(Timeout {
                    after: *before,
                    by: now,
                    in_flight: *in_flight,
                });
            }
            *total = (*total).max(snapshot.stats.total_ptos);
            *in_flight = snapshot.stats.bytes_in_flight;
        }
        *before = now;
    }

    /// Runs to `at`, sampling the connections' probe timeouts every [`SAMPLE`] and, once the run
    /// began, sending a burst of stray datagrams to the server socket every [`STRAYS_EVERY`].
    fn step_to(&mut self, at: Instant) {
        while self.lab.net.now() < at {
            let mut next = (self.lab.net.now() + SAMPLE).min(at);
            if let Some(strays_at) = self.strays_at {
                next = next.min(strays_at);
            }
            self.lab.run_to(next);
            if let Some(strays_at) = self.strays_at
                && self.lab.net.now() >= strays_at
            {
                for _ in 0..STRAY_CHUNKS {
                    self.lab.net.send(SERVER, stray_chunk());
                }
                self.strays_at = Some(strays_at + STRAYS_EVERY);
            }
            self.sample();
        }
    }

    fn snapshot(&self) -> Snapshot {
        let core = self.server.core().expect("the server runs");
        Snapshot {
            at: self.lab.net.now(),
            stats: self.server.stats(),
            budget: self
                .budget
                .as_ref()
                .map_or_else(BudgetStats::default, WorkBudget::stats),
            marks: self.server.tx_record().marks.len(),
            timer_sets: core.timer_sets(),
        }
    }

    /// Queues the `k`-th response of connection `n`, from 0.
    fn respond(&mut self, n: usize, k: usize) {
        let len = RESPONSES[(n + k) % 2];
        self.conns[n].1.respond(len);
        let (bytes, responses) = &mut self.issued[n];
        *bytes += len as u64;
        *responses += 1;
    }

    /// Serves `rate` responses a second, each connection in turn at an even spacing, until every
    /// connection has had one and over the [`SECOND`] after that, and returns what the second
    /// counted.
    fn run(&mut self, rate: u64) -> Run {
        self.lab.net.set_costs(COSTS);
        let log = Rc::clone(&self.log);
        self.lab.net.lose_where(Box::new(move |src, dst, at| {
            let mut log = log.borrow_mut();
            if src == SERVER {
                return log.send(dst, at);
            }
            if dst == SERVER && src != STRAYS_FROM {
                log.heard.entry(src).or_default().push(at + ONE_WAY);
            }
            false
        }));
        let start = self.lab.net.now();
        self.strays_at = Some(start);
        let spacing = Duration::from_nanos(1_000_000_000 / rate);
        // Each response counted then follows an idle gap on a connection that has served before,
        // rather than starting from the state its handshake left.
        let counted = start + spacing * u32::try_from(CONNECTIONS).expect("a count");
        let end = counted + SECOND;
        let mut issues: Vec<(Instant, usize, usize)> = Vec::new();
        for i in 0.. {
            let at = start + spacing * i;
            if at >= end {
                break;
            }
            let i = usize::try_from(i).expect("an index");
            issues.push((at, i % CONNECTIONS, i / CONNECTIONS));
        }
        let mut before = None;
        for (at, n, k) in issues {
            if before.is_none() && at >= counted {
                before = Some(self.begin_count(counted));
            }
            self.step_to(at);
            self.respond(n, k);
        }
        let before = match before {
            Some(before) => before,
            None => self.begin_count(counted),
        };
        self.step_to(end);
        self.end_count(&before)
    }

    /// Runs to `at` and takes every count so far, so that the count to come starts there.
    fn begin_count(&mut self, at: Instant) -> Snapshot {
        self.step_to(at);
        for _ in 0..3 {
            take(&self.server);
            take(&self.client);
        }
        self.snapshot()
    }

    /// Returns what the server and the clients counted since `before`.
    fn end_count(&self, before: &Snapshot) -> Run {
        let after = self.snapshot();
        let server: Vec<StatsBlock> = (0..3).map(|_| take(&self.server)).collect();
        let client: Vec<StatsBlock> = (0..3).map(|_| take(&self.client)).collect();
        let record = self.server.tx_record();
        let visits = record.marks[before.marks..]
            .iter()
            .filter(|&&mark| mark == Mark::Unit(UnitKind::AppVisit))
            .count() as u64;
        let sum = |blocks: &[StatsBlock], field: fn(&StatsBlock) -> &[u64]| -> Vec<u64> {
            let mut total = vec![0; field(&blocks[0]).len()];
            for block in blocks {
                for (total, value) in total.iter_mut().zip(field(block)) {
                    *total += value;
                }
            }
            total
        };
        let attempts = sum(&server, |block| &block.tx_attempts);
        let serves = sum(&server, |block| &block.deadline_serves);
        let moves = sum(&server, |block| &block.deadline_moves);
        let loss_steps = sum(&server, |block| &block.loss_steps);
        let ack_only = |blocks: &[StatsBlock]| {
            let mut total = [0; 4];
            for block in blocks {
                let conn = &block.conn;
                for (total, value) in total.iter_mut().zip([
                    conn.ack_only_immediate,
                    conn.ack_only_threshold,
                    conn.ack_only_timer,
                    conn.ack_only_other,
                ]) {
                    *total += value;
                }
            }
            total
        };
        let one = |field: fn(&StatsBlock) -> u64| server.iter().map(field).sum::<u64>();
        let mut stops = [0; 11];
        for (stops, (after, before)) in stops.iter_mut().zip(
            after
                .budget
                .stops_by_kind
                .iter()
                .zip(before.budget.stops_by_kind),
        ) {
            *stops = after - before;
        }
        let counts = Counts {
            attempts: attempts.try_into().expect("nine causes and outcomes"),
            visits: [
                visits,
                self.log
                    .borrow()
                    .heard
                    .values()
                    .flatten()
                    .filter(|&&at| at >= before.at && at < after.at)
                    .count() as u64,
            ],
            empty_visits: [
                after.stats.empty_app_visits - before.stats.empty_app_visits,
                one(|block| block.empty_receive_visits),
                one(|block| block.empty_stream_takes),
            ],
            serves: serves.try_into().expect("six kinds"),
            moves: moves.try_into().expect("five directions"),
            loss_steps: loss_steps.try_into().expect("five steps"),
            client_ack_only: ack_only(&client),
            server_ack_only: ack_only(&server),
            receive_cut_short: one(|block| block.receive_cut_short),
            stops,
            ptos: self.pto_causes(before.at, after.at),
        };
        let (polls, over_slice) = self
            .lab
            .poll_times()
            .into_iter()
            .filter(|&(began, _)| began >= before.at && began < after.at)
            .fold((0, 0), |(polls, over), (_, cost)| {
                (polls + 1, over + u64::from(cost > SLICE))
            });
        let seen = Seen {
            polls,
            over_slice,
            turns: after.stats.turns - before.stats.turns,
            slices: after.budget.slices - before.budget.slices,
            stops: after.budget.stops - before.budget.stops,
            sent_datagrams: after.stats.sent_datagrams - before.stats.sent_datagrams,
            sent_packets: after.stats.sent_packets - before.stats.sent_packets,
            timer_sets: after.timer_sets - before.timer_sets,
            deadline_rearms: after.stats.deadline_rearms - before.stats.deadline_rearms,
            ptos: one(|block| block.conn.ptos),
            lost: one(|block| block.conn.lost),
            responses: 0,
        };
        Run { counts, seen }
    }

    /// Returns the probe timeouts fired from `from` to `to`, by what they probed for, as
    /// [`PtoCause`] orders them.
    fn pto_causes(&self, from: Instant, to: Instant) -> [u64; 2] {
        let log = self.log.borrow();
        let mut causes = [0; 2];
        for (&addr, &n) in &self.index {
            for &timeout in &self.ptos[n] {
                if timeout.after < from || timeout.after >= to {
                    continue;
                }
                match log.cause(addr, timeout) {
                    Some(PtoCause::Tail) => causes[0] += 1,
                    Some(PtoCause::Unacknowledged) => causes[1] += 1,
                    None => {}
                }
            }
        }
        causes
    }

    /// Runs until every response issued has arrived whole, and a second more.
    fn drain(&mut self) {
        let limit = self.lab.net.now() + Duration::from_secs(60);
        while !self
            .conns
            .iter()
            .zip(&self.issued)
            .all(|((probe, _), &(bytes, responses))| {
                probe.received.get() >= bytes && probe.finished.get() >= responses
            })
        {
            assert!(
                self.lab.net.now() < limit,
                "every response issued arrives within a minute"
            );
            self.step_to(self.lab.net.now() + SAMPLE);
        }
        self.step_to(self.lab.net.now() + Duration::from_secs(1));
    }

    /// Checks what must hold after any run: every byte issued arrived, no connection closed, each
    /// connection declared lost exactly the datagrams the network lost on its path, and the
    /// network explains each of its probe timeouts, as [`LossLog::cause`] finds.
    fn check_invariants(&self) {
        let mut snapshots: Vec<ConnectionSnapshot> = Vec::new();
        self.server.connection_stats(&mut snapshots);
        assert_eq!(snapshots.len(), CONNECTIONS, "no server connection closed");
        let by_remote: HashMap<SocketAddr, ConnectionSnapshot> = snapshots
            .into_iter()
            .map(|snapshot| (snapshot.remote, snapshot))
            .collect();
        let log = self.log.borrow();
        let mut wrong = Vec::new();
        for (n, ((probe, served), &(bytes, responses))) in
            self.conns.iter().zip(&self.issued).enumerate()
        {
            let addr = nth_socket(u16::try_from(n).expect("a port"));
            assert_eq!(
                (probe.received.get(), probe.finished.get()),
                (bytes, responses),
                "connection {n} received every byte and FIN issued"
            );
            assert!(
                !probe.closed.get() && !served.closed.get(),
                "connection {n} stayed open"
            );
            let stats = by_remote[&addr].stats;
            let unexplained = self.ptos[n]
                .iter()
                .filter(|&&timeout| log.cause(addr, timeout).is_none())
                .count();
            if stats.lost_packets != log.lost(addr) || unexplained > 0 {
                wrong.push((n, stats.lost_packets, log.lost(addr), unexplained));
            }
        }
        assert!(
            wrong.is_empty(),
            "connections whose declared losses differ from the network's, or with probe timeouts \
             the network does not explain, as (connection, declared, lost, unexplained): \
             {wrong:?}"
        );
    }
}

/// Takes what `handle`'s driver counted since the last take.
fn take<A: QuicApplication>(handle: &EndpointHandle<A, MemBackend>) -> StatsBlock {
    let mut delta = StatsDelta::default();
    handle.take_stats(&mut delta);
    delta.counters
}

/// Runs the scene at `tenths` tenths of its capacity, with the server under the work budget if
/// `budgeted`, and prints what it counted; then drains the scene and checks the invariants of
/// every run. Returns what it counted.
fn run_scene(tenths: u64, budgeted: bool) -> Run {
    let mut scene = Scene::new(budgeted);
    let mut run = scene.run(CAPACITY * tenths / 10);
    run.seen.responses = scene.issued.iter().map(|&(_, n)| n as u64).sum();
    println!(
        "the scene at {tenths} tenths of its capacity{}:\n{}",
        if budgeted { "" } else { ", without a budget" },
        run.table()
    );
    scene.drain();
    scene.check_invariants();
    run
}

/// Asserts that `run` counted `expected`, and names every count that differs.
fn assert_counts(run: &Run, expected: &Counts) {
    let wrong: Vec<&str> = run
        .counts
        .rows()
        .into_iter()
        .zip(expected.rows())
        .filter(|((_, got), (_, want))| got != want)
        .map(|((name, _), _)| name)
        .collect();
    assert!(
        wrong.is_empty(),
        "these counts differ from today's: {wrong:?}\ncounted:\n{}",
        run.table()
    );
}

#[test]
fn the_overload_scene_below_capacity_counts_todays_work_per_event() {
    let run = run_scene(BELOW, true);
    assert_counts(
        &run,
        &Counts {
            attempts: [75, 19, 324, 16, 34, 132, 131, 0, 35],
            visits: [825, 419],
            empty_visits: [651, 388, 790],
            serves: [24, 0, 0, 0, 0, 0],
            moves: [90, 520, 0, 24, 227],
            loss_steps: [24, 24, 0, 0, 0],
            client_ack_only: [71, 163, 184, 0],
            server_ack_only: [0, 0, 0, 0],
            receive_cut_short: 0,
            stops: [14, 0, 0, 12, 2, 0, 0, 0, 0, 0, 0],
            ptos: [1, 1],
        },
    );
}

#[test]
fn the_overload_scene_above_capacity_counts_todays_work_per_event() {
    let run = run_scene(ABOVE, true);
    assert_counts(
        &run,
        &Counts {
            attempts: [131, 46, 651, 32, 69, 278, 223, 1, 68],
            visits: [1648, 858],
            empty_visits: [1305, 774, 1575],
            serves: [51, 0, 0, 0, 0, 5],
            moves: [362, 1135, 0, 56, 675],
            loss_steps: [51, 44, 2, 5, 5],
            client_ack_only: [141, 321, 395, 0],
            server_ack_only: [0, 0, 0, 0],
            receive_cut_short: 22,
            stops: [190, 22, 0, 25, 4, 0, 0, 0, 0, 0, 0],
            ptos: [1, 6],
        },
    );
}

#[test]
fn without_a_work_budget_the_scene_above_capacity_cuts_no_receive_short_and_leaves_no_step_late() {
    let run = run_scene(ABOVE, false);
    let counts = &run.counts;
    assert_eq!(
        (
            counts.receive_cut_short,
            counts.loss_steps[3],
            counts.loss_steps[4]
        ),
        (0, 0, 0),
        "receive phases cut short, and loss steps left late and acting late:\n{}",
        run.table()
    );
}

/// The network explains a probe timeout that fires at least a round trip after the path's last
/// datagram while the connection has bytes in flight: as a Tail if it lost that datagram, and as
/// Unacknowledged if it delivered it. It explains none that fires sooner, and none that fires once
/// the connection has nothing in flight, as after its client acknowledged every byte it sent.
#[test]
fn the_network_explains_no_probe_timeout_of_a_connection_with_nothing_in_flight() {
    let dst = nth_socket(0);
    let mut log = LossLog::default();
    let mut at = Instant::now();
    while !log.send(dst, at) {
        at += SAMPLE;
    }
    let lost = at;
    at += SAMPLE;
    assert!(
        !log.send(dst, at),
        "the network delivers the datagram after a loss"
    );
    let delivered = at;
    let round_trip = ONE_WAY * 2;
    let timeout = |after: Instant, by: Instant, in_flight: u64| Timeout {
        after,
        by,
        in_flight,
    };
    let causes = [
        timeout(lost, lost + round_trip, 1_200),
        timeout(delivered, delivered + round_trip, 1_200),
        timeout(delivered, delivered + round_trip - SAMPLE, 1_200),
        timeout(delivered, delivered + round_trip, 0),
        timeout(lost, lost + round_trip, 0),
        timeout(
            delivered + Duration::from_secs(1),
            delivered + Duration::from_secs(1) + SAMPLE,
            0,
        ),
    ]
    .map(|timeout| log.cause(dst, timeout));
    assert_eq!(
        causes,
        [
            Some(PtoCause::Tail),
            Some(PtoCause::Unacknowledged),
            None,
            None,
            None,
            None,
        ],
        "the causes of a timeout a round trip after a lost and a delivered datagram, one sooner, \
         and three with nothing in flight"
    );
}

/// Prints the share of the server's polls that cost more than the budget's slice in the second
/// counted, run without the budget, at loads in steps of 10 responses a second (or as
/// `MVFSTR_SCENE_FROM`, `_TO` and `_STEP` set), to find the scene's capacity again.
#[test]
#[ignore = "a sweep that finds the scene's capacity, run by hand when the scene changes"]
fn scene_capacity() {
    let from = env_or("MVFSTR_SCENE_FROM", 10);
    let to = env_or("MVFSTR_SCENE_TO", 150);
    let step = env_or("MVFSTR_SCENE_STEP", 10);
    for rate in (from..=to).step_by(usize::try_from(step).expect("a step")) {
        let mut scene = Scene::new(false);
        let run = scene.run(rate);
        let Seen {
            polls, over_slice, ..
        } = run.seen;
        println!(
            "rate={rate} polls={polls} over_slice={over_slice} share={:.2}%",
            over_slice as f64 * 100.0 / polls.max(1) as f64
        );
    }
}

/// Returns the value of the environment variable `name`, or `default`.
fn env_or(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Starts a server driver with `app` and a client driver on `lab`, each on the lab's default
/// network; returns them and the client's task.
fn drivers<A: QuicApplication>(
    lab: &Lab,
    app: A,
) -> (
    EndpointHandle<A, MemBackend>,
    EndpointHandle<LabApp, MemBackend>,
    usize,
) {
    let (_, server_config, endpoint) = lab_configs();
    let options = MemOptions {
        net: Some(lab.net.clone()),
        ..MemOptions::default()
    };
    let server = EndpointDriver::builder(Arc::clone(&endpoint), app)
        .serve(
            MemBackend::bind(SERVER, &options).expect("the lab binds"),
            server_config,
        )
        .backend_options(options)
        .host_timers(Lab::timers())
        .spawn(lab.ctx())
        .expect("the server starts");
    let client = EndpointDriver::builder(endpoint, LabApp::client(&lab.net))
        .backend_options(MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        })
        .host_timers(Lab::timers())
        .spawn(lab.ctx())
        .expect("the client starts");
    let client_task = lab.last_spawned();
    (server, client, client_task)
}

/// Opens `n` client connections with `transport` whose sessions only read; returns their probes.
fn connect_clients(
    lab: &Lab,
    client: &EndpointHandle<LabApp, MemBackend>,
    n: usize,
    transport: &Arc<TransportConfig>,
) -> Vec<Rc<Probe>> {
    let (client_config, _, _) = lab_configs();
    (0..n)
        .map(|_| {
            let (session, probe) = Bulk::new(&lab.net, 0, Some(0));
            client
                .connect(
                    SERVER,
                    ServerName::try_from("localhost").expect("a name"),
                    Arc::clone(&client_config),
                    ConnOptions {
                        transport: Some(Arc::clone(transport)),
                    },
                    session,
                )
                .expect("the client connects");
            probe
        })
        .collect()
}

/// A microbenchmark of receive-only transmit attempts: 256 paced server connections each stream
/// without end, with an initial window large enough that only the pacer holds their data. Their
/// clients' acknowledgments of 20 ms of it are kept, and the clock stops. A first batch of one
/// acknowledgment of each connection lets the pacers send what was due; each iteration then hands
/// the server another such batch, and every connection makes one attempt that the pacer leaves
/// empty. Set `MVFSTR_RX_ACK_LOOP_ITERATIONS` (100 by default) and
/// `MVFSTR_RX_ACK_LOOP_CONNECTIONS` (256); the cost of a received datagram is the difference
/// between two runs of different iterations divided by the difference of their received
/// datagrams.
#[test]
#[ignore = "a microbenchmark, run alone under an instruction counter"]
fn acknowledgment_batches_to_256_paced_connections_whose_pacer_holds_data() {
    let iterations = env_or("MVFSTR_RX_ACK_LOOP_ITERATIONS", 100);
    let connections = env_or("MVFSTR_RX_ACK_LOOP_CONNECTIONS", 256) as usize;
    let lab = Lab::new();
    let net = lab.net.clone();
    let accepted = Rc::new(Cell::new(0));
    let counted = Rc::clone(&accepted);
    let app = LabApp::new(&lab.net, move |_, options| {
        options.transport = Some(
            TransportConfig::builder()
                .pacing(true)
                .pacing_max_burst(10)
                .initial_window(1_000)
                .initial_rtt(Duration::from_millis(4))
                .max_data(1 << 40)
                .max_stream_data_uni(1 << 40)
                .build()
                .expect("a transport config"),
        );
        counted.set(counted.get() + 1);
        Bulk::new(&net, 1, None).0
    });
    let (server, client, client_task) = drivers(&lab, app);
    let acking = TransportConfig::builder()
        .ack_policy(AckPolicy {
            before_init: 1,
            after_init: 1,
            ..AckPolicy::default()
        })
        .max_data(1 << 40)
        .max_stream_data_uni(1 << 40)
        .build()
        .expect("a transport config");
    let probes = connect_clients(&lab, &client, connections, &acking);
    lab.run_until(|| {
        accepted.get() == connections && probes.iter().all(|probe| probe.received.get() > 0)
    });
    // The clock stops at a tick of the wheel, where every pacing wake due has just been served.
    let tick = Duration::from_millis(1);
    let since = lab.net.now().duration_since(lab.net.start());
    let mut at = lab.net.start() + tick * (since.as_millis() as u32 + 10);
    lab.run_to(at);
    lab.net.hold(SERVER);
    at += Duration::from_millis(20);
    lab.run_to(at);
    let mut acks: BTreeMap<SocketAddr, VecDeque<Arrival>> = BTreeMap::new();
    for arrival in lab.net.take_held() {
        acks.entry(arrival.src).or_default().push_back(arrival);
    }
    assert_eq!(acks.len(), connections, "every client acknowledged");
    let fewest = acks.values().map(VecDeque::len).min().unwrap_or(0) as u64;
    assert!(
        fewest > iterations,
        "each client sent {fewest} acknowledgments, too few for the {iterations} iterations and \
         the first"
    );
    let mut deliver = || {
        for queue in acks.values_mut() {
            lab.net
                .inject(SERVER, queue.pop_front().expect("an acknowledgment"));
        }
        lab.settle_except(Some(client_task));
    };
    // The first batch lets each pacer send the burst that came due within the wheel's tick, and
    // its round-trip samples, which the hold lengthened, slow the pacers past the tick.
    deliver();
    take(&server);
    let before = server.stats();
    for _ in 0..iterations {
        deliver();
    }
    let after = server.stats();
    let counted = take(&server);
    let received = after.server_rx_datagrams - before.server_rx_datagrams;
    assert_eq!(
        received,
        iterations * connections as u64,
        "every acknowledgment reached the server"
    );
    assert_eq!(
        after.sent_datagrams, before.sent_datagrams,
        "the pacer held every connection's data"
    );
    let mut attempts = [0; 9];
    attempts[0] = received;
    assert_eq!(
        counted.tx_attempts, attempts,
        "each acknowledgment made one attempt that only its receive queued, which built nothing"
    );
    println!(
        "iterations={iterations} connections={connections} received_datagrams={received} \
         receive_only_empty_attempts={}",
        counted.tx_attempts[0]
    );
}

/// A microbenchmark of a server's sends with many paced connections: 2,000 connections each send
/// `MVFSTR_RESYNC_LOOP_OBJECTS` objects (4 by default) of 128 KiB at once, over the scene's round
/// trip and with its connections' settings, until their clients have received them all. Over that
/// round trip the pacer sends each connection's data in short runs, and each run moves the
/// connection's deadline. Set `MVFSTR_RESYNC_LOOP_CONNECTIONS` for another count of connections.
/// The test prints the server's sent packets and its calls of `Timers::set` per sent packet; the
/// cost of a sent packet is the difference between two runs of different object counts divided by
/// the difference of their sent packets.
#[test]
#[ignore = "a microbenchmark, run alone under an instruction counter"]
fn sends_of_2000_paced_connections_with_objects_of_128_kib() {
    const OBJECT: usize = 128 << 10;
    let objects = env_or("MVFSTR_RESYNC_LOOP_OBJECTS", 4) as usize;
    let connections = env_or("MVFSTR_RESYNC_LOOP_CONNECTIONS", 2_000) as usize;
    let lab = Lab::new();
    lab.net.set_delay(ONE_WAY);
    let net = lab.net.clone();
    let app = LabApp::new(&lab.net, move |_, options| {
        options.transport = Some(server_transport());
        Bulk::new(&net, objects, Some(OBJECT)).0
    });
    let (server, client, _) = drivers(&lab, app);
    let probes = connect_clients(&lab, &client, connections, &client_transport());
    let total = (objects * OBJECT) as u64;
    lab.run_until(|| probes.iter().all(|probe| probe.received.get() >= total));
    assert!(
        probes.iter().all(|probe| probe.received.get() == total),
        "every client received its objects whole"
    );
    let stats = server.stats();
    let sets = server.core().expect("the server runs").timer_sets();
    let wakes = server.tx_record().wakes.len() as u64;
    assert!(
        wakes > 0 && sets >= stats.deadline_rearms + wakes,
        "the timer sets counted ({sets}) take in each deadline move ({}) and a set before each \
         pacing wake taken ({wakes})",
        stats.deadline_rearms
    );
    assert!(
        wakes * 10 >= stats.sent_packets,
        "the pacer spaced the sends, with a pacing wake taken for every 10 sent packets or fewer \
         ({wakes} wakes for {} packets)",
        stats.sent_packets
    );
    let moves = take(&server).deadline_moves;
    println!(
        "connections={connections} objects={objects} sent_packets={} timer_sets={sets} \
         timer_sets_per_packet={:.3} deadline_rearms={} pacing_wakes={wakes} \
         deadline_moves={moves:?}",
        stats.sent_packets,
        sets as f64 / stats.sent_packets.max(1) as f64,
        stats.deadline_rearms
    );
}

/// What a [`Starving`] session counts for its test.
#[derive(Default)]
struct Starved {
    /// `poll_send` calls, and those that found no allowance with bytes still queued.
    polls: Cell<u64>,
    zero_takes: Cell<u64>,
}

/// A server session shaped as a proxy's: once connected it opens `streams` incremental
/// unidirectional streams, each with `queued` bytes waiting. Each poll pushes as much of a
/// stream's bytes as its allowance takes and returns `Ready` while bytes remain; a poll that finds
/// no allowance wakes its producer again and returns `Pending`.
struct Starving {
    streams: usize,
    queued: usize,
    left: HashMap<StreamId, usize>,
    counts: Rc<Starved>,
}

impl QuicSession for Starving {
    fn on_event(&mut self, conn: &mut Conn<'_>, event: ConnEvent) {
        if event != ConnEvent::Connected {
            return;
        }
        let order = SendOrder {
            incremental: true,
            ..ORDER
        };
        for _ in 0..self.streams {
            let id = conn.open_stream(Dir::Uni, order).expect("a stream opens");
            self.left.insert(id, self.queued);
            conn.stream_waker(id).wake();
        }
    }

    fn on_stream(&mut self, _: &mut Conn<'_>, _: StreamId, _: StreamReady) {}

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        id: StreamId,
        sink: &mut SendSink<'_>,
    ) -> Poll<()> {
        self.counts.polls.set(self.counts.polls.get() + 1);
        let Some(left) = self.left.get_mut(&id) else {
            return Poll::Pending;
        };
        let mut take = (*left).min(sink.allowance());
        if take == 0 {
            self.counts.zero_takes.set(self.counts.zero_takes.get() + 1);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        while take > 0 {
            let push = take.min(ZEROS.len());
            sink.push(Bytes::from_static(&ZEROS[..push]))
                .expect("within the allowance");
            take -= push;
            *left -= push;
        }
        if *left == 0 {
            sink.finish().expect("the stream is open");
            self.left.remove(&id);
        }
        Poll::Ready(())
    }

    fn poll_session(&mut self, _: &mut Context<'_>, _: &mut Conn<'_>) -> Poll<()> {
        Poll::Pending
    }
}

/// An application that accepts every attempt with a [`Starving`] session.
struct StarvingApp {
    streams: usize,
    queued: usize,
    counts: Rc<Starved>,
}

impl QuicApplication for StarvingApp {
    type Session = Starving;

    fn accept(&mut self, _: &ConnInfo, options: &mut ConnOptions) -> Result<Starving, Refusal> {
        options.transport = Some(
            TransportConfig::builder()
                .initial_window(64)
                .max_window(64)
                .initial_rtt(Duration::from_millis(4))
                .max_data(1 << 40)
                .max_stream_data_uni(1 << 40)
                .build()
                .expect("a transport config"),
        );
        Ok(Starving {
            streams: self.streams,
            queued: self.queued,
            left: HashMap::new(),
            counts: Rc::clone(&self.counts),
        })
    }
}

/// Runs the starved-stream loop with `streams` streams, and prints what it counted.
fn starved_streams(streams: usize) {
    let queued = env_or("MVFSTR_STARVE_LOOP_BYTES", 128 << 10) as usize;
    let lab = Lab::new();
    let counts = Rc::new(Starved::default());
    let app = StarvingApp {
        streams,
        queued,
        counts: Rc::clone(&counts),
    };
    let (server, client, _) = drivers(&lab, app);
    let reading = TransportConfig::builder()
        .max_data(1 << 40)
        .max_stream_data_uni(1 << 40)
        .max_streams_uni(1 << 10)
        .build()
        .expect("a transport config");
    let probe = connect_clients(&lab, &client, 1, &reading).remove(0);
    let total = (streams * queued) as u64;
    lab.run_until(|| probe.received.get() >= total);
    let cwnd_blocked: u64 = (0..3).map(|_| take(&server).cwnd_blocked).sum();
    println!(
        "streams={streams} bytes_per_stream={queued} recv_packets={} polls={} zero_takes={} \
         cwnd_blocked={cwnd_blocked}",
        probe.stats.get().recv_packets,
        counts.polls.get(),
        counts.zero_takes.get()
    );
    assert_eq!(
        probe.received.get(),
        total,
        "the client received every byte"
    );
    assert_eq!(probe.finished.get(), streams, "and every stream's FIN");
    assert!(
        cwnd_blocked > 0,
        "the congestion window held the connection's sends"
    );
    assert!(
        counts.polls.get() > 2 * streams as u64,
        "each producer was polled again and again, for a share of the staging each time"
    );
}

/// A microbenchmark of the pull steps of 64 incremental streams that starve on one connection
/// held by its congestion window: each stream has `MVFSTR_STARVE_LOOP_BYTES` (128 KiB by default)
/// queued, and its producer takes what its allowance gives and wakes itself when that is nothing,
/// as a proxy's does. The lab's short round trip keeps acknowledgment batches small. The cost of
/// a delivered packet is the difference between two runs of different byte counts divided by the
/// difference of the client's received packets.
#[test]
#[ignore = "a microbenchmark, run alone under an instruction counter"]
fn pull_steps_over_64_starved_incremental_streams() {
    starved_streams(64);
}

/// The loop of [`pull_steps_over_64_starved_incremental_streams`] at 160 streams, its overload
/// point.
#[test]
#[ignore = "a microbenchmark, run alone under an instruction counter"]
fn pull_steps_over_160_starved_incremental_streams() {
    starved_streams(160);
}
