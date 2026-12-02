/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the driver's QUIC stats: a server driver and a client driver in the lab, on its test
//! clock.

use std::cell::Cell;
use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use mvfstr_io::Backend;
use mvfstr_proto::AppCode;
use mvfstr_proto::CidLayout;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::CongestionControl;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::Dir;
use mvfstr_proto::PacketDrop;
use mvfstr_proto::StreamId;
use mvfstr_proto::StreamReady;
use mvfstr_proto::TransportConfig;
use mvfstr_proto::TransportErrorCode;
use mvfstr_proto::Version;
use rustls::pki_types::ServerName;

use crate::CloseCode;
use crate::Conn;
use crate::ConnHandle;
use crate::ConnInfo;
use crate::ConnectionSnapshot;
use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::QuicApplication;
use crate::QuicSession;
use crate::Refusal;
use crate::SendSink;
use crate::StatsBlock;
use crate::StatsDelta;
use crate::Steering;
use crate::lab::Arrival;
use crate::lab::Bulk;
use crate::lab::Costs;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::Net;
use crate::lab::NetEvent;
use crate::lab::Probe;
use crate::lab::SERVER;
use crate::lab::lab_configs;
use crate::lab::nth_socket;
use crate::test_support::ORDER;
use crate::turn::Limits;

type Handle = EndpointHandle<Watch, MemBackend>;

/// What a test's session does besides a [`Bulk`]'s work, shared with the test.
#[derive(Default)]
struct Script {
    /// The connection's handle, from its first `poll_session`.
    handle: RefCell<Option<ConnHandle>>,
    /// Whether the next `poll_session` panics.
    panics: Cell<bool>,
    /// The code of a RESET_STREAM that the next `poll_session` sends on a new stream.
    reset: Cell<Option<u32>>,
    /// The code the next `poll_session` closes the connection with.
    close: Cell<Option<CloseCode>>,
    /// What the next `poll_session` runs first.
    hook: RefCell<Option<Box<dyn FnOnce()>>>,
}

/// A [`Bulk`] session that also follows its [`Script`].
struct Watched {
    bulk: Bulk,
    script: Rc<Script>,
}

impl Watched {
    /// Returns a session whose [`Bulk`] opens `streams` streams of `len` bytes once connected,
    /// with its probe and its script.
    fn new(net: &Net, streams: usize, len: Option<usize>) -> (Self, Rc<Probe>, Rc<Script>) {
        let (bulk, probe) = Bulk::new(net, streams, len);
        let script = Rc::new(Script::default());
        let session = Self {
            bulk,
            script: Rc::clone(&script),
        };
        (session, probe, script)
    }
}

impl QuicSession for Watched {
    fn on_event(&mut self, conn: &mut Conn<'_>, event: ConnEvent) {
        self.bulk.on_event(conn, event);
    }

    fn on_stream(&mut self, conn: &mut Conn<'_>, id: StreamId, ready: StreamReady) {
        self.bulk.on_stream(conn, id, ready);
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        id: StreamId,
        sink: &mut SendSink<'_>,
    ) -> Poll<()> {
        self.bulk.poll_send(cx, id, sink)
    }

    fn poll_session(&mut self, cx: &mut Context<'_>, conn: &mut Conn<'_>) -> Poll<()> {
        self.script
            .handle
            .borrow_mut()
            .get_or_insert_with(|| conn.handle());
        if let Some(hook) = self.script.hook.take() {
            hook();
        }
        if self.script.panics.take() {
            panic!("the test's session panics");
        }
        if let Some(code) = self.script.reset.take() {
            let id = conn.open_stream(Dir::Uni, ORDER).expect("a stream opens");
            let mut stream = conn.stream(id).expect("open");
            stream.reset(AppCode::from_u32(code)).expect("open");
        }
        if let Some(code) = self.script.close.take() {
            conn.close_with(code, Bytes::new());
        }
        self.bulk.poll_session(cx, conn)
    }
}

/// How the server of a [`Rig`] treats its connection attempts.
struct Plan {
    /// The transport config of the connections it accepts.
    transport: Arc<TransportConfig>,
    /// How it answers its `n`-th attempt: `None` accepts it.
    refuse: fn(usize) -> Option<Refusal>,
    /// Whether each session it accepts aborts its connection in its first `poll_session`.
    abort_first: bool,
    /// Uni streams each session it accepts opens once connected, and the bytes it sends on each.
    streams: usize,
    len: Option<usize>,
    /// The server driver's limits.
    limits: Limits,
    /// The steering group the server is worker 0 of.
    steering: Option<Arc<Steering>>,
    /// The worker index and count of a server without a steering group.
    worker: Option<(u16, u16)>,
    /// The layout of the connection IDs the server issues.
    cid_layout: CidLayout,
    /// The health check token the server answers, if any.
    health_check: Option<&'static [u8]>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            transport: config(Settings::default()),
            refuse: |_| None,
            abort_first: false,
            streams: 0,
            len: Some(0),
            limits: Limits::default(),
            steering: None,
            worker: None,
            cid_layout: CidLayout::Random,
            health_check: None,
        }
    }
}

/// The session the `n`-th attempt gets, or its refusal.
type Accept = Box<dyn FnMut(usize, &mut ConnOptions) -> Result<Watched, Refusal>>;

/// The tests' application.
struct Watch {
    accept: Accept,
    accepted: usize,
}

impl Watch {
    /// Returns an application for a driver that only opens connections.
    fn client() -> Self {
        Self {
            accept: Box::new(|_, _| panic!("a client driver accepts nothing")),
            accepted: 0,
        }
    }
}

impl QuicApplication for Watch {
    type Session = Watched;

    fn accept(&mut self, _: &ConnInfo, options: &mut ConnOptions) -> Result<Watched, Refusal> {
        let n = self.accepted;
        self.accepted += 1;
        (self.accept)(n, options)
    }
}

/// A server driver and a client driver on one lab worker.
struct Rig {
    server: Handle,
    client: Handle,
    client_config: Arc<ClientConfig>,
    server_config: Arc<mvfstr_proto::ServerConfig>,
    endpoint: Arc<mvfstr_proto::EndpointConfig>,
    /// The probes and scripts of the server's sessions, in accept order.
    accepted: Rc<RefCell<Vec<(Rc<Probe>, Rc<Script>)>>>,
    /// The connection attempts the server's application was asked about.
    attempts: Rc<Cell<usize>>,
    lab: Lab,
}

impl Rig {
    fn new(plan: Plan) -> Self {
        let lab = Lab::new();
        let (client_config, server_config, endpoint) = lab_configs();
        let accepted: Rc<RefCell<Vec<(Rc<Probe>, Rc<Script>)>>> = Rc::default();
        let Plan {
            transport,
            refuse,
            abort_first,
            streams,
            len,
            limits,
            steering,
            worker,
            cid_layout,
            health_check,
        } = plan;
        let endpoint = match health_check {
            Some(token) => endpoint
                .to_builder()
                .health_check_token(token)
                .build()
                .expect("an endpoint config"),
            None => endpoint,
        };
        let net = lab.net.clone();
        let sessions = Rc::clone(&accepted);
        let attempts: Rc<Cell<usize>> = Rc::default();
        let asked = Rc::clone(&attempts);
        let app = Watch {
            accept: Box::new(move |n, options| {
                asked.set(n + 1);
                if let Some(refusal) = refuse(n) {
                    return Err(refusal);
                }
                options.transport = Some(Arc::clone(&transport));
                let (session, probe, script) = Watched::new(&net, streams, len);
                probe.aborts.set(abort_first);
                sessions.borrow_mut().push((probe, script));
                Ok(session)
            }),
            accepted: 0,
        };
        let options = MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        };
        let server_endpoint = endpoint
            .to_builder()
            .cid_layout(cid_layout)
            .build()
            .expect("an endpoint config");
        let mut server = EndpointDriver::builder(server_endpoint, app);
        if let Some((index, count)) = worker {
            server = server.worker(index, count);
        }
        if let Some(group) = steering {
            server = server.worker(0, group.workers()).steering(group);
        }
        let server = server
            .serve(
                MemBackend::bind(SERVER, &options).expect("the lab binds"),
                Arc::clone(&server_config),
            )
            .limits(limits)
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the server starts");
        let client = EndpointDriver::builder(Arc::clone(&endpoint), Watch::client())
            .backend_options(MemOptions {
                net: Some(lab.net.clone()),
                ..MemOptions::default()
            })
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        Self {
            server,
            client,
            client_config,
            server_config,
            endpoint,
            accepted,
            attempts,
            lab,
        }
    }

    /// Starts another server driver, which accepts every attempt, as worker `index` of `group`,
    /// on a socket bound to `addr`.
    fn spawn_worker(&self, group: &Arc<Steering>, index: u16, addr: SocketAddr) -> Handle {
        let options = MemOptions {
            net: Some(self.lab.net.clone()),
            ..MemOptions::default()
        };
        let net = self.lab.net.clone();
        let app = Watch {
            accept: Box::new(move |_, _| Ok(Watched::new(&net, 0, Some(0)).0)),
            accepted: 0,
        };
        EndpointDriver::builder(Arc::clone(&self.endpoint), app)
            .serve(
                MemBackend::bind(addr, &options).expect("the lab binds"),
                Arc::clone(&self.server_config),
            )
            .worker(index, group.workers())
            .steering(Arc::clone(group))
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(self.lab.ctx())
            .expect("the other worker starts")
    }

    /// Opens a client connection with `transport` whose session opens `streams` streams of
    /// `len` bytes once connected.
    fn connect(
        &self,
        transport: Arc<TransportConfig>,
        streams: usize,
        len: Option<usize>,
    ) -> (Rc<Probe>, Rc<Script>) {
        self.connect_to(SERVER, transport, streams, len)
    }

    /// Opens a client connection as [`connect`](Self::connect) does, to `remote`.
    fn connect_to(
        &self,
        remote: SocketAddr,
        transport: Arc<TransportConfig>,
        streams: usize,
        len: Option<usize>,
    ) -> (Rc<Probe>, Rc<Script>) {
        let (session, probe, script) = Watched::new(&self.lab.net, streams, len);
        self.client
            .connect(
                remote,
                ServerName::try_from("localhost").expect("a name"),
                Arc::clone(&self.client_config),
                ConnOptions {
                    transport: Some(transport),
                },
                session,
            )
            .expect("the client connects");
        (probe, script)
    }

    /// Opens a client connection with the default transport, whose session opens no streams, and
    /// runs until it is established at both ends; returns the probes of both ends.
    fn establish(&self) -> (Rc<Probe>, Rc<Probe>) {
        self.establish_with(Some(0))
    }

    /// Establishes a connection as [`establish`](Self::establish) does, whose client session
    /// sends `len` bytes on each stream it opens later.
    fn establish_with(&self, len: Option<usize>) -> (Rc<Probe>, Rc<Probe>) {
        let (client, _) = self.connect(config(Settings::default()), 0, len);
        let n = self.accepted.borrow().len();
        let accepted = Rc::clone(&self.accepted);
        let probe = Rc::clone(&client);
        self.lab.run_until(|| {
            probe.connected.get()
                && accepted
                    .borrow()
                    .get(n)
                    .is_some_and(|(server, _)| server.connected.get())
        });
        let server = Rc::clone(&self.accepted.borrow()[n].0);
        (client, server)
    }

    /// Returns the `n`-th accepted session's probe and script.
    fn server_session(&self, n: usize) -> (Rc<Probe>, Rc<Script>) {
        let accepted = self.accepted.borrow();
        let (probe, script) = &accepted[n];
        (Rc::clone(probe), Rc::clone(script))
    }

    fn take_server(&self) -> StatsDelta {
        take(&self.server)
    }

    fn take_client(&self) -> StatsDelta {
        take(&self.client)
    }
}

/// Returns how many connections `handle`'s takes harvested because no touch had.
fn idle_harvests(handle: &Handle) -> u64 {
    handle
        .core()
        .expect("the driver runs")
        .shared_stats()
        .borrow()
        .idle_harvests
}

/// Takes `handle`'s stats into a new delta.
fn take(handle: &Handle) -> StatsDelta {
    let mut delta = StatsDelta::default();
    handle.take_stats(&mut delta);
    delta
}

/// What a test changes in the lab's transport settings.
#[derive(Clone, Copy)]
struct Settings {
    /// The idle timeout, if not the default.
    idle_timeout: Option<Duration>,
    /// The initial window, in datagrams.
    initial_window: u32,
    /// The congestion controller, if not the default.
    congestion_control: Option<CongestionControl>,
    /// Whether the connection paces.
    pacing: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            idle_timeout: None,
            initial_window: 1_000,
            congestion_control: None,
            pacing: false,
        }
    }
}

/// Returns the lab's transport settings, room for bulk transfers from the first flight and a 1 ms
/// initial RTT, with `settings`.
fn config(settings: Settings) -> Arc<TransportConfig> {
    let mut builder = TransportConfig::builder()
        .initial_window(settings.initial_window)
        .initial_rtt(Duration::from_millis(1))
        .max_data(1 << 30)
        .max_stream_data_uni(1 << 26)
        .max_streams_uni(1 << 20)
        .pacing(settings.pacing);
    if let Some(timeout) = settings.idle_timeout {
        builder = builder.idle_timeout(Some(timeout));
    }
    if let Some(controller) = settings.congestion_control {
        builder = builder.congestion_control(controller);
    }
    builder.build().expect("a transport config")
}

/// Returns the start of a version 1 Initial with 8-byte connection IDs the server does not know,
/// enough for [`zero_rtt_like`].
fn unknown_initial() -> Vec<u8> {
    let mut initial = vec![0xc0, 0, 0, 0, 1, 8];
    initial.extend_from_slice(&[0x11; 8]);
    initial.push(8);
    initial.extend_from_slice(&[0x22; 8]);
    initial
}

/// Returns a datagram of `len` bytes that the server routes as a short header for a connection ID
/// it does not know.
fn unknown_short_header(len: usize) -> Vec<u8> {
    let mut datagram = vec![0x55; len];
    datagram[0] = 0x40;
    datagram
}

#[test]
fn datagrams_read_and_their_bytes_are_counted_per_segment() {
    let rig = Rig::new(Plan::default());
    rig.lab.net.inject(
        SERVER,
        Arrival {
            src: nth_socket(50),
            stride: 50,
            data: unknown_short_header(120),
        },
    );
    rig.lab.settle();
    let counters = rig.take_server().counters;
    assert_eq!(
        (counters.datagrams_received, counters.bytes_received),
        (3, 120)
    );
}

#[test]
fn a_client_receive_that_finds_only_datagrams_cut_short_counts_nothing() {
    let rig = Rig::new(Plan::default());
    rig.establish();
    rig.lab.run_quiet(Duration::from_millis(500));
    rig.take_client();
    rig.lab.net.clear_events();
    let own = nth_socket(0);
    rig.lab.net.cut_short(own, 2);
    rig.lab.settle();
    let events = rig.lab.net.events();
    assert!(
        events.contains(&NetEvent::Recv(own, 0)) && events.contains(&NetEvent::Chunk(own)),
        "the client took an empty batch: {events:?}"
    );
    let c = rig.take_client().counters;
    assert_eq!(
        (
            c.datagrams_received,
            c.bytes_received,
            c.packets_processed,
            c.drops.iter().sum::<u64>()
        ),
        (0, 0, 0, 0)
    );
}

#[test]
fn a_server_connection_ended_before_its_handshake_completed_counts_unfinished_without_a_close() {
    let rig = Rig::new(Plan {
        abort_first: true,
        refuse: |n| (n > 0).then_some(Refusal::Ignore),
        ..Plan::default()
    });
    rig.connect(config(Settings::default()), 0, Some(0));
    rig.lab.run_quiet(Duration::from_millis(20));
    assert_eq!(rig.accepted.borrow().len(), 1);
    let counters = rig.take_server().counters;
    assert_eq!(counters.unfinished_handshakes, 1);
    assert_eq!(counters.closes.total(), 0);
}

#[test]
fn a_peer_application_close_counts_once_under_its_code() {
    let rig = Rig::new(Plan::default());
    let (client, _) = rig.establish();
    rig.take_server();
    client
        .handle
        .borrow()
        .as_ref()
        .expect("connected")
        .close(AppCode::from_u32(0x100), Bytes::new())
        .expect("open");
    rig.lab.run_quiet(Duration::from_secs(1));
    let closes = rig.take_server().counters.closes;
    assert_eq!(closes.get(CloseCode::Application(0x100)), 1);
    assert_eq!(closes.total(), 1);
}

#[test]
fn an_idle_timeout_counts_idle_timeout() {
    let idle = config(Settings {
        idle_timeout: Some(Duration::from_millis(100)),
        ..Settings::default()
    });
    let rig = Rig::new(Plan {
        transport: Arc::clone(&idle),
        ..Plan::default()
    });
    let (client, _) = rig.connect(idle, 0, Some(0));
    rig.lab.run_until(|| client.connected.get());
    rig.lab.run_quiet(Duration::from_secs(1));
    assert!(client.closed.get());
    let closes = rig.take_server().counters.closes;
    assert_eq!(
        (closes.get(CloseCode::IDLE_TIMEOUT), closes.total()),
        (1, 1)
    );
}

#[test]
fn a_server_connection_that_never_sent_counts_a_zero_byte_close() {
    assert_eq!(never_sent(CloseCode::Application(0)).zero_byte_closes, 1);
}

/// Has the server's first connection closed by the host with `code` before it sends anything,
/// and returns what the server counted.
fn never_sent(code: CloseCode) -> StatsBlock {
    let rig = Rig::new(Plan {
        refuse: |n| (n > 0).then_some(Refusal::Ignore),
        ..Plan::default()
    });
    rig.lab.net.block(SERVER);
    rig.connect(config(Settings::default()), 0, Some(0));
    let accepted = Rc::clone(&rig.accepted);
    rig.lab.run_until(|| {
        accepted
            .borrow()
            .first()
            .is_some_and(|(_, script)| script.handle.borrow().is_some())
    });
    let (_, script) = rig.server_session(0);
    script
        .handle
        .borrow()
        .as_ref()
        .expect("polled")
        .close_with(code, Bytes::new())
        .expect("open");
    rig.lab.run_quiet(Duration::from_secs(2));
    rig.take_server().counters
}

#[test]
fn an_abandoned_server_connection_that_never_sent_is_not_a_zero_byte_close() {
    let counters = never_sent(CloseCode::CONNECTION_ABANDONED);
    assert_eq!(
        (counters.unfinished_handshakes, counters.zero_byte_closes),
        (1, 0)
    );
}

#[test]
fn a_second_take_returns_zeroes() {
    let rig = Rig::new(Plan::default());
    rig.establish();
    let first = rig.take_server().counters;
    assert!(first.datagrams_received > 0);
    assert_eq!(rig.take_server().counters, StatsBlock::default());
}

#[test]
fn each_live_connection_reports_its_addresses_age_ids_and_counters() {
    let rig = Rig::new(Plan::default());
    let start = rig.lab.net.now();
    rig.establish();
    let between = rig.lab.net.now();
    rig.establish();
    rig.lab.run_quiet(Duration::from_millis(100));
    let now = rig.lab.net.now();
    let mut server = Vec::new();
    rig.server.connection_stats(&mut server);
    let mut client = Vec::new();
    rig.client.connection_stats(&mut client);
    assert_eq!(server.len(), 2);
    assert_eq!(client.len(), 2);
    let stats = |snapshots: &[ConnectionSnapshot]| -> Vec<_> {
        snapshots.iter().map(|snapshot| snapshot.stats).collect()
    };
    assert_eq!(stats(&server), rig.server.conn_stats());
    assert_eq!(stats(&client), rig.client.conn_stats());
    for (n, (server, client)) in server.iter().zip(&client).enumerate() {
        let socket = nth_socket(u16::try_from(n).unwrap());
        assert_eq!(server.local, Some(SERVER));
        assert_eq!(server.remote, socket);
        assert_eq!(client.local, Some(socket));
        assert_eq!(client.remote, SERVER);
        assert_eq!(server.version, Version::V1);
        assert_eq!(client.version, Version::V1);
        assert_eq!(server.ids, client.ids, "connection {n}");
        assert!(server.ids.server.is_some() && server.ids.client.is_some());
        // The client's limit of two active IDs leaves the server its first ID and one more.
        assert_eq!(server.issued_cids, 2, "connection {n}");
    }
    // Each server connection was created when its client's first Initial arrived.
    assert!(client[0].age <= now - start);
    assert!(client[0].age > server[0].age);
    assert!(server[0].age > now - between);
    assert!(client[1].age <= now - between);
    assert!(client[1].age > server[1].age);
    assert!(server[1].age > Duration::ZERO);
}

#[test]
fn a_connection_lent_to_its_session_is_left_out_of_the_snapshots() {
    let rig = Rig::new(Plan::default());
    rig.establish();
    rig.establish();
    let (_, script) = rig.server_session(0);
    let core = Rc::downgrade(&rig.server.core().expect("the driver runs"));
    let seen: Rc<RefCell<Option<Vec<ConnectionSnapshot>>>> = Rc::default();
    let into = Rc::clone(&seen);
    *script.hook.borrow_mut() = Some(Box::new(move || {
        let mut snapshots = Vec::new();
        *into.borrow_mut() = Some(Vec::new());
        core.upgrade()
            .expect("the driver runs")
            .connection_stats(&mut snapshots);
        *into.borrow_mut() = Some(snapshots);
    }));
    let handle = script
        .handle
        .borrow()
        .clone()
        .expect("the session was polled");
    handle.wake().expect("the connection is open");
    rig.lab.run_until(|| seen.borrow().is_some());
    let seen = seen.borrow().clone().expect("the session ran the hook");
    assert_eq!(rig.server.stats().contained_panics, 0);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].remote, nth_socket(1));
}

#[test]
fn a_stateless_reset_counts_connection_reset() {
    let rig = Rig::new(Plan::default());
    let (client, server) = rig.establish_with(Some(1_000));
    server.aborts.set(true);
    server.poke(1);
    rig.lab.run_until(|| server.closed.get());
    rig.take_client();
    client.open_streams(1);
    rig.lab.run_quiet(Duration::from_secs(1));
    assert!(client.closed.get());
    let closes = rig.take_client().counters.closes;
    assert_eq!(
        (closes.get(CloseCode::CONNECTION_RESET), closes.total()),
        (1, 1)
    );
}

/// Has the host close the server's end of a new connection with `code`, and returns the closes
/// the server and the client counted.
fn host_close(code: CloseCode) -> (crate::CodeCounts, crate::CodeCounts) {
    let rig = Rig::new(Plan::default());
    let (client, server) = rig.establish();
    rig.take_server();
    rig.take_client();
    server
        .handle
        .borrow()
        .as_ref()
        .expect("connected")
        .close_with(code, Bytes::new())
        .expect("open");
    rig.lab.run_quiet(Duration::from_secs(1));
    assert!(client.closed.get(), "the client receives the close");
    (
        rig.take_server().counters.closes,
        rig.take_client().counters.closes,
    )
}

#[test]
fn a_host_close_with_a_local_code_counts_that_code_and_sends_internal_error() {
    let (server, client) = host_close(CloseCode::SHUTTING_DOWN);
    assert_eq!(
        (server.get(CloseCode::SHUTTING_DOWN), server.total()),
        (1, 1)
    );
    let internal = CloseCode::Transport(TransportErrorCode::INTERNAL_ERROR.into_inner());
    assert_eq!((client.get(internal), client.total()), (1, 1));
}

#[test]
fn a_host_close_with_a_transport_code_sends_that_code() {
    let (server, client) = host_close(CloseCode::Transport(0x3));
    assert_eq!(server.get(CloseCode::Transport(0x3)), 1);
    assert_eq!(client.get(CloseCode::Transport(0x3)), 1);
}

/// Has the server's session close its end of a new connection with `code` in its turn, and
/// returns the closes the server and the client counted.
fn session_close(code: CloseCode) -> (crate::CodeCounts, crate::CodeCounts) {
    let rig = Rig::new(Plan::default());
    let (client, server) = rig.establish();
    rig.take_server();
    rig.take_client();
    rig.server_session(0).1.close.set(Some(code));
    server.poke(1);
    rig.lab.run_quiet(Duration::from_secs(1));
    assert!(client.closed.get(), "the client receives the close");
    (
        rig.take_server().counters.closes,
        rig.take_client().counters.closes,
    )
}

#[test]
fn a_session_s_close_with_a_local_code_counts_that_code_and_sends_internal_error() {
    let (server, client) = session_close(CloseCode::SHUTTING_DOWN);
    assert_eq!(
        (server.get(CloseCode::SHUTTING_DOWN), server.total()),
        (1, 1)
    );
    let internal = CloseCode::Transport(TransportErrorCode::INTERNAL_ERROR.into_inner());
    assert_eq!((client.get(internal), client.total()), (1, 1));
}

#[test]
fn of_two_host_closes_queued_together_the_one_that_closes_counts() {
    let rig = Rig::new(Plan::default());
    let (_, server) = rig.establish();
    rig.take_server();
    {
        let handle = server.handle.borrow();
        let handle = handle.as_ref().expect("connected");
        handle
            .close_with(CloseCode::SHUTTING_DOWN, Bytes::new())
            .expect("open");
        handle
            .close_with(CloseCode::INTERNAL_ERROR, Bytes::new())
            .expect("open");
    }
    rig.lab.run_quiet(Duration::from_secs(1));
    let closes = rig.take_server().counters.closes;
    assert_eq!(
        (closes.get(CloseCode::SHUTTING_DOWN), closes.total()),
        (1, 1)
    );
}

#[test]
fn an_unknown_short_header_too_short_to_open_counts_connection_not_found() {
    let rig = Rig::new(Plan::default());
    rig.lab.net.inject(
        SERVER,
        Arrival {
            src: nth_socket(50),
            stride: 20,
            data: unknown_short_header(20),
        },
    );
    rig.lab.settle();
    let c = rig.take_server().counters;
    assert_eq!(c.connection_not_found, 1);
    assert_eq!(c.drops.iter().sum::<u64>(), 0);
}

#[test]
fn an_unknown_short_or_long_header_counts_connection_not_found_once() {
    let rig = Rig::new(Plan::default());
    // A short header, which the server answers with a stateless reset, and a Handshake packet,
    // which it does not answer.
    let mut handshake = zero_rtt_like(&unknown_initial());
    handshake[0] = 0xe0;
    for data in [unknown_short_header(100), handshake] {
        rig.lab.net.inject(
            SERVER,
            Arrival {
                src: nth_socket(50),
                stride: data.len() as u16,
                data,
            },
        );
    }
    rig.lab.settle();
    let counters = rig.take_server().counters;
    assert_eq!(
        (counters.connection_not_found, counters.stateless_resets),
        (2, 1)
    );
}

#[test]
fn a_short_header_for_another_worker_without_a_group_is_dropped_and_counted_forward_dropped() {
    let host_id = 0x12_3456;
    let [_, h1, h2, h3] = u32::to_be_bytes(host_id);
    let v2 = CidLayout::MvfstV2 {
        host_id,
        prev_host_id: 0,
        process: false,
    };
    for (cid_layout, dcid) in [
        (CidLayout::Random, [1, 2, 3, 4, 5, 6, 7, 8]),
        (v2, [0x85, h1, h2, h3, 1, 0, 7, 8]),
    ] {
        let rig = Rig::new(Plan {
            worker: Some((0, 2)),
            cid_layout,
            ..Plan::default()
        });
        let mut data = unknown_short_header(100);
        data[1..9].copy_from_slice(&dcid);
        rig.lab.net.inject(
            SERVER,
            Arrival {
                src: nth_socket(50),
                stride: 100,
                data,
            },
        );
        rig.lab.settle();
        let c = rig.take_server().counters;
        assert_eq!(
            (
                c.forwarded_out,
                c.forward_dropped,
                c.connection_not_found,
                c.stateless_resets,
                c.packets_sent
            ),
            (0, 1, 0, 0, 0),
            "{cid_layout:?}"
        );
    }
}

#[test]
fn a_stream_reaped_in_the_turn_its_connection_s_last_ack_arrives_counts_closed_at_the_next_take() {
    let rig = Rig::new(Plan {
        streams: 1,
        len: Some(3_000),
        ..Plan::default()
    });
    rig.establish();
    rig.lab.run_quiet(Duration::from_millis(500));
    let first = rig.take_server().counters.conn;
    assert_eq!(
        (first.streams_opened, first.streams_closed),
        (1, 1),
        "{first:?}"
    );
    rig.lab.run_quiet(Duration::from_millis(500));
    rig.take_server();
    assert_eq!(
        idle_harvests(&rig.server),
        0,
        "the take after has no connection left to harvest"
    );
}

/// Times takes through a server driver over 50,000 connections that each sent a stream before
/// going idle, in ns: the take after the next one that follows their going idle, takes while they
/// stay idle, and takes while every one of them holds counts no touch took, which the cap on a
/// take's idle harvests bounds. Run it on demand, with `--ignored`, in an optimized build.
#[test]
#[ignore = "a timing harness, run on demand in an optimized build"]
fn time_takes_through_the_driver_over_50k_idle_connections() {
    const CONNECTIONS: usize = 50_000;
    const BATCH: usize = 500;
    const TAKES: usize = 1_000;
    let rig = Rig::new(Plan {
        streams: 1,
        len: Some(1_000),
        ..Plan::default()
    });
    let setup = std::time::Instant::now();
    while rig.accepted.borrow().len() < CONNECTIONS {
        let from = rig.accepted.borrow().len();
        let clients: Vec<Rc<Probe>> = (0..BATCH)
            .map(|_| rig.connect(config(Settings::default()), 0, Some(0)).0)
            .collect();
        let accepted = Rc::clone(&rig.accepted);
        rig.lab.run_until(|| {
            clients.iter().all(|client| client.connected.get())
                && accepted
                    .borrow()
                    .get(from..from + BATCH)
                    .is_some_and(|servers| servers.iter().all(|(server, _)| server.connected.get()))
        });
    }
    let setup = setup.elapsed();
    rig.lab.run_quiet(Duration::from_millis(500));
    let mut delta = StatsDelta::default();
    rig.server.take_stats(&mut delta);
    let streams = delta.counters.conn.streams_closed;
    rig.lab.run_quiet(Duration::from_millis(500));
    let start = std::time::Instant::now();
    rig.server.take_stats(&mut delta);
    let after_idle = start.elapsed().as_nanos();
    let harvested = idle_harvests(&rig.server);
    let time = |delta: &mut StatsDelta| {
        let mut times: Vec<u128> = (0..TAKES)
            .map(|_| {
                let start = std::time::Instant::now();
                rig.server.take_stats(delta);
                start.elapsed().as_nanos()
            })
            .collect();
        times.sort_unstable();
        format!(
            "min {} ns, median {} ns, p99 {} ns, max {} ns",
            times[0],
            times[TAKES / 2],
            times[TAKES * 99 / 100],
            times[TAKES - 1]
        )
    };
    let idle = time(&mut delta);
    let samples = delta.rtt_ms.len();
    let core = rig.server.core().expect("the driver runs");
    core.shared_stats().borrow_mut().mark_every_slot();
    rig.server.take_stats(&mut delta);
    let before = idle_harvests(&rig.server);
    let marked = time(&mut delta);
    let visits = idle_harvests(&rig.server) - before;
    eprintln!(
        "{CONNECTIONS} connections set up in {setup:?}, {streams} streams closed at the first take; \
         the take after the next: {after_idle} ns, {harvested} idle harvests; idle takes: {idle}; \
         takes with every connection marked: {marked}, {visits} idle harvests over {TAKES} takes; \
         ConnCounters {} B",
        std::mem::size_of::<mvfstr_proto::ConnCounters>(),
    );
    assert_eq!(streams as usize, CONNECTIONS);
    assert_eq!(harvested, 0);
    assert_eq!(samples, CONNECTIONS);
    assert_eq!(visits as usize, TAKES * crate::stats::IDLE_HARVESTS);
}

/// Times each turn of a server driver over 50,000 idle connections through a host-ID change, in
/// ns, with the connections each turn updated, until the push has reached every connection, and
/// then 20 turns with no change. Run it on demand, with `--ignored`, in an optimized build.
#[test]
#[ignore = "a timing harness, run on demand in an optimized build"]
fn time_turns_through_a_host_id_change_over_50k_idle_connections() {
    const CONNECTIONS: usize = 50_000;
    const BATCH: usize = 500;
    const QUIET_TURNS: usize = 20;
    const NEW_HOST: u32 = 0x0b_0b0b;
    let rig = Rig::new(Plan {
        cid_layout: CidLayout::MvfstV2 {
            host_id: 0x0a_0a0a,
            prev_host_id: 0,
            process: false,
        },
        ..Plan::default()
    });
    let setup = std::time::Instant::now();
    while rig.accepted.borrow().len() < CONNECTIONS {
        let from = rig.accepted.borrow().len();
        let clients: Vec<Rc<Probe>> = (0..BATCH)
            .map(|_| rig.connect(config(Settings::default()), 0, Some(0)).0)
            .collect();
        let accepted = Rc::clone(&rig.accepted);
        rig.lab.run_until(|| {
            clients.iter().all(|client| client.connected.get())
                && accepted
                    .borrow()
                    .get(from..from + BATCH)
                    .is_some_and(|servers| servers.iter().all(|(server, _)| server.connected.get()))
        });
    }
    let setup = setup.elapsed();
    rig.lab.run_quiet(Duration::from_millis(500));
    let core = rig.server.core().expect("the driver runs");
    let holding = || {
        let ids = rig.server.host_ids();
        ids.iter().filter(|&&id| id == Some(NEW_HOST)).count()
    };
    // The push records a mark per connection, which must not grow the list inside a timed turn.
    core.reserve_marks(4 * CONNECTIONS);
    rig.server.set_host_id(NEW_HOST);
    // Each turn of the push: its time in ns and the connections it updated.
    let mut push: Vec<(u128, usize)> = Vec::new();
    let mut held = 0;
    while held < CONNECTIONS {
        assert!(
            push.len() <= CONNECTIONS / 1_024 + 1,
            "the push ends: {push:?}"
        );
        let start = std::time::Instant::now();
        core.run_turn();
        let time = start.elapsed().as_nanos();
        let now_held = holding();
        push.push((time, now_held - held));
        held = now_held;
    }
    let quiet: Vec<u128> = (0..QUIET_TURNS)
        .map(|_| {
            let start = std::time::Instant::now();
            core.run_turn();
            start.elapsed().as_nanos()
        })
        .collect();
    let (longest, updated) = push
        .iter()
        .copied()
        .max_by_key(|&(time, _)| time)
        .expect("a turn of the push");
    let most = push.iter().map(|&(_, n)| n).max().unwrap_or(0);
    let mut sorted = quiet.clone();
    sorted.sort_unstable();
    eprintln!(
        "{CONNECTIONS} connections set up in {setup:?}; turns of the push (ns, connections \
         updated): {push:?}; turns with no change (ns): {quiet:?}; the longest turn of the push: \
         {} us, updating {updated}; the most updated in a turn: {most}; the median turn with no \
         change: {} ns",
        longest / 1_000,
        sorted[QUIET_TURNS / 2],
    );
    assert!(most <= 1_024, "{push:?}");
    assert_eq!(held, CONNECTIONS);
}

#[test]
fn each_confirmed_connection_gives_one_rtt_sample_idle_or_not() {
    let rig = Rig::new(Plan::default());
    rig.establish();
    rig.establish();
    rig.lab.run_quiet(Duration::from_millis(500));
    let first = rig.take_server();
    let second = rig.take_server();
    assert_eq!((first.rtt_ms.len(), second.rtt_ms.len()), (2, 2));
    assert!(first.rtt_ms.iter().all(|&rtt| (1..100).contains(&rtt)));
}

#[test]
fn only_connections_with_bytes_in_flight_give_an_inflight_sample() {
    let rig = Rig::new(Plan {
        len: Some(5_000),
        ..Plan::default()
    });
    rig.establish();
    let (_, sender) = rig.establish();
    rig.lab.run_quiet(Duration::from_millis(500));
    assert!(rig.take_server().inflight_bytes.is_empty());
    sender.open_streams(1);
    // The server sends; the client's acknowledgments are still on their way.
    rig.lab.settle();
    let inflight = rig.take_server().inflight_bytes;
    assert_eq!(inflight.len(), 1);
    assert!(inflight[0] >= 5_000);
}

#[test]
fn each_new_connection_counts_its_congestion_controller() {
    let rig = Rig::new(Plan {
        transport: config(Settings {
            congestion_control: Some(CongestionControl::NewReno),
            ..Settings::default()
        }),
        ..Plan::default()
    });
    let bbr = config(Settings {
        congestion_control: Some(CongestionControl::Bbr3),
        ..Settings::default()
    });
    let (client, _) = rig.connect(bbr, 0, Some(0));
    rig.lab.run_until(|| client.connected.get());
    assert_eq!(rig.take_server().counters.congestion_controllers, [1, 0, 0]);
    assert_eq!(rig.take_client().counters.congestion_controllers, [0, 0, 1]);
}

#[test]
fn each_connection_attempt_the_application_refuses_counts_once() {
    let rig = Rig::new(Plan {
        refuse: |n| {
            Some(if n == 0 {
                Refusal::Refuse
            } else {
                Refusal::Ignore
            })
        },
        ..Plan::default()
    });
    let (client, _) = rig.connect(config(Settings::default()), 0, Some(0));
    rig.lab.run_until(|| client.closed.get());
    let counters = rig.take_server().counters;
    assert!(rig.attempts.get() >= 1);
    assert_eq!(counters.accept_refusals, rig.attempts.get() as u64);
    assert_eq!(counters.congestion_controllers, [0, 0, 0]);
}

#[test]
fn each_connection_that_completes_its_handshake_counts_as_opened_once() {
    let rig = Rig::new(Plan::default());
    rig.establish();
    rig.establish();
    rig.lab.run_quiet(Duration::from_millis(500));
    assert_eq!(rig.take_server().counters.connections_opened, 2);
    assert_eq!(rig.take_client().counters.connections_opened, 2);
}

/// Has a client session reset a new stream with 0x10c, and returns the rig.
fn reset_by_a_client() -> Rig {
    let rig = Rig::new(Plan::default());
    rig.establish();
    let (_, script) = rig.connect(config(Settings::default()), 0, Some(0));
    rig.lab.run_quiet(Duration::from_millis(100));
    script.reset.set(Some(0x10c));
    script
        .handle
        .borrow()
        .as_ref()
        .expect("polled")
        .wake()
        .expect("open");
    rig.lab.run_quiet(Duration::from_millis(100));
    rig
}

#[test]
fn a_peer_stream_reset_counts_under_its_code() {
    let resets = reset_by_a_client().take_server().counters.stream_resets;
    assert_eq!(
        (resets.get(CloseCode::Application(0x10c)), resets.total()),
        (1, 1)
    );
}

#[test]
fn a_stream_reset_the_session_sends_counts_under_its_code() {
    let resets = reset_by_a_client().take_client().counters.stream_resets;
    assert_eq!(
        (resets.get(CloseCode::Application(0x10c)), resets.total()),
        (1, 1)
    );
}

/// Returns the transmit attempts the congestion window stopped as each server session sends
/// `len` bytes on one stream with an initial window of `window` datagrams.
fn cwnd_blocked(window: u32, len: usize) -> u64 {
    let rig = Rig::new(Plan {
        transport: config(Settings {
            initial_window: window,
            ..Settings::default()
        }),
        streams: 1,
        len: Some(len),
        ..Plan::default()
    });
    rig.establish();
    rig.lab.run_quiet(Duration::from_secs(1));
    rig.take_server().counters.cwnd_blocked
}

#[test]
fn a_transmit_attempt_the_congestion_window_stops_counts_as_cwnd_blocked() {
    assert_eq!(cwnd_blocked(1_000, 3_000), 0);
    assert!(cwnd_blocked(10, 200_000) > 0);
}

/// Returns the Initials the server counted when two clients connect at once and it takes `handshakes`
/// connection attempts per turn.
fn initials_with(handshakes: usize) -> u64 {
    let rig = Rig::new(Plan {
        limits: Limits {
            handshakes,
            ..Limits::default()
        },
        ..Plan::default()
    });
    let (a, _) = rig.connect(config(Settings::default()), 0, Some(0));
    let (b, _) = rig.connect(config(Settings::default()), 0, Some(0));
    rig.lab.run_until(|| a.connected.get() && b.connected.get());
    rig.lab.run_quiet(Duration::from_millis(500));
    rig.take_server().counters.initials.iter().sum()
}

#[test]
fn an_initial_kept_for_a_later_turn_counts_once() {
    assert_eq!(
        initials_with(1),
        initials_with(Limits::default().handshakes)
    );
}

/// Builds a 0-RTT packet with the connection IDs of `initial`, a client's first Initial. Its
/// payload is not encrypted, since routing depends only on the header.
fn zero_rtt_like(initial: &[u8]) -> Vec<u8> {
    let dcid_len = usize::from(initial[5]);
    let scid_len = usize::from(initial[6 + dcid_len]);
    let mut datagram = vec![0xd0];
    datagram.extend_from_slice(&initial[1..7 + dcid_len + scid_len]);
    datagram.extend_from_slice(&[0x40, 40]);
    datagram.resize(datagram.len() + 40, 0x33);
    datagram
}

#[test]
fn a_long_header_handed_to_the_worker_that_took_its_connection_is_not_connection_not_found() {
    let group = Steering::new(2);
    let rig = Rig::new(Plan {
        steering: Some(Arc::clone(&group)),
        ..Plan::default()
    });
    let other_addr = SocketAddr::from(([127, 0, 0, 1], 444));
    let other = rig.spawn_worker(&group, 1, other_addr);
    rig.lab.net.hold(other_addr);
    rig.connect_to(other_addr, config(Settings::default()), 0, Some(0));
    rig.lab.settle();
    let initial = rig.lab.net.take_held().remove(0).data;
    // The group's first new connection goes to worker 0, so the other worker hands it the
    // Initial, and then the 0-RTT packet for the connection ID worker 0 took.
    for data in [initial.clone(), zero_rtt_like(&initial)] {
        rig.lab.net.inject(
            other_addr,
            Arrival {
                src: nth_socket(50),
                stride: data.len() as u16,
                data,
            },
        );
        rig.lab.settle();
    }
    assert_eq!(other.stats().steered_out, 2);
    assert_eq!(take(&other).counters.connection_not_found, 0);
}

#[test]
fn every_packet_a_client_sent_is_processed_or_dropped_by_the_server() {
    let rig = Rig::new(Plan::default());
    rig.establish();
    rig.lab.run_quiet(Duration::from_millis(500));
    let counters = rig.take_server().counters;
    let handled = counters.packets_processed + counters.drops.iter().sum::<u64>();
    assert_eq!(handled, rig.client.stats().sent_packets);
}

/// Returns the datagrams of `arrival`, one arrival each.
fn datagrams_of(arrival: &Arrival) -> Vec<Arrival> {
    let stride = match arrival.stride {
        0 => arrival.data.len(),
        stride => usize::from(stride),
    };
    arrival
        .data
        .chunks(stride.max(1))
        .map(|data| Arrival {
            src: arrival.src,
            stride: data.len() as u16,
            data: data.to_vec(),
        })
        .collect()
}

#[test]
fn one_rtt_packets_that_arrive_before_the_server_can_open_them_count_once_each_as_buffered() {
    let rig = Rig::new(Plan::default());
    rig.lab.net.hold(SERVER);
    let (client, _) = rig.connect(config(Settings::default()), 1, Some(4_000));
    rig.lab.settle();
    let initials = rig.lab.net.take_held();
    rig.lab.net.hold(SERVER);
    for arrival in initials {
        rig.lab.net.inject(SERVER, arrival);
    }
    rig.lab.run_until(|| client.connected.get());
    rig.lab.settle();
    // The client's Finished and the 1-RTT packets it sent once connected. Those that are alone in
    // their datagrams reach the server first, before its handshake completes.
    let flight: Vec<Arrival> = rig
        .lab
        .net
        .take_held()
        .iter()
        .flat_map(datagrams_of)
        .collect();
    let (one_rtt, long): (Vec<_>, Vec<_>) = flight
        .into_iter()
        .partition(|arrival| arrival.data[0] & 0x80 == 0);
    assert!(
        !one_rtt.is_empty() && !long.is_empty(),
        "{} short and {} long header datagrams",
        one_rtt.len(),
        long.len()
    );
    let early = one_rtt.len() as u64;
    for arrival in one_rtt.into_iter().chain(long) {
        rig.lab.net.inject(SERVER, arrival);
    }
    rig.lab.run_quiet(Duration::from_millis(500));
    assert!(rig.server_session(0).0.connected.get());
    let counters = rig.take_server().counters;
    assert_eq!(
        counters.buffered_for_keys, early,
        "each 1-RTT packet that came before the client's Finished waited for the handshake"
    );
}

/// Establishes a connection whose server end keeps a stream open, as the server socket stops
/// sending; returns the rig and the server's probe and script.
fn holding_a_stream() -> (Rig, Rc<Probe>, Rc<Script>) {
    let rig = Rig::new(Plan {
        streams: 1,
        len: None,
        ..Plan::default()
    });
    let (_, server) = rig.establish();
    rig.lab.net.block(SERVER);
    rig.lab.settle();
    let (_, script) = rig.server_session(0);
    (rig, server, script)
}

#[test]
fn a_connection_torn_down_by_its_session_s_panic_is_harvested_and_counts_internal_error() {
    let (rig, server, script) = holding_a_stream();
    script.panics.set(true);
    server.poke(1);
    rig.lab.settle();
    let delta = rig.take_server();
    let c = delta.counters;
    assert_eq!((c.conn.streams_opened, c.conn.streams_closed), (1, 1));
    assert_eq!(
        (c.closes.get(CloseCode::INTERNAL_ERROR), c.closes.total()),
        (1, 1)
    );
    assert!(delta.rtt_ms.is_empty());
}

#[test]
fn a_take_counts_a_contained_session_panic_once() {
    let (rig, server, script) = holding_a_stream();
    script.panics.set(true);
    server.poke(1);
    rig.lab.settle();
    assert_eq!(rig.take_server().counters.contained_panics, 1);
    assert_eq!(
        rig.take_server().counters.contained_panics,
        0,
        "the next take counts only what came after"
    );
}

#[test]
fn connections_dropped_as_the_driver_ends_are_harvested_and_count_shutting_down() {
    let (rig, _, _) = holding_a_stream();
    rig.server.abort();
    rig.lab.settle();
    assert!(rig.server.local_addr().is_none(), "the driver has ended");
    let c = rig.take_server().counters;
    assert_eq!((c.conn.streams_opened, c.conn.streams_closed), (1, 1));
    assert_eq!(
        (c.closes.get(CloseCode::SHUTTING_DOWN), c.closes.total()),
        (1, 1)
    );
    assert_eq!(rig.take_server().counters, StatsBlock::default());
}

/// Returns the pacer lag the server counted sending 300 KB paced while each transmit attempt
/// costs `attempt`.
fn pacer_lag(attempt: Duration) -> u64 {
    let rig = Rig::new(Plan {
        transport: config(Settings {
            pacing: true,
            ..Settings::default()
        }),
        streams: 1,
        len: Some(300_000),
        ..Plan::default()
    });
    rig.lab.net.set_costs(Costs {
        attempt,
        ..Costs::default()
    });
    rig.establish();
    rig.lab.run_quiet(Duration::from_secs(2));
    rig.take_server().counters.pacer_lag
}

#[test]
fn pacing_wakes_served_more_than_a_tick_late_count_as_pacer_lag() {
    assert_eq!(pacer_lag(Duration::ZERO), 0);
    assert!(pacer_lag(Duration::from_millis(3)) > 0);
}

#[test]
fn a_take_moves_the_server_socket_s_samples_and_clears_them() {
    let rig = Rig::new(Plan::default());
    for _ in 0..2 {
        rig.lab.net.inject(
            SERVER,
            Arrival {
                src: nth_socket(50),
                stride: 100,
                data: unknown_short_header(100),
            },
        );
        rig.lab.settle();
    }
    let first = rig.take_server();
    // The lab socket samples the datagrams of each receive and of each flush: each receive took
    // one datagram, and each flush sent one stateless reset.
    assert_eq!(first.rx_delay_us, [1, 1]);
    assert_eq!(first.txtime_lateness_us, [1, 1]);
    let second = rig.take_server();
    assert!(second.rx_delay_us.is_empty() && second.txtime_lateness_us.is_empty());
}

#[test]
fn an_empty_datagram_counts_nothing() {
    let rig = Rig::new(Plan::default());
    rig.lab.net.inject(
        SERVER,
        Arrival {
            src: nth_socket(50),
            stride: 0,
            data: Vec::new(),
        },
    );
    rig.lab.settle();
    // mvfst skips an empty read before it counts the datagram.
    assert_eq!(rig.take_server().counters, StatsBlock::default());
}

#[test]
fn a_stateless_reply_counts_as_a_packet_sent() {
    let rig = Rig::new(Plan::default());
    rig.lab.net.inject(
        SERVER,
        Arrival {
            src: nth_socket(50),
            stride: 100,
            data: unknown_short_header(100),
        },
    );
    rig.lab.settle();
    let c = rig.take_server().counters;
    // The reset is one byte shorter than the datagram it answers, up to 43 bytes.
    assert_eq!(
        (c.stateless_resets, c.packets_sent, c.bytes_sent),
        (1, 1, 43)
    );
}

#[test]
fn an_answer_to_the_health_check_token_is_not_counted_as_a_packet_sent() {
    let rig = Rig::new(Plan {
        health_check: Some(b"health"),
        ..Plan::default()
    });
    rig.lab.net.inject(
        SERVER,
        Arrival {
            src: nth_socket(50),
            stride: 6,
            data: b"health".to_vec(),
        },
    );
    rig.lab.settle();
    let c = rig.take_server().counters;
    // mvfst writes the answer without counting it.
    assert_eq!((c.health_checks, c.packets_sent, c.bytes_sent), (1, 0, 0));
}

#[test]
fn the_packets_and_bytes_each_attempt_sent_are_counted() {
    let rig = Rig::new(Plan::default());
    rig.establish();
    rig.lab.run_quiet(Duration::from_millis(500));
    let c = rig.take_server().counters;
    assert_eq!(c.packets_sent, rig.server.stats().sent_packets);
    // The server sent only to the client, which read every datagram.
    assert_eq!(c.bytes_sent, rig.take_client().counters.bytes_received);
}

#[test]
fn an_attempt_during_a_quiesce_counts_as_refused() {
    let rig = Rig::new(Plan::default());
    rig.establish();
    rig.server.quiesce(Duration::from_secs(10));
    rig.lab.settle();
    rig.take_server();
    let (client, _) = rig.connect(config(Settings::default()), 0, Some(0));
    rig.lab.run_until(|| client.closed.get());
    let c = rig.take_server().counters;
    assert_eq!((c.accept_refusals, c.refusals), (1, 1));
    assert_eq!(rig.attempts.get(), 1, "the application is not asked");
}

#[test]
fn a_quiesce_with_a_local_code_counts_the_connections_it_closes_under_that_code() {
    let rig = Rig::new(Plan::default());
    let (client, _) = rig.establish();
    rig.take_server();
    rig.take_client();
    rig.server
        .quiesce_with(Duration::ZERO, CloseCode::SHUTTING_DOWN);
    rig.lab.run_until(|| client.closed.get());
    let server = rig.take_server().counters.closes;
    assert_eq!(
        (server.get(CloseCode::SHUTTING_DOWN), server.total()),
        (1, 1)
    );
    let client = rig.take_client().counters.closes;
    let internal = CloseCode::Transport(TransportErrorCode::INTERNAL_ERROR.into_inner());
    assert_eq!((client.get(internal), client.total()), (1, 1));
}

#[test]
fn each_connection_with_a_bandwidth_estimate_gives_a_bandwidth_sample() {
    let rig = Rig::new(Plan::default());
    let with = |controller| {
        config(Settings {
            congestion_control: Some(controller),
            ..Settings::default()
        })
    };
    let (bbr, _) = rig.connect(with(CongestionControl::Bbr3), 1, Some(100_000));
    let (cubic, _) = rig.connect(with(CongestionControl::Cubic), 1, Some(100_000));
    rig.lab
        .run_until(|| bbr.connected.get() && cubic.connected.get());
    rig.lab.run_quiet(Duration::from_millis(500));
    let bandwidth = rig.take_client().bandwidth;
    assert_eq!(bandwidth.len(), 1, "only BBR3 keeps an estimate");
    assert!(bandwidth[0] > 0);
}

#[test]
fn datagrams_the_server_socket_found_cut_short_count_as_invalid_packet_size() {
    let rig = Rig::new(Plan::default());
    rig.lab.net.cut_short(SERVER, 2);
    rig.lab.settle();
    let first = rig.take_server().counters;
    assert_eq!(first.drops[PacketDrop::InvalidPacketSize.index()], 2);
    let second = rig.take_server().counters;
    assert_eq!(second.drops[PacketDrop::InvalidPacketSize.index()], 0);
}

/// Reads a microbenchmark's setting from the environment variable `name`, else `default`.
fn bench_setting(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// A microbenchmark of a client's receive turns, the shape of tperf's client: a server sends one
/// stream of `MVFSTR_CLIENT_RECV_BYTES` bytes (4 MiB by default) under a congestion window held at
/// `MVFSTR_CLIENT_RECV_BURST` datagrams (16 by default), so each of the client's turns reads one
/// window's burst, and the client's connection window starts at 1 MiB and autotunes, as tperf's
/// does, so the client sends MAX_DATA as it reads. The client driver runs `Watch` and the server
/// `LabApp`, so an instruction counter can collect the client's turns alone; the test prints the
/// packets the client received, and the cost of one is the difference between two runs of
/// different lengths divided by the difference of their packets.
#[test]
#[ignore = "a microbenchmark, run alone under an instruction counter"]
fn client_receive_turns() {
    let total = bench_setting("MVFSTR_CLIENT_RECV_BYTES", 4 << 20);
    let burst = u32::try_from(bench_setting("MVFSTR_CLIENT_RECV_BURST", 16)).expect("a burst");
    let lab = Lab::new();
    let (client_config, server_config, endpoint) = lab_configs();
    let server_transport = TransportConfig::builder()
        .initial_window(burst)
        .max_window(burst)
        .initial_rtt(Duration::from_millis(1))
        .max_data(1 << 30)
        .max_stream_data_uni(1 << 30)
        .max_streams_uni(1 << 20)
        .pacing(false)
        .build()
        .expect("a transport config");
    let net = lab.net.clone();
    let app = LabApp::new(&lab.net, move |_, options| {
        options.transport = Some(Arc::clone(&server_transport));
        Bulk::new(&net, 1, Some(total)).0
    });
    let options = MemOptions {
        net: Some(lab.net.clone()),
        ..MemOptions::default()
    };
    let _server = EndpointDriver::builder(Arc::clone(&endpoint), app)
        .serve(
            MemBackend::bind(SERVER, &options).expect("the lab binds"),
            server_config,
        )
        .backend_options(options)
        .host_timers(Lab::timers())
        .spawn(lab.ctx())
        .expect("the server starts");
    let client: Handle = EndpointDriver::builder(endpoint, Watch::client())
        .backend_options(MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        })
        .host_timers(Lab::timers())
        .spawn(lab.ctx())
        .expect("the client starts");
    let client_transport = TransportConfig::builder()
        .initial_rtt(Duration::from_millis(1))
        .max_data(1 << 20)
        .max_data_autotune(Some(32 << 20))
        .max_stream_data_uni(u64::from(u32::MAX))
        .pacing(false)
        .build()
        .expect("a transport config");
    let (session, probe, _) = Watched::new(&lab.net, 0, Some(0));
    client
        .connect(
            SERVER,
            ServerName::try_from("localhost").expect("a name"),
            client_config,
            ConnOptions {
                transport: Some(client_transport),
            },
            session,
        )
        .expect("the client connects");
    lab.run_until(|| probe.finished.get() == 1);
    assert_eq!(probe.received.get(), total as u64);
    println!("recv_packets={}", probe.stats.get().recv_packets);
}
