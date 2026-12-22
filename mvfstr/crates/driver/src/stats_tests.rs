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
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_io::Backend;
use mvfstr_proto::AppCode;
use mvfstr_proto::CID_ATTEMPTS;
use mvfstr_proto::CidLayout;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::CongestionControl;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::ConnectionId;
use mvfstr_proto::Dir;
use mvfstr_proto::KeepAlive;
use mvfstr_proto::MvfstV2Fields;
use mvfstr_proto::PacketDrop;
use mvfstr_proto::StreamId;
use mvfstr_proto::StreamReady;
use mvfstr_proto::TransportConfig;
use mvfstr_proto::TransportErrorCode;
use mvfstr_proto::VarInt;
use mvfstr_proto::Version;
use rustls::crypto::GetRandomFailed;
use rustls::crypto::SecureRandom;
use rustls::pki_types::ServerName;

use crate::CloseCode;
use crate::Conn;
use crate::ConnHandle;
use crate::ConnInfo;
use crate::ConnectionSnapshot;
use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::NewConnLimits;
use crate::QuicApplication;
use crate::QuicSession;
use crate::Refusal;
use crate::SendSink;
use crate::StatsBlock;
use crate::StatsDelta;
use crate::Steering;
use crate::UnfinishedHandshakes;
use crate::lab::Arrival;
use crate::lab::Bulk;
use crate::lab::Costs;
use crate::lab::DELAY;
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
use crate::steer::HANDOFFS;
use crate::test_support::ORDER;
use crate::test_support::client_config_offering;
use crate::test_support::configs_drawing_from;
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
    /// The server's retry token secret, if any.
    retry_secret: Option<[u8; 32]>,
    /// The random source of the server's crypto provider, if not the default provider's.
    server_random: Option<&'static dyn SecureRandom>,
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
            retry_secret: None,
            server_random: None,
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
            retry_secret,
            server_random,
        } = plan;
        let (client_config, server_config, endpoint) = match server_random {
            Some(random) => configs_drawing_from(random),
            None => lab_configs(),
        };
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
        let mut server_endpoint = endpoint.to_builder().cid_layout(cid_layout);
        if let Some(secret) = retry_secret {
            server_endpoint = server_endpoint.retry_token_secret(secret);
        }
        let server_endpoint = server_endpoint.build().expect("an endpoint config");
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

/// Returns a version 1 Initial for a connection ID the server does not know, carrying `token` and
/// padded to 1,200 bytes. Its payload does not open, so no connection comes of it.
fn initial_with_token(token: &[u8]) -> Vec<u8> {
    initial_to(&ConnectionId::new(&[0x11; 8]).expect("an ID"), token)
}

/// Returns a version 1 Initial to `dcid` as [`initial_with_token`] does.
fn initial_to(dcid: &ConnectionId, token: &[u8]) -> Vec<u8> {
    let mut initial = vec![0xc0, 0, 0, 0, 1, 8];
    initial.extend_from_slice(dcid);
    initial.push(8);
    initial.extend_from_slice(&[0x22; 8]);
    let len = u8::try_from(token.len()).expect("a short token");
    assert!(len < 64, "a one-byte varint");
    initial.push(len);
    initial.extend_from_slice(token);
    let rest = u16::try_from(1200 - initial.len() - 2).expect("a two-byte length");
    initial.extend_from_slice(&(0x4000 | rest).to_be_bytes());
    initial.resize(1200, 0);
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
    // The full scans of the attempts after the connection's last harvest reach the take after the
    // next, as any count that no touch harvests does.
    let mut second = rig.take_server().counters;
    second.conn.full_scans = 0;
    assert_eq!(second, StatsBlock::default());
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
    let mut second = rig.take_server().counters.conn;
    assert_eq!(
        idle_harvests(&rig.server),
        1,
        "the take after harvests the connection once, for the full scans of the attempts after \
         the visit that reaped the stream"
    );
    assert!(second.full_scans > 0, "{second:?}");
    second.full_scans = 0;
    assert_eq!(
        second,
        Default::default(),
        "the take after has no other count left to harvest"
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
        pacing: true,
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
fn a_token_a_server_with_a_secret_cannot_open_counts_a_decrypt_failure_and_reaches_the_application()
{
    for (retry_secret, failures) in [(Some([0x42; 32]), 1), (None, 0)] {
        let rig = Rig::new(Plan {
            retry_secret,
            ..Plan::default()
        });
        inject_all(&rig, [initial_with_token(&[0x5a; 60])]);
        let counters = rig.take_server().counters;
        assert_eq!(
            (
                counters.token_decrypt_failures,
                counters.new_tokens_received
            ),
            (failures, 0),
            "with a secret: {}",
            retry_secret.is_some()
        );
        assert_eq!(rig.attempts.get(), 1);
    }
}

/// The retry token secret of the servers that send Retries.
const SECRET: [u8; 32] = [0x42; 32];

/// A server with [`SECRET`] and `limits`.
fn retrying(limits: NewConnLimits, plan: Plan) -> Rig {
    let rig = Rig::new(Plan {
        retry_secret: Some(SECRET),
        ..plan
    });
    rig.server.set_new_conn_limits(limits);
    rig
}

/// Hands the server `datagram` from lab socket 50, as [`inject_all`] does, and returns what the
/// server sent back, each checked to be a Retry.
fn retries_for(rig: &Rig, datagram: Vec<u8>) -> Vec<Vec<u8>> {
    rig.lab.net.hold(nth_socket(50));
    inject_all(rig, [datagram]);
    let replies: Vec<Vec<u8>> = rig
        .lab
        .net
        .take_held()
        .into_iter()
        .map(|arrival| arrival.data)
        .collect();
    for reply in &replies {
        assert_eq!(reply[0] & 0xf0, 0xf0, "a Retry: {:02x?}", &reply[..8]);
    }
    replies
}

/// A host's count of unfinished handshakes that stays at its value.
struct Unfinished(u64);

impl UnfinishedHandshakes for Unfinished {
    fn count(&self) -> u64 {
        self.0
    }
}

#[test]
fn a_rate_limited_initial_gets_a_retry_and_the_retried_initial_completes_the_handshake() {
    let rig = retrying(
        NewConnLimits {
            rate: Some(0),
            ..NewConnLimits::default()
        },
        Plan::default(),
    );
    // The client's first flight, held so that its Initials can be counted: a ClientHello with a
    // post-quantum key share takes more than one.
    rig.lab.net.hold(SERVER);
    let (client, _) = rig.connect(config(Settings::default()), 0, Some(0));
    rig.lab.settle();
    let first_flight = rig.lab.net.take_held();
    assert!(!first_flight.is_empty());
    for arrival in &first_flight {
        rig.lab.net.inject(SERVER, arrival.clone());
    }
    // The client checks the Retry's tag, and the server's original and retry source IDs in its
    // transport parameters, before it calls the connection established.
    let accepted = Rc::clone(&rig.accepted);
    rig.lab.run_until(|| {
        client.connected.get()
            && accepted
                .borrow()
                .first()
                .is_some_and(|(server, _)| server.connected.get())
    });
    let counters = rig.take_server().counters;
    assert_eq!(
        counters.conns_rate_limited,
        first_flight.len() as u64,
        "a Retry for each Initial without a token, and none for those that carry the Retry's"
    );
    assert_eq!(counters.new_tokens_received, 0);
    assert_eq!(
        rig.attempts.get(),
        1,
        "only the retried Initial is accepted"
    );
}

#[test]
fn an_initial_while_the_hosts_unfinished_handshakes_are_at_their_limit_gets_a_retry() {
    for (limit, count, retried) in [(Some(5), 5, true), (Some(5), 4, false), (None, 5, false)] {
        let case = format!("limit {limit:?}, count {count}");
        let rig = retrying(
            NewConnLimits {
                unfinished: limit,
                ..NewConnLimits::default()
            },
            Plan::default(),
        );
        rig.server
            .set_unfinished_handshakes(Some(Box::new(Unfinished(count))));
        let retries = retries_for(&rig, initial_with_token(&[]));
        let counters = rig.take_server().counters;
        assert_eq!(retries.len(), usize::from(retried), "{case}");
        assert_eq!(counters.conns_rate_limited, u64::from(retried), "{case}");
        assert_eq!(rig.attempts.get(), usize::from(!retried), "{case}");
        if retried {
            assert_eq!(
                (counters.packets_sent, counters.bytes_sent),
                (1, retries[0].len() as u64),
                "{case}: the Retry counts as a packet sent"
            );
        }
    }
}

#[test]
fn each_driver_limits_its_own_initials_at_the_full_rate_and_takes_a_new_limit_at_once() {
    let limits = NewConnLimits {
        rate: Some(1),
        ..NewConnLimits::default()
    };
    let workers = [0, 1].map(|_| retrying(limits, Plan::default()));
    let [a, b] = &workers;
    assert!(retries_for(a, initial_with_token(&[])).is_empty());
    assert!(retries_for(b, initial_with_token(&[])).is_empty());
    assert_eq!(
        retries_for(a, initial_with_token(&[])).len(),
        1,
        "the second Initial to the first driver within the second"
    );
    a.server.set_new_conn_limits(NewConnLimits::default());
    assert!(
        retries_for(a, initial_with_token(&[])).is_empty(),
        "no rate limit from the next Initial on"
    );
    b.server.set_new_conn_limits(NewConnLimits {
        rate: Some(0),
        ..limits
    });
    assert_eq!(
        retries_for(b, initial_with_token(&[])).len(),
        1,
        "a limit of 0 from the next Initial on"
    );
    assert_eq!((a.attempts.get(), b.attempts.get()), (2, 1));
    assert_eq!(
        workers.map(|rig| rig.take_server().counters.conns_rate_limited),
        [1, 1]
    );
}

#[test]
fn an_initial_with_an_invalid_token_to_an_id_of_this_host_is_dropped() {
    let id = |host_id| {
        MvfstV2Fields {
            host_id,
            worker: 0,
            process: false,
        }
        .encode([0x5a; 8])
    };
    let junk = [0x6b; 60];
    for (dcid, token, dropped) in [
        (id(0x1234), &junk[..], true),
        (id(0x4321), &junk[..], false),
        (id(0x1234), &[][..], false),
    ] {
        let case = format!("{dcid:?}, a {}-byte token", token.len());
        let rig = retrying(
            NewConnLimits::default(),
            Plan {
                cid_layout: CidLayout::MvfstV2 {
                    host_id: 0x1234,
                    prev_host_id: 0,
                    process: false,
                },
                ..Plan::default()
            },
        );
        assert!(
            retries_for(&rig, initial_to(&dcid, token)).is_empty(),
            "{case}"
        );
        let counters = rig.take_server().counters;
        assert_eq!(rig.attempts.get(), usize::from(!dropped), "{case}");
        assert_eq!(counters.invalid_retry_tokens, u64::from(dropped), "{case}");
        assert_eq!(
            counters.token_decrypt_failures,
            u64::from(!token.is_empty()),
            "{case}"
        );
    }
}

/// A random source that answers its next 8-byte draws, as many as [`collide`](Self::collide) asks
/// for, with the Destination Connection ID of [`initial_with_token`]'s Initials, and every other
/// draw from the default provider's source.
#[derive(Debug)]
struct Colliding(AtomicUsize);

impl Colliding {
    fn collide(&self, draws: usize) {
        self.0.store(draws, Ordering::SeqCst);
    }
}

impl SecureRandom for Colliding {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        if buf.len() == 8
            && self
                .0
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            buf.fill(0x11);
            return Ok(());
        }
        mvfstr_crypto::default_provider().secure_random.fill(buf)
    }
}

#[test]
fn an_initial_for_which_no_retry_id_is_free_goes_on_without_a_retry() {
    static RANDOM: Colliding = Colliding(AtomicUsize::new(0));
    let rig = retrying(
        NewConnLimits {
            rate: Some(0),
            ..NewConnLimits::default()
        },
        Plan {
            server_random: Some(&RANDOM),
            ..Plan::default()
        },
    );
    // Every ID the Retry draws is the Initial's own; the connection's draws are fresh.
    RANDOM.collide(CID_ATTEMPTS);
    assert!(retries_for(&rig, initial_with_token(&[])).is_empty());
    let counters = rig.take_server().counters;
    assert_eq!(
        rig.attempts.get(),
        1,
        "the application decides on the Initial"
    );
    assert_eq!(counters.conns_rate_limited, 0);
    assert_eq!(counters.cid_exhausted, 1, "the Retry's ID, not found");
}

#[test]
fn without_a_secret_no_limit_sends_a_retry() {
    let rig = Rig::new(Plan::default());
    rig.server.set_new_conn_limits(NewConnLimits {
        rate: Some(0),
        unfinished: Some(0),
        ..NewConnLimits::default()
    });
    for token in [&[][..], &[0x5a; 60][..]] {
        assert!(retries_for(&rig, initial_with_token(token)).is_empty());
    }
    let counters = rig.take_server().counters;
    assert_eq!(
        (
            counters.conns_rate_limited,
            counters.new_tokens_received,
            counters.token_decrypt_failures
        ),
        (0, 0, 0)
    );
    assert_eq!(rig.attempts.get(), 2);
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

#[test]
fn the_scone_packets_a_server_sends_sum_across_its_connections() {
    let scone_supported = (VarInt::from_u32(0x219e), Bytes::new());
    let rig = Rig::new(Plan {
        transport: config(Settings::default())
            .to_builder()
            .scone_send_interval(Some(Duration::from_secs(20)))
            .build()
            .expect("a transport config"),
        ..Plan::default()
    });
    let clients: Vec<Rc<Probe>> = (0..2)
        .map(|_| {
            let transport = config(Settings::default())
                .to_builder()
                .extra_params(vec![scone_supported.clone()])
                .build()
                .expect("a transport config");
            rig.connect(transport, 0, Some(0)).0
        })
        .collect();
    let accepted = Rc::clone(&rig.accepted);
    rig.lab.run_until(|| {
        clients.iter().all(|client| client.connected.get())
            && accepted
                .borrow()
                .get(..2)
                .is_some_and(|servers| servers.iter().all(|(server, _)| server.connected.get()))
    });
    rig.lab.run_quiet(Duration::from_millis(100));
    assert_eq!(rig.take_server().counters.conn.scone_packets_sent, 2);
    assert_eq!(rig.take_client().counters.conn.scone_packets_sent, 0);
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

/// Returns the write checks that found the congestion window full as each server session sends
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
fn a_write_check_that_finds_the_congestion_window_full_counts_as_cwnd_blocked() {
    assert_eq!(cwnd_blocked(1_000, 3_000), 0);
    assert!(cwnd_blocked(10, 200_000) > 0);
}

/// The congestion window, in datagrams, that a [`Window`] scene holds fixed on its server's
/// connection.
const WINDOW: u32 = 30;

/// Zeros to stage: twice a stream's staging cap, so that each push leaves some behind and arms
/// the stream's `Writable` edge.
static STAGED: [u8; 128 * 1024] = [0; 128 * 1024];

/// What a [`Shim`] session shares with its test.
#[derive(Default)]
struct ShimState {
    /// The connection's handle, once connected.
    handle: RefCell<Option<ConnHandle>>,
    /// Whether the next `poll_session` stages more on a server, or sends a PING on a client.
    poke: Cell<bool>,
    /// The PINGs a server session received once connected.
    pings: Cell<u64>,
    /// The session's own deadline, at which its `poll_session` stages more on a server.
    deadline: Cell<Option<Instant>>,
}

/// A session that writes as an HTTP/3 server does through a push shim. On a server, the first
/// PING the client sends opens a stream, and each PING, each `Writable` edge of the stream and
/// each `poll_session` after a poke or at the session's deadline stages all the stream takes, so
/// that more waits than the window holds and the session reaches the connection while the window
/// is full. On a client, a `poll_session` after a poke sends a PING.
struct Shim {
    server: bool,
    stream: Option<StreamId>,
    state: Rc<ShimState>,
}

impl ShimState {
    fn connected(&self) -> bool {
        self.handle.borrow().is_some()
    }

    fn wake(&self) {
        let handle = self.handle.borrow();
        handle
            .as_ref()
            .expect("connected")
            .wake()
            .expect("the connection is open");
    }
}

impl Shim {
    fn stage(&mut self, conn: &mut Conn<'_>) {
        let id = *self
            .stream
            .get_or_insert_with(|| conn.open_stream(Dir::Uni, ORDER).expect("a stream opens"));
        let mut data = Bytes::from_static(&STAGED);
        conn.stream(id)
            .expect("the stream is open")
            .send(&mut data)
            .expect("the stream takes what its allowance lets");
    }
}

impl QuicSession for Shim {
    fn on_event(&mut self, conn: &mut Conn<'_>, event: ConnEvent) {
        match event {
            ConnEvent::Connected => *self.state.handle.borrow_mut() = Some(conn.handle()),
            ConnEvent::PingReceived if self.server && self.state.connected() => {
                self.state.pings.set(self.state.pings.get() + 1);
                self.stage(conn);
            }
            _ => {}
        }
    }

    fn on_stream(&mut self, conn: &mut Conn<'_>, id: StreamId, ready: StreamReady) {
        if ready == StreamReady::Writable && self.stream == Some(id) {
            self.stage(conn);
        }
    }

    fn poll_send(&mut self, _: &mut Context<'_>, _: StreamId, _: &mut SendSink<'_>) -> Poll<()> {
        Poll::Pending
    }

    fn poll_session(&mut self, _: &mut Context<'_>, conn: &mut Conn<'_>) -> Poll<()> {
        let due = self.state.deadline.get().is_some_and(|at| at <= conn.now());
        if due {
            self.state.deadline.set(None);
        }
        if self.state.poke.take() || due {
            if self.server {
                self.stage(conn);
            } else {
                conn.ping();
            }
        }
        Poll::Pending
    }

    fn deadline(&self) -> Option<Instant> {
        self.state.deadline.get()
    }
}

/// The application of a [`Window`] scene's drivers: a server accepts every attempt with a
/// [`Shim`] session on `transport`.
struct ShimApp {
    state: Rc<ShimState>,
    transport: Arc<TransportConfig>,
}

impl QuicApplication for ShimApp {
    type Session = Shim;

    fn accept(&mut self, _: &ConnInfo, options: &mut ConnOptions) -> Result<Shim, Refusal> {
        options.transport = Some(Arc::clone(&self.transport));
        Ok(Shim {
            server: true,
            stream: None,
            state: Rc::clone(&self.state),
        })
    }
}

type ShimHandle = EndpointHandle<ShimApp, MemBackend>;

/// A server driver with one established connection whose window is fixed at [`WINDOW`]
/// datagrams and whose session is a [`Shim`], and its client. Once set up, the test runs the
/// server's turns itself, never through its task, so that each step's count can be read after it.
struct Window {
    lab: Lab,
    server: ShimHandle,
    server_task: usize,
    /// Kept so that the client driver runs.
    _client: ShimHandle,
    server_state: Rc<ShimState>,
    client_state: Rc<ShimState>,
    /// The cwnd-blocked checks the server counted so far.
    blocked: Cell<u64>,
}

impl Window {
    /// Returns the scene, quiet. With `release`, the server socket has kernel release with a 5 ms
    /// horizon and the connection builds that far ahead.
    fn new(release: bool) -> Self {
        Self::with(release, None)
    }

    /// Returns the scene without kernel release, quiet, whose server sends a keepalive PING
    /// `interval` after its last ack-eliciting packet.
    fn with_keepalive(interval: Duration) -> Self {
        Self::with(false, Some(KeepAlive::Interval(interval)))
    }

    /// Returns the scene, quiet, with `release` as [`new`](Self::new) takes it and the server's
    /// `keep_alive`.
    fn with(release: bool, keep_alive: Option<KeepAlive>) -> Self {
        let lab = Lab::new();
        let (client_config, server_config, endpoint) = lab_configs();
        let horizon = Duration::from_millis(5);
        let endpoint = endpoint
            .to_builder()
            .build_horizon(if release { horizon } else { Duration::ZERO })
            .build()
            .expect("an endpoint config");
        let transport = TransportConfig::builder()
            .initial_window(WINDOW)
            .max_window(WINDOW)
            .initial_rtt(Duration::from_millis(1))
            .max_data(1 << 30)
            .max_stream_data_uni(1 << 26)
            .max_streams_uni(1 << 20)
            .pacing(false)
            .keep_alive(keep_alive)
            .build()
            .expect("a transport config");
        let server_state = Rc::new(ShimState::default());
        let app = ShimApp {
            state: Rc::clone(&server_state),
            transport,
        };
        let options = MemOptions {
            net: Some(lab.net.clone()),
            release,
            release_horizon: Some(horizon),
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
        let server_task = lab.last_spawned();
        let client_state = Rc::new(ShimState::default());
        let app = ShimApp {
            state: Rc::clone(&client_state),
            transport: config(Settings::default()),
        };
        let client = EndpointDriver::builder(endpoint, app)
            .backend_options(MemOptions {
                net: Some(lab.net.clone()),
                ..MemOptions::default()
            })
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        let session = Shim {
            server: false,
            stream: None,
            state: Rc::clone(&client_state),
        };
        client
            .connect(
                SERVER,
                ServerName::try_from("localhost").expect("a name"),
                client_config,
                ConnOptions {
                    transport: Some(config(Settings::default())),
                },
                session,
            )
            .expect("the client connects");
        lab.run_until(|| server_state.connected() && client_state.connected());
        lab.run_quiet(Duration::from_millis(500));
        Self {
            lab,
            server,
            server_task,
            _client: client,
            server_state,
            client_state,
            blocked: Cell::new(0),
        }
    }

    /// Returns the cwnd-blocked checks the server has counted so far.
    fn blocked(&self) -> u64 {
        let mut delta = StatsDelta::default();
        self.server.take_stats(&mut delta);
        self.blocked
            .set(self.blocked.get() + delta.counters.cwnd_blocked);
        self.blocked.get()
    }

    /// Returns the server connection's counters.
    fn conn(&self) -> mvfstr_proto::ConnStats {
        self.server.conn_stats()[0]
    }

    /// Runs one server turn, and returns whether another turn is due.
    fn turn(&self) -> bool {
        self.server.core().expect("the driver runs").run_turn()
    }

    /// Runs server turns until one leaves the driver waiting.
    fn serve(&self) {
        while self.turn() {}
    }

    /// Runs the tasks but the server's at the lab's current time.
    fn settle(&self) {
        self.lab.settle_except(Some(self.server_task));
    }

    /// Has the client send a PING, which reaches the server's socket a lab delay later.
    fn ping(&self) {
        self.client_state.poke.set(true);
        self.client_state.wake();
        self.settle();
        self.lab.advance(DELAY);
    }

    /// Has the server session stage more in its next `poll_session`, and runs the server.
    fn push(&self) {
        self.server_state.poke.set(true);
        self.server_state.wake();
        self.serve();
    }

    /// Starts the server session with a PING and runs the server's first turn, whose transmit
    /// phase after the receive fills the window. The server's datagrams to the client are held
    /// from then on.
    fn fill(&self) {
        self.lab.net.hold(nth_socket(0));
        self.ping();
        self.turn();
        let conn = self.conn();
        assert!(conn.bytes_in_flight >= conn.cwnd, "{conn:?}");
    }

    /// Delivers to the client, a lab delay after they left, the datagrams the server sent since
    /// the client's address was held but those at `skipped`, and returns the client's
    /// acknowledgments, held. Holds the server's datagrams to the client again.
    fn deliver(&self, skipped: &[usize]) -> Vec<Arrival> {
        let client = nth_socket(0);
        let sent = self.lab.net.take_held();
        self.lab.net.hold(SERVER);
        self.lab.advance(DELAY);
        for (n, datagram) in sent.into_iter().enumerate() {
            if !skipped.contains(&n) {
                self.lab.net.inject(client, datagram);
            }
        }
        self.settle();
        let acks = self.lab.net.take_held();
        self.lab.net.hold(client);
        acks
    }

    /// Hands `datagrams` to the server's socket a lab delay after they left, and runs the server.
    fn receive(&self, datagrams: &[Arrival]) {
        self.lab.advance(DELAY);
        for datagram in datagrams {
            self.lab.net.inject(SERVER, datagram.clone());
        }
        self.serve();
    }

    /// Returns how many transmit attempts the server has made.
    fn attempts(&self) -> usize {
        let core = self.server.core().expect("the driver runs");
        core.tx_record().attempts.len()
    }
}

/// Runs the steps of a [`Window`] scene, with `release` as it sets up, and returns the
/// cwnd-blocked checks counted after each.
fn window_checks(release: bool) -> [u64; 4] {
    let scene = Window::new(release);
    // (a) The transmit phase after the PING that starts the session fills the window.
    scene.fill();
    let filled = scene.blocked();
    // (b) The application phase after that send stages again on the stream's `Writable` edge, and
    // the session then pushes once more; each queues an attempt that finds the window full.
    let before = scene.attempts();
    scene.serve();
    scene.push();
    assert!(scene.attempts() >= before + 2, "{before}");
    let pushed = scene.blocked();
    // (c) An acknowledgment of two thirds of the window arrives, and the attempt after the
    // receive fills it again; the application phase after that send stages again.
    let acks = scene.deliver(&(20..WINDOW as usize).collect::<Vec<_>>());
    assert_eq!(acks.len(), 1);
    scene.receive(&acks);
    let refilled = scene.blocked();
    // (d) The same acknowledgment again does not free any of the window or make an ACK due.
    let (before, sent) = (scene.attempts(), scene.conn().sent_packets);
    scene.receive(&acks);
    assert_eq!(scene.attempts(), before + 1);
    let conn = scene.conn();
    assert_eq!(conn.sent_packets, sent, "{conn:?}");
    assert!(conn.bytes_in_flight >= conn.cwnd, "{conn:?}");
    [filled, pushed, refilled, scene.blocked()]
}

#[test]
fn cwnd_blocked_counts_writes_and_receives_but_not_application_wakes() {
    assert_eq!(window_checks(false), [1, 1, 2, 3]);
}

#[test]
fn cwnd_blocked_counts_writes_and_receives_but_not_application_wakes_with_kernel_release() {
    assert_eq!(window_checks(true), [1, 1, 2, 3]);
}

#[test]
fn an_attempt_marked_by_a_receive_and_the_application_phase_counts_as_cwnd_blocked() {
    let scene = Window::new(false);
    scene.fill();
    assert_eq!(scene.blocked(), 1);
    scene.serve();
    // Another PING: the receive marks the connection, the session stages on the PING in the
    // application phase that follows, and the attempt after both finds the window full and does
    // not send, since the PING's ACK waits for its timer.
    let sent = scene.conn().sent_packets;
    scene.ping();
    scene.serve();
    assert_eq!(scene.server_state.pings.get(), 2);
    let conn = scene.conn();
    assert_eq!(conn.sent_packets, sent, "{conn:?}");
    assert!(conn.bytes_in_flight >= conn.cwnd, "{conn:?}");
    assert_eq!(scene.blocked(), 2);
}

#[test]
fn a_loss_timer_that_leaves_the_window_full_counts_one_cwnd_blocked_check() {
    let scene = Window::new(false);
    scene.fill();
    scene.serve();
    assert_eq!(scene.blocked(), 1);
    // The client receives the window but its second last datagram and acknowledges the rest at
    // once for the gap, which leaves the missing datagram to the loss timer. The attempt after
    // the receive fills the window again.
    let acks = scene.deliver(&[WINDOW as usize - 2]);
    scene.receive(&acks);
    assert_eq!(scene.blocked(), 2);
    assert_eq!(scene.conn().lost_packets, 0);
    // The reduced window is smaller than what stays in flight after the loss. The loss timer comes
    // due alone, so the attempt that the deadline queues while its loss step waits for the receive
    // phase does not count, and the one after the loss step counts once.
    for _ in 0..10 {
        if scene.conn().lost_packets > 0 {
            break;
        }
        scene.lab.advance(Duration::from_millis(1));
        scene.serve();
    }
    let conn = scene.conn();
    assert_eq!(conn.lost_packets, 1, "{conn:?}");
    assert!(conn.bytes_in_flight >= conn.cwnd, "{conn:?}");
    assert_eq!(scene.blocked(), 3);
}

/// The server's keepalive interval in the [`Window`] scenes that set one, well short of its probe
/// timeout period.
const KEEPALIVE: Duration = Duration::from_millis(10);

#[test]
fn a_keepalive_that_finds_the_window_full_counts_one_cwnd_blocked_check() {
    let scene = Window::with_keepalive(KEEPALIVE);
    scene.fill();
    scene.serve();
    assert_eq!(scene.blocked(), 1);
    // The keepalive comes due before the probe timeout, and its PING waits for the window.
    let before = scene.conn();
    scene.lab.advance(KEEPALIVE + DELAY);
    scene.serve();
    let conn = scene.conn();
    assert!(KEEPALIVE + DELAY < conn.pto_period, "{conn:?}");
    assert_eq!(
        (conn.sent_packets, conn.total_ptos),
        (before.sent_packets, before.total_ptos),
        "{conn:?}"
    );
    assert_eq!(scene.blocked(), 2);
}

#[test]
fn a_keepalive_due_with_a_probe_timeout_counts_apart_from_the_probes() {
    let scene = Window::with_keepalive(KEEPALIVE);
    scene.fill();
    scene.serve();
    assert_eq!(scene.blocked(), 1);
    // The probe timeout passes before the server next runs, so its deadline also runs the
    // keepalive. The attempt after the keepalive, while the loss step waits for the receive
    // phase, finds the window full and counts, and the attempt that sends the probes counts once
    // more.
    let before = scene.conn();
    scene.lab.advance(before.pto_period + DELAY);
    scene.serve();
    let conn = scene.conn();
    assert_eq!(conn.total_ptos, before.total_ptos + 1, "{conn:?}");
    assert!(
        conn.sent_packets > before.sent_packets,
        "the probes leave: {conn:?}"
    );
    assert!(conn.bytes_in_flight >= conn.cwnd, "{conn:?}");
    assert_eq!(scene.blocked(), 3);
}

#[test]
fn a_session_deadline_that_stages_into_a_full_window_does_not_count_as_cwnd_blocked() {
    let scene = Window::new(false);
    scene.fill();
    scene.serve();
    assert_eq!(scene.blocked(), 1);
    // The session's own deadline comes due before the connection's next one, and the session
    // stages more in the `poll_session` that the driver runs for it. That is application work, so
    // the attempt after it finds the window full and does not count. The wake has the driver read
    // the deadline.
    scene
        .server_state
        .deadline
        .set(Some(scene.lab.net.now() + DELAY));
    scene.server_state.wake();
    scene.serve();
    let (attempts, before) = (scene.attempts(), scene.conn());
    scene.lab.advance(DELAY);
    scene.serve();
    let conn = scene.conn();
    assert_eq!(
        scene.server_state.deadline.get(),
        None,
        "the session's deadline came due"
    );
    assert!(DELAY < conn.pto_period, "{conn:?}");
    assert!(scene.attempts() > attempts, "{attempts}");
    assert_eq!(
        (conn.sent_packets, conn.total_ptos),
        (before.sent_packets, before.total_ptos),
        "{conn:?}"
    );
    assert!(conn.bytes_in_flight >= conn.cwnd, "{conn:?}");
    assert_eq!(scene.blocked(), 1);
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

/// Hands the server each of `datagrams` from one lab socket, then settles the lab.
fn inject_all(rig: &Rig, datagrams: impl IntoIterator<Item = Vec<u8>>) {
    inject_all_to(rig, SERVER, datagrams);
}

/// Hands `addr` each of `datagrams` from one lab socket, then settles the lab.
fn inject_all_to(rig: &Rig, addr: SocketAddr, datagrams: impl IntoIterator<Item = Vec<u8>>) {
    for data in datagrams {
        rig.lab.net.inject(
            addr,
            Arrival {
                src: nth_socket(50),
                stride: data.len() as u16,
                data,
            },
        );
    }
    rig.lab.settle();
}

#[test]
fn a_0rtt_datagram_the_endpoint_buffers_or_drops_past_its_ids_limit_is_not_connection_not_found() {
    let rig = Rig::new(Plan::default());
    let early = zero_rtt_like(&unknown_initial());
    let mut handshake = early.clone();
    handshake[0] = 0xe0;
    // The endpoint buffers 20 datagrams for an ID and drops a 21st.
    inject_all(
        &rig,
        std::iter::repeat_n(early, 21).chain(std::iter::once(handshake)),
    );
    assert_eq!(
        rig.take_server().counters.connection_not_found,
        1,
        "only the Handshake packet"
    );
}

/// Returns a 0-RTT packet for an unknown connection ID that starts with `id`.
fn unknown_zero_rtt(id: u8) -> Vec<u8> {
    let mut datagram = zero_rtt_like(&unknown_initial());
    // A long header's destination connection ID starts at offset 6.
    datagram[6] = id;
    datagram
}

#[test]
fn an_evicted_connection_id_counts_one_prune_and_a_replayed_one_none() {
    let rig = Rig::new(Plan::default());
    rig.lab.net.hold(SERVER);
    rig.connect(config(Settings::default()), 0, Some(0));
    rig.lab.settle();
    let initial = rig.lab.net.take_held().remove(0);
    let data = zero_rtt_like(&initial.data);
    let early = Arrival {
        src: initial.src,
        stride: data.len() as u16,
        data,
    };
    // A client's 0-RTT, then its Initial, which replays it.
    for arrival in [early, initial] {
        rig.lab.net.inject(SERVER, arrival);
    }
    rig.lab.settle();
    // Five datagrams for an ID, then one for each of 20 more IDs, the last of which evicts it.
    inject_all(
        &rig,
        std::iter::repeat_n(unknown_zero_rtt(0x11), 5)
            .chain((0..20).map(|n| unknown_zero_rtt(0x40 + n))),
    );
    let counters = rig.take_server().counters;
    assert_eq!(
        (
            counters.zero_rtt_buffered,
            counters.zero_rtt_buffered_pruned
        ),
        (26, 1),
        "each datagram kept, and the evicted ID once"
    );
}

/// Starts a rig whose server is worker 0 of a steering group of two, refusing attempts as
/// `refuse` says, and worker 1 on a second address. Returns them with that address and the
/// datagram of a client's first Initial, which neither worker has received.
fn steered_pair(refuse: fn(usize) -> Option<Refusal>) -> (Rig, Handle, SocketAddr, Vec<u8>) {
    let group = Steering::new(2);
    let rig = Rig::new(Plan {
        steering: Some(Arc::clone(&group)),
        refuse,
        ..Plan::default()
    });
    let other_addr = SocketAddr::from(([127, 0, 0, 1], 444));
    let other = rig.spawn_worker(&group, 1, other_addr);
    rig.lab.net.hold(other_addr);
    rig.connect_to(other_addr, config(Settings::default()), 0, Some(0));
    rig.lab.settle();
    let initial = rig.lab.net.take_held().remove(0).data;
    (rig, other, other_addr, initial)
}

/// Hands `addr` each of `datagrams` from one lab socket, settling the lab after each.
fn inject_each(rig: &Rig, addr: SocketAddr, datagrams: impl IntoIterator<Item = Vec<u8>>) {
    for data in datagrams {
        rig.lab.net.inject(
            addr,
            Arrival {
                src: nth_socket(50),
                stride: data.len() as u16,
                data,
            },
        );
        rig.lab.settle();
    }
}

#[test]
fn a_0rtt_datagram_handed_to_the_worker_its_id_went_to_is_buffered_and_replayed_there() {
    // Worker 0 ignores its first attempt, so it has no connection for the ID it was handed.
    let (rig, other, other_addr, initial) = steered_pair(|n| (n == 0).then_some(Refusal::Ignore));
    // The group's first new connection goes to worker 0, so worker 1 hands it the Initial and
    // records worker 0 for its ID. The 0-RTT packet follows it there, and so does the Initial
    // when it comes again.
    inject_each(
        &rig,
        other_addr,
        [initial.clone(), zero_rtt_like(&initial), initial],
    );
    assert_eq!(other.stats().steered_out, 3);
    assert_eq!(
        rig.attempts.get(),
        2,
        "worker 0 is asked about both Initials"
    );
    let (zero, one) = (rig.take_server().counters, take(&other).counters);
    assert_eq!(
        (zero.zero_rtt_buffered, one.zero_rtt_buffered),
        (1, 0),
        "worker 0 buffers the 0-RTT datagram"
    );
    assert_eq!(
        zero.drops[PacketDrop::DecryptionError0Rtt.index()],
        1,
        "and replays it into the connection it accepts"
    );
}

#[test]
fn the_worker_that_buffered_a_clients_0rtt_keeps_its_initial() {
    let (rig, other, other_addr, initial) = steered_pair(|_| None);
    // The group's first new connection would go to worker 0, but worker 1 buffered its 0-RTT.
    inject_each(&rig, other_addr, [zero_rtt_like(&initial), initial]);
    assert_eq!(rig.attempts.get(), 0, "worker 0 is not asked");
    assert_eq!(other.stats().steered_out, 0);
    let counters = take(&other).counters;
    assert_eq!(
        (
            counters.zero_rtt_buffered,
            counters.drops[PacketDrop::DecryptionError0Rtt.index()]
        ),
        (1, 1),
        "worker 1 buffers the 0-RTT datagram and replays it into the connection it accepts"
    );
}

/// Returns each connection ID that `handle`'s steering member remembers and the worker it went
/// to, oldest first.
fn handoffs(handle: &Handle) -> Vec<(ConnectionId, u16)> {
    handle.core().expect("the driver runs").handoffs()
}

/// Returns the destination connection ID of `initial`, a client's first Initial.
fn dcid_of(initial: &[u8]) -> ConnectionId {
    // A long header: the destination connection ID's length at offset 5, the ID from 6.
    ConnectionId::new(&initial[6..6 + usize::from(initial[5])]).expect("a connection ID")
}

/// Returns a 0-RTT packet for the `n`-th of many connection IDs the server does not know.
fn nth_unknown_zero_rtt(n: u16) -> Vec<u8> {
    let mut datagram = zero_rtt_like(&unknown_initial());
    // A long header's destination connection ID starts at offset 6.
    datagram[6..8].copy_from_slice(&n.to_be_bytes());
    datagram
}

#[test]
fn a_buffered_0rtt_datagram_writes_no_handoff_record_and_its_initial_stays_with_it() {
    let (rig, other, other_addr, initial) = steered_pair(|_| None);
    inject_each(&rig, other_addr, [zero_rtt_like(&initial)]);
    let records = handoffs(&other);
    assert!(
        records.is_empty(),
        "worker 1 buffers the 0-RTT datagram and remembers nothing for it: {records:?}"
    );
    // The group's first new connection would go to worker 0, but worker 1's endpoint holds the
    // Initial's 0-RTT.
    inject_each(&rig, other_addr, [initial.clone()]);
    assert_eq!(rig.attempts.get(), 0, "worker 0 is not asked");
    assert_eq!(other.stats().steered_out, 0);
    assert_eq!(
        handoffs(&other),
        [(dcid_of(&initial), 1)],
        "the Initial, kept here, records worker 1 as any Initial a worker keeps does"
    );
    let counters = take(&other).counters;
    assert_eq!(
        (
            counters.zero_rtt_buffered,
            counters.drops[PacketDrop::DecryptionError0Rtt.index()]
        ),
        (1, 1),
        "worker 1 replays the 0-RTT datagram into the connection it accepts"
    );
}

#[test]
fn a_flood_of_0rtt_headers_leaves_the_handoff_records_that_keep_a_client_hello_together() {
    let group = Steering::new(2);
    let rig = Rig::new(Plan {
        steering: Some(Arc::clone(&group)),
        ..Plan::default()
    });
    let other_addr = SocketAddr::from(([127, 0, 0, 1], 444));
    let other = rig.spawn_worker(&group, 1, other_addr);
    rig.lab.net.hold(other_addr);
    let (session, _, _) = Watched::new(&rig.lab.net, 0, Some(0));
    rig.client
        .connect(
            other_addr,
            ServerName::try_from("localhost").expect("a name"),
            client_config_offering(&[&[b'x'; 200][..]; 5]),
            ConnOptions {
                transport: Some(config(Settings::default())),
            },
            session,
        )
        .expect("the client connects");
    rig.lab.settle();
    let hello: Vec<Vec<u8>> = rig
        .lab
        .net
        .take_held()
        .into_iter()
        .map(|arrival| arrival.data)
        .collect();
    assert_eq!(hello.len(), 2, "the ClientHello takes two datagrams");
    // The group's first new connection goes to worker 0, so worker 1 hands it the first datagram
    // and records worker 0 for its ID.
    inject_each(&rig, other_addr, [hello[0].clone()]);
    let held = (dcid_of(&hello[0]), 0);
    assert_eq!(handoffs(&other), [held]);

    // 0-RTT headers for more new IDs than a worker remembers, each of which worker 1 buffers.
    let flood = u16::try_from(HANDOFFS + 1).expect("should fit: 4,097");
    inject_all_to(&rig, other_addr, (0..flood).map(nth_unknown_zero_rtt));
    assert_eq!(
        take(&other).counters.zero_rtt_buffered,
        u64::from(flood),
        "worker 1 buffers each header"
    );
    let records = handoffs(&other);
    assert_eq!(
        (records.len(), records.contains(&held)),
        (1, true),
        "the flood writes no record and leaves worker 0's"
    );

    // The group's counter would now pick worker 1, but the record sends the second datagram to
    // the worker that has the first.
    inject_each(&rig, other_addr, [hello[1].clone()]);
    assert_eq!(other.stats().steered_out, 2);
    assert_eq!(rig.attempts.get(), 1, "worker 0 is asked once");
}

#[test]
fn an_initial_whose_0rtt_its_worker_evicted_is_steered_as_any_new_initial() {
    let (rig, other, other_addr, initial) = steered_pair(|_| None);
    // Worker 1 buffers the client's 0-RTT datagram, then one for each of 20 other IDs, the last of
    // which evicts it.
    inject_each(
        &rig,
        other_addr,
        std::iter::once(zero_rtt_like(&initial)).chain((0..20).map(nth_unknown_zero_rtt)),
    );
    assert_eq!(take(&other).counters.zero_rtt_buffered_pruned, 1);
    let records = handoffs(&other);
    assert!(
        records.is_empty(),
        "nothing remembers the evicted ID: {records:?}"
    );
    // The group's first new connection goes to worker 0.
    inject_each(&rig, other_addr, [initial.clone()]);
    assert_eq!(other.stats().steered_out, 1);
    assert_eq!(rig.attempts.get(), 1, "worker 0 is asked");
    assert_eq!(handoffs(&other), [(dcid_of(&initial), 0)]);
}

#[test]
fn an_initial_kept_with_its_0rtt_keeps_the_clients_next_initial_after_an_eviction() {
    let group = Steering::new(2);
    let rig = Rig::new(Plan {
        steering: Some(Arc::clone(&group)),
        limits: Limits {
            handshakes: 1,
            ..Limits::default()
        },
        ..Plan::default()
    });
    let other = rig.spawn_worker(&group, 1, SocketAddr::from(([127, 0, 0, 1], 444)));
    rig.lab.net.hold(SERVER);
    rig.connect(config(Settings::default()), 0, Some(0));
    rig.connect(config(Settings::default()), 0, Some(0));
    rig.lab.settle();
    let [first, initial] = <[Arrival; 2]>::try_from(rig.lab.net.take_held())
        .unwrap_or_else(|held| panic!("two clients' Initials, not {}", held.len()))
        .map(|arrival| arrival.data);
    // In one batch: a first client's Initial, which takes the turn's one connection attempt and
    // the group's first new connection; a second client's 0-RTT datagram and Initial, which waits
    // for the next turn; 0-RTT datagrams for 20 other IDs, which evict the second client's; and
    // the second client's Initial again, which the group's counter would send to worker 1.
    inject_all(
        &rig,
        [first, zero_rtt_like(&initial), initial.clone()]
            .into_iter()
            .chain((0..20).map(nth_unknown_zero_rtt))
            .chain([initial]),
    );
    assert_eq!(rig.take_server().counters.zero_rtt_buffered_pruned, 1);
    assert_eq!(
        rig.server.stats().steered_out,
        0,
        "the record the second client's Initial wrote as it stayed with its 0-RTT keeps its next \
         Initial here"
    );
    assert_eq!(other.stats().steered_in, 0);
    assert_eq!(rig.attempts.get(), 2, "worker 0 accepts both clients");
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
            pacing: controller == CongestionControl::Bbr3,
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
