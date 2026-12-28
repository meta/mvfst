/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Running either side on Roxygen workers, each with one endpoint driver, on the event loop
//! `--host_loop` chooses: one worker for the client, and `--num_server_worker` for the server.

use std::cell::RefCell;
use std::fmt;
use std::io;
use std::io::Write;
use std::mem;
use std::net::SocketAddr;
use std::net::ToSocketAddrs;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use mvfstr_driver::DriverError;
use mvfstr_driver::EndpointDriver;
use mvfstr_driver::EndpointDriverBuilder;
use mvfstr_driver::EndpointHandle;
use mvfstr_driver::HostTimers;
use mvfstr_driver::QuicApplication;
use mvfstr_driver::StatsBlock;
use mvfstr_driver::StatsDelta;
use mvfstr_driver::WorkBudget;
use mvfstr_io::Backend;
use mvfstr_io::HostBackend;
use mvfstr_io::HostOptions;
use mvfstr_io::ManualHost;
use mvfstr_io::MmsgBackend;
use mvfstr_io::MmsgOptions;
use mvfstr_io::TxCaps;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::CloseReason;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::EndpointConfig;
use mvfstr_proto::ServerConfig;
use mvfstr_proto::TransportConfig;
use roxygen_runtime::tokio_host::ManagedWorker;
use roxygen_runtime::tokio_host::ManagedWorkerError;
use roxygen_runtime::worker::WorkerContext;
use rustls::pki_types::ServerName;

use crate::client::ClientApp;
use crate::client::ClientSession;
use crate::client::ConnReport;
use crate::client::Outcome;
use crate::config;
use crate::config::SERVER_NAME;
use crate::config::SetupError;
use crate::flags::FlagError;
use crate::flags::Flags;
use crate::flags::HandshakeKind;
use crate::flags::HostLoop;
use crate::flags::Mode;
use crate::flags::Tap;
use crate::handshake::HandshakeApp;
use crate::handshake::HandshakeOutcome;
use crate::handshake::HandshakeServerTally;
use crate::handshake::HandshakeSession;
use crate::handshake::HandshakeTally;
use crate::manual::ManualWorker;
use crate::manual::io_host;
use crate::pin;
use crate::report::ConnTally;
use crate::report::Measurement;
use crate::report::WriteMode;
use crate::report::client_stats_line;
use crate::report::closed_line;
use crate::report::server_summary_line;
use crate::report::startup_line;
use crate::report::summary_line;
use crate::server::Closed;
use crate::server::CountingMeter;
use crate::server::Driver;
use crate::server::MakeHost;
use crate::server::ServerApp;
use crate::server::ServerCounters;
use crate::server::Settings;
use crate::server::rustls_host;
use crate::signal::SignalSet;

/// The capacity of a worker's command queue; each side submits a few commands at a time.
const WORKER_COMMANDS: usize = 64;

/// The most workers a server runs: the most an endpoint config allows, and mvfst's cap.
const MAX_WORKERS: usize = 256;

/// How long the client waits for its closed connection to drain before stopping its worker.
const DRAIN_WAIT: Duration = Duration::from_secs(1);

/// The most connections that closed early a client names one by one; a line with their total
/// follows.
const LISTED_CLOSES: usize = 10;

/// The fastest the server is taken to pace, in bytes per second, when sizing for `--txtime`:
/// 10 Gbit/s, for one connection and for all of them on the socket. That is above a 1 Gbit/s
/// connection paced at BBR's Startup gain of 2.77.
const TOP_PACING_RATE: u128 = 10_000_000_000 / 8;

/// Nanoseconds per second.
const NANOS_PER_SEC: u128 = 1_000_000_000;

/// The connections the server's send buffer has room for, each with one run beyond the horizon.
const SIZED_CONNECTIONS: usize = 16;

/// Takes what the driver of a server counts, as [`EndpointHandle::take_stats`] does.
type TakeStats = Box<dyn Fn(&mut StatsDelta)>;

/// Opens a connection of a handshake client.
type ConnectNext = Box<dyn Fn(HandshakeSession) -> Result<(), String>>;

thread_local! {
    /// Takes the counts of the server driver that tperf runs on this worker.
    static SERVER_STATS: RefCell<Option<TakeStats>> = const { RefCell::new(None) };
    /// Opens the connections of the handshake client that tperf runs on this worker.
    static HANDSHAKE_CLIENT: RefCell<Option<ConnectNext>> = const { RefCell::new(None) };
}

/// The worker of one side, on the event loop `--host_loop` chooses.
enum Worker {
    Tokio(ManagedWorker),
    Manual(ManualWorker),
}

impl Worker {
    fn new(host_loop: HostLoop) -> Result<Self, RunError> {
        Ok(match host_loop {
            HostLoop::Tokio => Self::Tokio(ManagedWorker::new(WORKER_COMMANDS)?),
            HostLoop::Manual => {
                Self::Manual(ManualWorker::new(WORKER_COMMANDS).map_err(RunError::Loop)?)
            }
        })
    }

    /// Runs `command` on the worker.
    fn submit(
        &self,
        command: impl FnOnce(&WorkerContext) + Send + 'static,
    ) -> Result<(), RunError> {
        let submitted = match self {
            Self::Tokio(worker) => worker.handle().submit(command),
            Self::Manual(worker) => worker.handle().submit(command),
        };
        submitted.map_err(|_| RunError::WorkerGone)
    }

    /// Stops the worker once its work has drained.
    fn shutdown(self) -> Result<(), RunError> {
        match self {
            Self::Tokio(worker) => Ok(worker.shutdown()?),
            Self::Manual(worker) => worker.shutdown().map_err(RunError::Loop),
        }
    }
}

/// A server running on its own workers until dropped.
pub(crate) struct RunningServer {
    /// In worker order; never empty.
    workers: Vec<Worker>,
    addr: SocketAddr,
    startup: String,
    closed: mpsc::Receiver<Closed>,
    summary: ServerSummary,
    finished: mpsc::Receiver<()>,
}

/// What a server's summary line reads, from any thread.
#[derive(Clone, Debug)]
pub(crate) struct ServerSummary {
    mode: WriteMode,
    counters: Arc<ServerCounters>,
}

impl ServerSummary {
    /// Returns the server's summary line for what it has done so far.
    pub(crate) fn line(&self) -> String {
        server_summary_line(
            self.mode,
            &self.counters.tally(),
            &self.counters.worker_conns(),
        )
    }
}

impl RunningServer {
    /// Returns the address the server listens on.
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the line with the server's sending setup, as its socket took it.
    pub(crate) fn startup_line(&self) -> &str {
        &self.startup
    }

    /// Returns the channel that carries each connection that closes, under `--stats`. The
    /// channel ends when the server's worker stops.
    pub(crate) fn closed_connections(&self) -> &mpsc::Receiver<Closed> {
        &self.closed
    }

    /// Returns the server's summary line for what it has done so far.
    #[cfg(test)]
    pub(crate) fn summary_line(&self) -> String {
        self.summary.line()
    }

    /// Returns the CPUs that each worker's thread may run on, in worker order, as the worker
    /// reads them.
    #[cfg(test)]
    pub(crate) fn worker_cpus(&self) -> Result<Vec<Vec<usize>>, RunError> {
        self.workers
            .iter()
            .map(|worker| {
                let (cpus_tx, cpus) = mpsc::channel();
                worker.submit(move |_| {
                    let _ = cpus_tx.send(pin::allowed_cpus());
                })?;
                cpus.recv()
                    .map_err(|_| RunError::WorkerGone)?
                    .map_err(|error| RunError::Start(error.to_string()))
            })
            .collect()
    }

    /// Returns what reads the server's summary line, which may move to another thread.
    pub(crate) fn summary(&self) -> ServerSummary {
        self.summary.clone()
    }

    /// Returns the channel that carries a message for each connection the server has finished
    /// with, in handshake mode.
    #[cfg(test)]
    pub(crate) fn finished_connections(&self) -> &mpsc::Receiver<()> {
        &self.finished
    }

    /// Returns what the server has counted in handshake mode, as [`handshake_tally`] reads it.
    #[cfg(test)]
    pub(crate) fn handshake_tally(&self) -> Result<HandshakeServerTally, RunError> {
        handshake_tally(&self.workers, &self.summary)
    }

    /// Waits until the server has finished with `conns` connections in handshake mode, or until
    /// one of `signals` arrives, which every thread of the process must block, whichever comes
    /// first. Returns which it was and what the server counted until then.
    pub(crate) fn wait_handshakes(
        self,
        conns: u32,
        signals: SignalSet,
    ) -> Result<(HandshakeStop, HandshakeServerTally), RunError> {
        let Self {
            workers,
            summary,
            finished,
            ..
        } = self;
        let (stop_tx, stop) = mpsc::channel();
        let signalled = stop_tx.clone();
        thread::spawn(move || {
            if let Ok(signal) = signals.wait() {
                let _ = signalled.send(Some(HandshakeStop::Signal(signal)));
            }
        });
        thread::spawn(move || {
            let all = (0..conns).try_for_each(|_| finished.recv()).is_ok();
            // `None` when the worker stopped first.
            let _ = stop_tx.send(all.then_some(HandshakeStop::Finished));
        });
        let stopped = stop.recv().ok().flatten().ok_or(RunError::WorkerGone)?;
        Ok((stopped, handshake_tally(&workers, &summary)?))
    }
}

/// Why a server in handshake mode stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandshakeStop {
    /// It finished with the connections it was to serve.
    Finished,
    /// This signal came first.
    Signal(libc::c_int),
}

/// Returns what the server on `workers` with `summary` has counted in handshake mode: its
/// connections, and what its driver counted of their early data since the last call, read on its
/// worker, the first, since a server in handshake mode runs one. The driver counts a connection
/// whole once it has finished with it.
fn handshake_tally(
    workers: &[Worker],
    summary: &ServerSummary,
) -> Result<HandshakeServerTally, RunError> {
    let worker = workers.first().ok_or(RunError::WorkerGone)?;
    let (counted_tx, counted) = mpsc::channel();
    worker.submit(move |_| {
        let mut delta = StatsDelta::default();
        SERVER_STATS.with(|take| {
            if let Some(take) = take.borrow().as_ref() {
                take(&mut delta);
            }
        });
        let _ = counted_tx.send(delta.counters);
    })?;
    let counters = counted.recv().map_err(|_| RunError::WorkerGone)?;
    Ok(HandshakeServerTally {
        conns: summary.counters.tally().conns,
        zero_rtt_accepted: counters.conn.zero_rtt_accepted,
        zero_rtt_rejected: counters.conn.zero_rtt_rejected,
        buffered_for_keys: counters.buffered_for_keys,
        zero_rtt_buffered: counters.zero_rtt_buffered,
    })
}

impl fmt::Debug for RunningServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningServer")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// A server on a worker that the caller runs, which serves until that worker stops.
pub struct HostedServer {
    addr: SocketAddr,
    startup: String,
    closed: mpsc::Receiver<Closed>,
    counters: Arc<ServerCounters>,
}

impl HostedServer {
    /// Returns the address the server listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the line with the server's sending setup, as its socket took it.
    pub fn startup_line(&self) -> &str {
        &self.startup
    }

    /// Returns the stats line of each connection that closed since the last call, under
    /// `--stats`.
    pub fn closed_lines(&self) -> Vec<String> {
        self.closed
            .try_iter()
            .map(|closed| {
                closed_line(
                    &closed.stats,
                    closed.socket_stops,
                    closed.phase_pacing_wakes,
                    closed.dropped_initials,
                    closed.ack_timestamps_legacy,
                    closed.tap_recv_ts,
                )
            })
            .collect()
    }

    /// Returns the driver's work counts that the server took with its stats since the last call:
    /// its transmit attempts, deadline serves and moves, loss steps, receive batches, empty visits
    /// and receive phases cut short, and its connections' full scans and ACK-only and PING-only
    /// packets. The block's other counts are 0. The server takes the driver's stats as each
    /// connection closes under `--stats`, and as the null drain needs them under `--tap`.
    pub fn take_driver_work(&self) -> StatsBlock {
        self.counters.take_work()
    }
}

impl fmt::Debug for HostedServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostedServer")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// A way to start a hosted server's driver from the builder tperf configured, for a host that sets
/// up each driver it runs, such as one that gives every driver its work budget.
pub trait SpawnDriver {
    /// Starts the driver `builder` describes, on the thread that runs the host's worker.
    fn spawn<A: QuicApplication, B: Backend>(
        self,
        builder: EndpointDriverBuilder<A, B>,
    ) -> Result<EndpointHandle<A, B>, DriverError>;
}

/// A spawner that starts each driver on one worker, as tperf configured it.
struct OnWorker<'a>(&'a WorkerContext);

impl SpawnDriver for OnWorker<'_> {
    fn spawn<A: QuicApplication, B: Backend>(
        self,
        builder: EndpointDriverBuilder<A, B>,
    ) -> Result<EndpointHandle<A, B>, DriverError> {
        builder.spawn(self.0)
    }
}

/// Starts a server configured by `flags`, which must be a server's, on `worker`, from the
/// worker's thread. `open` returns the server's socket and the timers its driver paces with, for
/// the address and the socket settings that the flags give.
pub fn start_hosted_server<B: Backend>(
    worker: &WorkerContext,
    flags: &Flags,
    open: impl FnOnce(SocketAddr, &MmsgOptions) -> io::Result<(B, HostTimers)>,
) -> Result<HostedServer, RunError> {
    start_hosted_server_with(flags, open, OnWorker(worker))
}

/// Starts a server as [`start_hosted_server`] does, but with its driver started by `spawn`, on
/// the thread that runs the host's worker.
pub fn start_hosted_server_with<B: Backend>(
    flags: &Flags,
    open: impl FnOnce(SocketAddr, &MmsgOptions) -> io::Result<(B, HostTimers)>,
    spawn: impl SpawnDriver,
) -> Result<HostedServer, RunError> {
    if flags.mode != Mode::Server {
        return Err(RunError::Start(
            "a hosted server needs server flags".to_owned(),
        ));
    }
    if flags.num_server_worker != 1 {
        return Err(RunError::Start(
            "a hosted server runs on one worker, so it takes only --num_server_worker=1".to_owned(),
        ));
    }
    let setup = ServerSetup::new(flags, 1)?;
    let counters = setup.settings.counters();
    let (backend, timers) = open(setup.addr, &backend_options(flags))
        .map_err(|error| RunError::Start(error.to_string()))?;
    let (addr, caps, _) = spawn_server(
        spawn,
        setup.endpoint,
        setup.settings,
        setup.segments,
        setup.host,
        |builder| builder.serve(backend, setup.server).host_timers(timers),
    )
    .map_err(RunError::Start)?;
    Ok(HostedServer {
        addr,
        startup: startup_line(
            &setup.transport,
            setup.build_horizon,
            &caps,
            flags.initial_rtt_ms,
            flags.release_hold,
        ),
        closed: setup.closed,
        counters,
    })
}

/// The parts of a server that its flags give, built before its driver starts.
struct ServerSetup {
    addr: SocketAddr,
    endpoint: Arc<EndpointConfig>,
    build_horizon: Duration,
    server: Arc<ServerConfig>,
    transport: Arc<TransportConfig>,
    settings: Settings,
    segments: u16,
    closed: mpsc::Receiver<Closed>,
    summary: ServerSummary,
    finished: mpsc::Receiver<()>,
    /// Under `--tls_backend=external`, what makes the TLS host of the server's driver.
    host: Option<MakeHost>,
}

impl ServerSetup {
    /// Builds the parts of a server of `workers` workers.
    fn new(flags: &Flags, workers: u16) -> Result<Self, RunError> {
        let addr = resolve(flags)?;
        let endpoint = config::endpoint_config(flags)?;
        let build_horizon = endpoint.build_horizon();
        let (server, host_tls) = config::server_config(flags)?;
        let transport = Arc::clone(server.transport());
        let (closed_tx, closed) = mpsc::channel();
        let (finished_tx, finished) = mpsc::channel();
        let settings = Settings::new(flags, closed_tx, finished_tx).with_workers(workers);
        let summary = ServerSummary {
            mode: write_mode(flags),
            counters: settings.counters(),
        };
        let host = host_tls.map(|tls| rustls_host(tls, &summary.counters));
        Ok(Self {
            addr,
            endpoint,
            build_horizon,
            server,
            transport,
            settings,
            segments: max_segments(flags),
            closed,
            summary,
            finished,
            host,
        })
    }
}

/// Starts a server configured by `flags`, as the command line starts it.
#[cfg(test)]
pub(crate) fn start_server(flags: &Flags) -> Result<RunningServer, RunError> {
    start_server_supplied(flags, None, ServerWorkers::resolve(flags)?)
}

/// Returns the workers of a server given `--num_server_worker=requested` whose process may run on
/// `cpus` CPUs: `requested`, or one per CPU for 0, at most `cpus` and at most 256, and at least 1.
pub(crate) fn worker_count(requested: u32, cpus: usize) -> usize {
    uncapped_workers(requested, cpus).clamp(1, MAX_WORKERS)
}

/// Returns [`worker_count`] before its cap of [`MAX_WORKERS`].
fn uncapped_workers(requested: u32, cpus: usize) -> usize {
    match usize::try_from(requested).unwrap_or(usize::MAX) {
        0 => cpus,
        requested => requested.min(cpus),
    }
}

/// The workers of a server and, under `--pin`, the CPU of each.
#[derive(Clone, Debug)]
pub(crate) struct ServerWorkers {
    count: usize,
    cpus: Option<Vec<usize>>,
}

impl ServerWorkers {
    /// Resolves the workers of a server configured by `flags` from the CPUs that the calling
    /// thread may run on, which must be read before anything pins it. Prints a line on stderr
    /// when the cap of 256 workers applies, as mvfst logs a warning.
    pub(crate) fn resolve(flags: &Flags) -> Result<Self, RunError> {
        let allowed = pin::allowed_cpus()
            .map_err(|error| RunError::Start(format!("cannot read the CPUs to run on: {error}")))?;
        let uncapped = uncapped_workers(flags.num_server_worker, allowed.len());
        if uncapped > MAX_WORKERS {
            eprintln!(
                "mvfstr-tperf: the server runs at most {MAX_WORKERS} workers; capping requested \
                 {uncapped}"
            );
        }
        let count = worker_count(flags.num_server_worker, allowed.len());
        let cpus = flags.pin.then(|| pin::worker_cpus(count, &allowed));
        Ok(Self { count, cpus })
    }

    /// Returns the CPU of each worker, in worker order, under `--pin`.
    pub(crate) fn cpus(&self) -> Option<&[usize]> {
        self.cpus.as_deref()
    }
}

/// Starts a server configured by `flags`, which must name the External TLS backend, whose
/// handshakes run on the host that `make_host` makes on the server's worker.
#[cfg(test)]
pub(crate) fn start_server_with_host(
    flags: &Flags,
    make_host: MakeHost,
) -> Result<RunningServer, RunError> {
    start_server_supplied(flags, Some(make_host), ServerWorkers::resolve(flags)?)
}

/// Starts a server configured by `flags` on `workers`, whose External handshakes run on the host
/// that `make_host` makes on the server's worker, if given, and otherwise on tperf's rustls host.
pub(crate) fn start_server_supplied(
    flags: &Flags,
    make_host: Option<MakeHost>,
    workers: ServerWorkers,
) -> Result<RunningServer, RunError> {
    start_server_with(
        flags,
        backend_options(flags),
        make_host,
        workers.count,
        workers.cpus,
    )
}

/// A server worker that has started, with the address and the capabilities of its socket.
type StartedWorker = (Worker, SocketAddr, TxCaps);

/// Starts a server configured by `flags` on `workers` workers, with the socket settings
/// `options`, and with the TLS host `make_host` makes, if given, for `--tls_backend=external`.
/// With `pins`, each worker first pins its own thread to its CPU in that list, in worker order.
///
/// Worker 0 binds `--host` and `--port`, and each later worker binds worker 0's address once the
/// worker before it has reported its own. If a worker fails to start, the server stops those
/// already started and fails with that worker's error. A `--forward_group` other than 0 or the
/// worker count fails before any socket opens.
fn start_server_with(
    flags: &Flags,
    options: MmsgOptions,
    make_host: Option<MakeHost>,
    workers: usize,
    pins: Option<Vec<usize>>,
) -> Result<RunningServer, RunError> {
    let count = u16::try_from(workers.clamp(1, MAX_WORKERS)).unwrap_or(1);
    if flags.forward_group != 0 && flags.forward_group != count {
        return Err(RunError::Flag(FlagError::ForwardGroupNotWorkerCount {
            forward_group: flags.forward_group,
            workers: u32::from(count),
        }));
    }
    let ServerSetup {
        addr,
        endpoint,
        build_horizon,
        server,
        transport,
        settings,
        segments,
        closed,
        summary,
        finished,
        host,
    } = ServerSetup::new(flags, count)?;
    let mut host = make_host.or(host);
    let mut start = |index: u16, addr: SocketAddr| -> Result<StartedWorker, RunError> {
        let worker = Worker::new(flags.host_loop)?;
        if let Some(&cpu) = pins.as_ref().and_then(|cpus| cpus.get(usize::from(index))) {
            worker.submit(move |_| {
                if let Err(error) = pin::pin_to(cpu) {
                    eprintln!("Worker {index} not pinned: {error}");
                }
            })?;
        }
        let (started_tx, started) = mpsc::channel();
        let (endpoint, server) = (Arc::clone(&endpoint), Arc::clone(&server));
        let (settings, options, host) = (settings.of_worker(index), options.clone(), host.take());
        let host_loop = flags.host_loop;
        worker.submit(move |worker| {
            let serve = match host_loop {
                HostLoop::Tokio => serve::<MmsgBackend>,
                HostLoop::Manual => serve::<HostBackend<ManualHost>>,
            };
            let _ = started_tx.send(serve(
                worker, endpoint, settings, addr, server, options, segments, host,
            ));
        })?;
        let (addr, caps) = started
            .recv()
            .map_err(|_| RunError::WorkerGone)?
            .map_err(RunError::Start)?;
        Ok((worker, addr, caps))
    };
    let (first, addr, caps) = start(0, addr)?;
    let mut workers = vec![first];
    for index in 1..count {
        // Dropping the workers started so far stops them.
        let (worker, _, _) = start(index, addr)?;
        workers.push(worker);
    }
    Ok(RunningServer {
        workers,
        addr,
        startup: startup_line(
            &transport,
            build_horizon,
            &caps,
            flags.initial_rtt_ms,
            flags.release_hold,
        ),
        closed,
        summary,
        finished,
    })
}

/// Runs a client configured by `flags` and writes its result lines to `out`.
pub(crate) fn run_client(flags: &Flags, out: &mut impl Write) -> Result<(), RunError> {
    let remote = resolve(flags)?;
    let client = config::client_config(flags, remote.ip())?;
    match flags.handshakes {
        Some(measured) => run_handshakes(flags, measured, remote, client, out),
        None => run_client_with(flags, remote, client, out, &mut io::stderr()).map(drop),
    }
}

/// Runs a client in handshake mode, which connects to `remote` with the config `client`, one
/// connection after another: a warm-up connection that fetches a ticket for a resumption, then
/// `measured` connections. Writes its summary line to `out`. Refuses a `measured` that leaves no
/// room in a `u32` for the warm-up connection as a bad `--handshakes` value, before connecting.
fn run_handshakes(
    flags: &Flags,
    measured: u32,
    remote: SocketAddr,
    client: Arc<ClientConfig>,
    out: &mut impl Write,
) -> Result<(), RunError> {
    let kind = flags.handshake_kind.unwrap_or_default();
    let warmup = u32::from(kind != HandshakeKind::Full);
    let connections = warmup.checked_add(measured).ok_or_else(|| {
        RunError::Flag(FlagError::BadValue {
            flag: "handshakes".to_owned(),
            value: measured.to_string(),
        })
    })?;
    let endpoint = config::endpoint_config(flags)?;
    let options = backend_options(flags);
    let name =
        ServerName::try_from(SERVER_NAME).map_err(|error| RunError::Start(error.to_string()))?;
    let worker = Worker::new(flags.host_loop)?;
    let (started_tx, started) = mpsc::channel();
    let host_loop = flags.host_loop;
    worker.submit(move |worker| {
        let start = match host_loop {
            HostLoop::Tokio => start_handshakes::<MmsgBackend>,
            HostLoop::Manual => start_handshakes::<HostBackend<ManualHost>>,
        };
        let _ = started_tx.send(start(worker, endpoint, options, remote, name, client));
    })?;
    started
        .recv()
        .map_err(|_| RunError::WorkerGone)?
        .map_err(RunError::Start)?;
    let (outcomes_tx, outcomes) = mpsc::channel();
    let mut tally = HandshakeTally::new(kind, warmup);
    let (mut started, mut drained) = (0, 0);
    let mut result = Ok(());
    'conns: for index in 0..connections {
        let session = HandshakeSession::new(outcomes_tx.clone());
        let failed = outcomes_tx.clone();
        worker.submit(move |_| {
            let connected = HANDSHAKE_CLIENT.with(|connect| match connect.borrow().as_ref() {
                Some(connect) => connect(session),
                None => Err("the handshake client has no driver".to_owned()),
            });
            if let Err(error) = connected {
                let _ = failed.send(HandshakeOutcome::NotStarted(error));
            }
        })?;
        started += 1;
        loop {
            match outcomes.recv() {
                Ok(HandshakeOutcome::Answered(handshake)) => {
                    if index >= warmup {
                        tally.add(&handshake);
                    }
                    break;
                }
                Ok(HandshakeOutcome::Drained) => drained += 1,
                Ok(HandshakeOutcome::Closed(reason)) => {
                    result = Err(RunError::Closed(reason));
                    break 'conns;
                }
                Ok(HandshakeOutcome::NotStarted(error)) => {
                    started -= 1;
                    result = Err(RunError::Start(error));
                    break 'conns;
                }
                Err(_) => {
                    result = Err(RunError::WorkerGone);
                    break 'conns;
                }
            }
        }
    }
    if result.is_ok() {
        result = writeln!(out, "{}", tally.line()).map_err(RunError::Output);
    }
    while drained < started
        && let Ok(outcome) = outcomes.recv_timeout(DRAIN_WAIT)
    {
        if matches!(outcome, HandshakeOutcome::Drained) {
            drained += 1;
        }
    }
    worker.shutdown()?;
    result
}

/// Starts the driver of a handshake client on `worker`, on backend `B`, and keeps what opens its
/// connections to `remote` for the commands that open them.
fn start_handshakes<B: TperfBackend>(
    worker: &WorkerContext,
    endpoint: Arc<EndpointConfig>,
    options: MmsgOptions,
    remote: SocketAddr,
    name: ServerName<'static>,
    client: Arc<ClientConfig>,
) -> Result<(), String> {
    let driver = EndpointDriver::<_, B>::builder(endpoint, HandshakeApp)
        .backend_options(B::options(options))
        .spawn(worker)
        .map_err(|error| error.to_string())?;
    let connect = move |session| {
        driver
            .connect(
                remote,
                name.clone(),
                Arc::clone(&client),
                ConnOptions::default(),
                session,
            )
            .map(drop)
            .map_err(|error| error.to_string())
    };
    HANDSHAKE_CLIENT.with(|slot| *slot.borrow_mut() = Some(Box::new(connect)));
    Ok(())
}

/// Runs a client that connects to `remote` with the config `client` and every other setting from
/// `flags`, writes its result lines to `out` and the connections that close early to `err`, and
/// returns what each of its measured connections received. A connection that closes before its
/// window does counts as failed, and the others are still measured; the run fails, with the first
/// close's reason, only when none measured.
fn run_client_with(
    flags: &Flags,
    remote: SocketAddr,
    client: Arc<ClientConfig>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<Vec<ConnTally>, RunError> {
    let endpoint = config::endpoint_config(flags)?;
    let options = backend_options(flags);
    let name =
        ServerName::try_from(SERVER_NAME).map_err(|error| RunError::Start(error.to_string()))?;
    let duration_secs = flags.duration_secs;
    let conns = usize::try_from(flags.num_conns).unwrap_or(usize::MAX);
    let object_size =
        matches!(write_mode(flags), WriteMode::Paced { .. }).then_some(flags.object_size);
    let latency_clock = flags.latency_clock;
    let worker = Worker::new(flags.host_loop)?;
    let (outcomes_tx, outcomes) = mpsc::channel();
    let (started_tx, started) = mpsc::channel();
    let host_loop = flags.host_loop;
    worker.submit(move |worker| {
        let connect = match host_loop {
            HostLoop::Tokio => connect::<MmsgBackend>,
            HostLoop::Manual => connect::<HostBackend<ManualHost>>,
        };
        let sessions = (0..conns)
            .map(|index| {
                ClientSession::new(
                    index,
                    duration_secs,
                    object_size,
                    latency_clock,
                    outcomes_tx.clone(),
                )
            })
            .collect();
        let _ = started_tx.send(connect(
            worker, endpoint, options, remote, name, client, sessions,
        ));
    })?;
    started
        .recv()
        .map_err(|_| RunError::WorkerGone)?
        .map_err(RunError::Start)?;
    // A connection drains after it reports, possibly before another one reports.
    let mut drained = 0;
    let mut measured = Vec::with_capacity(conns);
    let mut failed = 0;
    let mut first_close = None;
    // A report that cannot be written to `err` does not end the run.
    let result = loop {
        if measured.len() + failed == conns {
            if failed > 0 {
                let _ = writeln!(
                    err,
                    "mvfstr-tperf: {failed} of {conns} connections closed early"
                );
            }
            break match first_close {
                Some(reason) if measured.is_empty() => Err(RunError::Closed(reason)),
                _ => write_results(out, flags, &mut measured, failed).map_err(RunError::Output),
            };
        }
        match outcomes.recv() {
            Ok(Outcome::Measured(report)) => measured.push(report),
            Ok(Outcome::Drained) => drained += 1,
            Ok(Outcome::Closed {
                index,
                reason,
                initiator,
            }) => {
                failed += 1;
                if failed <= LISTED_CLOSES {
                    let _ = writeln!(
                        err,
                        "mvfstr-tperf: connection {index} closed early by {initiator:?}: \
                         {reason:?}"
                    );
                }
                first_close.get_or_insert(reason);
            }
            Err(_) => break Err(RunError::WorkerGone),
        }
    };
    while drained < conns
        && let Ok(outcome) = outcomes.recv_timeout(DRAIN_WAIT)
    {
        if matches!(outcome, Outcome::Drained) {
            drained += 1;
        }
    }
    worker.shutdown()?;
    result
}

/// A backend tperf runs an endpoint on.
trait TperfBackend: Backend {
    /// Returns the options that open this backend with the socket settings `mmsg`, on the
    /// worker's thread.
    fn options(mmsg: MmsgOptions) -> Self::Options;
}

impl TperfBackend for MmsgBackend {
    fn options(mmsg: MmsgOptions) -> MmsgOptions {
        mmsg
    }
}

impl TperfBackend for HostBackend<ManualHost> {
    fn options(mmsg: MmsgOptions) -> HostOptions<ManualHost> {
        HostOptions {
            host: io_host(),
            mmsg,
        }
    }
}

/// Starts the server's driver on `worker`, on backend `B`, and returns its address and its
/// socket's capabilities.
fn serve<B: TperfBackend>(
    worker: &WorkerContext,
    endpoint: Arc<EndpointConfig>,
    settings: Settings,
    addr: SocketAddr,
    server: Arc<ServerConfig>,
    options: MmsgOptions,
    segments: u16,
    host: Option<MakeHost>,
) -> Result<(SocketAddr, TxCaps), String> {
    // Opened here as the driver would open it, and given to it, as a forward-only group needs.
    let options = B::options(options);
    let backend = B::bind(addr, &options).map_err(|error| error.to_string())?;
    let (addr, caps, driver) = spawn_server::<B>(
        OnWorker(worker),
        endpoint,
        settings,
        segments,
        host,
        |builder| builder.serve(backend, server).backend_options(options),
    )?;
    SERVER_STATS.with(|take| {
        *take.borrow_mut() = Some(Box::new(move |delta: &mut StatsDelta| {
            if let Some(driver) = driver.get() {
                driver.take_stats(delta);
            }
        }));
    });
    Ok((addr, caps))
}

/// Starts the server's driver with `spawn`, on backend `B`, with the TLS host `host` makes, if
/// given, after `socket` sets up its server socket on the builder, and returns the socket's
/// address and capabilities, and the driver.
fn spawn_server<B: Backend>(
    spawn: impl SpawnDriver,
    endpoint: Arc<EndpointConfig>,
    settings: Settings,
    segments: u16,
    host: Option<MakeHost>,
    socket: impl FnOnce(
        EndpointDriverBuilder<ServerApp<B>, B>,
    ) -> EndpointDriverBuilder<ServerApp<B>, B>,
) -> Result<(SocketAddr, TxCaps, Driver<B>), String> {
    let driver = Driver::<B>::default();
    let budget = settings.work_budget;
    let hold = settings.release_hold;
    let (rx_calls, rx_probe) = (settings.server_rx_calls, settings.rx_probe);
    let (index, workers) = settings.worker;
    let forward_group = settings.forward_group.clone();
    #[cfg(test)]
    let counters = settings.counters();
    let tap = (settings.tap != Tap::Off).then(|| (settings.counters(), Rc::clone(&driver)));
    let meter = settings
        .phase_meter
        .map(|sampling| (CountingMeter::new(settings.counters()), sampling));
    let app = ServerApp::new(settings, Rc::clone(&driver));
    let mut builder = socket(EndpointDriver::<_, B>::builder(endpoint, app))
        .worker(index, workers)
        .max_segments(segments)
        .server_receive_calls(rx_calls)
        .receive_probe(rx_probe);
    if let Some(group) = forward_group {
        #[cfg(test)]
        counters.gave_group(&group);
        builder = builder.steering(group);
    }
    if let Some(slice) = budget {
        builder = builder.work_budget(WorkBudget::per_poll(slice));
    }
    if let Some(hold) = hold {
        builder = builder.release_hold(hold);
    }
    let mut on_waker = None;
    if let Some(make) = host {
        let (host, waker) = make().into_parts();
        builder = builder.tls_host(host);
        on_waker = waker;
    }
    if let Some((counters, driver)) = tap {
        builder = builder.on_tap(move |records, _| counters.drain_tap(records, driver.get()));
    }
    if let Some((meter, sampling)) = meter {
        builder = builder.phase_meter(Box::new(meter), sampling);
    }
    let handle = spawn.spawn(builder).map_err(|error| error.to_string())?;
    if let (Some(set), Some(waker)) = (on_waker, handle.tls_waker()) {
        set(waker);
    }
    let started = handle
        .local_addr()
        .zip(handle.server_caps())
        .ok_or_else(|| "the server driver has no socket".to_owned());
    let _ = driver.set(handle);
    started.map(|(addr, caps)| (addr, caps, driver))
}

/// Starts a client driver on `worker`, on backend `B`, and opens a connection to `remote` for
/// each of `sessions`.
fn connect<B: TperfBackend>(
    worker: &WorkerContext,
    endpoint: Arc<EndpointConfig>,
    options: MmsgOptions,
    remote: SocketAddr,
    name: ServerName<'static>,
    client: Arc<ClientConfig>,
    sessions: Vec<ClientSession>,
) -> Result<(), String> {
    let driver = EndpointDriver::<_, B>::builder(endpoint, ClientApp)
        .backend_options(B::options(options))
        .spawn(worker)
        .map_err(|error| error.to_string())?;
    sessions.into_iter().try_for_each(|session| {
        driver
            .connect(
                remote,
                name.clone(),
                Arc::clone(&client),
                ConnOptions::default(),
                session,
            )
            .map(drop)
            .map_err(|error| error.to_string())
    })
}

/// Writes the result lines for what the connections in `reports` received, which tperf's lines
/// total, then each connection's stats line under `--stats`, then the summary line, which ends
/// with `failed`, the connections that closed early. Returns what each connection received, in
/// the order the connections opened.
fn write_results(
    out: &mut impl Write,
    flags: &Flags,
    reports: &mut [ConnReport],
    failed: usize,
) -> io::Result<Vec<ConnTally>> {
    reports.sort_unstable_by_key(|report| report.index);
    let total = Measurement {
        bytes: reports.iter().map(|report| report.measurement.bytes).sum(),
        duration_secs: flags.duration_secs,
        streams: reports
            .iter()
            .map(|report| report.measurement.streams)
            .sum(),
    };
    for line in total.lines() {
        writeln!(out, "{line}")?;
    }
    if flags.stats {
        for report in reports.iter() {
            writeln!(
                out,
                "{}",
                client_stats_line(&report.stats, &report.received, flags.num_streams)
            )?;
        }
    }
    let tallies: Vec<ConnTally> = reports
        .iter_mut()
        .map(|report| mem::take(&mut report.received))
        .collect();
    // Last, so that parsers of the keys before it keep working.
    writeln!(
        out,
        "{} conns_failed={failed}",
        summary_line(
            write_mode(flags),
            flags.duration_secs,
            flags.num_streams,
            &tallies
        )
    )?;
    Ok(tallies)
}

/// Resolves `--host` and `--port` to the first address they name.
fn resolve(flags: &Flags) -> Result<SocketAddr, RunError> {
    let unresolved = |error| RunError::Resolve {
        host: flags.host.clone(),
        error,
    };
    (flags.host.as_str(), flags.port)
        .to_socket_addrs()
        .map_err(unresolved)?
        .next()
        .ok_or_else(|| unresolved(io::Error::new(io::ErrorKind::NotFound, "no address")))
}

/// Returns what a server writes, and a client reads, with `flags`: objects on a clock under
/// `--object_rate`.
fn write_mode(flags: &Flags) -> WriteMode {
    if flags.object_rate > 0 {
        WriteMode::Paced {
            object_rate: flags.object_rate,
            latency_clock: flags.latency_clock,
        }
    } else {
        WriteMode::Saturate
    }
}

/// Returns the most datagrams one transmit attempt builds: `--writes_per_loop`, with or without
/// GSO, as in mvfst's tperf.
fn max_segments(flags: &Flags) -> u16 {
    flags.writes_per_loop
}

/// Returns the socket settings of either side: transmit slots of the backend's default 1,500 bytes,
/// or of `--max_receive_packet_size` when larger, which hold the largest datagram either side
/// sends, GSO unless `--gso=false`, receive timestamps under `--rx_timestamps`, and on the server
/// under `--txtime`, kernel release with room for the runs its connections build ahead.
fn backend_options(flags: &Flags) -> MmsgOptions {
    let defaults = MmsgOptions::default();
    let mut options = MmsgOptions {
        max_datagram: defaults.max_datagram.max(flags.max_receive_packet_size),
        gso: flags.gso,
        ..defaults
    };
    options.socket.rx_timestamps = flags.rx_timestamps;
    if flags.mode == Mode::Server && flags.txtime {
        options.txtime = true;
        // Room for a wake to build every run due within the horizon, and one more, before the
        // connection stops on the socket; the transmit pool, which sends on its own once full,
        // bounds what waits for the transmit phase's flush.
        let ahead = built_ahead(flags, options.txtime_horizon);
        let run = run_bytes(flags);
        options.max_unsent = options
            .max_unsent
            .max(u32::try_from(ahead + run).unwrap_or(u32::MAX));
        // fq keeps each run charged to the socket until it leaves, up to a horizon later, and a
        // send fails with EAGAIN once the charge reaches SO_SNDBUF. The kernel doubles the value
        // for its skb overhead, after capping it at net.core.wmem_max.
        options.socket.send_buffer = Some(ahead + SIZED_CONNECTIONS * run);
    }
    options
}

/// Returns the bytes one connection builds ahead of its releases when it paces at
/// [`TOP_PACING_RATE`] with the endpoint's build horizon, capped by the socket's release horizon.
fn built_ahead(flags: &Flags, release_horizon: Duration) -> usize {
    let horizon = config::build_horizon(flags).min(release_horizon);
    let bytes = (horizon.as_nanos() * TOP_PACING_RATE).div_ceil(NANOS_PER_SEC);
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

/// Returns the bytes of one run: a maximum pacing burst, `--writes_per_loop`, of the server's
/// largest datagrams.
fn run_bytes(flags: &Flags) -> usize {
    usize::from(flags.writes_per_loop) * usize::from(config::largest_server_datagram(flags))
}

/// Why a run failed.
#[derive(Debug)]
pub enum RunError {
    /// `--host` does not resolve to an address.
    Resolve {
        /// The host.
        host: String,
        /// Why it does not resolve.
        error: io::Error,
    },
    /// The certificate or a config could not be built.
    Setup(SetupError),
    /// The worker could not start or stop.
    Worker(ManagedWorkerError),
    /// The manual loop could not start, or failed.
    Loop(io::Error),
    /// The driver or the connection could not start.
    Start(String),
    /// A connection closed early: in handshake mode one that closed before its answer, otherwise
    /// the first of the client's connections, which all closed before their windows ended.
    Closed(CloseReason),
    /// The worker stopped without reporting.
    WorkerGone,
    /// Writing the result lines failed.
    Output(io::Error),
    /// The server could not block the signals that end it.
    Signals(io::Error),
    /// A signal stopped a server in handshake mode before it finished with its connections.
    Stopped(libc::c_int),
    /// A flag's value cannot run, though it parses.
    Flag(FlagError),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolve { host, error } => write!(f, "cannot resolve {host}: {error}"),
            Self::Setup(error) => write!(f, "setup failed: {error}"),
            Self::Worker(error) => write!(f, "worker failed: {error}"),
            Self::Loop(error) => write!(f, "the manual loop failed: {error}"),
            Self::Start(error) => write!(f, "cannot start: {error}"),
            Self::Closed(reason) => write!(f, "the connection closed early: {reason:?}"),
            Self::WorkerGone => f.write_str("the worker stopped without a result"),
            Self::Output(error) => write!(f, "cannot write the results: {error}"),
            Self::Signals(error) => write!(f, "cannot block SIGINT and SIGTERM: {error}"),
            Self::Stopped(signal) => write!(
                f,
                "signal {signal} stopped the server before it finished with its connections"
            ),
            Self::Flag(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve { error, .. }
            | Self::Loop(error)
            | Self::Output(error)
            | Self::Signals(error) => Some(error),
            Self::Setup(error) => Some(error),
            Self::Worker(error) => Some(error),
            Self::Flag(error) => Some(error),
            Self::Start(_) | Self::Closed(_) | Self::WorkerGone | Self::Stopped(_) => None,
        }
    }
}

impl From<SetupError> for RunError {
    fn from(error: SetupError) -> Self {
        Self::Setup(error)
    }
}

impl From<ManagedWorkerError> for RunError {
    fn from(error: ManagedWorkerError) -> Self {
        Self::Worker(error)
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering as AtomicOrdering;
    use std::task::Context;
    use std::task::Poll;

    use mvfstr_driver::Conn;
    use mvfstr_driver::ConnHandle;
    use mvfstr_driver::ConnInfo;
    use mvfstr_driver::QuicSession;
    use mvfstr_driver::Refusal;
    use mvfstr_driver::SendSink;
    use mvfstr_proto::AppCode;
    use mvfstr_proto::Bytes;
    use mvfstr_proto::ConnEvent;
    use mvfstr_proto::ConnStats;
    use mvfstr_proto::StreamId;
    use mvfstr_proto::StreamReady;
    use mvfstr_proto::TlsConnId;
    use mvfstr_proto::TlsHost;
    use mvfstr_proto::TlsInput;
    use mvfstr_proto::TlsPoll;
    use mvfstr_proto::TlsStep;
    use mvfstr_proto::tap::WRITES_ACK_SAMPLES;
    use mvfstr_tls::testing::RustlsHost;
    use rustls::time_provider::DefaultTimeProvider;

    use super::*;
    use crate::flags::CidFormat;
    use crate::flags::LatencyClock;
    use crate::flags::QuicVersion;
    use crate::flags::TlsBackend;
    use crate::object::HEADER_LEN;
    use crate::report;
    use crate::report::format_g;
    use crate::server::ExternalTlsHost;
    use crate::server::ServerSession;

    /// Returns flags for a `mode` side on IPv4 loopback at `port`, 0 for an ephemeral port.
    fn loopback(mode: Mode, port: u16) -> Flags {
        Flags {
            mode,
            host: "127.0.0.1".to_owned(),
            port,
            ..Flags::default()
        }
    }

    /// Runs a client against `server` with `flags` and returns what it printed.
    fn client_output(server: &RunningServer, flags: Flags) -> String {
        let mut out = Vec::new();
        run_client(
            &Flags {
                port: server.addr().port(),
                ..flags
            },
            &mut out,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Returns the value of `name` in the server's summary `line`, if the line has it.
    fn summary_field(line: &str, name: &str) -> Option<u64> {
        line.split_whitespace()
            .find_map(|field| field.strip_prefix(name)?.strip_prefix('=')?.parse().ok())
    }

    #[test]
    fn a_server_with_the_tap_on_drains_records_and_reports_them() {
        for tap in [Tap::Recovery, Tap::Send, Tap::AckSample, Tap::Off] {
            let server = start_server(&Flags {
                tap,
                ..loopback(Mode::Server, 0)
            })
            .unwrap();
            client_output(
                &server,
                Flags {
                    duration_secs: 1,
                    ..loopback(Mode::Client, 0)
                },
            );
            let line = server.summary_line();
            let field = |name| summary_field(&line, name);
            if tap == Tap::Off {
                assert_eq!(field("tap_records"), None, "{line}");
                continue;
            }
            let records = field("tap_records").unwrap_or_else(|| panic!("{tap:?}: {line}"));
            let bytes = field("tap_bytes").unwrap_or_default();
            let high_water = field("tap_high_water").unwrap_or_default();
            if tap == Tap::AckSample && !WRITES_ACK_SAMPLES {
                assert_eq!((records, bytes, high_water), (0, 0, 0), "{tap:?}: {line}");
            } else {
                assert!(records > 0 && bytes > records, "{tap:?}: {line}");
                assert!(high_water > 0 && high_water <= bytes, "{tap:?}: {line}");
            }
            assert_eq!(field("tap_overflows"), Some(0), "{tap:?}: {line}");
            // The connection may still be closing, so its counters may not have come yet.
            for name in ["tap_late_starts", "tap_step_log_high_water"] {
                assert!(field(name).is_some(), "{name}: {line}");
            }
        }
    }

    #[test]
    fn a_one_second_loopback_run_moves_bytes_and_prints_mvfst_tperfs_lines() {
        let server = start_server(&loopback(Mode::Server, 0)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..loopback(Mode::Client, 0)
            },
        );
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(parsed.bytes > 0, "{output}");
        assert_eq!((parsed.duration_secs, parsed.streams), (1, 1), "{output}");
        let overall = parsed.bytes as f64 / 131_072.0;
        assert_eq!(format_g(parsed.overall), format_g(overall), "{output}");
        assert_eq!(format_g(parsed.per_stream), format_g(overall), "{output}");
        assert!(
            !output.contains("Stats:"),
            "no stats line without --stats: {output}"
        );
    }

    #[test]
    fn a_server_hosted_on_a_worker_the_caller_runs_serves_a_client() {
        let worker = ManagedWorker::new(WORKER_COMMANDS).unwrap();
        let (started_tx, started) = mpsc::channel();
        worker
            .handle()
            .submit(move |context| {
                let open = |addr, options: &MmsgOptions| {
                    Ok((MmsgBackend::bind(addr, options)?, HostTimers::tokio()))
                };
                let client = start_hosted_server(context, &loopback(Mode::Client, 0), open);
                let server = start_hosted_server(
                    context,
                    &Flags {
                        stats: true,
                        ..loopback(Mode::Server, 0)
                    },
                    open,
                );
                let _ = started_tx.send((client.err().map(|error| error.to_string()), server));
            })
            .unwrap();
        let (client, server) = started.recv().unwrap();
        assert_eq!(
            client.as_deref(),
            Some("cannot start: a hosted server needs server flags")
        );
        let server = server.unwrap();
        assert!(
            server.startup_line().starts_with("Server: "),
            "{}",
            server.startup_line()
        );
        let mut out = Vec::new();
        run_client(
            &Flags {
                duration_secs: 1,
                port: server.addr().port(),
                ..loopback(Mode::Client, 0)
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(parsed.bytes > 0, "{output}");
        let closed = server
            .closed
            .recv_timeout(Duration::from_secs(10))
            .expect("the closed connection's counters");
        let line = closed_line(
            &closed.stats,
            closed.socket_stops,
            closed.phase_pacing_wakes,
            closed.dropped_initials,
            closed.ack_timestamps_legacy,
            closed.tap_recv_ts,
        );
        assert!(line.contains(" socket_stops="), "{line}");
        assert_eq!(
            server.closed_lines(),
            Vec::<String>::new(),
            "one connection"
        );
    }

    /// A spawner that starts each driver on a worker as tperf configured it, and counts them.
    struct Counting<'a>(&'a WorkerContext, Rc<std::cell::Cell<u32>>);

    impl SpawnDriver for Counting<'_> {
        fn spawn<A: QuicApplication, B: Backend>(
            self,
            builder: EndpointDriverBuilder<A, B>,
        ) -> Result<EndpointHandle<A, B>, DriverError> {
            self.1.set(self.1.get() + 1);
            builder.spawn(self.0)
        }
    }

    #[test]
    fn a_hosted_server_starts_its_driver_through_the_spawner_it_is_given() {
        let worker = ManagedWorker::new(WORKER_COMMANDS).unwrap();
        let (started_tx, started) = mpsc::channel();
        worker
            .handle()
            .submit(move |context| {
                let spawned = Rc::new(std::cell::Cell::new(0));
                let open = |addr, options: &MmsgOptions| {
                    Ok((MmsgBackend::bind(addr, options)?, HostTimers::tokio()))
                };
                let server = start_hosted_server_with(
                    &loopback(Mode::Server, 0),
                    open,
                    Counting(context, Rc::clone(&spawned)),
                );
                let _ = started_tx.send((server.is_ok(), spawned.get()));
            })
            .unwrap();
        assert_eq!(
            started.recv().unwrap(),
            (true, 1),
            "the one driver, through the spawner"
        );
    }

    #[test]
    fn a_server_on_the_manual_loop_serves_clients_on_either_loop() {
        let server = start_server(&Flags {
            stats: true,
            host_loop: HostLoop::Manual,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        for host_loop in [HostLoop::Manual, HostLoop::Tokio] {
            let output = client_output(
                &server,
                Flags {
                    duration_secs: 1,
                    host_loop,
                    ..loopback(Mode::Client, 0)
                },
            );
            let parsed = report::parse(&output)
                .unwrap_or_else(|| panic!("{host_loop:?}: no result lines in {output:?}"));
            assert!(parsed.bytes > 0, "{host_loop:?}: {output}");
            let Closed { stats, .. } = server
                .closed_connections()
                .recv_timeout(Duration::from_secs(10))
                .expect("the closed connection's counters");
            assert!(
                stats.sent_packets > 0 && stats.recv_packets > 0,
                "{host_loop:?}: {stats:?}"
            );
        }
    }

    #[test]
    fn a_server_with_a_forward_only_group_of_its_one_worker_serves_on_either_loop() {
        for host_loop in [HostLoop::Tokio, HostLoop::Manual] {
            for forward_group in [1, 0] {
                let case = format!("{host_loop:?}, --forward_group={forward_group}");
                let server = start_server(&Flags {
                    cid_format: CidFormat::V2,
                    forward_group,
                    host_loop,
                    ..loopback(Mode::Server, 0)
                })
                .unwrap_or_else(|error| panic!("{case}: {error}"));
                let output = client_output(
                    &server,
                    Flags {
                        duration_secs: 1,
                        host_loop,
                        ..loopback(Mode::Client, 0)
                    },
                );
                let parsed = report::parse(&output)
                    .unwrap_or_else(|| panic!("{case}: no result lines in {output:?}"));
                assert!(parsed.bytes > 0, "{case}: {output}");
            }
        }
    }

    #[test]
    fn a_server_whose_handshakes_run_on_an_external_tls_host_moves_bytes() {
        let server = start_server(&Flags {
            tls_backend: TlsBackend::External,
            stats: true,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..loopback(Mode::Client, 0)
            },
        );
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(parsed.bytes > 0, "{output}");
        let Closed { stats, .. } = server
            .closed_connections()
            .recv_timeout(Duration::from_secs(10))
            .expect("the server reports the closed connection");
        assert!(stats.sent_packets > 0);
    }

    #[test]
    fn an_mvfst_client_without_alpn_needs_the_compat_mode() {
        let mvfst_client = Flags {
            duration_secs: 1,
            quic_version: QuicVersion::Mvfst,
            ..loopback(Mode::Client, 0)
        };
        let server = start_server(&loopback(Mode::Server, 0)).unwrap();
        let output = client_output(&server, mvfst_client.clone());
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(parsed.bytes > 0, "{output}");

        let strict = start_server(&Flags {
            compat_mvfst: false,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let refused = run_client(
            &Flags {
                port: strict.addr().port(),
                ..mvfst_client
            },
            &mut Vec::new(),
        );
        assert!(
            matches!(
                refused,
                Err(RunError::Closed(CloseReason::Transport { .. }))
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn streams_that_end_are_replaced_and_counted() {
        let server = start_server(&Flags {
            num_streams: 2,
            bytes_per_stream: 100_000,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..loopback(Mode::Client, 0)
            },
        );
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(parsed.streams > 2, "{output}");
        let per_stream = (parsed.bytes / parsed.streams) as f64 / 131_072.0;
        assert_eq!(
            format_g(parsed.per_stream),
            format_g(per_stream),
            "{output}"
        );
    }

    #[test]
    fn streams_owed_at_the_clients_stream_limit_open_once_it_allows_more() {
        // The client takes 16 server streams at a time, and the server's streams of one byte all
        // end at once, so their replacements wait for the client's MAX_STREAMS.
        const LIMIT: u32 = 16;
        let server = start_server(&Flags {
            num_streams: LIMIT,
            bytes_per_stream: 1,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let flags = Flags {
            duration_secs: 1,
            port: server.addr().port(),
            ..loopback(Mode::Client, 0)
        };
        let tperf = config::client_config(&flags, server.addr().ip()).unwrap();
        let client = ClientConfig::builder(tperf.tls().clone())
            .transport(
                TransportConfig::builder()
                    .max_streams_uni(LIMIT.into())
                    .build()
                    .unwrap(),
            )
            .versions(tperf.versions().to_vec())
            .alpn(tperf.alpn())
            .build()
            .unwrap();
        let mut out = Vec::new();
        run_client_with(&flags, server.addr(), client, &mut out, &mut io::sink()).unwrap();
        let output = String::from_utf8(out).unwrap();
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(parsed.streams > u64::from(LIMIT), "{output}");
    }

    #[test]
    fn the_server_reports_closed_connections_only_under_stats() {
        let server = start_server(&Flags {
            stats: true,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let client = Flags {
            duration_secs: 1,
            ..loopback(Mode::Client, 0)
        };
        client_output(&server, client.clone());
        let Closed { stats, .. } = server
            .closed_connections()
            .recv_timeout(Duration::from_secs(10))
            .expect("the closed connection's counters");
        assert!(
            stats.sent_packets > 0 && stats.recv_packets > 0,
            "{stats:?}"
        );

        // The server has received the close by the time the client has drained.
        let quiet = start_server(&loopback(Mode::Server, 0)).unwrap();
        client_output(&quiet, client);
        let report = quiet.closed_connections().try_recv();
        assert_eq!(report, Err(mpsc::TryRecvError::Empty));
    }

    #[test]
    fn a_closed_connection_comes_with_the_server_sockets_stops() {
        // With room for one datagram built and not yet sent, every transmit attempt that has
        // more to send stops on the socket after its first datagram.
        let flags = Flags {
            stats: true,
            ..loopback(Mode::Server, 0)
        };
        let options = MmsgOptions {
            max_unsent: 1500,
            ..backend_options(&flags)
        };
        let server = start_server_with(&flags, options, None, 1, None).unwrap();
        client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..loopback(Mode::Client, 0)
            },
        );
        let closed = server
            .closed_connections()
            .recv_timeout(Duration::from_secs(10))
            .expect("the closed connection");
        assert!(closed.socket_stops > 0, "{closed:?}");
    }

    #[test]
    fn writes_per_loop_caps_a_transmit_attempt_with_or_without_gso() {
        assert_eq!(max_segments(&Flags::default()), 44);
        let flags = Flags {
            writes_per_loop: 8,
            ..Flags::default()
        };
        assert_eq!(max_segments(&flags), 8);
        let no_gso = Flags {
            gso: false,
            ..flags
        };
        assert_eq!(
            max_segments(&no_gso),
            8,
            "mvfst's tperf writes --writes_per_loop datagrams per loop without GSO too"
        );
    }

    #[test]
    fn transmit_slots_hold_the_largest_datagram_the_flags_allow() {
        assert_eq!(
            backend_options(&Flags::default()).max_datagram,
            1500,
            "the backend's default, above the default 1452-byte packets"
        );
        let jumbo = Flags {
            max_receive_packet_size: 9000,
            ..Flags::default()
        };
        assert_eq!(backend_options(&jumbo).max_datagram, 9000);
    }

    #[test]
    fn rx_timestamps_turns_on_receive_stamps_on_either_sides_socket() {
        for mode in [Mode::Server, Mode::Client] {
            let stamped = Flags {
                mode,
                rx_timestamps: true,
                ..Flags::default()
            };
            assert!(backend_options(&stamped).socket.rx_timestamps, "{mode:?}");
            let plain = Flags {
                mode,
                ..Flags::default()
            };
            assert!(!backend_options(&plain).socket.rx_timestamps, "{mode:?}");
        }
    }

    #[test]
    fn gso_false_turns_gso_off_on_either_sides_socket() {
        for mode in [Mode::Server, Mode::Client] {
            let plain = Flags {
                mode,
                ..Flags::default()
            };
            assert!(backend_options(&plain).gso, "{mode:?}");
            let no_gso = Flags {
                mode,
                gso: false,
                ..Flags::default()
            };
            assert!(
                !backend_options(&no_gso).gso,
                "each datagram leaves as a message of its own: {mode:?}"
            );
        }
    }

    #[test]
    fn the_startup_line_reports_the_segments_of_one_send() {
        let segments = |gso| {
            let server = start_server(&Flags {
                gso,
                ..loopback(Mode::Server, 0)
            })
            .unwrap();
            let line = server.startup_line().to_owned();
            line.split(' ')
                .find_map(|field| field.strip_prefix("max_segments="))
                .unwrap_or_else(|| panic!("no max_segments field: {line}"))
                .parse::<u16>()
                .unwrap()
        };
        assert_eq!(
            segments(false),
            1,
            "each datagram leaves as a message of its own"
        );
        assert!(segments(true) > 1, "a GSO send carries several datagrams");
    }

    #[test]
    fn txtime_turns_on_kernel_release_for_the_server_socket_only() {
        let paced = Flags {
            pacing: true,
            ..Flags::default()
        };
        assert!(!backend_options(&paced).txtime);
        let txtime = Flags {
            txtime: true,
            build_horizon_us: Some(5000),
            ..paced
        };
        assert!(backend_options(&txtime).txtime);
        let client = Flags {
            mode: Mode::Client,
            ..txtime
        };
        let plain_client = Flags {
            mode: Mode::Client,
            ..Flags::default()
        };
        assert_eq!(
            backend_options(&client),
            backend_options(&plain_client),
            "server-side flags leave the client's socket alone"
        );
    }

    /// Returns server flags for kernel release with a 5 ms horizon.
    fn building_5_ms_ahead() -> Flags {
        Flags {
            pacing: true,
            txtime: true,
            build_horizon_us: Some(5000),
            ..Flags::default()
        }
    }

    #[test]
    fn with_txtime_a_connection_may_build_its_whole_horizon_before_a_flush() {
        // 5 ms at 10 Gbit/s, and one run of 44 datagrams of 1,452 bytes.
        assert_eq!(
            backend_options(&building_5_ms_ahead()).max_unsent,
            6_250_000 + 63_888
        );
        let default = MmsgOptions::default().max_unsent;
        assert_eq!(backend_options(&Flags::default()).max_unsent, default);
        let nothing_ahead = Flags {
            build_horizon_us: None,
            ..building_5_ms_ahead()
        };
        assert_eq!(
            backend_options(&nothing_ahead).max_unsent,
            default,
            "never below the default"
        );
    }

    #[test]
    fn with_txtime_the_send_buffer_holds_the_sockets_horizon_and_a_run_per_connection() {
        // 5 ms at 10 Gbit/s over the socket, and a run of 44 datagrams of 1,452 bytes for each
        // of 16 connections.
        assert_eq!(
            backend_options(&building_5_ms_ahead()).socket.send_buffer,
            Some(6_250_000 + 16 * 63_888)
        );
        let paced = Flags {
            pacing: true,
            ..Flags::default()
        };
        assert_eq!(
            backend_options(&paced).socket.send_buffer,
            None,
            "the kernel default without txtime"
        );
    }

    #[test]
    fn with_txtime_a_run_is_sized_for_the_largest_datagrams_the_server_sends() {
        // 5 ms at 10 Gbit/s, and one run of 44 datagrams of the server's largest size.
        let advertising_1200 = Flags {
            max_receive_packet_size: 1200,
            ..building_5_ms_ahead()
        };
        assert_eq!(
            backend_options(&advertising_1200).max_unsent,
            6_250_000 + 44 * 1452,
            "the server trusts the client up to 1,452 bytes whatever it advertises itself"
        );
        assert_eq!(
            backend_options(&advertising_1200).socket.send_buffer,
            Some(6_250_000 + 16 * 44 * 1452)
        );
        let fixed = Flags {
            override_packet_size: false,
            ..building_5_ms_ahead()
        };
        assert_eq!(
            backend_options(&fixed).max_unsent,
            6_250_000 + 44 * 1232,
            "without trusting the client, the server sends 1,232 bytes"
        );
        let jumbo = Flags {
            max_receive_packet_size: 9000,
            ..building_5_ms_ahead()
        };
        assert_eq!(backend_options(&jumbo).max_unsent, 6_250_000 + 44 * 9000);
    }

    #[test]
    fn the_server_reports_its_sending_setup_as_its_socket_took_it() {
        let server = start_server(&Flags {
            host: "127.0.0.1".to_owned(),
            port: 0,
            ..building_5_ms_ahead()
        })
        .unwrap();
        let line = server.startup_line();
        assert!(
            line.contains(" txtime=true endpoint_horizon_us=5000 "),
            "{line}"
        );
        // The kernel caps the size asked for at net.core.wmem_max, then doubles it.
        let wmem_max: usize = std::fs::read_to_string("/proc/sys/net/core/wmem_max")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let asked: usize = 6_250_000 + 16 * 63_888;
        let sndbuf = (2 * asked.min(wmem_max)).to_string();
        assert_eq!(
            line.split(' ')
                .find_map(|field| field.strip_prefix("so_sndbuf=")),
            Some(sndbuf.as_str()),
            "{line}"
        );
        assert!(
            line.ends_with(" release_hold_us=0"),
            "without a hold: {line}"
        );
    }

    #[test]
    fn unpaced_kernel_release_with_a_horizon_gets_the_send_buffer_of_paced_kernel_release() {
        let parse = |args: &[&str]| Flags::parse(args.iter().map(|arg| (*arg).to_owned())).unwrap();
        let unpaced = parse(&["--txtime", "--build_horizon_us=5000"]);
        let paced = parse(&["--pacing", "--txtime", "--build_horizon_us=5000"]);
        assert!(backend_options(&unpaced).txtime);
        assert_eq!(
            backend_options(&unpaced),
            backend_options(&paced),
            "sized for the horizon whether or not the server paces"
        );
    }

    /// Returns flags for a server on IPv4 loopback with unpaced kernel release and a 5 ms horizon,
    /// which stamps its runs due at once, reporting closed connections.
    fn unpaced_building_5_ms_ahead() -> Flags {
        Flags {
            txtime: true,
            build_horizon_us: Some(5000),
            stats: true,
            ..loopback(Mode::Server, 0)
        }
    }

    #[test]
    fn a_hosted_server_given_a_release_hold_ends_its_startup_line_with_it() {
        let held = Flags {
            release_hold: Some(Duration::from_micros(50)),
            ..unpaced_building_5_ms_ahead()
        };
        let worker = ManagedWorker::new(WORKER_COMMANDS).unwrap();
        let (started_tx, started) = mpsc::channel();
        worker
            .handle()
            .submit(move |context| {
                let open = |addr, options: &MmsgOptions| {
                    Ok((MmsgBackend::bind(addr, options)?, HostTimers::tokio()))
                };
                let hosted = start_hosted_server(context, &held, open)
                    .map(|server| server.startup_line().to_owned())
                    .map_err(|error| error.to_string());
                let _ = started_tx.send(hosted);
            })
            .unwrap();
        let line = started.recv().unwrap().unwrap();
        assert!(
            line.contains(" pacing=false ")
                && line.contains(" txtime=true endpoint_horizon_us=5000 "),
            "{line}"
        );
        assert!(line.ends_with(" release_hold_us=50"), "{line}");
    }

    #[test]
    fn a_server_given_initial_rtt_ms_names_it_after_its_send_buffer() {
        let lowered = Flags {
            initial_rtt_ms: Some(100),
            ..loopback(Mode::Server, 0)
        };
        // The release hold, off here, ends the line.
        let ends_with_the_initial_rtt = |line: &str| {
            let fields: Vec<&str> = line.split(' ').collect();
            fields.ends_with(&["initial_rtt_ms=100", "release_hold_us=0"])
                && fields
                    .iter()
                    .rev()
                    .nth(2)
                    .is_some_and(|sndbuf| sndbuf.starts_with("so_sndbuf="))
        };
        let server = start_server(&lowered).unwrap();
        assert!(
            ends_with_the_initial_rtt(server.startup_line()),
            "{}",
            server.startup_line()
        );
        let worker = ManagedWorker::new(WORKER_COMMANDS).unwrap();
        let (started_tx, started) = mpsc::channel();
        worker
            .handle()
            .submit(move |context| {
                let open = |addr, options: &MmsgOptions| {
                    Ok((MmsgBackend::bind(addr, options)?, HostTimers::tokio()))
                };
                let hosted = start_hosted_server(context, &lowered, open)
                    .map(|server| server.startup_line().to_owned())
                    .map_err(|error| error.to_string());
                let _ = started_tx.send(hosted);
            })
            .unwrap();
        let hosted = started.recv().unwrap().unwrap();
        assert!(
            ends_with_the_initial_rtt(&hosted),
            "a hosted server: {hosted}"
        );
        let default = start_server(&loopback(Mode::Server, 0)).unwrap();
        assert!(
            !default.startup_line().contains("initial_rtt_ms"),
            "{}",
            default.startup_line()
        );
    }

    #[test]
    fn the_client_prints_its_stats_line_under_stats() {
        let server = start_server(&loopback(Mode::Server, 0)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                stats: true,
                ..loopback(Mode::Client, 0)
            },
        );
        let stats = output
            .lines()
            .find(|line| line.starts_with("Stats: "))
            .unwrap_or_default();
        assert!(stats.starts_with("Stats: sent_packets="), "{output}");
        assert!(!stats.contains("recv_packets=0 "), "{output}");
    }

    /// The keys that start the client's summary line in every mode, in order.
    const SUMMARY_KEYS: [&str; 15] = [
        "stack",
        "mode",
        "conns",
        "streams_per_conn",
        "duration_s",
        "bytes",
        "mbps",
        "conn_mbps_min",
        "conn_mbps_p50",
        "conn_mbps_max",
        "stream_bytes_min",
        "stream_bytes_max",
        "streams_opened",
        "stream_spread_p50",
        "stream_spread_max",
    ];

    /// The keys that a paced run adds to the client's summary line after those, in order.
    const PACED_KEYS: [&str; 13] = [
        "objects",
        "bad_objects",
        "lat_us_p50",
        "lat_us_p90",
        "lat_us_p99",
        "lat_us_p999",
        "lat_us_max",
        "fanout_us_p50",
        "fanout_us_p99",
        "fanout_us_p999",
        "fanout_incomplete",
        "lat_us_min",
        "latency_clock",
    ];

    /// The key that ends the client's summary line in every mode.
    const FAILED_KEYS: [&str; 1] = ["conns_failed"];

    /// The keys of the server's summary line, in order: those of every mode, those that paced
    /// mode adds, the driver's counters, and the workers, which end the line unless `--tap` adds
    /// the null drain's counts after them.
    const SERVER_KEYS: [&str; 3] = ["stack", "mode", "conns"];
    const SERVER_PACED_KEYS: [&str; 3] = ["objects_sent", "objects_dropped", "late_ticks"];
    const SERVER_DRIVER_KEYS: [&str; 22] = [
        "dropped_initials",
        "turns",
        "sendmmsg_calls",
        "sendmmsg_messages",
        "multi_connection_calls",
        "sent_datagrams",
        "release_attempts",
        "release_lateness",
        "messages_per_call",
        "hold_flushes_age",
        "hold_flushes_stamp",
        "hold_stop_flushes",
        "hold_late",
        "hold_blocked",
        "hold_carried_flushes",
        "pacing_wake_lateness",
        "server_rx_batches",
        "server_rx_datagrams",
        "server_rx_probes",
        "server_rx_probes_empty",
        "server_rx_bound_hits",
        "empty_app_visits",
    ];
    const SERVER_WORKER_KEYS: [&str; 2] = ["workers", "worker_conns"];

    /// The release hold's counters in the server's summary line, which stay 0 without a hold.
    const HOLD_KEYS: [&str; 6] = [
        "hold_flushes_age",
        "hold_flushes_stamp",
        "hold_stop_flushes",
        "hold_late",
        "hold_blocked",
        "hold_carried_flushes",
    ];

    /// Returns the keys of a saturate server summary line.
    fn server_saturate_keys() -> Vec<&'static str> {
        SERVER_KEYS
            .iter()
            .chain(&SERVER_DRIVER_KEYS)
            .chain(&SERVER_WORKER_KEYS)
            .copied()
            .collect()
    }

    /// Returns the keys of a paced server summary line.
    fn server_paced_keys() -> Vec<&'static str> {
        SERVER_KEYS
            .iter()
            .chain(&SERVER_PACED_KEYS)
            .chain(&SERVER_DRIVER_KEYS)
            .chain(&SERVER_WORKER_KEYS)
            .copied()
            .collect()
    }

    /// The fields of a summary line, as a harness reads them.
    struct Summary<'a> {
        line: &'a str,
        fields: Vec<(&'a str, &'a str)>,
    }

    impl Summary<'_> {
        fn get(&self, key: &str) -> &str {
            self.fields
                .iter()
                .find_map(|&(name, value)| (name == key).then_some(value))
                .unwrap_or_else(|| panic!("no {key} in {}", self.line))
        }

        fn int(&self, key: &str) -> u64 {
            let value = self.get(key);
            value
                .parse()
                .unwrap_or_else(|_| panic!("{key}={value} is not an integer in {}", self.line))
        }

        fn signed(&self, key: &str) -> i64 {
            let value = self.get(key);
            value
                .parse()
                .unwrap_or_else(|_| panic!("{key}={value} is not an integer in {}", self.line))
        }

        fn float(&self, key: &str) -> f64 {
            let value = self.get(key);
            value
                .parse()
                .unwrap_or_else(|_| panic!("{key}={value} is not a number in {}", self.line))
        }

        /// Returns the counts of a histogram, which the line lists in bucket order.
        fn ints(&self, key: &str) -> Vec<u64> {
            let value = self.get(key);
            value
                .split(',')
                .map(|count| {
                    count.parse().unwrap_or_else(|_| {
                        panic!("{key}={value} is not a list of integers in {}", self.line)
                    })
                })
                .collect()
        }
    }

    /// Returns the one line of `output` whose first word is `tag`, after checking that its
    /// fields are `key=value` pairs with the keys `keys`, in order.
    fn read_summary<'a>(output: &'a str, tag: &str, keys: &[&str]) -> Summary<'a> {
        let lines: Vec<&str> = output
            .lines()
            .filter(|line| line.split(' ').next() == Some(tag))
            .collect();
        let &[line] = lines.as_slice() else {
            panic!("{} {tag} lines in {output:?}", lines.len());
        };
        let fields: Vec<(&str, &str)> = line
            .split(' ')
            .skip(1)
            .map(|field| {
                field
                    .split_once('=')
                    .unwrap_or_else(|| panic!("{field:?} is not key=value in {line}"))
            })
            .collect();
        let names: Vec<&str> = fields.iter().map(|&(name, _)| name).collect();
        assert_eq!(names, keys, "{line}");
        Summary { line, fields }
    }

    /// Returns the keys of a saturate client summary line.
    fn saturate_keys() -> Vec<&'static str> {
        SUMMARY_KEYS.iter().chain(&FAILED_KEYS).copied().collect()
    }

    /// Returns the keys of a paced client summary line.
    fn paced_keys() -> Vec<&'static str> {
        SUMMARY_KEYS
            .iter()
            .chain(&PACED_KEYS)
            .chain(&FAILED_KEYS)
            .copied()
            .collect()
    }

    /// Returns megabits of 10^6 bits per second as the summary lines print them.
    fn mbps(bytes: u64, duration_secs: u32) -> String {
        format!("{:.3}", bytes as f64 * 8.0 / 1e6 / f64::from(duration_secs))
    }

    #[test]
    fn a_default_run_prints_tperfs_three_lines_and_then_one_saturate_summary_line() {
        let server = start_server(&loopback(Mode::Server, 0)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..loopback(Mode::Client, 0)
            },
        );
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 4, "{output}");
        let parsed = report::parse(&lines[..3].join("\n"))
            .unwrap_or_else(|| panic!("no result lines first in {output:?}"));
        assert!(parsed.bytes > 0, "{output}");
        let summary = read_summary(lines[3], "tperf_summary", &saturate_keys());
        assert_eq!(
            [summary.get("stack"), summary.get("mode")],
            ["mvfstr", "saturate"],
            "{output}"
        );
        assert_eq!(
            ["conns", "streams_per_conn", "duration_s", "streams_opened"]
                .map(|key| summary.int(key)),
            [1, 1, 1, 1],
            "{output}"
        );
        assert_eq!(
            ["bytes", "stream_bytes_min", "stream_bytes_max"].map(|key| summary.int(key)),
            [parsed.bytes; 3],
            "the one stream carries what the first line counts: {output}"
        );
        let expected = mbps(parsed.bytes, 1);
        for key in ["mbps", "conn_mbps_min", "conn_mbps_p50", "conn_mbps_max"] {
            assert_eq!(summary.get(key), expected, "{key}: {output}");
        }
        assert_eq!(
            [
                summary.get("stream_spread_p50"),
                summary.get("stream_spread_max")
            ],
            ["1.000"; 2],
            "the one stream got bytes: {output}"
        );
    }

    #[test]
    fn under_stats_the_summary_line_comes_last_after_the_stats_line() {
        let server = start_server(&loopback(Mode::Server, 0)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                stats: true,
                ..loopback(Mode::Client, 0)
            },
        );
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 5, "{output}");
        assert!(lines[3].starts_with("Stats: sent_packets="), "{output}");
        read_summary(lines[4], "tperf_summary", &saturate_keys());
    }

    #[test]
    fn under_stats_each_connection_prints_its_stats_line_before_the_summary_line() {
        let server = start_server(&loopback(Mode::Server, 0)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                num_conns: 2,
                stats: true,
                ..loopback(Mode::Client, 0)
            },
        );
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 6, "{output}");
        for line in &lines[3..5] {
            assert!(line.starts_with("Stats: sent_packets="), "{output}");
            assert!(!line.contains("recv_packets=0 "), "{output}");
        }
        let summary = read_summary(lines[5], "tperf_summary", &saturate_keys());
        assert_eq!(summary.int("conns"), 2, "{output}");
    }

    #[test]
    fn under_stats_each_connection_prints_its_stream_spread_and_the_summary_their_median_and_max() {
        const STREAMS: u32 = 4;
        let server = start_server(&Flags {
            num_streams: STREAMS,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let flags = Flags {
            duration_secs: 1,
            num_conns: 2,
            num_streams: STREAMS,
            stats: true,
            port: server.addr().port(),
            ..loopback(Mode::Client, 0)
        };
        let mut out = Vec::new();
        let conns = run_client_with(
            &flags,
            server.addr(),
            config::client_config(&flags, server.addr().ip()).unwrap(),
            &mut out,
            &mut io::sink(),
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        // A saturating server feeds every stream on loopback, so each spread is finite.
        let mut spreads: Vec<f64> = conns
            .iter()
            .map(|conn| {
                let smallest = conn.stream_bytes.iter().copied().min().unwrap_or(0);
                let largest = conn.stream_bytes.iter().copied().max().unwrap_or(0);
                assert_eq!(
                    conn.stream_bytes.len(),
                    STREAMS as usize,
                    "{conn:?}: {output}"
                );
                assert!(smallest > 0, "{conn:?}: {output}");
                largest as f64 / smallest as f64
            })
            .collect();
        let printed: Vec<&str> = output
            .lines()
            .filter(|line| line.starts_with("Stats: "))
            .map(|line| {
                line.rsplit_once(" stream_spread=")
                    .unwrap_or_else(|| panic!("no stream_spread in {line}"))
                    .1
            })
            .collect();
        let expected: Vec<String> = spreads
            .iter()
            .map(|spread| format!("{spread:.3}"))
            .collect();
        assert_eq!(printed, expected, "in connection order: {output}");

        spreads.sort_by(f64::total_cmp);
        let [lower, upper] = [spreads[0], spreads[1]].map(|spread| format!("{spread:.3}"));
        let summary = read_summary(&output, "tperf_summary", &saturate_keys());
        assert_eq!(
            summary.get("stream_spread_p50"),
            lower,
            "the median of two is the lower: {output}"
        );
        assert_eq!(summary.get("stream_spread_max"), upper, "{output}");
    }

    #[test]
    fn a_stream_the_client_expects_but_never_receives_makes_its_connections_spread_infinite() {
        let server = start_server(&Flags {
            num_streams: 2,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let flags = Flags {
            duration_secs: 1,
            num_streams: 3,
            stats: true,
            port: server.addr().port(),
            ..loopback(Mode::Client, 0)
        };
        let mut out = Vec::new();
        let conns = run_client_with(
            &flags,
            server.addr(),
            config::client_config(&flags, server.addr().ip()).unwrap(),
            &mut out,
            &mut io::sink(),
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert_eq!(conns.len(), 1, "{output}");
        assert_eq!(
            conns[0].stream_bytes.len(),
            2,
            "the server opens two streams: {output}"
        );
        assert!(
            conns[0].stream_bytes.iter().all(|&bytes| bytes > 0),
            "{output}"
        );
        let stats: Vec<&str> = output
            .lines()
            .filter(|line| line.starts_with("Stats: "))
            .collect();
        assert_eq!(stats.len(), 1, "{output}");
        assert!(
            stats[0].ends_with(" stream_spread=inf"),
            "the third stream counts with 0 bytes: {output}"
        );
        let summary = read_summary(&output, "tperf_summary", &saturate_keys());
        assert_eq!(summary.int("streams_per_conn"), 3, "{output}");
        assert_eq!(
            [
                summary.get("stream_spread_p50"),
                summary.get("stream_spread_max")
            ],
            ["inf"; 2],
            "{output}"
        );
    }

    #[test]
    fn a_paced_server_that_cannot_keep_up_drops_its_oldest_objects_and_counts_late_ticks() {
        // A 64 KiB object every 20 µs is 3.3 GB/s on one stream, more than the loopback carries,
        // so ticks start late and, once 64 objects wait, each tick drops the oldest. The first
        // object fits the transport's 64 KiB per-stream staging cap. The next needs 64 KiB to
        // leave and a `Writable` edge to resume the stream, about 65 ms even at 1 MB/s.
        let paced = |mode| Flags {
            object_rate: 50_000,
            object_size: 64 << 10,
            ..loopback(mode, 0)
        };
        let server = start_server(&paced(Mode::Server)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..paced(Mode::Client)
            },
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(summary.get("mode"), "paced", "{output}");
        let line = server.summary_line();
        let served = read_summary(&line, "tperf_server_summary", &server_paced_keys());
        assert!(
            served.int("objects_sent") > 1,
            "the server writes a blocked stream again after its `Writable` edge: {line}"
        );
        assert!(served.int("objects_dropped") > 0, "{line}");
        assert!(served.int("late_ticks") > 0, "{line}");
    }

    #[test]
    fn ticks_that_one_timer_wake_runs_together_are_late_only_if_objects_wait() {
        // At 10,000 ticks a second the driver's millisecond timer runs about ten ticks per wake.
        // Header-only objects keep the byte rate low enough that the stream can drain each tick.
        let paced = |mode| Flags {
            object_rate: 10_000,
            object_size: HEADER_LEN as u32,
            ..loopback(mode, 0)
        };
        let server = start_server(&paced(Mode::Server)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..paced(Mode::Client)
            },
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        let line = server.summary_line();
        let served = read_summary(&line, "tperf_server_summary", &server_paced_keys());
        // Sanitizer builds set `sanitized` and run several times slower. There, how many objects
        // arrive and how many ticks start late depend on how busy the host is.
        if !cfg!(sanitized) {
            assert!(
                summary.int("objects") >= 8_000,
                "a wake runs every tick it missed, so most of the 10,000 arrive: {output}"
            );
            assert!(
                served.int("late_ticks") * 10 < served.int("objects_sent"),
                "{line}"
            );
        }
    }

    #[test]
    fn four_connections_of_sixteen_streams_feed_every_stream_within_twice_the_smallest() {
        let server = start_server(&Flags {
            num_streams: 16,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let flags = Flags {
            duration_secs: 2,
            num_conns: 4,
            num_streams: 16,
            port: server.addr().port(),
            ..loopback(Mode::Client, 0)
        };
        let mut out = Vec::new();
        let conns = run_client_with(
            &flags,
            server.addr(),
            config::client_config(&flags, server.addr().ip()).unwrap(),
            &mut out,
            &mut io::sink(),
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert_eq!(
            parsed.streams, 64,
            "tperf's lines count the streams of every connection: {output}"
        );
        let summary = read_summary(&output, "tperf_summary", &saturate_keys());
        assert_eq!(summary.get("mode"), "saturate", "{output}");
        assert_eq!(
            ["conns", "streams_per_conn", "duration_s", "streams_opened"]
                .map(|key| summary.int(key)),
            [4, 16, 2, 64],
            "{output}"
        );
        assert!(summary.int("stream_bytes_min") > 0, "{output}");

        assert_eq!(conns.len(), 4, "{output}");
        let mut total = 0;
        for (index, conn) in conns.iter().enumerate() {
            let smallest = conn.stream_bytes.iter().copied().min().unwrap_or(0);
            let largest = conn.stream_bytes.iter().copied().max().unwrap_or(0);
            eprintln!(
                "connection {index}: {} streams, {smallest} to {largest} bytes per stream",
                conn.stream_bytes.len()
            );
            assert_eq!(conn.stream_bytes.len(), 16, "connection {index}: {conn:?}");
            assert!(smallest > 0, "connection {index}: {conn:?}");
            assert!(
                largest <= 2 * smallest,
                "connection {index}: the largest stream got more than twice the smallest: \
                 {conn:?}"
            );
            total += conn.stream_bytes.iter().sum::<u64>();
        }
        assert_eq!(summary.int("bytes"), total, "{output}");
        assert_eq!(
            parsed.bytes, total,
            "tperf's lines count the bytes of every connection: {output}"
        );
        let line = server.summary_line();
        let served = read_summary(&line, "tperf_server_summary", &server_saturate_keys());
        assert_eq!(
            [served.get("stack"), served.get("mode"), served.get("conns")],
            ["mvfstr", "saturate", "4"]
        );
        assert_eq!(served.int("dropped_initials"), 0, "{line}");
    }

    #[test]
    fn the_server_summary_line_has_its_drivers_dropped_initials_and_turns() {
        let server = start_server(&loopback(Mode::Server, 0)).unwrap();
        client_output(
            &server,
            Flags {
                duration_secs: 1,
                num_conns: 2,
                ..loopback(Mode::Client, 0)
            },
        );
        let line = server.summary_line();
        let served = read_summary(&line, "tperf_server_summary", &server_saturate_keys());
        assert_eq!(served.int("conns"), 2, "{line}");
        assert_eq!(
            served.int("dropped_initials"),
            0,
            "two connections fit the waiting queue: {line}"
        );
        assert!(
            served.int("turns") > 0,
            "the server's driver ran turns to accept them: {line}"
        );
        assert_eq!(
            (served.int("workers"), served.ints("worker_conns")),
            (1, vec![2]),
            "one worker by default, which accepted both: {line}"
        );
    }

    /// A client application whose session passes the connection's handle to the test once the
    /// handshake completes; the connection stays open until the test closes it.
    struct HandOver;

    impl QuicApplication for HandOver {
        type Session = Handed;

        fn accept(
            &mut self,
            _info: &ConnInfo,
            _options: &mut ConnOptions,
        ) -> Result<Handed, Refusal> {
            Err(Refusal::Refuse)
        }
    }

    /// The session of a [`HandOver`] client's connection.
    struct Handed(mpsc::Sender<ConnHandle>);

    impl QuicSession for Handed {
        fn on_event(&mut self, conn: &mut Conn<'_>, event: ConnEvent) {
            if matches!(event, ConnEvent::Connected) {
                let _ = self.0.send(conn.handle());
            }
        }

        fn on_stream(&mut self, _conn: &mut Conn<'_>, _id: StreamId, _ready: StreamReady) {}

        fn poll_send(
            &mut self,
            _cx: &mut Context<'_>,
            _id: StreamId,
            _sink: &mut SendSink<'_>,
        ) -> Poll<()> {
            Poll::Pending
        }

        fn poll_session(&mut self, _cx: &mut Context<'_>, _conn: &mut Conn<'_>) -> Poll<()> {
            Poll::Pending
        }
    }

    #[test]
    fn the_server_summary_has_the_drivers_turns_as_of_its_last_accept_or_close() {
        let server = start_server(&Flags {
            stats: true,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let flags = loopback(Mode::Client, server.addr().port());
        let endpoint = config::endpoint_config(&flags).unwrap();
        let client = config::client_config(&flags, server.addr().ip()).unwrap();
        let options = backend_options(&flags);
        let remote = server.addr();
        let worker = ManagedWorker::new(WORKER_COMMANDS).unwrap();
        let (handles_tx, handles) = mpsc::channel();
        worker
            .handle()
            .submit(move |context| {
                let driver = EndpointDriver::<_, MmsgBackend>::builder(endpoint, HandOver)
                    .backend_options(options)
                    .spawn(context)
                    .expect("the client's driver starts");
                let name = ServerName::try_from(SERVER_NAME).expect("a valid server name");
                driver
                    .connect(
                        remote,
                        name,
                        client,
                        ConnOptions::default(),
                        Handed(handles_tx),
                    )
                    .expect("the client connects");
            })
            .unwrap();
        let keys = server_saturate_keys();

        // The server accepted the connection before it sent the flight that completes the
        // client's handshake, and it has not closed it.
        let handle = handles
            .recv_timeout(Duration::from_secs(10))
            .expect("the client's handshake completes");
        let line = server.summary_line();
        let accepted = read_summary(&line, "tperf_server_summary", &keys);
        assert_eq!(accepted.int("conns"), 1, "{line}");
        let turns = accepted.int("turns");
        assert!(
            turns > 0,
            "the summary has the driver's turns as of the server's accept: {line}"
        );

        // The server reads the close in a later turn than the one in which it accepted the
        // connection.
        handle.close(AppCode::from_u32(0), Bytes::new()).unwrap();
        server
            .closed_connections()
            .recv_timeout(Duration::from_secs(10))
            .expect("the server's connection closes");
        let line = server.summary_line();
        let closed = read_summary(&line, "tperf_server_summary", &keys);
        assert_eq!(closed.int("conns"), 1, "{line}");
        assert!(
            closed.int("turns") > turns,
            "the summary has the driver's turns as of the server's close: {line}"
        );
        worker.shutdown().unwrap();
    }

    #[test]
    fn paced_objects_reach_eight_connections_of_two_streams_at_the_rate_with_low_latency() {
        const OBJECT_SIZE: u64 = 1200;
        let paced = |mode| Flags {
            num_streams: 2,
            object_rate: 50,
            object_size: OBJECT_SIZE as u32,
            ..loopback(mode, 0)
        };
        let server = start_server(&paced(Mode::Server)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 2,
                num_conns: 8,
                ..paced(Mode::Client)
            },
        );
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(
            parsed.bytes < (1760 + 16) * OBJECT_SIZE,
            "the server paces rather than saturates: {output}"
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(summary.get("mode"), "paced", "{output}");
        assert_eq!(
            ["conns", "streams_per_conn", "duration_s", "streams_opened"]
                .map(|key| summary.int(key)),
            [8, 2, 2, 16],
            "{output}"
        );
        // 8 connections × 2 streams × 50 objects per second × 2 s, within 10 %.
        let objects = summary.int("objects");
        assert!((1440..=1760).contains(&objects), "{output}");
        assert_eq!(summary.int("bad_objects"), 0, "{output}");
        // Objects count in the window that bytes count in; each stream may end inside one.
        let bytes = summary.int("bytes");
        assert!(
            objects * OBJECT_SIZE <= bytes && bytes < (objects + 16) * OBJECT_SIZE,
            "{output}"
        );
        let latencies = [
            "lat_us_p50",
            "lat_us_p90",
            "lat_us_p99",
            "lat_us_p999",
            "lat_us_max",
        ]
        .map(|key| summary.int(key));
        assert!(latencies[0] > 0, "{output}");
        assert!(latencies.is_sorted(), "{output}");
        let fanout =
            ["fanout_us_p50", "fanout_us_p99", "fanout_us_p999"].map(|key| summary.int(key));
        assert!(fanout[0] > 0 && fanout.is_sorted(), "{output}");
        // Under `sanitized` the latency tails and the stream windows' edges depend on how busy
        // the host is.
        if !cfg!(sanitized) {
            assert!(
                latencies[3] < 50_000,
                "p99.9 under 50 ms on idle loopback: {output}"
            );
            assert!(fanout[2] < 50_000, "{output}");
            // Only ticks sent before every connection's window opened or after the first one
            // closed miss a stream: a few at each end of the 100.
            assert!(summary.int("fanout_incomplete") <= 20, "{output}");
        }

        let line = server.summary_line();
        let served = read_summary(&line, "tperf_server_summary", &server_paced_keys());
        assert_eq!(
            [served.get("stack"), served.get("mode"), served.get("conns")],
            ["mvfstr", "paced", "8"]
        );
        let sent = served.int("objects_sent");
        assert!(
            objects <= sent && sent <= 2 * objects,
            "the server sent what the client received and what the closes cut off: {line}"
        );
        assert_eq!(
            served.int("objects_dropped"),
            0,
            "streams on idle loopback take every object: {line}"
        );
        served.int("late_ticks");
    }

    #[test]
    fn streams_per_conn_is_the_clients_num_streams_when_each_stream_carries_one_object() {
        // Each stream ends with its first object, often before the client hears of the others.
        let paced = |mode| Flags {
            num_streams: 16,
            object_rate: 50,
            ..loopback(mode, 0)
        };
        let server = start_server(&Flags {
            bytes_per_stream: 1200,
            ..paced(Mode::Server)
        })
        .unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..paced(Mode::Client)
            },
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(summary.int("streams_per_conn"), 16, "{output}");
        assert!(
            summary.int("streams_opened") > 16,
            "streams were replaced: {output}"
        );
        assert_eq!(
            summary.int("stream_bytes_max"),
            1200,
            "one object per stream: {output}"
        );
        assert_eq!(summary.int("bad_objects"), 0, "{output}");
    }

    #[test]
    fn the_clients_summary_counts_the_ticks_of_its_object_rate_until_its_window_closed() {
        // At 100 ticks a second, 10 ms apart, the one stream received ticks 0 and 2, and its
        // window closed 5 ms after tick 3 started.
        let tick = |k: u64| 9_000_000_000 + k * 10_000_000;
        let flags = Flags {
            mode: Mode::Client,
            duration_secs: 1,
            object_rate: 100,
            object_size: 1200,
            ..Flags::default()
        };
        let mut reports = [ConnReport {
            index: 0,
            measurement: Measurement {
                bytes: 2400,
                duration_secs: 1,
                streams: 1,
            },
            received: ConnTally {
                stream_bytes: vec![2400],
                latencies_us: vec![300, 400],
                tick_latencies_us: vec![(tick(0), 300), (tick(2), 400)],
                bad_objects: 0,
                window_end_ns: tick(3) + 5_000_000,
            },
            stats: ConnStats::default(),
        }];
        let mut out = Vec::new();
        write_results(&mut out, &flags, &mut reports, 0).unwrap();
        let output = String::from_utf8(out).unwrap();
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(
            summary.int("fanout_incomplete"),
            2,
            "ticks 1 and 3 never reached the stream: {output}"
        );
    }

    #[test]
    fn the_clients_summary_ends_with_its_signed_minimum_latency_and_its_latency_clock() {
        // At 100 ticks a second the one stream received ticks 0 and 1, the first ahead of the
        // client's clock.
        let tick = |k: u64| 9_000_000_000 + k * 10_000_000;
        let report = ConnReport {
            index: 0,
            measurement: Measurement {
                bytes: 2400,
                duration_secs: 1,
                streams: 1,
            },
            received: ConnTally {
                stream_bytes: vec![2400],
                latencies_us: vec![-40, 300],
                tick_latencies_us: vec![(tick(0), -40), (tick(1), 300)],
                bad_objects: 0,
                window_end_ns: tick(1) + 5_000_000,
            },
            stats: ConnStats::default(),
        };
        for (latency_clock, name) in [
            (Flags::default().latency_clock, "monotonic"),
            (LatencyClock::Realtime, "realtime"),
        ] {
            let flags = Flags {
                mode: Mode::Client,
                duration_secs: 1,
                object_rate: 100,
                object_size: 1200,
                latency_clock,
                ..Flags::default()
            };
            let mut out = Vec::new();
            write_results(&mut out, &flags, &mut [report.clone()], 0).unwrap();
            let output = String::from_utf8(out).unwrap();
            let summary = read_summary(&output, "tperf_summary", &paced_keys());
            assert_eq!(summary.get("latency_clock"), name, "{output}");
            assert_eq!(summary.signed("lat_us_min"), -40, "{output}");
            assert_eq!(
                [summary.signed("lat_us_p50"), summary.signed("lat_us_max")],
                [-40, 300],
                "{output}"
            );
        }
    }

    #[test]
    fn the_clients_summary_line_ends_with_the_connections_that_closed_early_after_its_other_keys() {
        // At 100 ticks a second the one stream received ticks 0 and 1.
        let tick = |k: u64| 9_000_000_000 + k * 10_000_000;
        let report = ConnReport {
            index: 0,
            measurement: Measurement {
                bytes: 2400,
                duration_secs: 1,
                streams: 1,
            },
            received: ConnTally {
                stream_bytes: vec![2400],
                latencies_us: vec![300, 400],
                tick_latencies_us: vec![(tick(0), 300), (tick(1), 400)],
                bad_objects: 0,
                window_end_ns: tick(1) + 5_000_000,
            },
            stats: ConnStats::default(),
        };
        let saturate = Flags {
            mode: Mode::Client,
            duration_secs: 1,
            ..Flags::default()
        };
        let paced = Flags {
            object_rate: 100,
            object_size: 1200,
            ..saturate.clone()
        };
        for (flags, keys) in [(saturate, saturate_keys()), (paced, paced_keys())] {
            let mode = write_mode(&flags);
            let before = summary_line(
                mode,
                flags.duration_secs,
                flags.num_streams,
                std::slice::from_ref(&report.received),
            );
            for failed in [0, 3] {
                let mut out = Vec::new();
                write_results(&mut out, &flags, &mut [report.clone()], failed).unwrap();
                let output = String::from_utf8(out).unwrap();
                let summary = read_summary(&output, "tperf_summary", &keys);
                assert_eq!(
                    summary.get("conns_failed"),
                    failed.to_string(),
                    "{mode:?}: {output}"
                );
                assert_eq!(
                    summary.int("conns"),
                    1,
                    "{mode:?}: the line covers the measured connection: {output}"
                );
                assert_eq!(
                    summary.line,
                    format!("{before} conns_failed={failed}"),
                    "{mode:?}: every other key keeps its place and its value"
                );
            }
        }
    }

    /// A server application that turns down, with `refusal`, every attempt from the first
    /// `refused` client addresses it hears from, and serves the other connections as tperf's
    /// server does.
    struct Picky {
        served: ServerApp<MmsgBackend>,
        refusal: Refusal,
        refused: usize,
        turned_down: Vec<SocketAddr>,
    }

    impl QuicApplication for Picky {
        type Session = ServerSession<MmsgBackend>;

        fn accept(
            &mut self,
            info: &ConnInfo,
            options: &mut ConnOptions,
        ) -> Result<ServerSession<MmsgBackend>, Refusal> {
            // Each client connection sends from a port of its own, and one turned down silently
            // tries again with each retransmission of its Initial.
            let known = self.turned_down.contains(&info.remote);
            if !known && self.turned_down.len() == self.refused {
                return self.served.accept(info, options);
            }
            if !known {
                self.turned_down.push(info.remote);
            }
            Err(self.refusal)
        }
    }

    /// Starts a tperf server configured by `flags` whose application is a [`Picky`] that turns
    /// down the first `refused` clients with `refusal`, on a worker of its own. Returns the worker,
    /// which stops the server when dropped, and the server's address.
    fn start_picky_server(
        flags: &Flags,
        refusal: Refusal,
        refused: usize,
    ) -> (ManagedWorker, SocketAddr) {
        let ServerSetup {
            addr,
            endpoint,
            server,
            settings,
            ..
        } = ServerSetup::new(flags, 1).unwrap();
        let options = backend_options(flags);
        let worker = ManagedWorker::new(WORKER_COMMANDS).unwrap();
        let (started_tx, started) = mpsc::channel();
        worker
            .handle()
            .submit(move |context| {
                let picky = Picky {
                    served: ServerApp::new(settings, Driver::default()),
                    refusal,
                    refused,
                    turned_down: Vec::new(),
                };
                let backend = MmsgBackend::bind(addr, &options).expect("the server binds");
                let driver = EndpointDriver::<_, MmsgBackend>::builder(endpoint, picky)
                    .serve(backend, server)
                    .spawn(context)
                    .expect("the server's driver starts");
                let _ = started_tx.send(driver.local_addr());
            })
            .unwrap();
        let addr = started
            .recv()
            .unwrap()
            .expect("the server's driver has a socket");
        (worker, addr)
    }

    /// Returns tperf's client config for `flags` and the server at `server`, with an idle timeout
    /// of `idle`, which also ends a connection whose handshake is never answered that long after
    /// it opens.
    fn idling_client(flags: &Flags, server: SocketAddr, idle: Duration) -> Arc<ClientConfig> {
        let tperf = config::client_config(flags, server.ip()).unwrap();
        let transport = tperf
            .transport()
            .to_builder()
            .idle_timeout(Some(idle))
            .build()
            .unwrap();
        ClientConfig::builder(tperf.tls().clone())
            .transport(transport)
            .versions(tperf.versions().to_vec())
            .alpn(tperf.alpn())
            .build()
            .unwrap()
    }

    /// Returns the lines of `err`, a client's stderr, after checking that each is one of tperf's,
    /// split into those that name `initiator`, the closes, and the others.
    fn early_close_lines<'a>(err: &'a str, initiator: &str) -> (Vec<&'a str>, Vec<&'a str>) {
        let lines: Vec<&str> = err.lines().collect();
        assert!(
            lines.iter().all(|line| line.starts_with("mvfstr-tperf: ")),
            "{err}"
        );
        lines.into_iter().partition(|line| line.contains(initiator))
    }

    /// Checks that `others`, the lines of a client's stderr `err` that name no close, are at most
    /// one, which counts the `total` connections that closed early.
    fn check_total(others: &[&str], total: usize, err: &str) {
        let total = total.to_string();
        assert!(
            others.len() <= 1
                && others
                    .iter()
                    .all(|line| line.split(' ').any(|word| word == total)),
            "at most one more line, with the total of {total}: {err}"
        );
    }

    #[test]
    fn connections_whose_handshakes_go_unanswered_count_as_failed_and_the_others_are_reported() {
        // The server never answers two of the four connections, as a fan-out server that drops
        // their Initials. They close on the client's idle timeout of 2.5 s, after the windows of
        // the others have closed; an initial RTT of 10 ms keeps three PTOs below it.
        let (_server, addr) = start_picky_server(&loopback(Mode::Server, 0), Refusal::Ignore, 2);
        let flags = Flags {
            duration_secs: 1,
            num_conns: 4,
            initial_rtt_ms: Some(10),
            port: addr.port(),
            ..loopback(Mode::Client, 0)
        };
        let client = idling_client(&flags, addr, Duration::from_millis(2500));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = run_client_with(&flags, addr, client, &mut out, &mut err);
        let output = String::from_utf8(out).unwrap();
        let errors = String::from_utf8(err).unwrap();
        let conns = result.unwrap_or_else(|error| {
            panic!("the run succeeds with two measured: {error}\n{output}{errors}")
        });
        assert_eq!(conns.len(), 2, "{output}");
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert_eq!(
            parsed.streams, 2,
            "tperf's lines count the measured connections' streams: {output}"
        );
        let summary = read_summary(&output, "tperf_summary", &saturate_keys());
        assert_eq!(
            ["conns", "streams_opened", "conns_failed"].map(|key| summary.int(key)),
            [2, 2, 2],
            "the summary covers the measured connections and counts the failed: {output}"
        );
        assert!(summary.int("stream_bytes_min") > 0, "{output}");
        let (closes, others) = early_close_lines(&errors, "IdleTimeout");
        assert_eq!(closes.len(), 2, "a line for each close: {errors}");
        assert!(
            closes.iter().all(|line| line.contains("Silent")),
            "each with its reason: {errors}"
        );
        check_total(&others, 2, &errors);
    }

    #[test]
    fn the_client_names_the_first_ten_early_closes_with_their_initiator_and_then_their_total() {
        // The server refuses twelve of thirteen connections at once, while the one it serves
        // measures.
        let (_server, addr) = start_picky_server(&loopback(Mode::Server, 0), Refusal::Refuse, 12);
        let flags = Flags {
            duration_secs: 1,
            num_conns: 13,
            port: addr.port(),
            ..loopback(Mode::Client, 0)
        };
        let client = config::client_config(&flags, addr.ip()).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = run_client_with(&flags, addr, client, &mut out, &mut err);
        let output = String::from_utf8(out).unwrap();
        let errors = String::from_utf8(err).unwrap();
        let conns = result.unwrap_or_else(|error| {
            panic!("the run succeeds with one measured: {error}\n{output}{errors}")
        });
        assert_eq!(conns.len(), 1, "{output}");
        let summary = read_summary(&output, "tperf_summary", &saturate_keys());
        assert_eq!(
            ["conns", "streams_opened", "conns_failed"].map(|key| summary.int(key)),
            [1, 1, 12],
            "{output}"
        );
        let (closes, others) = early_close_lines(&errors, "Peer");
        assert_eq!(
            closes.len(),
            10,
            "a line for each of the first ten: {errors}"
        );
        assert!(
            closes.iter().all(|line| line.contains("Transport")),
            "each with the peer's CONNECTION_CLOSE: {errors}"
        );
        assert_eq!(others.len(), 1, "then one line with the total: {errors}");
        check_total(&others, 12, &errors);
    }

    #[test]
    fn a_client_whose_every_connection_closes_early_reports_each_close_and_fails_as_before() {
        // The server never answers any of the three connections, which close on the client's
        // idle timeout of 400 ms.
        let (_server, addr) = start_picky_server(&loopback(Mode::Server, 0), Refusal::Ignore, 3);
        let flags = Flags {
            duration_secs: 1,
            num_conns: 3,
            initial_rtt_ms: Some(10),
            port: addr.port(),
            ..loopback(Mode::Client, 0)
        };
        let client = idling_client(&flags, addr, Duration::from_millis(400));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = run_client_with(&flags, addr, client, &mut out, &mut err);
        let output = String::from_utf8(out).unwrap();
        let errors = String::from_utf8(err).unwrap();
        assert!(
            matches!(result, Err(RunError::Closed(CloseReason::Silent))),
            "the error that exits 1 when no connection measured: {result:?}\n{errors}"
        );
        assert_eq!(output, "", "no result lines and no summary line");
        let (closes, others) = early_close_lines(&errors, "IdleTimeout");
        assert_eq!(
            closes.len(),
            3,
            "every connection's close, not only the first: {errors}"
        );
        assert!(
            closes.iter().all(|line| line.contains("Silent")),
            "each with its reason: {errors}"
        );
        check_total(&others, 3, &errors);
    }

    #[test]
    fn a_paced_loopback_run_on_the_realtime_clock_reports_a_small_non_negative_minimum_latency() {
        // One host's CLOCK_REALTIME on both sides, as two hosts whose clocks agree would have.
        let paced = |mode| Flags {
            num_streams: 2,
            object_rate: 50,
            latency_clock: LatencyClock::Realtime,
            ..loopback(mode, 0)
        };
        let server = start_server(&paced(Mode::Server)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                num_conns: 2,
                ..paced(Mode::Client)
            },
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(summary.get("latency_clock"), "realtime", "{output}");
        assert!(summary.int("objects") > 0, "{output}");
        assert_eq!(summary.int("bad_objects"), 0, "{output}");
        let min = summary.signed("lat_us_min");
        assert!(
            (0..50_000).contains(&min),
            "at least 0 and under 50 ms on loopback: {output}"
        );
        assert!(min <= summary.signed("lat_us_p50"), "{output}");
    }

    #[test]
    fn the_clients_object_rate_and_not_what_the_server_writes_sets_its_mode() {
        let server = |object_rate| {
            start_server(&Flags {
                num_streams: 2,
                object_rate,
                ..loopback(Mode::Server, 0)
            })
            .unwrap()
        };
        let client = |object_rate| Flags {
            duration_secs: 1,
            num_streams: 2,
            object_rate,
            ..loopback(Mode::Client, 0)
        };
        let output = client_output(&server(50), client(0));
        let summary = read_summary(&output, "tperf_summary", &saturate_keys());
        assert_eq!(summary.get("mode"), "saturate", "{output}");

        let output = client_output(&server(0), client(50));
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(summary.get("mode"), "paced", "{output}");
        assert_eq!(
            ["objects", "bad_objects"].map(|key| summary.int(key)),
            [0, 2],
            "each stream of zeros starts with a length of 0: {output}"
        );
    }

    #[test]
    fn a_client_whose_object_size_differs_from_the_servers_counts_bad_objects_and_no_latency() {
        let server = start_server(&Flags {
            num_streams: 2,
            object_rate: 50,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                num_streams: 2,
                object_rate: 50,
                object_size: 1000,
                ..loopback(Mode::Client, 0)
            },
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(
            ["objects", "bad_objects", "lat_us_max"].map(|key| summary.int(key)),
            [0, 2, 0],
            "each stream's first object is 1,200 bytes long: {output}"
        );
    }

    #[test]
    fn streams_per_conn_is_the_clients_num_streams_when_saturated_streams_roll_over() {
        // A stream's last bytes and its FIN go out in one push, and its replacement opens at once.
        let server = start_server(&Flags {
            num_streams: 2,
            bytes_per_stream: 100_000,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                num_conns: 2,
                num_streams: 2,
                ..loopback(Mode::Client, 0)
            },
        );
        let summary = read_summary(&output, "tperf_summary", &saturate_keys());
        assert_eq!(summary.get("mode"), "saturate", "{output}");
        assert_eq!(summary.int("streams_per_conn"), 2, "{output}");
        assert!(
            summary.int("streams_opened") > 2 * 2,
            "streams were replaced: {output}"
        );
    }

    #[test]
    fn paced_streams_roll_over_on_an_object_boundary_once_they_reach_bytes_per_stream() {
        // Each stream ends after the object that takes it to 3,000 bytes: its third, at 3,600.
        let paced = |mode| Flags {
            num_streams: 2,
            object_rate: 50,
            object_size: 1200,
            ..loopback(mode, 0)
        };
        let server = start_server(&Flags {
            bytes_per_stream: 3000,
            ..paced(Mode::Server)
        })
        .unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 2,
                num_conns: 2,
                ..paced(Mode::Client)
            },
        );
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(
            parsed.bytes < (440 + 4) * 1200,
            "the server paces rather than saturates: {output}"
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(summary.get("mode"), "paced", "{output}");
        assert_eq!(summary.int("conns"), 2, "{output}");
        assert_eq!(summary.int("streams_per_conn"), 2, "{output}");
        let opened = summary.int("streams_opened");
        assert!(opened > 2 * 2, "streams were replaced: {output}");
        // Each of the 4 streams rolls over every 3 objects, 60 ms, so about 33 times in 2 s.
        assert!(opened > 40, "{output}");
        assert_eq!(summary.int("stream_bytes_max"), 3600, "{output}");
        assert_eq!(
            summary.int("bad_objects"),
            0,
            "a stream ends on an object boundary: {output}"
        );
        // 2 connections × 2 streams × 50 objects per second × 2 s, within 10 %.
        assert!(
            (360..=440).contains(&summary.int("objects")),
            "rolling over loses no object: {output}"
        );
        assert!(summary.float("mbps") > 0.0, "{output}");
    }

    #[test]
    fn one_paced_connection_of_one_stream_completes_each_tick_with_its_one_object() {
        let paced = |mode| Flags {
            object_rate: 50,
            ..loopback(mode, 0)
        };
        let server = start_server(&paced(Mode::Server)).unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..paced(Mode::Client)
            },
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert!(summary.int("objects") >= 40, "{output}");
        assert!(
            summary.int("fanout_incomplete") <= 1,
            "every tick until the window closed reached the one stream, but for one sent as it \
             closed: {output}"
        );
        for percentile in ["p50", "p99", "p999"] {
            assert_eq!(
                summary.int(&format!("fanout_us_{percentile}")),
                summary.int(&format!("lat_us_{percentile}")),
                "a tick completes with its one object: {output}"
            );
        }
    }

    /// Runs a one-second client against `server`, which reports closed connections, and returns
    /// the connection the server closed and the server's summary line after the close.
    fn after_one_close(server: &RunningServer) -> (Closed, String) {
        client_output(
            server,
            Flags {
                duration_secs: 1,
                ..loopback(Mode::Client, 0)
            },
        );
        let closed = server
            .closed_connections()
            .recv_timeout(Duration::from_secs(10))
            .expect("the server closes the connection");
        (closed, server.summary_line())
    }

    #[test]
    fn a_server_without_kernel_release_reports_its_send_calls_and_no_release_or_hold_counts() {
        let server = start_server(&Flags {
            stats: true,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let (_, line) = after_one_close(&server);
        let served = read_summary(&line, "tperf_server_summary", &server_saturate_keys());
        let calls = served.int("sendmmsg_calls");
        let messages = served.int("sendmmsg_messages");
        let per_call = served.ints("messages_per_call");
        assert_eq!(per_call.len(), 8, "{line}");
        let counted: u64 = per_call.iter().sum();
        assert!(
            0 < counted && counted <= calls,
            "calls that sent a message count once: {line}"
        );
        assert!(
            counted <= messages && messages <= served.int("sent_datagrams"),
            "{line}"
        );
        assert_eq!(
            served.int("multi_connection_calls"),
            0,
            "one connection: {line}"
        );
        assert_eq!(served.ints("release_attempts"), [0; 4], "{line}");
        assert_eq!(served.ints("release_lateness"), [0; 8], "{line}");
        assert_eq!(
            served.ints("pacing_wake_lateness"),
            [0; 8],
            "unpaced: {line}"
        );
        for key in HOLD_KEYS {
            assert_eq!(served.int(key), 0, "{key}: {line}");
        }
    }

    #[test]
    fn a_release_hold_reaches_the_server_driver_and_its_counters_stay_zero_without_one() {
        let off = start_server(&unpaced_building_5_ms_ahead()).unwrap();
        assert!(
            off.startup_line().ends_with(" release_hold_us=0"),
            "{}",
            off.startup_line()
        );
        let (_, line) = after_one_close(&off);
        let served = read_summary(&line, "tperf_server_summary", &server_saturate_keys());
        for key in HOLD_KEYS {
            assert_eq!(served.int(key), 0, "{key} without a hold: {line}");
        }
        // Attempts by what they built: nothing, runs due at once, runs released later, both.
        let attempts = served.ints("release_attempts");
        assert!(attempts[1] > 0, "unpaced runs are due at once: {line}");
        assert_eq!(attempts[2..], [0, 0], "and never released later: {line}");
        assert!(
            served.ints("release_lateness").iter().sum::<u64>() > 0,
            "stamped runs reach the kernel: {line}"
        );
        assert!(
            served.ints("messages_per_call").iter().sum::<u64>() > 0,
            "{line}"
        );

        let held = start_server(&Flags {
            release_hold: Some(Duration::MAX),
            ..unpaced_building_5_ms_ahead()
        })
        .unwrap();
        assert!(
            held.startup_line().ends_with(" release_hold_us=max"),
            "{}",
            held.startup_line()
        );
        let (_, line) = after_one_close(&held);
        let served = read_summary(&line, "tperf_server_summary", &server_saturate_keys());
        assert!(
            served.int("hold_stop_flushes") > 0,
            "held runs go out once an attempt fills its batch: {line}"
        );
        // Without an age bound or a run released later the hold sets no bound, and every
        // connection builds ahead.
        for key in [
            "hold_flushes_age",
            "hold_flushes_stamp",
            "hold_late",
            "hold_blocked",
            "hold_carried_flushes",
        ] {
            assert_eq!(served.int(key), 0, "{key}: {line}");
        }
        assert!(served.ints("release_attempts")[1] > 0, "{line}");
    }

    #[test]
    fn a_paced_servers_summary_has_the_pacing_wakes_of_its_last_close_by_lateness() {
        let server = start_server(&Flags {
            host: "127.0.0.1".to_owned(),
            port: 0,
            stats: true,
            ..building_5_ms_ahead()
        })
        .unwrap();
        let (closed, line) = after_one_close(&server);
        let served = read_summary(&line, "tperf_server_summary", &server_saturate_keys());
        assert_eq!(
            served.ints("pacing_wake_lateness").iter().sum::<u64>(),
            closed.phase_pacing_wakes,
            "the wakes that the closed connection's line counts: {line}"
        );
        assert_eq!(
            served.int("dropped_initials"),
            closed.dropped_initials,
            "{line}"
        );
        assert!(
            served.ints("release_attempts").iter().sum::<u64>() > 0,
            "{line}"
        );
        for key in HOLD_KEYS {
            assert_eq!(served.int(key), 0, "{key} without a hold: {line}");
        }
    }

    #[test]
    fn the_worker_count_is_the_flag_or_one_per_cpu_and_at_most_the_cpus_and_256() {
        for ((requested, cpus), workers) in [
            ((1, 8), 1),
            ((4, 8), 4),
            ((0, 8), 8),
            ((16, 4), 4),
            ((4, 1), 1),
            ((0, 300), 256),
            ((300, 400), 256),
            ((0, 1), 1),
        ] {
            assert_eq!(
                worker_count(requested, cpus),
                workers,
                "--num_server_worker={requested} on {cpus} CPUs"
            );
        }
    }

    #[test]
    fn a_server_of_one_worker_per_cpu_checks_its_forward_group_against_that_count_before_binding() {
        let workers = crate::pin::allowed_cpus().unwrap().len().min(256);
        let forward_group = u16::try_from(workers + 1).unwrap();
        // A socket without SO_REUSEPORT holds the port, so a server that binds before the check
        // fails with a bind error instead.
        let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
        let error = start_server(&Flags {
            num_server_worker: 0,
            forward_group,
            ..loopback(Mode::Server, taken.local_addr().unwrap().port())
        })
        .expect_err("a group of another count");
        let expected = FlagError::ForwardGroupNotWorkerCount {
            forward_group,
            workers: u32::try_from(workers).unwrap(),
        };
        assert!(
            matches!(&error, RunError::Flag(flag) if *flag == expected),
            "{error:?}"
        );
        assert!(
            error
                .to_string()
                .ends_with(&format!("the server's worker count, which is {workers}")),
            "{error}"
        );
    }

    /// Starts a server of `workers` workers configured by `flags`, however many CPUs the test may
    /// run on.
    fn start_workers(flags: &Flags, workers: usize) -> RunningServer {
        start_server_with(flags, backend_options(flags), None, workers, None)
            .unwrap_or_else(|error| panic!("{workers} workers: {error}"))
    }

    #[test]
    fn two_workers_serve_connections_that_land_on_both_on_either_loop_with_or_without_a_group() {
        for host_loop in [HostLoop::Tokio, HostLoop::Manual] {
            for forward_group in [2, 0] {
                let case = format!("{host_loop:?}, --forward_group={forward_group}");
                let server = start_workers(
                    &Flags {
                        num_server_worker: 2,
                        forward_group,
                        host_loop,
                        ..loopback(Mode::Server, 0)
                    },
                    2,
                );
                let output = client_output(
                    &server,
                    Flags {
                        duration_secs: 1,
                        num_conns: 32,
                        host_loop,
                        ..loopback(Mode::Client, 0)
                    },
                );
                let summary = read_summary(&output, "tperf_summary", &saturate_keys());
                assert_eq!(summary.int("conns"), 32, "{case}: {output}");
                assert!(
                    summary.float("conn_mbps_min") > 0.0,
                    "{case}: every connection moved bytes: {output}"
                );
                let line = server.summary_line();
                let served = read_summary(&line, "tperf_server_summary", &server_saturate_keys());
                assert_eq!(
                    [served.int("conns"), served.int("workers")],
                    [32, 2],
                    "{case}: {line}"
                );
                // Each connection comes from a port of its own, so the reuseport hash puts all 32
                // on one worker with probability 2^-31.
                let per_worker = served.ints("worker_conns");
                assert_eq!(per_worker.len(), 2, "{case}: {line}");
                assert!(
                    per_worker.iter().all(|&conns| conns > 0),
                    "{case}: both workers accept connections: {line}"
                );
                assert_eq!(per_worker.iter().sum::<u64>(), 32, "{case}: {line}");
                let slots = server.summary.counters.worker_tallies();
                assert_eq!(slots.len(), 2, "{case}: {slots:?}");
                assert!(
                    slots.iter().all(|slot| slot.turns > 0),
                    "{case}: each worker copies its own driver's counters: {slots:?}"
                );
            }
        }
    }

    #[test]
    fn a_worker_that_cannot_bind_fails_the_server_once_the_workers_before_it_have_stopped() {
        for host_loop in [HostLoop::Tokio, HostLoop::Manual] {
            let port = UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let flags = Flags {
                num_server_worker: 2,
                host_loop,
                ..loopback(Mode::Server, port)
            };
            // Without SO_REUSEPORT the second worker cannot bind the first one's address.
            let mut options = backend_options(&flags);
            options.socket.reuse_port = false;
            let error = start_server_with(&flags, options, None, 2, None)
                .expect_err("the second worker cannot bind");
            let in_use = matches!(&error, RunError::Start(error) if error.contains("in use"));
            assert!(in_use, "{host_loop:?}: {error:?}");
            UdpSocket::bind(("127.0.0.1", port)).unwrap_or_else(|error| {
                panic!("{host_loop:?}: the first worker still holds its socket: {error}")
            });
        }
    }

    #[test]
    fn paced_objects_reach_thirty_two_connections_on_two_workers_at_the_rate_with_low_latency() {
        // Under `sanitized`, 32 connections at 50 objects a second outrun a small host's cores.
        let object_rate = if cfg!(sanitized) { 10 } else { 50 };
        let paced = |mode| Flags {
            object_rate,
            object_size: 1200,
            ..loopback(mode, 0)
        };
        let server = start_workers(
            &Flags {
                num_server_worker: 2,
                forward_group: 2,
                ..paced(Mode::Server)
            },
            2,
        );
        let output = client_output(
            &server,
            Flags {
                duration_secs: 2,
                num_conns: 32,
                ..paced(Mode::Client)
            },
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(summary.get("mode"), "paced", "{output}");
        // 32 connections × 1 stream × rate × 2 s, within 10 %: 2880..=3520 at 50, 576..=704 at 10.
        let objects = summary.int("objects");
        let expected = 32 * u64::from(object_rate) * 2;
        assert!(
            (expected * 9 / 10..=expected * 11 / 10).contains(&objects),
            "{output}"
        );
        assert_eq!(summary.int("bad_objects"), 0, "{output}");
        // Under `sanitized` the latency tail depends on how busy the host is.
        if !cfg!(sanitized) {
            assert!(
                summary.int("lat_us_p99") < 50_000,
                "p99 under 50 ms on idle loopback: {output}"
            );
        }
        let line = server.summary_line();
        let served = read_summary(&line, "tperf_server_summary", &server_paced_keys());
        assert_eq!(
            [served.int("conns"), served.int("workers")],
            [32, 2],
            "{line}"
        );
        assert!(
            served.int("objects_sent") >= objects,
            "the server sent at least what the client received: {line}"
        );
    }

    #[test]
    fn both_workers_of_a_paced_server_stamp_their_objects_on_the_realtime_clock() {
        // One host's CLOCK_REALTIME on both sides. The connections land on both workers, and an
        // object that either worker stamped on CLOCK_MONOTONIC would show a latency of decades.
        let paced = |mode| Flags {
            object_rate: 50,
            latency_clock: LatencyClock::Realtime,
            ..loopback(mode, 0)
        };
        let server = start_workers(
            &Flags {
                num_server_worker: 2,
                forward_group: 2,
                ..paced(Mode::Server)
            },
            2,
        );
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                num_conns: 32,
                ..paced(Mode::Client)
            },
        );
        let line = server.summary_line();
        let served = read_summary(&line, "tperf_server_summary", &server_paced_keys());
        let per_worker = served.ints("worker_conns");
        assert!(
            per_worker.len() == 2 && per_worker.iter().all(|&conns| conns > 0),
            "both workers accept connections: {line}"
        );
        let summary = read_summary(&output, "tperf_summary", &paced_keys());
        assert_eq!(summary.get("latency_clock"), "realtime", "{output}");
        assert!(summary.int("objects") > 0, "{output}");
        assert_eq!(summary.int("bad_objects"), 0, "{output}");
        assert!(
            summary.signed("lat_us_max") < 10_000_000,
            "every object, whichever worker sent it, under 10 s: {output}"
        );
        let min = summary.signed("lat_us_min");
        assert!(
            (0..50_000).contains(&min),
            "at least 0 and under 50 ms on loopback: {output}"
        );
    }

    #[test]
    fn every_worker_of_a_server_joins_one_forward_only_group_of_the_worker_count() {
        let server = start_workers(
            &Flags {
                num_server_worker: 2,
                forward_group: 2,
                ..loopback(Mode::Server, 0)
            },
            2,
        );
        let groups = server.summary.counters.groups();
        assert_eq!(groups.len(), 2, "a group for each worker's driver");
        assert!(
            groups.iter().all(|group| Arc::ptr_eq(group, &groups[0])),
            "one group per server"
        );
        assert_eq!(groups[0].workers(), 2);
        let without = start_workers(
            &Flags {
                num_server_worker: 2,
                ..loopback(Mode::Server, 0)
            },
            2,
        );
        assert!(
            without.summary.counters.groups().is_empty(),
            "--forward_group=0 builds none"
        );
    }

    #[test]
    fn each_worker_pins_its_own_thread_to_its_cpu_on_either_loop() {
        let allowed = crate::pin::allowed_cpus().unwrap();
        let cpus = vec![allowed[0], *allowed.last().unwrap()];
        for host_loop in [HostLoop::Tokio, HostLoop::Manual] {
            let flags = Flags {
                num_server_worker: 2,
                host_loop,
                ..loopback(Mode::Server, 0)
            };
            let server =
                start_server_with(&flags, backend_options(&flags), None, 2, Some(cpus.clone()))
                    .unwrap();
            assert_eq!(
                server.worker_cpus().unwrap(),
                [vec![cpus[0]], vec![cpus[1]]],
                "{host_loop:?}"
            );
            assert_eq!(
                crate::pin::allowed_cpus().unwrap(),
                allowed,
                "{host_loop:?}: the caller's thread stays as it was"
            );
        }
    }

    #[test]
    fn a_hosted_server_refuses_a_worker_count_other_than_one_naming_the_flag() {
        let worker = ManagedWorker::new(WORKER_COMMANDS).unwrap();
        let (started_tx, started) = mpsc::channel();
        worker
            .handle()
            .submit(move |context| {
                let open = |addr, options: &MmsgOptions| {
                    Ok((MmsgBackend::bind(addr, options)?, HostTimers::tokio()))
                };
                let refused = [2, 0].map(|num_server_worker| {
                    let flags = Flags {
                        num_server_worker,
                        ..loopback(Mode::Server, 0)
                    };
                    match start_hosted_server(context, &flags, open) {
                        Err(RunError::Start(error)) => Ok(error),
                        Err(error) => Err(format!("refused as {error:?}")),
                        Ok(_) => Err("started".to_owned()),
                    }
                });
                let _ = started_tx.send(refused);
            })
            .unwrap();
        for (workers, refused) in [2, 0].into_iter().zip(started.recv().unwrap()) {
            let error = refused.unwrap_or_else(|error| {
                panic!("--num_server_worker={workers}: {error}, not a start error")
            });
            assert!(
                error.contains("num_server_worker"),
                "--num_server_worker={workers}: {error}"
            );
        }
    }

    /// The keys of a handshake client's summary line.
    const HANDSHAKE_KEYS: [&str; 7] = [
        "kind",
        "connections",
        "warmup",
        "resumed",
        "early_accepted",
        "group",
        "suite",
    ];

    /// How long a test waits for a server to finish with a connection.
    const FINISH_WAIT: Duration = Duration::from_secs(10);

    const KINDS: [HandshakeKind; 3] = [
        HandshakeKind::Full,
        HandshakeKind::Resumed,
        HandshakeKind::ZeroRtt,
    ];

    /// Returns the connections a handshake client of `kind` makes for `measured` measured ones,
    /// and so the ones its server serves: a resuming client first fetches a ticket.
    fn served(kind: HandshakeKind, measured: u32) -> u32 {
        measured + u32::from(kind != HandshakeKind::Full)
    }

    /// Returns flags for a server on loopback that issues tickets, runs its handshakes on
    /// `backend` and finishes after `conns` connections.
    fn handshake_server(backend: TlsBackend, conns: u32) -> Flags {
        Flags {
            tls_backend: backend,
            tickets: true,
            handshakes: Some(conns),
            ..loopback(Mode::Server, 0)
        }
    }

    /// Runs a client of `measured` handshakes of `kind` against `server`, and returns what it
    /// printed.
    fn handshake_client(server: &RunningServer, kind: HandshakeKind, measured: u32) -> String {
        client_output(
            server,
            Flags {
                handshakes: Some(measured),
                handshake_kind: Some(kind),
                duration_secs: 1,
                ..loopback(Mode::Client, 0)
            },
        )
    }

    /// Waits until `server` has finished with `conns` connections, checks that it finishes with
    /// no more, and returns what it counted.
    fn finish(server: &RunningServer, conns: u32, case: &str) -> HandshakeServerTally {
        for conn in 1..=conns {
            server
                .finished_connections()
                .recv_timeout(FINISH_WAIT)
                .unwrap_or_else(|error| panic!("{case}: connection {conn} of {conns}: {error}"));
        }
        assert!(
            server
                .finished_connections()
                .recv_timeout(Duration::from_millis(200))
                .is_err(),
            "{case}: no connection beyond the client's"
        );
        server.handshake_tally().unwrap()
    }

    /// Checks the summary line in `output` of a client that made `measured` handshakes of `kind`
    /// with tickets that allow early data.
    fn check_handshakes(output: &str, kind: HandshakeKind, measured: u64, case: &str) {
        let summary = read_summary(output, "tperf_handshake_summary", &HANDSHAKE_KEYS);
        let name = match kind {
            HandshakeKind::Full => "full",
            HandshakeKind::Resumed => "resumed",
            HandshakeKind::ZeroRtt => "zero_rtt",
        };
        let resumes = kind != HandshakeKind::Full;
        let early = kind == HandshakeKind::ZeroRtt;
        assert_eq!(summary.get("kind"), name, "{case}");
        assert_eq!(
            (
                summary.int("connections"),
                summary.int("warmup"),
                summary.int("resumed"),
                summary.int("early_accepted"),
            ),
            (
                measured,
                u64::from(resumes),
                if resumes { measured } else { 0 },
                if early { measured } else { 0 },
            ),
            "{case}: {output}"
        );
        assert_eq!(
            (summary.get("group"), summary.get("suite")),
            ("X25519", "TLS13_AES_128_GCM_SHA256"),
            "{case}"
        );
    }

    #[test]
    fn full_resumed_and_zero_rtt_handshakes_run_on_either_tls_backend_and_the_server_finishes_after_its_connections()
     {
        for backend in [TlsBackend::Inline, TlsBackend::External] {
            for kind in KINDS {
                let case = format!("{backend:?} {kind:?}");
                let conns = served(kind, 5);
                let server = start_server(&handshake_server(backend, conns)).unwrap();
                let output = handshake_client(&server, kind, 5);
                check_handshakes(&output, kind, 5, &case);
                let tally = finish(&server, conns, &case);
                assert_eq!(tally.conns, u64::from(conns), "{case}");
                let early = if kind == HandshakeKind::ZeroRtt { 5 } else { 0 };
                assert_eq!(
                    (tally.zero_rtt_accepted, tally.zero_rtt_rejected),
                    (early, 0),
                    "{case}: {tally:?}"
                );
            }
        }
    }

    #[test]
    fn an_external_servers_handshakes_run_on_the_drivers_tls_host() {
        let server = start_server(&Flags {
            tls_backend: TlsBackend::External,
            ..loopback(Mode::Server, 0)
        })
        .unwrap();
        let output = client_output(
            &server,
            Flags {
                duration_secs: 1,
                ..loopback(Mode::Client, 0)
            },
        );
        let parsed =
            report::parse(&output).unwrap_or_else(|| panic!("no result lines in {output:?}"));
        assert!(parsed.bytes > 0, "{output}");
        assert!(
            server
                .summary
                .counters
                .driver_host_calls
                .load(AtomicOrdering::Relaxed)
                > 0,
            "the driver's TLS phase called the host"
        );
    }

    /// A TLS host that runs each handshake on rustls and counts the inputs it is handed.
    struct CountingHost {
        inner: RustlsHost,
        inputs: Arc<AtomicU64>,
    }

    impl TlsHost for CountingHost {
        fn handle(&mut self, conn: TlsConnId, input: TlsInput<'_>) -> TlsPoll {
            self.inputs.fetch_add(1, AtomicOrdering::Relaxed);
            self.inner.handle(conn, input)
        }

        fn poll_ready(&mut self) -> Option<(TlsConnId, TlsStep)> {
            self.inner.poll_ready()
        }

        fn cancel(&mut self, conn: TlsConnId) {
            self.inner.cancel(conn);
        }
    }

    #[test]
    fn a_host_supplied_through_the_seam_serves_full_resumed_and_zero_rtt_handshakes() {
        for kind in KINDS {
            let case = format!("{kind:?}");
            let inputs = Arc::new(AtomicU64::new(0));
            let counted = Arc::clone(&inputs);
            let (cert, key) = config::self_signed().unwrap();
            let tls = mvfstr_tls::server_config(
                mvfstr_crypto::default_provider(),
                Arc::new(DefaultTimeProvider),
                vec![cert],
                key,
                &[config::ALPN],
            )
            .unwrap();
            let tls = Arc::new(mvfstr_tls::early_data_server_config(&tls));
            let conns = served(kind, 5);
            let server = start_server_with_host(
                &handshake_server(TlsBackend::External, conns),
                Box::new(move || {
                    ExternalTlsHost::new(Box::new(CountingHost {
                        inner: RustlsHost::server(tls),
                        inputs: counted,
                    }))
                }),
            )
            .unwrap();
            let output = handshake_client(&server, kind, 5);
            assert!(
                inputs.load(AtomicOrdering::Relaxed) >= u64::from(conns),
                "{case}: every handshake ran on the supplied host"
            );
            check_handshakes(&output, kind, 5, &case);
            assert_eq!(finish(&server, conns, &case).conns, u64::from(conns));
        }
    }

    #[test]
    fn a_resuming_client_refuses_a_handshake_count_that_its_warm_up_connection_overflows() {
        // An address that never answers: a connection that started would reach it.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let port = silent.local_addr().unwrap().port();
        for kind in ["resumed", "zero_rtt"] {
            let args = [
                "--mode=client".to_owned(),
                "--host=127.0.0.1".to_owned(),
                format!("--port={port}"),
                "--handshakes=4294967295".to_owned(),
                format!("--handshake_kind={kind}"),
            ];
            let mut out = Vec::new();
            let result = run_client(&Flags::parse(args).unwrap(), &mut out);
            let bad = FlagError::BadValue {
                flag: "handshakes".to_owned(),
                value: "4294967295".to_owned(),
            };
            assert!(
                matches!(&result, Err(RunError::Flag(error)) if *error == bad),
                "{kind}: {result:?}"
            );
            assert!(out.is_empty(), "{kind}: no summary line");
        }
        let mut datagram = [0; 1500];
        assert_eq!(
            silent.recv(&mut datagram).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "no connection started"
        );
    }
}
