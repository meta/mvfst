/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The endpoint driver and its builder.

use std::cell::Cell;
use std::cell::RefCell;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::num::NonZeroU32;
use std::panic::AssertUnwindSafe;
use std::panic::catch_unwind;
use std::rc::Rc;
use std::rc::Weak;
use std::sync::Arc;
use std::task::Waker;
use std::time::Duration;
use std::time::Instant;

use mvfstr_io::Backend;
use mvfstr_io::TxCaps;
use mvfstr_proto::CidLayout;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConfigError;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::ConnectError;
use mvfstr_proto::Endpoint;
use mvfstr_proto::EndpointConfig;
use mvfstr_proto::EndpointPools;
use mvfstr_proto::NewConnectionGate;
use mvfstr_proto::ServerConfig;
use mvfstr_proto::SrcPortBlocklist;
use mvfstr_proto::TapBuf;
use mvfstr_proto::TlsHost;
use roxygen_runtime::panic::discard_panic;
use roxygen_runtime::worker::CleanupRegistrationError;
use roxygen_runtime::worker::WorkerContext;
use rustls::pki_types::ServerName;

use crate::ChainError;
use crate::CloseCode;
use crate::ConnHandle;
use crate::HostTimers;
use crate::MeterSampling;
use crate::NewConnLimits;
use crate::PhaseMeter;
use crate::QuicApplication;
use crate::RxProbe;
use crate::StatsDelta;
use crate::Steering;
use crate::UnfinishedHandshakes;
use crate::WorkBudget;
use crate::chain;
use crate::stats::Collector;
#[cfg(test)]
use crate::timers::Kind;
use crate::turn::ConnectionSnapshot;
use crate::turn::Core;
use crate::turn::EndpointStats;
use crate::turn::Limits;
use crate::turn::QUIESCE_CLOSE;
use crate::turn::Server;
use crate::turn::TapHook;
#[cfg(test)]
use crate::turn::TxRecord;

/// The task that runs one endpoint on a Roxygen worker: it owns the worker's UDP sockets through
/// backends of type `B`, the sans-IO endpoint and the slab of connections and sessions, and runs
/// one turn each time it is woken. Built with [`EndpointDriver::builder`] and started with
/// [`EndpointDriverBuilder::spawn`].
pub struct EndpointDriver<A: QuicApplication, B: Backend> {
    _types: PhantomData<(A, B)>,
}

impl<A: QuicApplication, B: Backend> EndpointDriver<A, B> {
    /// Starts building a driver for `application`, whose connections share `config`. The
    /// backend type is named here, as in `EndpointDriver::<_, SomeBackend>::builder(..)`. With an
    /// [`AlpnRouter`](crate::AlpnRouter) as `application`, the driver serves the applications of
    /// several ALPN protocols on one port.
    pub fn builder(config: Arc<EndpointConfig>, application: A) -> EndpointDriverBuilder<A, B> {
        EndpointDriverBuilder {
            config,
            application,
            server: None,
            backend_options: B::Options::default(),
            limits: Limits::default(),
            worker: None,
            steering: None,
            host_timers: None,
            budget: None,
            tls_host: None,
            pools: None,
            abort_on_panic: false,
            tap_cap: TapBuf::DEFAULT_CAP,
            on_tap: None,
            meter: None,
        }
    }
}

impl<A: QuicApplication, B: Backend> fmt::Debug for EndpointDriver<A, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointDriver").finish_non_exhaustive()
    }
}

/// Where a server driver accepts connections.
enum ServerSocket<B> {
    /// A socket the driver binds to this address.
    Bind(SocketAddr),
    /// A socket the caller opened.
    Given(B),
}

/// A builder for an [`EndpointDriver`].
pub struct EndpointDriverBuilder<A: QuicApplication, B: Backend> {
    config: Arc<EndpointConfig>,
    application: A,
    server: Option<(ServerSocket<B>, Arc<ServerConfig>)>,
    backend_options: B::Options,
    limits: Limits,
    worker: Option<(u16, u16)>,
    steering: Option<Arc<Steering>>,
    host_timers: Option<HostTimers>,
    budget: Option<WorkBudget>,
    tls_host: Option<Box<dyn TlsHost>>,
    pools: Option<EndpointPools>,
    abort_on_panic: bool,
    tap_cap: usize,
    on_tap: Option<TapHook>,
    meter: Option<(Box<dyn PhaseMeter>, MeterSampling)>,
}

impl<A: QuicApplication, B: Backend> EndpointDriverBuilder<A, B> {
    /// Replaces the per-turn caps and the transmit batch limit, so tests can reach them with
    /// little traffic.
    #[cfg(test)]
    pub(crate) fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Accepts connections on a UDP socket bound to `addr` (SO_REUSEPORT, so each worker binds
    /// its own and sets its index with [`worker`](Self::worker)), with `config`. Without this the
    /// endpoint only opens connections.
    pub fn bind_server(mut self, addr: SocketAddr, config: Arc<ServerConfig>) -> Self {
        self.server = Some((ServerSocket::Bind(addr), config));
        self
    }

    /// Accepts connections on `backend`, a server socket the caller opened, with `config`,
    /// instead of [`bind_server`](Self::bind_server); the later of the two calls applies.
    pub fn serve(mut self, backend: B, config: Arc<ServerConfig>) -> Self {
        self.server = Some((ServerSocket::Given(backend), config));
        self
    }

    /// Makes the driver worker `index` of `count` workers whose drivers bind the same server
    /// address. Every connection ID its endpoint issues then names that worker, and the driver
    /// never answers a packet that names another worker with a stateless reset: it forwards the
    /// packet to that worker in a forward-only [`steering`](Self::steering) group, and drops it
    /// otherwise. The worker a forwarded packet names routes it as one its own socket received, so
    /// it may reset one for a connection it does not have. Without this call the endpoint config
    /// is used as given.
    pub fn worker(mut self, index: u16, count: u16) -> Self {
        self.worker = Some((index, count));
        self
    }

    /// Makes the driver a member of `group`, whose drivers serve the same address.
    ///
    /// A group from [`Steering::new`] spreads new connections over its workers: the driver that
    /// receives a client's first Initial hands it to the next worker in turn, which accepts it and
    /// issues connection IDs that name it. The kernel must deliver every later datagram to the
    /// worker its connection ID names, so the server socket must be the one this worker bound
    /// `index`-th, `index` as given to [`worker`](Self::worker), into a SO_REUSEPORT group that
    /// carries [`steer_by_connection_id`](mvfstr_io::socket::steer_by_connection_id). That program
    /// reads the worker from a connection ID's first byte, so such a group takes no endpoint
    /// config with [`CidLayout::MvfstV2`] IDs.
    ///
    /// A group from [`Steering::forward_only`] steers no new connection. A datagram for a
    /// connection of another worker goes to that worker, whose driver routes it.
    ///
    /// [`spawn`](Self::spawn) fails with [`DriverError::Config`] unless the server socket was
    /// given with [`serve`](Self::serve), [`worker`](Self::worker) set the group's worker count,
    /// and the group may serve the endpoint config's connection IDs.
    pub fn steering(mut self, group: Arc<Steering>) -> Self {
        self.steering = Some(group);
        self
    }

    /// Caps the datagrams one transmit attempt builds at `segments`, at least 1, and at most the
    /// backend's limit with GSO or 64 without (the default), as `--writes_per_loop` does in
    /// mvfst's tperf. Without GSO, each datagram is a message of its own.
    pub fn max_segments(mut self, segments: u16) -> Self {
        self.limits.max_segments = segments.max(1);
        self
    }

    /// Lets a server socket with kernel release hold the runs of connections that build ahead
    /// across transmit attempts, so that one flush hands the runs of many connections to the
    /// kernel. A run due at once waits at most about `hold` and one attempt; a run released later
    /// reaches the kernel by half its lead and one attempt, or by `hold` if that comes first.
    /// `Duration::MAX` sets no bound on the wait of runs due at once, which then leave at the end
    /// of the transmit phase or with another flush. The runs of unpaced connections that do not
    /// build ahead also wait for one of those flushes. Default: off, so each attempt on such a
    /// socket is flushed on its own.
    pub fn release_hold(mut self, hold: Duration) -> Self {
        self.limits.release_hold = Some(hold);
        self
    }

    /// Bounds at `bytes` the Initials of new connections that the server keeps for a later turn
    /// once a turn's connection attempts run out, and with the same bound the datagrams that other
    /// workers of a [`steering`](Self::steering) group hand to this one. Each datagram counts as
    /// its length, but at least 1,200 bytes, the smallest datagram that may carry a client's
    /// Initial. A datagram that would pass a bound is dropped and counted in
    /// [`EndpointStats::dropped_initials`], and its client sends it again. Default: 4 MiB.
    pub fn waiting_initial_bytes(mut self, bytes: usize) -> Self {
        self.limits.waiting_initial_bytes = bytes;
        self
    }

    /// Bounds the receive calls one receive phase makes on the server socket at `calls`, each call
    /// that returns a batch, an empty one or an error counted; at the bound the next turn reads
    /// on. One call can make several system calls: [`MmsgBackend`](mvfstr_io::MmsgBackend)'s
    /// `poll_recv` reads on past full batches whose every datagram it discarded, within tokio's
    /// task budget. A connection's own socket keeps four batches per turn. Default: 32.
    pub fn server_receive_calls(mut self, calls: NonZeroU16) -> Self {
        self.limits.server_rx_calls = calls;
        self
    }

    /// Sets when a receive phase reads the server socket although the host has not reported it
    /// readable, or turns that off with `None`. Default: after 2,048 datagrams sent, without a time
    /// trigger.
    pub fn receive_probe(mut self, probe: Option<RxProbe>) -> Self {
        self.limits.rx_probe = probe;
        self
    }

    /// Sets the timers that wake the driver. Default [`HostTimers::tokio`], the timers of a
    /// Roxygen worker on Tokio; a host without a Tokio reactor passes its own.
    pub fn host_timers(mut self, timers: HostTimers) -> Self {
        self.host_timers = Some(timers);
        self
    }

    /// Runs the driver's polls under `budget`, which the drivers of one host share. The work of a
    /// poll then comes in units: one transmit attempt, one receive chunk of up to 64 datagrams,
    /// one accept, one application visit, one intake serve, one waiting Initial. The driver checks
    /// the budget before each unit of a poll but the first. Once the slice has closed, the poll
    /// ends with the rest of the work left in place and the driver's task woken again, so the
    /// next poll continues where this one ended. A poll entered while the slice is closed or the
    /// budget held does not run any work, unless the budget has a grant pending, which lets it run
    /// one unit. A budget also caps each transmit attempt at 64 datagrams. Without a budget, each
    /// poll runs whole turns.
    pub fn work_budget(mut self, budget: WorkBudget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Runs the handshakes of the connections whose configs name an External TLS backend
    /// ([`ServerTls::External`](mvfstr_proto::ServerTls::External),
    /// [`ClientTls::External`](mvfstr_proto::ClientTls::External)) on `host`, on the driver's
    /// thread. A step the host answers at once leaves in the turn of the call unless a stop under a
    /// work budget delays it. A host that answers `Pending` must wake the driver through
    /// [`EndpointHandle::tls_waker`] once the step is ready. Without a host, the sessions drive
    /// those handshakes through [`Conn`](crate::Conn).
    pub fn tls_host(mut self, host: Box<dyn TlsHost>) -> Self {
        self.tls_host = Some(host);
        self
    }

    /// Has the connections of the driver's endpoint recycle their buffers through `pools`, which
    /// the endpoints of other drivers on the same thread may share, instead of pools of its own.
    /// Default: pools of its own.
    pub fn pools(mut self, pools: EndpointPools) -> Self {
        self.pools = Some(pools);
        self
    }

    /// With `on`, a panic outside every connection's guard aborts the process, after one line on
    /// stderr names the driver, the site and the panic's message, instead of ending the driver
    /// with every connection in it. Read only after such a panic. Default: off.
    pub fn abort_on_driver_panic(mut self, on: bool) -> Self {
        self.abort_on_panic = on;
        self
    }

    /// Bounds at `bytes` the instrumentation records the driver's connections write between drains
    /// ([`Connection::set_tap_mask`](mvfstr_proto::Connection::set_tap_mask)). A record group that
    /// would pass the bound is skipped and counted in its connection's `tap_overflows`. The buffer
    /// starts empty and grows by doubling, so a driver whose connections keep mask 0 never
    /// allocates it. Default: 1 MiB.
    pub fn tap_cap(mut self, bytes: usize) -> Self {
        self.tap_cap = bytes;
        self
    }

    /// Hands the instrumentation records to `hook` at the end of each poll that leaves records in
    /// the buffer, outside every borrow of the driver, with their epoch: the time the first of
    /// them was written, which their times count from. The buffer is then emptied, as
    /// [`EndpointHandle::drain_tap`] empties it. Default: none, so the records wait for
    /// `drain_tap`.
    pub fn on_tap(mut self, hook: impl FnMut(&[u8], Instant) + 'static) -> Self {
        self.on_tap = Some(Box::new(hook));
        self
    }

    /// Calls `meter` around the receive and transmit phases of the turns that `sampling` picks, as
    /// [`PhaseMeter`] describes: one turn in [`MeterSampling::one_in`] on average, at gaps drawn
    /// uniformly from 1 to twice that less one turns, so periodic traffic does not lock to them.
    /// [`EndpointHandle::set_meter_sampling`] changes how often on the running driver. A turn the
    /// sampling does not pick costs one countdown step, and with `one_in` set to `None` one branch.
    /// Without a meter, the driver meters nothing.
    pub fn phase_meter(mut self, meter: Box<dyn PhaseMeter>, sampling: MeterSampling) -> Self {
        self.meter = Some((meter, sampling));
        self
    }

    /// Sets the socket settings of every backend the driver opens. Default `B::Options::default()`.
    pub fn backend_options(mut self, options: B::Options) -> Self {
        self.backend_options = options;
        self
    }

    /// Binds the sockets and starts the driver on `worker`, as a task polled only when woken and
    /// registered with the worker's cleanup scope, so worker shutdown drains it. Must run on the
    /// worker's thread. It draws once from the random source of the driver's connection IDs (the
    /// server config's, or else the default crypto provider's), so that a crypto library's
    /// one-time seeding runs at start rather than in a turn.
    pub fn spawn(self, worker: &WorkerContext) -> Result<EndpointHandle<A, B>, DriverError> {
        // The steering program reads a connection ID's worker from its first byte, which does not
        // hold the worker of a version 2 ID, so under those a group may only forward.
        let v2 = matches!(self.config.cid_layout(), CidLayout::MvfstV2 { .. });
        let steering = match self.steering {
            None => None,
            Some(group) => match (self.worker, &self.server) {
                (Some((index, count)), Some((ServerSocket::Given(_), _)))
                    if count == group.workers() && (group.forwards() || !v2) =>
                {
                    Some((group, index))
                }
                _ => return Err(ConfigError::OutOfRange { field: "steering" }.into()),
            },
        };
        let config = match self.worker {
            Some((index, count)) => self.config.to_builder().worker(index, count).build()?,
            None => self.config,
        };
        let server = match self.server {
            Some((ServerSocket::Bind(addr), config)) => {
                Some(Server::new(B::bind(addr, &self.backend_options)?, config)?)
            }
            Some((ServerSocket::Given(backend), config)) => Some(Server::new(backend, config)?),
            None => None,
        };
        let mut endpoint = Endpoint::new(
            config,
            server.as_ref().map(|server| Arc::clone(server.config())),
        );
        // Set first: each accepted connection fixes its build horizon from the release horizon.
        if let Some(server) = &server {
            endpoint.set_release_horizon(server.caps().release.horizon());
        }
        if let Some(pools) = self.pools {
            endpoint.set_pools(pools);
        }
        let core = Rc::new(
            Core::new(
                worker,
                endpoint,
                self.application,
                server,
                self.backend_options,
                self.limits,
                steering,
                self.host_timers.unwrap_or_else(HostTimers::tokio),
            )
            .with_budget(self.budget)
            .with_tls_host(self.tls_host)
            .with_abort_on_panic(self.abort_on_panic)
            .with_tap(self.tap_cap, self.on_tap)
            .with_meter(self.meter),
        );
        let task = Rc::clone(&core);
        worker
            .register_scope(poll_fn(move |cx| {
                let poll = task.poll(cx);
                task.deliver_tap();
                poll
            }))?
            .activate()?
            .detach();
        Ok(EndpointHandle {
            core: Rc::downgrade(&core),
            last: core.last_stats(),
            stats: core.shared_stats(),
        })
    }
}

impl<A: QuicApplication, B: Backend> fmt::Debug for EndpointDriverBuilder<A, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let server = self.server.as_ref().map(|(socket, _)| match socket {
            ServerSocket::Bind(addr) => Some(*addr),
            ServerSocket::Given(backend) => backend.local_addr().ok(),
        });
        f.debug_struct("EndpointDriverBuilder")
            .field("server", &server)
            .finish_non_exhaustive()
    }
}

/// Control of a running driver from its own worker thread; not `Send`.
pub struct EndpointHandle<A: QuicApplication, B: Backend> {
    core: Weak<Core<A, B>>,
    /// The driver's counters as it ended.
    last: Rc<Cell<EndpointStats>>,
    /// The QUIC stats, which outlive the driver for the last take.
    stats: Rc<RefCell<Collector>>,
}

impl<A: QuicApplication, B: Backend> EndpointHandle<A, B> {
    /// Returns the server socket's local address, if the driver accepts connections.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.core.upgrade()?.local_addr()
    }

    /// Returns the server socket's capabilities, fixed at bind, if the driver accepts connections:
    /// among them its release horizon, which bounds every accepted connection's build horizon, and
    /// the send buffer the kernel granted.
    pub fn server_caps(&self) -> Option<TxCaps> {
        self.core.upgrade()?.server_caps()
    }

    /// Returns the waker that the driver's TLS host must wake, from any thread, when it completes
    /// a step it answered `Pending`; the driver then takes the step through
    /// [`TlsHost::poll_ready`]. `None` without a TLS host or once the driver has ended.
    pub fn tls_waker(&self) -> Option<Waker> {
        self.core.upgrade()?.tls_waker()
    }

    /// Opens a client connection to `remote` with `session` as its application state, on its own
    /// connected UDP socket, as [`connect_from`](Self::connect_from) with `None` does.
    pub fn connect(
        &self,
        remote: SocketAddr,
        server_name: ServerName<'static>,
        config: Arc<ClientConfig>,
        options: ConnOptions,
        session: A::Session,
    ) -> Result<ConnHandle, DriverConnectError> {
        self.connect_from(None, remote, server_name, config, options, session)
    }

    /// Opens a client connection to `remote` with `session` as its application state, on its own
    /// connected UDP socket from [`Backend::connect_from`]. An IPv4-mapped IPv6 `remote` becomes
    /// its IPv4 address before the driver checks or uses it, so a mapped unspecified address is
    /// refused and snapshots name the IPv4 address. A remote with nonzero IPv6 flowinfo, or with
    /// a nonzero scope on an address that is not link-local, is not supported, since Linux does
    /// not report either back on replies and the protocol checks them against the exact remote.
    ///
    /// With `local`, that socket is bound to the address on an ephemeral port before it connects,
    /// under the backend's source checks. The kernel ordinarily refuses an address the host does
    /// not have with [`io::ErrorKind::AddrNotAvailable`] at the bind, but a namespace can
    /// permit nonlocal binds, so success does not prove that the host owns the address. With
    /// `None`, the Linux backends let routing pick the source. A backend that does not bind a
    /// source returns [`io::ErrorKind::Unsupported`] for `Some`.
    ///
    /// The socket opens before the driver creates protocol state, so a refused source does not
    /// leave a connection behind. Fails with [`io::ErrorKind::NotConnected`] once the driver has
    /// stopped or started a quiesce, and with [`io::ErrorKind::Other`] if creating the connection
    /// panicked, in TLS or the application's TLS config. Such a panic is contained, and so is one
    /// in the `Drop` of a failed call's session, even after the driver has stopped; while the
    /// driver runs, each is counted in [`EndpointStats::contained_panics`].
    pub fn connect_from(
        &self,
        local: Option<IpAddr>,
        remote: SocketAddr,
        server_name: ServerName<'static>,
        config: Arc<ClientConfig>,
        options: ConnOptions,
        session: A::Session,
    ) -> Result<ConnHandle, DriverConnectError> {
        let Some(core) = self.core.upgrade() else {
            // The driver has ended, so the panic is not counted, but it stays inside this call.
            if let Err(payload) = catch_unwind(AssertUnwindSafe(move || drop(session))) {
                discard_panic(payload);
            }
            return Err(DriverConnectError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "the endpoint driver has stopped",
            )));
        };
        core.connect(local, remote, server_name, config, options, session)
    }

    /// Replaces the source ports the driver's endpoint refuses, as
    /// [`Endpoint::set_src_port_blocklist`] describes; the next connection attempt is checked
    /// against it. Once the driver has stopped, the call is ignored.
    pub fn set_src_port_blocklist(&self, blocklist: Option<Arc<SrcPortBlocklist>>) {
        if let Some(core) = self.core.upgrade() {
            core.set_src_port_blocklist(blocklist);
        }
    }

    /// Replaces what decides whether the driver's endpoint turns a new connection away, as
    /// [`Endpoint::set_new_connection_gate`] describes; the next connection attempt is checked
    /// with it. An attempt kept for a later turn is not asked about again, nor is the rest of its
    /// ClientHello. In a group from [`Steering::new`], an attempt can be asked about on each worker
    /// it reaches: the worker that receives an Initial asks before it hands the Initial over, and
    /// the worker it goes to asks again. Does nothing once the driver has stopped.
    pub fn set_new_connection_gate(&self, gate: Option<Box<dyn NewConnectionGate>>) {
        if let Some(core) = self.core.upgrade() {
            core.set_new_connection_gate(gate);
        }
    }

    /// Replaces the limits on new connections past which the driver answers an Initial without a
    /// valid retry token with a Retry, when its endpoint has a token secret; the next connection
    /// attempt is decided with them. The rate limiter keeps its counts unless the window changes.
    /// Does nothing once the driver has stopped.
    pub fn set_new_conn_limits(&self, limits: NewConnLimits) {
        if let Some(core) = self.core.upgrade() {
            core.set_new_conn_limits(limits);
        }
    }

    /// Replaces the host's count of unfinished handshakes, which the driver reads for each
    /// connection attempt it decides while it has an unfinished-handshake limit; without one the
    /// count is 0. Does nothing once the driver has stopped.
    pub fn set_unfinished_handshakes(&self, unfinished: Option<Box<dyn UnfinishedHandshakes>>) {
        if let Some(core) = self.core.upgrade() {
            core.set_unfinished_handshakes(unfinished);
        }
    }

    /// Changes the host ID that the connection IDs of the driver's endpoint carry, as
    /// [`Endpoint::set_host_id`] describes. A change wakes the driver, which pushes the new host ID
    /// to its live connections over its next turns, at most 1,024 a turn and in steps of 64 that
    /// are units of work under a work budget, so that the IDs they issue from then on carry it too.
    /// Once the driver has stopped, the call is ignored.
    pub fn set_host_id(&self, host_id: u32) {
        if let Some(core) = self.core.upgrade() {
            core.set_host_id(host_id);
        }
    }

    /// Returns the pools the connections of the driver's endpoint recycle their buffers through,
    /// while the driver runs.
    pub fn pools(&self) -> Option<EndpointPools> {
        self.core.upgrade().map(|core| core.pools())
    }

    /// Changes how often the driver's phase meter meters a turn, to one turn in `one_in` on
    /// average, or none with `None`, from the next turn that starts at its intake; a metered turn
    /// that a work budget stopped stays metered to its end. A new `one_in` draws the gap to the
    /// next metered turn at once, from the generator the meter's seed started. Returns whether the
    /// driver runs with a meter; without one, or once the driver has ended, nothing changes.
    pub fn set_meter_sampling(&self, one_in: Option<NonZeroU32>) -> bool {
        self.core
            .upgrade()
            .is_some_and(|core| core.set_meter_sampling(one_in))
    }

    /// Returns the driver's counters, or their last values once the driver has finished.
    pub fn stats(&self) -> EndpointStats {
        self.core
            .upgrade()
            .map_or_else(|| self.last.get(), |core| core.stats())
    }

    /// Appends a snapshot of each live connection to `out`, in the order of the driver's slots;
    /// nothing once the driver has ended. It appends nothing for the whole driver when the call
    /// comes while the driver's slab or endpoint is already borrowed.
    pub fn connection_stats(&self, out: &mut Vec<ConnectionSnapshot>) {
        if let Some(core) = self.core.upgrade() {
            core.connection_stats(out);
        }
    }

    /// Starts a new window of the waiting peaks ([`EndpointStats::waiting_peak_bytes`],
    /// [`EndpointStats::waiting_peak_datagrams`] and [`EndpointStats::waiting_longest`]), for a
    /// reader that wants the peaks of each window and resets them as the window starts. The byte
    /// and datagram peaks start at what the queue holds at the reset, zero when it is empty, so a
    /// window in which a backlog only drains still shows it, and rise whenever the queue holds
    /// more. The longest wait starts at zero and counts each datagram routed again in the window
    /// with its whole wait, the part before the reset included. The other counters are cumulative
    /// and do not change.
    pub fn reset_waiting_peaks(&self) {
        match self.core.upgrade() {
            Some(core) => core.reset_waiting_peaks(),
            None => self.last.set(EndpointStats {
                waiting_peak_bytes: 0,
                waiting_peak_datagrams: 0,
                waiting_longest: Duration::ZERO,
                ..self.last.get()
            }),
        }
    }

    /// Moves the QUIC stats counted since the last take into `delta`, whose vectors are cleared
    /// first and keep their allocations: the counters, as mvfst's QUIC stats count them, and the
    /// samples of each connection and of the server socket. Once the driver has ended, the first
    /// take returns what it counted last, and later takes return zeroes.
    pub fn take_stats(&self, delta: &mut StatsDelta) {
        match self.core.upgrade() {
            Some(core) => core.take_stats(delta),
            None => self.stats.borrow_mut().take(delta),
        }
    }

    /// Hands the instrumentation records written since the last drain to `f`, with their epoch: the
    /// time the first of them was written, which their times count from. Then empties the buffer,
    /// keeping its capacity, and resets the epoch. `f` is not called when there are no records or
    /// the driver has ended.
    pub fn drain_tap(&self, f: impl FnOnce(&[u8], Instant)) {
        if let Some(core) = self.core.upgrade() {
            core.drain_tap(f);
        }
    }

    /// Returns whether the driver holds instrumentation records that
    /// [`drain_tap`](Self::drain_tap) would hand over.
    pub fn tap_pending(&self) -> bool {
        self.core.upgrade().is_some_and(|core| core.tap_pending())
    }

    /// Returns the driver's core while it runs, for tests that reach into its queues.
    #[cfg(test)]
    pub(crate) fn core(&self) -> Option<Rc<Core<A, B>>> {
        self.core.upgrade()
    }

    /// Returns the length of the driver's list of connections waiting for the server socket.
    #[cfg(test)]
    pub(crate) fn parked(&self) -> usize {
        self.core.upgrade().map_or(0, |core| core.parked())
    }

    /// Returns one past the highest connection slot index the driver has handed out.
    #[cfg(test)]
    pub(crate) fn slots(&self) -> u32 {
        self.core.upgrade().map_or(0, |core| core.slots())
    }

    /// Returns the connection IDs issued after each connection's first, in the order the endpoint
    /// routed them.
    #[cfg(test)]
    pub(crate) fn issued_cids(&self) -> Vec<mvfstr_proto::ConnectionId> {
        self.core
            .upgrade()
            .map_or_else(Vec::new, |core| core.issued_cids())
    }

    /// Returns the host ID that the connection IDs each connection draws carry, in slot order.
    #[cfg(test)]
    pub(crate) fn host_ids(&self) -> Vec<Option<u32>> {
        self.core.upgrade().map_or_else(Vec::new, |core| {
            core.read_conns(mvfstr_proto::testing::host_id)
        })
    }

    /// Returns every connection's counters, in slot order.
    #[cfg(test)]
    pub(crate) fn conn_stats(&self) -> Vec<mvfstr_proto::ConnStats> {
        self.core
            .upgrade()
            .map_or_else(Vec::new, |core| core.conn_stats())
    }

    /// Returns every connection's build horizon and the timers that hold its pacing wakes, in
    /// slot order.
    #[cfg(test)]
    pub(crate) fn build_horizons(&self) -> Vec<(Duration, Kind)> {
        self.core
            .upgrade()
            .map_or_else(Vec::new, |core| core.build_horizons())
    }

    /// Returns how many times the driver's host wake chose the fine timer for a pacing wake.
    #[cfg(test)]
    pub(crate) fn fine_plans(&self) -> u32 {
        self.core.upgrade().map_or(0, |core| core.fine_plans())
    }

    /// Returns what the driver's transmit phases have done so far.
    #[cfg(test)]
    pub(crate) fn tx_record(&self) -> TxRecord {
        self.core
            .upgrade()
            .map_or_else(TxRecord::default, |core| core.tx_record())
    }

    /// Returns the lengths of the driver's application queue and of its transmit queue.
    #[cfg(test)]
    pub(crate) fn queued_keys(&self) -> (usize, usize) {
        self.core
            .upgrade()
            .map_or((0, 0), |core| core.queued_keys())
    }

    /// Returns how many Initials wait for a later turn, and whether a connection attempt is kept
    /// for the next receive phase.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> (usize, bool) {
        self.core
            .upgrade()
            .map_or((0, false), |core| core.waiting())
    }

    /// Returns the bytes charged for the Initials that wait for a later turn.
    #[cfg(test)]
    pub(crate) fn waiting_bytes(&self) -> usize {
        self.core.upgrade().map_or(0, |core| core.waiting_bytes())
    }

    /// Wakes the driver's task.
    #[cfg(test)]
    pub(crate) fn wake(&self) {
        if let Some(core) = self.core.upgrade() {
            core.wake();
        }
    }

    /// Makes the driver's next turn panic outside every connection's guard.
    #[cfg(test)]
    pub(crate) fn fail_next_turn(&self) {
        if let Some(core) = self.core.upgrade() {
            core.fail_next_turn();
        }
    }

    /// Makes the driver's next harvest of a torn connection panic.
    #[cfg(test)]
    pub(crate) fn fail_next_tear(&self) {
        if let Some(core) = self.core.upgrade() {
            core.fail_next_tear();
        }
    }

    /// Starts a graceful shutdown: stop accepting and answering the health check token, call
    /// [`QuicApplication::quiesce`] and each session's `on_quiesce`, wait up to `grace`, close the
    /// remaining connections with NO_ERROR, and abort what is left at the forced deadline. A
    /// `grace` past the clock's range, such as `Duration::MAX`, never forces a close.
    pub fn quiesce(&self, grace: Duration) {
        self.quiesce_with(grace, QUIESCE_CLOSE);
    }

    /// Starts a graceful shutdown as [`quiesce`](Self::quiesce) does, which closes the connections
    /// still open after `grace` as [`ConnHandle::close_with`](crate::ConnHandle::close_with) closes
    /// one with `code`, and counts their closes under `code`.
    pub fn quiesce_with(&self, grace: Duration, code: CloseCode) {
        if let Some(core) = self.core.upgrade() {
            core.quiesce(grace, code);
        }
    }

    /// Ends the driver at its next turn, as when the worker is cancelled: every connection is
    /// dropped with its session and does not send again.
    pub fn abort(&self) {
        if let Some(core) = self.core.upgrade() {
            core.abort();
        }
    }

    /// Links this driver behind `older`, a server driver on the same thread and server address, as
    /// mvfst's `setPredecessor` links the workers of a server rebound in process. Only a driver that
    /// is not linked joins, and only behind the newest driver of a chain, so no link makes a cycle.
    pub fn set_predecessor<A2: QuicApplication, B2: Backend>(
        &self,
        older: &EndpointHandle<A2, B2>,
    ) -> Result<(), ChainError> {
        let (Some(newer), Some(older)) = (self.core.upgrade(), older.core.upgrade()) else {
            return Err(ChainError::Stopped);
        };
        chain::link(newer, older)
    }

    /// Returns why a driver could not link behind this one now, as
    /// [`set_predecessor`](Self::set_predecessor) checks the older driver, without linking:
    /// [`ChainError::Stopped`] once this driver has stopped, and [`ChainError::HasSuccessor`] while
    /// a newer driver follows it.
    pub fn accepts_successor(&self) -> Result<(), ChainError> {
        let core = self.core.upgrade().ok_or(ChainError::Stopped)?;
        chain::accepts_successor(&*core)
    }

    /// Takes this driver out of its chain, as mvfst's `unlinkFromChain` does: the drivers before
    /// and after it stay linked to each other.
    pub fn unlink(&self) {
        if let Some(core) = self.core.upgrade() {
            chain::leave(&*core);
        }
    }

    /// Stops reading the server socket for good, as mvfst's `pauseRead` does, while the driver
    /// keeps transmitting, running its timers and serving the datagrams the other drivers of its
    /// chain hand it. Does nothing once the driver has stopped.
    pub fn pause_reads(&self) {
        if let Some(core) = self.core.upgrade() {
            core.pause_reads();
        }
    }
}

impl<A: QuicApplication, B: Backend> fmt::Debug for EndpointHandle<A, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointHandle").finish_non_exhaustive()
    }
}

/// Why a driver could not start.
#[derive(Debug)]
pub enum DriverError {
    /// Binding or configuring a socket failed.
    Io(io::Error),
    /// The worker refused the driver's cleanup scope.
    Registration(CleanupRegistrationError),
    /// The endpoint config is invalid with the worker index and count given to
    /// [`EndpointDriverBuilder::worker`], or the driver is not a server worker of the group given
    /// to [`EndpointDriverBuilder::steering`] (`OutOfRange` for `steering`).
    Config(ConfigError),
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "socket setup failed: {error}"),
            Self::Registration(error) => write!(f, "worker registration failed: {error}"),
            Self::Config(error) => write!(f, "invalid endpoint config: {error}"),
        }
    }
}

impl std::error::Error for DriverError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Registration(error) => Some(error),
            Self::Config(error) => Some(error),
        }
    }
}

impl From<io::Error> for DriverError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CleanupRegistrationError> for DriverError {
    fn from(error: CleanupRegistrationError) -> Self {
        Self::Registration(error)
    }
}

impl From<ConfigError> for DriverError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

/// Why [`EndpointHandle::connect`] or [`EndpointHandle::connect_from`] failed. The driver does
/// not keep a socket or connection from the attempt.
#[derive(Debug)]
pub enum DriverConnectError {
    /// Opening the connection's UDP socket failed, the driver has stopped or is quiescing
    /// ([`io::ErrorKind::NotConnected`]), or creating the connection panicked
    /// ([`io::ErrorKind::Other`]).
    Io(io::Error),
    /// The endpoint refused to create the connection.
    Endpoint(ConnectError),
}

impl fmt::Display for DriverConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "socket setup failed: {error}"),
            Self::Endpoint(error) => write!(f, "the endpoint refused the connection: {error}"),
        }
    }
}

impl std::error::Error for DriverConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Endpoint(error) => Some(error),
        }
    }
}

impl From<io::Error> for DriverConnectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ConnectError> for DriverConnectError {
    fn from(error: ConnectError) -> Self {
        Self::Endpoint(error)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::num::NonZeroU64;
    use std::task::Context;
    use std::task::Poll;

    use mvfstr_io::MmsgBackend;
    use mvfstr_proto::ConnEvent;
    use mvfstr_proto::StreamId;
    use mvfstr_proto::StreamReady;

    use super::*;
    use crate::Conn;
    use crate::ConnInfo;
    use crate::QuicSession;
    use crate::Refusal;
    use crate::SendSink;
    use crate::lab::Lab;
    use crate::lab::MemBackend;
    use crate::lab::MemOptions;
    use crate::lab::nth_socket;
    use crate::test_support::configs;

    #[test]
    fn connect_errors_keep_their_cause() {
        let socket = DriverConnectError::from(io::Error::from(io::ErrorKind::AddrNotAvailable));
        let DriverConnectError::Io(error) = &socket else {
            panic!("{socket:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(
            socket
                .source()
                .is_some_and(|source| source.is::<io::Error>())
        );
        assert!(
            socket.to_string().starts_with("socket setup failed: "),
            "{socket}"
        );

        let remote = SocketAddr::from(([0, 0, 0, 0], 0));
        let endpoint = DriverConnectError::from(ConnectError::InvalidRemoteAddress(remote));
        assert!(matches!(
            endpoint,
            DriverConnectError::Endpoint(ConnectError::InvalidRemoteAddress(_))
        ));
        assert!(
            endpoint
                .source()
                .is_some_and(|source| source.is::<ConnectError>())
        );
        assert_eq!(
            endpoint.to_string(),
            "the endpoint refused the connection: invalid remote address 0.0.0.0:0"
        );
    }

    /// An application that ignores every connection attempt, so a builder has a type to name.
    struct NoApp;

    impl QuicApplication for NoApp {
        type Session = NoSession;

        fn accept(
            &mut self,
            _info: &ConnInfo,
            _options: &mut ConnOptions,
        ) -> Result<NoSession, Refusal> {
            Err(Refusal::Ignore)
        }
    }

    struct NoSession;

    impl QuicSession for NoSession {
        fn on_event(&mut self, _: &mut Conn<'_>, _: ConnEvent) {}

        fn on_stream(&mut self, _: &mut Conn<'_>, _: StreamId, _: StreamReady) {}

        fn poll_send(
            &mut self,
            _: &mut Context<'_>,
            _: StreamId,
            _: &mut SendSink<'_>,
        ) -> Poll<()> {
            Poll::Pending
        }

        fn poll_session(&mut self, _: &mut Context<'_>, _: &mut Conn<'_>) -> Poll<()> {
            Poll::Pending
        }
    }

    #[test]
    fn max_segments_caps_every_transmit_attempt_at_one_datagram_or_more() {
        let builder = || {
            EndpointDriver::<NoApp, MmsgBackend>::builder(
                EndpointConfig::builder([7; 32]).build().unwrap(),
                NoApp,
            )
        };
        assert_eq!(
            builder().limits.max_segments,
            u16::MAX,
            "by default, only the backend's limit with GSO or 64 without caps an attempt"
        );
        assert_eq!(builder().max_segments(44).limits.max_segments, 44);
        assert_eq!(
            builder().max_segments(0).limits.max_segments,
            1,
            "an attempt always may build one datagram"
        );
    }

    #[test]
    fn release_hold_sets_the_bound_on_held_runs_and_is_off_by_default() {
        let builder = || {
            EndpointDriver::<NoApp, MmsgBackend>::builder(
                EndpointConfig::builder([7; 32]).build().unwrap(),
                NoApp,
            )
        };
        assert_eq!(builder().limits.release_hold, None, "off by default");
        assert_eq!(
            builder()
                .release_hold(Duration::from_micros(50))
                .limits
                .release_hold,
            Some(Duration::from_micros(50))
        );
        assert_eq!(
            builder().release_hold(Duration::MAX).limits.release_hold,
            Some(Duration::MAX),
            "no bound on the wait of runs due at once"
        );
    }

    #[test]
    fn the_builder_sets_the_server_receive_bound_and_the_probe_and_none_turns_the_probe_off() {
        let builder = || {
            EndpointDriver::<NoApp, MmsgBackend>::builder(
                EndpointConfig::builder([7; 32]).build().unwrap(),
                NoApp,
            )
        };
        let calls = |n| NonZeroU16::new(n).unwrap();
        assert_eq!(
            builder().limits.server_rx_calls,
            calls(32),
            "32 calls by default"
        );
        assert_eq!(
            builder().limits.rx_probe,
            Some(RxProbe {
                datagrams: NonZeroU64::new(2048),
                after: None,
            }),
            "2,048 datagrams by default, without a time trigger"
        );
        assert_eq!(
            builder()
                .server_receive_calls(calls(4))
                .limits
                .server_rx_calls,
            calls(4)
        );
        assert_eq!(
            builder()
                .server_receive_calls(calls(u16::MAX))
                .limits
                .server_rx_calls,
            calls(u16::MAX)
        );
        let probe = RxProbe {
            datagrams: NonZeroU64::new(128),
            after: None,
        };
        assert_eq!(
            builder().receive_probe(Some(probe)).limits.rx_probe,
            Some(probe)
        );
        assert_eq!(builder().receive_probe(None).limits.rx_probe, None, "off");
        let limits = builder()
            .receive_probe(Some(probe))
            .server_receive_calls(calls(7))
            .limits;
        assert_eq!(
            (limits.server_rx_calls, limits.rx_probe),
            (calls(7), Some(probe)),
            "the bound leaves the probe alone"
        );
        let limits = builder()
            .server_receive_calls(calls(7))
            .receive_probe(None)
            .limits;
        assert_eq!(
            (limits.server_rx_calls, limits.rx_probe),
            (calls(7), None),
            "the probe leaves the bound alone"
        );
    }

    #[test]
    fn a_driver_given_pools_hands_them_to_its_endpoint_and_one_given_none_has_its_own() {
        let lab = Lab::new();
        let options = MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        };
        let spawn = |pools: Option<&EndpointPools>| {
            let builder = EndpointDriver::<NoApp, MemBackend>::builder(
                EndpointConfig::builder([7; 32]).build().unwrap(),
                NoApp,
            )
            .backend_options(options.clone())
            .host_timers(Lab::timers());
            match pools {
                Some(pools) => builder.pools(pools.clone()),
                None => builder,
            }
            .spawn(lab.ctx())
            .expect("the driver starts")
        };
        let shared = EndpointPools::new();
        let [first, second] = [(); 2].map(|()| spawn(Some(&shared)));
        let own = spawn(None);
        for (which, driver) in [("first", &first), ("second", &second)] {
            assert!(
                EndpointPools::ptr_eq(&driver.pools().expect("it runs"), &shared),
                "the {which} driver's endpoint recycles through the pools it was given"
            );
        }
        assert!(
            !EndpointPools::ptr_eq(&own.pools().expect("it runs"), &shared),
            "a driver given no pools has its own"
        );
    }

    #[test]
    fn a_backend_that_does_not_bind_a_source_refuses_one_without_keeping_a_connection() {
        // The lab network hands out its own addresses and its backend does not override
        // `connect_from`, so it stands for a backend that cannot bind a source.
        let lab = Lab::new();
        let (client, _, endpoint) = configs();
        let options = MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        };
        let driver = EndpointDriver::<NoApp, MemBackend>::builder(endpoint, NoApp)
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the driver starts");
        let remote = SocketAddr::from(([127, 0, 0, 1], 443));
        let name = || ServerName::try_from("localhost").expect("a DNS name");

        let failed = driver.connect_from(
            Some(IpAddr::from([127, 0, 0, 2])),
            remote,
            name(),
            client.clone(),
            ConnOptions::default(),
            NoSession,
        );
        let Err(DriverConnectError::Io(error)) = failed else {
            panic!("a source address is refused: {failed:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error.to_string().contains("source address"),
            "the error names what the backend does not do: {error}"
        );
        assert_eq!(
            driver.slots(),
            0,
            "the socket opens first, so a refused source does not reserve a slot"
        );
        // Without a source the default is the plain connect, which the lab serves.
        let _conn = driver
            .connect_from(
                None,
                remote,
                name(),
                client,
                ConnOptions::default(),
                NoSession,
            )
            .expect("a connection without a source");
        assert_eq!(driver.slots(), 1);
        let mut snapshots = Vec::new();
        driver.connection_stats(&mut snapshots);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(
            (snapshots[0].local, snapshots[0].remote),
            (Some(nth_socket(0)), remote)
        );
    }

    #[test]
    fn a_config_error_keeps_its_cause() {
        let error = DriverError::from(ConfigError::OutOfRange { field: "worker" });
        assert!(matches!(
            error,
            DriverError::Config(ConfigError::OutOfRange { field: "worker" })
        ));
        assert!(
            error
                .source()
                .is_some_and(|source| source.is::<ConfigError>())
        );
        assert!(
            error.to_string().starts_with("invalid endpoint config: "),
            "{error}"
        );
    }
}
