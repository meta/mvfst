/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A deterministic place to run endpoint drivers in tests: one Roxygen worker on a manual host
//! whose clock moves only when the test moves it or a unit of work charges its cost, and an
//! in-memory network between [`MemBackend`] sockets with a fixed one-way delay.

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::mem;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_io::Backend;
use mvfstr_io::FlushOutcome;
use mvfstr_io::IoSamples;
use mvfstr_io::ReleaseSupport;
use mvfstr_io::Reservoir;
use mvfstr_io::RxBackend;
use mvfstr_io::TxBackend;
use mvfstr_io::TxCaps;
use mvfstr_proto::AppCode;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ClockEpoch;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::ConnKey;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::ConnStats;
use mvfstr_proto::Dir;
use mvfstr_proto::DropReason;
use mvfstr_proto::Ecn;
use mvfstr_proto::EndpointConfig;
use mvfstr_proto::Release;
use mvfstr_proto::RxMeta;
use mvfstr_proto::RxTime;
use mvfstr_proto::SegmentSink;
use mvfstr_proto::ServerConfig;
use mvfstr_proto::SlotId;
use mvfstr_proto::StreamId;
use mvfstr_proto::StreamReady;
use mvfstr_proto::Tick;
use mvfstr_proto::TlsConnId;
use mvfstr_proto::TransportConfig;
use mvfstr_proto::TxClass;
use mvfstr_proto::TxMeta;
use mvfstr_proto::TxReport;
use roxygen_runtime::driver::WorkerDriver;
use roxygen_runtime::host::Host;
use roxygen_runtime::host::LocalFuture;
use roxygen_runtime::host::LocalHost;
use roxygen_runtime::host::timer::WheelTimer;
use roxygen_runtime::host::timer::WheelWakeup;
use roxygen_runtime::worker::WorkerContext;
use roxygen_runtime::worker::WorkerHandle;

use crate::Conn;
use crate::ConnHandle;
use crate::ConnInfo;
use crate::HostTimers;
use crate::QuicApplication;
use crate::QuicSession;
use crate::Refusal;
use crate::SendSink;
use crate::WorkBudget;
use crate::test_support::ORDER;
use crate::test_support::configs_with;

/// The tick of the lab host's wheel.
const TICK: Duration = Duration::from_millis(1);

/// The one-way delay of every datagram, unless [`Net::set_delay`] sets another.
pub(crate) const DELAY: Duration = Duration::from_millis(2);

/// The most arrivals one receive takes, as the backends' batch.
const RX_BATCH: usize = 64;

/// The largest datagram a lab socket sends.
const MAX_DATAGRAM: u16 = 1_452;

/// The server's address.
pub(crate) const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);

/// The port of the first socket the lab opens without an address of its own.
const FIRST_PORT: u16 = 10_000;

/// Returns the address of the `n`-th socket, from 0, that the lab opens without an address of
/// its own, as a client driver opens one for each connection, in connect order.
pub(crate) fn nth_socket(n: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), FIRST_PORT + n)
}

/// The cost of each kind of work on the test clock, charged when the work runs.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Costs {
    /// A transmit attempt, charged when it takes its socket's sink.
    pub(crate) attempt: Duration,
    /// A pass over a received batch, charged when it takes the socket's buffers.
    pub(crate) chunk: Duration,
    /// A `poll_session` call.
    pub(crate) visit: Duration,
    /// A read of the host clock.
    pub(crate) read: Duration,
    /// A datagram a flush sends, charged at the flush.
    pub(crate) flush: Duration,
    /// A receive call, charged when it is made, whether or not it finds datagrams.
    pub(crate) recv: Duration,
}

/// An event on a lab socket, logged in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetEvent {
    /// A transmit attempt of a connection began on the socket at this address.
    Attempt(SocketAddr, ConnKey),
    /// A transmit attempt of a connection on the socket at this address built this many
    /// datagrams.
    Built(SocketAddr, ConnKey, u16),
    /// The socket flushed.
    Flush(SocketAddr),
    /// A receive took this many datagrams; 0 if it found the socket empty.
    Recv(SocketAddr, usize),
    /// The receive logged next took this many GRO runs, arrivals of more than one datagram;
    /// logged only for a receive that took one.
    GroRuns(SocketAddr, usize),
    /// A receive call failed, as [`Net::fail_next_recv`] made it.
    RecvFailed(SocketAddr),
    /// A `poll_recv` on a socket with [`LabReadiness::Cached`] returned `Pending`.
    Pending(SocketAddr),
    /// A host poll set the cached readiness of the socket, which held datagrams.
    Ready(SocketAddr),
    /// A read of the host clock, at this offset from the lab's start; logged once
    /// [`Net::log_clock`] turns it on.
    Clock(Duration),
    /// The driver took the received batch's buffers.
    Chunk(SocketAddr),
    /// A transmit attempt of a connection on the socket at this address ended a run of this many
    /// datagrams with this release.
    Run(SocketAddr, ConnKey, Release, usize),
}

/// A flush of a lab socket: the socket, when the flush began and ended on the test clock, and the
/// runs it sent, in order, each with its connection, release and datagrams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlushRecord {
    pub(crate) addr: SocketAddr,
    pub(crate) began: Instant,
    pub(crate) ended: Instant,
    pub(crate) runs: Vec<(ConnKey, Release, usize)>,
}

impl FlushRecord {
    /// Returns the datagrams the flush sent.
    pub(crate) fn datagrams(&self) -> usize {
        self.runs.iter().map(|&(_, _, datagrams)| datagrams).sum()
    }
}

/// Datagrams that reach a socket together: one, or several of `stride` bytes each but the last,
/// coalesced as GRO coalesces them.
#[derive(Clone, Debug)]
pub(crate) struct Arrival {
    pub(crate) src: SocketAddr,
    pub(crate) stride: u16,
    pub(crate) data: Vec<u8>,
}

#[derive(Default)]
struct Port {
    inbox: RefCell<VecDeque<Arrival>>,
    /// Datagrams that the socket's next receive reports cut short to fit their buffers.
    cut_short: Cell<u64>,
    waker: RefCell<Option<Waker>>,
    /// Whether the socket's readiness is [`LabReadiness::Cached`].
    cached: Cell<bool>,
    /// The cached readiness: set by a host poll while the inbox holds datagrams, cleared by a
    /// receive that finds fewer than a batch.
    ready: Cell<bool>,
    /// Whether the socket refuses datagrams, as behind an EAGAIN, until it is unblocked.
    blocked: Cell<bool>,
    /// The waker to wake when the socket is unblocked.
    writable: RefCell<Option<Waker>>,
    /// Whether the socket drops the next run it flushes.
    drop_next: Cell<bool>,
    /// The slot of the connection whose next run the socket drops when it flushes it, if any.
    drop_run_of: Cell<Option<u32>>,
    /// Whether the next flush meets an EAGAIN.
    eagain_next: Cell<bool>,
    /// Whether the socket keeps its runs while it is blocked, as behind an EAGAIN that a flush
    /// met, rather than sending them at each flush.
    keeps: Cell<bool>,
    /// Whether the next receive call on a socket with [`LabReadiness::Cached`] fails.
    fail_next_recv: Cell<bool>,
}

struct NetState {
    start: Instant,
    now: Cell<Instant>,
    costs: Cell<Costs>,
    next_port: Cell<u16>,
    ports: RefCell<HashMap<SocketAddr, Rc<Port>>>,
    /// Datagrams on their way, by arrival time and send order.
    flights: RefCell<BTreeMap<(Instant, u64), (SocketAddr, Arrival)>>,
    sent: Cell<u64>,
    events: RefCell<Vec<NetEvent>>,
    flushes: RefCell<Vec<FlushRecord>>,
    /// The address whose datagrams are kept instead of delivered, and the datagrams kept.
    held: RefCell<Option<(SocketAddr, Vec<Arrival>)>>,
    /// Whether reads of the host clock are logged.
    log_clock: Cell<bool>,
    /// The calls to [`RxBackend::pause_reads`] on every socket.
    read_pauses: Cell<u32>,
    /// The one-way delay of every datagram.
    delay: Cell<Duration>,
    /// What decides whether the network loses a datagram on its way, if anything does.
    loss: RefCell<Option<LossRule>>,
}

/// Decides whether the network loses a datagram from the first address to the second, sent at
/// the instant given.
pub(crate) type LossRule = Box<dyn FnMut(SocketAddr, SocketAddr, Instant) -> bool>;

/// The in-memory network and the test clock.
#[derive(Clone)]
pub(crate) struct Net(Rc<NetState>);

impl Net {
    fn new() -> Self {
        let start = Instant::now();
        Self(Rc::new(NetState {
            start,
            now: Cell::new(start),
            costs: Cell::default(),
            next_port: Cell::new(FIRST_PORT),
            ports: RefCell::default(),
            flights: RefCell::default(),
            sent: Cell::new(0),
            events: RefCell::default(),
            flushes: RefCell::default(),
            held: RefCell::default(),
            log_clock: Cell::new(false),
            read_pauses: Cell::new(0),
            delay: Cell::new(DELAY),
            loss: RefCell::default(),
        }))
    }

    /// Sets the one-way delay of every datagram sent from now on.
    pub(crate) fn set_delay(&self, delay: Duration) {
        self.0.delay.set(delay);
    }

    /// Makes the network lose, silently, every datagram sent from now on for which `rule` returns
    /// true; datagrams that [`hold`](Self::hold) keeps do not reach it.
    pub(crate) fn lose_where(&self, rule: LossRule) {
        *self.0.loss.borrow_mut() = Some(rule);
    }

    /// Returns the calls to [`RxBackend::pause_reads`] on every socket so far.
    pub(crate) fn read_pauses(&self) -> u32 {
        self.0.read_pauses.get()
    }

    /// Logs every read of the host clock from now on as a [`NetEvent::Clock`].
    pub(crate) fn log_clock(&self) {
        self.0.log_clock.set(true);
    }

    pub(crate) fn start(&self) -> Instant {
        self.0.start
    }

    pub(crate) fn now(&self) -> Instant {
        self.0.now.get()
    }

    pub(crate) fn costs(&self) -> Costs {
        self.0.costs.get()
    }

    pub(crate) fn set_costs(&self, costs: Costs) {
        self.0.costs.set(costs);
    }

    /// Moves the clock on by `cost`.
    pub(crate) fn charge(&self, cost: Duration) {
        self.0.now.set(self.now() + cost);
    }

    pub(crate) fn events(&self) -> Vec<NetEvent> {
        self.0.events.borrow().clone()
    }

    pub(crate) fn clear_events(&self) {
        self.0.events.borrow_mut().clear();
        self.0.flushes.borrow_mut().clear();
    }

    /// Returns the flushes of every socket since the events were last cleared, in order.
    pub(crate) fn flushes(&self) -> Vec<FlushRecord> {
        self.0.flushes.borrow().clone()
    }

    fn log(&self, event: NetEvent) {
        self.0.events.borrow_mut().push(event);
    }

    /// Keeps the datagrams sent to `dst` from now on instead of delivering them.
    pub(crate) fn hold(&self, dst: SocketAddr) {
        *self.0.held.borrow_mut() = Some((dst, Vec::new()));
    }

    /// Returns how many datagrams are held.
    pub(crate) fn held(&self) -> usize {
        self.0
            .held
            .borrow()
            .as_ref()
            .map_or(0, |(_, held)| held.len())
    }

    /// Stops holding and returns the datagrams held.
    pub(crate) fn take_held(&self) -> Vec<Arrival> {
        self.0
            .held
            .borrow_mut()
            .take()
            .map_or_else(Vec::new, |(_, held)| held)
    }

    /// Blocks the socket at `addr`, which then refuses datagrams until [`unblock`](Self::unblock).
    pub(crate) fn block(&self, addr: SocketAddr) {
        self.port(addr).blocked.set(true);
    }

    /// Makes the next flush of the socket at `addr` meet an EAGAIN: it sends nothing, and the
    /// socket keeps its runs and refuses datagrams until [`unblock`](Self::unblock).
    pub(crate) fn block_next_flush(&self, addr: SocketAddr) {
        self.port(addr).eagain_next.set(true);
    }

    /// Makes the socket at `addr` writable again and wakes the task waiting for that.
    pub(crate) fn unblock(&self, addr: SocketAddr) {
        let port = self.port(addr);
        port.blocked.set(false);
        port.keeps.set(false);
        if let Some(waker) = port.writable.borrow_mut().take() {
            waker.wake();
        }
    }

    /// Makes the next receive call on the socket at `addr`, which has [`LabReadiness::Cached`],
    /// fail: a `poll_recv` that the cached readiness lets read, or a `poll_recv_now`.
    pub(crate) fn fail_next_recv(&self, addr: SocketAddr) {
        self.port(addr).fail_next_recv.set(true);
    }

    /// Makes the socket at `addr` drop the next run it flushes and report it `Dropped`.
    pub(crate) fn drop_next_run(&self, addr: SocketAddr) {
        self.port(addr).drop_next.set(true);
    }

    /// Makes the socket at `addr` drop the next run it flushes of the connection in slot `index`,
    /// and report it `Dropped`.
    pub(crate) fn drop_next_run_of(&self, addr: SocketAddr, index: u32) {
        self.port(addr).drop_run_of.set(Some(index));
    }

    /// Hands `arrival` to the socket at `dst` at once. A socket with [`LabReadiness::Cached`] is
    /// not woken: it waits for the next host poll.
    pub(crate) fn inject(&self, dst: SocketAddr, arrival: Arrival) {
        let Some(port) = self.0.ports.borrow().get(&dst).cloned() else {
            return;
        };
        port.inbox.borrow_mut().push_back(arrival);
        if port.cached.get() {
            return;
        }
        if let Some(waker) = port.waker.borrow_mut().take() {
            waker.wake();
        }
    }

    /// Makes the next receive of the socket at `dst` report `datagrams` datagrams cut short to fit
    /// their buffers, as the kernel cuts one longer than its buffer.
    pub(crate) fn cut_short(&self, dst: SocketAddr, datagrams: u64) {
        let Some(port) = self.0.ports.borrow().get(&dst).cloned() else {
            return;
        };
        port.cut_short.set(port.cut_short.get() + datagrams);
        if let Some(waker) = port.waker.borrow_mut().take() {
            waker.wake();
        }
    }

    /// Sends `arrival` to the socket at `dst`, where it arrives after the one-way delay unless
    /// the network holds or loses it.
    pub(crate) fn send(&self, dst: SocketAddr, arrival: Arrival) {
        if let Some((held_dst, held)) = self.0.held.borrow_mut().as_mut()
            && *held_dst == dst
        {
            held.push(arrival);
            return;
        }
        if let Some(rule) = self.0.loss.borrow_mut().as_mut()
            && rule(arrival.src, dst, self.now())
        {
            return;
        }
        let seq = self.0.sent.get();
        self.0.sent.set(seq + 1);
        self.0
            .flights
            .borrow_mut()
            .insert((self.now() + self.0.delay.get(), seq), (dst, arrival));
    }

    /// Delivers every datagram whose arrival time has come.
    fn deliver(&self) {
        loop {
            let due = {
                let mut flights = self.0.flights.borrow_mut();
                match flights.first_key_value() {
                    Some((&(at, _), _)) if at <= self.now() => flights.pop_first(),
                    _ => None,
                }
            };
            let Some((_, (dst, arrival))) = due else {
                return;
            };
            self.inject(dst, arrival);
        }
    }

    /// Delivers every datagram whose arrival time has come to a socket with
    /// [`LabReadiness::Cached`], and leaves the rest on their way.
    fn deliver_cached(&self) {
        let due: Vec<(Instant, u64)> = {
            let ports = self.0.ports.borrow();
            self.0
                .flights
                .borrow()
                .iter()
                .take_while(|((at, _), _)| *at <= self.now())
                .filter(|(_, (dst, _))| ports.get(dst).is_some_and(|port| port.cached.get()))
                .map(|(key, _)| *key)
                .collect()
        };
        for key in due {
            let flight = self.0.flights.borrow_mut().remove(&key);
            if let Some((dst, arrival)) = flight {
                self.inject(dst, arrival);
            }
        }
    }

    fn next_flight(&self) -> Option<Instant> {
        self.0
            .flights
            .borrow()
            .first_key_value()
            .map(|(&(at, _), _)| at)
    }

    fn port(&self, addr: SocketAddr) -> Rc<Port> {
        Rc::clone(self.0.ports.borrow_mut().entry(addr).or_default())
    }

    fn next_addr(&self) -> SocketAddr {
        let port = self.0.next_port.get();
        self.0.next_port.set(port + 1);
        SocketAddr::from(([127, 0, 0, 1], port))
    }
}

/// How a [`MemBackend`] learns that its socket is readable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LabReadiness {
    /// Each receive reads the inbox, and an arrival wakes the task waiting for the socket.
    #[default]
    Fresh,
    /// As a reactor's cached readiness: an arrival neither marks the socket ready nor wakes its
    /// task, and `poll_recv` reads only while the mark is set. A batch shorter than the backend's
    /// clears the mark, and so does a receive that finds the inbox empty, which also registers the
    /// task. `poll_recv_now` reads whatever the mark says and changes neither the mark nor the
    /// registration. [`Lab::poll_io`] sets the mark on every such socket that holds datagrams and
    /// wakes its task.
    Cached,
}

/// The settings of a [`MemBackend`].
#[derive(Clone, Default)]
pub(crate) struct MemOptions {
    pub(crate) net: Option<Net>,
    /// Whether the caps have kernel release, with a 2 ms horizon unless `release_horizon` sets
    /// another; runs still leave at the flush.
    pub(crate) release: bool,
    pub(crate) release_horizon: Option<Duration>,
    /// The most datagrams of one send, 64 if `None`.
    pub(crate) max_segments: Option<u16>,
    /// How the socket learns that it is readable.
    pub(crate) readiness: LabReadiness,
    /// Whether the socket's work costs nothing on the test clock, as that of a peer on another
    /// host.
    pub(crate) free: bool,
}

/// A socket on the lab network. Its runs leave at its flush and arrive the network's one-way
/// delay later, [`DELAY`] unless [`Net::set_delay`] sets another, it takes up to 64 arrivals per
/// receive, it sends up to 64 datagrams at once unless its options set another limit, and it is
/// writable unless the test blocks it. Its send and receive calls pause the allocation census
/// while they run, as the network's allocations are not the driver's.
pub(crate) struct MemBackend {
    net: Net,
    addr: SocketAddr,
    port: Rc<Port>,
    caps: TxCaps,
    slot: Vec<u8>,
    next_slot: u32,
    runs: Vec<(ConnKey, TxMeta, Vec<Vec<u8>>)>,
    reports: Vec<(ConnKey, TxReport)>,
    batch: Vec<(RxMeta, Vec<u8>)>,
    /// Samples for [`Backend::stats`]: the datagrams of each receive and of each flush.
    rx_samples: Reservoir,
    tx_samples: Reservoir,
    /// Datagrams that its receives reported cut short, for [`Backend::stats`].
    truncated: u64,
    /// Whether its work costs nothing on the test clock.
    free: bool,
}

impl MemBackend {
    fn open(options: &MemOptions, addr: Option<SocketAddr>) -> io::Result<Self> {
        let net = options
            .net
            .clone()
            .ok_or_else(|| io::Error::other("the options name no lab network"))?;
        let addr = addr.unwrap_or_else(|| net.next_addr());
        let release = if options.release {
            ReleaseSupport::Kernel {
                horizon: options.release_horizon.unwrap_or(Duration::from_millis(2)),
                epoch: ClockEpoch {
                    instant: net.start(),
                    tick: Tick(0),
                },
            }
        } else {
            ReleaseSupport::None
        };
        let port = net.port(addr);
        port.cached.set(options.readiness == LabReadiness::Cached);
        Ok(Self {
            port,
            net,
            addr,
            caps: TxCaps {
                max_segments: options.max_segments.unwrap_or(64),
                max_datagram: MAX_DATAGRAM,
                gro: true,
                ecn: false,
                pktinfo: false,
                release,
                send_buffer: 1 << 30,
            },
            slot: Vec::new(),
            next_slot: 0,
            runs: Vec::new(),
            reports: Vec::new(),
            batch: Vec::new(),
            rx_samples: Reservoir::new(16),
            tx_samples: Reservoir::new(16),
            truncated: 0,
            free: options.free,
        })
    }

    /// Moves the clock on by the cost `of` picks, unless the socket's work is free.
    fn charge(&self, of: impl FnOnce(Costs) -> Duration) {
        if !self.free {
            self.net.charge(of(self.net.costs()));
        }
    }
}

/// A [`MemBackend`]'s view for one connection's transmit attempt.
pub(crate) struct MemSink<'a> {
    backend: &'a mut MemBackend,
    conn: ConnKey,
    run: Vec<Vec<u8>>,
    /// The number of datagrams the attempt built.
    built: u16,
}

impl Drop for MemSink<'_> {
    fn drop(&mut self) {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        let backend = &*self.backend;
        backend
            .net
            .log(NetEvent::Built(backend.addr, self.conn, self.built));
    }
}

impl SegmentSink for MemSink<'_> {
    fn next_segment(&mut self, max_len: u16, _class: TxClass) -> Option<(SlotId, &mut [u8])> {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        let backend = &mut *self.backend;
        if backend.port.blocked.get() {
            return None;
        }
        backend.slot.clear();
        backend
            .slot
            .resize(usize::from(max_len.min(backend.caps.max_datagram)), 0);
        backend.next_slot = backend.next_slot.wrapping_add(1);
        Some((SlotId(backend.next_slot), &mut backend.slot[..]))
    }

    fn end_segment(&mut self, len: u16) {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        if len > 0 {
            self.built += 1;
            self.run
                .push(self.backend.slot[..usize::from(len)].to_vec());
        }
    }

    fn end_run(&mut self, meta: TxMeta) {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        self.backend.net.log(NetEvent::Run(
            self.backend.addr,
            self.conn,
            meta.release,
            self.run.len(),
        ));
        self.backend
            .runs
            .push((self.conn, meta, mem::take(&mut self.run)));
    }
}

impl TxBackend for MemBackend {
    type Sink<'a> = MemSink<'a>;

    fn caps(&self) -> &TxCaps {
        &self.caps
    }

    fn sink(&mut self, conn: ConnKey) -> MemSink<'_> {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        self.charge(|costs| costs.attempt);
        self.net.log(NetEvent::Attempt(self.addr, conn));
        MemSink {
            backend: self,
            conn,
            run: Vec::new(),
            built: 0,
        }
    }

    fn flush(&mut self, _now: Instant) -> FlushOutcome {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        self.net.log(NetEvent::Flush(self.addr));
        let began = self.net.now();
        if self.port.eagain_next.take() {
            self.port.blocked.set(true);
            self.port.keeps.set(true);
        }
        if self.port.keeps.get() && self.port.blocked.get() {
            self.net.0.flushes.borrow_mut().push(FlushRecord {
                addr: self.addr,
                began,
                ended: began,
                runs: Vec::new(),
            });
            return FlushOutcome {
                datagrams: 0,
                blocked: true,
            };
        }
        let mut datagrams = 0;
        let mut sent = Vec::new();
        for (conn, meta, segments) in self.runs.drain(..) {
            let dropped = self.port.drop_run_of.get() == Some(conn.index)
                && self.port.drop_run_of.take().is_some();
            if !meta.sealed || self.port.drop_next.take() || dropped {
                self.reports.push((
                    conn,
                    TxReport::Dropped {
                        tx: meta.tx,
                        reason: DropReason::Error,
                    },
                ));
                continue;
            }
            sent.push((conn, meta.release, segments.len()));
            for data in segments {
                datagrams += 1;
                let stride = u16::try_from(data.len()).expect("a datagram fits a stride");
                self.net.send(
                    meta.dst,
                    Arrival {
                        src: self.addr,
                        stride,
                        data,
                    },
                );
            }
            self.reports.push((conn, TxReport::Flushed { tx: meta.tx }));
        }
        self.charge(|costs| costs.flush * datagrams);
        self.net.0.flushes.borrow_mut().push(FlushRecord {
            addr: self.addr,
            began,
            ended: self.net.now(),
            runs: sent,
        });
        if datagrams > 0 {
            self.tx_samples.offer(i64::from(datagrams));
        }
        FlushOutcome {
            datagrams,
            blocked: self.port.blocked.get(),
        }
    }

    fn queued_datagrams(&self) -> u32 {
        let datagrams: usize = self.runs.iter().map(|(_, _, run)| run.len()).sum();
        u32::try_from(datagrams).unwrap_or(u32::MAX)
    }

    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.port.blocked.get() {
            *self.port.writable.borrow_mut() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(())
    }

    fn drain_reports(&mut self, mut f: impl FnMut(ConnKey, TxReport)) {
        for (conn, report) in self.reports.drain(..) {
            f(conn, report);
        }
    }
}

impl MemBackend {
    /// Makes a receive call: takes up to a batch of arrivals into the batch and returns their
    /// datagrams, or `None` if the inbox is empty.
    fn receive(&mut self) -> Option<usize> {
        self.charge(|costs| costs.recv);
        self.batch.clear();
        let mut inbox = self.port.inbox.borrow_mut();
        let cut_short = self.port.cut_short.take();
        if inbox.is_empty() && cut_short == 0 {
            self.net.log(NetEvent::Recv(self.addr, 0));
            return None;
        }
        self.truncated += cut_short;
        let now = self.net.now();
        let mut datagrams = 0;
        let mut gro_runs = 0;
        while self.batch.len() < RX_BATCH
            && let Some(arrival) = inbox.pop_front()
        {
            let run = arrival
                .data
                .len()
                .div_ceil(usize::from(arrival.stride).max(1));
            datagrams += run;
            if run > 1 {
                gro_runs += 1;
            }
            let meta = RxMeta {
                src: arrival.src,
                dst_ip: None,
                ecn: Ecn::NotEct,
                ttl: None,
                stride: arrival.stride,
                rx_time: RxTime::at(now),
            };
            self.batch.push((meta, arrival.data));
        }
        if gro_runs > 0 {
            self.net.log(NetEvent::GroRuns(self.addr, gro_runs));
        }
        self.net.log(NetEvent::Recv(self.addr, datagrams));
        self.rx_samples.offer(datagrams as i64);
        Some(datagrams)
    }

    /// Takes the failure [`Net::fail_next_recv`] set for the next receive call, if any, which
    /// costs a call and leaves no batch.
    fn failed(&mut self) -> Option<io::Error> {
        if !self.port.fail_next_recv.take() {
            return None;
        }
        self.charge(|costs| costs.recv);
        self.batch.clear();
        self.net.log(NetEvent::RecvFailed(self.addr));
        Some(io::Error::other("an injected receive error"))
    }

    /// Registers the task in `cx` for the socket's next arrival or host poll.
    fn register(&self, cx: &Context<'_>) {
        *self.port.waker.borrow_mut() = Some(cx.waker().clone());
    }
}

impl RxBackend for MemBackend {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        self.net.deliver();
        if !self.port.cached.get() {
            if self.port.inbox.borrow().is_empty() && self.port.cut_short.get() == 0 {
                self.register(cx);
                return Poll::Pending;
            }
            let datagrams = self.receive().expect("the inbox holds datagrams");
            return Poll::Ready(Ok(datagrams));
        }
        if self.port.ready.get() {
            if let Some(error) = self.failed() {
                return Poll::Ready(Err(error));
            }
            if let Some(datagrams) = self.receive() {
                if self.batch.len() < RX_BATCH {
                    self.port.ready.set(false);
                }
                return Poll::Ready(Ok(datagrams));
            }
            self.port.ready.set(false);
        }
        self.register(cx);
        self.net.log(NetEvent::Pending(self.addr));
        Poll::Pending
    }

    fn poll_recv_now(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        if !self.port.cached.get() {
            return Poll::Pending;
        }
        self.net.deliver();
        if let Some(error) = self.failed() {
            return Poll::Ready(Err(error));
        }
        match self.receive() {
            Some(datagrams) => Poll::Ready(Ok(datagrams)),
            None => Poll::Pending,
        }
    }

    fn last_full(&self) -> bool {
        self.batch.len() == RX_BATCH
    }

    /// Counts the pause and gives the last batch back, as a backend on a host's pools does.
    fn pause_reads(&mut self) -> io::Result<()> {
        self.net.0.read_pauses.set(self.net.0.read_pauses.get() + 1);
        self.batch.clear();
        Ok(())
    }

    fn buffers(&mut self) -> impl Iterator<Item = (&RxMeta, &mut [u8])> {
        #[cfg(counting_allocator)]
        let _paused = crate::lab_census::pause();
        self.charge(|costs| costs.chunk);
        self.net.log(NetEvent::Chunk(self.addr));
        self.batch
            .iter_mut()
            .map(|(meta, data)| (&*meta, &mut data[..]))
    }
}

impl Backend for MemBackend {
    type Options = MemOptions;

    fn bind(addr: SocketAddr, options: &MemOptions) -> io::Result<Self> {
        Self::open(options, Some(addr))
    }

    fn connect(_remote: SocketAddr, options: &MemOptions) -> io::Result<Self> {
        Self::open(options, None)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }

    fn stats(&mut self) -> Option<IoSamples<'_>> {
        Some(IoSamples {
            rx_delay_us: &mut self.rx_samples,
            txtime_lateness_us: &mut self.tx_samples,
            truncated: &mut self.truncated,
        })
    }
}

/// The waker of one lab task: queues the task once until it is polled.
struct TaskWake {
    id: usize,
    queued: AtomicBool,
    ready: Arc<Mutex<VecDeque<usize>>>,
}

impl Wake for TaskWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::SeqCst) {
            self.ready.lock().expect("the queue").push_back(self.id);
        }
    }
}

/// The wakeup of the lab wheel: the instant it is armed for.
struct WheelAt(Rc<Cell<Option<Instant>>>);

impl WheelWakeup for WheelAt {
    fn arm(&self, deadline: Instant) {
        self.0.set(Some(deadline));
    }

    fn disarm(&self) {
        self.0.set(None);
    }
}

/// The lab's host, which runs its tasks only when the test polls them, on the network's clock.
struct Exec {
    net: Net,
    tasks: RefCell<Vec<Option<LocalFuture>>>,
    wakes: RefCell<Vec<Arc<TaskWake>>>,
    ready: Arc<Mutex<VecDeque<usize>>>,
    wheel: Rc<WheelTimer>,
    wheel_at: Rc<Cell<Option<Instant>>>,
}

impl LocalHost for Exec {
    fn spawn_local(&self, future: LocalFuture) {
        let mut tasks = self.tasks.borrow_mut();
        let wake = Arc::new(TaskWake {
            id: tasks.len(),
            queued: AtomicBool::new(false),
            ready: Arc::clone(&self.ready),
        });
        tasks.push(Some(future));
        wake.wake_by_ref();
        self.wakes.borrow_mut().push(wake);
    }

    fn now(&self) -> Instant {
        self.net.charge(self.net.costs().read);
        let now = self.net.now();
        if self.net.0.log_clock.get() {
            self.net.log(NetEvent::Clock(now - self.net.start()));
        }
        now
    }

    fn sleep_until(&self, _deadline: Instant) -> LocalFuture {
        panic!("timeouts take a slot on the wheel");
    }

    fn yield_to_io(&self) -> LocalFuture {
        let mut yielded = false;
        Box::pin(poll_fn(move |cx| {
            if mem::replace(&mut yielded, true) {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }))
    }

    fn wheel_timer(&self) -> Option<Rc<WheelTimer>> {
        Some(Rc::clone(&self.wheel))
    }
}

/// One Roxygen worker on the lab host, and the lab network.
pub(crate) struct Lab {
    pub(crate) net: Net,
    exec: Rc<Exec>,
    worker: WorkerHandle,
    ctx: WorkerContext,
    root: usize,
    /// Budgets refilled at the start of each iteration of [`settle`](Self::settle).
    budgets: RefCell<Vec<WorkBudget>>,
    /// Every how many task polls the host polls the sockets' readiness, besides when every task is
    /// idle; `None` for only then.
    io_every: Cell<Option<usize>>,
    /// Task polls so far.
    task_polls: Cell<usize>,
    /// Host polls of the sockets' readiness so far.
    io_polls: Cell<usize>,
    /// The task whose polls are timed, and when each of them began and what it cost on the
    /// test clock.
    timed: RefCell<Option<(usize, Vec<(Instant, Duration)>)>>,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let net = Net::new();
        let wheel_at = Rc::new(Cell::new(None));
        let wheel = WheelTimer::new(TICK, net.now(), Box::new(WheelAt(Rc::clone(&wheel_at))));
        let exec = Rc::new(Exec {
            net: net.clone(),
            tasks: RefCell::default(),
            wakes: RefCell::default(),
            ready: Arc::default(),
            wheel,
            wheel_at,
        });
        let (worker, driver) =
            WorkerDriver::with_host(64, Host::new(exec.clone())).expect("a hosted worker");
        let ctx = driver.context().clone();
        exec.spawn_local(Box::pin(driver));
        let root = exec.tasks.borrow().len() - 1;
        Self {
            net,
            exec,
            worker,
            ctx,
            root,
            budgets: RefCell::default(),
            io_every: Cell::new(None),
            task_polls: Cell::new(0),
            io_polls: Cell::new(0),
            timed: RefCell::default(),
        }
    }

    /// Times every poll of `task` from now on: when it began and what it cost on the test clock.
    pub(crate) fn time_polls(&self, task: usize) {
        *self.timed.borrow_mut() = Some((task, Vec::new()));
    }

    /// Returns when each timed poll began and what it cost, in order.
    pub(crate) fn poll_times(&self) -> Vec<(Instant, Duration)> {
        self.timed
            .borrow()
            .as_ref()
            .map_or_else(Vec::new, |(_, times)| times.clone())
    }

    /// Makes the host poll the sockets' readiness every `polls` task polls, as well as whenever
    /// every task is idle; with `None`, only then.
    pub(crate) fn io_every(&self, polls: Option<usize>) {
        self.io_every.set(polls);
    }

    /// Returns the host polls of the sockets' readiness so far.
    pub(crate) fn io_polls(&self) -> usize {
        self.io_polls.get()
    }

    /// Polls the sockets' readiness as a host's event loop does: sets the cached readiness of
    /// every socket with [`LabReadiness::Cached`] that holds datagrams, and wakes the task waiting
    /// for it. Returns whether it woke a task.
    pub(crate) fn poll_io(&self) -> bool {
        self.io_polls.set(self.io_polls.get() + 1);
        self.net.deliver_cached();
        let mut ports: Vec<(SocketAddr, Rc<Port>)> = self
            .net
            .0
            .ports
            .borrow()
            .iter()
            .filter(|(_, port)| port.cached.get() && !port.inbox.borrow().is_empty())
            .map(|(addr, port)| (*addr, Rc::clone(port)))
            .collect();
        // In address order, so the lab stays deterministic.
        ports.sort_by_key(|(addr, _)| *addr);
        let mut woke = false;
        for (addr, port) in ports {
            if !port.ready.replace(true) {
                self.net.log(NetEvent::Ready(addr));
            }
            if let Some(waker) = port.waker.borrow_mut().take() {
                waker.wake();
                woke = true;
            }
        }
        woke
    }

    /// Refills `budget` at the start of each iteration of [`settle`](Self::settle), as a host
    /// refills its budget once per loop iteration.
    pub(crate) fn refill_each_iteration(&self, budget: &WorkBudget) {
        self.budgets.borrow_mut().push(budget.clone());
    }

    pub(crate) fn ctx(&self) -> &WorkerContext {
        &self.ctx
    }

    /// Returns the host timers of a driver on the lab worker: its wheel, without a fine timer.
    pub(crate) fn timers() -> HostTimers {
        HostTimers::new(TICK, None)
    }

    /// Returns the index of the task spawned last: an endpoint driver's, right after it spawns.
    pub(crate) fn last_spawned(&self) -> usize {
        self.exec.tasks.borrow().len() - 1
    }

    /// Returns whether `task` is woken and waits to be polled.
    pub(crate) fn queued(&self, task: usize) -> bool {
        self.exec.wakes.borrow()[task].queued.load(Ordering::SeqCst)
    }

    /// Polls `task` once if it is queued; returns whether it was.
    pub(crate) fn poll(&self, task: usize) -> bool {
        let wake = Arc::clone(&self.exec.wakes.borrow()[task]);
        if !wake.queued.swap(false, Ordering::SeqCst) {
            return false;
        }
        self.exec
            .ready
            .lock()
            .expect("the queue")
            .retain(|&queued| queued != task);
        let Some(mut future) = self.exec.tasks.borrow_mut()[task].take() else {
            return false;
        };
        let waker = Waker::from(wake);
        let began = self.net.now();
        if future
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
        {
            self.exec.tasks.borrow_mut()[task] = Some(future);
        }
        if let Some((timed, times)) = self.timed.borrow_mut().as_mut()
            && *timed == task
        {
            times.push((began, self.net.now() - began));
        }
        let polls = self.task_polls.get() + 1;
        self.task_polls.set(polls);
        if let Some(every) = self.io_every.get()
            && polls.is_multiple_of(every)
        {
            self.poll_io();
        }
        true
    }

    /// Polls the queued tasks but `skip` until only `skip`, if any, is left queued, in iterations:
    /// each refills the budgets given to [`refill_each_iteration`](Self::refill_each_iteration),
    /// then polls the tasks queued as it starts, in wake order.
    pub(crate) fn settle_except(&self, skip: Option<usize>) {
        self.settle_skipping(skip.as_slice());
    }

    /// Polls the queued tasks but those in `skip` as [`settle_except`](Self::settle_except) does.
    pub(crate) fn settle_skipping(&self, skip: &[usize]) {
        for _ in 0..100_000 {
            for budget in self.budgets.borrow().iter() {
                budget.refill();
            }
            let batch: Vec<usize> = {
                let ready = self.exec.ready.lock().expect("the queue");
                ready
                    .iter()
                    .copied()
                    .filter(|task| !skip.contains(task))
                    .collect()
            };
            if batch.is_empty() {
                // Every task is idle, so the host polls the sockets' readiness.
                if self.poll_io() {
                    continue;
                }
                return;
            }
            for task in batch {
                self.poll(task);
            }
        }
        panic!("the lab does not settle");
    }

    /// Runs one iteration of the host's loop: refills the budgets given to
    /// [`refill_each_iteration`](Self::refill_each_iteration), then polls the tasks queued as it
    /// starts, in wake order. With none queued, the host polls the sockets' readiness, and if that
    /// wakes no task, moves the clock to the next arrival or wheel wake. Returns the tasks it
    /// polled.
    pub(crate) fn step(&self) -> Vec<usize> {
        for budget in self.budgets.borrow().iter() {
            budget.refill();
        }
        let batch: Vec<usize> = self
            .exec
            .ready
            .lock()
            .expect("the queue")
            .iter()
            .copied()
            .collect();
        if batch.is_empty() {
            if !self.poll_io() {
                let next = self
                    .net
                    .next_flight()
                    .into_iter()
                    .chain(self.exec.wheel_at.get())
                    .min()
                    .expect("the lab stalled");
                self.advance_to(next);
            }
            return batch;
        }
        for &task in &batch {
            self.poll(task);
        }
        batch
    }

    /// Polls the queued tasks until the queue is empty.
    pub(crate) fn settle(&self) {
        self.settle_except(None);
    }

    /// Moves the clock on by `by`, delivering the datagrams and firing the wheel as they come due.
    pub(crate) fn advance(&self, by: Duration) {
        self.advance_to(self.net.now() + by);
    }

    fn advance_to(&self, at: Instant) {
        if at > self.net.now() {
            self.net.0.now.set(at);
        }
        self.net.deliver();
        if let Some(due) = self.exec.wheel_at.get()
            && due <= self.net.now()
        {
            self.exec.wheel_at.set(None);
            self.exec.wheel.expire(self.net.now());
        }
    }

    /// Runs every task, moving the clock to the next arrival or wheel wake whenever all are idle,
    /// until `done` holds.
    pub(crate) fn run_until(&self, mut done: impl FnMut() -> bool) {
        for _ in 0..100_000 {
            self.settle();
            if done() {
                return;
            }
            let next = self
                .net
                .next_flight()
                .into_iter()
                .chain(self.exec.wheel_at.get())
                .min();
            let Some(next) = next else {
                panic!("the lab stalled before the condition held");
            };
            self.advance_to(next);
        }
        panic!("the condition did not hold within the lab's step cap");
    }

    /// Runs every task, moving the clock to each arrival and wheel wake, until the next one lies
    /// more than `limit` from now.
    pub(crate) fn run_quiet(&self, limit: Duration) {
        let end = self.net.now() + limit;
        loop {
            self.settle();
            let next = self
                .net
                .next_flight()
                .into_iter()
                .chain(self.exec.wheel_at.get())
                .min();
            match next {
                Some(next) if next <= end => self.advance_to(next),
                _ => return,
            }
        }
    }

    /// Runs every task, moving the clock to each arrival and wheel wake up to `at`, then moves the
    /// clock to `at`, unless the work charged has moved it past, and runs every task again.
    pub(crate) fn run_to(&self, at: Instant) {
        loop {
            self.settle();
            let next = self
                .net
                .next_flight()
                .into_iter()
                .chain(self.exec.wheel_at.get())
                .min();
            match next {
                Some(next) if next <= at => self.advance_to(next),
                _ => break,
            }
        }
        self.advance_to(at);
        self.settle();
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        self.worker.begin_shutdown();
        for _ in 0..1_000 {
            self.settle();
            if self.exec.tasks.borrow()[self.root].is_none() {
                return;
            }
            self.advance(TICK);
        }
        panic!("the lab worker did not shut down");
    }
}

/// The state a [`Bulk`] session shares with its test.
#[derive(Default)]
pub(crate) struct Probe {
    pub(crate) handle: RefCell<Option<ConnHandle>>,
    pub(crate) connected: Cell<bool>,
    /// Whether the handshake is confirmed.
    pub(crate) confirmed: Cell<bool>,
    /// Stream bytes received.
    pub(crate) received: Cell<u64>,
    /// Streams the peer finished.
    pub(crate) finished: Cell<usize>,
    /// The connection's counters after its last callback.
    pub(crate) stats: Cell<ConnStats>,
    /// The number of further `poll_session` calls that mark the connection dirty; each but the
    /// last wakes the session again.
    pub(crate) pokes: Cell<u64>,
    /// `poll_session` calls.
    pub(crate) visits: Cell<u64>,
    /// `poll_send` calls.
    pub(crate) sends: Cell<u64>,
    /// The `poll_session` calls made before the first `poll_send` call.
    pub(crate) visits_before_first_send: Cell<Option<u64>>,
    /// Streams to open in the next `poll_session`.
    open: Cell<usize>,
    /// Streams to open in the next callback that reads stream bytes, as a server answers a
    /// request.
    pub(crate) answers: Cell<usize>,
    /// Whether the connection has closed.
    pub(crate) closed: Cell<bool>,
    /// Whether the next `poll_session` aborts the connection.
    pub(crate) aborts: Cell<bool>,
    /// Whether the next `poll_session` panics.
    pub(crate) panics: Cell<bool>,
    /// The deadline the session reports to the driver.
    pub(crate) deadline: Cell<Option<Instant>>,
}

impl Probe {
    /// Marks the connection dirty in its next `poll_session` calls, `pokes` of them.
    pub(crate) fn poke(&self, pokes: u64) {
        self.pokes.set(pokes);
        if let Some(handle) = self.handle.borrow().as_ref() {
            handle.wake().expect("the connection is open");
        }
    }

    /// Opens `streams` more streams in the next `poll_session`.
    pub(crate) fn open_streams(&self, streams: usize) {
        self.open.set(streams);
        if let Some(handle) = self.handle.borrow().as_ref() {
            handle.wake().expect("the connection is open");
        }
    }
}

/// Zeros to send.
static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];

/// A session that, once connected, opens `streams` unidirectional streams and sends `len` bytes
/// and the FIN on each (or sends without end if `len` is `None`), and reads all it receives. It
/// ends its half of a bidirectional stream the peer opened once it has read the peer's FIN. Each
/// `poll_session` charges the visit cost.
pub(crate) struct Bulk {
    net: Net,
    probe: Rc<Probe>,
    streams: usize,
    len: Option<usize>,
    sent: HashMap<StreamId, usize>,
    /// The direction of the streams it opens.
    dir: Dir,
    /// Whether it resets each stream it opens at once instead of sending on it.
    resets: bool,
    /// The instrumentation mask it sets on its connection once connected.
    tap_mask: u16,
}

impl Bulk {
    pub(crate) fn new(net: &Net, streams: usize, len: Option<usize>) -> (Self, Rc<Probe>) {
        let probe = Rc::new(Probe::default());
        let session = Self {
            net: net.clone(),
            probe: Rc::clone(&probe),
            streams,
            len,
            sent: HashMap::new(),
            dir: Dir::Uni,
            resets: false,
            tap_mask: 0,
        };
        (session, probe)
    }

    /// Sets the instrumentation mask `mask` on its connection once connected.
    pub(crate) fn tapped(self, mask: u16) -> Self {
        Self {
            tap_mask: mask,
            ..self
        }
    }

    /// Opens bidirectional streams instead.
    pub(crate) fn bidi(self) -> Self {
        Self {
            dir: Dir::Bi,
            ..self
        }
    }

    /// Resets each stream it opens at once, instead of sending on it.
    pub(crate) fn resetting(self) -> Self {
        Self {
            resets: true,
            ..self
        }
    }

    fn open(&mut self, conn: &mut Conn<'_>, streams: usize) {
        for _ in 0..streams {
            let id = conn.open_stream(self.dir, ORDER).expect("a stream opens");
            if self.resets {
                let mut stream = conn.stream(id).expect("the stream is open");
                stream
                    .reset(AppCode::from_u32(1))
                    .expect("the stream resets");
                continue;
            }
            self.sent.insert(id, 0);
            conn.stream_waker(id).wake();
        }
        self.probe.stats.set(conn.stats());
    }
}

impl QuicSession for Bulk {
    fn on_event(&mut self, conn: &mut Conn<'_>, event: ConnEvent) {
        if matches!(event, ConnEvent::Closed { .. }) {
            self.probe.closed.set(true);
        }
        if event == ConnEvent::Confirmed {
            self.probe.confirmed.set(true);
        }
        if event != ConnEvent::Connected {
            return;
        }
        self.probe.connected.set(true);
        *self.probe.handle.borrow_mut() = Some(conn.handle());
        if self.tap_mask != 0 {
            let now = conn.now();
            conn.set_tap_mask(self.tap_mask, now);
        }
        self.open(conn, self.streams);
    }

    fn on_stream(&mut self, conn: &mut Conn<'_>, id: StreamId, ready: StreamReady) {
        let peers_bidi = id.dir() == Dir::Bi && id.initiator() != conn.side();
        let mut read = 0;
        if matches!(ready, StreamReady::Readable | StreamReady::Finished)
            && let Ok(mut stream) = conn.stream(id)
        {
            read = stream.readable().segments().map(Bytes::len).sum();
            stream.consume(read).expect("the bytes are readable");
            self.probe
                .received
                .set(self.probe.received.get() + read as u64);
            if ready == StreamReady::Finished {
                self.probe.finished.set(self.probe.finished.get() + 1);
                if peers_bidi {
                    stream.finish().expect("our half is open");
                }
            }
        }
        if read > 0 {
            self.open(conn, self.probe.answers.take());
        }
        self.probe.stats.set(conn.stats());
    }

    fn poll_send(
        &mut self,
        _: &mut Context<'_>,
        id: StreamId,
        sink: &mut SendSink<'_>,
    ) -> Poll<()> {
        self.probe.sends.set(self.probe.sends.get() + 1);
        if self.probe.visits_before_first_send.get().is_none() {
            self.probe
                .visits_before_first_send
                .set(Some(self.probe.visits.get()));
        }
        let Some(sent) = self.sent.get_mut(&id) else {
            return Poll::Pending;
        };
        let left = self.len.map_or(usize::MAX, |len| len - *sent);
        let push = left.min(sink.allowance()).min(ZEROS.len());
        if push > 0 {
            sink.push(Bytes::from_static(&ZEROS[..push]))
                .expect("within the allowance");
            *sent += push;
        }
        if push == left {
            sink.finish().expect("the stream is open");
            self.sent.remove(&id);
        }
        Poll::Ready(())
    }

    fn poll_session(&mut self, cx: &mut Context<'_>, conn: &mut Conn<'_>) -> Poll<()> {
        self.net.charge(self.net.costs().visit);
        self.probe.visits.set(self.probe.visits.get() + 1);
        if self.probe.aborts.take() {
            conn.abort();
            return Poll::Pending;
        }
        if self.probe.panics.take() {
            panic!("a session bug");
        }
        let streams = self.probe.open.take();
        self.open(conn, streams);
        self.probe.stats.set(conn.stats());
        let pokes = self.probe.pokes.get();
        if pokes > 0 {
            self.probe.pokes.set(pokes - 1);
            let _ = &mut **conn;
            if pokes > 1 {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }

    fn deadline(&self) -> Option<Instant> {
        self.probe.deadline.get()
    }
}

/// How a [`LabApp`] answers the `n`-th connection attempt, from 0: the session, and the
/// options set for its connection.
type Accept = Box<dyn FnMut(usize, &mut ConnOptions) -> Bulk>;

/// The lab's application, which accepts every attempt, charging each its cost, and counts the
/// accepted ones.
pub(crate) struct LabApp {
    net: Net,
    accept: Accept,
    /// The cost of each accept by its number; later accepts cost the last, or zero if the list is
    /// empty.
    pub(crate) accept_costs: Vec<Duration>,
    pub(crate) accepted: Rc<Cell<usize>>,
    /// How the application turns down every attempt instead of accepting it, if set.
    pub(crate) refusal: Option<Refusal>,
    /// The TLS host ID of each attempt, accepted or refused, in order.
    pub(crate) tls_ids: Rc<RefCell<Vec<TlsConnId>>>,
}

impl LabApp {
    pub(crate) fn new(
        net: &Net,
        accept: impl FnMut(usize, &mut ConnOptions) -> Bulk + 'static,
    ) -> Self {
        Self {
            net: net.clone(),
            accept: Box::new(accept),
            accept_costs: Vec::new(),
            accepted: Rc::default(),
            refusal: None,
            tls_ids: Rc::default(),
        }
    }

    /// Returns an application for a driver that only opens connections.
    pub(crate) fn client(net: &Net) -> Self {
        Self::new(net, |_, _| panic!("a client driver accepts nothing"))
    }
}

impl QuicApplication for LabApp {
    type Session = Bulk;

    fn accept(&mut self, info: &ConnInfo, options: &mut ConnOptions) -> Result<Bulk, Refusal> {
        self.tls_ids.borrow_mut().push(info.tls_id);
        let n = self.accepted.get();
        let cost = self
            .accept_costs
            .get(n)
            .or(self.accept_costs.last())
            .copied()
            .unwrap_or_default();
        self.net.charge(cost);
        if let Some(refusal) = self.refusal {
            return Err(refusal);
        }
        self.accepted.set(n + 1);
        Ok((self.accept)(n, options))
    }
}

/// Returns the lab's configs: an Ed25519 certificate with a fixed serial number, so every run
/// sends handshakes of the same sizes.
pub(crate) fn lab_configs() -> (Arc<ClientConfig>, Arc<ServerConfig>, Arc<EndpointConfig>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("rcgen makes a key");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("rcgen takes the name");
    params.serial_number = Some(rcgen::SerialNumber::from(1u64));
    configs_with(params, &key)
}

/// Returns transport settings with room for bulk transfers from the first flight, and pacing on
/// or off.
pub(crate) fn transport(pacing: bool) -> Arc<TransportConfig> {
    TransportConfig::builder()
        .initial_window(1_000)
        .initial_rtt(Duration::from_millis(1))
        .max_data(1 << 30)
        .max_stream_data_uni(1 << 26)
        .max_streams_uni(1 << 20)
        .pacing(pacing)
        .build()
        .expect("a transport config")
}
