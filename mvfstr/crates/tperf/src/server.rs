/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The server: once a connection is up it opens `--num_streams` unidirectional streams and
//! writes to each forever, or `--bytes_per_stream` bytes and then a FIN and a replacement
//! stream, as mvfst's tperf server does.
//!
//! By default each stream's producer pushes a block whenever the driver polls it, and the driver's
//! wire order shares the connection among the streams. Under `--object_rate` the connection
//! writes objects on a clock instead: on each tick it queues an object on every stream, and pushes
//! the queued objects itself, round robin. Under `--handshakes` it opens no stream and answers
//! each request of the client's instead.
//!
//! Under `--tls_backend=external` the handshakes run on a TLS host that the server's driver runs:
//! rustls behind the External interface, or a host the caller supplies.

use std::cell::Cell;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::fmt;
use std::mem;
use std::num::NonZeroU16;
use std::num::NonZeroU64;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use std::time::Instant;

use mvfstr_driver::Conn;
use mvfstr_driver::ConnHandle;
use mvfstr_driver::ConnInfo;
use mvfstr_driver::ConnTotals;
use mvfstr_driver::EndpointHandle;
use mvfstr_driver::EndpointStats;
use mvfstr_driver::MeterSampling;
use mvfstr_driver::MeteredPhase;
use mvfstr_driver::PhaseMeter;
use mvfstr_driver::PhaseTotals;
use mvfstr_driver::QuicApplication;
use mvfstr_driver::QuicSession;
use mvfstr_driver::Refusal;
use mvfstr_driver::RxProbe;
use mvfstr_driver::SendSink;
use mvfstr_driver::StatsBlock;
use mvfstr_driver::StatsDelta;
use mvfstr_driver::Steering;
use mvfstr_io::Backend;
use mvfstr_proto::BurstProgram;
use mvfstr_proto::Bytes;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::ConnStats;
use mvfstr_proto::Dir;
use mvfstr_proto::PacingUnavailable;
use mvfstr_proto::SendOrder;
use mvfstr_proto::StreamId;
use mvfstr_proto::StreamReady;
use mvfstr_proto::ThrottleBucket;
#[cfg(test)]
use mvfstr_proto::TlsConnId;
use mvfstr_proto::TlsHost;
#[cfg(test)]
use mvfstr_proto::TlsPoll;
use mvfstr_proto::tap;
use mvfstr_proto::tap::AckFrame;
use mvfstr_proto::tap::LossEvent;
use mvfstr_proto::tap::Outcome;
use mvfstr_proto::tap::RecvTsEntry;
use mvfstr_proto::tap::RecvTsHeader;
use mvfstr_proto::tap::Sent;
use mvfstr_proto::tap::TapGroup;
use mvfstr_proto::tap::TapRecord;
use mvfstr_tls::testing::RustlsHost;

use crate::flags::Flags;
use crate::flags::LatencyClock;
use crate::flags::Tap;
use crate::handshake;
use crate::object::HEADER_LEN;
use crate::object::ObjectHeader;
use crate::object::ObjectQueue;
use crate::report::MeterTally;
use crate::report::PhaseTally;
use crate::report::ServerTally;
use crate::report::TapTally;

/// The wire order of every stream: one incremental bucket at the default urgency, so streams
/// share the connection round-robin, as mvfst's default priority does.
const ORDER: SendOrder = SendOrder {
    class: 1,
    urgency: 3,
    incremental: true,
    order: 0,
};

/// A connection that closed, as the server reports it under `--stats`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Closed {
    /// The connection's counters.
    pub(crate) stats: ConnStats,
    /// The transmit attempts the server socket has refused so far, over every connection.
    pub(crate) socket_stops: u64,
    /// The pacing wakes the server's transmit phases have taken so far, over every connection.
    pub(crate) phase_pacing_wakes: u64,
    /// The Initials of new connections the server has dropped so far.
    pub(crate) dropped_initials: u64,
    /// The receive timestamps of legacy ACKs the server's connections have counted so far.
    pub(crate) ack_timestamps_legacy: u64,
    /// The RecvTs groups the null drain has taken so far, under `--tap`.
    pub(crate) tap_recv_ts: Option<u64>,
}

/// A TLS host for the handshakes of a server with `--tls_backend=external`, which a caller of
/// [`run_cli_with`](crate::run_cli_with) supplies in place of tperf's own rustls host. The server's
/// driver runs it on the driver's thread, as proxygend runs its Fizz host.
pub struct ExternalTlsHost {
    host: Box<dyn TlsHost>,
    on_waker: Option<Box<dyn FnOnce(Waker)>>,
}

impl ExternalTlsHost {
    /// Wraps `host`.
    pub fn new(host: Box<dyn TlsHost>) -> Self {
        Self {
            host,
            on_waker: None,
        }
    }

    /// Has `set` receive, once the driver has started, the waker that the host wakes when a step
    /// it answered `Pending` is ready.
    pub fn with_waker(mut self, set: impl FnOnce(Waker) + 'static) -> Self {
        self.on_waker = Some(Box::new(set));
        self
    }

    /// Returns the host, and what receives the driver's waker for it.
    pub(crate) fn into_parts(self) -> (Box<dyn TlsHost>, Option<Box<dyn FnOnce(Waker)>>) {
        (self.host, self.on_waker)
    }
}

impl fmt::Debug for ExternalTlsHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalTlsHost")
            .field("on_waker", &self.on_waker.is_some())
            .finish_non_exhaustive()
    }
}

/// Makes a server's [`ExternalTlsHost`] on the server's worker thread.
pub(crate) type MakeHost = Box<dyn FnOnce() -> ExternalTlsHost + Send>;

/// Returns what makes the host of a server with `--tls_backend=external`: rustls with `tls`,
/// behind the External interface, as a TLS library such as Fizz runs, on the server's driver.
pub(crate) fn rustls_host(
    tls: Arc<rustls::ServerConfig>,
    counters: &Arc<ServerCounters>,
) -> MakeHost {
    #[cfg(test)]
    let counters = Arc::clone(counters);
    #[cfg(not(test))]
    let _ = counters;
    Box::new(move || {
        let host = RustlsHost::server(tls);
        #[cfg(test)]
        let host = CountedHost {
            inner: host,
            counters,
        };
        ExternalTlsHost::new(Box::new(host))
    })
}

/// In tests, a host that counts the calls of the server's driver in the server's counters.
#[cfg(test)]
struct CountedHost {
    inner: RustlsHost,
    counters: Arc<ServerCounters>,
}

#[cfg(test)]
impl TlsHost for CountedHost {
    fn handle(&mut self, conn: TlsConnId, input: mvfstr_proto::TlsInput<'_>) -> TlsPoll {
        self.counters
            .driver_host_calls
            .fetch_add(1, Ordering::Relaxed);
        self.inner.handle(conn, input)
    }

    fn poll_ready(&mut self) -> Option<(TlsConnId, mvfstr_proto::TlsStep)> {
        self.inner.poll_ready()
    }

    fn cancel(&mut self, conn: TlsConnId) {
        self.inner.cancel(conn);
    }
}

/// The settings every connection of a server shares.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    num_streams: u32,
    bytes_per_stream: u64,
    /// One block of `--block_size` zeros, which every push shares rather than copies.
    block: Bytes,
    stats: bool,
    /// Where closed connections go under `--stats`.
    closed: mpsc::Sender<Closed>,
    /// The driver's work budget per poll, from `--work_budget_us`.
    pub(crate) work_budget: Option<Duration>,
    /// The driver's release hold, from `--release_hold_us`.
    pub(crate) release_hold: Option<Duration>,
    /// The receive calls of one receive phase on the driver's socket, from `--server_rx_calls`.
    pub(crate) server_rx_calls: NonZeroU16,
    /// The driver's probe of its socket, from `--rx_probe_datagrams` and `--rx_probe_us`.
    pub(crate) rx_probe: Option<RxProbe>,
    /// The forward-only group that every worker's driver joins, built once per server from
    /// `--forward_group`; `None` for no group.
    pub(crate) forward_group: Option<Arc<Steering>>,
    /// The worker whose driver runs the connections, and the server's worker count.
    pub(crate) worker: (u16, u16),
    /// Under `--handshakes`, whether the connections answer the client's requests and open no
    /// streams.
    answer: bool,
    /// Where a session tells that the server has finished with its connection, under
    /// `--handshakes`.
    finished: mpsc::Sender<()>,
    /// The sampling of the driver's phase meter, if `--phase_meter` installs one.
    pub(crate) phase_meter: Option<MeterSampling>,
    /// What the server has done, for its summary line.
    counters: Arc<ServerCounters>,
    /// Objects per second per stream under `--object_rate`, else 0.
    object_rate: u32,
    /// The length of each object, header included.
    object_size: u32,
    /// The clock of each object's send time.
    latency_clock: LatencyClock,
    /// The payload after each object's header: zeros that every object shares, under
    /// `--object_rate`.
    payload: Bytes,
    /// The records each connection writes, from `--tap`.
    pub(crate) tap: Tap,
    /// The mask each connection gets, from `--tap`.
    tap_mask: u16,
    /// Whether sessions take the driver's counters into the server's: under `--tap`, for the null
    /// drain's counts, and under `--stats` outside `--handshakes`, for each closed connection's
    /// line. A server under `--handshakes` leaves them to its handshake summary's take.
    takes_counts: bool,
    /// What `--pacing_cap`, `--burst_program` and `--signal_bucket` set on each connection once
    /// it is established.
    pacing_cap: Option<NonZeroU64>,
    burst_program: Option<BurstProgram>,
    signal_bucket: Option<(u64, u64)>,
}

impl Settings {
    /// Creates the settings from `flags`, with closed connections reported to `closed` and, under
    /// `--handshakes`, each connection the server has finished with to `finished`.
    pub(crate) fn new(
        flags: &Flags,
        closed: mpsc::Sender<Closed>,
        finished: mpsc::Sender<()>,
    ) -> Self {
        Self {
            num_streams: flags.num_streams,
            bytes_per_stream: flags.bytes_per_stream,
            block: Bytes::from(vec![0; flags.block_size]),
            stats: flags.stats,
            closed,
            work_budget: (flags.work_budget_us > 0)
                .then(|| Duration::from_micros(u64::from(flags.work_budget_us))),
            release_hold: flags.release_hold,
            // Parsing rejects 0.
            server_rx_calls: NonZeroU16::new(flags.server_rx_calls).unwrap_or(NonZeroU16::MIN),
            rx_probe: flags.rx_probe(),
            forward_group: (flags.forward_group > 0)
                .then(|| Steering::forward_only(flags.forward_group)),
            worker: (0, 1),
            answer: flags.handshakes.is_some(),
            finished,
            phase_meter: flags.phase_meter.map(|one_in| MeterSampling {
                one_in,
                seed: flags.phase_meter_seed,
            }),
            counters: Arc::new(ServerCounters {
                meter: flags.phase_meter.is_some().then(MeterCounts::default),
                ..ServerCounters::new(1).with_tap(flags.tap)
            }),
            object_rate: flags.object_rate,
            object_size: flags.object_size,
            latency_clock: flags.latency_clock,
            payload: if flags.object_rate > 0 {
                Bytes::from(vec![
                    0;
                    (flags.object_size as usize).saturating_sub(HEADER_LEN)
                ])
            } else {
                Bytes::new()
            },
            tap: flags.tap,
            tap_mask: flags.tap_mask(),
            takes_counts: flags.tap != Tap::Off || (flags.stats && flags.handshakes.is_none()),
            pacing_cap: flags.pacing_cap,
            burst_program: flags.burst_program,
            signal_bucket: flags.signal_bucket,
        }
    }

    /// Returns these settings for a server of `workers` workers, whose counters keep what each
    /// worker counts on its own.
    pub(crate) fn with_workers(mut self, workers: u16) -> Self {
        self.counters = Arc::new(ServerCounters {
            meter: self.phase_meter.is_some().then(MeterCounts::default),
            ..ServerCounters::new(usize::from(workers)).with_tap(self.tap)
        });
        self.worker = (0, workers);
        self
    }

    /// Returns these settings for the connections of worker `index`.
    pub(crate) fn of_worker(&self, index: u16) -> Self {
        Self {
            worker: (index, self.worker.1),
            ..self.clone()
        }
    }

    /// Returns the worker index under which the connections count.
    fn worker_index(&self) -> usize {
        usize::from(self.worker.0)
    }

    /// Returns what the server's connections count, for its summary line.
    pub(crate) fn counters(&self) -> Arc<ServerCounters> {
        Arc::clone(&self.counters)
    }

    /// Sets the pacing cap, the burst program and the throttle bucket, full, that the flags give
    /// on an established connection.
    fn actuate(&self, conn: &mut Conn<'_>) -> Result<(), PacingUnavailable> {
        if self.pacing_cap.is_some() {
            conn.set_pacing_cap(self.pacing_cap)?;
        }
        if self.burst_program.is_some() {
            conn.set_burst_program(self.burst_program)?;
        }
        if let Some((rate, burst)) = self.signal_bucket {
            let at = conn.now();
            conn.set_throttle_bucket(Some(ThrottleBucket {
                rate,
                tokens: burst,
                at,
                burst,
            }));
        }
        Ok(())
    }
}

/// The server's driver on backend `B`, set once it runs, which keeps the counters of the server
/// socket.
pub(crate) type Driver<B> = Rc<OnceCell<EndpointHandle<ServerApp<B>, B>>>;

/// The server application: it takes every connection.
#[derive(Debug)]
pub(crate) struct ServerApp<B: Backend> {
    settings: Settings,
    driver: Driver<B>,
    /// Under `--object_rate`, what the connections share, with ticks from the worker's start.
    pace: Option<Rc<Pace>>,
}

impl<B: Backend> ServerApp<B> {
    /// Creates an application whose connections run with `settings` on `driver`.
    pub(crate) fn new(settings: Settings, driver: Driver<B>) -> Self {
        let pace = (settings.object_rate > 0).then(|| {
            let ticks = Ticks::new(
                Instant::now(),
                settings.latency_clock.now_ns(),
                settings.object_rate,
            );
            Rc::new(Pace::new(ticks, settings.counters()))
        });
        Self {
            settings,
            driver,
            pace,
        }
    }
}

impl<B: Backend> QuicApplication for ServerApp<B> {
    type Session = ServerSession<B>;

    fn accept(
        &mut self,
        _info: &ConnInfo,
        _options: &mut ConnOptions,
    ) -> Result<ServerSession<B>, Refusal> {
        let worker = self.settings.worker_index();
        self.settings.counters.accepted(worker);
        if let Some(driver) = self.driver.get() {
            self.settings.counters.copy_driver(worker, &driver.stats());
        }
        Ok(ServerSession {
            settings: self.settings.clone(),
            driver: Rc::clone(&self.driver),
            producers: HashMap::new(),
            to_open: 0,
            handle: None,
            paced: self
                .pace
                .as_ref()
                .map(|pace| PacedWriter::new(Rc::clone(pace), self.settings.num_streams)),
            answers: Vec::new(),
            closed: None,
        })
    }
}

/// One connection of the server.
#[derive(Debug)]
pub(crate) struct ServerSession<B: Backend> {
    settings: Settings,
    driver: Driver<B>,
    producers: HashMap<StreamId, Producer>,
    /// Streams not opened yet, for want of stream credit or of a `Conn` to open them on.
    to_open: u32,
    /// The handle that wakes the session to replace a finished stream, set once connected.
    handle: Option<ConnHandle>,
    /// Under `--object_rate`, the writer of the connection's streams.
    paced: Option<PacedWriter>,
    /// Under `--handshakes`, the rest of each answer that its stream has not taken yet.
    answers: Vec<(StreamId, Bytes)>,
    /// Under `--stats`, the connection's report once it has closed, which the session sends when
    /// the driver drops it.
    closed: Option<Closed>,
}

impl<B: Backend> ServerSession<B> {
    /// Under `--handshakes`, reads and discards what the client sends on stream `id`, and once
    /// the request's FIN has arrived answers with a message of as many bytes and a FIN.
    fn answer(&mut self, conn: &mut Conn<'_>, id: StreamId, ready: StreamReady) {
        let Ok(mut stream) = conn.stream(id) else {
            return;
        };
        let len = stream.readable().chain_length();
        if len > 0 {
            let _ = stream.consume(len);
        }
        if ready == StreamReady::Finished && id.dir() == Dir::Bi {
            self.answers.push((id, handshake::message()));
        }
        // An answer that its stream did not take whole waits for the stream's `Writable` edge.
        self.answers.retain_mut(|(id, answer)| {
            let Ok(mut stream) = conn.stream(*id) else {
                return false;
            };
            if stream.send(answer).is_err() {
                return false;
            }
            if !answer.is_empty() {
                return true;
            }
            let _ = stream.finish();
            false
        });
    }

    /// Opens the pending streams while the client's stream limit allows.
    fn open_streams(&mut self, conn: &mut Conn<'_>) {
        while self.to_open > 0 {
            let Ok(id) = conn.open_stream(Dir::Uni, ORDER) else {
                return;
            };
            self.to_open -= 1;
            self.producers
                .insert(id, Producer::new(self.settings.bytes_per_stream));
            conn.stream_waker(id).wake();
        }
    }
}

impl<B: Backend> QuicSession for ServerSession<B> {
    fn on_event(&mut self, conn: &mut Conn<'_>, event: ConnEvent) {
        match event {
            ConnEvent::Connected => {
                self.handle = Some(conn.handle());
                if self.settings.tap != Tap::Off {
                    let now = conn.now();
                    conn.set_tap_mask(self.settings.tap_mask, now);
                }
                // A run must not go on without a knob it was given.
                if let Err(error) = self.settings.actuate(conn) {
                    eprintln!("mvfstr-tperf: {error}");
                    std::process::exit(1);
                }
                if self.settings.answer {
                    return;
                }
                if let Some(paced) = &mut self.paced {
                    paced.start(conn.now());
                    paced.pump(conn, &self.settings);
                } else {
                    self.to_open = self.settings.num_streams;
                    self.open_streams(conn);
                }
            }
            ConnEvent::StreamsAvailable { dir: Dir::Uni } => match &mut self.paced {
                Some(paced) => paced.pump(conn, &self.settings),
                None => self.open_streams(conn),
            },
            ConnEvent::Closed { .. } => {
                if let Some(paced) = &mut self.paced {
                    paced.stop();
                }
                let endpoint = self.driver.get().map(|driver| driver.stats());
                if let Some(stats) = &endpoint {
                    self.settings
                        .counters
                        .copy_driver(self.settings.worker_index(), stats);
                }
                if self.settings.takes_counts
                    && let Some(driver) = self.driver.get()
                {
                    self.settings.counters.take_counts(driver);
                }
                if self.settings.stats {
                    self.closed = Some(Closed {
                        stats: conn.stats(),
                        socket_stops: endpoint.as_ref().map_or(0, |stats| stats.socket_stops),
                        phase_pacing_wakes: endpoint
                            .as_ref()
                            .map_or(0, |stats| stats.phase_pacing_wakes),
                        dropped_initials: endpoint.map_or(0, |stats| stats.dropped_initials),
                        ack_timestamps_legacy: 0,
                        tap_recv_ts: None,
                    });
                }
            }
            _ => {}
        }
    }

    fn on_stream(&mut self, conn: &mut Conn<'_>, id: StreamId, ready: StreamReady) {
        if self.settings.answer {
            self.answer(conn, id, ready);
            return;
        }
        if ready == StreamReady::Writable
            && let Some(paced) = &mut self.paced
        {
            paced.writable(id);
            paced.pump(conn, &self.settings);
        }
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        id: StreamId,
        sink: &mut SendSink<'_>,
    ) -> Poll<()> {
        let Some(producer) = self.producers.get_mut(&id) else {
            return Poll::Pending;
        };
        let len = producer.next_chunk(sink.allowance(), self.settings.block.len());
        if len == 0 {
            // The producer always has data: it is ready again as soon as the stream has room.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if sink.push(self.settings.block.slice(..len)).is_err() {
            self.producers.remove(&id);
            return Poll::Pending;
        }
        producer.pushed(len);
        if producer.is_done() {
            let _ = sink.finish();
            self.producers.remove(&id);
            self.to_open += 1;
            if let Some(handle) = &self.handle {
                let _ = handle.wake();
            }
        }
        Poll::Ready(())
    }

    fn poll_session(&mut self, _cx: &mut Context<'_>, conn: &mut Conn<'_>) -> Poll<()> {
        match &mut self.paced {
            Some(paced) => {
                let now = conn.now();
                paced.run_due(conn, now, &self.settings);
            }
            None => self.open_streams(conn),
        }
        Poll::Pending
    }

    fn deadline(&self) -> Option<Instant> {
        self.paced.as_ref().and_then(PacedWriter::deadline)
    }
}

/// The driver drops a session outside every session callback, once it has moved the connection's
/// last counts into its stats, so the take here collects all of the connection's counters, and the
/// report of a closed connection carries them.
impl<B: Backend> Drop for ServerSession<B> {
    fn drop(&mut self) {
        let counters = &self.settings.counters;
        if self.settings.takes_counts
            && let Some(driver) = self.driver.get()
        {
            counters.take_counts(driver);
        }
        if let Some(closed) = self.closed.take() {
            let _ = self.settings.closed.send(Closed {
                ack_timestamps_legacy: counters.ack_timestamps_legacy(),
                tap_recv_ts: counters.tap.as_ref().map(TapCounters::recv_ts),
                ..closed
            });
        }
        if self.settings.answer {
            let _ = self.settings.finished.send(());
        }
    }
}

/// The bytes one stream has sent, and its byte limit if it has one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Producer {
    sent: u64,
    limit: Option<u64>,
}

impl Producer {
    /// Creates a producer that sends `bytes_per_stream` bytes, or sends forever if that is 0.
    pub(crate) fn new(bytes_per_stream: u64) -> Self {
        Self {
            sent: 0,
            limit: (bytes_per_stream > 0).then_some(bytes_per_stream),
        }
    }

    /// Returns the bytes to push now: at most the allowance, one block and the rest of the limit.
    pub(crate) fn next_chunk(&self, allowance: usize, block_size: usize) -> usize {
        let owed = self.limit.map_or(usize::MAX, |limit| {
            usize::try_from(limit - self.sent).unwrap_or(usize::MAX)
        });
        allowance.min(block_size).min(owed)
    }

    /// Records that `len` bytes were pushed.
    pub(crate) fn pushed(&mut self, len: usize) {
        self.sent += len as u64;
    }

    /// Returns whether the stream has sent its whole limit, so it gets its FIN.
    pub(crate) fn is_done(&self) -> bool {
        self.limit.is_some_and(|limit| self.sent >= limit)
    }
}

/// The streams of a connection, as a [`PacedWriter`] writes them.
trait PacedStreams {
    /// Opens a unidirectional stream in the wire order every data stream shares, or returns
    /// `None` while the peer's stream limit allows none.
    fn open(&mut self) -> Option<StreamId>;

    /// Stages the longest prefix of `data` that stream `id` accepts and leaves the rest in `data`;
    /// fails if the stream accepts no more bytes, because the peer ended it or the connection
    /// closed.
    fn send(&mut self, id: StreamId, data: &mut Bytes) -> Result<(), StreamGone>;

    /// Ends stream `id` after its staged bytes.
    fn finish(&mut self, id: StreamId);
}

/// A stream that accepts no more bytes.
#[derive(Clone, Copy, Debug)]
struct StreamGone;

impl PacedStreams for Conn<'_> {
    fn open(&mut self) -> Option<StreamId> {
        self.open_stream(Dir::Uni, ORDER).ok()
    }

    fn send(&mut self, id: StreamId, data: &mut Bytes) -> Result<(), StreamGone> {
        let mut stream = self.stream(id).map_err(|_| StreamGone)?;
        stream.send(data).map(drop).map_err(|_| StreamGone)
    }

    fn finish(&mut self, id: StreamId) {
        if let Ok(mut stream) = self.stream(id) {
            let _ = stream.finish();
        }
    }
}

/// The writer of one connection under `--object_rate`. On each tick it queues an object on every
/// stream slot, then writes the queued objects round robin, one object per stream per turn,
/// skipping streams that are blocked. A stream that refuses bytes is blocked until its allowance
/// returns (`Writable`), and keeps its queue meanwhile. Every object shares one payload.
#[derive(Debug)]
struct PacedWriter {
    pace: Rc<Pace>,
    slots: Vec<Slot>,
    stripe: Stripe,
    /// The next tick and when it starts, from the handshake until the connection closes.
    next: Option<(u64, Instant)>,
}

/// One of a paced connection's `--num_streams` stream slots: the stream it writes, which a
/// replacement takes over after a FIN under `--bytes_per_stream`, and the objects queued on it.
#[derive(Debug, Default)]
struct Slot {
    stream: SlotStream,
    /// What is left of the object being written: its header and its payload.
    current: Option<(Bytes, Bytes)>,
    /// The objects not started yet.
    queue: ObjectQueue,
    /// Bytes written to the stream.
    sent: u64,
    /// The sequence number of the stream's next object.
    seq: u32,
    /// Whether the stream refused bytes and waits for `Writable`.
    blocked: bool,
}

/// The stream of a [`Slot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SlotStream {
    /// Not opened yet, for want of stream credit.
    #[default]
    Unopened,
    /// Open for writing.
    Open(StreamId),
    /// Ended by the peer; the slot takes no more objects.
    Gone,
}

impl Slot {
    /// Returns whether the slot has an object to write and a stream that takes bytes.
    fn ready(&self) -> bool {
        matches!(self.stream, SlotStream::Open(_))
            && !self.blocked
            && (self.current.is_some() || self.queue.len() > 0)
    }

    /// Returns the objects queued, the one being written included.
    fn queued(&self) -> u64 {
        self.queue.len() as u64 + u64::from(self.current.is_some())
    }

    /// Gives up the slot, whose stream the peer ended, and the objects queued on it.
    fn give_up(&mut self) {
        *self = Slot {
            stream: SlotStream::Gone,
            ..Slot::default()
        };
    }
}

impl PacedWriter {
    /// Creates the writer of a connection with `streams` stream slots.
    fn new(pace: Rc<Pace>, streams: u32) -> Self {
        let slots = usize::try_from(streams).unwrap_or(usize::MAX);
        Self {
            pace,
            slots: (0..slots).map(|_| Slot::default()).collect(),
            stripe: Stripe::new(slots),
            next: None,
        }
    }

    /// Starts the ticks, from the first that starts at or after `now`.
    fn start(&mut self, now: Instant) {
        let tick = self.pace.ticks.first_from(now);
        self.next = Some((tick, self.pace.ticks.at(tick)));
    }

    /// Stops the ticks, and forgets the slots and their queued objects, for a connection that
    /// closed.
    fn stop(&mut self) {
        self.next = None;
        self.slots.clear();
        self.stripe = Stripe::new(0);
    }

    /// Returns when the next tick starts.
    fn deadline(&self) -> Option<Instant> {
        self.next.map(|(_, at)| at)
    }

    /// Unblocks the slot of stream `id`, whose allowance returned.
    fn writable(&mut self, id: StreamId) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.stream == SlotStream::Open(id))
        {
            slot.blocked = false;
        }
    }

    /// Runs every tick that has started by `now`: each queues an object on every slot and writes
    /// what the streams take before the next starts, so a tick is late only if objects wait on a
    /// stream, not when one timer wake runs several. An object's send time is when its tick
    /// started, so the latency the client measures includes a wake that came late.
    fn run_due(&mut self, conn: &mut impl PacedStreams, now: Instant, settings: &Settings) {
        while let Some((tick, at)) = self.next
            && at <= now
        {
            let object = ObjectHeader {
                len: settings.object_size,
                seq: 0,
                sent_ns: self.pace.ticks.sent_ns(tick),
            };
            let backlog = self.slots.iter().map(Slot::queued).sum();
            self.pace.begin(tick, backlog);
            for slot in self
                .slots
                .iter_mut()
                .filter(|slot| slot.stream != SlotStream::Gone)
            {
                if slot.queue.push(object).is_some() {
                    self.pace.dropped();
                }
            }
            self.next = Some((tick + 1, self.pace.ticks.at(tick + 1)));
            self.pump(conn, settings);
        }
    }

    /// Writes queued objects round robin until every slot is empty or blocked, and opens a stream
    /// for each slot that lacks one while the peer's limit allows.
    fn pump(&mut self, conn: &mut impl PacedStreams, settings: &Settings) {
        loop {
            while let Some(index) = self.stripe.next(|slot| self.slots[slot].ready()) {
                self.write_one(conn, index, settings);
            }
            if !self.open(conn) {
                return;
            }
        }
    }

    /// Opens a stream for each slot that lacks one while the peer's limit allows, and returns
    /// whether it opened any.
    fn open(&mut self, conn: &mut impl PacedStreams) -> bool {
        let mut opened = false;
        for slot in self
            .slots
            .iter_mut()
            .filter(|slot| slot.stream == SlotStream::Unopened)
        {
            let Some(id) = conn.open() else {
                break;
            };
            slot.stream = SlotStream::Open(id);
            slot.sent = 0;
            slot.seq = 0;
            slot.blocked = false;
            opened = true;
        }
        opened
    }

    /// Writes the next object of slot `index`, or as much of it as the stream takes. Under
    /// `--bytes_per_stream`, a stream that has carried that many bytes ends after the object, so
    /// a stream ends on an object boundary.
    fn write_one(&mut self, conn: &mut impl PacedStreams, index: usize, settings: &Settings) {
        let slot = &mut self.slots[index];
        let SlotStream::Open(id) = slot.stream else {
            return;
        };
        if slot.current.is_none() {
            let Some(mut object) = slot.queue.pop() else {
                return;
            };
            object.seq = slot.seq;
            slot.seq = slot.seq.wrapping_add(1);
            let header = Bytes::copy_from_slice(&object.encode());
            slot.current = Some((header, settings.payload.clone()));
        }
        let Some((header, payload)) = &mut slot.current else {
            return;
        };
        let before = header.len() + payload.len();
        let pushed = conn.send(id, header).and_then(|()| {
            if header.is_empty() {
                conn.send(id, payload)
            } else {
                Ok(())
            }
        });
        let left = header.len() + payload.len();
        slot.sent += (before - left) as u64;
        if pushed.is_err() {
            slot.give_up();
            return;
        }
        if left > 0 {
            slot.blocked = true;
            return;
        }
        slot.current = None;
        self.pace.written();
        if settings.bytes_per_stream > 0 && slot.sent >= settings.bytes_per_stream {
            conn.finish(id);
            slot.stream = SlotStream::Unopened;
        }
    }
}

/// A round-robin cursor over a connection's stream slots, which gives each slot that can take a
/// write one turn before any slot gets a second.
#[derive(Clone, Debug)]
pub(crate) struct Stripe {
    slots: usize,
    /// The slot after the one returned last.
    next: usize,
}

impl Stripe {
    /// Creates a cursor over slots `0..slots` that starts at slot 0.
    pub(crate) fn new(slots: usize) -> Self {
        Self { slots, next: 0 }
    }

    /// Returns the first slot after the one returned last, wrapping around, that `ready` accepts,
    /// and moves past it; `None` if `ready` accepts none, which leaves the cursor where it was.
    pub(crate) fn next(&mut self, mut ready: impl FnMut(usize) -> bool) -> Option<usize> {
        let slot = (0..self.slots)
            .map(|step| (self.next + step) % self.slots)
            .find(|&slot| ready(slot))?;
        self.next = (slot + 1) % self.slots;
        Some(slot)
    }
}

/// Nanoseconds per second.
pub(crate) const NANOS_PER_SEC: u128 = 1_000_000_000;

/// When paced mode's ticks start, for every connection of a server: tick `k` starts `k / rate`
/// seconds after the epoch.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ticks {
    epoch: Instant,
    /// The epoch on the latency clock, in nanoseconds.
    epoch_ns: u64,
    rate: u32,
}

impl Ticks {
    /// Creates the clock of `rate` ticks per second, which must not be 0, from `epoch`, which
    /// is `epoch_ns` on the latency clock.
    pub(crate) fn new(epoch: Instant, epoch_ns: u64, rate: u32) -> Self {
        Self {
            epoch,
            epoch_ns,
            rate,
        }
    }

    /// Returns when tick `tick` starts.
    pub(crate) fn at(&self, tick: u64) -> Instant {
        self.epoch + Duration::from_nanos(u64::try_from(self.offset(tick)).unwrap_or(u64::MAX))
    }

    /// Returns when tick `tick` starts on the latency clock, in nanoseconds: the send time of its
    /// objects.
    pub(crate) fn sent_ns(&self, tick: u64) -> u64 {
        u64::try_from(u128::from(self.epoch_ns) + self.offset(tick)).unwrap_or(u64::MAX)
    }

    /// Returns the nanoseconds from the epoch to the start of tick `tick`, rounded down.
    fn offset(&self, tick: u64) -> u128 {
        u128::from(tick) * NANOS_PER_SEC / u128::from(self.rate)
    }

    /// Returns the first tick that starts at or after `now`.
    pub(crate) fn first_from(&self, now: Instant) -> u64 {
        let since = now.saturating_duration_since(self.epoch).as_nanos();
        let tick = (since * u128::from(self.rate)).div_ceil(NANOS_PER_SEC);
        u64::try_from(tick).unwrap_or(u64::MAX)
    }
}

/// What a server has done, which its connections count on its workers and its summary line reads
/// from another thread.
#[derive(Debug, Default)]
pub(crate) struct ServerCounters {
    objects_sent: AtomicU64,
    objects_dropped: AtomicU64,
    late_ticks: AtomicU64,
    /// The receive timestamps of legacy ACKs the driver's connections counted, over its takes.
    ack_timestamps_legacy: AtomicU64,
    /// The calls the server's driver made to its TLS host, in tests.
    #[cfg(test)]
    pub(crate) driver_host_calls: AtomicU64,
    /// The forward-only group given to each worker's driver, in the order the drivers started, in
    /// tests.
    #[cfg(test)]
    groups: Mutex<Vec<Arc<Steering>>>,
    /// What each worker counts on its own, in worker order.
    workers: Box<[WorkerCounters]>,
    /// What the null drain took under `--tap`, on every worker.
    tap: Option<TapCounters>,
    /// What the driver's phase meter counts, if the server installs one.
    meter: Option<MeterCounts>,
    /// The driver's work counts over its takes since a hosted server last handed them out.
    work: Mutex<StatsBlock>,
}

/// Adds each count to the total at its index.
fn add_each<const N: usize>(totals: &mut [u64; N], counts: &[u64; N]) {
    for (total, n) in totals.iter_mut().zip(counts) {
        *total += n;
    }
}

/// What one worker of a server counts on its own.
#[derive(Debug, Default)]
struct WorkerCounters {
    /// Connections the worker accepted.
    conns: AtomicU64,
    /// The worker's driver's counters in the summary's fields of the same names, copied whole each
    /// time the worker accepts or closes a connection; the server's own fields stay 0 there.
    driver: Mutex<ServerTally>,
}

impl ServerCounters {
    /// Creates the counters of a server of `workers` workers.
    pub(crate) fn new(workers: usize) -> Self {
        Self {
            workers: (0..workers).map(|_| WorkerCounters::default()).collect(),
            ..Self::default()
        }
    }

    /// Returns these counters with those of the null drain under a `tap` other than off.
    pub(crate) fn with_tap(self, tap: Tap) -> Self {
        Self {
            tap: (tap != Tap::Off).then(TapCounters::default),
            ..self
        }
    }

    /// Counts a connection that worker `worker` accepted.
    pub(crate) fn accepted(&self, worker: usize) {
        if let Some(counters) = self.workers.get(worker) {
            counters.conns.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns the connections each worker has accepted, in worker order.
    pub(crate) fn worker_conns(&self) -> Vec<u64> {
        self.workers
            .iter()
            .map(|counters| counters.conns.load(Ordering::Relaxed))
            .collect()
    }

    /// Returns the driver counters as each worker copied them last, in worker order, in tests.
    #[cfg(test)]
    pub(crate) fn worker_tallies(&self) -> Vec<ServerTally> {
        self.workers
            .iter()
            .map(|counters| {
                *counters
                    .driver
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
            })
            .collect()
    }

    /// Records `group`, the forward-only group given to a worker's driver, in tests.
    #[cfg(test)]
    pub(crate) fn gave_group(&self, group: &Arc<Steering>) {
        self.groups
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(group));
    }

    /// Returns the forward-only group given to each worker's driver, in tests.
    #[cfg(test)]
    pub(crate) fn groups(&self) -> Vec<Arc<Steering>> {
        self.groups
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Copies the counters of worker `worker`'s driver that the summary line reports.
    fn copy_driver(&self, worker: usize, stats: &EndpointStats) {
        let Some(counters) = self.workers.get(worker) else {
            return;
        };
        let copy = ServerTally {
            dropped_initials: stats.dropped_initials,
            turns: stats.turns,
            sendmmsg_calls: stats.sendmmsg_calls,
            sendmmsg_messages: stats.sendmmsg_messages,
            multi_connection_calls: stats.multi_connection_calls,
            sent_datagrams: stats.sent_datagrams,
            release_attempts: stats.release_attempts,
            release_lateness: stats.release_lateness,
            messages_per_call: stats.messages_per_call,
            hold_flushes_age: stats.hold_flushes_age,
            hold_flushes_stamp: stats.hold_flushes_stamp,
            hold_stop_flushes: stats.hold_stop_flushes,
            hold_late: stats.hold_late,
            hold_blocked: stats.hold_blocked,
            hold_carried_flushes: stats.hold_carried_flushes,
            pacing_wake_lateness: stats.pacing_wake_lateness,
            server_rx_batches: stats.server_rx_batches,
            server_rx_datagrams: stats.server_rx_datagrams,
            server_rx_probes: stats.server_rx_probes,
            server_rx_probes_empty: stats.server_rx_probes_empty,
            server_rx_bound_hits: stats.server_rx_bound_hits,
            empty_app_visits: stats.empty_app_visits,
            ..ServerTally::default()
        };
        *counters
            .driver
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = copy;
    }

    /// Returns the counts so far, those of the workers added.
    pub(crate) fn tally(&self) -> ServerTally {
        let mut tally = ServerTally {
            objects_sent: self.objects_sent.load(Ordering::Relaxed),
            objects_dropped: self.objects_dropped.load(Ordering::Relaxed),
            late_ticks: self.late_ticks.load(Ordering::Relaxed),
            tap: self.tap.as_ref().map(TapCounters::tally),
            meter: self.meter.as_ref().map(MeterCounts::tally),
            ..ServerTally::default()
        };
        for counters in &self.workers {
            tally.conns += counters.conns.load(Ordering::Relaxed);
            let driver = counters
                .driver
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            tally += &*driver;
        }
        tally
    }

    /// Adds the counters the driver's connections counted since its stats were last taken, and
    /// takes them. A connection lent to its session, as one closing is, reports its own at the next
    /// take.
    pub(crate) fn take_counts<A: QuicApplication, B: Backend>(
        &self,
        driver: &EndpointHandle<A, B>,
    ) {
        let mut delta = StatsDelta::default();
        driver.take_stats(&mut delta);
        self.add_work(&delta.counters);
        self.add_counts(&delta.counters.conn);
    }

    /// Adds the driver's work counts of one take of its stats: its transmit attempts, deadline
    /// serves and moves, loss steps, receive batches, empty visits and receive phases cut short,
    /// and its connections' full scans and ACK-only and PING-only packets.
    fn add_work(&self, block: &StatsBlock) {
        let mut work = self.work.lock().unwrap_or_else(PoisonError::into_inner);
        add_each(&mut work.tx_attempts, &block.tx_attempts);
        add_each(&mut work.deadline_serves, &block.deadline_serves);
        add_each(&mut work.deadline_moves, &block.deadline_moves);
        add_each(&mut work.loss_steps, &block.loss_steps);
        add_each(&mut work.rx_batch_datagrams, &block.rx_batch_datagrams);
        work.empty_receive_visits += block.empty_receive_visits;
        work.empty_stream_takes += block.empty_stream_takes;
        work.receive_cut_short += block.receive_cut_short;
        let (total, conn) = (&mut work.conn, &block.conn);
        total.full_scans += conn.full_scans;
        total.ack_only_immediate += conn.ack_only_immediate;
        total.ack_only_threshold += conn.ack_only_threshold;
        total.ack_only_timer += conn.ack_only_timer;
        total.ack_only_other += conn.ack_only_other;
        total.ping_only_probes += conn.ping_only_probes;
        total.ack_only_received += conn.ack_only_received;
    }

    /// Returns the work counts that the takes since the last call added, the block's other counts
    /// 0.
    pub(crate) fn take_work(&self) -> StatsBlock {
        mem::take(&mut *self.work.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Adds the counters of one take of the driver's stats.
    fn add_counts(&self, conn: &ConnTotals) {
        self.ack_timestamps_legacy
            .fetch_add(conn.ack_timestamps_legacy, Ordering::Relaxed);
        if let Some(tap) = &self.tap {
            tap.add(conn);
        }
    }

    /// Returns the receive timestamps of legacy ACKs the driver's connections counted, over its
    /// takes so far.
    pub(crate) fn ack_timestamps_legacy(&self) -> u64 {
        self.ack_timestamps_legacy.load(Ordering::Relaxed)
    }

    /// Counts the records `driver` hands its `on_tap` hook under `--tap`, and takes its tap
    /// counters when a group carries the gap flag.
    pub(crate) fn drain_tap<A: QuicApplication, B: Backend>(
        &self,
        records: &[u8],
        driver: Option<&EndpointHandle<A, B>>,
    ) {
        if let Some(tap) = &self.tap
            && tap.drained(records)
            && let Some(driver) = driver
        {
            self.take_counts(driver);
        }
    }
}

/// What a server's null drain took under `--tap`.
#[derive(Debug, Default)]
pub(crate) struct TapCounters {
    records: AtomicU64,
    bytes: AtomicU64,
    high_water: AtomicU64,
    overflows: AtomicU64,
    late_starts: AtomicU64,
    step_log_high_water: AtomicU64,
    /// RecvTs groups drained.
    recv_ts: AtomicU64,
}

impl TapCounters {
    /// Counts the records of one drain, which empties the driver's buffer; returns whether a group
    /// carries the gap flag, as the first group after an overflow does.
    pub(crate) fn drained(&self, records: &[u8]) -> bool {
        let (mut count, mut recv_ts, mut gap) = (0, 0, false);
        for group in tap::groups(records) {
            count += group_records(&group);
            recv_ts += u64::from(group.header.kind == tap::kind::RECV_TS);
            gap |= group.header.flags & tap::flags::GAP != 0;
        }
        let bytes = records.len() as u64;
        self.records.fetch_add(count as u64, Ordering::Relaxed);
        self.recv_ts.fetch_add(recv_ts, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.high_water.fetch_max(bytes, Ordering::Relaxed);
        gap
    }

    /// Adds the tap counters of one take: the overflows and late starts add up, and the step log
    /// high water keeps the largest.
    fn add(&self, conn: &ConnTotals) {
        self.overflows
            .fetch_add(conn.tap_overflows, Ordering::Relaxed);
        self.late_starts
            .fetch_add(conn.tap_late_starts, Ordering::Relaxed);
        self.step_log_high_water
            .fetch_max(conn.tap_step_log_high_water, Ordering::Relaxed);
    }

    /// Returns the RecvTs groups drained so far.
    pub(crate) fn recv_ts(&self) -> u64 {
        self.recv_ts.load(Ordering::Relaxed)
    }

    fn tally(&self) -> TapTally {
        TapTally {
            records: self.records.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            high_water: self.high_water.load(Ordering::Relaxed),
            overflows: self.overflows.load(Ordering::Relaxed),
            late_starts: self.late_starts.load(Ordering::Relaxed),
            step_log_high_water: self.step_log_high_water.load(Ordering::Relaxed),
        }
    }
}

/// Returns how many records `group` holds: its leading record and the Outcomes or RecvTs entries
/// after it, or its Sent records.
fn group_records(group: &TapGroup<'_>) -> usize {
    let (lead, each) = match group.header.kind {
        tap::kind::ACK_FRAME => (AckFrame::SIZE, Outcome::SIZE),
        tap::kind::LOSS_EVENT => (LossEvent::SIZE, Outcome::SIZE),
        tap::kind::RECV_TS => (RecvTsHeader::SIZE, RecvTsEntry::SIZE),
        tap::kind::SENT => return group.payload.len() / Sent::SIZE,
        _ => return 1,
    };
    1 + group.payload.len().saturating_sub(lead) / each
}

/// What the server's phase meter counts on the driver's worker, for the summary line.
#[derive(Debug, Default)]
struct MeterCounts {
    receive: PhaseCounts,
    transmit: PhaseCounts,
}

impl MeterCounts {
    fn tally(&self) -> MeterTally {
        MeterTally {
            receive: self.receive.tally(),
            transmit: self.transmit.tally(),
        }
    }
}

/// What the phase meter counts for the phases of one kind: its starts and stops, and the totals
/// its stops carried.
#[derive(Debug, Default)]
struct PhaseCounts {
    starts: AtomicU64,
    stops: AtomicU64,
    packets: AtomicU64,
    bytes: AtomicU64,
}

impl PhaseCounts {
    fn tally(&self) -> PhaseTally {
        PhaseTally {
            starts: self.starts.load(Ordering::Relaxed),
            stops: self.stops.load(Ordering::Relaxed),
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
        }
    }
}

/// The phase meter the server installs under `--phase_meter`, which counts its calls and their
/// totals in the server's counters.
pub(crate) struct CountingMeter(Arc<ServerCounters>);

impl CountingMeter {
    pub(crate) fn new(counters: Arc<ServerCounters>) -> Self {
        Self(counters)
    }

    /// Returns the counts of the phases of kind `phase`, if the server counts them.
    fn counts(&self, phase: MeteredPhase) -> Option<&PhaseCounts> {
        let meter = self.0.meter.as_ref()?;
        Some(match phase {
            MeteredPhase::Receive => &meter.receive,
            MeteredPhase::Transmit => &meter.transmit,
        })
    }
}

impl PhaseMeter for CountingMeter {
    fn start(&mut self, phase: MeteredPhase) {
        if let Some(counts) = self.counts(phase) {
            counts.starts.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn stop(&mut self, phase: MeteredPhase, totals: PhaseTotals) {
        if let Some(counts) = self.counts(phase) {
            counts.stops.fetch_add(1, Ordering::Relaxed);
            counts.packets.fetch_add(totals.packets, Ordering::Relaxed);
            counts.bytes.fetch_add(totals.bytes, Ordering::Relaxed);
        }
    }
}

/// How many recent ticks [`Pace`] remembers counting late. A connection that starts a tick more
/// than this many ticks after another counted it may count it again; connections differ by the
/// ticks of one driver turn, far fewer.
const LATE_TICKS_KEPT: usize = 4096;

/// What the paced connections of one worker share: the tick clock, and the ticks counted late.
/// Each worker keeps its own, as mvfst keeps a ticker per worker, and the server's counters add
/// the late ticks of every worker.
#[derive(Debug)]
pub(crate) struct Pace {
    ticks: Ticks,
    counters: Arc<ServerCounters>,
    /// The ticks counted late lately, each at its number modulo [`LATE_TICKS_KEPT`].
    late: Box<[Cell<Option<u64>>]>,
}

impl Pace {
    /// Creates the shared state of a worker whose ticks follow `ticks` and whose counts go to
    /// `counters`.
    pub(crate) fn new(ticks: Ticks, counters: Arc<ServerCounters>) -> Self {
        Self {
            ticks,
            counters,
            late: (0..LATE_TICKS_KEPT).map(|_| Cell::new(None)).collect(),
        }
    }

    /// Starts `tick` on a connection whose streams still hold `backlog` objects of earlier ticks
    /// not wholly written. A tick is late if any connection starts it with a backlog, and counts
    /// once for the worker. Each connection runs its own ticks, so one may start a tick after
    /// another has started later ones.
    pub(crate) fn begin(&self, tick: u64, backlog: u64) {
        if backlog == 0 {
            return;
        }
        let kept = &self.late[(tick % LATE_TICKS_KEPT as u64) as usize];
        if kept.get() == Some(tick) {
            return;
        }
        kept.set(Some(tick));
        self.counters.late_ticks.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts an object whose last byte was written.
    pub(crate) fn written(&self) {
        self.counters.objects_sent.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a queued object dropped for a newer one.
    pub(crate) fn dropped(&self) {
        self.counters
            .objects_dropped
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::array;
    use std::num::NonZeroU32;
    use std::time::SystemTime;
    use std::time::UNIX_EPOCH;

    use mvfstr_io::MmsgBackend;
    use mvfstr_proto::Side;
    use mvfstr_proto::tap::GroupHeader;

    use super::*;
    use crate::flags::FlagError;
    use crate::flags::Mode;
    use crate::flags::PHASE_METER_SEED;
    use crate::object::Found;
    use crate::object::ObjectReader;
    use crate::object::monotonic_ns;
    use crate::report;
    use crate::run::run_client;
    use crate::run::start_server;

    #[test]
    fn the_tap_counters_of_each_take_add_up_but_the_step_log_high_water() {
        let tap = TapCounters::default();
        for (overflows, late_starts, high_water) in [(1, 1, 3), (0, 1, 2)] {
            let mut conn = ConnTotals::default();
            conn.tap_overflows = overflows;
            conn.tap_late_starts = late_starts;
            conn.tap_step_log_high_water = high_water;
            tap.add(&conn);
        }
        let tally = tap.tally();
        assert_eq!(
            (
                tally.overflows,
                tally.late_starts,
                tally.step_log_high_water
            ),
            (1, 2, 3)
        );
    }

    #[test]
    fn each_take_adds_the_drivers_work_counts_and_handing_them_out_starts_them_again() {
        let counters = ServerCounters::default();
        // Each work count at `scale` times its place, and a count of other work after them.
        let work = |scale: u64| {
            let mut place = 0;
            let mut value = || {
                place += 1;
                scale * place
            };
            let mut block = StatsBlock::default();
            block.tx_attempts = array::from_fn(|_| value());
            block.deadline_serves = array::from_fn(|_| value());
            block.deadline_moves = array::from_fn(|_| value());
            block.loss_steps = array::from_fn(|_| value());
            block.rx_batch_datagrams = array::from_fn(|_| value());
            block.empty_receive_visits = value();
            block.empty_stream_takes = value();
            block.receive_cut_short = value();
            let conn = &mut block.conn;
            conn.full_scans = value();
            conn.ack_only_immediate = value();
            conn.ack_only_threshold = value();
            conn.ack_only_timer = value();
            conn.ack_only_other = value();
            conn.ping_only_probes = value();
            conn.ack_only_received = value();
            block.packets_sent = value();
            block
        };
        counters.add_work(&work(1));
        counters.add_work(&work(100));

        let mut expected = work(101);
        expected.packets_sent = 0;
        assert_eq!(
            counters.take_work(),
            expected,
            "each work count adds up, at its own place, and no other count does"
        );
        assert_eq!(
            counters.take_work(),
            StatsBlock::default(),
            "a second hand-out finds nothing new"
        );
    }

    #[test]
    fn each_take_adds_the_legacy_receive_timestamps_with_or_without_the_tap() {
        for tap in [None, Some(TapCounters::default())] {
            let counters = ServerCounters {
                tap,
                ..ServerCounters::default()
            };
            for legacy in [5, 7] {
                let mut conn = ConnTotals::default();
                conn.ack_timestamps_legacy = legacy;
                counters.add_counts(&conn);
            }
            assert_eq!(counters.ack_timestamps_legacy(), 12);
        }
    }

    #[test]
    fn the_null_drain_counts_recv_ts_groups_and_their_entries_as_records() {
        let tap = TapCounters::default();
        let len = GroupHeader::SIZE + RecvTsHeader::SIZE + 2 * RecvTsEntry::SIZE;
        let mut records = vec![0; len];
        let group = GroupHeader {
            slot: 0,
            generation: 0,
            len: len as u32,
            kind: tap::kind::RECV_TS,
            flags: 0,
            space: 2,
            reserved: 0,
        };
        group.encode(&mut records);
        let header = RecvTsHeader {
            largest_pn: 9,
            count: 2,
            ..RecvTsHeader::default()
        };
        header.encode(&mut records[GroupHeader::SIZE..]);
        assert!(!tap.drained(&records));
        assert_eq!((tap.tally().records, tap.recv_ts()), (3, 1));
    }

    #[test]
    fn sessions_take_the_drivers_counters_for_the_tap_or_closed_lines_but_not_for_handshakes() {
        let takes = |args: &[&str]| {
            let flags = Flags::parse(args.iter().map(|arg| (*arg).to_owned())).unwrap();
            Settings::new(&flags, mpsc::channel().0, mpsc::channel().0).takes_counts
        };
        assert!(!takes(&[]));
        assert!(takes(&["--stats"]));
        assert!(takes(&["--tap=recovery"]));
        assert!(!takes(&["--stats", "--handshakes=5"]));
        assert!(takes(&["--tap=recovery", "--handshakes=5"]));
    }

    #[test]
    fn the_work_budget_flag_gives_the_driver_a_slice_per_poll_unless_zero() {
        let (closed, _) = mpsc::channel();
        let flags = Flags::parse(["--work_budget_us=250".to_owned()]).unwrap();
        assert_eq!(
            Settings::new(&flags, closed.clone(), mpsc::channel().0).work_budget,
            Some(Duration::from_micros(250))
        );
        assert_eq!(
            Settings::new(&Flags::default(), closed, mpsc::channel().0).work_budget,
            None
        );
    }

    #[test]
    fn the_release_hold_flag_gives_the_driver_its_hold_and_max_no_bound() {
        let (closed, _) = mpsc::channel();
        let hold = |release_hold| {
            let flags = Flags {
                pacing: true,
                txtime: true,
                build_horizon_us: Some(5000),
                release_hold,
                ..Flags::default()
            };
            Settings::new(&flags, closed.clone(), mpsc::channel().0).release_hold
        };
        assert_eq!(
            hold(Some(Duration::from_micros(50))),
            Some(Duration::from_micros(50))
        );
        assert_eq!(
            hold(Some(Duration::MAX)),
            Some(Duration::MAX),
            "no bound on the wait of runs due at once"
        );
        assert_eq!(hold(None), None, "off");
        assert_eq!(
            Settings::new(&Flags::default(), closed, mpsc::channel().0).release_hold,
            None
        );
    }

    #[test]
    fn the_receive_flags_give_the_driver_its_receive_bound_and_its_probe() {
        let (closed, _) = mpsc::channel();
        let settings = Settings::new(&Flags::default(), closed.clone(), mpsc::channel().0);
        assert_eq!(settings.server_rx_calls.get(), 32);
        assert_eq!(settings.rx_probe, Flags::default().rx_probe());
        let flags = Flags {
            server_rx_calls: 4,
            rx_probe_datagrams: 0,
            rx_probe_us: 0,
            ..Flags::default()
        };
        let settings = Settings::new(&flags, closed.clone(), mpsc::channel().0);
        assert_eq!(
            (settings.server_rx_calls.get(), settings.rx_probe),
            (4, None),
            "the parent's reads"
        );
        let flags = Flags {
            rx_probe_datagrams: 8_192,
            rx_probe_us: 0,
            ..Flags::default()
        };
        assert_eq!(
            Settings::new(&flags, closed, mpsc::channel().0).rx_probe,
            Some(RxProbe {
                datagrams: std::num::NonZeroU64::new(8_192),
                after: None,
            })
        );
    }

    /// Runs a one-second loopback client against a server started with `server_args` and returns
    /// the bytes the client received.
    fn one_second_from(server_args: &[&str]) -> u64 {
        let args = ["--host=127.0.0.1", "--port=0"].iter().chain(server_args);
        let server =
            start_server(&Flags::parse(args.map(|arg| (*arg).to_owned())).unwrap()).unwrap();
        let client = Flags {
            mode: Mode::Client,
            host: "127.0.0.1".to_owned(),
            port: server.addr().port(),
            duration_secs: 1,
            ..Flags::default()
        };
        let mut out = Vec::new();
        run_client(&client, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        report::parse(&out)
            .unwrap_or_else(|| panic!("no result lines in {out:?}"))
            .bytes
    }

    #[test]
    fn a_paced_server_given_a_pacing_cap_sends_no_faster_than_it() {
        let bytes = one_second_from(&["--pacing", "--pacing_cap=1000000"]);
        assert!((1..=1_250_000).contains(&bytes), "{bytes} B in 1 s");
    }

    #[test]
    fn a_paced_server_given_a_burst_program_sends_its_burst_and_then_no_faster_than_its_tail() {
        // Its 500,000 B burst at up to 4,000,000 B/s, headers and overhead included, and then
        // 500,000 B/s, give about 900,000 B of stream data in the second, and its tail alone
        // about 470,000 B.
        let bytes = one_second_from(&["--pacing", "--burst_program=4000000,500000,1,28,500000"]);
        assert!((650_000..=1_250_000).contains(&bytes), "{bytes} B in 1 s");
    }

    #[test]
    fn a_server_given_a_signal_bucket_sends_no_more_than_its_burst_and_its_rate() {
        let bytes = one_second_from(&["--signal_bucket=1000000,100000"]);
        assert!((1..=1_375_000).contains(&bytes), "{bytes} B in 1 s");
    }

    #[test]
    fn the_phase_meter_flag_gives_the_driver_a_meter_at_its_sampling_unless_off() {
        let (closed, _) = mpsc::channel();
        let sampling = |args: &[&str]| {
            let flags = Flags::parse(args.iter().map(|arg| (*arg).to_owned())).unwrap();
            Settings::new(&flags, closed.clone(), mpsc::channel().0).phase_meter
        };
        assert_eq!(
            sampling(&["--phase_meter=inf"]),
            Some(MeterSampling {
                one_in: None,
                seed: PHASE_METER_SEED,
            })
        );
        assert_eq!(
            sampling(&["--phase_meter=16", "--phase_meter_seed=9"]),
            Some(MeterSampling {
                one_in: NonZeroU32::new(16),
                seed: 9,
            })
        );
        assert_eq!(sampling(&["--phase_meter=off"]), None);
        assert_eq!(sampling(&[]), None);
        for refused in ["--phase_meter=0", "--phase_meter=often"] {
            assert!(
                matches!(
                    Flags::parse([refused.to_owned()]),
                    Err(FlagError::BadValue { .. })
                ),
                "{refused}"
            );
        }
        assert_eq!(
            Flags::parse(["--mode=client".to_owned(), "--phase_meter=inf".to_owned()]),
            Err(FlagError::ServerOnly("phase_meter"))
        );
    }

    #[test]
    fn the_counting_meter_counts_its_calls_and_totals_for_the_summary_when_installed() {
        let (closed, _) = mpsc::channel();
        let flags = Flags::parse(["--phase_meter=1".to_owned()]).unwrap();
        let settings = Settings::new(&flags, closed.clone(), mpsc::channel().0);
        let mut meter = CountingMeter::new(settings.counters());
        meter.start(MeteredPhase::Receive);
        meter.stop(
            MeteredPhase::Receive,
            PhaseTotals {
                bytes: 2_400,
                packets: 2,
            },
        );
        meter.start(MeteredPhase::Transmit);
        meter.stop(MeteredPhase::Transmit, PhaseTotals::default());
        meter.start(MeteredPhase::Transmit);
        meter.stop(
            MeteredPhase::Transmit,
            PhaseTotals {
                bytes: 1_200,
                packets: 1,
            },
        );
        assert_eq!(
            settings.counters().tally().meter,
            Some(MeterTally {
                receive: PhaseTally {
                    starts: 1,
                    stops: 1,
                    packets: 2,
                    bytes: 2_400,
                },
                transmit: PhaseTally {
                    starts: 2,
                    stops: 2,
                    packets: 1,
                    bytes: 1_200,
                },
            })
        );
        let unmetered = Settings::new(&Flags::default(), closed, mpsc::channel().0);
        assert_eq!(unmetered.counters().tally().meter, None);
    }

    #[test]
    fn a_stream_sends_blocks_within_its_allowance_up_to_its_byte_limit() {
        let endless = Producer::new(0);
        assert_eq!(endless.next_chunk(65_536, 1 << 20), 65_536);
        assert_eq!(
            endless.next_chunk(3 << 20, 1 << 20),
            1 << 20,
            "one block at most"
        );
        assert!(!endless.is_done());

        let mut limited = Producer::new(100_000);
        assert_eq!(limited.next_chunk(65_536, 1 << 20), 65_536);
        limited.pushed(65_536);
        assert!(!limited.is_done());
        assert_eq!(limited.next_chunk(65_536, 1 << 20), 100_000 - 65_536);
        limited.pushed(100_000 - 65_536);
        assert!(limited.is_done());
        assert_eq!(limited.next_chunk(65_536, 1 << 20), 0);
    }

    #[test]
    fn tick_k_starts_k_over_the_rate_seconds_after_the_epoch_without_drift() {
        let epoch = Instant::now();
        let ticks = Ticks::new(epoch, 5_000_000_000, 3);
        let ns = Duration::from_nanos;
        assert_eq!(ticks.at(0), epoch);
        assert_eq!(ticks.at(1), epoch + ns(333_333_333), "rounded down");
        assert_eq!(ticks.at(3), epoch + Duration::from_secs(1));
        assert_eq!(ticks.at(300), epoch + Duration::from_secs(100));
        assert_eq!(
            [0, 1, 3, 300].map(|tick| ticks.sent_ns(tick)),
            [5_000_000_000, 5_333_333_333, 6_000_000_000, 105_000_000_000],
            "the same starts on the latency clock"
        );
        assert_eq!(ticks.first_from(epoch), 0);
        assert_eq!(ticks.first_from(epoch + ns(1)), 1);
        assert_eq!(ticks.first_from(ticks.at(1)), 1);
        assert_eq!(ticks.first_from(ticks.at(1) + ns(1)), 2);
        assert_eq!(ticks.first_from(epoch + Duration::from_millis(999)), 3);
        let early = epoch.checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(ticks.first_from(early), 0, "before the epoch");
        let fifty = Ticks::new(epoch, 0, 50);
        assert_eq!(fifty.at(1), epoch + Duration::from_millis(20));
        assert_eq!(fifty.first_from(epoch + Duration::from_millis(30)), 2);
    }

    #[test]
    fn a_tick_is_late_once_if_any_connection_starts_it_with_objects_still_queued() {
        let counters = Arc::new(ServerCounters::new(1));
        let pace = Pace::new(Ticks::new(Instant::now(), 0, 50), Arc::clone(&counters));
        let late = || counters.tally().late_ticks;
        pace.begin(0, 0);
        pace.begin(0, 0);
        assert_eq!(late(), 0, "no connection had an object queued");
        pace.begin(1, 0);
        pace.begin(1, 2);
        assert_eq!(
            late(),
            1,
            "the second connection still had two objects queued"
        );
        pace.begin(1, 1);
        assert_eq!(late(), 1, "a tick counts once");
        pace.begin(2, 0);
        pace.begin(3, 0);
        pace.begin(2, 1);
        assert_eq!(
            late(),
            2,
            "a connection that starts a tick after another started a later one"
        );
        pace.begin(5, 1);
        pace.begin(4, 1);
        pace.begin(5, 1);
        assert_eq!(late(), 4, "ticks count however the connections interleave");
        pace.written();
        pace.written();
        pace.dropped();
        assert_eq!(
            counters.tally(),
            ServerTally {
                conns: 0,
                objects_sent: 2,
                objects_dropped: 1,
                late_ticks: 4,
                ..ServerTally::default()
            }
        );
    }

    #[test]
    fn the_summary_reads_the_drivers_dropped_initials_and_turns_as_last_copied() {
        let counters = ServerCounters::new(1);
        let mut stats = EndpointStats::default();
        stats.dropped_initials = 389;
        stats.turns = 52_377;
        counters.copy_driver(0, &stats);
        stats.dropped_initials = 811;
        stats.turns = 60_001;
        counters.copy_driver(0, &stats);
        assert_eq!(
            counters.tally(),
            ServerTally {
                dropped_initials: 811,
                turns: 60_001,
                ..ServerTally::default()
            }
        );
    }

    #[test]
    fn the_summary_reads_the_drivers_send_path_counters_as_last_copied() {
        // Every counter takes its own value, so a counter copied into another's place shows.
        let stats = |base: u64| {
            let mut stats = EndpointStats::default();
            stats.sendmmsg_calls = base + 1;
            stats.sendmmsg_messages = base + 2;
            stats.multi_connection_calls = base + 3;
            stats.sent_datagrams = base + 4;
            stats.release_attempts = std::array::from_fn(|bucket| base + 5 + bucket as u64);
            stats.release_lateness = std::array::from_fn(|bucket| base + 10 + bucket as u64);
            stats.messages_per_call = std::array::from_fn(|bucket| base + 20 + bucket as u64);
            stats.hold_flushes_age = base + 30;
            stats.hold_flushes_stamp = base + 31;
            stats.hold_stop_flushes = base + 32;
            stats.hold_late = base + 33;
            stats.hold_blocked = base + 34;
            stats.hold_carried_flushes = base + 35;
            stats.pacing_wake_lateness = std::array::from_fn(|bucket| base + 40 + bucket as u64);
            stats
        };
        let counters = ServerCounters::new(1);
        counters.copy_driver(0, &stats(1000));
        counters.copy_driver(0, &stats(2000));
        assert_eq!(
            counters.tally(),
            ServerTally {
                sendmmsg_calls: 2001,
                sendmmsg_messages: 2002,
                multi_connection_calls: 2003,
                sent_datagrams: 2004,
                release_attempts: [2005, 2006, 2007, 2008],
                release_lateness: [2010, 2011, 2012, 2013, 2014, 2015, 2016, 2017],
                messages_per_call: [2020, 2021, 2022, 2023, 2024, 2025, 2026, 2027],
                hold_flushes_age: 2030,
                hold_flushes_stamp: 2031,
                hold_stop_flushes: 2032,
                hold_late: 2033,
                hold_blocked: 2034,
                hold_carried_flushes: 2035,
                pacing_wake_lateness: [2040, 2041, 2042, 2043, 2044, 2045, 2046, 2047],
                ..ServerTally::default()
            }
        );
    }

    #[test]
    fn the_summary_reads_the_drivers_server_socket_read_counters_as_last_copied() {
        // Every counter takes its own value, so a counter copied into another's place shows.
        let stats = |base: u64| {
            let mut stats = EndpointStats::default();
            stats.server_rx_batches = base + 1;
            stats.server_rx_datagrams = base + 2;
            stats.server_rx_probes = base + 3;
            stats.server_rx_probes_empty = base + 4;
            stats.server_rx_bound_hits = base + 5;
            stats
        };
        let counters = ServerCounters::new(1);
        counters.copy_driver(0, &stats(1000));
        counters.copy_driver(0, &stats(2000));
        assert_eq!(
            counters.tally(),
            ServerTally {
                server_rx_batches: 2001,
                server_rx_datagrams: 2002,
                server_rx_probes: 2003,
                server_rx_probes_empty: 2004,
                server_rx_bound_hits: 2005,
                ..ServerTally::default()
            }
        );
    }

    #[test]
    fn the_summary_reads_the_drivers_empty_app_visits_as_last_copied() {
        let counters = ServerCounters::new(1);
        let mut stats = EndpointStats::default();
        stats.empty_app_visits = 4_096;
        counters.copy_driver(0, &stats);
        stats.empty_app_visits = 7_919;
        counters.copy_driver(0, &stats);
        assert_eq!(
            counters.tally(),
            ServerTally {
                empty_app_visits: 7_919,
                ..ServerTally::default()
            },
            "the empty visits land in their own field, as of the last copy"
        );
    }

    /// Returns a driver's counters in which each counter that the summary line reports is `base`
    /// plus an offset of its own, so that a counter added into another's place shows.
    fn driver_stats(base: u64) -> EndpointStats {
        let mut stats = EndpointStats::default();
        stats.dropped_initials = base + 1;
        stats.turns = base + 2;
        stats.sendmmsg_calls = base + 3;
        stats.sendmmsg_messages = base + 4;
        stats.multi_connection_calls = base + 5;
        stats.sent_datagrams = base + 6;
        stats.release_attempts = std::array::from_fn(|bucket| base + 10 + bucket as u64);
        stats.release_lateness = std::array::from_fn(|bucket| base + 20 + bucket as u64);
        stats.messages_per_call = std::array::from_fn(|bucket| base + 30 + bucket as u64);
        stats.hold_flushes_age = base + 40;
        stats.hold_flushes_stamp = base + 41;
        stats.hold_stop_flushes = base + 42;
        stats.hold_late = base + 43;
        stats.hold_blocked = base + 44;
        stats.hold_carried_flushes = base + 45;
        stats.pacing_wake_lateness = std::array::from_fn(|bucket| base + 50 + bucket as u64);
        stats.server_rx_batches = base + 60;
        stats.server_rx_datagrams = base + 61;
        stats.server_rx_probes = base + 62;
        stats.server_rx_probes_empty = base + 63;
        stats.server_rx_bound_hits = base + 64;
        stats.empty_app_visits = base + 65;
        stats
    }

    /// Returns the tally whose driver counters add those of `driver_stats(base)` over `bases`,
    /// each histogram bucket by bucket, and whose other counts are 0.
    fn driver_tally(bases: &[u64]) -> ServerTally {
        let workers = bases.len() as u64;
        let sum: u64 = bases.iter().sum();
        let at = |offset: u64| sum + workers * offset;
        ServerTally {
            dropped_initials: at(1),
            turns: at(2),
            sendmmsg_calls: at(3),
            sendmmsg_messages: at(4),
            multi_connection_calls: at(5),
            sent_datagrams: at(6),
            release_attempts: std::array::from_fn(|bucket| at(10 + bucket as u64)),
            release_lateness: std::array::from_fn(|bucket| at(20 + bucket as u64)),
            messages_per_call: std::array::from_fn(|bucket| at(30 + bucket as u64)),
            hold_flushes_age: at(40),
            hold_flushes_stamp: at(41),
            hold_stop_flushes: at(42),
            hold_late: at(43),
            hold_blocked: at(44),
            hold_carried_flushes: at(45),
            pacing_wake_lateness: std::array::from_fn(|bucket| at(50 + bucket as u64)),
            server_rx_batches: at(60),
            server_rx_datagrams: at(61),
            server_rx_probes: at(62),
            server_rx_probes_empty: at(63),
            server_rx_bound_hits: at(64),
            empty_app_visits: at(65),
            ..ServerTally::default()
        }
    }

    #[test]
    fn the_summary_adds_the_driver_counters_each_worker_copied_last_into_its_own_slot() {
        let counters = ServerCounters::new(2);
        counters.copy_driver(0, &driver_stats(1000));
        counters.copy_driver(1, &driver_stats(2000));
        assert_eq!(
            counters.tally(),
            driver_tally(&[1000, 2000]),
            "every field added, each histogram bucket by bucket"
        );
        assert_eq!(
            driver_tally(&[1000, 2000]).release_attempts,
            [3020, 3022, 3024, 3026]
        );
        counters.copy_driver(0, &driver_stats(5000));
        assert_eq!(
            counters.tally(),
            driver_tally(&[5000, 2000]),
            "a worker's copy replaces only its own"
        );
        assert_eq!(
            counters.worker_tallies(),
            [driver_tally(&[5000]), driver_tally(&[2000])]
        );
    }

    #[test]
    fn connections_count_in_the_total_and_for_the_worker_that_accepted_them() {
        let counters = ServerCounters::new(3);
        counters.accepted(0);
        counters.accepted(2);
        counters.accepted(2);
        assert_eq!(counters.tally().conns, 3);
        assert_eq!(
            counters.worker_conns(),
            [1, 0, 2],
            "in worker order, with a worker that accepted none"
        );
        assert_eq!(ServerCounters::new(1).worker_conns(), [0]);
    }

    #[test]
    fn the_workers_of_a_server_under_the_tap_share_its_one_null_drain_tally() {
        for (tap, tally) in [(Tap::Recovery, Some(TapTally::default())), (Tap::Off, None)] {
            let flags = Flags {
                tap,
                ..Flags::default()
            };
            let (closed, _) = mpsc::channel();
            let settings = Settings::new(&flags, closed, mpsc::channel().0).with_workers(2);
            let counters = settings.counters();
            assert_eq!(counters.tally().tap, tally, "{tap:?}");
            assert_eq!(counters.worker_conns(), [0, 0], "{tap:?}");
            for worker in 0..2 {
                assert!(
                    Arc::ptr_eq(&settings.of_worker(worker).counters(), &counters),
                    "{tap:?}: worker {worker} counts into the server's counters"
                );
            }
        }
    }

    #[test]
    fn the_workers_of_a_metered_server_count_into_its_one_meter_as_a_single_worker_does() {
        let (closed, _) = mpsc::channel();
        let flags = Flags::parse(["--phase_meter=1".to_owned()]).unwrap();
        let metered = || Settings::new(&flags, closed.clone(), mpsc::channel().0);
        // Each meter call with the worker that makes it, on a server of two workers.
        let calls = [
            (0, MeteredPhase::Receive, 2_400, 2),
            (1, MeteredPhase::Receive, 1_200, 1),
            (1, MeteredPhase::Transmit, 6_000, 5),
        ];
        // Makes every call on its worker's meter, all on the one worker of a single-worker server,
        // and returns the server's meter tally and its summary line as the server prints it.
        let run = |settings: Settings| {
            let workers = settings.worker.1;
            for (worker, phase, bytes, packets) in calls {
                let mut meter = CountingMeter::new(settings.of_worker(worker % workers).counters());
                meter.start(phase);
                meter.stop(phase, PhaseTotals { bytes, packets });
            }
            let counters = settings.counters();
            let line = report::server_summary_line(
                report::WriteMode::Saturate,
                &counters.tally(),
                &counters.worker_conns(),
            );
            (counters.tally().meter, line)
        };
        let meter = MeterTally {
            receive: PhaseTally {
                starts: 2,
                stops: 2,
                packets: 3,
                bytes: 3_600,
            },
            transmit: PhaseTally {
                starts: 1,
                stops: 1,
                packets: 5,
                bytes: 6_000,
            },
        };
        let meter_fields = " meter_rx_starts=2 meter_rx_stops=2 meter_rx_packets=3 \
            meter_rx_bytes=3600 meter_tx_starts=1 meter_tx_stops=1 meter_tx_packets=5 \
            meter_tx_bytes=6000";
        // `Settings::new` alone is the single-worker server of the other phase meter tests.
        for (settings, workers) in [
            (metered(), "workers=1 worker_conns=0"),
            (metered().with_workers(1), "workers=1 worker_conns=0"),
            (metered().with_workers(2), "workers=2 worker_conns=0,0"),
        ] {
            let (tally, line) = run(settings);
            assert_eq!(
                tally,
                Some(meter),
                "{workers}: every worker's calls in the one meter"
            );
            assert!(
                line.ends_with(&format!(" {workers}{meter_fields}")),
                "{line}"
            );
        }

        let unmetered = Settings::new(&Flags::default(), closed, mpsc::channel().0).with_workers(2);
        let (tally, line) = run(unmetered);
        assert_eq!(tally, None);
        assert!(line.ends_with(" workers=2 worker_conns=0,0"), "{line}");
    }

    #[test]
    fn each_workers_pace_counts_a_late_tick_once_and_the_summary_adds_the_workers_counts() {
        let counters = Arc::new(ServerCounters::new(2));
        let ticks = Ticks::new(Instant::now(), 0, 50);
        let first = Pace::new(ticks, Arc::clone(&counters));
        let second = Pace::new(ticks, Arc::clone(&counters));
        first.begin(5, 1);
        first.begin(5, 3);
        assert_eq!(
            counters.tally().late_ticks,
            1,
            "one worker counts tick 5 once"
        );
        second.begin(5, 2);
        assert_eq!(
            counters.tally().late_ticks,
            2,
            "the other worker counts tick 5 too, as mvfst adds the counts of its tickers"
        );
    }

    /// The CLOCK_MONOTONIC reading of the paced tests' epoch.
    const EPOCH_NS: u64 = 7_000_000_000;

    /// A connection's streams as a paced writer sees them, each of which accepts up to the room
    /// it was opened with.
    #[derive(Debug)]
    struct FakeStreams {
        /// The room of each stream opened from now on.
        room: usize,
        /// Each stream, in the order they opened.
        streams: Vec<FakeStream>,
    }

    /// One stream of [`FakeStreams`].
    #[derive(Debug)]
    struct FakeStream {
        bytes: Vec<u8>,
        room: usize,
        finished: bool,
    }

    impl FakeStreams {
        fn with_room(room: usize) -> Self {
            Self {
                room,
                streams: Vec::new(),
            }
        }

        /// Returns the headers of the objects of `size` bytes each stream carries, and whether
        /// it ended.
        fn objects(&self, size: u32) -> Vec<(Vec<ObjectHeader>, bool)> {
            self.streams
                .iter()
                .map(|stream| {
                    let mut reader = ObjectReader::new(size);
                    let mut headers = Vec::new();
                    reader.feed(&stream.bytes, |found| match found {
                        Found::Object(header) => headers.push(header),
                        Found::Bad => panic!("a bad object in {stream:?}"),
                    });
                    (headers, stream.finished)
                })
                .collect()
        }
    }

    impl PacedStreams for FakeStreams {
        fn open(&mut self) -> Option<StreamId> {
            let id = StreamId::new(Side::Server, Dir::Uni, self.streams.len() as u64)?;
            self.streams.push(FakeStream {
                bytes: Vec::new(),
                room: self.room,
                finished: false,
            });
            Some(id)
        }

        fn send(&mut self, id: StreamId, data: &mut Bytes) -> Result<(), StreamGone> {
            let stream = self
                .streams
                .get_mut(id.index() as usize)
                .filter(|stream| !stream.finished)
                .ok_or(StreamGone)?;
            let taken = data.split_to(data.len().min(stream.room));
            stream.room -= taken.len();
            stream.bytes.extend_from_slice(&taken);
            Ok(())
        }

        fn finish(&mut self, id: StreamId) {
            if let Some(stream) = self.streams.get_mut(id.index() as usize) {
                stream.finished = true;
            }
        }
    }

    /// Returns the settings of a server with `args`, and the pace its connections share, with
    /// ticks from `epoch`.
    fn paced_server(args: &[&str], epoch: Instant) -> (Settings, Rc<Pace>) {
        let flags = Flags::parse(args.iter().map(|arg| (*arg).to_owned())).unwrap();
        let (closed, _) = mpsc::channel();
        let settings = Settings::new(&flags, closed, mpsc::channel().0);
        let ticks = Ticks::new(epoch, EPOCH_NS, flags.object_rate);
        let pace = Rc::new(Pace::new(ticks, settings.counters()));
        (settings, pace)
    }

    #[test]
    fn each_stream_numbers_its_objects_from_zero_and_so_does_a_replacement() {
        // A stream ends after the object that takes it to 250 bytes, its third.
        let epoch = Instant::now();
        let (settings, pace) = paced_server(
            &[
                "--num_streams=2",
                "--object_rate=50",
                "--object_size=100",
                "--bytes_per_stream=250",
            ],
            epoch,
        );
        let mut writer = PacedWriter::new(pace, 2);
        let mut conn = FakeStreams::with_room(usize::MAX);
        writer.start(epoch);
        for tick in 0..7 {
            writer.run_due(
                &mut conn,
                epoch + Duration::from_millis(20 * tick),
                &settings,
            );
        }
        let seqs: Vec<(Vec<u32>, bool)> = conn
            .objects(100)
            .into_iter()
            .map(|(headers, finished)| {
                (headers.iter().map(|header| header.seq).collect(), finished)
            })
            .collect();
        assert_eq!(
            seqs,
            [
                (vec![0, 1, 2], true),
                (vec![0, 1, 2], true),
                (vec![0, 1, 2], true),
                (vec![0, 1, 2], true),
                (vec![0], false),
                (vec![0], false),
            ],
            "two streams, their replacements, and theirs"
        );
    }

    #[test]
    fn a_wake_that_comes_late_runs_every_tick_it_missed() {
        let epoch = Instant::now();
        let (settings, pace) = paced_server(&["--object_rate=50", "--object_size=100"], epoch);
        let mut writer = PacedWriter::new(pace, 1);
        let mut conn = FakeStreams::with_room(usize::MAX);
        let objects = |conn: &FakeStreams| conn.objects(100)[0].0.len();
        writer.start(epoch);
        // Ticks 0 to 3 start at 0, 20, 40 and 60 ms.
        writer.run_due(&mut conn, epoch + Duration::from_millis(70), &settings);
        assert_eq!(objects(&conn), 4);
        assert_eq!(writer.deadline(), Some(epoch + Duration::from_millis(80)));
        writer.run_due(&mut conn, epoch + Duration::from_millis(79), &settings);
        assert_eq!(objects(&conn), 4, "tick 4 has not started");
        writer.run_due(&mut conn, epoch + Duration::from_millis(80), &settings);
        assert_eq!(objects(&conn), 5);
    }

    #[test]
    fn an_object_carries_the_start_of_its_tick_however_late_the_wake_runs_it() {
        let epoch = Instant::now();
        let (settings, pace) = paced_server(&["--object_rate=50", "--object_size=100"], epoch);
        let mut writer = PacedWriter::new(pace, 1);
        let mut conn = FakeStreams::with_room(usize::MAX);
        writer.start(epoch);
        writer.run_due(&mut conn, epoch + Duration::from_millis(70), &settings);
        writer.run_due(&mut conn, epoch + Duration::from_millis(85), &settings);
        let sent: Vec<u64> = conn.objects(100)[0]
            .0
            .iter()
            .map(|header| header.sent_ns)
            .collect();
        assert_eq!(
            sent,
            [0, 20, 40, 60, 80].map(|ms| EPOCH_NS + ms * 1_000_000),
            "on the host's CLOCK_MONOTONIC, from the epoch"
        );
    }

    /// Returns the host's CLOCK_REALTIME in ns, which `SystemTime` reads.
    fn realtime_ns() -> u64 {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970");
        u64::try_from(since.as_nanos()).expect("before 2554")
    }

    /// Creates the application of a server that writes 50 objects a second stamped on
    /// `latency_clock`, and returns the send times of the objects it writes on ticks 0 to 3 to a
    /// connection of one stream, between `read`'s readings of a clock just before and just after
    /// the application was created.
    fn first_stamps(latency_clock: LatencyClock, read: impl Fn() -> u64) -> (u64, Vec<u64>, u64) {
        let flags = Flags {
            object_rate: 50,
            object_size: 100,
            latency_clock,
            ..Flags::default()
        };
        let (closed, _) = mpsc::channel();
        let settings = Settings::new(&flags, closed, mpsc::channel().0);
        let start = Instant::now();
        let before = read();
        let app = ServerApp::<MmsgBackend>::new(settings, Driver::default());
        let after = read();
        let end = Instant::now();
        let pace = app.pace.as_ref().expect("a paced server");
        let epoch = pace.ticks.at(0);
        assert!(
            start <= epoch && epoch <= end,
            "the ticks start when the application is created"
        );
        let mut writer = PacedWriter::new(Rc::clone(pace), 1);
        let mut conn = FakeStreams::with_room(usize::MAX);
        writer.start(epoch);
        writer.run_due(&mut conn, epoch + Duration::from_millis(70), &app.settings);
        assert_eq!(
            writer.deadline(),
            Some(epoch + Duration::from_millis(80)),
            "the timers follow the same schedule on either clock"
        );
        let sent = conn.objects(100)[0]
            .0
            .iter()
            .map(|header| header.sent_ns)
            .collect();
        (before, sent, after)
    }

    #[test]
    fn under_the_realtime_clock_each_stamp_is_the_realtime_epoch_plus_its_ticks_offset() {
        let (before, sent, after) = first_stamps(LatencyClock::Realtime, realtime_ns);
        let epoch_ns = sent[0];
        assert!(
            before <= epoch_ns && epoch_ns <= after,
            "tick 0 is stamped with CLOCK_REALTIME as the server starts: \
             {before} <= {epoch_ns} <= {after}"
        );
        assert_eq!(
            sent,
            [0, 20, 40, 60].map(|ms| epoch_ns + ms * 1_000_000),
            "tick k is stamped k / 50 s after the epoch"
        );
    }

    #[test]
    fn under_the_monotonic_clock_the_stamps_stay_on_clock_monotonic() {
        let (before, sent, after) = first_stamps(LatencyClock::Monotonic, monotonic_ns);
        let epoch_ns = sent[0];
        assert!(
            before <= epoch_ns && epoch_ns <= after,
            "tick 0 is stamped with CLOCK_MONOTONIC as the server starts: \
             {before} <= {epoch_ns} <= {after}"
        );
        assert_eq!(
            sent,
            [0, 20, 40, 60].map(|ms| epoch_ns + ms * 1_000_000),
            "tick k is stamped k / 50 s after the epoch"
        );
    }

    #[test]
    fn every_worker_of_a_server_stamps_on_the_servers_latency_clock() {
        let flags = Flags {
            object_rate: 50,
            latency_clock: LatencyClock::Realtime,
            ..Flags::default()
        };
        let (closed, _) = mpsc::channel();
        let settings = Settings::new(&flags, closed, mpsc::channel().0).with_workers(2);
        for worker in 0..2 {
            let before = realtime_ns();
            let app = ServerApp::<MmsgBackend>::new(settings.of_worker(worker), Driver::default());
            let after = realtime_ns();
            let ticks = app.pace.as_ref().expect("a paced worker").ticks;
            let epoch_ns = ticks.sent_ns(0);
            assert!(
                before <= epoch_ns && epoch_ns <= after,
                "worker {worker} stamps tick 0 with CLOCK_REALTIME as it starts: \
                 {before} <= {epoch_ns} <= {after}"
            );
            assert_eq!(ticks.sent_ns(3), epoch_ns + 60_000_000, "worker {worker}");
        }
    }

    #[test]
    fn a_connection_that_runs_its_ticks_after_another_still_counts_its_backlog_late() {
        // One wake runs ticks 0 to 9 on two connections of one stream each: first on one whose
        // stream takes every object, then on one whose stream takes nothing.
        let epoch = Instant::now();
        let (settings, pace) = paced_server(&["--object_rate=1000", "--object_size=100"], epoch);
        let counters = settings.counters();
        let mut open = PacedWriter::new(Rc::clone(&pace), 1);
        let mut stuck = PacedWriter::new(pace, 1);
        let mut open_conn = FakeStreams::with_room(usize::MAX);
        let mut stuck_conn = FakeStreams::with_room(0);
        open.start(epoch);
        stuck.start(epoch);
        let wake = epoch + Duration::from_millis(9);
        open.run_due(&mut open_conn, wake, &settings);
        assert_eq!(counters.tally().late_ticks, 0, "every object left");
        stuck.run_due(&mut stuck_conn, wake, &settings);
        assert_eq!(
            counters.tally().late_ticks,
            9,
            "ticks 1 to 9 each found the stuck stream's earlier objects queued"
        );
        let next = epoch + Duration::from_millis(10);
        open.run_due(&mut open_conn, next, &settings);
        stuck.run_due(&mut stuck_conn, next, &settings);
        assert_eq!(counters.tally().late_ticks, 10);
    }

    #[test]
    fn a_blocked_stream_keeps_its_objects_without_holding_up_the_other_and_drains_once_writable() {
        // Stream 0 comes first in every round, so a writer that stopped at a blocked stream would
        // hold up stream 1.
        let epoch = Instant::now();
        let (settings, pace) = paced_server(
            &["--num_streams=2", "--object_rate=50", "--object_size=100"],
            epoch,
        );
        let mut writer = PacedWriter::new(pace, 2);
        let mut conn = FakeStreams::with_room(usize::MAX);
        let tick = |k: u64| epoch + Duration::from_millis(20 * k);
        let seqs = |conn: &FakeStreams| -> Vec<Vec<u32>> {
            conn.objects(100)
                .into_iter()
                .map(|(headers, _)| headers.iter().map(|header| header.seq).collect())
                .collect()
        };
        writer.start(epoch);
        writer.run_due(&mut conn, tick(0), &settings);
        assert_eq!(seqs(&conn), [vec![0], vec![0]]);

        conn.streams[0].room = 0;
        for k in 1..=3 {
            writer.run_due(&mut conn, tick(k), &settings);
            assert_eq!(
                seqs(&conn)[1],
                (0..=k as u32).collect::<Vec<_>>(),
                "stream 1 takes the object of tick {k} on that tick"
            );
        }
        assert_eq!(
            seqs(&conn)[0],
            [0],
            "stream 0 holds the objects of ticks 1 to 3"
        );

        conn.streams[0].room = usize::MAX;
        writer.writable(StreamId::new(Side::Server, Dir::Uni, 0).unwrap());
        writer.pump(&mut conn, &settings);
        let stream_0: Vec<(u32, u64)> = conn.objects(100)[0]
            .0
            .iter()
            .map(|header| (header.seq, header.sent_ns))
            .collect();
        assert_eq!(
            stream_0,
            [0, 1, 2, 3].map(|k| (k, EPOCH_NS + u64::from(k) * 20_000_000)),
            "one pump writes stream 0's whole backlog, in order"
        );
        assert_eq!(settings.counters().tally().objects_dropped, 0);
    }

    #[test]
    fn the_stripe_gives_every_slot_one_turn_per_round_in_order() {
        let mut stripe = Stripe::new(4);
        let turns: Vec<usize> = (0..12).filter_map(|_| stripe.next(|_| true)).collect();
        assert_eq!(turns, [0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3]);
        assert_eq!(
            Stripe::new(0).next(|_| true),
            None,
            "a connection without streams"
        );
        let mut one = Stripe::new(1);
        assert_eq!([one.next(|_| true), one.next(|_| true)], [Some(0), Some(0)]);
    }

    #[test]
    fn the_stripe_skips_blocked_slots_and_resumes_after_the_last_turn() {
        let mut stripe = Stripe::new(4);
        assert_eq!(stripe.next(|_| true), Some(0));
        assert_eq!(stripe.next(|slot| slot != 1), Some(2), "slot 1 is blocked");
        assert_eq!(stripe.next(|_| false), None, "every slot is blocked");
        assert_eq!(
            stripe.next(|_| true),
            Some(3),
            "a pass without a turn leaves the cursor alone"
        );
        assert_eq!(stripe.next(|slot| slot == 2), Some(2), "wraps around");
        let mut asked = Vec::new();
        assert_eq!(
            stripe.next(|slot| {
                asked.push(slot);
                slot == 1
            }),
            Some(1)
        );
        assert_eq!(asked, [3, 0, 1], "from the slot after the last turn");
    }

    #[test]
    fn the_stripe_does_not_starve_a_slot_with_less_credit() {
        // Each turn takes one unit of the slot's credit; a slot without credit is blocked.
        let mut credit = [5, 1, 3, 0];
        let mut stripe = Stripe::new(credit.len());
        let mut turns = Vec::new();
        while let Some(slot) = stripe.next(|slot| credit[slot] > 0) {
            credit[slot] -= 1;
            turns.push(slot);
        }
        assert_eq!(turns, [0, 1, 2, 0, 2, 0, 2, 0, 0]);
        assert_eq!(credit, [0; 4]);

        // A slot whose credit comes back gets its turn in the round under way.
        let mut credit = [3, 3, 0];
        let mut stripe = Stripe::new(credit.len());
        assert_eq!(stripe.next(|slot| credit[slot] > 0), Some(0));
        credit[0] -= 1;
        credit[2] = 1;
        let turns: Vec<usize> = std::iter::from_fn(|| {
            let slot = stripe.next(|slot| credit[slot] > 0)?;
            credit[slot] -= 1;
            Some(slot)
        })
        .collect();
        assert_eq!(turns, [1, 2, 0, 1, 0, 1]);
    }
}
