/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `MmsgBackend`: the `sendmmsg` and `recvmmsg` backend on one UDP socket.

use std::future::Future;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::os::fd::OwnedFd;
use std::pin::pin;
use std::task::Context;
use std::task::Poll;
use std::task::ready;
use std::time::Duration;
use std::time::Instant;

use mvfstr_proto::ConnKey;
use mvfstr_proto::RxMeta;
use mvfstr_proto::TxReport;
use socket2::Socket;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::task::coop;

use crate::Backend;
use crate::FlushOutcome;
use crate::IoPools;
use crate::IoSamples;
use crate::RxBackend;
use crate::SocketOptions;
use crate::TxBackend;
use crate::TxCaps;
use crate::TxCounters;
use crate::rx::Rx;
use crate::socket;
use crate::tx::MmsgSink;
use crate::tx::Tx;
use crate::tx::TxConfig;
use crate::tx::bound_source;

/// The longest [`MmsgOptions::txtime_horizon`].
const MAX_TXTIME_HORIZON: Duration = Duration::from_secs(1);

/// Settings for every [`MmsgBackend`] a driver opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmsgOptions {
    /// Socket settings.
    pub socket: SocketOptions,
    /// The largest datagram the backend sends, and the size of each transmit slot. Default
    /// 1,500 bytes, which holds mvfstr's default 1,452-byte packets.
    pub max_datagram: u16,
    /// Transmit slots in the pool. Default 512. A socket opened through [`Backend::connect`] or
    /// [`Backend::connect_from`] carries one connection, so it takes at most the larger of two
    /// counts: `max_unsent` in 1,200-byte datagrams, rounded up, plus `urgent_slots`; or two
    /// calls of `tx_batch` messages. That is 128 at the defaults. Smaller datagrams packed into
    /// GSO runs can use up those slots before `max_unsent`, and the backend then flushes on its
    /// own.
    pub tx_slots: u32,
    /// Messages per `sendmmsg` call; the backend flushes on its own when this many runs are
    /// queued. 1 to 1,024. Default 64.
    pub tx_batch: u16,
    /// Slots only urgent segments may take. The pool keeps this many free for the urgent segments
    /// of every connection; the reserve is shared, so one connection can use it up. While data is
    /// refused to a connection, after an EAGAIN or at `max_unsent`, it may still take this many
    /// urgent slots; that caps its share but does not reserve slots for it. Default 4.
    pub urgent_slots: u16,
    /// The most bytes one connection may have built but not yet handed to the kernel. At the limit
    /// the connection's data segments are refused until a flush sends its runs, and its urgent
    /// segments draw on its urgent quota. At least `max_datagram`. Default 128 KiB.
    pub max_unsent: u32,
    /// Buffers per `recvmmsg` call. Default 32.
    pub rx_batch: u16,
    /// Bytes per receive buffer. Datagrams that do not fit are discarded; 65,536 holds any
    /// datagram or GRO run. Default 65,536.
    pub rx_buffer: u32,
    /// Kernel release: the socket gets SO_TXTIME on CLOCK_MONOTONIC, opening the backend fails if
    /// the kernel refuses it, every run with a [`Release::At`](mvfstr_proto::Release::At) carries
    /// its release as an SCM_TXTIME stamp, and the backend reports
    /// [`ReleaseSupport::Kernel`](crate::ReleaseSupport::Kernel). A socket opened through
    /// [`Backend::connect`] or [`Backend::connect_from`] never sets it.
    ///
    /// The operator must make sure that an fq qdisc honours the stamps on the sending device: the
    /// setsockopt also succeeds where the qdisc ignores them, and built-ahead datagrams then leave
    /// at once. Without [`recv_errors`](Self::recv_errors), a datagram the qdisc drops, beyond its
    /// horizon or a flow's packet limit, is reported flushed; loss detection recovers it, and the
    /// controller counts it as congestion rather than as a local drop. With it, that send fails
    /// with ENOBUFS, and its datagrams are reported dropped
    /// ([`TxCounters::tx_enobufs`](crate::TxCounters::tx_enobufs) counts such sends) unless the
    /// send was a later message of a `sendmmsg` call, which loses its error
    /// ([`TxCounters::tx_partial`](crate::TxCounters::tx_partial)); the backend then sends that
    /// message again. Every byte waiting in fq stays charged to the socket's send buffer, which
    /// must hold the connections' built-ahead bytes.
    ///
    /// [`HostBackend`](crate::HostBackend) reads the software TX timestamps that one stamped
    /// message in 1,024 requests from the socket's error queue, so it samples how late messages
    /// leave ([`Backend::stats`]), with [`recv_errors`](Self::recv_errors) too, whose ICMP errors
    /// share the queue. This backend does not request them: tokio takes an error-queue report for
    /// the write side closing and never clears it, so the backend's wait for room after an EAGAIN
    /// would end at once. Default off.
    pub txtime: bool,
    /// With `txtime`, the furthest ahead of now a release may be, which bounds every
    /// connection's build horizon; at most 1 s, far inside fq's 10 s drop horizon. Default
    /// 100 ms.
    pub txtime_horizon: Duration,
    /// Sets IP_RECVERR on the backend's socket, and IPV6_RECVERR too on an AF_INET6 one. A send
    /// whose datagram a qdisc drops then fails with ENOBUFS, and its datagrams are reported dropped
    /// instead of flushed. The kernel queues the ICMP errors from every peer, and the receive half
    /// drains them, as does a send that fails with one. Each such error also sets the socket's
    /// pending error, which the next send or receive returns once, so on a socket shared by many
    /// connections one ICMP error, a forged one included, fails one send of whichever connection
    /// comes next. A socket opened through [`Backend::connect`] or [`Backend::connect_from`]
    /// never sets it. Default off.
    pub recv_errors: bool,
    /// Sends a run of datagrams as UDP GSO sends where the kernel supports them. Off, the backend
    /// sends every datagram as a message of its own and reports a
    /// [`max_segments`](crate::TxCaps::max_segments) of 1, as on a kernel without GSO. Default on.
    pub gso: bool,
}

impl Default for MmsgOptions {
    fn default() -> Self {
        Self {
            socket: SocketOptions::default(),
            max_datagram: 1500,
            tx_slots: 512,
            tx_batch: 64,
            urgent_slots: 4,
            max_unsent: 128 * 1024,
            rx_batch: 32,
            rx_buffer: 65_536,
            txtime: false,
            txtime_horizon: Duration::from_millis(100),
            recv_errors: false,
            gso: true,
        }
    }
}

impl MmsgOptions {
    pub(crate) fn validate(&self) -> io::Result<()> {
        let problem = if !(1..=65_527).contains(&self.max_datagram) {
            "max_datagram must be 1 to 65,527 bytes"
        } else if self.tx_slots <= u32::from(self.urgent_slots) {
            "tx_slots must exceed urgent_slots"
        } else if self.max_unsent < u32::from(self.max_datagram) {
            "max_unsent must be at least max_datagram"
        } else if !(1..=1024).contains(&self.tx_batch) {
            // UIO_MAXIOV caps the messages of one sendmmsg call.
            "tx_batch must be 1 to 1,024"
        } else if self.rx_batch == 0 || self.rx_buffer == 0 {
            "rx_batch and rx_buffer must be positive"
        } else if self.txtime_horizon > MAX_TXTIME_HORIZON {
            // fq drops a packet stamped beyond its own horizon, 10 s by default.
            "txtime_horizon must be at most 1 s"
        } else {
            return Ok(());
        };
        Err(io::Error::new(io::ErrorKind::InvalidInput, problem))
    }
}

/// The `sendmmsg`/`recvmmsg` backend on one UDP socket, with GSO and GRO.
///
/// Without [`MmsgOptions::txtime`] it does not support timed release: every datagram leaves when
/// flushed, so connections do not build ahead. With it, the kernel holds each run until its
/// release. Readiness comes from tokio's `AsyncFd`, so a backend must be opened and polled on a
/// thread running a tokio runtime with I/O enabled, such as a Roxygen worker.
pub struct MmsgBackend {
    /// The socket, registered for reads only: a datagram that leaves the send buffer can raise a
    /// write edge, which would wake an idle reactor while no task is ready.
    io: AsyncFd<Socket>,
    /// A duplicate of the socket's descriptor, registered for writes while a backlog waits behind
    /// an EAGAIN.
    writable: Option<AsyncFd<OwnedFd>>,
    tx: Tx,
    rx: Rx,
}

impl MmsgBackend {
    /// Opens a backend on an existing socket, probing its capabilities. Like [`socket::open`],
    /// it makes the socket non-blocking, forbids fragmentation, zeroes its TOS and turns on the
    /// receive control messages the backend parses and, with
    /// [`recv_errors`](MmsgOptions::recv_errors), IP_RECVERR. A datagram whose control data does
    /// not fit the backend's buffer is discarded, so the socket must not have other receive control
    /// messages turned on. A socket that already has IP_RECVERR or IPV6_RECVERR keeps it, and the
    /// backend drains its error queue.
    ///
    /// Fails with `InvalidInput` when `options` are invalid, and with an error when the thread is
    /// not running a tokio runtime. Panics if the thread's runtime does not have I/O enabled.
    pub fn from_socket(socket: Socket, options: &MmsgOptions) -> io::Result<Self> {
        options.validate()?;
        // Registering with the reactor panics without a runtime, so return an error instead. A
        // runtime without I/O enabled still panics, and tokio does not offer a way to test for it.
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(io::Error::other(
                "MmsgBackend needs a tokio runtime with I/O enabled on this thread",
            ));
        }
        // tokio takes an error-queue report for the write side closing, which it never clears, so
        // the wait for room after an EAGAIN would end at once; this backend does not request TX
        // timestamps.
        let (tx, rx) = ready(&socket, options, false, None)?;
        // SAFETY: the socket owns its descriptor, which stays open until the `AsyncFd` drops it,
        // and `as_raw_fd` always returns that descriptor.
        let io = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }
            .map_err(io::Error::from)?;
        Ok(Self {
            io,
            writable: None,
            tx,
            rx,
        })
    }

    /// Returns the local address the socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io
            .get_ref()
            .local_addr()?
            .as_socket()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "not an IP socket"))
    }
}

impl TxBackend for MmsgBackend {
    type Sink<'a> = MmsgSink<'a>;

    fn caps(&self) -> &TxCaps {
        self.tx.caps()
    }

    fn sink(&mut self, conn: ConnKey) -> MmsgSink<'_> {
        MmsgSink::new(&mut self.tx, self.io.get_ref().as_fd(), conn)
    }

    fn flush(&mut self, _now: Instant) -> FlushOutcome {
        let datagrams = self.tx.send(self.io.get_ref().as_fd());
        let blocked = self.tx.blocked();
        if !blocked {
            self.writable = None;
        }
        FlushOutcome { datagrams, blocked }
    }

    fn queued_datagrams(&self) -> u32 {
        self.tx.queued_datagrams()
    }

    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.tx.blocked() {
            return Poll::Ready(());
        }
        let io = match &mut self.writable {
            Some(io) => io,
            None => match register_for_writes(self.io.get_ref()) {
                Ok(io) => self.writable.insert(io),
                Err(_) => {
                    // Without a registration, room in the socket does not raise a wake, so each
                    // poll tries the socket and wakes the task again.
                    self.tx.send(self.io.get_ref().as_fd());
                    if self.tx.blocked() {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    return Poll::Ready(());
                }
            },
        };
        let tx = &mut self.tx;
        // An error here means the reactor is gone; it surfaces at the driver's next flush.
        let _ = ready!(poll_io(io, cx, Interest::WRITABLE, |fd| {
            tx.send(fd);
            if tx.blocked() {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Ok(((), false))
            }
        }));
        self.writable = None;
        Poll::Ready(())
    }

    fn drain_reports(&mut self, f: impl FnMut(ConnKey, TxReport)) {
        self.tx.drain_reports(f);
    }

    fn take_counters(&mut self) -> TxCounters {
        self.tx.take_counters()
    }
}

impl RxBackend for MmsgBackend {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        // A batch that fills every buffer reads on, also when every datagram in it was discarded;
        // a shorter one ends the reads. Each batch spends budget, so a flood of datagrams that
        // are all discarded still yields.
        let (rx, tx) = (&mut self.rx, &mut self.tx);
        loop {
            let n = ready!(poll_io(&self.io, cx, Interest::READABLE, |fd| {
                let n = rx.recv(fd.as_raw_fd(), tx)?;
                Ok((n, rx.drained()))
            }))?;
            if n > 0 {
                return Poll::Ready(Ok(n));
            }
        }
    }

    /// Calls `recvmmsg` on the descriptor itself, because tokio's `try_io` does not run a call
    /// while the cached readiness is clear, and this call must leave that cache as it is. It spends
    /// the task's budget as [`poll_recv`](RxBackend::poll_recv) does.
    fn poll_recv_now(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if !coop::has_budget_remaining() {
            drop(ready!(coop::poll_proceed(cx)));
        }
        match self.rx.recv(self.io.get_ref().as_raw_fd(), &mut self.tx) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            result => {
                if result.is_ok()
                    && let Poll::Ready(spent) = coop::poll_proceed(cx)
                {
                    spent.made_progress();
                }
                Poll::Ready(result)
            }
        }
    }

    fn last_full(&self) -> bool {
        !self.rx.drained()
    }

    fn buffers(&mut self) -> impl Iterator<Item = (&RxMeta, &mut [u8])> {
        self.rx.buffers()
    }
}

/// Runs `op` when the socket is ready for `interest`, with the coop pattern of Roxygen's TCP reads:
/// readiness is polled outside tokio's coop budget so it is not charged twice, a task already out
/// of budget yields first, and each successful call spends one unit, so a socket that stays ready
/// cannot starve the worker's other tasks. `op` returns its result and whether it left the socket
/// not ready, as a receive that emptied it does, or `WouldBlock` when the socket was not ready
/// after all. Both clear the readiness, so the next call waits for the next edge without trying
/// the socket; tokio clears only the readiness this call observed, so an edge during `op` is kept.
fn poll_io<T: AsFd + AsRawFd, R>(
    io: &AsyncFd<T>,
    cx: &mut Context<'_>,
    interest: Interest,
    mut op: impl FnMut(BorrowedFd<'_>) -> io::Result<(R, bool)>,
) -> Poll<io::Result<R>> {
    loop {
        if !coop::has_budget_remaining() {
            drop(ready!(coop::poll_proceed(cx)));
        }
        let mut guard = ready!(
            pin!(coop::unconstrained(poll_fn(|cx| {
                if interest.is_writable() {
                    io.poll_write_ready(cx)
                } else {
                    io.poll_read_ready(cx)
                }
            })))
            .poll(cx)
        )?;
        if let Ok(result) = guard.try_io(|io| op(io.get_ref().as_fd())) {
            let result = result.map(|(value, drained)| {
                if drained {
                    guard.clear_ready();
                }
                value
            });
            if result.is_ok()
                && let Poll::Ready(spent) = coop::poll_proceed(cx)
            {
                spent.made_progress();
            }
            return Poll::Ready(result);
        }
    }
}

/// Registers a duplicate of `socket`'s descriptor for writes with the reactor of the thread's
/// runtime. An epoll instance takes each descriptor once, and the socket's own is registered for
/// reads.
fn register_for_writes(socket: &Socket) -> io::Result<AsyncFd<OwnedFd>> {
    // Registering panics without a runtime.
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let fd = socket.as_fd().try_clone_to_owned()?;
    // SAFETY: the `OwnedFd` owns its descriptor, which stays open until the `AsyncFd` drops it,
    // and `as_raw_fd` always returns that descriptor.
    unsafe { AsyncFd::register_with_interest(fd, Interest::WRITABLE) }.map_err(io::Error::from)
}

/// Readies a socket for a backend opened with valid `options`, as
/// [`MmsgBackend::from_socket`] describes, and builds the backend's transmit and receive halves
/// for its capabilities, with their buffers from `pools` if given. With kernel release, the socket
/// reports the TX timestamps the transmit half samples if `sample_tx`; only a backend that drains
/// the error queue may request them.
pub(crate) fn ready(
    socket: &Socket,
    options: &MmsgOptions,
    sample_tx: bool,
    pools: Option<&IoPools>,
) -> io::Result<(Tx, Rx)> {
    socket.set_nonblocking(true)?;
    socket::prepare(socket, &options.socket, options.recv_errors);
    let mut caps = socket::probe(socket, options.max_datagram);
    if !options.gso {
        caps.max_segments = 1;
    }
    let mut sampling = false;
    if options.txtime {
        caps.release = socket::kernel_release(socket, options.txtime_horizon)?;
        // Without TX timestamps the backend only does not sample how late messages leave.
        sampling = sample_tx && socket::tx_timestamps(socket, options.socket.rx_timestamps).is_ok();
    }
    let local = socket.local_addr()?;
    let config = TxConfig {
        slots: options.tx_slots,
        urgent_slots: options.urgent_slots,
        max_unsent: options.max_unsent,
        batch: usize::from(options.tx_batch),
        connected: socket.peer_addr().is_ok(),
        ipv6: local.is_ipv6(),
        bound_ip: local.as_socket().and_then(bound_source),
        sample_tx: sampling,
    };
    let (read_ttl, stamps) = (options.socket.read_ttl, options.socket.rx_timestamps);
    let (tx, rx) = match pools {
        Some(pools) => (
            Tx::pooled(caps, config, pools),
            Rx::pooled(pools, read_ttl, stamps),
        ),
        None => (
            Tx::new(caps, config),
            Rx::new(
                options.rx_batch as usize,
                options.rx_buffer as usize,
                read_ttl,
                stamps,
            ),
        ),
    };
    Ok((tx.with_error_queue(socket::queues_errors(socket)), rx))
}

/// Returns `remote` with an IPv4-mapped IPv6 address replaced by its IPv4 address, on the same
/// port, as received senders are canonicalized. It does not change any other address.
fn canonical_remote(remote: SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::from((v4, v6.port())),
            None => remote,
        },
        SocketAddr::V4(_) => remote,
    }
}

/// Returns `local` as the source address of a client connection to `remote`, in canonical form,
/// or the `InvalidInput` that names both addresses and why `local` cannot be that source. The
/// transmit half's [`bound_source`] defines which addresses count. An address the host does not
/// have passes here and is left to the bind.
fn client_source(local: IpAddr, remote: SocketAddr) -> io::Result<IpAddr> {
    let local = local.to_canonical();
    let invalid = |reason| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "local address {local} cannot be the source of a connection to {remote}: {reason}"
            ),
        )
    };
    // `bound_source` refuses only these three, so the last arm is the broadcast address.
    let Some(local) = bound_source(SocketAddr::new(local, 0)) else {
        return Err(invalid(if local.is_unspecified() {
            "it is unspecified"
        } else if local.is_multicast() {
            "it is multicast"
        } else {
            "it is the broadcast address"
        }));
    };
    if local.is_ipv6() != remote.is_ipv6() {
        // The kernel's own error for a connect across families does not name either address.
        return Err(invalid("the addresses are in different families"));
    }
    Ok(local)
}

/// Opens the socket of a client connection to `remote`, bound to `local` when given and otherwise
/// to the unspecified address of the canonical remote's family, on an ephemeral port. Returns it
/// with the options to open its backend with.
pub(crate) fn open_connected(
    local: Option<IpAddr>,
    remote: SocketAddr,
    options: &MmsgOptions,
) -> io::Result<(Socket, MmsgOptions)> {
    let remote = canonical_remote(remote);
    // A refused source does not cost a socket, so the checks run before the socket opens.
    let local = local
        .map(|local| client_source(local, remote))
        .transpose()?;
    let bound = match local {
        Some(local) => SocketAddr::new(local, 0),
        None if remote.is_ipv6() => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        None => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
    };
    // An ephemeral port is never shared. A bound source is in the remote's family, so that socket
    // does not also carry the other family.
    let socket_options = SocketOptions {
        reuse_port: false,
        dual_stack: options.socket.dual_stack && local.is_none(),
        ..options.socket.clone()
    };
    let one_connection = (options.max_unsent.div_ceil(1_200) + u32::from(options.urgent_slots))
        .max(2 * u32::from(options.tx_batch));
    // Kernel release and IP_RECVERR belong to the server socket: a client connection's endpoint
    // cannot give the socket a horizon, so its runs are never stamped.
    let options = MmsgOptions {
        tx_slots: options.tx_slots.min(one_connection),
        txtime: false,
        recv_errors: false,
        ..options.clone()
    };
    Ok((socket::open(bound, Some(remote), &socket_options)?, options))
}

impl Backend for MmsgBackend {
    type Options = MmsgOptions;

    fn bind(addr: SocketAddr, options: &MmsgOptions) -> io::Result<Self> {
        Self::from_socket(socket::open(addr, None, &options.socket)?, options)
    }

    fn connect(remote: SocketAddr, options: &MmsgOptions) -> io::Result<Self> {
        Self::connect_from(None, remote, options)
    }

    fn connect_from(
        local: Option<IpAddr>,
        remote: SocketAddr,
        options: &MmsgOptions,
    ) -> io::Result<Self> {
        let (socket, options) = open_connected(local, remote, options)?;
        Self::from_socket(socket, &options)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        MmsgBackend::local_addr(self)
    }

    fn stats(&mut self) -> Option<IoSamples<'_>> {
        let (rx_delay_us, truncated) = self.rx.samples();
        Some(IoSamples {
            rx_delay_us,
            txtime_lateness_us: self.tx.lateness(),
            truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;
    use std::net::UdpSocket;
    use std::ops::Range;

    use mvfstr_proto::DropReason;
    use mvfstr_proto::PathId;
    use mvfstr_proto::Release;
    use mvfstr_proto::SegmentSink;
    use mvfstr_proto::TxClass;
    use mvfstr_proto::TxMeta;
    use mvfstr_proto::TxSeqRange;
    use tokio::runtime::Runtime;

    use super::*;

    /// Fails a test that would otherwise hang; passing runs never reach it.
    const HANG_GUARD: Duration = Duration::from_secs(20);

    fn runtime() -> Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
    }

    /// Binds a backend to an IPv4 loopback port, with `rx_batch` receive buffers.
    fn bind(rx_batch: u16) -> MmsgBackend {
        let options = MmsgOptions {
            rx_batch,
            ..MmsgOptions::default()
        };
        MmsgBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap()
    }

    /// Binds a backend to an IPv4 loopback port, with `rx_batch` receive buffers and
    /// [`MmsgOptions::recv_errors`].
    fn bind_queueing_errors(rx_batch: u16) -> MmsgBackend {
        let options = MmsgOptions {
            rx_batch,
            recv_errors: true,
            ..MmsgOptions::default()
        };
        MmsgBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap()
    }

    /// Sends one datagram per id in `ids` to `backend`, each of its own length, and returns them.
    fn send(sender: &UdpSocket, backend: &MmsgBackend, ids: Range<u8>) -> Vec<Vec<u8>> {
        let to = backend.local_addr().unwrap();
        ids.map(|id| {
            let datagram = vec![id; 10 + usize::from(id)];
            sender.send_to(&datagram, to).unwrap();
            datagram
        })
        .collect()
    }

    /// Sends `count` empty datagrams to `backend`.
    fn send_empty(sender: &UdpSocket, backend: &MmsgBackend, count: usize) {
        let to = backend.local_addr().unwrap();
        for _ in 0..count {
            sender.send_to(&[], to).unwrap();
        }
    }

    /// Runs one task that polls `backend` until it has a batch, calling `on_pending` after each
    /// pending poll. Returns the batch's datagrams and how many times the task was polled.
    fn recv(
        rt: &Runtime,
        backend: &mut MmsgBackend,
        mut on_pending: impl FnMut(&MmsgBackend),
    ) -> (Vec<Vec<u8>>, usize) {
        let mut polls = 0;
        let task = poll_fn(|cx| {
            polls += 1;
            let poll = backend.poll_recv(cx);
            if poll.is_pending() {
                on_pending(backend);
            }
            poll
        });
        let n = rt
            .block_on(tokio::time::timeout(HANG_GUARD, task))
            .expect("hang guard")
            .unwrap();
        let got: Vec<Vec<u8>> = backend.buffers().map(|(_, data)| data.to_vec()).collect();
        assert_eq!(got.len(), n);
        (got, polls)
    }

    /// Polls `backend` once in a task of its own, and returns whether the poll was pending.
    fn pending(rt: &Runtime, backend: &mut MmsgBackend) -> bool {
        rt.block_on(poll_fn(|cx| {
            Poll::Ready(backend.poll_recv(cx).is_pending())
        }))
    }

    /// Makes one receive call now in a task of its own, and returns its result with the datagrams
    /// of the batch it read, if any.
    fn recv_now(
        rt: &Runtime,
        backend: &mut MmsgBackend,
    ) -> (Poll<io::Result<usize>>, Vec<Vec<u8>>) {
        let poll = rt.block_on(poll_fn(|cx| Poll::Ready(backend.poll_recv_now(cx))));
        let got = match poll {
            Poll::Ready(Ok(_)) => backend.buffers().map(|(_, data)| data.to_vec()).collect(),
            _ => Vec::new(),
        };
        (poll, got)
    }

    /// Sets the peek offset of `socket`: 0 turns it on at the head of the queue, and -1 off.
    fn set_peek_offset(socket: &Socket, offset: libc::c_int) {
        // SAFETY: the option value points at `offset`, a live `c_int` of the length passed.
        let set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEEK_OFF,
                (&raw const offset).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0, "{}", io::Error::last_os_error());
    }

    /// Waits, for up to a second, until the socket of `backend` holds `count` datagrams, so that
    /// a test does not depend on loopback queueing each datagram before `send_to` returns. It
    /// counts them without taking them: with the socket's peek offset on, each peek moves past
    /// the datagram it saw, also an empty one, which the kernel marks peeked. So the socket must
    /// hold no datagram an earlier wait saw. The offset is off again when the wait returns.
    fn wait_queued(backend: &MmsgBackend, count: usize) {
        let socket = backend.io.get_ref();
        set_peek_offset(socket, 0);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut queued = 0;
        let mut buf = [MaybeUninit::uninit(); 1];
        loop {
            match socket.recv_with_flags(
                &mut buf,
                libc::MSG_PEEK | libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            ) {
                Ok(_) => queued += 1,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if queued >= count {
                        break;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "{queued} of {count} datagrams queued within a second"
                    );
                    std::thread::yield_now();
                }
                Err(error) => panic!("{error}"),
            }
        }
        set_peek_offset(socket, -1);
        assert_eq!(queued, count, "the socket holds only the datagrams sent");
    }

    /// Spends `units` of the running task's budget.
    fn spend(cx: &mut Context<'_>, units: usize) {
        for _ in 0..units {
            match coop::poll_proceed(cx) {
                Poll::Ready(spent) => spent.made_progress(),
                Poll::Pending => panic!("the budget ran out early"),
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn stats_lend_the_receive_delays_of_a_socket_with_receive_stamps() {
        let rt = runtime();
        let _guard = rt.enter();
        let options = MmsgOptions {
            socket: SocketOptions {
                rx_timestamps: true,
                ..SocketOptions::default()
            },
            ..MmsgOptions::default()
        };
        let mut backend =
            MmsgBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..16);
        std::thread::sleep(Duration::from_millis(2));
        let mut got = Vec::new();
        while got.len() < sent.len() {
            got.extend(recv(&rt, &mut backend, |_| {}).0);
        }
        assert_eq!(got, sent);

        let stats = backend.stats().expect("an MmsgBackend lends its samples");
        let delays = stats.rx_delay_us.samples().to_vec();
        assert_eq!(delays.len(), 1, "one buffer in 16: {delays:?}");
        assert!(delays[0] >= 2000, "it waited at least 2 ms: {delays:?}");
        assert!(stats.txtime_lateness_us.samples().is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_sampled_message_on_tokio_gets_no_tx_timestamp() {
        // tokio takes an error-queue report on a writable socket for its write side closing, which
        // it never clears, so writes would be retried without waiting.
        let rt = runtime();
        let _guard = rt.enter();
        let options = MmsgOptions {
            txtime: true,
            ..MmsgOptions::default()
        };
        let mut backend =
            MmsgBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let epoch = backend.caps().release.epoch().expect("kernel release");
        backend.tx.sample_next();
        let mut sink = backend.sink(ConnKey {
            index: 1,
            generation: 1,
        });
        let (_, slot) = sink.next_segment(100, TxClass::Data).expect("a slot");
        slot.fill(1);
        sink.end_segment(100);
        sink.end_run(TxMeta {
            path: PathId(0),
            dst: peer.local_addr().unwrap(),
            src_ip: None,
            tos: 0,
            segment_size: 100,
            segments: 1,
            release: Release::At(epoch.tick_at(Instant::now())),
            class: TxClass::Data,
            tx: TxSeqRange { start: 0, end: 1 },
            sealed: true,
        });
        drop(sink);
        assert_eq!(backend.flush(Instant::now()).datagrams, 1);
        peer.set_read_timeout(Some(HANG_GUARD)).unwrap();
        peer.recv(&mut [0; 100]).unwrap();

        let mut errors = libc::pollfd {
            fd: backend.io.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one live `pollfd`.
        let ready = unsafe { libc::poll(&raw mut errors, 1, 50) };
        assert_eq!(ready, 0, "no report");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_short_batch_clears_readiness_so_the_next_poll_is_pending_without_a_receive() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..3);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, sent);
        assert!(pending(&rt, &mut backend));
        assert_eq!(
            backend.rx.calls, 1,
            "3 datagrams in 32 buffers emptied the socket, so the poll after them reads nothing"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn datagrams_that_arrive_after_a_short_batch_wake_the_task_and_are_delivered() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..3);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, sent);

        // Datagrams that arrive before the next poll wait for the reactor to report the socket.
        let late = send(&sender, &backend, 3..5);
        let (got, polls) = recv(&rt, &mut backend, |_| {});
        assert_eq!(got, late);
        assert_eq!(
            polls, 2,
            "the poll after the short batch is pending until the task is woken"
        );

        // So do datagrams that arrive after a pending poll, which registered the task.
        let mut later = Vec::new();
        let (got, polls) = recv(&rt, &mut backend, |backend| {
            if later.is_empty() {
                later = send(&sender, backend, 5..7);
            }
        });
        assert_eq!(got, later);
        assert_eq!(polls, 2);
        assert_eq!(
            backend.rx.calls, 3,
            "one receive per batch, and none that found the socket empty"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_full_batch_reads_on_without_a_wake_and_the_short_batch_after_it_ends_the_reads() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(4);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..6);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, sent[..4]);
        let (got, polls) = recv(&rt, &mut backend, |_| {});
        assert_eq!(got, sent[4..]);
        assert_eq!(
            polls, 1,
            "a full batch leaves the socket readable, so the poll reads on"
        );
        assert!(pending(&rt, &mut backend));
        assert_eq!(backend.rx.calls, 2, "the batch of 2 was short");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_full_batch_of_only_discarded_datagrams_reads_on_and_a_short_one_ends_the_reads() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(4);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        send_empty(&sender, &backend, 4);
        let sent = send(&sender, &backend, 7..8);
        assert_eq!(
            recv(&rt, &mut backend, |_| {}).0,
            sent,
            "4 empty datagrams fill the batch, so the same poll reads on"
        );
        assert_eq!(backend.rx.calls, 2);
        assert!(pending(&rt, &mut backend));
        assert_eq!(backend.rx.calls, 2, "the batch of 1 was short");

        // A short batch whose every datagram is discarded also ends the reads: the poll that
        // takes it is pending without another receive. A datagram sent after that ends the task.
        send_empty(&sender, &backend, 2);
        let mut last = Vec::new();
        let (got, _) = recv(&rt, &mut backend, |backend| {
            if last.is_empty() && backend.rx.calls > 2 {
                last = send(&sender, backend, 8..9);
            }
        });
        assert_eq!(got, last);
        assert_eq!(
            backend.rx.calls, 4,
            "one receive for the empty datagrams, one for the last"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn receiving_now_reads_datagrams_a_short_batch_left_unreported() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let first = send(&sender, &backend, 0..1);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, first);
        assert_eq!(backend.rx.calls, 1);

        let late = send(&sender, &backend, 1..3);
        wait_queued(&backend, 2);
        assert!(
            pending(&rt, &mut backend),
            "the short batch cleared the cached readiness, and the reactor has not run since"
        );
        assert_eq!(backend.rx.calls, 1, "the pending poll made no receive");
        let (poll, got) = recv_now(&rt, &mut backend);
        assert!(matches!(poll, Poll::Ready(Ok(2))), "{poll:?}");
        assert_eq!(got, late);
        assert_eq!(backend.rx.calls, 2);
        assert!(
            pending(&rt, &mut backend),
            "receiving now left the cached readiness clear"
        );
        assert_eq!(backend.rx.calls, 2);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn receiving_now_on_an_empty_socket_is_pending_and_a_later_datagram_still_wakes_the_task() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let first = send(&sender, &backend, 0..3);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, first);

        // One task: a pending poll registers it, a receive now finds the socket empty, and then a
        // datagram arrives.
        let mut later = Vec::new();
        let mut polls = 0;
        let task = poll_fn(|cx| {
            polls += 1;
            if let Poll::Ready(n) = backend.poll_recv(cx) {
                return Poll::Ready(n);
            }
            if polls == 1 {
                assert!(
                    backend.poll_recv_now(cx).is_pending(),
                    "the socket is empty"
                );
                assert_eq!(backend.rx.calls, 2, "one receive found the socket empty");
                later = send(&sender, &backend, 3..4);
            }
            Poll::Pending
        });
        let n = rt
            .block_on(tokio::time::timeout(HANG_GUARD, task))
            .expect("the datagram wakes the task")
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            polls, 2,
            "the empty receive did not wake the task, and the datagram woke it once"
        );
        let got: Vec<Vec<u8>> = backend.buffers().map(|(_, data)| data.to_vec()).collect();
        assert_eq!(got, later);
        assert_eq!(backend.rx.calls, 3);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn after_receiving_now_the_reactors_report_of_the_same_datagrams_costs_at_most_one_empty_receive()
     {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let first = send(&sender, &backend, 0..1);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, first);
        let late = send(&sender, &backend, 1..3);
        wait_queued(&backend, 2);
        let (poll, got) = recv_now(&rt, &mut backend);
        assert!(matches!(poll, Poll::Ready(Ok(2))), "{poll:?}");
        assert_eq!(got, late, "the receive now emptied the socket");
        assert_eq!(backend.rx.calls, 2);

        // The reactor runs after the datagrams' arrival was queued for it. Epoll checks the
        // socket again as it reports it, and the socket is empty by then, so the readable edge
        // is not reported and the poll after it makes no receive.
        rt.block_on(tokio::time::sleep(Duration::from_millis(1)));
        assert!(pending(&rt, &mut backend));
        assert_eq!(
            backend.rx.calls, 2,
            "the reactor's report of the datagrams already read cost no receive"
        );
        assert!(pending(&rt, &mut backend), "and readiness stays clear");
        assert_eq!(backend.rx.calls, 2);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn receiving_now_spends_one_unit_of_the_task_budget_per_call_and_yields_when_it_is_spent() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(1);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..3);
        let units = rt.block_on(poll_fn(|cx| {
            let mut units = 0;
            while let Poll::Ready(spent) = coop::poll_proceed(cx) {
                spent.made_progress();
                units += 1;
            }
            Poll::Ready(units)
        }));
        assert!(units > 2, "a task poll's budget holds {units} units");

        let mut polls = 0;
        let mut got = Vec::new();
        let task = poll_fn(|cx| {
            polls += 1;
            if polls > 1 {
                return backend.poll_recv_now(cx);
            }
            spend(cx, units - 2);
            for _ in 0..2 {
                assert!(coop::has_budget_remaining());
                let poll = backend.poll_recv_now(cx);
                assert!(matches!(poll, Poll::Ready(Ok(1))), "{poll:?}");
                got.extend(backend.buffers().map(|(_, data)| data.to_vec()));
            }
            assert!(
                !coop::has_budget_remaining(),
                "the two receives spent the last two units"
            );
            assert!(
                backend.poll_recv_now(cx).is_pending(),
                "out of budget, the receive yields"
            );
            assert_eq!(backend.rx.calls, 2, "without a receive call");
            Poll::Pending
        });
        let n = rt
            .block_on(tokio::time::timeout(HANG_GUARD, task))
            .expect("the yield wakes the task")
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(polls, 2, "woken once, after the yield");
        got.extend(backend.buffers().map(|(_, data)| data.to_vec()));
        assert_eq!(got, sent);
        assert_eq!(backend.rx.calls, 3);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn last_full_is_set_exactly_when_a_call_fills_every_buffer() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind(32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(!backend.last_full(), "before any receive");

        let sent = send(&sender, &backend, 0..32);
        wait_queued(&backend, 32);
        let (poll, got) = recv_now(&rt, &mut backend);
        assert!(matches!(poll, Poll::Ready(Ok(32))), "{poll:?}");
        assert_eq!(got, sent);
        assert!(backend.last_full(), "32 datagrams fill the 32 buffers");

        send(&sender, &backend, 0..31);
        wait_queued(&backend, 31);
        assert!(matches!(recv_now(&rt, &mut backend).0, Poll::Ready(Ok(31))));
        assert!(!backend.last_full(), "31 datagrams leave a buffer empty");

        send_empty(&sender, &backend, 32);
        wait_queued(&backend, 32);
        assert!(
            matches!(recv_now(&rt, &mut backend).0, Poll::Ready(Ok(0))),
            "a full batch of only discarded datagrams makes no buffer available"
        );
        assert!(backend.last_full(), "but the call filled every buffer");

        // The same holds for the receives of `poll_recv`.
        let sent = send(&sender, &backend, 0..32);
        wait_queued(&backend, 32);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, sent);
        assert!(backend.last_full());
        let sent = send(&sender, &backend, 0..3);
        wait_queued(&backend, 3);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, sent);
        assert!(!backend.last_full());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_receive_that_takes_an_icmp_error_drains_it_and_delivers_the_datagrams_behind_it() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind_queueing_errors(32);
        let closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = closed.local_addr().unwrap();
        drop(closed);
        backend.io.get_ref().send_to(&[1; 10], &to.into()).unwrap();
        let mut ready = libc::pollfd {
            fd: backend.io.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one live `pollfd`; the timeout only bounds the wait.
        let n = unsafe { libc::poll(&raw mut ready, 1, 2_000) };
        assert!(
            n == 1 && ready.revents & libc::POLLERR != 0,
            "the port unreachable never reached the socket; without IP_RECVERR an unconnected \
             socket ignores it"
        );

        // tokio wakes a reader for a readable socket, not for an error alone, so the error waits
        // for the next datagram, which the receive that takes the error then delivers.
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..1);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, sent);
        assert_eq!(
            (
                backend.tx.icmp_errors,
                backend.tx.errqueue_reads,
                backend.rx.calls
            ),
            (1, 2, 2),
            "the first recvmmsg took the pending error, the error queue was read for the queued \
             error and found empty, and the second recvmmsg delivered the datagram"
        );
    }

    /// Returns whether `backend`'s socket reports an error within `wait`.
    fn reports_error(backend: &MmsgBackend, wait: Duration) -> bool {
        let mut ready = libc::pollfd {
            fd: backend.io.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one live `pollfd`; the timeout only bounds the wait.
        let n = unsafe { libc::poll(&raw mut ready, 1, wait.as_millis() as libc::c_int) };
        n == 1 && ready.revents & libc::POLLERR != 0
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_send_that_takes_an_icmp_error_drains_it_so_a_short_batch_leaves_no_error_queued() {
        let rt = runtime();
        let _guard = rt.enter();
        let mut backend = bind_queueing_errors(32);
        let closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = closed.local_addr().unwrap();
        drop(closed);
        backend.io.get_ref().send_to(&[1; 10], &to.into()).unwrap();
        assert!(
            reports_error(&backend, Duration::from_secs(2)),
            "the port unreachable never reached the socket; without IP_RECVERR an unconnected \
             socket ignores it"
        );

        // The flush's send takes the pending error and fails with it, so its datagram is reported
        // dropped, and the send reads the queued error.
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let conn = ConnKey {
            index: 1,
            generation: 1,
        };
        let one = TxSeqRange { start: 0, end: 1 };
        let mut sink = backend.sink(conn);
        let (_, slot) = sink.next_segment(100, TxClass::Data).expect("a slot");
        slot.fill(2);
        sink.end_segment(100);
        sink.end_run(TxMeta {
            path: PathId(0),
            dst: peer.local_addr().unwrap(),
            src_ip: None,
            tos: 0,
            segment_size: 100,
            segments: 1,
            release: Release::Asap,
            class: TxClass::Data,
            tx: one,
            sealed: true,
        });
        drop(sink);
        let outcome = backend.flush(Instant::now());
        assert_eq!((outcome.datagrams, outcome.blocked), (0, false));
        let mut reports = Vec::new();
        backend.drain_reports(|conn, report| reports.push((conn, report)));
        assert_eq!(
            reports,
            [(
                conn,
                TxReport::Dropped {
                    tx: one,
                    reason: DropReason::Error,
                }
            )]
        );
        assert_eq!(
            (
                backend.tx.icmp_errors,
                backend.tx.errqueue_reads,
                reports_error(&backend, Duration::ZERO)
            ),
            (1, 2, false),
            "the send read the queued error and then the empty queue"
        );

        // One datagram makes a short batch, which ends the reads without a call that meets EAGAIN,
        // so only the send could have read the error.
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..1);
        assert_eq!(recv(&rt, &mut backend, |_| {}).0, sent);
        assert!(!backend.last_full());
        assert_eq!(
            (
                backend.tx.icmp_errors,
                backend.rx.calls,
                reports_error(&backend, Duration::ZERO)
            ),
            (1, 1, false),
            "the error counts once, and the socket does not report an error"
        );
    }

    /// Lends one connection 100-byte segments into a single open run, data until refused and then
    /// urgent until refused, and returns both counts with the bytes of the slots lent. The open run
    /// holds every slot it takes, so the backend does not have a queued run to flush for room. The
    /// run is then dropped unsealed, which gives its slots back.
    fn slots_lent(backend: &mut MmsgBackend) -> (usize, usize, usize) {
        let slot_bytes = usize::from(backend.caps().max_datagram);
        let mut sink = backend.sink(ConnKey {
            index: 1,
            generation: 1,
        });
        let mut lend = |class| {
            let mut lent = 0;
            while lent < 4096 && sink.next_segment(100, class).is_some() {
                sink.end_segment(100);
                lent += 1;
            }
            lent
        };
        let data = lend(TxClass::Data);
        let urgent = lend(TxClass::Urgent);
        let segments = u16::try_from(data + urgent).unwrap();
        sink.end_run(TxMeta {
            path: PathId(0),
            dst: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            src_ip: None,
            tos: 0,
            segment_size: 100,
            segments,
            release: Release::Asap,
            class: TxClass::Data,
            tx: TxSeqRange {
                start: 0,
                end: u64::from(segments),
            },
            sealed: false,
        });
        (data, urgent, (data + urgent) * slot_bytes)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_connected_backend_holds_transmit_slots_for_one_connection() {
        let rt = runtime();
        let _guard = rt.enter();
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let remote = server.local_addr().unwrap();
        let defaults = MmsgOptions::default();
        let mut client = MmsgBackend::connect(remote, &defaults).unwrap();
        assert_eq!(
            slots_lent(&mut client),
            (124, 4, 192_000),
            "124 data and 4 urgent slots of 1,500 bytes"
        );

        // max_unsent's 131,072 bytes round up to 110 datagrams of 1,200 bytes. With the 4 urgent
        // slots that is 114, below two calls of 64 messages, so the socket takes 128 slots. Every
        // other option stays the caller's.
        let (_, options) = open_connected(None, remote, &defaults).unwrap();
        assert_eq!(
            options,
            MmsgOptions {
                tx_slots: 128,
                ..defaults.clone()
            }
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_bound_backend_keeps_its_configured_slots() {
        let rt = runtime();
        let _guard = rt.enter();
        // A bound socket carries every connection of its endpoint.
        let mut server = MmsgBackend::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &MmsgOptions::default(),
        )
        .unwrap();
        assert_eq!(
            slots_lent(&mut server),
            (508, 4, 768_000),
            "508 data and 4 urgent slots of 1,500 bytes"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_connected_socket_takes_the_slots_one_connection_needs_up_to_the_configured_slots() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let remote = server.local_addr().unwrap();
        let base = MmsgOptions::default();
        // One connection needs its max_unsent in 1,200-byte datagrams, rounded up, plus the urgent
        // slots, and at least two calls of messages.
        let cases = [
            // max(110 + 4, 2 × 64)
            (base.clone(), 128),
            // max(110 + 4, 2 × 1,024), above the configured 512
            (
                MmsgOptions {
                    tx_batch: 1024,
                    ..base.clone()
                },
                512,
            ),
            // max(110 + 4, 2 × 100)
            (
                MmsgOptions {
                    tx_batch: 100,
                    ..base.clone()
                },
                200,
            ),
            // max(219 + 4, 2 × 64)
            (
                MmsgOptions {
                    max_unsent: 256 * 1024,
                    ..base.clone()
                },
                223,
            ),
            // max(3,579,140 + 4, 2 × 64), above the configured 512
            (
                MmsgOptions {
                    max_unsent: u32::MAX,
                    ..base.clone()
                },
                512,
            ),
            // max(110 + 100, 2 × 64)
            (
                MmsgOptions {
                    urgent_slots: 100,
                    ..base.clone()
                },
                210,
            ),
            // The configured 100 are fewer than max(110 + 4, 2 × 64).
            (
                MmsgOptions {
                    tx_slots: 100,
                    ..base.clone()
                },
                100,
            ),
            // max(2 + 4, 2 × 1), which leaves data 2 slots
            (
                MmsgOptions {
                    max_unsent: 1500,
                    tx_batch: 1,
                    ..base.clone()
                },
                6,
            ),
        ];
        for (asked, slots) in cases {
            let (_, options) = open_connected(None, remote, &asked).unwrap();
            assert_eq!(
                options,
                MmsgOptions {
                    tx_slots: slots,
                    ..asked.clone()
                },
                "{asked:?}"
            );
            assert!(options.validate().is_ok(), "{options:?}");
        }

        // Options that the backend refuses are still refused, also at the largest field values.
        let rt = runtime();
        let _guard = rt.enter();
        let refused = [
            MmsgOptions {
                tx_batch: u16::MAX,
                ..base.clone()
            },
            MmsgOptions {
                urgent_slots: u16::MAX,
                max_unsent: u32::MAX,
                ..base.clone()
            },
        ];
        for asked in refused {
            assert_eq!(
                MmsgBackend::connect(remote, &asked).err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput),
                "{asked:?}"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn without_gso_a_run_leaves_as_one_message_per_datagram_in_one_call() {
        let rt = runtime();
        let _guard = rt.enter();
        let options = MmsgOptions {
            gso: false,
            ..MmsgOptions::default()
        };
        let mut backend =
            MmsgBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap();
        assert_eq!(
            backend.caps().max_segments,
            1,
            "the backend reports what a socket without GSO does"
        );
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut sink = backend.sink(ConnKey {
            index: 1,
            generation: 1,
        });
        for id in 0..3 {
            let (_, slot) = sink.next_segment(100, TxClass::Data).expect("a slot");
            slot[..100].fill(id);
            sink.end_segment(100);
        }
        sink.end_run(TxMeta {
            path: PathId(0),
            dst: peer.local_addr().unwrap(),
            src_ip: None,
            tos: 0,
            segment_size: 100,
            segments: 3,
            release: Release::Asap,
            class: TxClass::Data,
            tx: TxSeqRange { start: 0, end: 3 },
            sealed: true,
        });
        drop(sink);
        assert_eq!(backend.flush(Instant::now()).datagrams, 3);
        let counters = backend.take_counters();
        assert_eq!(
            (counters.calls, counters.messages),
            (1, 3),
            "one sendmmsg call carries the run's datagrams as three messages"
        );
        peer.set_read_timeout(Some(HANG_GUARD)).unwrap();
        for id in 0..3 {
            let mut buf = [0; 200];
            let len = peer.recv(&mut buf).unwrap();
            assert_eq!(&buf[..len], &[id; 100], "datagram {id} arrives on its own");
        }
    }

    #[test]
    fn a_client_source_that_cannot_send_to_the_remote_is_refused() {
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        let mapped = |ip: Ipv4Addr| IpAddr::V6(ip.to_ipv6_mapped());
        // Each local address with a remote it cannot be the source for, and why not. The mapped
        // cases count as their IPv4 addresses, so a mapped loopback does not reach an IPv6
        // remote and a mapped unspecified, multicast or broadcast address keeps its class.
        let cases = [
            (
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                v4,
                "the addresses are in different families",
            ),
            (
                IpAddr::from([127, 0, 0, 2]),
                v6,
                "the addresses are in different families",
            ),
            (
                mapped(Ipv4Addr::new(127, 0, 0, 2)),
                v6,
                "the addresses are in different families",
            ),
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), v4, "it is unspecified"),
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), v6, "it is unspecified"),
            (mapped(Ipv4Addr::UNSPECIFIED), v4, "it is unspecified"),
            (
                IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1)),
                v4,
                "it is multicast",
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
                v6,
                "it is multicast",
            ),
            (mapped(Ipv4Addr::new(239, 1, 1, 1)), v4, "it is multicast"),
            (
                IpAddr::V4(Ipv4Addr::BROADCAST),
                v4,
                "it is the broadcast address",
            ),
            (
                mapped(Ipv4Addr::BROADCAST),
                v4,
                "it is the broadcast address",
            ),
        ];
        for (local, remote, reason) in cases {
            let error = open_connected(Some(local), remote, &MmsgOptions::default())
                .err()
                .unwrap_or_else(|| panic!("{local} to {remote} opens"));
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "{local} to {remote}"
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "local address {} cannot be the source of a connection to {remote}: {reason}",
                    local.to_canonical()
                ),
                "{local} to {remote}"
            );
        }
        // A mapped remote is canonical by the time the source is checked, so a native IPv6 source
        // gets the same refusal, naming the IPv4 remote, rather than a kernel error from a
        // v6-only socket.
        let mapped_remote = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 443));
        let error = open_connected(
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            mapped_remote,
            &MmsgOptions::default(),
        )
        .err()
        .unwrap_or_else(|| panic!("::1 to {mapped_remote} opens"));
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "local address ::1 cannot be the source of a connection to 127.0.0.1:443: the \
             addresses are in different families"
        );
    }

    #[test]
    fn canonicalizing_a_remote_changes_only_a_mapped_address() {
        use std::net::SocketAddrV6;

        let mapped = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped(), 443));
        assert_eq!(
            canonical_remote(mapped),
            SocketAddr::from(([127, 0, 0, 1], 443))
        );
        // A link-local remote keeps the scope that a rebuild from its IP and port would drop.
        let native = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            443,
            0,
            7,
        ));
        assert_eq!(canonical_remote(native), native);
        let v4 = SocketAddr::from(([192, 0, 2, 1], 443));
        assert_eq!(canonical_remote(v4), v4);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_connected_socket_binds_the_source_it_is_given_on_an_ephemeral_port() {
        let server4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let remote4 = server4.local_addr().unwrap();
        let server6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let remote6 = server6.local_addr().unwrap();
        let defaults = MmsgOptions::default();
        assert!(defaults.socket.reuse_port && defaults.socket.dual_stack);
        let addr = |socket: &Socket| socket.local_addr().unwrap().as_socket().unwrap();

        // Routing to 127.0.0.1 picks 127.0.0.1, so 127.0.0.2 shows the bind. A mapped source
        // binds an IPv4 socket, and a second connection from the same source gets its own port.
        let source = IpAddr::from([127, 0, 0, 2]);
        let asked = MmsgOptions {
            txtime: true,
            recv_errors: true,
            ..defaults.clone()
        };
        let (bound, options) = open_connected(Some(source), remote4, &asked).unwrap();
        assert_eq!(addr(&bound).ip(), source);
        assert_ne!(addr(&bound).port(), 0, "an ephemeral port");
        assert!(!bound.reuse_port().unwrap(), "a port of its own");
        assert_eq!(
            (options.tx_slots, options.txtime, options.recv_errors),
            (128, false, false),
            "a client socket keeps the settings of one connection"
        );
        let mapped = IpAddr::V6(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped());
        let (second, _) = open_connected(Some(mapped), remote4, &defaults).unwrap();
        assert_eq!(addr(&second).ip(), source, "the mapped source, in IPv4");
        assert!(addr(&second).is_ipv4());
        assert_ne!(addr(&second).port(), addr(&bound).port());

        // A bound IPv6 source carries IPv6 only, even with `dual_stack` set in the options.
        // Without a source, the socket keeps the options as they were and routing picks its
        // address.
        let (bound6, _) =
            open_connected(Some(Ipv6Addr::LOCALHOST.into()), remote6, &defaults).unwrap();
        assert_eq!(addr(&bound6).ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_ne!(addr(&bound6).port(), 0);
        assert!(
            bound6.only_v6().unwrap(),
            "a bound source does not carry IPv4"
        );
        assert!(!bound6.reuse_port().unwrap());
        let (plain6, _) = open_connected(None, remote6, &defaults).unwrap();
        assert_eq!(addr(&plain6).ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(!plain6.only_v6().unwrap(), "dual-stack stays on");
        let (plain4, _) = open_connected(None, remote4, &defaults).unwrap();
        assert_eq!(addr(&plain4).ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(addr(&plain4).port(), 0);
        assert!(!plain4.reuse_port().unwrap());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_mapped_remote_gives_an_ipv4_socket_with_or_without_a_source() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let remote = server.local_addr().unwrap();
        let mapped_remote = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), remote.port()));
        let addr = |socket: &Socket| socket.local_addr().unwrap().as_socket().unwrap();
        let peer = |socket: &Socket| socket.peer_addr().unwrap().as_socket().unwrap();
        let source = IpAddr::from([127, 0, 0, 2]);

        // With a native source, with a mapped source, and without one, the remote is canonical
        // before the socket opens, so every socket is an IPv4 socket connected to the IPv4 remote.
        let (bound, _) =
            open_connected(Some(source), mapped_remote, &MmsgOptions::default()).unwrap();
        assert_eq!((addr(&bound).ip(), peer(&bound)), (source, remote));
        assert_ne!(addr(&bound).port(), 0, "an ephemeral port");
        let mapped_source = IpAddr::V6(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped());
        let (mapped, _) =
            open_connected(Some(mapped_source), mapped_remote, &MmsgOptions::default()).unwrap();
        assert_eq!((addr(&mapped).ip(), peer(&mapped)), (source, remote));
        let (plain, _) = open_connected(None, mapped_remote, &MmsgOptions::default()).unwrap();
        assert_eq!(
            (addr(&plain).ip(), peer(&plain)),
            (IpAddr::V4(Ipv4Addr::LOCALHOST), remote),
            "without a source the family changes too, and routing picks the address"
        );
    }

    /// Returns whether the namespace permits nonlocal binds for the family `sysctl` names. A
    /// sysctl that cannot be read counts as off, so the exact assertion still runs.
    fn nonlocal_binds_allowed(sysctl: &str) -> bool {
        std::fs::read_to_string(sysctl)
            .ok()
            .and_then(|value| value.trim().parse::<i32>().ok())
            .is_some_and(|value| value != 0)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_client_source_the_host_does_not_have_fails_at_the_bind() {
        // Each family is guarded on its own: a namespace that permits nonlocal binds for one
        // family skips only that case, and a case that runs still expects the exact error, since
        // accepting success would also accept a socket that had not bound the address.
        for (local, remote, sysctl) in [
            (
                IpAddr::from([192, 0, 2, 1]),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
                "/proc/sys/net/ipv4/ip_nonlocal_bind",
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 443)),
                "/proc/sys/net/ipv6/ip_nonlocal_bind",
            ),
        ] {
            if nonlocal_binds_allowed(sysctl) {
                continue;
            }
            let error = open_connected(Some(local), remote, &MmsgOptions::default())
                .err()
                .unwrap_or_else(|| panic!("{local} to {remote} opens"));
            assert_eq!(
                error.kind(),
                io::ErrorKind::AddrNotAvailable,
                "{local} to {remote}: {error}"
            );
        }
        // A link-local source passes the checks, since it is unicast and in the remote's family,
        // and the kernel then refuses the bind: `IpAddr` does not carry the scope the address
        // needs. The kernel's EINVAL reads as `InvalidInput`, the kind the checks use as well, so
        // the raw OS error is what shows the refusal came from the bind rather than the checks.
        // The case runs without a sysctl guard, because the bind refuses an unscoped link-local
        // address even where nonlocal binds are permitted.
        let link_local = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let error = open_connected(
            Some(link_local),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 443)),
            &MmsgOptions::default(),
        )
        .err()
        .unwrap_or_else(|| panic!("{link_local} opens"));
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL), "{error}");
    }
}
