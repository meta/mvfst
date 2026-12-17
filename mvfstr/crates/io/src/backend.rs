/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The backend traits and transmit capabilities.

use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;

use mvfstr_proto::ClockEpoch;
use mvfstr_proto::ConnKey;
use mvfstr_proto::RxMeta;
use mvfstr_proto::SegmentSink;
use mvfstr_proto::TxReport;

/// What a socket can do, probed once at bind and fixed afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxCaps {
    /// The most segments one GSO send may carry; 1 without UDP GSO.
    pub max_segments: u16,
    /// The largest datagram the backend sends.
    pub max_datagram: u16,
    /// Whether the socket coalesces received datagrams (UDP GRO).
    pub gro: bool,
    /// Whether the socket reports the received ECN codepoint and can set it on sends.
    pub ecn: bool,
    /// Whether the socket reports the local destination address and can choose the source
    /// address per send (IP_PKTINFO, IPV6_RECVPKTINFO).
    pub pktinfo: bool,
    /// Whether, and how far ahead, the backend holds a datagram until its release.
    pub release: ReleaseSupport,
    /// The socket's send buffer (SO_SNDBUF) in bytes, as the kernel reports it, its bookkeeping
    /// included: every byte handed to the kernel and not yet sent is charged to it.
    pub send_buffer: usize,
}

/// How a backend honours [`Release::At`](mvfstr_proto::Release::At).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseSupport {
    /// Every datagram leaves when flushed, so connections do not build ahead: their build
    /// horizon is 0.
    None,
    /// The kernel holds each datagram until its release (SO_TXTIME), written in the clock of
    /// `epoch`, for releases up to `horizon` ahead.
    Kernel {
        /// The furthest ahead of now a release may be.
        horizon: Duration,
        /// The instant and the kernel clock's reading at it, sampled at bind.
        epoch: ClockEpoch,
    },
}

impl ReleaseSupport {
    /// Returns the furthest ahead of now a release may be; zero without release support.
    pub fn horizon(&self) -> Duration {
        match self {
            Self::None => Duration::ZERO,
            Self::Kernel { horizon, .. } => *horizon,
        }
    }

    /// Returns the clock that releases are written in; `None` without release support.
    pub fn epoch(&self) -> Option<ClockEpoch> {
        match self {
            Self::None => None,
            Self::Kernel { epoch, .. } => Some(*epoch),
        }
    }
}

/// The result of [`TxBackend::flush`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushOutcome {
    /// Datagrams handed to the kernel.
    pub datagrams: u32,
    /// Whether accepted runs are still queued behind an EAGAIN; the driver waits for
    /// [`TxBackend::poll_writable`].
    pub blocked: bool,
}

/// Counters of a backend's transmit half, from [`TxBackend::take_counters`]. Each event costs one
/// add. The only clock read is the one after a call that hands the kernel a message with a
/// release.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxCounters {
    /// `sendmmsg` calls, those that failed included.
    pub calls: u64,
    /// Messages the kernel accepted: GSO sends and single datagrams.
    pub messages: u64,
    /// Calls whose accepted messages came from more than one connection.
    pub multi_connection_calls: u64,
    /// GSO sends the kernel refused with EIO or EINVAL, whose datagrams went again as single
    /// messages.
    pub gso_retries: u64,
    /// Sockets that stopped using GSO after refused GSO sends whose datagrams the kernel then took
    /// alone: at most one per socket.
    pub gso_disabled: u64,
    /// Accepted messages with a [`Release::At`](mvfstr_proto::Release::At), by how late they
    /// reached the kernel: the clock reading taken once after their call, less their release.
    /// Buckets, in µs, each upper edge inclusive: 0 or less (early), 10, 25, 50, 100, 250, 1,000,
    /// and over 1,000.
    pub release_lateness: [u64; 8],
    /// Calls by the messages the kernel accepted: 1, 2-3, 4-7, 8-15, 16-31, 32-63, 64-127, and
    /// 128 or more. Only calls that accepted a message are counted.
    pub messages_per_call: [u64; 8],
    /// Calls whose first message the kernel refused with ENOBUFS, which on a socket with
    /// IP_RECVERR is how a qdisc drop shows, and otherwise a failed allocation; that message's
    /// datagrams are reported dropped.
    pub tx_enobufs: u64,
    /// Calls that returned fewer messages than they were given, because a later message failed and
    /// `sendmmsg` lost its error; the backend sends again from the failed message.
    pub tx_partial: u64,
    /// Failed `sendmmsg` calls, indexed by [`SendError`]. Each failed call counts once, by its
    /// errno, a refused GSO send and an interrupted call included.
    pub send_errors: [u64; SendError::ALL.len()],
    /// Sampled messages with a kernel release that left more than 100 µs before it, as they do
    /// where an fq qdisc does not hold them (`quic_mvfstr_txtime_early`).
    pub txtime_early: u64,
    /// Sampled messages with a kernel release that left more than 1 ms after it
    /// (`quic_mvfstr_txtime_held`).
    pub txtime_held: u64,
    /// Sockets that stopped sampling TX timestamps for good, because the message sampled alone
    /// after a refused sampled send stopped waiting without its report: at most one per socket.
    pub txtime_sampling_stopped: u64,
}

/// The bucket of a failed `sendmmsg` call's errno in [`TxCounters::send_errors`], in the order of
/// mvfst's `SocketErrorType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// EAGAIN: the send buffer is full.
    Again,
    /// EINVAL.
    Inval,
    /// EMSGSIZE.
    MsgSize,
    /// ENOBUFS.
    NoBufs,
    /// ENOMEM.
    NoMem,
    /// Any other errno, EINTR included.
    Other,
}

impl SendError {
    /// Every bucket, in index order.
    pub const ALL: [SendError; 6] = [
        Self::Again,
        Self::Inval,
        Self::MsgSize,
        Self::NoBufs,
        Self::NoMem,
        Self::Other,
    ];
}

/// A bounded, uniform sample of the values offered to it since it was last cleared (Vitter's
/// Algorithm R), for quantiles of values too frequent to keep.
#[derive(Clone, Debug)]
pub struct Reservoir {
    samples: Vec<i64>,
    capacity: usize,
    /// Values offered since the last clear.
    seen: u64,
    /// The xorshift64 state that picks the sample a value replaces; any value but 0.
    random: u64,
}

impl Default for Reservoir {
    /// A reservoir that does not keep samples.
    fn default() -> Self {
        Self::new(0)
    }
}

impl Reservoir {
    /// Creates a reservoir that keeps at most `capacity` samples, allocated here.
    pub fn new(capacity: usize) -> Self {
        Self {
            samples: Vec::with_capacity(capacity),
            capacity,
            seen: 0,
            random: 0x9e37_79b9_7f4a_7c15,
        }
    }

    /// Offers one value. Once the reservoir is full, the n-th value offered replaces a random
    /// sample with probability `capacity / n`, so every value is kept with the same probability.
    pub fn offer(&mut self, sample: i64) {
        self.seen += 1;
        if self.samples.len() < self.capacity {
            self.samples.push(sample);
            return;
        }
        if self.capacity == 0 {
            return;
        }
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        let slot = self.random % self.seen;
        if let Some(kept) = usize::try_from(slot)
            .ok()
            .and_then(|slot| self.samples.get_mut(slot))
        {
            *kept = sample;
        }
    }

    /// Returns the samples kept, in no particular order.
    pub fn samples(&self) -> &[i64] {
        &self.samples
    }

    /// Returns how many values were offered since the reservoir was last cleared.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Drops every sample and starts counting again, keeping the allocation.
    pub fn clear(&mut self) {
        self.samples.clear();
        self.seen = 0;
    }
}

/// The transmit half of a backend.
///
/// A backend flushes on its own when its slot pool or system-call vector fills, so a refused
/// segment means only an EAGAIN backlog or a connection at its limit of built but unsent bytes,
/// or an exhausted urgent quota or pool. A connection refused at its limit may try again once a
/// flush has sent its runs.
pub trait TxBackend {
    /// The backend's view for one connection.
    type Sink<'a>: SegmentSink
    where
        Self: 'a;

    /// Returns the socket's capabilities.
    fn caps(&self) -> &TxCaps;

    /// Lends slots to the connection stored under `conn`.
    fn sink(&mut self, conn: ConnKey) -> Self::Sink<'_>;

    /// Sends every queued run it can.
    fn flush(&mut self, now: Instant) -> FlushOutcome;

    /// Returns the datagrams queued and not yet handed to the kernel, each segment of a GSO send
    /// counted and those held behind an EAGAIN included, saturating at `u32::MAX`.
    fn queued_datagrams(&self) -> u32;

    /// Returns `Ready` once the socket is writable again after an EAGAIN backlog.
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<()>;

    /// Hands every pending report to `f`, with the connection that built the datagrams.
    fn drain_reports(&mut self, f: impl FnMut(ConnKey, TxReport));

    /// Returns the counters since the last call and starts them again from zero. A backend
    /// that does not count returns zeros.
    fn take_counters(&mut self) -> TxCounters {
        TxCounters::default()
    }
}

/// The receive half of a backend.
pub trait RxBackend {
    /// Receives a batch. `Ready(Ok(n))` makes `n` buffers available through
    /// [`buffers`](Self::buffers) until the next call; `Pending` registers `cx` for readability.
    /// A batch that fills fewer buffers than the backend has ends at the socket's last datagram or
    /// at an ICMP error, and the backend may then stop reading: the next call is `Pending` without
    /// a system call, until the socket is readable again.
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>>;

    /// Makes one receive call now, whatever readiness the backend has cached, and leaves that
    /// cache as it is. Call it only after [`poll_recv`](Self::poll_recv) returned `Pending` in the
    /// same task poll, which registered `cx`. `Ready(Ok(n))` makes `n` buffers available, possibly
    /// 0 when every datagram was discarded; `Pending` means that the socket was empty or the
    /// task's budget is spent, and the registration stands. It never wakes a task. Backends
    /// without a readiness cache keep this default, which is always `Pending`.
    fn poll_recv_now(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let _ = cx;
        Poll::Pending
    }

    /// Returns whether the last receive call filled every buffer. The default is `false`.
    fn last_full(&self) -> bool {
        false
    }

    /// Returns the buffers of the last batch with their metadata. A buffer holds one datagram or a
    /// GRO run of datagrams of `meta.stride` bytes, the last possibly shorter.
    fn buffers(&mut self) -> impl Iterator<Item = (&RxMeta, &mut [u8])>;

    /// Asks the backend's readiness source to stop waking it for reads, for a caller that stops
    /// reading the socket for good. The backend may give back the storage of its last batch, whose
    /// buffers then yield nothing, so a caller pauses once it has handled that batch. The default
    /// returns `Unsupported`.
    fn pause_reads(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// A backend on one UDP socket, as the driver opens it: on the server socket, and by default on a
/// connected socket per client connection. The driver is built for one backend type and
/// monomorphized for it.
pub trait Backend: TxBackend + RxBackend + Sized + 'static {
    /// Socket settings for every backend the driver opens, such as buffer sizes.
    type Options: Default;

    /// Opens a backend on a socket bound to `addr` with SO_REUSEPORT, so each worker binds its
    /// own. Runs on the worker's thread.
    fn bind(addr: SocketAddr, options: &Self::Options) -> io::Result<Self>;

    /// Opens a backend on a socket connected to `remote`, for one client connection. Runs on the
    /// worker's thread.
    fn connect(remote: SocketAddr, options: &Self::Options) -> io::Result<Self>;

    /// Opens a backend on a socket connected to `remote`, for one client connection, as
    /// [`connect`](Self::connect) does. With `local`, the socket is bound to that address on an
    /// ephemeral port before it connects. An IPv4-mapped IPv6 address counts as its IPv4 address:
    /// the Linux backends canonicalize both addresses here and `remote` in `connect`, while the
    /// defaulted method does not transform `remote` for another backend used directly.
    ///
    /// A backend that binds a source refuses a `local` that is unspecified or multicast or is the
    /// broadcast address, and one that is not in the canonical remote's family, with
    /// `InvalidInput` before it opens a socket. The kernel ordinarily refuses an address the host
    /// does not have with `AddrNotAvailable` at the bind, but a namespace can permit nonlocal
    /// binds, so success does not prove that the host owns the address. A link-local IPv6 `local`
    /// fails at the bind, since it does not carry a scope. Runs on the worker's thread.
    ///
    /// The default calls [`connect`](Self::connect) for `None` and returns `Unsupported` for
    /// `Some`, so a backend that does not bind a source address does not send from another one.
    fn connect_from(
        local: Option<IpAddr>,
        remote: SocketAddr,
        options: &Self::Options,
    ) -> io::Result<Self> {
        match local {
            None => Self::connect(remote, options),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this backend does not bind a client source address",
            )),
        }
    }

    /// Returns the local address the socket is bound to.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Lends the backend's sample reservoirs and its count of cut-short datagrams, which keep
    /// filling until the caller clears them. A backend that does not sample returns `None`.
    fn stats(&mut self) -> Option<IoSamples<'_>> {
        None
    }
}

/// The sample reservoirs of a backend, from [`Backend::stats`].
pub struct IoSamples<'a> {
    /// How long sampled datagrams waited in the socket, in µs, from their software receive
    /// stamps (`quic_rx_delay_us`): one buffer in 16 with
    /// [`SocketOptions::rx_timestamps`](crate::SocketOptions::rx_timestamps), and empty without.
    pub rx_delay_us: &'a mut Reservoir,
    /// How late sampled messages with a kernel release left the host, in µs, negative for early
    /// (`quic_mvfstr_txtime_lateness_us`); empty unless the socket samples TX timestamps.
    pub txtime_lateness_us: &'a mut Reservoir,
    /// Datagrams the kernel cut short to fit their receive buffers, which the backend dropped,
    /// since the count was last cleared (`packet_drop_reason_INVALID_PACKET_SIZE`).
    pub truncated: &'a mut u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reservoir_keeps_a_uniform_sample_of_at_most_its_capacity_and_counts_every_offer() {
        let mut reservoir = Reservoir::new(100);
        for value in 0..10_000 {
            reservoir.offer(value);
        }
        assert_eq!(reservoir.samples().len(), 100);
        assert_eq!(reservoir.seen(), 10_000);
        let mut kept = reservoir.samples().to_vec();
        kept.sort_unstable();
        kept.dedup();
        assert_eq!(
            kept.len(),
            100,
            "each value offered once is kept at most once"
        );
        assert!(kept.iter().all(|value| (0..10_000).contains(value)));
        let early = kept.iter().filter(|&&value| value < 5_000).count();
        assert!(
            (30..=70).contains(&early),
            "{early} of 100 from the first half of the values"
        );

        reservoir.clear();
        assert_eq!((reservoir.samples(), reservoir.seen()), (&[][..], 0));
        for value in 0..3 {
            reservoir.offer(value);
        }
        assert_eq!(
            reservoir.samples(),
            [0, 1, 2],
            "fewer offers than its capacity"
        );

        let mut none = Reservoir::new(0);
        none.offer(1);
        assert_eq!((none.samples(), none.seen()), (&[][..], 1));
    }
}
