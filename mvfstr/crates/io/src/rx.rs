/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The receive half of [`MmsgBackend`](crate::MmsgBackend) and
//! [`HostBackend`](crate::HostBackend): `recvmmsg` into buffers the backend owns, with UDP_GRO,
//! and the metadata of each buffer.

use std::io;
use std::mem;
use std::mem::size_of;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::time::Instant;

use libc::c_int;
use libc::c_long;
use mvfstr_proto::Ecn;
use mvfstr_proto::RxMeta;
use mvfstr_proto::RxTime;

use crate::Footprint;
use crate::IoPools;
use crate::Reservoir;
use crate::cmsg;
use crate::cmsg::CmsgSpace;
use crate::cmsg::Decoder;
use crate::pool::bytes_of;
use crate::sys;
use crate::tx::Tx;

/// The receive delays a receive half keeps between reads of its reservoir.
const RX_DELAY_SAMPLES: usize = 1024;

/// One valid buffer in this many gives a receive-delay sample. A GRO run counts once, as it carries
/// one stamp.
const RX_DELAY_EVERY: usize = 16;

/// Nanoseconds in a second.
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// One receive buffer's state after a batch.
#[derive(Clone, Copy)]
struct Entry {
    meta: RxMeta,
    len: usize,
    valid: bool,
    /// With receive stamps, the kernel's stamp in nanoseconds of CLOCK_REALTIME; 0 without one.
    stamp: u64,
}

/// Receive buffers, with one `recvmmsg` header per buffer, built once by `new`. Every pointer in
/// the headers and iovecs comes from the base pointer (`as_mut_ptr`) of a Vec that is never
/// resized, not from a reference, so moving the storage or borrowing the Vecs later leaves it
/// valid. A `Box` would not do for `buf`: each move retags it as unique and invalidates older
/// pointers. A storage is replaced whole, never resized, so it may pass from one receive half to
/// another.
pub(crate) struct RxStorage {
    buf: Vec<u8>,
    size: usize,
    entries: Vec<Entry>,
    /// How many headers the last call filled.
    received: usize,
    names: Vec<libc::sockaddr_storage>,
    control: Vec<CmsgSpace>,
    iovs: Vec<libc::iovec>,
    hdrs: Vec<libc::mmsghdr>,
    /// Whether the receive half it last served reads TTLs and receive stamps; `None` before any.
    reads: Option<(bool, bool)>,
}

impl RxStorage {
    /// Creates `batch` receive buffers of `size` bytes each, with their headers, at `created`.
    pub(crate) fn new(batch: usize, size: usize, created: Instant) -> Self {
        let placeholder = Entry {
            meta: RxMeta {
                src: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                dst_ip: None,
                ecn: Ecn::NotEct,
                ttl: None,
                stride: 0,
                rx_time: RxTime::at(created),
            },
            len: 0,
            valid: false,
            stamp: 0,
        };
        let mut buf = vec![0; batch * size];
        let mut names = vec![sys::empty_sockaddr(); batch];
        let mut control = vec![CmsgSpace::default(); batch];
        let buf_base = buf.as_mut_ptr();
        let mut iovs: Vec<libc::iovec> = (0..batch)
            .map(|i| libc::iovec {
                // SAFETY: `i < batch`, so the offset is inside `buf`, which holds `batch * size`
                // bytes.
                iov_base: unsafe { buf_base.add(i * size) }.cast(),
                iov_len: size,
            })
            .collect();
        let (names_base, control_base, iovs_base) =
            (names.as_mut_ptr(), control.as_mut_ptr(), iovs.as_mut_ptr());
        let hdrs = (0..batch)
            .map(|i| {
                let mut hdr = sys::empty_mmsghdr();
                // SAFETY: `i < batch`, the length of `names`, `control` and `iovs`, so each offset
                // is inside its Vec, and `&raw mut` takes the control bytes without a reference.
                unsafe {
                    hdr.msg_hdr.msg_name = names_base.add(i).cast();
                    hdr.msg_hdr.msg_iov = iovs_base.add(i);
                    hdr.msg_hdr.msg_control = (&raw mut (*control_base.add(i)).0).cast();
                }
                hdr.msg_hdr.msg_iovlen = 1;
                whole_lengths(&mut hdr.msg_hdr);
                hdr
            })
            .collect();
        Self {
            buf,
            size,
            entries: vec![placeholder; batch],
            received: 0,
            names,
            control,
            iovs,
            hdrs,
            reads: None,
        }
    }

    /// Creates a storage of no buffers of `size` bytes, which holds no heap memory.
    fn empty(size: usize) -> Self {
        Self {
            buf: Vec::new(),
            size,
            entries: Vec::new(),
            received: 0,
            names: Vec::new(),
            control: Vec::new(),
            iovs: Vec::new(),
            hdrs: Vec::new(),
            reads: None,
        }
    }

    /// Readies the storage for a receive half that reads TTLs when `read_ttl` and receive stamps
    /// when `stamps`. A buffer may still carry the TTL or receive delay of a receive half that read
    /// them, which one that does not never writes over, so they are cleared, the delay to a time
    /// at `at`.
    fn serve(&mut self, read_ttl: bool, stamps: bool, at: Instant) {
        let reads = Some((read_ttl, stamps));
        if self.reads.is_some() && self.reads != reads {
            for entry in &mut self.entries {
                entry.meta.ttl = None;
                entry.meta.rx_time = RxTime::at(at);
            }
        }
        self.reads = reads;
    }

    /// Returns whether the storage holds no buffer.
    fn is_empty(&self) -> bool {
        self.hdrs.is_empty()
    }

    /// Returns the bytes the storage holds: its buffers, and the rest.
    pub(crate) fn footprint(&self) -> Footprint {
        let side = bytes_of::<Entry>(self.entries.capacity())
            + bytes_of::<libc::sockaddr_storage>(self.names.capacity())
            + bytes_of::<CmsgSpace>(self.control.capacity())
            + bytes_of::<libc::iovec>(self.iovs.capacity())
            + bytes_of::<libc::mmsghdr>(self.hdrs.capacity());
        Footprint {
            rx_buffers: self.buf.capacity(),
            rx_side: side,
            largest: [
                self.buf.capacity(),
                bytes_of::<Entry>(self.entries.capacity()),
                bytes_of::<libc::sockaddr_storage>(self.names.capacity()),
                bytes_of::<CmsgSpace>(self.control.capacity()),
                bytes_of::<libc::iovec>(self.iovs.capacity()),
                bytes_of::<libc::mmsghdr>(self.hdrs.capacity()),
            ]
            .into_iter()
            .max()
            .unwrap_or(0),
            ..Footprint::default()
        }
    }

    /// Gives the headers the last call filled their whole name and control space again. The
    /// headers after them were not shortened.
    fn rearm(&mut self) {
        for hdr in &mut self.hdrs[..self.received] {
            whole_lengths(&mut hdr.msg_hdr);
        }
        self.received = 0;
    }
}

/// What the storage of a receive half with pools is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// An empty storage: the receive half released what it received into.
    Nothing,
    /// The pools' receive batch.
    Batch,
    /// Its own storage.
    Own,
}

/// Where the storage of a receive half with pools comes from.
struct Pooled {
    pools: IoPools,
    /// Storage of its own, made the first time it found the pools' batch held. Empty until then,
    /// and while it is the receive half's storage.
    own: RxStorage,
    holds: Holds,
}

/// The receive half of one socket: its receive storage, and the state that belongs to the socket
/// alone, such as its receive times, samples and counts.
pub(crate) struct Rx {
    /// The storage the last call received into.
    storage: RxStorage,
    /// With pools, where `storage` comes from. A receive half with pools receives into their batch
    /// when no other receive half holds it, and into storage of its own when another does, and
    /// holds either from its receive until its release.
    pooled: Option<Pooled>,
    /// Whether the last call filled every header of its storage.
    full: bool,
    read_ttl: bool,
    /// Whether the socket reports software receive timestamps.
    stamps: bool,
    /// The latest receive time given to a buffer of a socket with receive stamps, or when the
    /// receive half was made: no later buffer's is back-dated before it. A missing stamp, 0, then
    /// goes back further than any back-dating allows.
    latest: Instant,
    /// With receive stamps, how long sampled buffers waited in the socket, in µs.
    delays: Reservoir,
    /// Valid buffers until the next receive-delay sample, the last of them included.
    until_sample: usize,
    /// Datagrams the kernel cut short to fit their buffers, since the count was last cleared.
    truncated: u64,
    /// The `recvmmsg` calls made, for tests that count them.
    #[cfg(test)]
    pub(crate) calls: usize,
    /// The receive times built in the receive half, for tests that count them.
    #[cfg(test)]
    times_built: usize,
    /// The reads of a receive stamp from a buffer's control data, for tests that count them.
    #[cfg(test)]
    stamp_reads: usize,
    /// The passes over a call's buffers after its receive loop, for tests that count them.
    #[cfg(test)]
    passes: usize,
}

impl Rx {
    /// Creates `batch` receive buffers of `size` bytes each, for a socket that reports each
    /// datagram's TTL when `read_ttl` is set, and its software receive timestamp when `stamps` is.
    pub(crate) fn new(batch: usize, size: usize, read_ttl: bool, stamps: bool) -> Self {
        let created = Instant::now();
        Self::with(
            RxStorage::new(batch, size, created),
            None,
            read_ttl,
            stamps,
            created,
        )
    }

    /// Creates the receive half of a socket whose buffers come from `pools`, for a socket that
    /// reads TTLs and receive stamps as [`new`](Self::new) says. It holds no buffer until its first
    /// receive.
    pub(crate) fn pooled(pools: &IoPools, read_ttl: bool, stamps: bool) -> Self {
        let size = pools.options().rx_buffer as usize;
        let pooled = Pooled {
            pools: pools.clone(),
            own: RxStorage::empty(size),
            holds: Holds::Nothing,
        };
        Self::with(
            RxStorage::empty(size),
            Some(pooled),
            read_ttl,
            stamps,
            Instant::now(),
        )
    }

    fn with(
        storage: RxStorage,
        pooled: Option<Pooled>,
        read_ttl: bool,
        stamps: bool,
        created: Instant,
    ) -> Self {
        Self {
            storage,
            pooled,
            full: false,
            read_ttl,
            stamps,
            latest: created,
            delays: Reservoir::new(Self::delay_samples(stamps)),
            until_sample: RX_DELAY_EVERY,
            truncated: 0,
            #[cfg(test)]
            calls: 0,
            #[cfg(test)]
            times_built: 0,
            #[cfg(test)]
            stamp_reads: 0,
            #[cfg(test)]
            passes: 0,
        }
    }

    /// Gives a receive half with pools storage to receive into: their batch if no receive half
    /// holds it, and otherwise the one it holds, or its own, made the first time.
    pub(crate) fn acquire(&mut self) {
        let Some(pooled) = &mut self.pooled else {
            return;
        };
        if pooled.holds == Holds::Batch {
            return;
        }
        if let Some(mut batch) = pooled.pools.take_batch() {
            batch.serve(self.read_ttl, self.stamps, self.latest);
            let last = mem::replace(&mut self.storage, batch);
            if pooled.holds == Holds::Own {
                pooled.own = last;
            }
            pooled.holds = Holds::Batch;
        } else if pooled.holds == Holds::Nothing {
            if pooled.own.is_empty() {
                let options = pooled.pools.options();
                pooled.own = RxStorage::new(
                    usize::from(options.rx_own),
                    options.rx_buffer as usize,
                    Instant::now(),
                );
            }
            let size = pooled.own.size;
            self.storage = mem::replace(&mut pooled.own, RxStorage::empty(size));
            pooled.holds = Holds::Own;
        }
    }

    /// Releases the storage the last call received into, if the receive half has pools: their
    /// batch goes back to them. Its buffers yield nothing until the next receive.
    pub(crate) fn release(&mut self) {
        let Some(pooled) = &mut self.pooled else {
            return;
        };
        let size = self.storage.size;
        match mem::replace(&mut pooled.holds, Holds::Nothing) {
            Holds::Nothing => {}
            Holds::Batch => pooled
                .pools
                .give_back(mem::replace(&mut self.storage, RxStorage::empty(size))),
            Holds::Own => pooled.own = mem::replace(&mut self.storage, RxStorage::empty(size)),
        }
    }

    /// The receive delays the reservoir of a socket keeps, with receive stamps when `stamps`.
    fn delay_samples(stamps: bool) -> usize {
        if stamps { RX_DELAY_SAMPLES } else { 0 }
    }

    /// Returns the bytes the receive half holds of its own, not counting its pools' batch.
    pub(crate) fn footprint(&self) -> Footprint {
        let delays = bytes_of::<i64>(Self::delay_samples(self.stamps));
        let storage = match &self.pooled {
            None => self.storage.footprint(),
            Some(pooled) if pooled.holds == Holds::Batch => pooled.own.footprint(),
            Some(pooled) => self.storage.footprint() + pooled.own.footprint(),
        };
        Footprint {
            rx_side: storage.rx_side + delays,
            largest: storage.largest.max(delays),
            ..storage
        }
    }

    /// Receives one batch. Returns how many buffers hold datagrams, possibly 0.
    ///
    /// On a socket that queues errors, an ICMP error from `recvmmsg` or EAGAIN first drains the
    /// error queue, since a queued error keeps the socket reported readable until it is read. An
    /// ICMP error both sets the socket's pending error, which the next send or receive returns
    /// once, and queues it. A send that fails with the pending error drains the queue itself, so
    /// EAGAIN is how a queued error shows once its pending error was taken otherwise, such as by a
    /// later message of a `sendmmsg` call, which then loses the error. A batch of datagrams costs
    /// no read of the error queue. The drain is that of `tx`, the socket's transmit half, which
    /// holds whether the socket queues errors, counts each error and takes the TX timestamp
    /// reports that share the queue.
    pub(crate) fn recv(&mut self, fd: RawFd, tx: &mut Tx) -> io::Result<usize> {
        self.acquire();
        self.storage.rearm();
        self.full = false;
        let mut queue_drained = false;
        let n = loop {
            #[cfg(test)]
            {
                self.calls += 1;
            }
            // SAFETY: every header points at its own name buffer, control buffer and one iovec
            // over its own receive buffer, with their whole lengths. All of them are owned by
            // the storage, and the pointers are valid as its type's doc says. Nothing else
            // touches them until the call returns.
            match unsafe { sys::recvmmsg(fd, &mut self.storage.hdrs) } {
                Ok(n) => break n,
                Err(e) if icmp_error(&e) => {
                    tx.drain_queue(fd);
                    queue_drained = true;
                }
                Err(e) if absorbed(&e) => {}
                Err(e) => {
                    // A new ICMP error after the drain would have set the pending error, which
                    // `recvmmsg` returns before EAGAIN, so the queue holds no new ICMP error.
                    if e.kind() == io::ErrorKind::WouldBlock && !queue_drained {
                        tx.drain_queue(fd);
                    }
                    // Nothing was received, so storage from the pools goes back at once.
                    self.release();
                    return Err(e);
                }
            }
        };
        let now = Instant::now();
        // Chosen once per batch, so that a socket that does not read TTLs or receive stamps does
        // no work for them per datagram.
        Ok(match (self.read_ttl, self.stamps) {
            (false, false) => self.parse::<false, false>(n, now, 0),
            (true, false) => self.parse::<true, false>(n, now, 0),
            (false, true) => self.parse::<false, true>(n, now, sys::realtime_ns()),
            (true, true) => self.parse::<true, true>(n, now, sys::realtime_ns()),
        })
    }

    /// Reads the metadata of the `n` headers a call filled, which returned at `now`, when
    /// CLOCK_REALTIME read `realtime` nanoseconds. Returns how many buffers hold datagrams.
    fn parse<const TTL: bool, const STAMP: bool>(
        &mut self,
        n: usize,
        now: Instant,
        realtime: u64,
    ) -> usize {
        // How far back the next buffer's receive time may go, in nanoseconds: no earlier than the
        // valid buffer before it in the call, and the first one no earlier than the latest given,
        // as mvfst's `largestPacketReceiveTime_`.
        let mut max_delay = if STAMP {
            nanos_since(self.latest, now)
        } else {
            0
        };
        let mut valid = 0;
        for i in 0..n {
            let hdr = &self.storage.hdrs[i];
            let len = hdr.msg_len as usize;
            let entry = &mut self.storage.entries[i];
            entry.len = len;
            entry.valid = false;
            // An empty datagram does not hold a packet and would have a zero stride. A cut-short
            // datagram, or the tail of a GRO run, cannot be parsed, and cut-short control data may
            // have lost the GRO segment size, which would turn a run into one bad datagram. Drop
            // all three, and count the cut-short datagrams; cut-short control data comes from the
            // host's sizing, not from the peer.
            if len == 0 {
                continue;
            }
            let flags = hdr.msg_hdr.msg_flags;
            if flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                self.truncated += u64::from(flags & libc::MSG_TRUNC != 0);
                continue;
            }
            let Some(src) = sys::to_socket_addr(&self.storage.names[i], hdr.msg_hdr.msg_namelen)
            else {
                continue;
            };
            #[allow(clippy::unnecessary_cast, reason = "msg_controllen is u32 on musl")]
            let control_len = hdr.msg_hdr.msg_controllen as usize;
            let meta = &mut entry.meta;
            meta.src = src;
            #[cfg(test)]
            {
                self.stamp_reads += usize::from(STAMP);
            }
            let (gro, stamp) =
                Cmsgs::read::<TTL, STAMP>(&self.storage.control[i], control_len, meta);
            // The GRO segment size, clamped so that one short datagram is its own stride.
            meta.stride = gro.map_or(len, |gro| gro.min(len)) as u16;
            if STAMP {
                // A stamp in the future, or none, wraps past any limit, and then so does a time
                // earlier than the latest: the buffer takes the call's time, and so does every
                // later buffer.
                let delay = realtime.wrapping_sub(stamp);
                let delay = if delay <= max_delay { delay } else { 0 };
                max_delay = delay;
                entry.stamp = stamp;
                meta.rx_time = RxTime::before(now, delay);
            } else {
                // A receive half without stamps never gives a buffer a delay, so moving the clock
                // reading alone gives it the call's time.
                meta.rx_time.set_at(now);
                debug_assert_eq!(meta.rx_time, RxTime::at(now), "a delay without stamps");
            }
            entry.valid = true;
            valid += 1;
        }
        self.storage.received = n;
        self.full = n == self.storage.hdrs.len();
        if STAMP && valid > 0 {
            self.latest = self.build(RxTime::before(now, max_delay));
            if valid < self.until_sample {
                self.until_sample -= valid;
            } else {
                self.sample(realtime, valid);
            }
        }
        valid
    }

    /// Returns the time `time` gives. Every time the receive half builds is built here, so that
    /// tests can count them.
    fn build(&mut self, time: RxTime) -> Instant {
        #[cfg(test)]
        {
            self.times_built += 1;
        }
        time.instant()
    }

    /// Counts the `valid` buffers of the last call down to the receive-delay samples among them,
    /// at least one, and takes each.
    #[cold]
    #[inline(never)]
    fn sample(&mut self, realtime: u64, valid: usize) {
        if valid == self.storage.received {
            // Every buffer is valid, so the samples are the `until_sample`th and every
            // `RX_DELAY_EVERY`th after it.
            for i in (self.until_sample - 1..valid).step_by(RX_DELAY_EVERY) {
                self.offer_delay(i, realtime);
            }
            self.until_sample = RX_DELAY_EVERY - (valid - self.until_sample) % RX_DELAY_EVERY;
            return;
        }
        for i in 0..self.storage.received {
            if !self.storage.entries[i].valid {
                continue;
            }
            self.until_sample -= 1;
            if self.until_sample == 0 {
                self.until_sample = RX_DELAY_EVERY;
                self.offer_delay(i, realtime);
            }
        }
    }

    /// Takes buffer `i`'s receive delay: how long before `realtime` the kernel stamped it, in µs,
    /// from the stamp the receive loop read. A buffer without a stamp, or with one in the future,
    /// gives no sample, as in mvfst.
    fn offer_delay(&mut self, i: usize, realtime: u64) {
        let stamp = self.storage.entries[i].stamp;
        let delay = realtime.wrapping_sub(stamp) as i64;
        if stamp != 0 && delay >= 0 {
            self.delays.offer(delay / 1000);
        }
    }

    /// Returns whether the last call filled fewer headers than there are: the socket ran out of
    /// datagrams, or an ICMP error arrived during the call, which `recvmmsg` keeps for the next
    /// call. That error woke the socket's pollers after the readiness that led to the call, so on
    /// every host they still report the datagrams left behind.
    pub(crate) fn drained(&self) -> bool {
        !self.full
    }

    /// Returns the receive delays sampled since the reservoir was last cleared, and the count of
    /// datagrams cut short since it was last cleared.
    pub(crate) fn samples(&mut self) -> (&mut Reservoir, &mut u64) {
        (&mut self.delays, &mut self.truncated)
    }

    /// Returns the buffers of the last batch that hold datagrams.
    pub(crate) fn buffers(&mut self) -> impl Iterator<Item = (&RxMeta, &mut [u8])> {
        let storage = &mut self.storage;
        storage
            .buf
            .chunks_exact_mut(storage.size)
            .zip(storage.entries.iter())
            .take(storage.received)
            .filter(|(_, entry)| entry.valid)
            .map(|(buf, entry)| (&entry.meta, &mut buf[..entry.len]))
    }
}

impl Drop for Rx {
    /// Gives back the pools' batch, if the receive half holds it.
    fn drop(&mut self) {
        self.release();
    }
}

/// Returns the nanoseconds from `earlier` to `later`: 0 if `later` is earlier, and `u64::MAX` if
/// they are further apart than that.
fn nanos_since(earlier: Instant, later: Instant) -> u64 {
    let since = later.saturating_duration_since(earlier);
    since
        .as_secs()
        .saturating_mul(NANOS_PER_SEC)
        .saturating_add(u64::from(since.subsec_nanos()))
}

/// Gives a header the whole name and control space of its buffers. The kernel shortens both
/// lengths to what it wrote in every header it fills.
fn whole_lengths(hdr: &mut libc::msghdr) {
    hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
    hdr.msg_controllen = cmsg::SPACE as _;
}

/// Returns whether a receive error is one the backend retries past: EINTR, or an ICMP error the
/// call consumed (see [`icmp_error`]).
fn absorbed(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EINTR) || icmp_error(error)
}

/// Returns whether a send or receive error is an ICMP error the socket reports on the next call,
/// send or receive, which that call consumes. Without IP_RECVERR, only a connected socket reports
/// one, and only for the fatal unreachable codes, parameter problems (EPROTO), and frag-needed or
/// packet too big (EMSGSIZE) while path MTU discovery is on. With IP_RECVERR or IPV6_RECVERR, every
/// socket reports every ICMP error, which adds a failed source route (EOPNOTSUPP) and the soft
/// unreachable codes and time exceeded, whose errors are among those above. An unreachable peer is
/// left to the connection's own timers.
pub(crate) fn icmp_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::ECONNREFUSED
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::EHOSTDOWN
                | libc::ENOPROTOOPT
                | libc::EACCES
                | libc::ENONET
                | libc::EPROTO
                | libc::EMSGSIZE
                | libc::EOPNOTSUPP
        )
    )
}

/// The fields parsed from a received message's control data.
#[derive(Default)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq))]
struct Cmsgs {
    dst_ip: Option<IpAddr>,
    ecn: Ecn,
    ttl: Option<u8>,
    gro: Option<usize>,
    /// The kernel's software receive stamp in nanoseconds of CLOCK_REALTIME; 0 without one.
    stamp: u64,
}

impl Cmsgs {
    /// Parses the first `len` bytes of `control`, reading the TTL only when `TTL` is set and the
    /// receive stamp only when `STAMP` is.
    #[cfg(test)]
    fn parse<const TTL: bool, const STAMP: bool>(control: &CmsgSpace, len: usize) -> Self {
        let len = len.min(cmsg::SPACE);
        Self::known::<TTL, STAMP>(control, len)
            .unwrap_or_else(|| Self::walk::<TTL, STAMP>(&control.0[..len]))
    }

    /// [`known_parts`](Self::known_parts) with the stamp in the result.
    #[cfg(test)]
    fn known<const TTL: bool, const STAMP: bool>(control: &CmsgSpace, len: usize) -> Option<Self> {
        Self::known_parts::<TTL, STAMP>(control, len).map(|(cmsgs, stamp)| Self { stamp, ..cmsgs })
    }

    /// Reads the first `len` bytes of `control` into `meta`, and returns the GRO segment size and
    /// the receive stamp.
    fn read<const TTL: bool, const STAMP: bool>(
        control: &CmsgSpace,
        len: usize,
        meta: &mut RxMeta,
    ) -> (Option<usize>, u64) {
        let len = len.min(cmsg::SPACE);
        match Self::known_parts::<TTL, STAMP>(control, len) {
            Some((cmsgs, stamp)) => (cmsgs.write::<TTL>(meta), stamp),
            None => Self::walk_into::<TTL, STAMP>(&control.0[..len], meta),
        }
    }

    /// Writes the destination, the ECN codepoint and, when `TTL` is set, the TTL into `meta`, and
    /// returns the GRO segment size. Without TTLs, the field keeps the `None` every entry starts
    /// with.
    fn write<const TTL: bool>(self, meta: &mut RxMeta) -> Option<usize> {
        meta.dst_ip = self.dst_ip;
        meta.ecn = self.ecn;
        if TTL {
            meta.ttl = self.ttl;
        }
        self.gro
    }

    /// [`walk`](Self::walk) into `meta`, out of the receive loop.
    #[cold]
    #[inline(never)]
    fn walk_into<const TTL: bool, const STAMP: bool>(
        control: &[u8],
        meta: &mut RxMeta,
    ) -> (Option<usize>, u64) {
        let cmsgs = Self::walk::<TTL, STAMP>(control);
        let stamp = cmsgs.stamp;
        (cmsgs.write::<TTL>(meta), stamp)
    }

    /// Reads the control data that the backend's own sockets receive at known offsets, and its
    /// receive stamp, 0 without one. Returns `None` for any other control data.
    #[inline(always)]
    fn known_parts<const TTL: bool, const STAMP: bool>(
        control: &CmsgSpace,
        len: usize,
    ) -> Option<(Self, u64)> {
        if !cmsg::FIXED_HEADER {
            return None;
        }
        // The kernel puts the receive stamp first, when it took one.
        if STAMP && cmsg::headers_at(control, [(0, TIMESTAMPING)]) {
            let stamp = cmsg::timestamping_ns(&cmsg::bytes::<TIMESPEC>(control, DATA));
            return Some((
                Self::unstamped::<TTL, STAMPED, STAMPED_INT>(control, len)?,
                stamp,
            ));
        }
        Some((Self::unstamped::<TTL, 0, INT>(control, len)?, 0))
    }

    /// Reads the messages that follow a receive stamp, from `AT` on: UDP_GRO for a GRO run, which
    /// the kernel puts ahead of the address family's messages, then those. `AT_INT` is
    /// `AT + INT`.
    #[inline(always)]
    fn unstamped<const TTL: bool, const AT: usize, const AT_INT: usize>(
        control: &CmsgSpace,
        len: usize,
    ) -> Option<Self> {
        const { assert!(AT_INT == AT + INT) };
        if !cmsg::headers_at(control, [(AT, GRO)]) {
            return Self::family::<TTL, AT>(control, len);
        }
        let family = Self::family::<TTL, AT_INT>(control, len)?;
        let gro = i32::from_ne_bytes(cmsg::bytes(control, AT + DATA));
        Some(Self {
            gro: usize::try_from(gro).ok().filter(|&gro| gro > 0),
            ..family
        })
    }

    /// Reads an address family's messages, which start at `AT` and end the control data, in the
    /// kernel's order: IPV6_PKTINFO, IPV6_HOPLIMIT and IPV6_TCLASS for IPv6; IPV6_PKTINFO and
    /// IP_TOS for IPv4 on a dual-stack socket; IP_PKTINFO, IP_TTL and IP_TOS for IPv4. The TTL's
    /// message is there only when `TTL` is set.
    #[inline(always)]
    fn family<const TTL: bool, const AT: usize>(control: &CmsgSpace, len: usize) -> Option<Self> {
        // Each header is compared whole, length included, so that the next one starts where the
        // known set says.
        let int = |at| i32::from_ne_bytes(cmsg::bytes(control, AT + at + DATA));
        let ttl_space = if TTL { INT } else { 0 };
        if cmsg::headers_at(control, [(AT, PKTINFO6)]) {
            let dst_ip = Some(v6_destination(cmsg::bytes(control, AT + DATA)));
            let tclass = INFO6 + ttl_space;
            let v6 = if TTL {
                cmsg::headers_at(control, [(AT + INFO6, HOPLIMIT), (AT + tclass, TCLASS)])
            } else {
                cmsg::headers_at(control, [(AT + tclass, TCLASS)])
            };
            if v6 && len == AT + tclass + INT {
                return Some(Self {
                    dst_ip,
                    ecn: ecn(int(tclass) as u8),
                    ttl: if TTL { ttl(int(INFO6)) } else { None },
                    gro: None,
                    stamp: 0,
                });
            }
            if cmsg::headers_at(control, [(AT + INFO6, TOS)]) && len == AT + INFO6 + BYTE {
                return Some(Self {
                    dst_ip,
                    ecn: ecn(cmsg::bytes::<1>(control, AT + INFO6 + DATA)[0]),
                    ttl: None,
                    gro: None,
                    stamp: 0,
                });
            }
            return None;
        }
        let tos = INFO4 + ttl_space;
        let v4 = if TTL {
            cmsg::headers_at(
                control,
                [(AT, PKTINFO4), (AT + INFO4, TTL4), (AT + tos, TOS)],
            )
        } else {
            cmsg::headers_at(control, [(AT, PKTINFO4), (AT + tos, TOS)])
        };
        if v4 && len == AT + tos + BYTE {
            return Some(Self {
                dst_ip: Some(IpAddr::from(cmsg::bytes::<4>(control, AT + DATA + 8))),
                ecn: ecn(cmsg::bytes::<1>(control, AT + tos + DATA)[0]),
                ttl: if TTL { ttl(int(INFO4)) } else { None },
                gro: None,
                stamp: 0,
            });
        }
        None
    }

    /// Walks every control message in `control`, reading the TTL only when `TTL` is set and the
    /// receive stamp only when `STAMP` is.
    fn walk<const TTL: bool, const STAMP: bool>(control: &[u8]) -> Self {
        let mut out = Self::default();
        for (level, ty, data) in Decoder::new(control) {
            match (level, ty) {
                // struct in_pktinfo { int ipi_ifindex; in_addr ipi_spec_dst; in_addr ipi_addr; }:
                // ipi_addr is the header's destination address.
                (libc::IPPROTO_IP, libc::IP_PKTINFO) if data.len() >= 12 => {
                    let addr: [u8; 4] = data[8..12].try_into().unwrap_or_default();
                    out.dst_ip = Some(IpAddr::from(addr));
                }
                // struct in6_pktinfo { in6_addr ipi6_addr; unsigned ipi6_ifindex; }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) if data.len() >= 16 => {
                    out.dst_ip = Some(v6_destination(data[..16].try_into().unwrap_or_default()));
                }
                (libc::SOL_SOCKET, libc::SCM_TIMESTAMPING) if STAMP => {
                    out.stamp = cmsg::timestamping_ns(data);
                }
                (libc::SOL_UDP, libc::UDP_GRO) if data.len() >= 4 => {
                    let size = i32::from_ne_bytes(data[..4].try_into().unwrap_or_default());
                    out.gro = usize::try_from(size).ok().filter(|&size| size > 0);
                }
                // IP_TOS arrives as one byte, IPV6_TCLASS as an int.
                (libc::IPPROTO_IP, libc::IP_TOS) if !data.is_empty() => {
                    out.ecn = ecn(data[0]);
                }
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) if data.len() >= 4 => {
                    let tclass = i32::from_ne_bytes(data[..4].try_into().unwrap_or_default());
                    out.ecn = ecn(tclass as u8);
                }
                // IP_TTL and IPV6_HOPLIMIT both arrive as an int.
                (libc::IPPROTO_IP, libc::IP_TTL) | (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT)
                    if TTL && data.len() >= 4 =>
                {
                    out.ttl = ttl(i32::from_ne_bytes(data[..4].try_into().unwrap_or_default()));
                }
                _ => {}
            }
        }
        out
    }
}

// The headers of the control messages the backend's own sockets receive, and the space each
// message takes.
const TIMESTAMPING: u128 = cmsg::header(
    size_of::<[libc::timespec; 3]>(),
    libc::SOL_SOCKET,
    libc::SCM_TIMESTAMPING,
);
const GRO: u128 = cmsg::header(size_of::<c_int>(), libc::SOL_UDP, libc::UDP_GRO);
const PKTINFO6: u128 = cmsg::header(
    size_of::<libc::in6_pktinfo>(),
    libc::IPPROTO_IPV6,
    libc::IPV6_PKTINFO,
);
const HOPLIMIT: u128 = cmsg::header(size_of::<c_int>(), libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT);
const TCLASS: u128 = cmsg::header(size_of::<c_int>(), libc::IPPROTO_IPV6, libc::IPV6_TCLASS);
const PKTINFO4: u128 = cmsg::header(
    size_of::<libc::in_pktinfo>(),
    libc::IPPROTO_IP,
    libc::IP_PKTINFO,
);
const TTL4: u128 = cmsg::header(size_of::<c_int>(), libc::IPPROTO_IP, libc::IP_TTL);
const TOS: u128 = cmsg::header(1, libc::IPPROTO_IP, libc::IP_TOS);
const INT: usize = cmsg::space(size_of::<c_int>());
const INFO6: usize = cmsg::space(size_of::<libc::in6_pktinfo>());
const INFO4: usize = cmsg::space(size_of::<libc::in_pktinfo>());
const BYTE: usize = cmsg::space(1);
/// Where a message's data starts.
const DATA: usize = cmsg::space(0);
/// Where the messages behind a receive stamp start.
const STAMPED: usize = cmsg::space(size_of::<[libc::timespec; 3]>());
const STAMPED_INT: usize = STAMPED + INT;
/// The bytes of the timespec in front of SCM_TIMESTAMPING, two `long`s as the kernel writes it.
const TIMESPEC: usize = 2 * size_of::<c_long>();

/// Returns the destination address in an `in6_pktinfo`, an IPv4 one when it is mapped.
fn v6_destination(addr: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(addr)).to_canonical()
}

/// Returns the TTL or hop limit that IP_TTL or IPV6_HOPLIMIT carries in an int, into which the
/// kernel copies the header's one-byte field.
fn ttl(value: i32) -> Option<u8> {
    Some(value as u8)
}

/// Returns the ECN codepoint in the low two bits of a TOS byte or traffic class (RFC 3168).
fn ecn(tos: u8) -> Ecn {
    match tos & 0b11 {
        0b01 => Ecn::Ect1,
        0b10 => Ecn::Ect0,
        0b11 => Ecn::Ce,
        _ => Ecn::NotEct,
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::ptr;
    use std::slice;
    use std::time::Duration;

    use socket2::Domain;
    use socket2::Protocol;
    use socket2::SockAddr;
    use socket2::Type;

    use super::*;
    use crate::PoolOptions;
    use crate::ReleaseSupport;
    use crate::SocketOptions;
    use crate::TxCaps;
    use crate::cmsg::Encoder;
    use crate::socket;
    use crate::tx::TxConfig;

    /// Returns a transmit half that does not sample TX timestamps, through which a receive drains
    /// the error queue of a socket that queues errors.
    fn idle_tx() -> Tx {
        let caps = TxCaps {
            max_segments: 1,
            max_datagram: 1500,
            gro: false,
            ecn: false,
            pktinfo: false,
            release: ReleaseSupport::None,
            send_buffer: 0,
        };
        let config = TxConfig {
            slots: 1,
            urgent_slots: 0,
            max_unsent: 1500,
            batch: 1,
            connected: false,
            ipv6: false,
            bound_ip: None,
            sample_tx: false,
        };
        Tx::new(caps, config)
    }

    /// Binds a plain UDP socket to `local` whose sends carry `tos` (DSCP and ECN).
    fn sender(local: SocketAddr, tos: u32) -> UdpSocket {
        let socket =
            socket2::Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))
                .unwrap();
        if local.is_ipv4() {
            socket.set_tos_v4(tos).unwrap();
        } else {
            socket.set_tclass_v6(tos).unwrap();
        }
        socket.bind(&local.into()).unwrap();
        socket.into()
    }

    /// Sends `payload` from `from` to `to` as one GSO send of `segment`-byte datagrams.
    fn gso_send(from: &UdpSocket, to: SocketAddr, payload: &[u8], segment: u16) {
        let addr = SockAddr::from(to);
        let mut control = CmsgSpace::default();
        let mut encoder = Encoder::new(&mut control.0);
        assert!(encoder.push(libc::SOL_UDP, libc::UDP_SEGMENT, &segment.to_ne_bytes()));
        let control_len = encoder.len();
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        let mut msg = sys::empty_mmsghdr().msg_hdr;
        msg.msg_name = addr.as_ptr().cast_mut().cast();
        msg.msg_namelen = addr.len();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control_len as _;
        // SAFETY: the header points at `addr`, `iov` (over `payload`) and `control`, all live
        // until `sendmsg` returns.
        let sent = unsafe { libc::sendmsg(from.as_raw_fd(), &raw const msg, 0) };
        assert_eq!(
            sent,
            payload.len() as isize,
            "{}",
            io::Error::last_os_error()
        );
    }

    /// Returns `len` bytes that differ from those of other `seed`s.
    fn bytes(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
    }

    /// What a test compares of one received buffer: its metadata without the receive time, and
    /// its bytes.
    type Got = (SocketAddr, Option<IpAddr>, Ecn, u16, Vec<u8>);

    /// Waits until `fd` is readable, then receives one batch through `rx` and copies it out.
    fn batch(rx: &mut Rx, fd: RawFd) -> Vec<Got> {
        let mut ready = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live `pollfd`; the timeout only guards against a hang.
        assert_eq!(unsafe { libc::poll(&raw mut ready, 1, 20_000) }, 1);
        let valid = rx.recv(fd, &mut idle_tx()).unwrap();
        let got: Vec<Got> = rx
            .buffers()
            .map(|(meta, data)| (meta.src, meta.dst_ip, meta.ecn, meta.stride, data.to_vec()))
            .collect();
        assert_eq!(got.len(), valid);
        got
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn headers_built_once_by_new_give_every_batch_its_own_metadata() {
        let loop4 = IpAddr::from(Ipv4Addr::LOCALHOST);
        let loop6 = IpAddr::from(Ipv6Addr::LOCALHOST);
        let s4 = sender(SocketAddr::new(loop4, 0), 0b10);
        let s6 = sender(SocketAddr::new(loop6, 0), 0b01);
        let (from4, from6) = (s4.local_addr().unwrap(), s6.local_addr().unwrap());
        // Without control messages, then with them: a plain socket, a prepared dual-stack socket
        // with GRO, and prepared IPv4 sockets without and with GRO.
        let plain = UdpSocket::bind((loop4, 0)).unwrap();
        plain.set_nonblocking(true).unwrap();
        let any6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        let dual = socket::open(any6, None, &SocketOptions::default()).unwrap();
        let no_gro = SocketOptions {
            gro: false,
            ..SocketOptions::default()
        };
        let v4_no_gro = socket::open(SocketAddr::new(loop4, 0), None, &no_gro).unwrap();
        let v4 = socket::open(SocketAddr::new(loop4, 0), None, &SocketOptions::default()).unwrap();
        let port =
            |socket: &socket2::Socket| socket.local_addr().unwrap().as_socket().unwrap().port();
        let to_plain = plain.local_addr().unwrap();
        let (dual4, dual6) = (
            SocketAddr::new(loop4, port(&dual)),
            SocketAddr::new(loop6, port(&dual)),
        );
        let to_v4_no_gro = SocketAddr::new(loop4, port(&v4_no_gro));
        let to_v4 = SocketAddr::new(loop4, port(&v4));

        // One receiver with two slots serves every socket in turn. Each kernel call shortens
        // the name and control lengths of the slots it fills to what it wrote, so a slot reused
        // without restoring them cuts the next address short or loses its control messages.
        let mut rx = Rx::new(2, 2048, false, false);

        // Both slots: an IPv4 name and no control data.
        s4.send_to(&bytes(1, 10), to_plain).unwrap();
        s4.send_to(&bytes(2, 20), to_plain).unwrap();
        assert_eq!(
            batch(&mut rx, plain.as_raw_fd()),
            vec![
                (from4, None, Ecn::NotEct, 10, bytes(1, 10)),
                (from4, None, Ecn::NotEct, 20, bytes(2, 20)),
            ],
            "a socket without control messages"
        );

        // Slot 0 needs the whole IPv6 name and control space again.
        s4.send_to(&bytes(3, 30), dual4).unwrap();
        assert_eq!(
            batch(&mut rx, dual.as_raw_fd()),
            vec![(from4, Some(loop4), Ecn::Ect0, 30, bytes(3, 30))],
            "an IPv4-mapped source after IPv4 names and no control data"
        );

        // Slot 0 takes a datagram longer than its buffer; slot 1, last used for an IPv4 name
        // without control data, an IPv4-mapped source.
        s6.send_to(&bytes(4, 3000), dual6).unwrap();
        s4.send_to(&bytes(5, 40), dual4).unwrap();
        assert_eq!(
            batch(&mut rx, dual.as_raw_fd()),
            vec![(from4, Some(loop4), Ecn::Ect0, 40, bytes(5, 40))],
            "the cut-short datagram is discarded, and the one after it is whole"
        );

        // The discarded datagram's slot holds a GRO run, which carries one more control message.
        gso_send(&s6, dual6, &bytes(6, 600), 200);
        assert_eq!(
            batch(&mut rx, dual.as_raw_fd()),
            vec![(from6, Some(loop6), Ecn::Ect1, 200, bytes(6, 600))],
            "a GRO run in the slot of a discarded datagram"
        );

        // Slot 1, last filled with a single datagram, holds a GRO run.
        s6.send_to(&bytes(7, 50), dual6).unwrap();
        gso_send(&s4, dual4, &bytes(8, 700), 300);
        assert_eq!(
            batch(&mut rx, dual.as_raw_fd()),
            vec![
                (from6, Some(loop6), Ecn::Ect1, 50, bytes(7, 50)),
                (from4, Some(loop4), Ecn::Ect0, 300, bytes(8, 700)),
            ],
            "a GRO run in a slot that the batch before did not use"
        );

        // A socket without GRO receives a GSO send as single datagrams, in both slots.
        let run = bytes(9, 200);
        gso_send(&s4, to_v4_no_gro, &run, 100);
        assert_eq!(
            batch(&mut rx, v4_no_gro.as_raw_fd()),
            vec![
                (from4, Some(loop4), Ecn::Ect0, 100, run[..100].to_vec()),
                (from4, Some(loop4), Ecn::Ect0, 100, run[100..].to_vec()),
            ],
            "IPv4 names and control data without GRO"
        );
        gso_send(&s4, to_v4, &bytes(10, 600), 200);
        assert_eq!(
            batch(&mut rx, v4.as_raw_fd()),
            vec![(from4, Some(loop4), Ecn::Ect0, 200, bytes(10, 600))],
            "a GRO run after single datagrams"
        );

        // The headers are built by `new`, not by each call: every header points at its own name,
        // control space and iovec with their whole lengths, and every iovec at its own buffer.
        let fresh = Rx::new(2, 2048, false, false);
        assert_eq!(fresh.storage.hdrs.len(), 2, "new builds every header");
        for (i, hdr) in fresh.storage.hdrs.iter().enumerate() {
            let msg = &hdr.msg_hdr;
            assert_eq!(
                msg.msg_name,
                (&raw const fresh.storage.names[i]).cast_mut().cast()
            );
            assert_eq!(msg.msg_namelen, size_of::<libc::sockaddr_storage>() as _);
            assert_eq!(msg.msg_iov, (&raw const fresh.storage.iovs[i]).cast_mut());
            assert_eq!(msg.msg_iovlen, 1);
            assert_eq!(
                msg.msg_control,
                fresh.storage.control[i].0.as_ptr().cast_mut().cast()
            );
            assert_eq!(msg.msg_controllen, cmsg::SPACE as _);
            let buf = fresh.storage.buf[i * 2048..].as_ptr();
            assert_eq!(fresh.storage.iovs[i].iov_base, buf.cast_mut().cast());
            assert_eq!(fresh.storage.iovs[i].iov_len, 2048);
        }
    }

    /// Moves `rx` through a function, as `ready` and the backends' constructors do.
    fn moved(rx: Rx) -> Rx {
        rx
    }

    /// Writes one datagram into header `i` as `recvmmsg` does, through the pointers the header
    /// holds: the source address into its name, `control` into its control space and `data` into
    /// its buffer, then the lengths and flags the kernel writes back.
    fn kernel_fill(rx: &mut Rx, i: usize, src: SocketAddr, control: &[u8], data: &[u8]) {
        let name = SockAddr::from(src);
        let hdr = &mut rx.storage.hdrs[i];
        let msg = &mut hdr.msg_hdr;
        assert_eq!(msg.msg_namelen, size_of::<libc::sockaddr_storage>() as _);
        assert_eq!(msg.msg_controllen, cmsg::SPACE as _);
        assert!(control.len() <= cmsg::SPACE);
        // SAFETY: `msg_iov` points at the header's one iovec.
        let iov = unsafe { *msg.msg_iov };
        assert!(data.len() <= iov.iov_len);
        // SAFETY: the header's name, control space and buffer hold the whole lengths asserted
        // above, which bound the name, the control data and `data`, and none of them overlaps
        // the locals copied from.
        unsafe {
            ptr::copy_nonoverlapping(
                name.as_ptr().cast::<u8>(),
                msg.msg_name.cast(),
                name.len() as usize,
            );
            ptr::copy_nonoverlapping(control.as_ptr(), msg.msg_control.cast(), control.len());
            ptr::copy_nonoverlapping(data.as_ptr(), iov.iov_base.cast(), data.len());
        }
        msg.msg_namelen = name.len();
        msg.msg_controllen = control.len() as _;
        msg.msg_flags = 0;
        hdr.msg_len = data.len() as u32;
    }

    /// Returns the control data that the kernel writes for a datagram from `src` with traffic
    /// class `tos`, whose ECN codepoint is `ecn`, on a backend socket that reads TTLs and receive
    /// stamps, and what it holds. An IPv4 datagram's is the stamped known set of an IPv4 socket.
    /// An IPv6 datagram's fills the whole control space: the receive timestamps that
    /// SO_TIMESTAMPNS and SO_TIMESTAMPING put in front, a GRO run's UDP_GRO, the IPv6 known set,
    /// and the original destination that IPV6_RECVORIGDSTADDR puts behind.
    fn received(src: SocketAddr, tos: u8, ecn: Ecn) -> (Vec<u8>, Cmsgs) {
        let ttl = 64;
        let (sec, nsec) = STAMP;
        let message = |level, ty, data: &[u8]| {
            let mut space = CmsgSpace::default();
            let mut encoder = Encoder::new(&mut space.0);
            assert!(encoder.push(level, ty, data));
            let len = encoder.len();
            space.0[..len].to_vec()
        };
        if src.is_ipv4() {
            let dst = IpAddr::from(Ipv4Addr::new(192, 0, 2, 2));
            let (set, len) = stamped(kernel_control(Family::V4, dst, tos, Some(ttl), None), STAMP);
            let cmsgs = Cmsgs {
                dst_ip: Some(dst),
                ecn,
                ttl: Some(ttl),
                gro: None,
                stamp: STAMP_NS,
            };
            return (set.0[..len].to_vec(), cmsgs);
        }
        let dst = IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        let mut stamps = [0x5a; size_of::<[libc::timespec; 3]>()];
        stamps[..8].copy_from_slice(&sec.to_ne_bytes());
        stamps[8..16].copy_from_slice(&nsec.to_ne_bytes());
        let mut control = message(
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            &stamps[..size_of::<libc::timespec>()],
        );
        control.extend(message(libc::SOL_SOCKET, libc::SO_TIMESTAMPING, &stamps));
        let (set, len) = kernel_control(Family::V6, dst, tos, Some(ttl), Some(1200));
        control.extend_from_slice(&set.0[..len]);
        let origin = [0x5a; size_of::<libc::sockaddr_in6>()];
        control.extend(message(libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR, &origin));
        assert_eq!(control.len(), cmsg::SPACE, "the whole control space");
        let cmsgs = Cmsgs {
            dst_ip: Some(dst),
            ecn,
            ttl: Some(ttl),
            gro: Some(1200),
            stamp: STAMP_NS,
        };
        (control, cmsgs)
    }

    #[test]
    fn the_headers_reach_their_storage_after_rx_moves_and_its_buffers_are_written() {
        // Without a socket, so that it also runs under Miri, which checks that the pointers the
        // headers hold may still write their storage after `Rx` has moved and the driver has
        // written the buffers in place through `buffers()`. The IPv6 datagram's control data
        // fills the whole control space.
        let v4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433));
        let v6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        let (control4, cmsgs4) = received(v4, 0b10, Ecn::Ect0);
        let (control6, cmsgs6) = received(v6, 0b01, Ecn::Ect1);
        let mut rx = moved(Rx::new(2, 64, true, true));
        for round in 0..3 {
            rx.storage.rearm();
            kernel_fill(&mut rx, 0, v4, &control4, &bytes(round, 10));
            kernel_fill(&mut rx, 1, v6, &control6, &bytes(round, 20));
            assert_eq!(rx.parse::<true, true>(2, Instant::now(), 0), 2);
            let got: Vec<_> = rx
                .buffers()
                .map(|(meta, data)| {
                    let got = (
                        meta.src,
                        meta.dst_ip,
                        meta.ecn,
                        meta.ttl,
                        meta.stride,
                        data.to_vec(),
                    );
                    data.fill(0xff);
                    got
                })
                .collect();
            assert_eq!(
                got,
                vec![
                    (
                        v4,
                        cmsgs4.dst_ip,
                        cmsgs4.ecn,
                        cmsgs4.ttl,
                        10,
                        bytes(round, 10)
                    ),
                    (
                        v6,
                        cmsgs6.dst_ip,
                        cmsgs6.ecn,
                        cmsgs6.ttl,
                        20,
                        bytes(round, 20)
                    ),
                ],
                "round {round}"
            );
            rx = moved(rx);
        }
    }

    /// Receives `datagrams` into `rx` as a backend's receive call does, through the headers of the
    /// storage it acquires, after releasing what it last received into. Returns its batch.
    fn receive_through(
        rx: &mut Rx,
        datagrams: &[(SocketAddr, &[u8], &[u8])],
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        rx.release();
        rx.acquire();
        rx.storage.rearm();
        let n = datagrams.len().min(rx.storage.hdrs.len());
        for (i, &(src, control, data)) in datagrams.iter().take(n).enumerate() {
            kernel_fill(rx, i, src, control, data);
        }
        assert_eq!(rx.parse::<true, true>(n, Instant::now(), 0), n);
        rx.buffers()
            .map(|(meta, data)| {
                let got = (meta.src, data.to_vec());
                data.fill(0xff);
                got
            })
            .collect()
    }

    #[test]
    fn the_pools_batch_reaches_its_storage_after_it_passes_between_receive_halves_and_stays_whole_while_held()
     {
        // Without a socket, so that it also runs under Miri, which checks that the headers of the
        // pools' batch and of a receive half's own storage still write them after the batch has
        // passed between receive halves that moved, and that a held batch is not overwritten.
        let v4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433));
        let v6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        let (control4, _) = received(v4, 0b10, Ecn::Ect0);
        let (control6, _) = received(v6, 0b01, Ecn::Ect1);
        let pools = IoPools::new(PoolOptions {
            rx_batch: 2,
            rx_buffer: 64,
            ..PoolOptions::default()
        });
        let mut a = moved(Rx::pooled(&pools, true, true));
        let mut b = moved(Rx::pooled(&pools, true, true));
        for round in 0..3 {
            let (x0, x1, y) = (
                bytes(round, 10),
                bytes(round + 10, 20),
                bytes(round + 20, 30),
            );
            let x = receive_through(&mut a, &[(v4, &control4, &x0), (v4, &control4, &x1)]);
            assert_eq!(
                x,
                [(v4, x0.clone()), (v4, x1.clone())],
                "round {round}: A's batch"
            );
            let got = receive_through(&mut b, &[(v6, &control6, &y), (v6, &control6, &y)]);
            assert_eq!(
                got,
                [(v6, y.clone())],
                "round {round}: B receives into its one buffer while A holds the batch"
            );
            let held: Vec<_> = a
                .buffers()
                .map(|(meta, data)| (meta.src, data.to_vec()))
                .collect();
            assert_eq!(
                held,
                [(v4, vec![0xff; 10]), (v4, vec![0xff; 20])],
                "round {round}: A's batch, as A wrote it"
            );
            a = moved(a);
            b = moved(b);
            // A's next call releases the batch, which B then receives into.
            a.release();
            let got = receive_through(&mut b, &[(v6, &control6, &x1), (v4, &control4, &y)]);
            assert_eq!(got, [(v6, x1), (v4, y)], "round {round}: B, into the batch");
            b.release();
        }
    }

    /// Receives one call into `rx` as a backend does, through the storage it acquires after
    /// releasing what it last received into: one datagram per control set of `controls`, cut
    /// short where `truncated` says, parsed as `rx`'s own socket reads TTLs and stamps, at `now`
    /// and `realtime`. Returns the valid buffers.
    fn receive_into(
        rx: &mut Rx,
        controls: &[(CmsgSpace, usize)],
        truncated: &[usize],
        now: Instant,
        realtime: u64,
    ) -> usize {
        rx.release();
        rx.acquire();
        fill(rx, controls);
        for &i in truncated {
            rx.storage.hdrs[i].msg_hdr.msg_flags = libc::MSG_TRUNC;
        }
        let n = controls.len();
        match (rx.read_ttl, rx.stamps) {
            (false, false) => rx.parse::<false, false>(n, now, 0),
            (true, false) => rx.parse::<true, false>(n, now, 0),
            (false, true) => rx.parse::<false, true>(n, now, realtime),
            (true, true) => rx.parse::<true, true>(n, now, realtime),
        }
    }

    #[test]
    fn receive_halves_that_share_the_pools_batch_keep_their_own_times_samples_and_counts() {
        // A socket that reads TTLs and receive stamps, and one that reads neither, on one set of
        // pools, without sockets so that it also runs under Miri.
        let pools = IoPools::new(PoolOptions {
            rx_batch: RX_DELAY_EVERY as u16,
            rx_buffer: 64,
            ..PoolOptions::default()
        });
        let mut a = Rx::pooled(&pools, true, true);
        let mut b = Rx::pooled(&pools, false, false);
        let dst = IpAddr::from(Ipv4Addr::new(192, 0, 2, 2));
        let realtime = 1_000 * NANOS_PER_SEC;
        let stamp = |delay_us: u64| {
            let ns = realtime - delay_us * 1000;
            ((ns / NANOS_PER_SEC) as i64, (ns % NANOS_PER_SEC) as i64)
        };
        let ttl_stamped = |delay_us| {
            stamped(
                kernel_control(Family::V4, dst, 0, Some(64), None),
                stamp(delay_us),
            )
        };
        let start = Instant::now() + Duration::from_secs(1);

        // A fills the batch, every buffer stamped 50 µs back but the last, 40 µs back, which
        // gives A's one receive-delay sample and its never-earlier bound.
        let mut controls = vec![ttl_stamped(50); RX_DELAY_EVERY - 1];
        controls.push(ttl_stamped(40));
        assert_eq!(
            receive_into(&mut a, &controls, &[], start, realtime),
            RX_DELAY_EVERY
        );
        let a_latest = start - Duration::from_micros(40);
        assert_eq!(times(&mut a).last(), Some(&a_latest));
        assert!(a.buffers().all(|(meta, _)| meta.ttl == Some(64)));

        // B, after A's release, receives into the batch: its buffers carry nothing of A's.
        a.release();
        let plain = kernel_control(Family::V4, dst, 0, None, None);
        let later = start + Duration::from_millis(1);
        assert_eq!(
            receive_into(&mut b, &[plain; RX_DELAY_EVERY], &[0], later, realtime),
            RX_DELAY_EVERY - 1
        );
        let metas: Vec<_> = b
            .buffers()
            .map(|(meta, _)| (meta.ttl, meta.rx_time))
            .collect();
        assert_eq!(
            metas,
            vec![(None, RxTime::at(later)); RX_DELAY_EVERY - 1],
            "B's buffers take B's call's time, and no TTL"
        );

        // A, while B holds the batch, receives into storage of its own a datagram stamped before
        // A's never-earlier bound: it takes the call's time, as on A's own storage it always did.
        let now = start + Duration::from_micros(5);
        assert_eq!(
            receive_into(&mut a, &[ttl_stamped(60)], &[], now, realtime),
            1
        );
        assert_eq!(
            times(&mut a),
            [now],
            "A's never-earlier bound, {a_latest:?}, is A's own"
        );

        let (delays, truncated) = a.samples();
        assert_eq!(
            (delays.samples(), *truncated),
            (&[40][..], 0),
            "A's sample and count"
        );
        let (delays, truncated) = b.samples();
        assert_eq!((delays.samples(), *truncated), (&[][..], 1), "B's");
    }

    /// Reads every header of `rx` and, through its pointers, the whole name, control space, iovec
    /// and buffer it reaches. Checks that every length is whole, that each header reaches its own
    /// buffer, and that it holds the source and control data of the last datagram written into it,
    /// as `last` records with the length of that control data.
    fn read_every_header(rx: &Rx, last: &[Option<(SocketAddr, usize, Cmsgs)>], at: &str) {
        for (i, hdr) in rx.storage.hdrs.iter().enumerate() {
            let msg = &hdr.msg_hdr;
            assert_eq!(
                (msg.msg_namelen, msg.msg_controllen, msg.msg_iovlen),
                (
                    size_of::<libc::sockaddr_storage>() as _,
                    cmsg::SPACE as _,
                    1
                ),
                "{at}, header {i}"
            );
            // SAFETY: the name and control pointers reach a whole, aligned `sockaddr_storage` and
            // `CmsgSpace`, and the iovec pointer one iovec, all owned by `rx`, which outlives the
            // reads.
            let (name, control, iov) = unsafe {
                (
                    msg.msg_name.cast::<libc::sockaddr_storage>().read(),
                    msg.msg_control.cast::<CmsgSpace>().read(),
                    msg.msg_iov.read(),
                )
            };
            assert_eq!(
                iov.iov_len, rx.storage.size,
                "{at}, header {i}: iov_len stays whole"
            );
            // SAFETY: the iovec reaches its whole buffer in `rx.storage.buf`, which outlives the slice.
            let data = unsafe { slice::from_raw_parts(iov.iov_base.cast::<u8>(), iov.iov_len) };
            assert_eq!(
                data,
                &rx.storage.buf[i * rx.storage.size..][..rx.storage.size],
                "{at}, header {i}"
            );
            let (src, len, cmsgs) = match last[i] {
                Some((src, len, cmsgs)) => (Some(src), len, cmsgs),
                None => (None, cmsg::SPACE, Cmsgs::default()),
            };
            assert_eq!(
                (
                    sys::to_socket_addr(&name, msg.msg_namelen),
                    Cmsgs::parse::<true, true>(&control, len)
                ),
                (src, cmsgs),
                "{at}, header {i}"
            );
        }
    }

    #[test]
    fn every_header_reaches_its_storage_with_whole_lengths_after_short_and_full_batches() {
        // Without a socket, so that it also runs under Miri, which checks each pointer the headers
        // hold whenever the test writes or reads through it. The kernel shortens the name and
        // control lengths of the headers that each batch fills; `rearm` must restore them, and
        // every header, filled or not, must still reach its own storage after `Rx` has moved.
        // Each IPv6 datagram's control data fills the whole control space.
        const BATCH: usize = 4;
        let v4 = (
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433)),
            0b10,
            Ecn::Ect0,
        );
        let v6 = (
            SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443)),
            0b01,
            Ecn::Ect1,
        );
        // The source, traffic class and ECN codepoint of each datagram one call fills.
        let batches: [&[(SocketAddr, u8, Ecn)]; 4] =
            [&[v4, v6], &[v6, v4, v6, v4], &[v6], &[v4, v4, v6, v6]];
        let mut rx = moved(Rx::new(BATCH, 64, true, true));
        let mut last = [None; BATCH];
        read_every_header(&rx, &last, "before the first call");
        for (round, batch) in batches.iter().enumerate() {
            rx.storage.rearm();
            read_every_header(&rx, &last, &format!("round {round}, after rearm"));
            let seed = round as u8;
            for (i, &(src, tos, ecn)) in batch.iter().enumerate() {
                let (control, cmsgs) = received(src, tos, ecn);
                kernel_fill(&mut rx, i, src, &control, &bytes(seed, 10 + i));
                last[i] = Some((src, control.len(), cmsgs));
            }
            assert_eq!(
                rx.parse::<true, true>(batch.len(), Instant::now(), 0),
                batch.len(),
                "round {round}"
            );
            assert_eq!(rx.drained(), batch.len() < BATCH, "round {round}");
            let whole = (size_of::<libc::sockaddr_storage>() as _, cmsg::SPACE as _);
            for (i, hdr) in rx.storage.hdrs.iter().enumerate() {
                let lengths = (hdr.msg_hdr.msg_namelen, hdr.msg_hdr.msg_controllen);
                assert_eq!(
                    lengths != whole,
                    i < batch.len(),
                    "round {round}, header {i}: the kernel shortens only the headers it fills"
                );
            }
            let got: Vec<_> = rx
                .buffers()
                .map(|(meta, data)| {
                    let got = (meta.src, meta.dst_ip, meta.ecn, meta.ttl, data.to_vec());
                    data.fill(0xff);
                    got
                })
                .collect();
            let want: Vec<_> = last[..batch.len()]
                .iter()
                .flatten()
                .enumerate()
                .map(|(i, &(src, _, cmsgs))| {
                    let data = bytes(seed, 10 + i);
                    (src, cmsgs.dst_ip, cmsgs.ecn, cmsgs.ttl, data)
                })
                .collect();
            assert_eq!(got, want, "round {round}");
            rx = moved(rx);
        }
        rx.storage.rearm();
        read_every_header(&rx, &last, "after the last rearm");
    }

    /// Fills the first headers of `rx` with one datagram each, carrying the IPv4 known set behind a
    /// receive stamp taken `delay` µs before `realtime`, or no stamp for `None`, parses them as a
    /// call that returned at `now`, and returns each buffer's receive time.
    fn receive_times(
        rx: &mut Rx,
        now: Instant,
        realtime: u64,
        delays: &[Option<i64>],
    ) -> Vec<Instant> {
        let src = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433));
        let set = kernel_control(Family::V4, src.ip(), 0, None, None);
        rx.storage.rearm();
        for (i, delay) in delays.iter().enumerate() {
            let (control, len) = match delay {
                Some(delay) => {
                    let stamp = realtime as i64 - delay * 1000;
                    stamped(set, (stamp / 1_000_000_000, stamp % 1_000_000_000))
                }
                None => set,
            };
            kernel_fill(rx, i, src, &control.0[..len], &bytes(i as u8, 10));
        }
        assert_eq!(
            rx.parse::<false, true>(delays.len(), now, realtime),
            delays.len()
        );
        rx.buffers()
            .map(|(meta, _)| meta.rx_time.instant())
            .collect()
    }

    #[test]
    fn a_buffer_without_a_datagram_does_not_count_toward_the_next_receive_delay_sample() {
        // Buffer k, counted from 1, waited k µs. Buffer 5 is empty, so the 16th valid buffer is
        // buffer 17.
        let src = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433));
        let set = kernel_control(Family::V4, src.ip(), 0, None, None);
        let realtime: i64 = 1_795_302_827_000_000_000;
        let mut rx = Rx::new(32, 64, false, true);
        rx.storage.rearm();
        for i in 0..20 {
            let stamp = realtime - (i as i64 + 1) * 1000;
            let (control, len) = stamped(set, (stamp / 1_000_000_000, stamp % 1_000_000_000));
            kernel_fill(&mut rx, i, src, &control.0[..len], &bytes(i as u8, 10));
        }
        rx.storage.hdrs[4].msg_len = 0;
        let now = Instant::now() + Duration::from_secs(1);
        assert_eq!(rx.parse::<false, true>(20, now, realtime as u64), 19);
        assert_eq!(rx.delays.samples(), [17]);
    }

    #[test]
    fn a_buffers_receive_time_is_back_dated_by_its_stamps_delay_and_never_moves_backwards() {
        // As mvfst's server worker does: the call's clock reading less how long before the
        // call's CLOCK_REALTIME reading the kernel stamped the datagram. A stamp in the future,
        // or none, gives the call's reading, and so does a time earlier than the latest given.
        let us = Duration::from_micros;
        let mut rx = Rx::new(8, 64, false, true);
        let now = Instant::now() + Duration::from_secs(1);
        let realtime = 1_795_302_827_000_000_000;
        let got = receive_times(
            &mut rx,
            now,
            realtime,
            &[Some(300), Some(200), Some(200), Some(250), Some(-50), None],
        );
        assert_eq!(
            got,
            [now - us(300), now - us(200), now - us(200), now, now, now],
            "250 µs back is earlier than the 200 µs before it"
        );

        // The next call may go back as far as the latest time given, not further.
        let now2 = now + us(1000);
        let got = receive_times(
            &mut rx,
            now2,
            realtime + 1_000_000,
            &[Some(1000), Some(500)],
        );
        assert_eq!(got, [now, now2 - us(500)]);
        let now3 = now2 + us(1000);
        let got = receive_times(
            &mut rx,
            now3,
            realtime + 2_000_000,
            &[Some(1600), Some(100)],
        );
        assert_eq!(
            got,
            [now3, now3],
            "1,600 µs back is earlier than the 500 µs before the last call"
        );

        // A first call's buffers without a stamp, or with one in the future, are not back-dated.
        for delays in [[None, Some(100)], [Some(-50), Some(100)]] {
            let mut rx = Rx::new(8, 64, false, true);
            let now = Instant::now() + Duration::from_secs(1);
            let got = receive_times(&mut rx, now, realtime, &delays);
            assert_eq!(got, [now, now], "{delays:?}");
        }
    }

    #[test]
    fn one_buffer_in_16_gives_a_receive_delay_sample_of_its_stamps_delay() {
        // Buffer k, counted from 1, waited k µs, except that buffer 16's stamp is in the future
        // and buffer 48 has none: neither gives a sample, as in mvfst.
        let delays: Vec<Option<i64>> = (1..=64)
            .map(|k| match k {
                16 => Some(-5),
                48 => None,
                k => Some(k),
            })
            .collect();
        let mut rx = Rx::new(8, 64, false, true);
        let mut now = Instant::now() + Duration::from_secs(1);
        let mut realtime = 1_795_302_827_000_000_000;
        for batch in delays.chunks(8) {
            receive_times(&mut rx, now, realtime, batch);
            now += Duration::from_millis(1);
            realtime += 1_000_000;
        }
        assert_eq!(rx.delays.samples(), [32, 64]);
        assert!(
            Rx::new(8, 64, false, false).delays.samples().is_empty(),
            "without stamps"
        );
    }

    #[test]
    // 17,600 buffers take minutes under Miri; the test above covers the same code.
    #[cfg_attr(miri, ignore)]
    fn a_receive_half_keeps_at_most_1024_receive_delay_samples() {
        let mut rx = Rx::new(8, 64, false, true);
        let mut now = Instant::now() + Duration::from_secs(1);
        let mut realtime = 1_795_302_827_000_000_000;
        for _ in 0..2200 {
            receive_times(&mut rx, now, realtime, &[Some(10); 8]);
            now += Duration::from_millis(1);
            realtime += 1_000_000;
        }
        assert_eq!(
            (rx.delays.samples().len(), rx.delays.seen()),
            (RX_DELAY_SAMPLES, 1100)
        );
    }

    /// A CLOCK_REALTIME reading of a receive call, in nanoseconds.
    const REALTIME: u64 = 1_795_302_827_000_000_000;

    /// Returns the control data of a datagram on an IPv4 socket with receive stamps, behind a
    /// stamp of `stamp` nanoseconds of CLOCK_REALTIME, or without one for `None`.
    fn stamped_set(stamp: Option<u64>) -> (CmsgSpace, usize) {
        let set = kernel_control(
            Family::V4,
            Ipv4Addr::new(192, 0, 2, 2).into(),
            0,
            None,
            None,
        );
        match stamp {
            Some(ns) => stamped(
                set,
                ((ns / NANOS_PER_SEC) as i64, (ns % NANOS_PER_SEC) as i64),
            ),
            None => set,
        }
    }

    /// Fills the first headers of `rx` with one datagram each, whose control data is each of
    /// `controls`.
    fn fill(rx: &mut Rx, controls: &[(CmsgSpace, usize)]) {
        let src = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433));
        rx.storage.rearm();
        for (i, (control, len)) in controls.iter().enumerate() {
            kernel_fill(rx, i, src, &control.0[..*len], &bytes(i as u8, 10));
        }
    }

    /// Fills the first headers of `rx` as [`fill`] does, with a receive stamp of each of
    /// `stamps`.
    fn fill_stamped(rx: &mut Rx, stamps: &[Option<u64>]) {
        let controls: Vec<_> = stamps.iter().map(|&stamp| stamped_set(stamp)).collect();
        fill(rx, &controls);
    }

    /// Returns the receive time `meta` gives.
    fn time_of(meta: &RxMeta) -> Instant {
        meta.rx_time.instant()
    }

    /// Returns the receive time of each buffer of `rx`'s last call that holds a datagram.
    fn times(rx: &mut Rx) -> Vec<Instant> {
        rx.buffers().map(|(meta, _)| time_of(meta)).collect()
    }

    /// Returns the nanoseconds from `earlier` to `later`.
    fn nanos(later: Instant, earlier: Instant) -> u64 {
        u64::try_from(later.duration_since(earlier).as_nanos()).unwrap()
    }

    #[test]
    fn the_receive_loop_builds_no_receive_time_per_buffer() {
        // Buffer k, counted from 1, waited 33 - k µs, so no buffer's time is clamped. Only the
        // latest time given, which bounds the next call, is built.
        let mut rx = Rx::new(32, 64, false, true);
        let stamps: Vec<_> = (1..=32).map(|k| Some(REALTIME - (33 - k) * 1000)).collect();
        fill_stamped(&mut rx, &stamps);
        let now = Instant::now() + Duration::from_secs(1);
        assert_eq!(rx.parse::<false, true>(32, now, REALTIME), 32);
        assert!(
            rx.times_built <= 1,
            "{} receive times built for 32 buffers",
            rx.times_built
        );
        // Each buffer keeps the parts of its time, the call's clock reading and its delay, and
        // not a time built from them.
        for (k, (meta, _)) in (1..).zip(rx.buffers()) {
            assert_eq!(
                format!("{:?}", meta.rx_time),
                format!("{:?}", RxTime::before(now, (33 - k) * 1000)),
                "buffer {k}"
            );
        }
    }

    #[test]
    fn without_stamps_every_buffer_takes_its_calls_time_call_after_call() {
        let mut rx = Rx::new(8, 64, false, false);
        let now = Instant::now() + Duration::from_secs(1);
        fill_stamped(&mut rx, &[None, None]);
        assert_eq!(rx.parse::<false, false>(2, now, 0), 2);
        assert_eq!(times(&mut rx), [now, now]);
        let now2 = now + Duration::from_millis(1);
        fill_stamped(&mut rx, &[None]);
        assert_eq!(rx.parse::<false, false>(1, now2, 0), 1);
        assert_eq!(times(&mut rx), [now2]);
    }

    #[test]
    fn a_receive_delay_sample_uses_the_stamp_the_receive_loop_read() {
        // Buffer k, counted from 1, waited 33 - k µs. With the countdown at 16, buffers 16 and 32
        // give the samples, and each buffer's stamp is read from its control data once.
        let mut rx = Rx::new(32, 64, false, true);
        assert_eq!(rx.until_sample, 16);
        let stamps: Vec<_> = (1..=32).map(|k| Some(REALTIME - (33 - k) * 1000)).collect();
        fill_stamped(&mut rx, &stamps);
        let now = Instant::now() + Duration::from_secs(1);
        assert_eq!(rx.parse::<false, true>(32, now, REALTIME), 32);
        assert_eq!(
            (rx.delays.samples(), rx.stamp_reads),
            (&[17, 1][..], 32),
            "the samples and the stamps read"
        );
    }

    #[test]
    fn the_never_earlier_bound_is_set_before_the_receive_loop_with_no_pass_after_it() {
        let us = Duration::from_micros;
        let mut rx = Rx::new(8, 64, false, true);
        let now = Instant::now() + Duration::from_secs(1);
        // The first valid buffer stays within the latest time given, the receive half's creation.
        fill_stamped(
            &mut rx,
            &[Some(REALTIME - 300_000), Some(REALTIME - 200_000)],
        );
        assert_eq!(rx.parse::<false, true>(2, now, REALTIME), 2);
        assert_eq!(times(&mut rx), [now - us(300), now - us(200)]);
        let within = rx.passes;
        // The next call's first valid buffer goes back past the latest time given, 1 ms + 200 µs
        // before it, so every buffer of the call takes the call's time.
        let now2 = now + Duration::from_millis(1);
        let realtime2 = REALTIME + 1_000_000;
        fill_stamped(
            &mut rx,
            &[Some(realtime2 - 1_300_000), Some(realtime2 - 100_000)],
        );
        assert_eq!(rx.parse::<false, true>(2, now2, realtime2), 2);
        assert_eq!(times(&mut rx), [now2, now2]);
        let past = rx.passes - within;
        assert_eq!(
            (within, past),
            (0, 0),
            "passes after the receive loop: within the latest time, then past it"
        );
    }

    #[test]
    fn the_never_earlier_bound_starts_at_the_first_valid_buffer_and_holds_up_to_the_latest_time() {
        let us = Duration::from_micros;
        let now = Instant::now() + Duration::from_secs(1);
        // Returns a receive half whose latest time given is 300 µs before `now`, and that time.
        let started = || {
            let mut rx = Rx::new(8, 64, false, true);
            fill_stamped(&mut rx, &[Some(REALTIME - 300_000)]);
            assert_eq!(rx.parse::<false, true>(1, now, REALTIME), 1);
            let latest = times(&mut rx)[0];
            assert_eq!(latest, now - us(300));
            (rx, latest)
        };
        let now2 = now + Duration::from_millis(1);
        let realtime2 = REALTIME + 1_000_000;

        // An empty buffer and a cut-short one come first; the first valid buffer goes back 1 ns
        // past the latest time given, so it and every later buffer take the call's time.
        let (mut rx, latest) = started();
        let bound = nanos(now2, latest);
        fill_stamped(
            &mut rx,
            &[
                Some(realtime2 - 50_000),
                Some(realtime2 - 50_000),
                Some(realtime2 - bound - 1),
                Some(realtime2 - 100_000),
            ],
        );
        rx.storage.hdrs[0].msg_len = 0;
        rx.storage.hdrs[1].msg_hdr.msg_flags = libc::MSG_TRUNC;
        assert_eq!(rx.parse::<false, true>(4, now2, realtime2), 2);
        assert_eq!(times(&mut rx), [now2, now2], "1 ns past the latest time");

        // A first valid buffer that goes back exactly to the latest time keeps its time, and so
        // do the buffers after it.
        let (mut rx, latest) = started();
        fill_stamped(
            &mut rx,
            &[Some(realtime2 - bound), Some(realtime2 - 100_000)],
        );
        assert_eq!(rx.parse::<false, true>(2, now2, realtime2), 2);
        assert_eq!(
            times(&mut rx),
            [latest, now2 - us(100)],
            "back to the latest time"
        );

        // A call without a valid buffer leaves the latest time as it was, so it bounds the call
        // after: back to it is kept, 1 ns past it takes the call's time.
        let (mut rx, latest) = started();
        fill_stamped(
            &mut rx,
            &[Some(realtime2 - 50_000), Some(realtime2 - 50_000)],
        );
        rx.storage.hdrs[0].msg_len = 0;
        rx.storage.hdrs[1].msg_len = 0;
        assert_eq!(rx.parse::<false, true>(2, now2, realtime2), 0);
        let now3 = now2 + Duration::from_millis(1);
        let realtime3 = realtime2 + 1_000_000;
        let bound = nanos(now3, latest);
        fill_stamped(&mut rx, &[Some(realtime3 - bound)]);
        assert_eq!(rx.parse::<false, true>(1, now3, realtime3), 1);
        assert_eq!(times(&mut rx), [latest], "bounded by the call before");
        let (mut rx, latest) = started();
        fill_stamped(&mut rx, &[Some(realtime2 - 50_000)]);
        rx.storage.hdrs[0].msg_len = 0;
        assert_eq!(rx.parse::<false, true>(1, now2, realtime2), 0);
        let bound = nanos(now3, latest);
        fill_stamped(&mut rx, &[Some(realtime3 - bound - 1)]);
        assert_eq!(rx.parse::<false, true>(1, now3, realtime3), 1);
        assert_eq!(
            times(&mut rx),
            [now3],
            "1 ns past the latest time of the call before"
        );
    }

    #[test]
    fn a_copy_of_a_buffers_metadata_keeps_its_receive_time_through_later_calls() {
        let us = Duration::from_micros;
        let mut rx = Rx::new(8, 64, false, true);
        let now = Instant::now() + Duration::from_secs(1);
        fill_stamped(&mut rx, &[Some(REALTIME - 300_000)]);
        assert_eq!(rx.parse::<false, true>(1, now, REALTIME), 1);
        let copy = *rx.buffers().next().unwrap().0;
        let before = time_of(&copy);
        assert_eq!(before, now - us(300));
        // A later call with other clock readings.
        let now2 = now + Duration::from_millis(5);
        let realtime2 = REALTIME + 7_000_000;
        fill_stamped(&mut rx, &[Some(realtime2 - 50_000)]);
        assert_eq!(rx.parse::<false, true>(1, now2, realtime2), 1);
        assert_eq!(times(&mut rx), [now2 - us(50)]);
        assert_eq!(time_of(&copy), before);
    }

    #[test]
    fn a_sampled_buffer_that_takes_the_calls_time_samples_its_own_stamps_delay() {
        let mut rx = Rx::new(16, 64, false, true);
        let now = Instant::now() + Duration::from_secs(1);
        // Fifteen buffers, the last of which waited 1 µs, leave the countdown at 1.
        let stamps: Vec<_> = (1..=15).map(|k| Some(REALTIME - (16 - k) * 1000)).collect();
        fill_stamped(&mut rx, &stamps);
        assert_eq!(rx.parse::<false, true>(15, now, REALTIME), 15);
        assert_eq!((rx.until_sample, rx.delays.samples()), (1, &[][..]));
        // The next call's first buffer is sampled. It goes back 5 µs past the latest time given,
        // 1 ms + 1 µs before the call, so it takes the call's time; its sample is its own
        // stamp's delay.
        let now2 = now + Duration::from_millis(1);
        let realtime2 = REALTIME + 1_000_000;
        fill_stamped(
            &mut rx,
            &[Some(realtime2 - 1_006_000), Some(realtime2 - 2000)],
        );
        assert_eq!(rx.parse::<false, true>(2, now2, realtime2), 2);
        assert_eq!(times(&mut rx), [now2, now2]);
        assert_eq!(rx.delays.samples(), [1006]);
    }

    #[test]
    fn a_stamp_read_by_the_walk_gives_the_receive_time_and_sample_of_the_known_set() {
        // The 16th buffer, which gives the sample, waited 40 µs. Without the SO_TIMESTAMPNS
        // message in front, its control data is the stamped known set; with it, the walk reads it.
        let us = Duration::from_micros;
        let now = Instant::now() + Duration::from_secs(1);
        let stamp = REALTIME - 40_000;
        for walked in [false, true] {
            let mut controls: Vec<_> = (1..=15)
                .map(|k| stamped_set(Some(REALTIME - (100 - k) * 1000)))
                .collect();
            let (control, len) = stamped_set(Some(stamp));
            let last = if walked {
                let mut front = CmsgSpace::default();
                let mut encoder = Encoder::new(&mut front.0);
                let ts = [0x5a; size_of::<libc::timespec>()];
                assert!(encoder.push(libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &ts));
                let ahead = encoder.len();
                front.0[ahead..ahead + len].copy_from_slice(&control.0[..len]);
                assert_eq!(
                    Cmsgs::known::<false, true>(&front, ahead + len),
                    None,
                    "the walk reads it"
                );
                (front, ahead + len)
            } else {
                (control, len)
            };
            controls.push(last);
            let mut rx = Rx::new(16, 64, false, true);
            fill(&mut rx, &controls);
            assert_eq!(rx.parse::<false, true>(16, now, REALTIME), 16);
            assert_eq!(
                (times(&mut rx)[15], rx.delays.samples()),
                (now - us(40), &[40][..]),
                "walked {walked}"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_receive_call_reads_clock_realtime_once_with_stamps_and_not_without() {
        for rx_timestamps in [true, false] {
            let options = SocketOptions {
                gro: false,
                rx_timestamps,
                ..SocketOptions::default()
            };
            let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let socket = crate::socket::open(local, None, &options).unwrap();
            let to = socket.local_addr().unwrap().as_socket().unwrap();
            let sender = std::net::UdpSocket::bind(local).unwrap();
            for i in 0..32 {
                sender.send_to(&bytes(i, 10), to).unwrap();
            }
            await_readable(&socket);
            let mut rx = Rx::new(32, 2048, false, rx_timestamps);
            let mut tx = idle_tx();
            let before = sys::realtime_reads();
            assert_eq!(rx.recv(socket.as_raw_fd(), &mut tx).unwrap(), 32);
            assert_eq!(
                sys::realtime_reads() - before,
                usize::from(rx_timestamps),
                "rx_timestamps {rx_timestamps}"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_datagram_longer_than_its_buffer_is_discarded_and_counted_as_truncated() {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let socket = crate::socket::open(local, None, &SocketOptions::default()).unwrap();
        let to = socket.local_addr().unwrap().as_socket().unwrap();
        let sender = std::net::UdpSocket::bind(local).unwrap();
        sender.send_to(&[1; 100], to).unwrap();
        sender.send_to(&[2; 10], to).unwrap();
        let mut rx = Rx::new(2, 64, false, false);
        let got = batch(&mut rx, socket.as_raw_fd());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].4, [2; 10]);
        assert_eq!(rx.truncated, 1);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_gro_run_of_64_kib_arrives_whole_in_storage_of_its_own_and_in_the_pools_batch() {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let open = || {
            let socket = crate::socket::open(local, None, &SocketOptions::default()).unwrap();
            let to = socket.local_addr().unwrap().as_socket().unwrap();
            (socket, to)
        };
        let ((held, to_held), (busy, to_busy)) = (open(), open());
        let from = sender(local, 0);
        let from_addr = from.local_addr().unwrap();
        let pools = IoPools::new(PoolOptions::default());
        let mut a = Rx::pooled(&pools, false, false);
        let mut b = Rx::pooled(&pools, false, false);

        // A holds the pools' batch, so B receives into its one buffer of its own.
        from.send_to(&[1; 10], to_held).unwrap();
        assert_eq!(batch(&mut a, held.as_raw_fd()).len(), 1);
        let run = bytes(3, 64 * 1000);
        gso_send(&from, to_busy, &run, 1000);
        let got = batch(&mut b, busy.as_raw_fd());
        assert_eq!(b.storage.hdrs.len(), 1, "B received into its own buffer");
        assert_eq!(b.truncated, 0, "nothing was cut short");
        assert!(
            got == [(from_addr, Some(to_busy.ip()), Ecn::NotEct, 1000, run)],
            "the run arrives whole in B's own buffer"
        );

        // With the batch released, B receives a run into it.
        a.release();
        b.release();
        let run = bytes(4, 64 * 1000);
        gso_send(&from, to_busy, &run, 1000);
        let got = batch(&mut b, busy.as_raw_fd());
        assert_eq!(b.storage.hdrs.len(), 32, "B received into the pools' batch");
        assert_eq!(b.truncated, 0, "nothing was cut short");
        assert!(
            got == [(from_addr, Some(to_busy.ip()), Ecn::NotEct, 1000, run)],
            "the run arrives whole in the pools' batch"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_datagram_whose_control_data_was_cut_short_is_discarded_but_not_counted_as_truncated() {
        let local = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        let read_ttl = SocketOptions {
            read_ttl: true,
            ..SocketOptions::default()
        };
        let socket = crate::socket::open(local, None, &read_ttl).unwrap();
        // The backend's own control messages fit its buffer; these, turned on by whoever made
        // the socket, push the total past it, so the kernel cuts the control data short.
        let stamps = libc::SOF_TIMESTAMPING_RX_SOFTWARE | libc::SOF_TIMESTAMPING_SOFTWARE;
        for (level, name, value) in [
            (libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1),
            (
                libc::SOL_SOCKET,
                libc::SO_TIMESTAMPING,
                stamps as libc::c_int,
            ),
            (libc::IPPROTO_IPV6, libc::IPV6_2292PKTINFO, 1),
            (libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR, 1),
        ] {
            sys::set_int(&socket, level, name, value).unwrap();
        }
        // The kernel sends IPV6_PKTINFO, IPV6_HOPLIMIT and IPV6_TCLASS, and for these
        // SCM_TIMESTAMPNS, SCM_TIMESTAMPING, IPV6_2292PKTINFO and IPV6_ORIGDSTADDR.
        let total = 2 * cmsg::space(size_of::<libc::in6_pktinfo>())
            + 2 * cmsg::space(size_of::<libc::c_int>())
            + cmsg::space(size_of::<libc::timespec>())
            + cmsg::space(size_of::<[libc::timespec; 3]>())
            + cmsg::space(size_of::<libc::sockaddr_in6>());
        assert!(total > cmsg::SPACE, "{total} bytes fit the control space");
        let to = socket.local_addr().unwrap().as_socket().unwrap();
        let sender = std::net::UdpSocket::bind(local).unwrap();
        sender.send_to(&[1; 10], to).unwrap();
        let mut ready = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live `pollfd`; the timeout only guards against a hang.
        assert_eq!(unsafe { libc::poll(&raw mut ready, 1, 20_000) }, 1);

        let mut rx = Rx::new(1, 2048, false, false);
        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 0);
        assert_eq!(rx.buffers().count(), 0);
        // The host sized the control space, not the peer the datagram.
        assert_eq!(rx.truncated, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_gro_run_with_its_hop_limit_and_a_software_rx_timestamp_keeps_its_control_data() {
        // The largest receive set the backend plans for: an IPv6 GRO run with its hop limit,
        // behind the software receive timestamp that SO_TIMESTAMPING puts in front.
        let read_ttl = SocketOptions {
            read_ttl: true,
            ..SocketOptions::default()
        };
        let local = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        let socket = crate::socket::open(local, None, &read_ttl).unwrap();
        let stamps = libc::SOF_TIMESTAMPING_RX_SOFTWARE | libc::SOF_TIMESTAMPING_SOFTWARE;
        sys::set_int(
            &socket,
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPING,
            stamps as libc::c_int,
        )
        .unwrap();
        let to = socket.local_addr().unwrap().as_socket().unwrap();
        let s6 = sender(local, 0b01);
        sys::set_int(&s6, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, 77).unwrap();
        gso_send(&s6, to, &bytes(1, 600), 200);
        await_readable(&socket);

        let mut rx = Rx::new(1, 2048, true, false);
        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 1);
        let got: Vec<_> = rx
            .buffers()
            .map(|(meta, data)| (meta.dst_ip, meta.ecn, meta.ttl, meta.stride, data.to_vec()))
            .collect();
        let loop6 = IpAddr::from(Ipv6Addr::LOCALHOST);
        assert_eq!(
            got,
            [(Some(loop6), Ecn::Ect1, Some(77), 200, bytes(1, 600))]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_datagram_that_waited_in_the_socket_is_back_dated_to_its_arrival() {
        // The largest receive set: an IPv6 GRO run with its hop limit behind the receive stamp.
        let options = SocketOptions {
            read_ttl: true,
            rx_timestamps: true,
            ..SocketOptions::default()
        };
        let local = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        let socket = crate::socket::open(local, None, &options).unwrap();
        let to = socket.local_addr().unwrap().as_socket().unwrap();
        let s6 = sender(local, 0b01);
        sys::set_int(&s6, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, 77).unwrap();
        // Receive times are not back-dated past the receive half's creation.
        let mut rx = Rx::new(1, 2048, true, true);
        let sent = Instant::now();
        gso_send(&s6, to, &bytes(1, 600), 200);
        await_readable(&socket);
        std::thread::sleep(Duration::from_millis(50));

        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 1);
        let received = Instant::now();
        let got: Vec<_> = rx
            .buffers()
            .map(|(meta, data)| (meta.rx_time.instant(), meta.ttl, meta.stride, data.to_vec()))
            .collect();
        let [(rx_time, ttl, stride, data)] = &got[..] else {
            panic!("one buffer: {got:?}");
        };
        assert_eq!((*ttl, *stride, data), (Some(77), 200, &bytes(1, 600)));
        // CLOCK_REALTIME and the monotonic clock may drift apart by a little while the datagram
        // waits.
        let slack = Duration::from_millis(5);
        assert!(
            *rx_time + slack >= sent && *rx_time < sent + Duration::from_millis(25),
            "received at {:?} after the send, not at the receive call",
            rx_time.saturating_duration_since(sent)
        );
        assert!(received.duration_since(*rx_time) >= Duration::from_millis(45));
    }

    /// Waits until `socket` has a datagram to read.
    fn await_readable(socket: &socket2::Socket) {
        let mut ready = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live `pollfd`; the timeout only guards against a hang.
        assert_eq!(unsafe { libc::poll(&raw mut ready, 1, 20_000) }, 1);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_datagrams_ttl_reaches_its_metadata() {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let socket = crate::socket::open(local, None, &SocketOptions::default()).unwrap();
        sys::set_int(&socket, libc::IPPROTO_IP, libc::IP_RECVTTL, 1).unwrap();
        let to = socket.local_addr().unwrap().as_socket().unwrap();
        let sender = std::net::UdpSocket::bind(local).unwrap();
        sender.set_ttl(77).unwrap();
        sender.send_to(&[1; 10], to).unwrap();
        await_readable(&socket);

        let mut rx = Rx::new(1, 2048, true, false);
        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 1);
        let ttls: Vec<_> = rx.buffers().map(|(meta, _)| meta.ttl).collect();
        assert_eq!(ttls, [Some(77)], "the sender's TTL, which loopback keeps");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn without_read_ttl_a_ttl_the_kernel_sends_is_not_read() {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let socket = crate::socket::open(local, None, &SocketOptions::default()).unwrap();
        // Turned on by whoever made the socket, not by the backend's options.
        sys::set_int(&socket, libc::IPPROTO_IP, libc::IP_RECVTTL, 1).unwrap();
        let to = socket.local_addr().unwrap().as_socket().unwrap();
        let sender = std::net::UdpSocket::bind(local).unwrap();
        sender.set_ttl(77).unwrap();
        sender.send_to(&[1; 10], to).unwrap();
        await_readable(&socket);

        let mut rx = Rx::new(1, 2048, false, false);
        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 1);
        let ttls: Vec<_> = rx.buffers().map(|(meta, _)| meta.ttl).collect();
        assert_eq!(ttls, [None]);
    }

    /// Returns the TTLs a socket bound to `local` with `options` reports for a datagram that
    /// `sender`, bound to `local`'s address, sends it once `prepare` has set the sender up. The
    /// receiver reads any TTL the kernel sends, so the result shows what the socket options
    /// asked the kernel for.
    fn ttls_received(
        local: SocketAddr,
        options: &SocketOptions,
        prepare: impl FnOnce(&std::net::UdpSocket),
    ) -> Vec<Option<u8>> {
        let socket = crate::socket::open(local, None, options).unwrap();
        let to = socket.local_addr().unwrap().as_socket().unwrap();
        let sender = std::net::UdpSocket::bind(local).unwrap();
        prepare(&sender);
        sender.send_to(&[1; 10], to).unwrap();
        await_readable(&socket);
        let mut rx = Rx::new(1, 2048, true, false);
        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 1);
        rx.buffers().map(|(meta, _)| meta.ttl).collect()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_ipv4_socket_reports_the_ttl_only_with_read_ttl() {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let ttl_77 = |sender: &std::net::UdpSocket| sender.set_ttl(77).unwrap();
        assert_eq!(
            ttls_received(local, &SocketOptions::default(), ttl_77),
            [None]
        );
        let read_ttl = SocketOptions {
            read_ttl: true,
            ..SocketOptions::default()
        };
        assert_eq!(ttls_received(local, &read_ttl, ttl_77), [Some(77)]);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_ipv6_socket_reports_the_hop_limit_only_with_read_ttl_and_no_ttl_for_ipv4() {
        let local = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        let hops_77 = |sender: &std::net::UdpSocket| {
            sys::set_int(sender, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, 77).unwrap();
        };
        assert_eq!(
            ttls_received(local, &SocketOptions::default(), hops_77),
            [None]
        );
        let read_ttl = SocketOptions {
            read_ttl: true,
            ..SocketOptions::default()
        };
        assert_eq!(ttls_received(local, &read_ttl, hops_77), [Some(77)]);

        // mvfst turns on only IPV6_RECVHOPLIMIT on an IPv6 socket, so the IPv4 datagrams a
        // dual-stack socket takes carry no TTL there either. Only the unspecified address takes
        // both families.
        let any = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        let socket = crate::socket::open(any, None, &read_ttl).unwrap();
        let port = socket.local_addr().unwrap().as_socket().unwrap().port();
        let sender = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sender.set_ttl(77).unwrap();
        sender
            .send_to(&[1; 10], (Ipv4Addr::LOCALHOST, port))
            .unwrap();
        await_readable(&socket);
        let mut rx = Rx::new(1, 2048, true, false);
        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 1);
        let ttls: Vec<_> = rx.buffers().map(|(meta, _)| meta.ttl).collect();
        assert_eq!(ttls, [None]);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_batch_has_the_whole_control_buffer_whatever_the_batch_before_used() {
        // The kernel shortens a header's control length to what it wrote. An IPv4 datagram on a
        // dual-stack socket takes less control data than an IPv6 one with its hop limit.
        let read_ttl = SocketOptions {
            read_ttl: true,
            ..SocketOptions::default()
        };
        let any = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        let socket = crate::socket::open(any, None, &read_ttl).unwrap();
        let port = socket.local_addr().unwrap().as_socket().unwrap().port();
        let mut rx = Rx::new(1, 2048, true, false);

        let v4 = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        v4.send_to(&[1; 10], (Ipv4Addr::LOCALHOST, port)).unwrap();
        await_readable(&socket);
        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 1);

        let v6 = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        sys::set_int(&v6, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, 77).unwrap();
        v6.send_to(&[2; 10], (Ipv6Addr::LOCALHOST, port)).unwrap();
        await_readable(&socket);
        assert_eq!(rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(), 1);
        let got: Vec<_> = rx
            .buffers()
            .map(|(meta, data)| (meta.ttl, data.to_vec()))
            .collect();
        assert_eq!(got, [(Some(77), vec![2; 10])]);
    }

    #[test]
    fn the_ttl_and_the_hop_limit_come_from_their_control_messages() {
        let parse = |level, ty, data: &[u8]| {
            let mut space = CmsgSpace::default();
            let mut enc = Encoder::new(&mut space.0);
            assert!(enc.push(libc::SOL_UDP, libc::UDP_GRO, &1200i32.to_ne_bytes()));
            assert!(enc.push(level, ty, data));
            let len = enc.len();
            Cmsgs::parse::<true, false>(&space, len).ttl
        };
        // Both arrive as ints.
        assert_eq!(
            parse(libc::IPPROTO_IP, libc::IP_TTL, &57i32.to_ne_bytes()),
            Some(57)
        );
        assert_eq!(
            parse(
                libc::IPPROTO_IPV6,
                libc::IPV6_HOPLIMIT,
                &255i32.to_ne_bytes()
            ),
            Some(255)
        );
        assert_eq!(
            parse(libc::IPPROTO_IP, libc::IP_TOS, &[2]),
            None,
            "no TTL without its control message"
        );
        assert_eq!(
            parse(libc::IPPROTO_IP, libc::IP_TTL, &[57]),
            None,
            "a TTL shorter than an int is not read"
        );
        // The kernel copies the header's one-byte field into the int, so only its low byte is
        // read, as for the traffic class.
        assert_eq!(
            parse(
                libc::IPPROTO_IP,
                libc::IP_TTL,
                &((1i32 << 8) | 200).to_ne_bytes()
            ),
            Some(200)
        );
    }

    /// The address families whose control messages a backend socket receives.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Family {
        /// IPv6: IPV6_PKTINFO, IPV6_HOPLIMIT with `read_ttl`, and IPV6_TCLASS.
        V6,
        /// IPv4 on a dual-stack socket: IPV6_PKTINFO with a mapped address, and IP_TOS. It never
        /// carries a TTL.
        Mapped,
        /// IPv4 on an IPv4 socket: IP_PKTINFO, IP_TTL with `read_ttl`, and IP_TOS.
        V4,
    }

    /// Encodes the control data that the kernel writes for one datagram to `dst` on a backend
    /// socket, in its order: UDP_GRO for a run of `gro`-byte datagrams, then the family's messages,
    /// with `ttl` where the family carries one. Returns the control space and its length.
    fn kernel_control(
        family: Family,
        dst: IpAddr,
        tos: u8,
        ttl: Option<u8>,
        gro: Option<u16>,
    ) -> (CmsgSpace, usize) {
        let int = |value: u8| i32::from(value).to_ne_bytes();
        let mut space = CmsgSpace::default();
        let mut encoder = Encoder::new(&mut space.0);
        let mut push = |level, ty, data: &[u8]| assert!(encoder.push(level, ty, data));
        if let Some(gro) = gro {
            push(libc::SOL_UDP, libc::UDP_GRO, &i32::from(gro).to_ne_bytes());
        }
        match (family, dst) {
            (Family::V4, IpAddr::V4(dst)) => {
                // struct in_pktinfo { int ipi_ifindex; in_addr ipi_spec_dst; in_addr ipi_addr; }
                let mut info = [0; 12];
                info[..4].copy_from_slice(&1i32.to_ne_bytes());
                info[4..8].copy_from_slice(&dst.octets());
                info[8..].copy_from_slice(&dst.octets());
                push(libc::IPPROTO_IP, libc::IP_PKTINFO, &info);
                if let Some(ttl) = ttl {
                    push(libc::IPPROTO_IP, libc::IP_TTL, &int(ttl));
                }
                push(libc::IPPROTO_IP, libc::IP_TOS, &[tos]);
            }
            (Family::V6 | Family::Mapped, dst) => {
                let dst = match dst {
                    IpAddr::V4(dst) => dst.to_ipv6_mapped(),
                    IpAddr::V6(dst) => dst,
                };
                // struct in6_pktinfo { in6_addr ipi6_addr; unsigned ipi6_ifindex; }
                let mut info = [0; 20];
                info[..16].copy_from_slice(&dst.octets());
                info[16..].copy_from_slice(&1u32.to_ne_bytes());
                push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &info);
                if family == Family::Mapped {
                    push(libc::IPPROTO_IP, libc::IP_TOS, &[tos]);
                } else {
                    if let Some(ttl) = ttl {
                        push(libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT, &int(ttl));
                    }
                    push(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &int(tos));
                }
            }
            (Family::V4, IpAddr::V6(_)) => panic!("an IPv4 socket has no IPv6 destination"),
        }
        let len = encoder.len();
        (space, len)
    }

    /// A software receive stamp in seconds and nanoseconds of CLOCK_REALTIME, and in nanoseconds.
    const STAMP: (i64, i64) = (1_795_302_827, 123_456_789);
    const STAMP_NS: u64 = 1_795_302_827_123_456_789;

    /// Puts the SCM_TIMESTAMPING message of a software receive stamp in front of `control`, as
    /// the kernel does, with `stamp` (seconds and nanoseconds) as its first timespec and the other
    /// two zero.
    fn stamped((control, len): (CmsgSpace, usize), (sec, nsec): (i64, i64)) -> (CmsgSpace, usize) {
        let mut stamps = [0; size_of::<[libc::timespec; 3]>()];
        stamps[..8].copy_from_slice(&sec.to_ne_bytes());
        stamps[8..16].copy_from_slice(&nsec.to_ne_bytes());
        let mut space = CmsgSpace::default();
        let mut encoder = Encoder::new(&mut space.0);
        assert!(encoder.push(libc::SOL_SOCKET, libc::SO_TIMESTAMPING, &stamps));
        let ahead = encoder.len();
        space.0[ahead..ahead + len].copy_from_slice(&control.0[..len]);
        (space, ahead + len)
    }

    #[test]
    fn the_stamped_receive_sets_of_the_backends_own_sockets_are_read_at_known_offsets() {
        let v6 = IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v4 = IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
        let known = |read_ttl: bool, (control, len): (CmsgSpace, usize)| {
            if read_ttl {
                Cmsgs::known::<true, true>(&control, len)
            } else {
                Cmsgs::known::<false, true>(&control, len)
            }
        };
        for gro in [None, Some(1200)] {
            for (family, dst) in [(Family::V6, v6), (Family::Mapped, v4), (Family::V4, v4)] {
                for read_ttl in [false, true] {
                    let at = format!("{family:?}, GRO {gro:?}, read_ttl {read_ttl}");
                    let ttl = (read_ttl && family != Family::Mapped).then_some(57);
                    let set = kernel_control(family, dst, 0b11, ttl, gro);
                    let want = Cmsgs {
                        dst_ip: Some(dst),
                        ecn: Ecn::Ce,
                        ttl,
                        gro: gro.map(usize::from),
                        stamp: STAMP_NS,
                    };
                    assert_eq!(known(read_ttl, stamped(set, STAMP)), Some(want), "{at}");
                    // The kernel sends no SCM_TIMESTAMPING for a datagram it did not stamp.
                    assert_eq!(
                        known(read_ttl, set),
                        Some(Cmsgs { stamp: 0, ..want }),
                        "{at}: without a stamp"
                    );
                }
            }
        }
    }

    #[test]
    fn the_receive_stamp_is_the_first_timespec_of_scm_timestamping_in_nanoseconds() {
        let v4 = IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
        let walk = |read_stamp: bool, (control, len): (CmsgSpace, usize)| {
            let control = &control.0[..len];
            if read_stamp {
                Cmsgs::walk::<false, true>(control).stamp
            } else {
                Cmsgs::walk::<false, false>(control).stamp
            }
        };
        let set = kernel_control(Family::V4, v4, 0, None, None);
        assert_eq!(walk(true, stamped(set, (5, 7))), 5_000_000_007);
        assert_eq!(walk(true, stamped(set, STAMP)), STAMP_NS);
        assert_eq!(
            walk(false, stamped(set, STAMP)),
            0,
            "a socket without receive stamps reads none"
        );
        assert_eq!(walk(true, set), 0, "no stamp without SCM_TIMESTAMPING");

        // SO_TIMESTAMPNS's one timespec is not the software receive stamp.
        let mut space = CmsgSpace::default();
        let mut encoder = Encoder::new(&mut space.0);
        let mut ts = [0; size_of::<libc::timespec>()];
        ts[..8].copy_from_slice(&5i64.to_ne_bytes());
        assert!(encoder.push(libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &ts));
        let len = encoder.len();
        assert_eq!(walk(true, (space, len)), 0, "SO_TIMESTAMPNS");
        // Nor is an SCM_TIMESTAMPING message too short to hold a timespec.
        let mut space = CmsgSpace::default();
        let mut encoder = Encoder::new(&mut space.0);
        assert!(encoder.push(libc::SOL_SOCKET, libc::SO_TIMESTAMPING, &ts[..8]));
        let len = encoder.len();
        assert_eq!(walk(true, (space, len)), 0, "a short message");
    }

    #[test]
    fn the_receive_sets_of_the_backends_own_sockets_are_read_at_known_offsets() {
        let v6 = IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v4 = IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
        for gro in [None, Some(1200)] {
            for (family, dst) in [(Family::V6, v6), (Family::Mapped, v4), (Family::V4, v4)] {
                for read_ttl in [false, true] {
                    let ttl = (read_ttl && family != Family::Mapped).then_some(57);
                    let (control, len) = kernel_control(family, dst, 0b11, ttl, gro);
                    let got = if read_ttl {
                        Cmsgs::known::<true, false>(&control, len)
                    } else {
                        Cmsgs::known::<false, false>(&control, len)
                    };
                    let want = Cmsgs {
                        dst_ip: Some(dst),
                        ecn: Ecn::Ce,
                        ttl,
                        gro: gro.map(usize::from),
                        stamp: 0,
                    };
                    assert_eq!(
                        got,
                        Some(want),
                        "{family:?}, GRO {gro:?}, read_ttl {read_ttl}"
                    );
                }
            }
        }

        // Only the low byte of the TTL's int is read, as the walk reads it.
        let (mut control, len) = kernel_control(Family::V6, v6, 0b11, Some(57), None);
        let at = INFO6 + DATA;
        control.0[at..at + 4].copy_from_slice(&((1i32 << 8) | 200).to_ne_bytes());
        assert_eq!(
            Cmsgs::known::<true, false>(&control, len).and_then(|cmsgs| cmsgs.ttl),
            Some(200)
        );
    }

    #[test]
    fn control_data_that_differs_from_a_known_set_in_any_header_byte_is_walked() {
        let v6 = IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v4 = IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
        for stamp in [false, true] {
            let known = |read_ttl: bool, control: &CmsgSpace, len| match (read_ttl, stamp) {
                (false, false) => Cmsgs::known::<false, false>(control, len),
                (true, false) => Cmsgs::known::<true, false>(control, len),
                (false, true) => Cmsgs::known::<false, true>(control, len),
                (true, true) => Cmsgs::known::<true, true>(control, len),
            };
            headers_that_differ_are_walked(stamp, known, v6, v4);
        }
    }

    /// The body of `control_data_that_differs_from_a_known_set_in_any_header_byte_is_walked` for
    /// the unstamped known sets, or the stamped ones with `stamp`, read by `known`.
    fn headers_that_differ_are_walked(
        stamp: bool,
        known: impl Fn(bool, &CmsgSpace, usize) -> Option<Cmsgs>,
        v6: IpAddr,
        v4: IpAddr,
    ) {
        for gro in [None, Some(1200)] {
            for (family, dst) in [(Family::V6, v6), (Family::Mapped, v4), (Family::V4, v4)] {
                for read_ttl in [false, true] {
                    let ttl = (read_ttl && family != Family::Mapped).then_some(57);
                    let set = kernel_control(family, dst, 0b11, ttl, gro);
                    let (control, len) = if stamp { stamped(set, STAMP) } else { set };
                    let at = format!("{family:?}, GRO {gro:?}, read_ttl {read_ttl}, stamp {stamp}");
                    assert!(known(read_ttl, &control, len).is_some(), "{at}");

                    // Every bit of every header: its length, level and type.
                    let mut start = 0;
                    for (_, _, data) in Decoder::new(&control.0[..len]) {
                        for byte in start..start + size_of::<libc::cmsghdr>() {
                            for bit in 0..8 {
                                let mut changed = control;
                                changed.0[byte] ^= 1 << bit;
                                assert_eq!(
                                    known(read_ttl, &changed, len),
                                    None,
                                    "{at}: bit {bit} of byte {byte}"
                                );
                            }
                        }
                        start += cmsg::space(data.len());
                    }

                    // A message in front, as SO_TIMESTAMPNS adds, or behind.
                    let stamp = [0x5a; size_of::<libc::timespec>()];
                    let mut front = CmsgSpace::default();
                    let mut encoder = Encoder::new(&mut front.0);
                    assert!(encoder.push(libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &stamp));
                    let ahead = encoder.len();
                    front.0[ahead..ahead + len].copy_from_slice(&control.0[..len]);
                    assert_eq!(known(read_ttl, &front, ahead + len), None, "{at}: in front");
                    let mut behind = control;
                    let mut encoder = Encoder::new(&mut behind.0[len..]);
                    assert!(encoder.push(libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &stamp));
                    let after = encoder.len();
                    assert_eq!(known(read_ttl, &behind, len + after), None, "{at}: behind");
                }
            }
        }
    }

    /// Lets `send` send `socket` one datagram or GRO run, receives it, and checks that its control
    /// data takes the known offsets and reads as the walk reads it, with a receive stamp when
    /// `STAMP` is set.
    fn assert_known<const TTL: bool, const STAMP: bool>(
        socket: &socket2::Socket,
        send: impl FnOnce(),
        at: &str,
    ) {
        send();
        await_readable(socket);
        let mut rx = Rx::new(1, 2048, TTL, STAMP);
        assert_eq!(
            rx.recv(socket.as_raw_fd(), &mut idle_tx()).unwrap(),
            1,
            "{at}"
        );
        #[allow(clippy::unnecessary_cast, reason = "msg_controllen is u32 on musl")]
        let len = rx.storage.hdrs[0].msg_hdr.msg_controllen as usize;
        let walked = Cmsgs::walk::<TTL, STAMP>(&rx.storage.control[0].0[..len]);
        assert_eq!(
            walked.stamp != 0,
            STAMP,
            "{at}: a stamp exactly when asked for"
        );
        assert_eq!(
            Cmsgs::known::<TTL, STAMP>(&rx.storage.control[0], len),
            Some(walked),
            "{at}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_kernel_lays_out_the_backends_receive_sets_at_the_known_offsets() {
        let loop4 = IpAddr::from(Ipv4Addr::LOCALHOST);
        let loop6 = IpAddr::from(Ipv6Addr::LOCALHOST);
        let port =
            |socket: &socket2::Socket| socket.local_addr().unwrap().as_socket().unwrap().port();
        for (read_ttl, rx_timestamps) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let options = SocketOptions {
                read_ttl,
                rx_timestamps,
                ..SocketOptions::default()
            };
            let dual = socket::open((Ipv6Addr::UNSPECIFIED, 0).into(), None, &options).unwrap();
            let v4 = socket::open((Ipv4Addr::LOCALHOST, 0).into(), None, &options).unwrap();
            for (socket, from) in [(&dual, loop6), (&dual, loop4), (&v4, loop4)] {
                let to = SocketAddr::new(from, port(socket));
                let sender = sender(SocketAddr::new(from, 0), 0b10);
                for gso in [false, true] {
                    let at = format!(
                        "{to} from {from}, read_ttl {read_ttl}, rx_timestamps {rx_timestamps}, \
                         GSO {gso}"
                    );
                    let send = || {
                        if gso {
                            gso_send(&sender, to, &bytes(1, 600), 200);
                        } else {
                            sender.send_to(&bytes(1, 64), to).unwrap();
                        }
                    };
                    match (read_ttl, rx_timestamps) {
                        (false, false) => assert_known::<false, false>(socket, send, &at),
                        (true, false) => assert_known::<true, false>(socket, send, &at),
                        (false, true) => assert_known::<false, true>(socket, send, &at),
                        (true, true) => assert_known::<true, true>(socket, send, &at),
                    }
                }
            }
        }
    }

    #[test]
    fn every_icmp_error_a_connected_socket_can_return_is_absorbed() {
        // What `udp_err` and `__udp6_lib_err` leave pending on a connected socket without
        // IP_RECVERR: the fatal unreachable codes, parameter problems, and frag-needed or packet
        // too big while path MTU discovery is on.
        for errno in [
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::EHOSTDOWN,
            libc::ENOPROTOOPT,
            libc::EACCES,
            libc::ENONET,
            libc::EPROTO,
            libc::EMSGSIZE,
            libc::EINTR,
        ] {
            let error = io::Error::from_raw_os_error(errno);
            assert!(absorbed(&error), "{error}");
        }
        assert!(!absorbed(&io::Error::from_raw_os_error(libc::EBADF)));
    }

    #[test]
    fn every_icmp_error_a_socket_with_ip_recverr_can_return_is_absorbed() {
        // With IP_RECVERR or IPV6_RECVERR, `__udp4_lib_err` and `__udp6_lib_err` leave every ICMP
        // error pending, on unconnected sockets and soft errors included: the `icmp_err_convert`
        // and `icmpv6_err_convert` codes, time exceeded (EHOSTUNREACH) and parameter problems.
        for errno in [
            libc::ENETUNREACH,
            libc::EHOSTUNREACH,
            libc::ENOPROTOOPT,
            libc::ECONNREFUSED,
            libc::EMSGSIZE,
            libc::EOPNOTSUPP,
            libc::EHOSTDOWN,
            libc::ENONET,
            libc::EACCES,
            libc::EPROTO,
        ] {
            let error = io::Error::from_raw_os_error(errno);
            assert!(absorbed(&error), "{error}");
        }
    }
}
