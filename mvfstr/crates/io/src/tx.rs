/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The transmit half of [`MmsgBackend`](crate::MmsgBackend) and
//! [`HostBackend`](crate::HostBackend).

use std::collections::VecDeque;
use std::io;
use std::mem;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::os::fd::RawFd;

use libc::c_int;
use mvfstr_proto::ConnKey;
use mvfstr_proto::DropReason;
use mvfstr_proto::Release;
use mvfstr_proto::SegmentSink;
use mvfstr_proto::SlotId;
use mvfstr_proto::Tick;
use mvfstr_proto::TxClass;
use mvfstr_proto::TxMeta;
use mvfstr_proto::TxReport;
use mvfstr_proto::TxSeqRange;
use socket2::SockAddr;

use crate::Footprint;
use crate::IoPools;
use crate::ReleaseSupport;
use crate::Reservoir;
use crate::SendError;
use crate::TxCaps;
use crate::TxCounters;
use crate::cmsg;
use crate::cmsg::CmsgSpace;
use crate::cmsg::Decoder;
use crate::cmsg::Encoder;
use crate::pool::bytes_of;
use crate::rx::icmp_error;
use crate::sys;

/// The most payload one UDP send carries over IPv4: 65,535 bytes less the IPv4 and UDP headers.
/// IPv6 allows 20 bytes more; one limit keeps dual-stack sockets simple.
const MAX_SEND_BYTES: usize = 65_507;

/// GSO sends a socket's kernel may refuse, each then taking the send's first datagram alone,
/// before the socket sends without GSO.
const GSO_REFUSALS: u8 = 3;

/// Stamped messages per sampled one on a socket that samples TX timestamps. The countdown runs as
/// each message is prepared for a call, so a message prepared again after EAGAIN, EINTR or a
/// partial accept counts again, and a sampled message that the kernel does not take does not give
/// a sample: under send-buffer pressure, fewer than one message in 1,024 sent is sampled.
const TX_STAMP_EVERY: u32 = 1024;

/// The lateness samples a transmit half keeps between reads of its reservoir.
const TX_LATENESS_SAMPLES: usize = 256;

/// The sampled messages that may wait for their TX timestamp at once; while this many wait,
/// messages do not request one, so that a message waits for every report that comes.
const AWAITING: usize = 16;

/// How far ahead of its release, in ns, a sampled message leaves to count as early: an fq qdisc
/// did not hold it.
const EARLY_NS: i64 = 100_000;

/// How far behind its release, in ns, a sampled message leaves to count as held.
const HELD_NS: i64 = 1_000_000;

/// How long after its release, in ns, a sampled message's report is looked for.
const DUE_NS: u64 = 100_000;

/// How long, in ns, a due drain that does not find a report waits before the next; the wait
/// doubles after each further one.
const RETRY_NS: u64 = 1_000_000;

/// How long after its release, in ns, a sampled message waits for its report at most; one that
/// has not come by then was lost with its datagram.
const EXPIRY_NS: u64 = 1_000_000_000;

/// SCM_TSTAMP_SND, `ee_info` of a timestamp taken as the datagram leaves for the device.
const SCM_TSTAMP_SND: u32 = 0;

/// The address a socket bound to `local` sends from without being told, in canonical form: the
/// address it is bound to when that is unicast. On a socket bound to the unspecified address, a
/// multicast address or the broadcast address, routing picks the source.
pub(crate) fn bound_source(local: SocketAddr) -> Option<IpAddr> {
    let ip = local.ip().to_canonical();
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    (!ip.is_unspecified() && !ip.is_multicast() && !broadcast).then_some(ip)
}

/// How the transmit half is sized, from [`MmsgOptions`](crate::MmsgOptions).
pub(crate) struct TxConfig {
    pub(crate) slots: u32,
    pub(crate) urgent_slots: u16,
    pub(crate) max_unsent: u32,
    pub(crate) batch: usize,
    pub(crate) connected: bool,
    pub(crate) ipv6: bool,
    /// The address the socket sends from without being told, from [`bound_source`].
    pub(crate) bound_ip: Option<IpAddr>,
    /// Whether the socket has kernel release and reports TX timestamps, so the backend samples
    /// how late messages leave.
    pub(crate) sample_tx: bool,
}

/// [`Settle::flags`]: the front message is the first datagram of a refused GSO send. If the kernel
/// takes it, GSO caused the refusal, which counts toward turning GSO off; if not, the cause was
/// something the datagrams share, such as their destination.
const REFUSED: u8 = 1;

/// [`Settle::flags`]: `prepare` picked a message for a TX timestamp, which waits for its report
/// if the kernel takes it.
const PICKED: u8 = 2;

/// The rare work of a call that the kernel accepts, beyond retiring the messages it sent, and the
/// TX timestamp sampling that `prepare` runs: one stamped message in [`TX_STAMP_EVERY`] requests
/// a software TX timestamp. The work raises flags, so that a call without any tests one byte.
struct Settle {
    /// [`REFUSED`] and [`PICKED`].
    flags: u8,
    /// Whether the socket reports TX timestamps.
    sample_tx: bool,
    /// Whether sampling pauses: [`AWAITING`] sampled messages wait for their reports, one waits
    /// after a refused sampled send, or sampling stopped for good.
    full: bool,
    /// Stamped messages until the next sampled one, that one included.
    until_sample: u32,
    /// The message picked in this call.
    picked: Option<Picked>,
}

/// A message picked for a TX timestamp.
struct Picked {
    conn: ConnKey,
    /// The number of its first datagram.
    seq: u64,
    release: Tick,
}

impl Settle {
    fn new(sample_tx: bool) -> Self {
        Self {
            flags: 0,
            sample_tx,
            full: false,
            until_sample: TX_STAMP_EVERY,
            picked: None,
        }
    }

    /// Starts the countdown again and, if the socket reports TX timestamps and sampling does not
    /// pause, requests one for `msg`, released at `release`, whose control data `enc` writes.
    #[cold]
    #[inline(never)]
    fn pick(&mut self, enc: &mut Encoder<'_>, msg: &Msg, release: Tick) {
        self.until_sample = TX_STAMP_EVERY;
        if self.sample_tx && !self.full {
            let tx_software = libc::SOF_TIMESTAMPING_TX_SOFTWARE.to_ne_bytes();
            let requested = enc.push(libc::SOL_SOCKET, libc::SO_TIMESTAMPING, &tx_software);
            debug_assert!(
                requested,
                "a TX timestamp request does not fit in the control space"
            );
            if requested {
                self.picked = Some(Picked {
                    conn: msg.conn,
                    seq: msg.tx.start,
                    release,
                });
                self.flags |= PICKED;
            }
        }
    }

    /// Forgets the message picked in a call, and returns it.
    fn unpick(&mut self) -> Option<Picked> {
        self.flags &= !PICKED;
        self.picked.take()
    }
}

/// A slot lent to a sink.
struct Lent {
    slot: u32,
    /// The length of the slice lent.
    len: u16,
    /// Whether it counts against the connection's urgent quota.
    counted: bool,
}

/// One message for `sendmmsg`: a GSO run, or part of one, from one connection.
struct Msg {
    conn: ConnKey,
    dst: SocketAddr,
    src_ip: Option<IpAddr>,
    tos: u8,
    segment_size: u16,
    segments: u16,
    bytes: u32,
    tx: TxSeqRange,
    release: Release,
}

pub(crate) struct Tx {
    caps: TxCaps,
    /// The most segments one send carries: the socket's limit, or 1 once GSO is off.
    max_segments: u16,
    /// GSO sends the kernel refused and then took as single datagrams.
    gso_refusals: u8,
    connected: bool,
    ipv6: bool,
    /// The address the socket sends from without being told: a message from it needs no control
    /// message to pick its source.
    bound_ip: Option<IpAddr>,
    batch: usize,
    urgent_slots: usize,
    max_unsent: usize,
    slot_size: usize,
    /// The most slots the pool grows to.
    max_slots: usize,
    /// The pools it grows from, if any.
    pools: Option<IoPools>,
    /// The bytes it drew from the pools' budget to grow, which go back when it drops.
    drawn: usize,
    /// Every slot's bytes, `slot_size` each.
    pool: Box<[u8]>,
    /// The datagram length in each slot that holds one.
    lens: Box<[u16]>,
    /// Where in `pool` the datagram of each slot that holds one starts: at the slot's start, or
    /// where the datagram of the slot before ends when both are in one run, so that a run's
    /// datagrams lie back to back.
    starts: Box<[usize]>,
    /// The free slots, the next to lend last. Slots given back together keep the order of their
    /// datagrams, the first of them to be lent first, so that a run built on them takes slots that
    /// follow each other and its datagrams lie back to back.
    free: Vec<u32>,
    /// The slot lent by `next_segment`, until `end_segment`.
    lent: Option<Lent>,
    /// The slots of the open run, ended but not yet closed by `end_run`.
    open: Vec<u32>,
    queue: VecDeque<Msg>,
    /// The bytes of the queued messages.
    queued_bytes: usize,
    /// The slots of the queued messages, in queue order, after `held` slots of messages that
    /// left the queue but whose run's datagrams still queued may lie in them.
    queued: VecDeque<u32>,
    /// The slots at the front of `queued` that wait to go back.
    held: usize,
    reports: Vec<(ConnKey, TxReport)>,
    blocked: bool,
    /// Urgent slots each connection took since the backend began refusing it data.
    urgent_taken: Vec<(ConnKey, u16)>,
    /// The connection of the last sink, and its bytes in queued messages and its open run. Until a
    /// lend that the bound would refuse sums them and sets `unsent_exact`, `unsent` holds an upper
    /// bound instead: the bytes of every queued message and of the open run.
    sink_conn: Option<ConnKey>,
    unsent: usize,
    unsent_exact: bool,
    // Scratch for building one `sendmmsg` call; the headers point into the other three.
    hdrs: Vec<libc::mmsghdr>,
    iovs: Vec<libc::iovec>,
    /// The iovecs of each message of the call.
    msg_iovs: Vec<usize>,
    names: Vec<SockAddr>,
    control: Vec<CmsgSpace>,
    counters: TxCounters,
    settle: Settle,
    /// The lowest key the kernel may give the next sampled message it takes: OPT_ID numbers the
    /// messages that request a timestamp from 0.
    next_key: u32,
    /// The keys that sampled messages the kernel refused may have taken since the count was last
    /// exact: the kernel takes a message's key before some of its checks, such as those of a GSO
    /// send, and keeps it when they refuse the message. The next sampled message it takes has a
    /// key from `next_key` to `next_key + slack`.
    slack: u32,
    /// Whether the message in `awaiting` was sampled alone after a refused sampled send. Keys are
    /// exact until the kernel refuses a sampled send. After that, messages are not sampled until
    /// every message sampled before the refusal has had its report or has stopped waiting, and
    /// then one is sampled alone: older reports have lower keys, so a report with a key in its
    /// range is its own, and that key makes the count exact again. If it stops waiting without
    /// its report, the socket stops sampling for good, so that a sample is recorded only for the
    /// message its report belongs to.
    lone: bool,
    /// Whether sampling stopped for good.
    stopped: bool,
    /// The key and release of each sampled message the kernel took that waits for its TX
    /// timestamp, oldest first.
    awaiting: VecDeque<(u32, Tick)>,
    /// CLOCK_MONOTONIC time, in ns, before which a due drain does not read, after one that did
    /// not find a report, and the wait after the next that does not.
    retry_at: u64,
    retry_ns: u64,
    /// How late sampled messages with a kernel release left, in µs.
    lateness: Reservoir,
    /// Whether the socket queues errors (IP_RECVERR or IPV6_RECVERR).
    error_queue: bool,
    /// Errors read from the socket's error queue, by either half, one per queued error: the ICMP
    /// errors the kernel queues on a socket with IP_RECVERR, and the local error it also queues
    /// for a send it refuses with EMSGSIZE, which that send's report already covers. TX timestamp
    /// reports are not errors and do not count.
    pub(crate) icmp_errors: u64,
    /// Errors that the next calls fail with, without reaching the kernel; 0 lets a call reach it.
    #[cfg(test)]
    injected: VecDeque<i32>,
    /// The clock reads `send` made, for tests that count them.
    #[cfg(test)]
    clock_reads: u64,
    /// Control data that the next error-queue reads return instead of the kernel's, for every
    /// read while there is any.
    #[cfg(test)]
    injected_reports: VecDeque<Vec<u8>>,
    /// The error-queue reads made, by either half, those that found the queue empty included, for
    /// tests that count them.
    #[cfg(test)]
    pub(crate) errqueue_reads: usize,
    /// The SCM_TXTIME stamp of each message of each call that reached the kernel.
    #[cfg(test)]
    stamps_sent: Vec<Vec<Option<u64>>>,
    /// The iovecs of each message of each call that reached the kernel.
    #[cfg(test)]
    iovecs_sent: Vec<Vec<usize>>,
    /// The level and type of the control messages of each message of each call that reached the
    /// kernel.
    #[cfg(test)]
    cmsgs_sent: Vec<Vec<Vec<(c_int, c_int)>>>,
    /// The queued messages that sums of one connection's unsent bytes inspected, for tests that
    /// count them.
    #[cfg(test)]
    inspected: usize,
}

impl Tx {
    pub(crate) fn new(caps: TxCaps, config: TxConfig) -> Self {
        let slot_size = usize::from(caps.max_datagram);
        let slots = config.slots as usize;
        // A call takes at most one message per slot.
        let messages = config.batch.min(slots);
        Self {
            max_segments: caps.max_segments.max(1),
            gso_refusals: 0,
            caps,
            connected: config.connected,
            ipv6: config.ipv6,
            bound_ip: config.bound_ip,
            batch: config.batch,
            urgent_slots: usize::from(config.urgent_slots),
            max_unsent: config.max_unsent as usize,
            slot_size,
            max_slots: slots,
            pools: None,
            drawn: 0,
            pool: vec![0; slots * slot_size].into_boxed_slice(),
            lens: vec![0; slots].into_boxed_slice(),
            starts: vec![0; slots].into_boxed_slice(),
            free: (0..config.slots).rev().collect(),
            lent: None,
            open: Vec::with_capacity(slots),
            queue: VecDeque::with_capacity(slots),
            queued_bytes: 0,
            queued: VecDeque::with_capacity(slots),
            held: 0,
            reports: Vec::new(),
            blocked: false,
            urgent_taken: Vec::new(),
            sink_conn: None,
            unsent: 0,
            unsent_exact: false,
            hdrs: Vec::with_capacity(messages),
            iovs: Vec::with_capacity(slots),
            msg_iovs: Vec::with_capacity(messages),
            names: Vec::with_capacity(messages),
            control: vec![CmsgSpace::default(); messages],
            counters: TxCounters::default(),
            settle: Settle::new(config.sample_tx),
            next_key: 0,
            slack: 0,
            lone: false,
            stopped: false,
            awaiting: VecDeque::with_capacity(if config.sample_tx { AWAITING } else { 0 }),
            retry_at: 0,
            retry_ns: RETRY_NS,
            lateness: Reservoir::new(if config.sample_tx {
                TX_LATENESS_SAMPLES
            } else {
                0
            }),
            error_queue: false,
            icmp_errors: 0,
            #[cfg(test)]
            injected: VecDeque::new(),
            #[cfg(test)]
            clock_reads: 0,
            #[cfg(test)]
            injected_reports: VecDeque::new(),
            #[cfg(test)]
            errqueue_reads: 0,
            #[cfg(test)]
            stamps_sent: Vec::new(),
            #[cfg(test)]
            iovecs_sent: Vec::new(),
            #[cfg(test)]
            cmsgs_sent: Vec::new(),
            #[cfg(test)]
            inspected: 0,
        }
    }

    /// Creates the transmit half of a socket whose slots come from `pools`: it starts at their
    /// start slots and grows from their budget, to `config`'s slots at most.
    pub(crate) fn pooled(caps: TxCaps, config: TxConfig, pools: &IoPools) -> Self {
        let start = pools
            .options()
            .tx_start
            .clamp(u32::from(config.urgent_slots) + 1, config.slots);
        let max_slots = config.slots as usize;
        let mut tx = Self::new(
            caps,
            TxConfig {
                slots: start,
                ..config
            },
        );
        tx.max_slots = max_slots;
        tx.pools = Some(pools.clone());
        tx
    }

    /// Grows a pool with pools toward twice its slots, at most to its maximum, by as many slots
    /// as their budget covers, and draws what it grew by from the budget. Returns whether it grew.
    /// No slot may be lent; the pool may move, as it holds no pointer between calls.
    pub(crate) fn grow(&mut self) -> bool {
        let Some(pools) = &self.pools else {
            return false;
        };
        debug_assert!(self.lent.is_none(), "the pool grew with a slot lent");
        let slots = self.lens.len();
        let now = self.bytes_at(slots);
        let left = pools.tx_budget_left();
        let mut target = (2 * slots).min(self.max_slots);
        if self.bytes_at(target) - now > left {
            // The bytes grow with the slots, so search for the most the budget covers.
            let (mut covered, mut beyond) = (slots, target);
            while beyond - covered > 1 {
                let mid = covered + (beyond - covered) / 2;
                if self.bytes_at(mid) - now <= left {
                    covered = mid;
                } else {
                    beyond = mid;
                }
            }
            target = covered;
        }
        let bytes = self.bytes_at(target) - now;
        if target == slots || !pools.draw(bytes) {
            return false;
        }
        self.drawn += bytes;
        self.resize(target);
        true
    }

    /// Returns the bytes of a pool of `slots` slots and the arrays they size, as
    /// [`footprint`](Self::footprint) counts them.
    fn bytes_at(&self, slots: usize) -> usize {
        let per_slot = self.slot_size
            + size_of::<u16>()
            + size_of::<usize>()
            + 3 * size_of::<u32>()
            + size_of::<Msg>()
            + size_of::<libc::iovec>();
        let per_message = size_of::<libc::mmsghdr>()
            + size_of::<usize>()
            + size_of::<SockAddr>()
            + size_of::<CmsgSpace>();
        slots * per_slot + self.batch.min(slots) * per_message
    }

    /// Gives the pool `slots` slots, more than it has, the new ones free and lent first, and the
    /// arrays they size the capacity for them, exactly.
    fn resize(&mut self, slots: usize) {
        fn longer<T: Copy + Default>(old: &[T], len: usize) -> Box<[T]> {
            let mut new = vec![T::default(); len].into_boxed_slice();
            new[..old.len()].copy_from_slice(old);
            new
        }
        let old = self.lens.len();
        let messages = self.batch.min(slots);
        self.pool = longer(&self.pool, slots * self.slot_size);
        self.lens = longer(&self.lens, slots);
        self.starts = longer(&self.starts, slots);
        self.free.reserve_exact(slots - self.free.len());
        self.free.extend((old as u32..slots as u32).rev());
        self.open.reserve_exact(slots - self.open.len());
        self.queue.reserve_exact(slots - self.queue.len());
        self.queued.reserve_exact(slots - self.queued.len());
        self.iovs.reserve_exact(slots - self.iovs.len());
        self.hdrs.reserve_exact(messages - self.hdrs.len());
        self.msg_iovs.reserve_exact(messages - self.msg_iovs.len());
        self.names.reserve_exact(messages - self.names.len());
        self.control.reserve_exact(messages - self.control.len());
        self.control.resize(messages, CmsgSpace::default());
    }

    /// Returns the bytes the transmit half holds in its slots and the arrays they size.
    pub(crate) fn footprint(&self) -> Footprint {
        let lateness = bytes_of::<i64>(if self.settle.sample_tx {
            TX_LATENESS_SAMPLES
        } else {
            0
        });
        let arrays = [
            bytes_of::<u16>(self.lens.len()),
            bytes_of::<usize>(self.starts.len()),
            bytes_of::<u32>(self.free.capacity()),
            bytes_of::<u32>(self.open.capacity()),
            bytes_of::<Msg>(self.queue.capacity()),
            bytes_of::<u32>(self.queued.capacity()),
            bytes_of::<libc::mmsghdr>(self.hdrs.capacity()),
            bytes_of::<libc::iovec>(self.iovs.capacity()),
            bytes_of::<usize>(self.msg_iovs.capacity()),
            bytes_of::<SockAddr>(self.names.capacity()),
            bytes_of::<CmsgSpace>(self.control.capacity()),
            bytes_of::<(u32, Tick)>(self.awaiting.capacity()),
            lateness,
        ];
        Footprint {
            tx_pool: self.pool.len(),
            tx_side: arrays.iter().sum(),
            largest: arrays.into_iter().fold(self.pool.len(), usize::max),
            ..Footprint::default()
        }
    }

    /// Marks the socket as one that queues errors, so that the receive half and a send that fails
    /// with an ICMP error drain its error queue, and every drain reads to the end of it. Only for
    /// one: on a socket without an error queue, such as a Unix datagram socket, a read of the error
    /// queue takes an ordinary datagram.
    pub(crate) fn with_error_queue(mut self, queues_errors: bool) -> Self {
        self.error_queue = queues_errors;
        self
    }

    /// Returns whether the socket queues errors, so that the receive half and a send that fails
    /// with an ICMP error drain its error queue.
    pub(crate) fn queues_errors(&self) -> bool {
        self.error_queue
    }

    pub(crate) fn caps(&self) -> &TxCaps {
        &self.caps
    }

    pub(crate) fn set_send_buffer(&mut self, bytes: usize) {
        self.caps.send_buffer = bytes;
    }

    pub(crate) fn blocked(&self) -> bool {
        self.blocked
    }

    /// Returns the datagrams of the queued messages, saturating at `u32::MAX`.
    pub(crate) fn queued_datagrams(&self) -> u32 {
        u32::try_from(self.queued.len() - self.held).unwrap_or(u32::MAX)
    }

    /// Sends every queued message it can. Returns the datagrams handed to the kernel.
    pub(crate) fn send(&mut self, fd: BorrowedFd<'_>) -> u32 {
        let mut sent = 0;
        while !self.queue.is_empty() {
            let n = self.prepare();
            let result = self.sendmmsg(fd, n);
            self.counters.calls += 1;
            match result {
                Ok(accepted) => {
                    self.counters.messages += accepted as u64;
                    if accepted > 0 {
                        self.counters.messages_per_call[messages_per_call_bucket(accepted)] += 1;
                        self.count_lateness(accepted);
                    }
                    // A later message failed, and `sendmmsg` lost its error: the loop sends again
                    // from that message.
                    if accepted < n {
                        self.counters.tx_partial += 1;
                    }
                    if let Some(first) = self.queue.front()
                        && self
                            .queue
                            .iter()
                            .take(accepted)
                            .any(|msg| msg.conn != first.conn)
                    {
                        self.counters.multi_connection_calls += 1;
                    }
                    let mut slots = 0;
                    for _ in 0..accepted {
                        let (segments, datagrams) = self.retire_front(Retire::Flushed);
                        slots += segments;
                        sent += datagrams;
                    }
                    self.give_back(slots);
                    if self.settle.flags != 0 {
                        self.settle_call(accepted);
                    }
                }
                Err(e) => {
                    if e.raw_os_error() == Some(libc::ENOBUFS) {
                        self.counters.tx_enobufs += 1;
                    }
                    self.counters.send_errors[bucket(&e) as usize] += 1;
                    if self.settle.flags & PICKED != 0 {
                        self.refused_pick();
                    }
                    match e {
                        e if e.kind() == io::ErrorKind::Interrupted => {}
                        // After EAGAIN the rest stays queued until the socket is writable.
                        e if e.kind() == io::ErrorKind::WouldBlock => {
                            self.blocked = true;
                            return sent;
                        }
                        // A GSO send the kernel refuses goes again as single datagrams. Once the
                        // kernel has taken the first datagram of a few such sends, every send
                        // does, those already queued included.
                        e if matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL))
                            && self.queue.front().is_some_and(|msg| msg.segments > 1) =>
                        {
                            self.counters.gso_retries += 1;
                            self.settle.flags |= REFUSED;
                            self.split(1);
                        }
                        // `sendmmsg` reports an error only for the first message it was given.
                        e => {
                            self.settle.flags &= !REFUSED;
                            let (segments, _) = self.retire_front(match did_not_leave(&e) {
                                Some(reason) => Retire::Dropped(reason),
                                None => Retire::Unknown,
                            });
                            self.give_back(segments);
                            // The error queue holds a copy of the ICMP error this send took, or
                            // its own EMSGSIZE, which keeps the socket reported until it is read.
                            if icmp_error(&e) {
                                self.drain_queue(fd.as_raw_fd());
                            }
                        }
                    }
                }
            }
        }
        self.blocked = false;
        self.urgent_taken.clear();
        sent
    }

    /// Does the work that the flags of [`Settle`] mark for a call that the kernel accepted,
    /// `accepted` messages long, after it retired them.
    #[cold]
    #[inline(never)]
    fn settle_call(&mut self, accepted: usize) {
        if let Some(picked) = self.settle.picked.take() {
            match self
                .queue
                .iter()
                .position(|msg| msg.conn == picked.conn && msg.tx.start == picked.seq)
            {
                // The kernel took it, as it left the queue.
                None => {
                    self.lone = self.slack != 0;
                    debug_assert!(!self.lone || self.awaiting.is_empty(), "sampled alone");
                    self.awaiting.push_back((self.next_key, picked.release));
                    self.next_key = self.next_key.wrapping_add(1);
                }
                // The kernel refused it, the first message it did not take.
                Some(0) => self.slack = self.slack.saturating_add(1),
                // The kernel stopped before it.
                Some(_) => {}
            }
            self.pause_sampling();
        }
        self.settle.flags &= !PICKED;
        if accepted > 0 && self.settle.flags & REFUSED != 0 {
            self.settle.flags &= !REFUSED;
            self.gso_refusals += 1;
            if self.gso_refusals == GSO_REFUSALS {
                self.max_segments = 1;
                self.counters.gso_disabled += 1;
                self.split(self.queue.len());
            }
        }
    }

    /// Forgets the message picked in a call that failed. The failure is the front message's, so
    /// the kernel may have taken the key of a picked front message.
    #[cold]
    #[inline(never)]
    fn refused_pick(&mut self) {
        if let Some(picked) = self.settle.unpick()
            && self
                .queue
                .front()
                .is_some_and(|msg| msg.conn == picked.conn && msg.tx.start == picked.seq)
        {
            self.slack = self.slack.saturating_add(1);
            self.pause_sampling();
        }
    }

    /// Pauses sampling while [`AWAITING`] sampled messages wait, while any waits after a refused
    /// sampled send, and for good once sampling stopped.
    fn pause_sampling(&mut self) {
        self.settle.full = self.stopped
            || self.awaiting.len() == AWAITING
            || (self.slack != 0 && !self.awaiting.is_empty());
    }

    /// Sends the `n` messages `prepare` built in one call.
    fn sendmmsg(&mut self, fd: BorrowedFd<'_>, n: usize) -> io::Result<usize> {
        #[cfg(test)]
        if let Some(errno) = self.injected.pop_front()
            && errno != 0
        {
            return Err(io::Error::from_raw_os_error(errno));
        }
        #[cfg(test)]
        self.stamps_sent.push(
            self.control
                .iter()
                .zip(&self.hdrs[..n])
                .map(|(control, hdr)| {
                    Decoder::new(&control.0[..hdr.msg_hdr.msg_controllen])
                        .find(|&(level, ty, _)| (level, ty) == (libc::SOL_SOCKET, sys::SCM_TXTIME))
                        .map(|(_, _, data)| u64::from_ne_bytes(data.try_into().unwrap()))
                })
                .collect(),
        );
        #[cfg(test)]
        self.iovecs_sent.push(
            self.hdrs[..n]
                .iter()
                .map(|hdr| hdr.msg_hdr.msg_iovlen)
                .collect(),
        );
        #[cfg(test)]
        self.cmsgs_sent.push(
            self.control
                .iter()
                .zip(&self.hdrs[..n])
                .map(|(control, hdr)| {
                    Decoder::new(&control.0[..hdr.msg_hdr.msg_controllen])
                        .map(|(level, ty, _)| (level, ty))
                        .collect()
                })
                .collect(),
        );
        // SAFETY: `prepare` pointed every header at names, iovecs, control data and slot bytes
        // owned by `self`, and these do not change until the call returns.
        unsafe { sys::sendmmsg(fd.as_raw_fd(), &mut self.hdrs[..n]) }
    }

    /// Counts each of the first `accepted` queued messages that carries a release by how late it
    /// reached the kernel, from one clock reading taken only if one of them does.
    fn count_lateness(&mut self, accepted: usize) {
        // Sockets without release support carry only messages sent as soon as possible.
        if matches!(self.caps.release, ReleaseSupport::None) {
            return;
        }
        let mut ticks = self
            .queue
            .iter()
            .take(accepted)
            .filter_map(|msg| match msg.release {
                Release::At(tick) => Some(tick.0),
                Release::Asap => None,
            })
            .peekable();
        if ticks.peek().is_none() {
            return;
        }
        let read = sys::monotonic_ns();
        #[cfg(test)]
        {
            self.clock_reads += 1;
        }
        for tick in ticks {
            self.counters.release_lateness[lateness_bucket(read, tick)] += 1;
        }
    }

    /// Reads entries of the socket's error queue with [`read_error`](Self::read_error), with
    /// CLOCK_REALTIME and CLOCK_MONOTONIC read as `clocks` nanoseconds, or read once an entry
    /// arrives when `None`. After each entry it reads on only while a message that waits is due:
    /// the report of one that is not has likely not come, and one that came early wakes the socket
    /// again. On a socket that queues errors it reads to the end: taking an entry with an ICMP
    /// error behind it sets the socket's pending error again, which the next send would fail with
    /// until that error is read. Returns whether it read an entry.
    fn drain(&mut self, fd: BorrowedFd<'_>, mut clocks: Option<(u64, u64)>) -> bool {
        let mut read = false;
        while self.read_error(fd.as_raw_fd(), &mut clocks).is_ok() {
            read = true;
            if self.error_queue {
                continue;
            }
            let (_, monotonic) = *clocks.get_or_insert_with(read_clocks);
            match self.awaiting.front() {
                Some(&(_, release)) if release.0.saturating_add(DUE_NS) <= monotonic => {}
                _ => break,
            }
        }
        read
    }

    /// Reads one entry of the socket's error queue, which both halves read only through this, and
    /// hands it on by the origin of its extended error: a timestamping report to the sampled
    /// message that waits for it, and any other entry, an ICMP error or a local one, to
    /// [`icmp_errors`](Self::icmp_errors). CLOCK_REALTIME and CLOCK_MONOTONIC are `clocks`
    /// nanoseconds, read into it once a report needs them. Fails with EAGAIN once the queue is
    /// empty.
    fn read_error(&mut self, fd: RawFd, clocks: &mut Option<(u64, u64)>) -> io::Result<()> {
        let mut control = CmsgSpace::default();
        let len = self.read_entry(fd, &mut control)?;
        let ErrorEntry::Timestamping(report) = error_entry(&control.0[..len]) else {
            self.icmp_errors += 1;
            return Ok(());
        };
        let (realtime, monotonic) = *clocks.get_or_insert_with(read_clocks);
        if let Some((key, departure)) = report
            && let Some(release) = self.take_awaiting(key)
        {
            // The departure in the release's clock, CLOCK_MONOTONIC.
            let departure = departure.wrapping_sub(realtime).wrapping_add(monotonic);
            let lateness = departure.wrapping_sub(release.0) as i64;
            self.lateness.offer(lateness / 1000);
            if lateness < -EARLY_NS {
                self.counters.txtime_early += 1;
            } else if lateness > HELD_NS {
                self.counters.txtime_held += 1;
            }
        }
        Ok(())
    }

    /// Stops the wait of the sampled message whose report has `key`, and returns its release.
    /// A report whose key does not match a message that waits, such as the late report of one that
    /// stopped waiting, gives `None`.
    fn take_awaiting(&mut self, key: u32) -> Option<Tick> {
        if self.lone {
            let &(low, release) = self.awaiting.front()?;
            if key.wrapping_sub(low) > self.slack {
                return None;
            }
            self.next_key = key.wrapping_add(1);
            self.slack = 0;
            self.lone = false;
            self.awaiting.clear();
            self.pause_sampling();
            return Some(release);
        }
        let at = self.awaiting.iter().position(|&(k, _)| k == key)?;
        let (_, release) = self.awaiting.remove(at)?;
        self.pause_sampling();
        Some(release)
    }

    /// Reads the socket's error queue when it can hold TX timestamps, at least one entry and on
    /// while a sampled message that waits is due, so that a report that arrived cannot wake the
    /// socket again once its receive queue is empty. A read restarts the wait of the due drain.
    pub(crate) fn drain_errors(&mut self, fd: BorrowedFd<'_>) {
        if self.settle.sample_tx && self.drain(fd, None) {
            self.retry_at = 0;
            self.retry_ns = RETRY_NS;
        }
    }

    /// Reads every entry of the socket's error queue, for the receive half of a socket that queues
    /// errors, which a queued entry keeps reported readable until it is read, and for a send that
    /// failed with an ICMP error. Does nothing on a socket that does not queue errors. A read
    /// restarts the wait of the due drain, as in [`drain_errors`](Self::drain_errors).
    pub(crate) fn drain_queue(&mut self, fd: RawFd) {
        if !self.error_queue {
            return;
        }
        let mut clocks = None;
        let mut read = false;
        while self.read_error(fd, &mut clocks).is_ok() {
            read = true;
        }
        if read {
            self.retry_at = 0;
            self.retry_ns = RETRY_NS;
        }
    }

    /// Reads the error queue once the oldest sampled message that waits for its report was released
    /// long enough ago for the report to have come.
    #[inline]
    pub(crate) fn drain_due(&mut self, fd: BorrowedFd<'_>) {
        if !self.awaiting.is_empty() {
            self.drain_due_at(fd, sys::monotonic_ns());
        }
    }

    /// [`Tx::drain_due`] at CLOCK_MONOTONIC `now`, in nanoseconds.
    #[cold]
    #[inline(never)]
    fn drain_due_at(&mut self, fd: BorrowedFd<'_>, now: u64) {
        // A message stops waiting only after a read that empties the queue, so that a report that
        // came finds its message.
        if let Some(&(_, release)) = self.awaiting.front()
            && release.0.saturating_add(DUE_NS) <= now
            && (now >= self.retry_at || release.0.saturating_add(EXPIRY_NS) < now)
        {
            if self.drain(fd, None) {
                self.retry_ns = RETRY_NS;
            } else {
                self.retry_at = now.saturating_add(self.retry_ns);
                self.retry_ns = self.retry_ns.saturating_mul(2);
            }
        }
        while let Some(&(_, release)) = self.awaiting.front()
            && release.0.saturating_add(EXPIRY_NS) < now
        {
            self.awaiting.pop_front();
            // Its report may still come, with a key that the next message sampled alone may have.
            if mem::take(&mut self.lone) {
                self.stopped = true;
                self.counters.txtime_sampling_stopped += 1;
            }
            self.pause_sampling();
            self.retry_at = 0;
            self.retry_ns = RETRY_NS;
        }
    }

    /// Reads one entry of the socket's error queue into `control`, and returns the length of its
    /// control data.
    fn read_entry(&mut self, fd: RawFd, control: &mut CmsgSpace) -> io::Result<usize> {
        #[cfg(test)]
        {
            self.errqueue_reads += 1;
            if let Some(report) = self.injected_reports.pop_front() {
                control.0[..report.len()].copy_from_slice(&report);
                return Ok(report.len());
            }
        }
        sys::recv_error(fd, &mut control.0)
    }

    /// Makes the next stamped message the sampled one, for tests of the backends.
    #[cfg(test)]
    pub(crate) fn sample_next(&mut self) {
        self.settle.until_sample = 1;
    }

    /// Returns whether the socket reports TX timestamps, for tests of the backends.
    #[cfg(test)]
    pub(crate) fn samples_tx(&self) -> bool {
        self.settle.sample_tx
    }

    /// Returns the transmit lateness sampled since the reservoir was last cleared.
    pub(crate) fn lateness(&mut self) -> &mut Reservoir {
        &mut self.lateness
    }

    pub(crate) fn take_counters(&mut self) -> TxCounters {
        mem::take(&mut self.counters)
    }

    pub(crate) fn drain_reports(&mut self, mut f: impl FnMut(ConnKey, TxReport)) {
        for (conn, report) in self.reports.drain(..) {
            f(conn, report);
        }
    }

    /// Starts a sink for `conn`, with every queued message's bytes as the bound on its own.
    fn begin_sink(&mut self, conn: ConnKey) {
        self.sink_conn = Some(conn);
        self.unsent = self.queued_bytes;
        self.unsent_exact = false;
    }

    /// Returns whether `len` more bytes would take the sink's connection past `max_unsent`,
    /// summing the connection's own bytes into `unsent` the first time the bound would refuse.
    fn over_max_unsent(&mut self, conn: ConnKey, len: usize) -> bool {
        if self.unsent + len <= self.max_unsent {
            return false;
        }
        if !self.unsent_exact {
            self.count_unsent(conn);
        }
        self.unsent + len > self.max_unsent
    }

    /// Makes `unsent` exact: replaces every queued message's bytes in it with `conn`'s own.
    #[cold]
    #[inline(never)]
    fn count_unsent(&mut self, conn: ConnKey) {
        #[cfg(test)]
        {
            self.inspected += self.queue.len();
        }
        debug_assert_eq!(
            self.queue
                .iter()
                .map(|msg| msg.bytes as usize)
                .sum::<usize>(),
            self.queued_bytes,
            "queued_bytes"
        );
        let own: usize = self
            .queue
            .iter()
            .filter(|msg| msg.conn == conn)
            .map(|msg| msg.bytes as usize)
            .sum();
        self.unsent = self.unsent - self.queued_bytes + own;
        self.unsent_exact = true;
    }

    fn lend(
        &mut self,
        fd: BorrowedFd<'_>,
        conn: ConnKey,
        max_len: u16,
        class: TxClass,
    ) -> Option<(SlotId, &mut [u8])> {
        self.abandon_lent(conn);
        if !self.has_room(class) && !self.blocked {
            // A pool with budget left grows rather than send early.
            self.grow();
            if !self.has_room(class) {
                self.send(fd);
            }
        }
        let len = max_len.min(self.caps.max_datagram);
        // Data waits after EAGAIN until the backlog leaves, and while the connection has
        // `max_unsent` bytes built but not sent. Urgent segments may still queue, a few per
        // connection.
        let refusing = self.blocked || self.over_max_unsent(conn, usize::from(len));
        if refusing && (class == TxClass::Data || self.urgent_taken(conn) >= self.urgent_slots) {
            return None;
        }
        if !self.has_room(class) {
            return None;
        }
        let slot = self.free.pop()?;
        let counted = refusing;
        if counted {
            match self.urgent_taken.iter_mut().find(|(key, _)| *key == conn) {
                Some((_, taken)) => *taken += 1,
                None => self.urgent_taken.push((conn, 1)),
            }
        }
        self.lent = Some(Lent { slot, len, counted });
        // A segment in the slot after the open run's last starts where that one's datagram ends.
        // It still ends inside its own slot: no datagram is longer than a slot, so the run's
        // datagrams before it fill no more than their own slots.
        let start = match self.open.last() {
            Some(&last) if last + 1 == slot => {
                self.starts[last as usize] + usize::from(self.lens[last as usize])
            }
            _ => slot as usize * self.slot_size,
        };
        self.starts[slot as usize] = start;
        Some((
            SlotId(slot),
            &mut self.pool[start..start + usize::from(len)],
        ))
    }

    fn urgent_taken(&self, conn: ConnKey) -> usize {
        self.urgent_taken
            .iter()
            .find(|(key, _)| *key == conn)
            .map_or(0, |&(_, taken)| usize::from(taken))
    }

    /// Puts a lent slot that was not ended back in the pool, and gives back its urgent quota.
    fn abandon_lent(&mut self, conn: ConnKey) {
        let Some(lent) = self.lent.take() else {
            return;
        };
        self.free.push(lent.slot);
        if lent.counted
            && let Some((_, taken)) = self.urgent_taken.iter_mut().find(|(key, _)| *key == conn)
        {
            *taken = taken.saturating_sub(1);
        }
    }

    /// Returns whether a free slot is left for `class`: data leaves `urgent_slots` behind.
    fn has_room(&self, class: TxClass) -> bool {
        match class {
            TxClass::Urgent => !self.free.is_empty(),
            TxClass::Data => self.free.len() > self.urgent_slots,
        }
    }

    fn end_segment(&mut self, conn: ConnKey, len: u16) {
        if len == 0 {
            self.abandon_lent(conn);
            return;
        }
        let Some(lent) = self.lent.take() else {
            return;
        };
        let len = len.min(lent.len);
        self.lens[lent.slot as usize] = len;
        self.unsent += usize::from(len);
        self.open.push(lent.slot);
    }

    /// Ends a sink: a lent slot returns to the pool; so do the slots of a run never closed,
    /// whose datagrams cannot be sent without their metadata.
    fn end_sink(&mut self, conn: ConnKey) {
        self.abandon_lent(conn);
        if !self.open.is_empty() {
            debug_assert!(
                std::thread::panicking(),
                "a sink was dropped with an open run of {} segments",
                self.open.len()
            );
            self.free.extend(self.open.drain(..).rev());
        }
    }

    fn end_run(&mut self, fd: BorrowedFd<'_>, conn: ConnKey, meta: TxMeta) {
        let segments = self.open.len() as u64;
        debug_assert_eq!(u64::from(meta.segments), segments, "TxMeta::segments");
        debug_assert_eq!(meta.tx.end - meta.tx.start, segments, "TxMeta::tx");
        if let Some(&first) = self.open.first() {
            debug_assert_eq!(
                meta.segment_size, self.lens[first as usize],
                "TxMeta::segment_size"
            );
        }
        // Without release support connections do not build ahead (their build horizon is 0), so
        // every run is sent as soon as possible.
        debug_assert!(
            meta.release == Release::Asap || self.caps.release != ReleaseSupport::None,
            "TxMeta::release {:?} on a backend without release support",
            meta.release
        );
        if !meta.sealed {
            // Unsealed bytes must never leave, and these did not.
            for &slot in &self.open {
                self.unsent -= usize::from(self.lens[slot as usize]);
            }
            self.free.extend(self.open.drain(..).rev());
            self.report(
                conn,
                TxReport::Dropped {
                    tx: meta.tx,
                    reason: DropReason::Error,
                },
            );
            return;
        }
        // Cut the run into GSO sends: each send's segment size is its first segment's length,
        // and a send ends after a shorter segment, before a longer one, at the kernel's segment
        // limit, or before it would carry more than one UDP datagram can.
        let max_segments = self.max_segments;
        let mut next = meta.tx.start;
        let mut i = 0;
        while i < self.open.len() {
            let size = self.lens[self.open[i] as usize];
            let mut last = size;
            let mut count = 1;
            let mut bytes = usize::from(size);
            i += 1;
            while i < self.open.len() {
                let len = self.lens[self.open[i] as usize];
                if count == max_segments
                    || last < size
                    || len > size
                    || bytes + usize::from(len) > MAX_SEND_BYTES
                {
                    break;
                }
                last = len;
                count += 1;
                bytes += usize::from(len);
                i += 1;
            }
            self.queue.push_back(Msg {
                conn,
                dst: meta.dst,
                src_ip: meta.src_ip,
                tos: meta.tos,
                segment_size: size,
                segments: count,
                bytes: bytes as u32,
                tx: TxSeqRange {
                    start: next,
                    end: next + u64::from(count),
                },
                release: meta.release,
            });
            self.queued_bytes += bytes;
            next += u64::from(count);
        }
        self.queued.extend(self.open.drain(..));
        if self.queue.len() >= self.batch && !self.blocked {
            self.send(fd);
        }
    }

    /// Replaces each of the first `messages` queued messages with one message per datagram, in
    /// order. The queue does not grow past its capacity, the pool's slots, as every message holds
    /// at least one.
    fn split(&mut self, messages: usize) {
        let rest = self.queue.len() - messages;
        let mut slots = 0;
        for _ in 0..messages {
            let msg = self
                .queue
                .pop_front()
                .expect("should hold the messages to split");
            for i in 0..msg.segments {
                let len = self.lens[self.queued[self.held + slots] as usize];
                let start = msg.tx.start + u64::from(i);
                self.queue.push_back(Msg {
                    segment_size: len,
                    segments: 1,
                    bytes: u32::from(len),
                    tx: TxSeqRange {
                        start,
                        end: start + 1,
                    },
                    ..msg
                });
                slots += 1;
            }
        }
        self.queue.rotate_left(rest);
    }

    /// Queues a report, merging a `Flushed` that continues the previous one.
    fn report(&mut self, conn: ConnKey, report: TxReport) {
        if let (Some((last_conn, TxReport::Flushed { tx: last })), TxReport::Flushed { tx }) =
            (self.reports.last_mut(), report)
            && *last_conn == conn
            && last.end == tx.start
        {
            last.end = tx.end;
            return;
        }
        self.reports.push((conn, report));
    }

    /// Builds the headers for the first messages of the queue, at most `batch`; returns how
    /// many.
    fn prepare(&mut self) -> usize {
        let n = self.queue.len().min(self.batch);
        debug_assert!(
            self.iovs.capacity() >= self.lens.len()
                && self.names.capacity() >= n
                && self.control.len() >= n,
            "a call's iovecs, names or control space do not hold its slots and messages"
        );
        self.iovs.clear();
        self.msg_iovs.clear();
        self.names.clear();
        self.hdrs.clear();
        // The iovecs and names are complete before any header points into them; neither
        // reallocates, since their capacities are the pool's slots and the batch. Each stretch of
        // a message's datagrams that lie back to back takes one iovec, so the kernel copies a
        // GSO send's payload in a few long copies rather than one short copy per datagram.
        let mut slots = self.queued.range(self.held..);
        for msg in self.queue.iter().take(n) {
            let first = self.iovs.len();
            let mut end = usize::MAX;
            for &slot in slots.by_ref().take(usize::from(msg.segments)) {
                let start = self.starts[slot as usize];
                let len = usize::from(self.lens[slot as usize]);
                match self.iovs.last_mut() {
                    Some(last) if start == end => last.iov_len += len,
                    _ => self.iovs.push(libc::iovec {
                        iov_base: self.pool[start..].as_mut_ptr().cast(),
                        iov_len: len,
                    }),
                }
                end = start + len;
            }
            self.msg_iovs.push(self.iovs.len() - first);
            if !self.connected {
                self.names.push(SockAddr::from(msg.dst));
            }
        }
        let mut iov = 0;
        for (i, (msg, control)) in self.queue.iter().zip(&mut self.control).take(n).enumerate() {
            let mut hdr = sys::empty_mmsghdr();
            if let Some(name) = self.names.get(i) {
                hdr.msg_hdr.msg_name = name.as_ptr().cast_mut().cast();
                hdr.msg_hdr.msg_namelen = name.len();
            }
            hdr.msg_hdr.msg_iov = self.iovs[iov..].as_mut_ptr();
            hdr.msg_hdr.msg_iovlen = self.msg_iovs[i] as _;
            iov += self.msg_iovs[i];
            let len = encode_cmsgs(
                &mut control.0,
                msg,
                self.ipv6,
                self.bound_ip,
                &mut self.settle,
            );
            if len > 0 {
                hdr.msg_hdr.msg_control = control.0.as_mut_ptr().cast();
                hdr.msg_hdr.msg_controllen = len as _;
            }
            self.hdrs.push(hdr);
        }
        n
    }

    /// Retires the front message and reports what became of it, leaving its slots in `queued` for
    /// [`Tx::give_back`]; returns its segments and the datagrams handed to the kernel.
    fn retire_front(&mut self, how: Retire) -> (usize, u32) {
        let Some(msg) = self.queue.pop_front() else {
            return (0, 0);
        };
        self.queued_bytes -= msg.bytes as usize;
        if !self.unsent_exact || Some(msg.conn) == self.sink_conn {
            self.unsent -= msg.bytes as usize;
        }
        let sent = match how {
            Retire::Flushed => {
                self.report(msg.conn, TxReport::Flushed { tx: msg.tx });
                u32::from(msg.segments)
            }
            Retire::Dropped(reason) => {
                self.report(msg.conn, TxReport::Dropped { tx: msg.tx, reason });
                0
            }
            Retire::Unknown => 0,
        };
        (usize::from(msg.segments), sent)
    }

    /// Gives back the slots of the `slots` segments just retired and those held before, the first
    /// of them to be lent first. A datagram of a run may lie partly in the slots of the run's
    /// datagrams before it, so the slots of the first queued message's run before that message
    /// that its datagrams may reach stay held until it leaves the queue.
    fn give_back(&mut self, slots: usize) {
        let retired = self.held + slots;
        let mut back = retired;
        if let Some(&queued) = self.queued.get(retired) {
            let reach = self.starts[queued as usize];
            let mut next = queued;
            while back > 0 {
                let slot = self.queued[back - 1];
                let end = self.starts[slot as usize] + usize::from(self.lens[slot as usize]);
                let same_run = next == slot + 1 && self.starts[next as usize] == end;
                if !same_run || (slot as usize + 1) * self.slot_size <= reach {
                    break;
                }
                back -= 1;
                next = slot;
            }
        }
        self.free.extend(self.queued.drain(..back).rev());
        self.held = retired - back;
    }
}

impl Drop for Tx {
    /// Gives what the pool grew by back to its pools' budget, for the other pools to grow from.
    fn drop(&mut self) {
        if let Some(pools) = &self.pools {
            pools.refund(self.drawn);
        }
    }
}

/// What became of a message that left the queue.
enum Retire {
    /// The kernel accepted it.
    Flushed,
    /// It certainly did not leave.
    Dropped(DropReason),
    /// It may have left: it is not reported, so its packets stay in flight and loss detection
    /// recovers them.
    Unknown,
}

/// Returns CLOCK_REALTIME and CLOCK_MONOTONIC, in nanoseconds.
fn read_clocks() -> (u64, u64) {
    (sys::realtime_ns(), sys::monotonic_ns())
}

/// What an error-queue entry reports, by the origin (`ee_origin`) of its extended error.
#[cfg_attr(test, derive(Debug, PartialEq))]
enum ErrorEntry {
    /// A timestamping report (SO_EE_ORIGIN_TIMESTAMPING): the key and the departure, in
    /// nanoseconds of CLOCK_REALTIME, of a software TX timestamp, or `None` for a report without
    /// both.
    Timestamping(Option<(u32, u64)>),
    /// Any other entry: an ICMP or ICMPv6 error, or a local error. An entry whose extended error
    /// did not fit its control data, which the kernel puts last, is one too.
    Error,
}

/// Returns what the error-queue entry with `control` reports. An ICMP error's control data may
/// hold the receive stamp of the packet that carried it, so the origin, not a stamp, tells a TX
/// timestamp apart.
fn error_entry(control: &[u8]) -> ErrorEntry {
    let word = |data: &[u8], at: usize| {
        data.get(at..at + 4)
            .and_then(|word| word.try_into().ok())
            .map(u32::from_ne_bytes)
    };
    let (mut timestamping, mut key, mut departure) = (false, None, 0);
    for (level, ty, data) in Decoder::new(control) {
        match (level, ty) {
            (libc::SOL_SOCKET, libc::SCM_TIMESTAMPING) => {
                departure = cmsg::timestamping_ns(data);
            }
            // struct sock_extended_err { u32 ee_errno; u8 ee_origin, ee_type, ee_code, ee_pad;
            // u32 ee_info; u32 ee_data; }, which IP_RECVERR or IPV6_RECVERR carries.
            (libc::SOL_IP, libc::IP_RECVERR) | (libc::SOL_IPV6, libc::IPV6_RECVERR)
                if data.get(4) == Some(&libc::SO_EE_ORIGIN_TIMESTAMPING) =>
            {
                timestamping = true;
                if word(data, 0) == Some(libc::ENOMSG as u32)
                    && word(data, 8) == Some(SCM_TSTAMP_SND)
                {
                    key = word(data, 12);
                }
            }
            _ => {}
        }
    }
    if !timestamping {
        return ErrorEntry::Error;
    }
    ErrorEntry::Timestamping(key.map(|key| (key, departure)).filter(|&(_, at)| at != 0))
}

/// Returns the bucket of a failed send's errno, as mvfst's `errnoToSocketErrorType` maps it.
fn bucket(error: &io::Error) -> SendError {
    match error.raw_os_error() {
        Some(libc::EAGAIN) => SendError::Again,
        Some(libc::EINVAL) => SendError::Inval,
        Some(libc::EMSGSIZE) => SendError::MsgSize,
        Some(libc::ENOBUFS) => SendError::NoBufs,
        Some(libc::ENOMEM) => SendError::NoMem,
        _ => SendError::Other,
    }
}

/// Returns the drop reason for a send error that proves the datagram did not leave, as the kernel
/// refused it before handing anything to a device, or `None` when the error leaves this uncertain.
fn did_not_leave(error: &io::Error) -> Option<DropReason> {
    match error.raw_os_error()? {
        // A qdisc dropped the datagram, which UDP reports as ENOBUFS only on a socket with
        // IP_RECVERR (`MmsgOptions::recv_errors`), or the kernel could not allocate it.
        libc::ENOBUFS | libc::ENOMEM => Some(DropReason::LocalQueue),
        // Bad arguments, size or GSO checks, routing and address errors, netfilter refusals,
        // and a pending ICMP error that the failed send consumed, which a connected socket or one
        // with IP_RECVERR can have.
        libc::EINVAL
        | libc::EMSGSIZE
        | libc::EIO
        | libc::EAFNOSUPPORT
        | libc::EADDRNOTAVAIL
        | libc::EDESTADDRREQ
        | libc::ENOTCONN
        | libc::EACCES
        | libc::EPERM
        | libc::ENETUNREACH
        | libc::EHOSTUNREACH
        | libc::ECONNREFUSED
        | libc::EBADF
        | libc::ENOTSOCK
        | libc::EOPNOTSUPP
        | libc::EFAULT => Some(DropReason::Error),
        _ => None,
    }
}

/// The inclusive upper edges, in nanoseconds, of every bucket of
/// [`TxCounters::release_lateness`] but the last.
const LATENESS_EDGES_NS: [u64; 7] = [0, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000];

/// Returns the bucket of [`TxCounters::release_lateness`] for a message released at `tick` and
/// handed to the kernel at the clock reading `read`, both in nanoseconds of CLOCK_MONOTONIC.
fn lateness_bucket(read: u64, tick: u64) -> usize {
    let late = read.saturating_sub(tick);
    LATENESS_EDGES_NS.partition_point(|&edge| edge < late)
}

/// Returns the bucket of [`TxCounters::messages_per_call`] for a call that accepted `messages`, at
/// least one.
fn messages_per_call_bucket(messages: usize) -> usize {
    messages.max(1).ilog2().min(7) as usize
}

/// Writes a message's control data: UDP_SEGMENT for a GSO send, its TOS byte, its source
/// address unless it is `bound_ip`, and its release, counting it toward the TX timestamp samples
/// of `settle`. Returns the length.
fn encode_cmsgs(
    buf: &mut [u8],
    msg: &Msg,
    ipv6_socket: bool,
    bound_ip: Option<IpAddr>,
    settle: &mut Settle,
) -> usize {
    let mut enc = Encoder::new(buf);
    if msg.segments > 1 {
        enc.push(
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            &msg.segment_size.to_ne_bytes(),
        );
    }
    // IPv4 destinations, mapped ones on a dual-stack socket included, take IPv4 control
    // messages; the kernel ignores IPV6_TCLASS for them.
    let ipv4_path = !ipv6_socket || msg.dst.ip().to_canonical().is_ipv4();
    // The backend zeroes the socket's own TOS and traffic class, so TOS 0 does not need a control
    // message.
    if msg.tos != 0 {
        let tos = c_int::from(msg.tos).to_ne_bytes();
        if ipv4_path {
            enc.push(libc::IPPROTO_IP, libc::IP_TOS, &tos);
        } else {
            enc.push(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &tos);
        }
    }
    if let Some(src) = msg.src_ip
        && Some(src.to_canonical()) != bound_ip
    {
        push_source(&mut enc, ipv4_path, src);
    }
    // One stamp covers the whole GSO send, as one release covers the run.
    if let Release::At(tick) = msg.release {
        let stamped = enc.push(libc::SOL_SOCKET, sys::SCM_TXTIME, &tick.0.to_ne_bytes());
        debug_assert!(stamped, "SCM_TXTIME does not fit in the control space");
        settle.until_sample -= 1;
        if settle.until_sample == 0 {
            settle.pick(&mut enc, msg, tick);
        }
    }
    enc.len()
}

/// Appends the control message that picks the source address: `in_pktinfo` with
/// `ipi_spec_dst` on the IPv4 path, `in6_pktinfo` otherwise. Interface 0 lets routing choose.
fn push_source(enc: &mut Encoder<'_>, ipv4_path: bool, src: IpAddr) {
    match (ipv4_path, src.to_canonical()) {
        (true, IpAddr::V4(src)) => {
            let mut info = [0u8; 12];
            info[4..8].copy_from_slice(&src.octets());
            enc.push(libc::IPPROTO_IP, libc::IP_PKTINFO, &info);
        }
        (_, src) => {
            let src = match src {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            let mut info = [0u8; 20];
            info[..16].copy_from_slice(&src.octets());
            enc.push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &info);
        }
    }
}

/// The [`SegmentSink`] of [`MmsgBackend`](crate::MmsgBackend) and
/// [`HostBackend`](crate::HostBackend) for one connection.
pub struct MmsgSink<'a> {
    tx: &'a mut Tx,
    fd: BorrowedFd<'a>,
    conn: ConnKey,
}

impl<'a> MmsgSink<'a> {
    pub(crate) fn new(tx: &'a mut Tx, fd: BorrowedFd<'a>, conn: ConnKey) -> Self {
        tx.begin_sink(conn);
        Self { tx, fd, conn }
    }
}

impl Drop for MmsgSink<'_> {
    fn drop(&mut self) {
        self.tx.end_sink(self.conn);
    }
}

impl SegmentSink for MmsgSink<'_> {
    fn next_segment(&mut self, max_len: u16, class: TxClass) -> Option<(SlotId, &mut [u8])> {
        self.tx.lend(self.fd, self.conn, max_len, class)
    }

    fn end_segment(&mut self, len: u16) {
        self.tx.end_segment(self.conn, len);
    }

    fn end_run(&mut self, meta: TxMeta) {
        self.tx.end_run(self.fd, self.conn, meta);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;
    use std::net::UdpSocket;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;
    use std::panic;
    use std::panic::AssertUnwindSafe;
    use std::time::Duration;
    use std::time::Instant;

    use mvfstr_proto::ClockEpoch;
    use mvfstr_proto::PathId;
    use socket2::Domain;
    use socket2::SockRef;
    use socket2::Socket;
    use socket2::Type;

    use super::*;
    use crate::PoolOptions;

    /// Returns a 44-segment GSO send to `dst` from `src` with a DSCP and ECN byte.
    fn gso_msg(dst: SocketAddr, src: IpAddr, release: Release) -> Msg {
        Msg {
            conn: ConnKey {
                index: 1,
                generation: 1,
            },
            dst,
            src_ip: Some(src),
            tos: 0x2e << 2 | 0b10,
            segment_size: 1452,
            segments: 44,
            bytes: 44 * 1452,
            tx: TxSeqRange { start: 0, end: 44 },
            release,
        }
    }

    fn decoded(
        msg: &Msg,
        ipv6_socket: bool,
        bound_ip: Option<IpAddr>,
    ) -> Vec<(c_int, c_int, Vec<u8>)> {
        let mut space = CmsgSpace::default();
        let len = encode_cmsgs(
            &mut space.0,
            msg,
            ipv6_socket,
            bound_ip,
            &mut Settle::new(false),
        );
        Decoder::new(&space.0[..len])
            .map(|(level, ty, data)| (level, ty, data.to_vec()))
            .collect()
    }

    #[test]
    fn a_release_time_goes_as_an_scm_txtime_stamp_beside_the_other_control_messages() {
        const SCM_TXTIME: c_int = 61;
        let tick = 1_795_302_827_123_456_789u64;
        let v4 = (
            false,
            SocketAddr::from((Ipv4Addr::new(10, 77, 2, 2), 6666)),
            IpAddr::from(Ipv4Addr::new(10, 77, 1, 1)),
            (libc::IPPROTO_IP, libc::IP_TOS),
            (libc::IPPROTO_IP, libc::IP_PKTINFO),
        );
        let v6 = (
            true,
            SocketAddr::from((Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2), 6666)),
            IpAddr::from(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO),
        );
        // IPv6 with every control message is the largest set a message carries.
        for (ipv6_socket, dst, src, tos, pktinfo) in [v4, v6] {
            let stamped = decoded(
                &gso_msg(dst, src, Release::At(Tick(tick))),
                ipv6_socket,
                None,
            );
            let kinds: Vec<(c_int, c_int)> = stamped.iter().map(|&(l, t, _)| (l, t)).collect();
            assert_eq!(
                kinds,
                vec![
                    (libc::SOL_UDP, libc::UDP_SEGMENT),
                    tos,
                    pktinfo,
                    (libc::SOL_SOCKET, SCM_TXTIME),
                ],
                "{dst}"
            );
            assert_eq!(stamped[3].2, tick.to_ne_bytes(), "a u64 of nanoseconds");

            let asap = decoded(&gso_msg(dst, src, Release::Asap), ipv6_socket, None);
            assert_eq!(asap, stamped[..3], "Asap adds no stamp: {dst}");
        }
    }

    #[test]
    fn a_socket_sends_without_being_told_only_from_the_unicast_address_it_is_bound_to() {
        let at = |ip: IpAddr| bound_source(SocketAddr::new(ip, 6666));
        let v4 = Ipv4Addr::new(10, 77, 1, 1);
        let v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        assert_eq!(at(v4.into()), Some(v4.into()));
        assert_eq!(at(v6.into()), Some(v6.into()));
        assert_eq!(
            at(Ipv6Addr::LOCALHOST.into()),
            Some(Ipv6Addr::LOCALHOST.into())
        );
        assert_eq!(
            at(v4.to_ipv6_mapped().into()),
            Some(v4.into()),
            "a mapped address"
        );
        // The kernel picks the source of a socket bound to these by routing.
        for ip in [
            IpAddr::from(Ipv4Addr::UNSPECIFIED),
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().into(),
            Ipv4Addr::BROADCAST.into(),
            Ipv4Addr::BROADCAST.to_ipv6_mapped().into(),
            Ipv4Addr::new(239, 1, 1, 1).into(),
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).into(),
        ] {
            assert_eq!(at(ip), None, "{ip}");
        }
    }

    #[test]
    fn a_message_from_the_address_the_socket_is_bound_to_does_not_pick_its_source() {
        let peer = Ipv4Addr::new(10, 77, 2, 2);
        let v4_dst = SocketAddr::from((peer, 6666));
        let mapped_dst = SocketAddr::from((peer.to_ipv6_mapped(), 6666));
        let v4_src = Ipv4Addr::new(10, 77, 1, 1);
        let v6_dst = SocketAddr::from((Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2), 6666));
        let v6_src = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let pktinfo = |kinds: &[(c_int, c_int, Vec<u8>)]| {
            kinds
                .iter()
                .filter(|&&(level, ty, _)| {
                    (level, ty) == (libc::IPPROTO_IP, libc::IP_PKTINFO)
                        || (level, ty) == (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                })
                .count()
        };
        // (socket, destination, source of the message, address the socket is bound to)
        let cases = [
            (false, v4_dst, IpAddr::V4(v4_src), Some(IpAddr::V4(v4_src))),
            (true, v6_dst, IpAddr::V6(v6_src), Some(IpAddr::V6(v6_src))),
            // A dual-stack socket bound to a mapped address keeps it in canonical form.
            (
                true,
                mapped_dst,
                IpAddr::V6(v4_src.to_ipv6_mapped()),
                Some(IpAddr::V4(v4_src)),
            ),
            (
                true,
                mapped_dst,
                IpAddr::V4(v4_src),
                Some(IpAddr::V4(v4_src)),
            ),
        ];
        for (ipv6_socket, dst, src, bound) in cases {
            let msg = gso_msg(dst, src, Release::Asap);
            assert_eq!(
                pktinfo(&decoded(&msg, ipv6_socket, bound)),
                0,
                "{src} bound to {bound:?}"
            );
            assert_eq!(
                pktinfo(&decoded(&msg, ipv6_socket, None)),
                1,
                "{src} on a wildcard socket"
            );
        }
        let other = Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3)));
        let msg = gso_msg(v6_dst, IpAddr::V6(v6_src), Release::Asap);
        assert_eq!(
            pktinfo(&decoded(&msg, true, other)),
            1,
            "a socket bound elsewhere"
        );
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "SCM_TXTIME")]
    fn a_release_stamp_that_does_not_fit_the_control_space_is_a_bug() {
        let msg = gso_msg(
            SocketAddr::from((Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2), 6666)),
            IpAddr::from(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            Release::At(Tick(1)),
        );
        // One byte short of the 112 bytes the full IPv6 set takes: an unstamped run would leave
        // at once, ahead of the connection's runs still waiting in fq.
        let mut buf = [0u8; 111];
        encode_cmsgs(&mut buf, &msg, true, None, &mut Settle::new(false));
    }

    #[test]
    fn one_stamped_message_in_1024_requests_a_software_tx_timestamp_and_the_others_do_not() {
        let dst = SocketAddr::from((Ipv4Addr::new(10, 77, 2, 2), 6666));
        let src = IpAddr::from(Ipv4Addr::new(10, 77, 1, 1));
        let requests = |on: bool| {
            let mut settle = Settle::new(on);
            let mut stamped = 0;
            let mut requested = Vec::new();
            for k in 0..3200 {
                // Every third message leaves as soon as possible, and does not count.
                let release = if k % 3 == 2 {
                    Release::Asap
                } else {
                    stamped += 1;
                    Release::At(Tick(1))
                };
                let mut space = CmsgSpace::default();
                let msg = gso_msg(dst, src, release);
                let len = encode_cmsgs(&mut space.0, &msg, false, None, &mut settle);
                let requests: Vec<Vec<u8>> = Decoder::new(&space.0[..len])
                    .filter(|&(level, ty, _)| {
                        (level, ty) == (libc::SOL_SOCKET, libc::SO_TIMESTAMPING)
                    })
                    .map(|(_, _, data)| data.to_vec())
                    .collect();
                if !requests.is_empty() {
                    let tx_software = libc::SOF_TIMESTAMPING_TX_SOFTWARE.to_ne_bytes();
                    assert_eq!(requests, [tx_software.to_vec()], "message {k}");
                    requested.push(stamped);
                }
            }
            requested
        };
        assert_eq!(
            requests(true),
            [1024, 2048],
            "the 1,024th and 2,048th stamped messages"
        );
        assert!(requests(false).is_empty(), "a socket without TX timestamps");
    }

    /// Returns a transmit half whose GSO sends hold at most `max_segments` segments, with
    /// `release`.
    fn tx(max_segments: u16, release: ReleaseSupport) -> Tx {
        configured(
            max_segments,
            release,
            TxConfig {
                slots: 64,
                urgent_slots: 4,
                max_unsent: 128 * 1024,
                batch: 64,
                connected: false,
                ipv6: false,
                bound_ip: None,
                sample_tx: false,
            },
        )
    }

    /// Returns a transmit half whose GSO sends hold at most `max_segments` segments, with
    /// `release`, sized by `config`.
    fn configured(max_segments: u16, release: ReleaseSupport, config: TxConfig) -> Tx {
        let caps = TxCaps {
            max_segments,
            max_datagram: 1500,
            gro: true,
            ecn: true,
            pktinfo: true,
            release,
            send_buffer: 212_992,
        };
        Tx::new(caps, config)
    }

    /// Queues one sealed run of datagrams of `lens` bytes to `dst`, sent as soon as possible.
    fn queue_run(tx: &mut Tx, fd: BorrowedFd<'_>, conn: ConnKey, dst: SocketAddr, lens: &[u16]) {
        queue_run_with(tx, fd, conn, dst, None, TxClass::Data, lens, Release::Asap);
    }

    /// Queues one sealed run of datagrams of `lens` bytes to `dst`, with `release`.
    fn queue_released(
        tx: &mut Tx,
        fd: BorrowedFd<'_>,
        conn: ConnKey,
        dst: SocketAddr,
        lens: &[u16],
        release: Release,
    ) {
        queue_run_with(tx, fd, conn, dst, None, TxClass::Data, lens, release);
    }

    /// Queues a run as [`queue_run`] does, from `src_ip` and of `class`.
    fn queue_run_as(
        tx: &mut Tx,
        fd: BorrowedFd<'_>,
        conn: ConnKey,
        dst: SocketAddr,
        src_ip: Option<IpAddr>,
        class: TxClass,
        lens: &[u16],
    ) {
        queue_run_with(tx, fd, conn, dst, src_ip, class, lens, Release::Asap);
    }

    /// Queues one sealed run of datagrams of `lens` bytes to `dst`, from `src_ip`, of `class` and
    /// with `release`.
    #[allow(clippy::too_many_arguments)]
    fn queue_run_with(
        tx: &mut Tx,
        fd: BorrowedFd<'_>,
        conn: ConnKey,
        dst: SocketAddr,
        src_ip: Option<IpAddr>,
        class: TxClass,
        lens: &[u16],
        release: Release,
    ) {
        tx.begin_sink(conn);
        for (i, &len) in lens.iter().enumerate() {
            let (_, slot) = tx.lend(fd, conn, len, class).expect("a slot");
            slot.fill(i as u8);
            tx.end_segment(conn, len);
        }
        tx.end_run(
            fd,
            conn,
            TxMeta {
                path: PathId(0),
                dst,
                src_ip,
                tos: 0,
                segment_size: lens[0],
                segments: lens.len() as u16,
                release,
                class,
                tx: TxSeqRange {
                    start: 0,
                    end: lens.len() as u64,
                },
                sealed: true,
            },
        );
        tx.end_sink(conn);
    }

    /// Returns a transmit half without release support whose GSO sends hold at most four
    /// segments, with `slots` slots of which four are urgent, `batch` messages per call, and a
    /// connected socket if `connected`.
    fn sized(slots: u32, batch: usize, connected: bool) -> Tx {
        configured(
            4,
            ReleaseSupport::None,
            TxConfig {
                slots,
                urgent_slots: 4,
                max_unsent: 128 * 1024,
                batch,
                connected,
                ipv6: false,
                bound_ip: None,
                sample_tx: false,
            },
        )
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn queued_datagrams_counts_each_queued_datagram_until_a_send_takes_or_drops_it() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        // Twelve slots for data, and a call of three messages.
        let mut tx = sized(16, 3, false);
        let conn = ConnKey {
            index: 7,
            generation: 1,
        };
        queue_run(&mut tx, fd, conn, to, &[100; 3]);
        assert_eq!(tx.queue.len(), 1);
        assert_eq!(tx.queued_datagrams(), 3, "one GSO send of three datagrams");

        // Sends of four and one make three messages, which fill the call.
        queue_run(&mut tx, fd, conn, to, &[100; 5]);
        assert_eq!(
            tx.queued_datagrams(),
            0,
            "the batch-full send took all eight"
        );

        queue_run(&mut tx, fd, conn, to, &[100; 6]);
        assert_eq!(tx.queued_datagrams(), 6, "sends of four and two");
        // The seventh slot of the next run finds only the urgent slots free, so lending it sends
        // the six queued datagrams first.
        queue_run(&mut tx, fd, conn, to, &[100; 7]);
        assert_eq!(
            tx.queued_datagrams(),
            7,
            "the pool-full send took the earlier six, and the run's own seven wait"
        );
        assert_eq!(tx.queued.len(), 7);

        // An IPv6 destination on an IPv4 socket fails with EAFNOSUPPORT. Its message fills the
        // call: the kernel takes the two before it, then refuses it.
        let unreachable = SocketAddr::from((Ipv6Addr::LOCALHOST, 9));
        queue_run(&mut tx, fd, conn, unreachable, &[100; 2]);
        assert_eq!(
            tx.queued_datagrams(),
            0,
            "the refused send left the queue with its datagrams, which were never sent"
        );
        let mut buf = [0; 200];
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        for _ in 0..21 {
            peer.recv(&mut buf).expect("a datagram");
        }
    }

    /// Sends 1,000-byte datagrams on `socket` until its send buffer is full.
    fn fill(socket: &UnixDatagram) {
        loop {
            match socket.send(&[0; 1000]) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => panic!("filling the send buffer: {e}"),
            }
        }
    }

    /// Reads `n` datagrams from `peer`.
    fn read(peer: &UnixDatagram, n: usize) {
        let mut buf = [0; 2000];
        for _ in 0..n {
            peer.recv(&mut buf).expect("a datagram");
        }
    }

    /// Sends until the queue is empty, reading every datagram `peer` has before each send; returns
    /// the datagrams sent.
    fn send_all(tx: &mut Tx, fd: BorrowedFd<'_>, peer: &UnixDatagram) -> u32 {
        peer.set_nonblocking(true).unwrap();
        let mut buf = [0; 4000];
        let mut sent = 0;
        for _ in 0..100 {
            while peer.recv(&mut buf).is_ok() {}
            sent += tx.send(fd);
            if !tx.blocked() {
                break;
            }
        }
        peer.set_nonblocking(false).unwrap();
        assert!(!tx.blocked(), "the queue does not leave");
        sent
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn queued_datagrams_keeps_what_an_eagain_leaves_and_counts_a_split_gso_send_per_datagram() {
        // A Unix datagram stays charged to the sender's SO_SNDBUF until the peer reads it, so a
        // socket whose buffer is full meets EAGAIN, and each datagram the peer reads makes room for
        // one more of the same size; loopback UDP never returns EAGAIN.
        let (socket, peer) = UnixDatagram::pair().unwrap();
        SockRef::from(&socket).set_send_buffer_size(1).unwrap();
        socket.set_nonblocking(true).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let mut tx = sized(64, 64, true);
        let conn = ConnKey {
            index: 9,
            generation: 1,
        };
        // A connected socket ignores the destination.
        let to = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        fill(&socket);
        for _ in 0..5 {
            queue_run(&mut tx, fd, conn, to, &[1000]);
        }
        assert_eq!(tx.queued_datagrams(), 5);
        assert_eq!(tx.send(fd), 0);
        assert!(tx.blocked());
        assert_eq!(
            tx.queued_datagrams(),
            5,
            "EAGAIN keeps every datagram queued"
        );

        read(&peer, 2);
        assert_eq!(tx.send(fd), 2, "room for two");
        assert!(tx.blocked());
        assert_eq!(
            tx.queued_datagrams(),
            3,
            "the call took two before the EAGAIN"
        );

        assert_eq!(send_all(&mut tx, fd, &peer), 3);
        assert_eq!(tx.queued_datagrams(), 0);

        // A refused GSO send goes again as single datagrams, which then meet EAGAIN.
        queue_run(&mut tx, fd, conn, to, &[1000; 3]);
        assert_eq!(tx.queue.len(), 1);
        fill(&socket);
        tx.injected.push_back(libc::EIO);
        assert_eq!(tx.send(fd), 0);
        assert!(tx.blocked());
        assert_eq!(
            tx.queue.len(),
            3,
            "the GSO send split into single datagrams"
        );
        assert_eq!(tx.queued_datagrams(), 3, "the same three datagrams");

        assert_eq!(send_all(&mut tx, fd, &peer), 3);
        assert_eq!(tx.queued_datagrams(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_gso_send_refused_with_eio_goes_again_as_single_datagrams() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(4, ReleaseSupport::None);
        tx.injected.push_back(libc::EIO);
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        queue_run(
            &mut tx,
            fd,
            conn,
            peer.local_addr().unwrap(),
            &[100, 100, 40],
        );
        assert_eq!(tx.send(fd), 3);

        let mut buf = [0; 200];
        let got: Vec<usize> = (0..3)
            .map(|_| peer.recv(&mut buf).expect("a datagram"))
            .collect();
        assert_eq!(got, vec![100, 100, 40]);
        let mut reports = Vec::new();
        tx.drain_reports(|conn, report| reports.push((conn, report)));
        assert_eq!(
            reports,
            vec![(
                conn,
                TxReport::Flushed {
                    tx: TxSeqRange { start: 0, end: 3 }
                }
            )]
        );
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                calls: 2,
                messages: 3,
                gso_retries: 1,
                messages_per_call: [0, 1, 0, 0, 0, 0, 0, 0],
                send_errors: send_errors(&[(SendError::Other, 1)]),
                ..TxCounters::default()
            },
            "the refused GSO send, counted by its EIO, then one call with its three datagrams, in \
             the bucket of 2-3"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_gso_send_refused_after_part_of_its_run_left_goes_again_as_datagrams_of_their_own_lengths()
    {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(2, ReleaseSupport::None);
        tx.batch = 1;
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        // A run of two GSO sends in slots 0 to 3, the second ending at its short datagram. The
        // kernel takes the first and refuses the second, then blocks before the second's first
        // datagram goes alone.
        tx.injected.extend([0, libc::EIO, libc::EAGAIN]);
        queue_run(
            &mut tx,
            fd,
            conn,
            peer.local_addr().unwrap(),
            &[1452, 1452, 1452, 700],
        );
        assert_eq!(
            tx.held, 1,
            "slot 1 stays held: the second send's datagrams lie back to back after it"
        );
        assert_eq!(
            tx.queued_datagrams(),
            2,
            "slot 1's datagram left with the first send: only the refused send's two are queued"
        );
        let waiting: Vec<(u16, u16, u32)> = tx
            .queue
            .iter()
            .map(|msg| (msg.segments, msg.segment_size, msg.bytes))
            .collect();
        assert_eq!(
            waiting,
            [(1, 1452, 1452), (1, 700, 700)],
            "the refused send waits as one message per datagram, each of its own length"
        );

        assert_eq!(tx.send(fd), 2);
        assert_eq!(
            tx.unsent, 0,
            "the connection has no bytes left unsent once they leave"
        );
        assert_eq!(
            received(&peer, 4),
            [vec![0; 1452], vec![1; 1452], vec![2; 1452], vec![3; 700]]
        );
    }

    /// Lends `conn` a slot of `len` bytes and ends it with a datagram of that length, as a sink
    /// does; returns whether the slot was lent.
    fn take(tx: &mut Tx, fd: BorrowedFd<'_>, conn: ConnKey, len: u16, class: TxClass) -> bool {
        let lent = tx.lend(fd, conn, len, class).is_some();
        if lent {
            tx.end_segment(conn, len);
        }
        lent
    }

    /// Returns how many slots of `len` bytes `conn` is lent one after another before the first
    /// refusal, trying at most 20.
    fn takes(tx: &mut Tx, fd: BorrowedFd<'_>, conn: ConnKey, len: u16, class: TxClass) -> usize {
        (0..20)
            .take_while(|_| take(tx, fd, conn, len, class))
            .count()
    }

    /// Returns the metadata of the open run as one sealed run to `dst`, sent as soon as possible.
    fn open_run(tx: &Tx, dst: SocketAddr) -> TxMeta {
        let segments = tx.open.len() as u16;
        TxMeta {
            path: PathId(0),
            dst,
            src_ip: None,
            tos: 0,
            segment_size: tx.lens[tx.open[0] as usize],
            segments,
            release: Release::Asap,
            class: TxClass::Data,
            tx: TxSeqRange {
                start: 0,
                end: u64::from(segments),
            },
            sealed: true,
        }
    }

    /// Ends the open run of `conn`'s sink as [`open_run`] describes it.
    fn end_open_run(tx: &mut Tx, fd: BorrowedFd<'_>, conn: ConnKey, dst: SocketAddr) {
        let meta = open_run(tx, dst);
        tx.end_run(fd, conn, meta);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_sink_sums_its_connections_queued_bytes_only_once_the_queued_total_would_refuse_it() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        // The default options: 512 slots of which 4 are urgent, 64 messages per call, and 128 KiB
        // built but not sent per connection.
        let mut tx = configured(
            44,
            ReleaseSupport::None,
            TxConfig {
                slots: 512,
                urgent_slots: 4,
                max_unsent: 128 * 1024,
                batch: 64,
                connected: false,
                ipv6: false,
                bound_ip: None,
                sample_tx: false,
            },
        );
        let conn = |index| ConnKey {
            index,
            generation: 1,
        };

        // 64 connections queue a datagram each, as in a fan-out turn. All 64 × 1,452 = 92,928
        // bytes stay under the limit of 131,072, so no sink needs a sum of its connection's own
        // bytes; a sum at every sink reads 0 + 1 + ... + 63 = 2,016 queued messages.
        for index in 0..64 {
            queue_run(&mut tx, fd, conn(index), to, &[1452]);
        }
        assert_eq!(tx.counters.calls, 1, "the 64th message filled the call");
        assert_eq!(
            tx.inspected, 0,
            "sinks that the queued total cannot refuse do not sum the queue"
        );

        for index in 0..63 {
            queue_run(&mut tx, fd, conn(index), to, &[1452]);
        }
        assert_eq!(
            tx.inspected, 0,
            "the sent messages no longer count toward the queued total"
        );

        // With 63 × 1,452 = 91,476 bytes queued, none of them its own, the 28th segment of a
        // connection takes the queued total and its open run past 131,072 bytes.
        let heavy = conn(64);
        tx.begin_sink(heavy);
        let lent = (0..100)
            .take_while(|_| take(&mut tx, fd, heavy, 1452, TxClass::Data))
            .count();
        assert_eq!(
            lent, 90,
            "90 × 1,452 = 130,680 bytes of its own fit, and a 91st segment would pass 131,072"
        );
        assert_eq!(
            tx.inspected, 63,
            "a single sum over the 63 queued messages, at the 28th segment, covers every later one"
        );
        end_open_run(&mut tx, fd, heavy, to);
        tx.end_sink(heavy);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_connection_is_refused_by_its_own_unsent_bytes_across_eagain_split_sends_and_slot_reuse() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        let mut tx = configured(
            4,
            ReleaseSupport::None,
            TxConfig {
                slots: 32,
                urgent_slots: 2,
                max_unsent: 4000,
                batch: 64,
                connected: false,
                ipv6: false,
                bound_ip: None,
                sample_tx: false,
            },
        );
        let a = ConnKey {
            index: 3,
            generation: 1,
        };
        // A later connection in the slab slot that `a` holds.
        let reused = ConnKey {
            index: 3,
            generation: 2,
        };
        let b = ConnKey {
            index: 4,
            generation: 1,
        };

        // Data stops where a connection's own queued bytes and open run would pass 4,000.
        tx.begin_sink(a);
        assert_eq!(
            takes(&mut tx, fd, a, 1000, TxClass::Data),
            4,
            "4,000 bytes in a's open run is the limit"
        );
        end_open_run(&mut tx, fd, a, to);
        tx.end_sink(a);
        tx.begin_sink(reused);
        assert_eq!(
            takes(&mut tx, fd, reused, 1000, TxClass::Data),
            4,
            "the 4,000 bytes queued for the slot's earlier connection are not the reused slot's"
        );
        end_open_run(&mut tx, fd, reused, to);
        tx.end_sink(reused);
        tx.begin_sink(a);
        assert_eq!(
            takes(&mut tx, fd, a, 1000, TxClass::Data),
            0,
            "a's own 4,000 bytes still wait"
        );
        tx.end_sink(a);

        // 8,000 bytes are queued, none of them b's: its urgent segments draw on its quota only once
        // its own bytes would pass the limit.
        tx.begin_sink(b);
        for _ in 0..3 {
            assert!(
                take(&mut tx, fd, b, 100, TxClass::Urgent),
                "under its limit, b is not refused"
            );
        }
        assert_eq!(takes(&mut tx, fd, b, 1000, TxClass::Data), 3, "3,300 bytes");
        assert!(
            take(&mut tx, fd, b, 700, TxClass::Data),
            "4,000 bytes is the limit"
        );
        assert_eq!(
            takes(&mut tx, fd, b, 100, TxClass::Urgent),
            2,
            "past the limit, urgent segments take the quota of two"
        );
        end_open_run(&mut tx, fd, b, to);
        tx.end_sink(b);

        assert_eq!(tx.send(fd), 17, "every queued datagram leaves");
        tx.batch = 1;

        // From here on, each run is sent as it ends, one message per call. In one sink, a refused
        // GSO send splits into datagrams that leave one by one, each taking its bytes off a's.
        tx.begin_sink(a);
        for _ in 0..3 {
            assert!(take(&mut tx, fd, a, 1000, TxClass::Data));
        }
        tx.injected.push_back(libc::EIO);
        end_open_run(&mut tx, fd, a, to);
        assert_eq!(tx.counters.gso_retries, 1);
        assert!(tx.queue.is_empty(), "the split send's three datagrams left");
        assert_eq!(
            takes(&mut tx, fd, a, 1000, TxClass::Data),
            4,
            "the three sent datagrams no longer count as a's"
        );

        // Then a refused GSO send splits, the kernel takes its first datagram and EAGAIN keeps the
        // other three.
        tx.injected.extend([libc::EIO, 0, libc::EAGAIN]);
        end_open_run(&mut tx, fd, a, to);
        assert!(tx.blocked());
        assert_eq!(tx.queue.len(), 3);
        assert_eq!(
            takes(&mut tx, fd, a, 1000, TxClass::Data),
            0,
            "data waits for the backlog to leave"
        );
        assert_eq!(
            takes(&mut tx, fd, a, 100, TxClass::Urgent),
            2,
            "urgent segments take the quota"
        );
        end_open_run(&mut tx, fd, a, to);
        tx.end_sink(a);
        tx.begin_sink(b);
        assert_eq!(
            takes(&mut tx, fd, b, 1000, TxClass::Data),
            0,
            "b, without bytes of its own queued, waits for the backlog too"
        );
        tx.end_sink(b);

        assert_eq!(
            tx.send(fd),
            5,
            "the three datagrams, then the urgent run of two"
        );
        assert!(!tx.blocked());
        tx.begin_sink(a);
        assert_eq!(
            takes(&mut tx, fd, a, 1000, TxClass::Data),
            4,
            "a's bytes left with the backlog"
        );
        end_open_run(&mut tx, fd, a, to);
        tx.end_sink(a);
        assert!(tx.queue.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn another_connections_bytes_that_leave_during_a_sink_stop_counting_against_it() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        let mut tx = configured(
            4,
            ReleaseSupport::None,
            TxConfig {
                slots: 32,
                urgent_slots: 2,
                max_unsent: 4000,
                batch: 2,
                connected: false,
                ipv6: false,
                bound_ip: None,
                sample_tx: false,
            },
        );
        let a = ConnKey {
            index: 1,
            generation: 1,
        };
        let b = ConnKey {
            index: 2,
            generation: 1,
        };

        // a's sink starts with b's 3,000 bytes queued. a's first run fills the call, which sends
        // both messages before a's next segment.
        queue_run(&mut tx, fd, b, to, &[1000, 1000, 1000]);
        tx.begin_sink(a);
        assert!(take(&mut tx, fd, a, 1000, TxClass::Data));
        end_open_run(&mut tx, fd, a, to);
        assert!(tx.queue.is_empty(), "the full call sent both messages");
        assert_eq!(
            takes(&mut tx, fd, a, 1000, TxClass::Data),
            4,
            "b's sent bytes no longer count against a"
        );
        end_open_run(&mut tx, fd, a, to);
        tx.end_sink(a);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_queued_byte_total_follows_every_message_that_joins_splits_or_leaves_the_queue() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(4, ReleaseSupport::None);
        let a = ConnKey {
            index: 1,
            generation: 1,
        };
        let b = ConnKey {
            index: 2,
            generation: 1,
        };
        let check = |tx: &Tx, bytes: usize, what: &str| {
            let queued: usize = tx.queue.iter().map(|msg| msg.bytes as usize).sum();
            assert_eq!((queued, tx.queued_bytes), (bytes, bytes), "{what}");
        };

        queue_run(&mut tx, fd, a, to, &[1000, 1000, 1000, 500]);
        check(&tx, 3500, "a run of four joins as one GSO send");
        queue_run(&mut tx, fd, b, to, &[700]);
        check(&tx, 4200, "a run of one joins");
        tx.begin_sink(b);
        assert!(take(&mut tx, fd, b, 300, TxClass::Data));
        let unsealed = TxMeta {
            sealed: false,
            ..open_run(&tx, to)
        };
        tx.end_run(fd, b, unsealed);
        tx.end_sink(b);
        check(&tx, 4200, "an unsealed run does not join");

        tx.injected.extend([libc::EIO, libc::EAGAIN]);
        assert_eq!(tx.send(fd), 0);
        assert_eq!(tx.queue.len(), 5, "the refused GSO send split into four");
        check(&tx, 4200, "a split send keeps its bytes");

        tx.batch = 2;
        tx.injected.extend([0, libc::EAGAIN]);
        assert_eq!(tx.send(fd), 2);
        check(&tx, 2200, "the two datagrams the kernel took left");

        tx.injected.extend([libc::EINVAL, libc::EAGAIN]);
        assert_eq!(tx.send(fd), 0);
        check(&tx, 1200, "the datagram the kernel refused left");

        assert_eq!(tx.send(fd), 2);
        check(&tx, 0, "every message left");
    }

    /// The capabilities of a socket with 1,500-byte slots whose GSO sends hold up to 64
    /// segments, without release support.
    fn gso_caps() -> TxCaps {
        TxCaps {
            max_segments: 64,
            max_datagram: 1500,
            gro: true,
            ecn: true,
            pktinfo: true,
            release: ReleaseSupport::None,
            send_buffer: 212_992,
        }
    }

    /// The sizing of a transmit half of at most `slots` slots, four urgent, and `batch` messages
    /// per call.
    fn upto(slots: u32, batch: usize) -> TxConfig {
        TxConfig {
            slots,
            urgent_slots: 4,
            max_unsent: 128 * 1024,
            batch,
            connected: false,
            ipv6: false,
            bound_ip: None,
            sample_tx: false,
        }
    }

    /// Returns the bytes a transmit half of `slots` slots without pools holds.
    fn fixed_bytes(slots: u32) -> usize {
        Tx::new(gso_caps(), upto(slots, 64)).footprint().total()
    }

    /// Builds `runs` runs of two 1,200-byte datagrams for one connection to `dst`, as a
    /// connection's sink does, each datagram filled with its own number from `first`, then sends
    /// what is left. Returns the datagrams and the `sendmmsg` calls made.
    fn build(
        tx: &mut Tx,
        fd: BorrowedFd<'_>,
        dst: SocketAddr,
        first: usize,
        runs: usize,
    ) -> (Vec<Vec<u8>>, u64) {
        let conn = ConnKey {
            index: 1,
            generation: 1,
        };
        let calls = tx.counters.calls;
        let mut built = Vec::new();
        for run in 0..runs {
            tx.begin_sink(conn);
            for k in 0..2 {
                let byte = (first + 2 * run + k) as u8;
                let (_, slot) = tx.lend(fd, conn, 1200, TxClass::Data).expect("a slot");
                slot.fill(byte);
                tx.end_segment(conn, 1200);
                built.push(vec![byte; 1200]);
            }
            let start = (first + 2 * run) as u64;
            tx.end_run(
                fd,
                conn,
                TxMeta {
                    path: PathId(0),
                    dst,
                    src_ip: None,
                    tos: 0,
                    segment_size: 1200,
                    segments: 2,
                    release: Release::Asap,
                    class: TxClass::Data,
                    tx: TxSeqRange {
                        start,
                        end: start + 2,
                    },
                    sealed: true,
                },
            );
            tx.end_sink(conn);
        }
        tx.send(fd);
        (built, tx.counters.calls - calls)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_small_pool_grows_from_its_owners_budget_instead_of_sending_early_until_another_spent_it() {
        const RUNS: usize = 30;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let (fd, dst) = (socket.as_fd(), peer.local_addr().unwrap());
        // Enough for one pool to grow from 8 slots to 64, which hold the 60 datagrams of the
        // build beside the 4 urgent slots.
        let budget = fixed_bytes(64) - fixed_bytes(8);
        let pools = IoPools::new(PoolOptions {
            tx_start: 8,
            tx_budget: budget,
            ..PoolOptions::default()
        });
        let mut a = Tx::pooled(gso_caps(), upto(512, 64), &pools);
        let mut b = Tx::pooled(gso_caps(), upto(512, 64), &pools);
        assert_eq!(a.footprint().total(), fixed_bytes(8), "A starts at 8 slots");

        // A's connection builds more datagrams than A has slots: the pool grows instead of
        // sending early, and the build leaves in one call.
        let (built, a_calls) = build(&mut a, fd, dst, 0, RUNS);
        assert!(
            received(&peer, 2 * RUNS) == built,
            "A's datagrams arrive whole, in order"
        );
        assert_eq!(a_calls, 1, "A's build leaves in one call");
        assert_eq!(
            (a.footprint().total(), pools.tx_budget_left()),
            (fixed_bytes(64), 0),
            "A grew to 64 slots, drawing the whole budget"
        );

        // B, on the same owner, finds the budget spent: it sends early at its 8 slots, as a
        // fixed pool of 8 does.
        let (built, b_calls) = build(&mut b, fd, dst, 2 * RUNS, RUNS);
        assert!(
            received(&peer, 2 * RUNS) == built,
            "B's datagrams arrive whole, in order"
        );
        assert_eq!(b.footprint().total(), fixed_bytes(8), "B did not grow");
        let mut eight = Tx::new(gso_caps(), upto(8, 64));
        let (built, eight_calls) = build(&mut eight, fd, dst, 0, RUNS);
        assert!(received(&peer, 2 * RUNS) == built);
        assert_eq!(
            b_calls, eight_calls,
            "B sends early as a fixed pool of 8 slots does"
        );
        let mut full = Tx::new(gso_caps(), upto(512, 64));
        let (built, full_calls) = build(&mut full, fd, dst, 0, RUNS);
        assert!(received(&peer, 2 * RUNS) == built);
        eprintln!(
            "sendmmsg calls per datagram: A, grown, {:.4}; B, its growth limited by A's, {:.4}; \
             512 slots without pools {:.4}",
            a_calls as f64 / (2 * RUNS) as f64,
            b_calls as f64 / (2 * RUNS) as f64,
            full_calls as f64 / (2 * RUNS) as f64
        );
    }

    #[test]
    fn a_grown_pool_builds_a_calls_headers_without_moving_the_iovecs_and_names_they_point_into() {
        // Without a socket, so that it also runs under Miri: a pool with room never sends early,
        // which is the only use `lend` and `end_run` make of the descriptor.
        let stdin = std::io::stdin();
        let fd = stdin.as_fd();
        let pools = IoPools::new(PoolOptions {
            tx_start: 8,
            tx_budget: usize::MAX,
            ..PoolOptions::default()
        });
        // More messages per call than slots, so that no build sends.
        let mut tx = Tx::pooled(gso_caps(), upto(64, 128), &pools);
        while tx.grow() {}
        assert_eq!(tx.lens.len(), 64, "the pool grew to its 64 slots");
        let conn = ConnKey {
            index: 1,
            generation: 1,
        };
        // One message per slot, each to its own port so that no two make one GSO send; the last
        // four take the urgent slots.
        for i in 0..64u16 {
            let class = if i < 60 {
                TxClass::Data
            } else {
                TxClass::Urgent
            };
            let dst = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 1000 + i));
            queue_run_as(&mut tx, fd, conn, dst, None, class, &[100]);
        }
        assert_eq!(
            (tx.queue.len(), tx.free.len()),
            (64, 0),
            "a message on every slot"
        );
        let (iovs, names) = (tx.iovs.as_ptr(), tx.names.as_ptr());
        assert_eq!(tx.prepare(), 64);
        assert_eq!(
            (tx.iovs.as_ptr(), tx.names.as_ptr()),
            (iovs, names),
            "neither moved while the headers were built"
        );
        // Only addresses are compared: each header's pointers come from a reborrow of the whole
        // Vec, which Stacked Borrows takes to end the earlier headers' pointers.
        let slots: Vec<u32> = tx.queued.iter().copied().collect();
        for (i, hdr) in tx.hdrs.iter().enumerate() {
            assert_eq!(
                hdr.msg_hdr.msg_iov.cast_const(),
                tx.iovs[i..].as_ptr(),
                "header {i}'s iovec"
            );
            assert_eq!(
                hdr.msg_hdr.msg_name.cast_const(),
                tx.names[i].as_ptr().cast(),
                "header {i}'s name"
            );
            let start = tx.starts[slots[i] as usize];
            assert_eq!(
                (tx.iovs[i].iov_base.cast_const(), tx.iovs[i].iov_len),
                (tx.pool[start..].as_ptr().cast(), 100),
                "header {i}'s iovec reaches its datagram"
            );
        }
    }

    #[test]
    fn a_dropped_pools_growth_goes_back_to_the_budget_for_another_pool_to_grow_from() {
        // Without a socket, so that it also runs under Miri.
        let budget = fixed_bytes(64) - fixed_bytes(8);
        let pools = IoPools::new(PoolOptions {
            tx_start: 8,
            tx_budget: budget,
            ..PoolOptions::default()
        });
        let mut grown = Tx::pooled(gso_caps(), upto(64, 64), &pools);
        while grown.grow() {}
        let small = Tx::pooled(gso_caps(), upto(64, 64), &pools);
        assert_eq!(
            pools.tx_budget_left(),
            0,
            "one pool grew by the whole budget"
        );

        drop(small);
        assert_eq!(
            pools.tx_budget_left(),
            0,
            "a pool that never grew gives nothing back"
        );
        drop(grown);
        assert_eq!(
            pools.tx_budget_left(),
            budget,
            "the grown pool's growth is back in the budget"
        );
        let mut next = Tx::pooled(gso_caps(), upto(64, 64), &pools);
        while next.grow() {}
        assert_eq!(
            (next.footprint().total(), pools.tx_budget_left()),
            (fixed_bytes(64), 0),
            "the next pool grows to 64 slots from what the dropped one gave back"
        );
    }

    #[test]
    fn a_budget_short_of_a_doubling_grows_the_pool_by_as_many_slots_as_it_covers() {
        // Without a socket, so that it also runs under Miri.
        for (budget, slots) in [
            (fixed_bytes(12) - fixed_bytes(8), 12),
            (fixed_bytes(12) - fixed_bytes(8) - 1, 11),
        ] {
            let pools = IoPools::new(PoolOptions {
                tx_start: 8,
                tx_budget: budget,
                ..PoolOptions::default()
            });
            let mut tx = Tx::pooled(gso_caps(), upto(64, 64), &pools);
            assert!(tx.grow(), "a budget of {budget} B grows the pool");
            assert_eq!(
                (tx.lens.len(), tx.footprint().total()),
                (slots, fixed_bytes(slots as u32)),
                "a budget of {budget} B covers {slots} slots"
            );
            assert_eq!(
                pools.tx_budget_left(),
                budget - (fixed_bytes(slots as u32) - fixed_bytes(8)),
                "the pool drew what it grew by"
            );
            assert!(!tx.grow(), "the rest covers no slot");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_pool_that_grows_inside_a_gso_run_sends_the_run_whole_with_each_datagram_in_its_own_slot() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let (fd, dst) = (socket.as_fd(), peer.local_addr().unwrap());
        let pools = IoPools::new(PoolOptions {
            tx_start: 8,
            tx_budget: usize::MAX,
            ..PoolOptions::default()
        });
        let mut tx = Tx::pooled(gso_caps(), upto(64, 64), &pools);
        let conn = ConnKey {
            index: 1,
            generation: 1,
        };
        // A fresh endpoint's first large response: a run of 10 datagrams on 8 slots, four of
        // them urgent, so the pool grows after the run's fourth.
        let mut lens = [1200; 10];
        lens[9] = 700;
        queue_run(&mut tx, fd, conn, dst, &lens);
        assert_eq!(tx.lens.len(), 16, "the pool grew inside the run");
        // Every byte of the run lies in a slot the run holds, which no other datagram shares.
        let held: Vec<usize> = tx.queued.iter().map(|&slot| slot as usize).collect();
        for &slot in &held {
            let (start, len) = (tx.starts[slot], usize::from(tx.lens[slot]));
            let touched = start / 1500..=(start + len - 1) / 1500;
            assert!(
                touched.clone().all(|other| held.contains(&other)),
                "slot {slot}'s datagram, at {start} B, lies in slots {touched:?} of {held:?}"
            );
        }
        assert_eq!(tx.send(fd), 10);
        assert_eq!(
            tx.iovecs_sent,
            [[2]],
            "one message in two stretches of back-to-back datagrams: the slots it had before \
             the growth, and the new ones"
        );
        let want: Vec<Vec<u8>> = lens
            .iter()
            .enumerate()
            .map(|(i, &len)| vec![i as u8; usize::from(len)])
            .collect();
        assert!(
            received(&peer, 10) == want,
            "the run's datagrams arrive whole, in order"
        );
    }

    /// Returns the next `count` datagrams `peer` receives.
    fn received(peer: &UdpSocket, count: usize) -> Vec<Vec<u8>> {
        let mut buf = [0; 2048];
        (0..count)
            .map(|_| {
                let len = peer.recv(&mut buf).expect("a datagram");
                buf[..len].to_vec()
            })
            .collect()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_gso_send_reaches_the_kernel_as_one_iovec_of_back_to_back_datagrams() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(64, ReleaseSupport::None);
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        queue_run(
            &mut tx,
            fd,
            conn,
            peer.local_addr().unwrap(),
            &[1452, 1452, 1452, 700],
        );
        assert_eq!(tx.send(fd), 4);

        assert_eq!(
            tx.iovecs_sent,
            [[1]],
            "one call with one message, whose four datagrams lie in one iovec"
        );
        assert_eq!(
            received(&peer, 4),
            [vec![0; 1452], vec![1; 1452], vec![2; 1452], vec![3; 700]],
            "the kernel cuts the iovec back into the datagrams the sink built"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_run_from_the_address_its_socket_is_bound_to_reaches_the_kernel_without_a_source() {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        let gso = (libc::SOL_UDP, libc::UDP_SEGMENT);
        let pktinfo = (libc::IPPROTO_IP, libc::IP_PKTINFO);
        let mut buf = [0; 2048];
        for (bind, kinds) in [
            (Ipv4Addr::LOCALHOST, vec![gso]),
            (Ipv4Addr::UNSPECIFIED, vec![gso, pktinfo]),
        ] {
            let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
            socket.bind(&SocketAddr::from((bind, 0)).into()).unwrap();
            let (mut tx, _) =
                crate::mmsg::ready(&socket, &crate::MmsgOptions::default(), false, None).unwrap();
            let fd = socket.as_fd();
            let src = Some(IpAddr::from(Ipv4Addr::LOCALHOST));
            let dst = peer.local_addr().unwrap();
            queue_run_as(&mut tx, fd, conn, dst, src, TxClass::Data, &[1200, 1200]);
            assert_eq!(tx.send(fd), 2);

            assert_eq!(tx.cmsgs_sent, [[kinds]], "a socket bound to {bind}");
            for _ in 0..2 {
                let (_, from) = peer.recv_from(&mut buf).expect("a datagram");
                assert_eq!(from.ip(), Ipv4Addr::LOCALHOST, "a socket bound to {bind}");
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn runs_built_after_earlier_sends_freed_their_slots_still_reach_the_kernel_as_one_iovec() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(64, ReleaseSupport::None);
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        let dst = peer.local_addr().unwrap();
        for _ in 0..3 {
            queue_run(&mut tx, fd, conn, dst, &[1452, 1452, 1452, 700]);
            assert_eq!(tx.send(fd), 4);
            assert_eq!(
                received(&peer, 4),
                [vec![0; 1452], vec![1; 1452], vec![2; 1452], vec![3; 700]]
            );
        }
        // Two connections' runs in one call, then one run again on the slots both freed.
        let other = ConnKey {
            index: 6,
            generation: 1,
        };
        queue_run(&mut tx, fd, conn, dst, &[1200, 1200]);
        queue_run(&mut tx, fd, other, dst, &[1452, 1452, 1452]);
        assert_eq!(tx.send(fd), 5);
        assert_eq!(
            received(&peer, 5),
            [
                vec![0; 1200],
                vec![1; 1200],
                vec![0; 1452],
                vec![1; 1452],
                vec![2; 1452]
            ]
        );
        queue_run(&mut tx, fd, conn, dst, &[1452, 1452, 1452, 700]);
        assert_eq!(tx.send(fd), 4);
        assert_eq!(
            received(&peer, 4),
            [vec![0; 1452], vec![1; 1452], vec![2; 1452], vec![3; 700]]
        );

        assert_eq!(
            tx.iovecs_sent,
            [vec![1], vec![1], vec![1], vec![1, 1], vec![1]],
            "each message one iovec, call after call"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_run_whose_slots_do_not_follow_each_other_still_reaches_the_peer_byte_for_byte() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(64, ReleaseSupport::None);
        // 16 slots, 4 of them urgent.
        tx.free = (0..16).rev().collect();
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        let dst = peer.local_addr().unwrap();
        queue_run(&mut tx, fd, conn, dst, &[1452; 8]);
        // The second run takes slots 8 to 11, finds the rest of the data slots in use, flushes
        // the first, and goes on in slots 0 to 3.
        queue_run(&mut tx, fd, conn, dst, &[1452; 8]);
        assert_eq!(tx.send(fd), 8);

        let run: Vec<Vec<u8>> = (0..8).map(|i| vec![i; 1452]).collect();
        assert_eq!(received(&peer, 8), run, "the first run");
        assert_eq!(received(&peer, 8), run, "the second run");
        assert_eq!(
            tx.iovecs_sent,
            [[1], [2]],
            "the second run's GSO send takes one iovec per stretch of consecutive slots"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_run_built_on_the_slots_of_a_dropped_run_still_reaches_the_kernel_as_one_iovec() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(64, ReleaseSupport::None);
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        let dst = peer.local_addr().unwrap();
        let lens = [1452, 1452, 1452, 700];

        // A run the connection never seals.
        tx.begin_sink(conn);
        for len in lens {
            tx.lend(fd, conn, len, TxClass::Data).expect("a slot");
            tx.end_segment(conn, len);
        }
        tx.end_run(
            fd,
            conn,
            TxMeta {
                path: PathId(0),
                dst,
                src_ip: None,
                tos: 0,
                segment_size: lens[0],
                segments: lens.len() as u16,
                release: Release::Asap,
                class: TxClass::Data,
                tx: TxSeqRange {
                    start: 0,
                    end: lens.len() as u64,
                },
                sealed: false,
            },
        );
        tx.end_sink(conn);
        queue_run(&mut tx, fd, conn, dst, &lens);
        assert_eq!(tx.send(fd), 4);

        // A sink dropped with its run open, as the connection's thread panics.
        let unwound = panic::catch_unwind(AssertUnwindSafe(|| {
            let mut sink = MmsgSink::new(&mut tx, fd, conn);
            for len in lens {
                sink.next_segment(len, TxClass::Data).expect("a slot");
                sink.end_segment(len);
            }
            panic!("the connection panics with its run open");
        }));
        assert!(unwound.is_err(), "the sink was dropped while unwinding");
        queue_run(&mut tx, fd, conn, dst, &lens);
        assert_eq!(tx.send(fd), 4);

        let run = [vec![0; 1452], vec![1; 1452], vec![2; 1452], vec![3; 700]];
        assert_eq!(received(&peer, 4), run, "after the run never sealed");
        assert_eq!(received(&peer, 4), run, "after the sink dropped");
        assert_eq!(
            tx.iovecs_sent,
            [[1], [1]],
            "each run built on the dropped run's slots takes them in order, as one iovec"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn datagrams_still_queued_keep_their_bytes_when_the_slots_of_their_runs_sent_part_go_again() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(64, ReleaseSupport::None);
        tx.batch = 1;
        let dst = peer.local_addr().unwrap();
        let (data, urgent) = (
            ConnKey {
                index: 5,
                generation: 1,
            },
            ConnKey {
                index: 6,
                generation: 1,
            },
        );
        // A run of two GSO sends, the first ending at its short datagram, in slots 0 to 4. The
        // kernel takes the first and then blocks: the second, whose datagrams lie back to back
        // after the first's from byte 3,604 on, waits.
        tx.injected.extend([0, libc::EAGAIN]);
        queue_run(&mut tx, fd, data, dst, &[1452, 1452, 700, 1452, 1452]);
        assert_eq!(tx.queue.len(), 1, "the second send waits");
        // Urgent datagrams still queue while the socket blocks, in slots the first send freed.
        queue_run_as(&mut tx, fd, urgent, dst, None, TxClass::Urgent, &[1452; 3]);
        assert_eq!(tx.send(fd), 5);

        // Each datagram as its stretches of equal bytes: the byte and how many.
        let stretches: Vec<Vec<(u8, usize)>> = received(&peer, 8)
            .iter()
            .map(|datagram| {
                datagram
                    .chunk_by(|a, b| a == b)
                    .map(|run| (run[0], run.len()))
                    .collect()
            })
            .collect();
        assert_eq!(
            stretches,
            [
                [(0, 1452)],
                [(1, 1452)],
                [(2, 700)],
                [(3, 1452)],
                [(4, 1452)],
                [(0, 1452)],
                [(1, 1452)],
                [(2, 1452)],
            ]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn every_datagram_reaches_the_peer_byte_for_byte_whatever_the_kernel_takes_of_each_call() {
        /// Queues a run of datagrams of `lens` bytes, each numbered from `id` on and kept in
        /// `sent`.
        #[allow(clippy::too_many_arguments)]
        fn queue(
            tx: &mut Tx,
            fd: BorrowedFd<'_>,
            conn: ConnKey,
            dst: SocketAddr,
            class: TxClass,
            lens: &[u16],
            id: &mut u32,
            sent: &mut Vec<Vec<u8>>,
        ) {
            tx.begin_sink(conn);
            for &len in lens {
                let (_, slot) = tx.lend(fd, conn, len, class).expect("a slot");
                slot.fill(*id as u8);
                slot[..4].copy_from_slice(&id.to_le_bytes());
                sent.push(slot.to_vec());
                *id += 1;
                tx.end_segment(conn, len);
            }
            tx.end_run(
                fd,
                conn,
                TxMeta {
                    path: PathId(0),
                    dst,
                    src_ip: None,
                    tos: 0,
                    segment_size: lens[0],
                    segments: lens.len() as u16,
                    release: Release::Asap,
                    class,
                    tx: TxSeqRange {
                        start: 0,
                        end: lens.len() as u64,
                    },
                    sealed: true,
                },
            );
            tx.end_sink(conn);
        }

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        // Four segments per GSO send, so that calls of one or two messages end inside runs.
        let mut tx = tx(4, ReleaseSupport::None);
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut id = 0;
        let mut buf = [0; 2048];
        let sizes = [1000, 1200, 1452, 1500];
        for round in 0..300 {
            tx.batch = 1 + random(2) as usize;
            // The kernel takes every call; or takes one and then blocks; or refuses a GSO send,
            // takes the first of its datagrams sent alone and then blocks.
            let scenario = random(if tx.max_segments > 1 { 3 } else { 2 });
            tx.injected.extend(match scenario {
                0 => &[][..],
                1 => &[0, libc::EAGAIN][..],
                _ => &[libc::EIO, 0, libc::EAGAIN][..],
            });
            let size = sizes[random(4) as usize];
            let lens: Vec<u16> = (0..5 + random(8))
                .map(|i| {
                    if i >= 2 && random(6) == 0 {
                        100 + random(u64::from(size) - 100) as u16
                    } else {
                        size
                    }
                })
                .collect();
            let mut sent = Vec::new();
            let data = ConnKey {
                index: 1,
                generation: 1,
            };
            queue(
                &mut tx,
                fd,
                data,
                dst,
                TxClass::Data,
                &lens,
                &mut id,
                &mut sent,
            );
            if !tx.injected.is_empty() {
                tx.send(fd);
            }
            // Urgent datagrams queue while the socket blocks, in slots that calls freed.
            if tx.blocked {
                let urgent = ConnKey {
                    index: 2 + round,
                    generation: 1,
                };
                let lens = vec![sizes[random(4) as usize]; 1 + random(4) as usize];
                queue(
                    &mut tx,
                    fd,
                    urgent,
                    dst,
                    TxClass::Urgent,
                    &lens,
                    &mut id,
                    &mut sent,
                );
            }
            // The socket is writable again. Errors left for calls the round did not make, as its
            // run left in fewer calls, must not fall on the next round's.
            tx.injected.clear();
            tx.send(fd);
            assert!(tx.queue.is_empty(), "round {round}: the queue drains");

            for (i, want) in sent.iter().enumerate() {
                let len = peer.recv(&mut buf).expect("a datagram");
                let got = &buf[..len];
                assert!(
                    got == want.as_slice(),
                    "round {round}, datagram {i}: {len} bytes numbered {}, {} sent numbered {}",
                    u32::from_le_bytes(got[..4].try_into().unwrap()),
                    want.len(),
                    u32::from_le_bytes(want[..4].try_into().unwrap()),
                );
            }
            assert_eq!(
                (tx.free.len(), tx.held),
                (64, 0),
                "round {round}: every slot is back"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_interrupted_call_counts_as_other_and_goes_again() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(4, ReleaseSupport::None);
        tx.injected.push_back(libc::EINTR);
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        queue_run(&mut tx, fd, conn, peer.local_addr().unwrap(), &[100]);
        assert_eq!(tx.send(fd), 1);
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                calls: 2,
                messages: 1,
                messages_per_call: [1, 0, 0, 0, 0, 0, 0, 0],
                send_errors: send_errors(&[(SendError::Other, 1)]),
                ..TxCounters::default()
            }
        );
    }

    /// Returns `send_errors` with `count` in each bucket of `kinds`.
    fn send_errors(kinds: &[(SendError, u64)]) -> [u64; SendError::ALL.len()] {
        let mut errors = [0; SendError::ALL.len()];
        for &(kind, count) in kinds {
            errors[kind as usize] = count;
        }
        errors
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_eagain_counts_in_the_again_bucket_and_still_blocks() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(4, ReleaseSupport::None);
        tx.injected.push_back(libc::EAGAIN);
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        queue_run(&mut tx, fd, conn, peer.local_addr().unwrap(), &[100]);
        assert_eq!(tx.send(fd), 0);
        assert!(tx.blocked(), "the run waits for the socket to be writable");
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                calls: 1,
                send_errors: send_errors(&[(SendError::Again, 1)]),
                ..TxCounters::default()
            }
        );
        assert_eq!(tx.send(fd), 1, "the next flush sends the run");
        assert!(!tx.blocked());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn each_failed_call_counts_once_in_the_bucket_of_its_errno() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(4, ReleaseSupport::None);
        // Each failure retires the front datagram; the last one is sent.
        let errnos = [
            libc::EMSGSIZE,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::EINVAL,
            libc::EPERM,
        ];
        tx.injected.extend(errnos);
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        for _ in 0..=errnos.len() {
            queue_run(&mut tx, fd, conn, peer.local_addr().unwrap(), &[100]);
        }
        assert_eq!(tx.send(fd), 1);
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                calls: 6,
                messages: 1,
                messages_per_call: [1, 0, 0, 0, 0, 0, 0, 0],
                tx_enobufs: 1,
                send_errors: send_errors(&[
                    (SendError::Inval, 1),
                    (SendError::MsgSize, 1),
                    (SendError::NoBufs, 1),
                    (SendError::NoMem, 1),
                    (SendError::Other, 1),
                ]),
                ..TxCounters::default()
            },
            "EPERM is in no bucket of its own"
        );
    }

    /// Returns the control data that the kernel queues on the error queue of an IPv4 socket for
    /// the software TX timestamp of the sampled message with `key`, which left at `departure`
    /// nanoseconds of CLOCK_REALTIME.
    fn tx_report(key: u32, departure: u64) -> Vec<u8> {
        let mut stamps = [0; size_of::<[libc::timespec; 3]>()];
        stamps[..8].copy_from_slice(&((departure / 1_000_000_000) as i64).to_ne_bytes());
        stamps[8..16].copy_from_slice(&((departure % 1_000_000_000) as i64).to_ne_bytes());
        // struct sock_extended_err { u32 ee_errno; u8 ee_origin, ee_type, ee_code, ee_pad;
        // u32 ee_info; u32 ee_data; }, with SCM_TSTAMP_SND (0) in ee_info.
        let mut error = [0; size_of::<libc::sock_extended_err>()];
        error[..4].copy_from_slice(&(libc::ENOMSG as u32).to_ne_bytes());
        error[4] = libc::SO_EE_ORIGIN_TIMESTAMPING;
        error[12..].copy_from_slice(&key.to_ne_bytes());
        let mut space = CmsgSpace::default();
        let mut encoder = Encoder::new(&mut space.0);
        assert!(encoder.push(libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, &stamps));
        assert!(encoder.push(libc::SOL_IP, libc::IP_RECVERR, &error));
        let len = encoder.len();
        space.0[..len].to_vec()
    }

    /// CLOCK_REALTIME and CLOCK_MONOTONIC at once, in nanoseconds, for drains with injected
    /// reports.
    const CLOCKS: (u64, u64) = (1_795_302_827_000_000_000, 9_000_000_000);

    /// Returns the CLOCK_REALTIME time of the monotonic tick `at`, by [`CLOCKS`].
    fn realtime_of(at: u64) -> u64 {
        CLOCKS.0 - CLOCKS.1 + at
    }

    /// Returns a function that gives CLOCK_REALTIME and CLOCK_MONOTONIC, in nanoseconds, at a
    /// CLOCK_MONOTONIC time by the host's clocks, for injected reports of messages whose sends
    /// read the host's clock.
    fn host_clocks() -> impl Fn(u64) -> (u64, u64) {
        let (realtime, monotonic) = (sys::realtime_ns(), sys::monotonic_ns());
        move |at| (realtime - monotonic + at, at)
    }

    /// Returns a transmit half with kernel release that samples TX timestamps, on `socket`, which
    /// gets SO_TXTIME.
    fn sampling_tx(socket: &impl AsRawFd) -> Tx {
        sys::set_txtime(socket, libc::CLOCK_MONOTONIC).unwrap();
        let caps = TxCaps {
            max_segments: 1,
            max_datagram: 1500,
            gro: false,
            ecn: true,
            pktinfo: true,
            release: ReleaseSupport::Kernel {
                horizon: Duration::from_millis(100),
                epoch: ClockEpoch {
                    instant: Instant::now(),
                    tick: Tick(sys::monotonic_ns()),
                },
            },
            send_buffer: 212_992,
        };
        Tx::new(
            caps,
            TxConfig {
                slots: 64,
                urgent_slots: 4,
                max_unsent: 128 * 1024,
                batch: 64,
                connected: false,
                ipv6: false,
                bound_ip: None,
                sample_tx: true,
            },
        )
    }

    /// Queues one sealed single-datagram run of `conn` to `dst` with `release`, its datagram
    /// numbered `seq`.
    fn queue_stamped(
        tx: &mut Tx,
        fd: BorrowedFd<'_>,
        (conn, seq): (ConnKey, u64),
        dst: SocketAddr,
        release: Tick,
    ) {
        queue_stamped_run(tx, fd, (conn, seq), dst, release, 1);
    }

    /// Queues one sealed run of `segments` 100-byte datagrams of `conn` to `dst` with `release`,
    /// its first datagram numbered `seq`.
    fn queue_stamped_run(
        tx: &mut Tx,
        fd: BorrowedFd<'_>,
        (conn, seq): (ConnKey, u64),
        dst: SocketAddr,
        release: Tick,
        segments: u16,
    ) {
        tx.begin_sink(conn);
        for _ in 0..segments {
            let (_, slot) = tx.lend(fd, conn, 100, TxClass::Data).expect("a slot");
            slot.fill(1);
            tx.end_segment(conn, 100);
        }
        tx.end_run(
            fd,
            conn,
            TxMeta {
                path: PathId(0),
                dst,
                src_ip: None,
                tos: 0,
                segment_size: 100,
                segments,
                release: Release::At(release),
                class: TxClass::Data,
                tx: TxSeqRange {
                    start: seq,
                    end: seq + u64::from(segments),
                },
                sealed: true,
            },
        );
        tx.end_sink(conn);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_tx_report_lands_as_the_lateness_of_the_sampled_message_with_its_key() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        // Messages 0 and 2 are sampled, so the kernel gives them keys 0 and 1.
        let releases = [8_000_000_000, 8_200_000_000, 8_500_000_000];
        tx.settle.until_sample = 1;
        queue_stamped(&mut tx, fd, (conn, 0), dst, Tick(releases[0]));
        assert_eq!(tx.send(fd), 1);
        tx.settle.until_sample = 2;
        queue_stamped(&mut tx, fd, (conn, 1), dst, Tick(releases[1]));
        queue_stamped(&mut tx, fd, (conn, 2), dst, Tick(releases[2]));
        assert_eq!(tx.send(fd), 2);

        // Message 2 left 50 µs before its release, message 0 300 µs after it. A second report with
        // key 1, like the late report of a message that stopped waiting, is read and dropped.
        tx.injected_reports.extend([
            tx_report(1, realtime_of(releases[2] - 50_000)),
            tx_report(1, realtime_of(releases[1])),
            tx_report(0, realtime_of(releases[0] + 300_000)),
        ]);
        tx.drain(fd, Some(CLOCKS));
        assert!(tx.injected_reports.is_empty(), "every entry is read");
        assert_eq!(tx.lateness().samples(), [-50, 300]);
    }

    /// Returns the control data that the kernel queues on the error queue of a socket with
    /// IP_RECVERR or IPV6_RECVERR, as `level` and `ty` say, for an error of `origin` with `errno`:
    /// the receive stamp of the packet that carried it, then the extended error with an offender's
    /// address.
    fn error_report(level: c_int, ty: c_int, origin: u8, errno: c_int) -> Vec<u8> {
        let offender = if level == libc::SOL_IP {
            size_of::<libc::sockaddr_in>()
        } else {
            size_of::<libc::sockaddr_in6>()
        };
        let mut error = vec![0; size_of::<libc::sock_extended_err>() + offender];
        error[..4].copy_from_slice(&(errno as u32).to_ne_bytes());
        error[4] = origin;
        let mut space = CmsgSpace::default();
        let mut encoder = Encoder::new(&mut space.0);
        let stamp = [1; size_of::<[libc::timespec; 3]>()];
        assert!(encoder.push(libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, &stamp));
        assert!(encoder.push(level, ty, &error));
        let len = encoder.len();
        space.0[..len].to_vec()
    }

    #[test]
    fn an_error_queue_entry_goes_to_the_reader_of_its_origin() {
        let departure = realtime_of(8_000_000_000);
        let report = tx_report(7, departure);
        assert_eq!(
            error_entry(&report),
            ErrorEntry::Timestamping(Some((7, departure)))
        );
        // ICMP errors on either family, with the receive stamp of the packet that carried them,
        // and the local error of a send the kernel refused as too big.
        for (level, ty, origin, errno) in [
            (
                libc::SOL_IP,
                libc::IP_RECVERR,
                libc::SO_EE_ORIGIN_ICMP,
                libc::ECONNREFUSED,
            ),
            (
                libc::SOL_IPV6,
                libc::IPV6_RECVERR,
                libc::SO_EE_ORIGIN_ICMP6,
                libc::ECONNREFUSED,
            ),
            (
                libc::SOL_IPV6,
                libc::IPV6_RECVERR,
                libc::SO_EE_ORIGIN_ICMP,
                libc::EHOSTUNREACH,
            ),
            (
                libc::SOL_IP,
                libc::IP_RECVERR,
                libc::SO_EE_ORIGIN_LOCAL,
                libc::EMSGSIZE,
            ),
        ] {
            assert_eq!(
                error_entry(&error_report(level, ty, origin, errno)),
                ErrorEntry::Error,
                "origin {origin}"
            );
        }
        // The report without its stamp, and an entry cut short before its extended error.
        let stamp = cmsg::space(size_of::<[libc::timespec; 3]>());
        assert_eq!(
            error_entry(&report[stamp..]),
            ErrorEntry::Timestamping(None)
        );
        assert_eq!(error_entry(&report[..stamp]), ErrorEntry::Error);
    }

    /// Returns a transmit half like [`sampling_tx`] on `socket`, which gets IP_RECVERR as well.
    fn sampling_tx_queueing_errors(socket: &impl AsRawFd) -> Tx {
        sys::set_int(socket, libc::IPPROTO_IP, libc::IP_RECVERR, 1).unwrap();
        sampling_tx(socket).with_error_queue(true)
    }

    /// Returns the control data of a port unreachable on the error queue of an IPv4 socket.
    fn port_unreachable() -> Vec<u8> {
        error_report(
            libc::SOL_IP,
            libc::IP_RECVERR,
            libc::SO_EE_ORIGIN_ICMP,
            libc::ECONNREFUSED,
        )
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_icmp_error_read_with_tx_reports_counts_once_and_takes_no_message() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx_queueing_errors(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let icmp = port_unreachable();

        // The due drain reads an ICMP error in front of the report, and the report.
        let first = 8_000_000_000;
        send_sampled(&mut tx, &socket, (conn, 0), dst, first);
        tx.injected_reports
            .extend([icmp.clone(), tx_report(0, realtime_of(first))]);
        assert!(tx.drain(fd, Some(CLOCKS)));
        assert!(tx.injected_reports.is_empty(), "both entries are read");
        assert_eq!(tx.icmp_errors, 1);
        assert_eq!(tx.lateness().samples(), [0]);

        // The receive half's drain reads every entry, an error behind a report included.
        let second = first + 10_000_000;
        send_sampled(&mut tx, &socket, (conn, 1), dst, second);
        tx.injected_reports
            .extend([tx_report(1, realtime_of(second)), icmp]);
        let reads = tx.errqueue_reads;
        tx.drain_queue(socket.as_raw_fd());
        assert_eq!(
            tx.errqueue_reads - reads,
            3,
            "both entries, then the read that finds the queue empty"
        );
        assert_eq!(tx.icmp_errors, 2);
        assert_eq!(tx.lateness().seen(), 2, "each report gave its sample");
        assert!(tx.awaiting.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_drain_on_a_socket_that_queues_errors_reads_to_the_end_of_the_queue() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx_queueing_errors(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        // No message waits once the report is read. Taking the report sets the socket's pending
        // error again for the ICMP error behind it, and only the read of that error clears it.
        let release = 8_000_000_000;
        send_sampled(&mut tx, &socket, (conn, 0), dst, release);
        tx.injected_reports
            .extend([tx_report(0, realtime_of(release)), port_unreachable()]);
        let reads = tx.errqueue_reads;
        assert!(tx.drain(fd, Some(CLOCKS)));
        assert_eq!(
            (tx.errqueue_reads - reads, tx.icmp_errors),
            (3, 1),
            "the report, the error, then the read that finds the queue empty"
        );
        assert_eq!(tx.lateness().samples(), [0]);
    }

    /// The errnos of a send that took a pending ICMP error, the set that a receive retries past.
    const ICMP_ERRNOS: [c_int; 10] = [
        libc::ECONNREFUSED,
        libc::EHOSTUNREACH,
        libc::ENETUNREACH,
        libc::EHOSTDOWN,
        libc::ENOPROTOOPT,
        libc::EACCES,
        libc::ENONET,
        libc::EPROTO,
        libc::EMSGSIZE,
        libc::EOPNOTSUPP,
    ];

    /// Returns a transmit half like [`tx`] on `socket`, which gets IP_RECVERR, so that it queues
    /// errors.
    fn tx_queueing_errors(socket: &UdpSocket) -> Tx {
        sys::set_int(socket, libc::IPPROTO_IP, libc::IP_RECVERR, 1).unwrap();
        tx(4, ReleaseSupport::None).with_error_queue(true)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_send_that_fails_with_an_icmp_error_reads_the_error_queue_to_its_end() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let to = peer.local_addr().unwrap();
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        for errno in ICMP_ERRNOS {
            let mut tx = tx_queueing_errors(&socket);
            // The failed send took the pending error of the entry that waits on the queue. A send
            // the kernel refuses as too big queues a local error of its own.
            let origin = if errno == libc::EMSGSIZE {
                libc::SO_EE_ORIGIN_LOCAL
            } else {
                libc::SO_EE_ORIGIN_ICMP
            };
            tx.injected.push_back(errno);
            tx.injected_reports.push_back(error_report(
                libc::SOL_IP,
                libc::IP_RECVERR,
                origin,
                errno,
            ));
            queue_run(&mut tx, fd, conn, to, &[100]);
            assert_eq!(tx.send(fd), 0, "errno {errno}");
            assert_eq!(
                (tx.icmp_errors, tx.errqueue_reads, tx.injected_reports.len()),
                (1, 2, 0),
                "errno {errno}: the send read the queued error, then the queue empty"
            );
            assert_eq!(
                tx.queued_datagrams(),
                0,
                "errno {errno}: the datagram retired"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn on_a_socket_that_queues_errors_sends_that_succeed_read_no_error_queue() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let to = peer.local_addr().unwrap();
        let mut tx = tx_queueing_errors(&socket);
        let (one, other) = (
            ConnKey {
                index: 5,
                generation: 1,
            },
            ConnKey {
                index: 6,
                generation: 1,
            },
        );
        // A single datagram, then a GSO send and a single datagram in one call.
        queue_run(&mut tx, fd, one, to, &[100]);
        assert_eq!(tx.send(fd), 1);
        queue_run(&mut tx, fd, one, to, &[100, 100, 100]);
        queue_run(&mut tx, fd, other, to, &[40]);
        assert_eq!(tx.send(fd), 4);
        assert_eq!(
            (tx.errqueue_reads, tx.icmp_errors),
            (0, 0),
            "a send that succeeds does not read the error queue"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn on_a_socket_that_queues_errors_a_send_failing_without_an_icmp_error_reads_none() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let to = peer.local_addr().unwrap();
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        // EAGAIN blocks until the next flush, EINTR goes again, and a refused GSO send goes again
        // as single datagrams. ENOBUFS is a qdisc drop on a socket with IP_RECVERR. The others
        // retire the datagram, as one that did not leave or whose fate is unknown, and are not
        // errnos of a pending ICMP error.
        let cases: [(c_int, usize); 16] = [
            (libc::EAGAIN, 1),
            (libc::EINTR, 1),
            (libc::EIO, 3),
            (libc::EINVAL, 3),
            (libc::ENOBUFS, 1),
            (libc::ENOMEM, 1),
            (libc::EIO, 1),
            (libc::EINVAL, 1),
            (libc::EPERM, 1),
            (libc::EADDRNOTAVAIL, 1),
            (libc::EAFNOSUPPORT, 1),
            (libc::EDESTADDRREQ, 1),
            (libc::ENOTCONN, 1),
            (libc::EBADF, 1),
            (libc::EFAULT, 1),
            (libc::ENOSPC, 1),
        ];
        for (errno, datagrams) in cases {
            let mut tx = tx_queueing_errors(&socket);
            tx.injected.push_back(errno);
            queue_run(&mut tx, fd, conn, to, &[100; 3][..datagrams]);
            tx.send(fd);
            if tx.blocked() {
                assert_eq!(
                    tx.send(fd),
                    1,
                    "errno {errno}: the next flush sends the datagram"
                );
            }
            assert_eq!(
                tx.queued_datagrams(),
                0,
                "errno {errno}, {datagrams} datagrams"
            );
            assert_eq!(
                (tx.errqueue_reads, tx.icmp_errors),
                (0, 0),
                "errno {errno}, {datagrams} datagrams: the send did not read the error queue"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn on_a_socket_without_an_error_queue_a_send_that_fails_with_an_icmp_error_reads_none() {
        // A connected socket, or one without IP_RECVERR, fails a send with a pending ICMP error
        // that it does not queue.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let to = peer.local_addr().unwrap();
        let mut tx = tx(4, ReleaseSupport::None);
        assert!(!tx.queues_errors());
        let conn = ConnKey {
            index: 5,
            generation: 1,
        };
        for errno in ICMP_ERRNOS {
            tx.injected.push_back(errno);
            queue_run(&mut tx, fd, conn, to, &[100]);
            assert_eq!(tx.send(fd), 0, "errno {errno}");
        }
        assert_eq!(
            (tx.errqueue_reads, tx.icmp_errors),
            (0, 0),
            "a socket without an error queue does not have one to read"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_message_that_left_over_100_us_early_or_over_1_ms_late_is_counted() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        // Each message leaves this many ns after its release: early, held, and either bound.
        let late: [i64; 4] = [-200_000, 2_000_000, -100_000, 1_000_000];
        let releases: Vec<u64> = (0..4).map(|i| 8_000_000_000 + i * 100_000_000).collect();
        for (seq, &release) in releases.iter().enumerate() {
            tx.settle.until_sample = 1;
            queue_stamped(&mut tx, fd, (conn, seq as u64), dst, Tick(release));
            assert_eq!(tx.send(fd), 1);
        }
        tx.take_counters();
        tx.injected_reports.extend((0..4).map(|key| {
            let departure = releases[key].wrapping_add_signed(late[key]);
            tx_report(key as u32, realtime_of(departure))
        }));
        tx.drain(fd, Some(CLOCKS));
        assert_eq!(tx.lateness().samples(), [-200, 2000, -100, 1000]);
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                txtime_early: 1,
                txtime_held: 1,
                ..TxCounters::default()
            }
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_drain_reads_on_only_while_a_message_that_waits_is_due() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        // By CLOCKS, message 0 was released 1 s ago and message 1 is released in 0.5 s.
        let releases = [8_000_000_000, 9_500_000_000];
        for (seq, &release) in releases.iter().enumerate() {
            tx.settle.until_sample = 1;
            queue_stamped(&mut tx, fd, (conn, seq as u64), dst, Tick(release));
            assert_eq!(tx.send(fd), 1);
        }
        let early = tx_report(1, realtime_of(releases[1] - 600_000_000));
        tx.injected_reports
            .extend([tx_report(0, realtime_of(releases[0])), early.clone()]);
        tx.drain(fd, Some(CLOCKS));
        assert_eq!(tx.lateness().samples(), [0]);
        assert_eq!(
            tx.injected_reports,
            [early],
            "message 1 is not due, so its report is not looked for"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_send_refused_with_enobufs_is_reported_dropped_local_queue_and_counted() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(4, ReleaseSupport::None);
        // The GSO send at the front fails with ENOBUFS, as a qdisc drop does on a socket with
        // IP_RECVERR; this socket has no such option.
        tx.injected.push_back(libc::ENOBUFS);
        let (run, single) = (
            ConnKey {
                index: 9,
                generation: 1,
            },
            ConnKey {
                index: 10,
                generation: 1,
            },
        );
        queue_run(&mut tx, fd, run, to, &[100, 100, 100]);
        queue_run(&mut tx, fd, single, to, &[40]);
        assert_eq!(tx.send(fd), 1);

        let mut buf = [0; 200];
        assert_eq!(peer.recv(&mut buf).expect("a datagram"), 40);
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "the refused run did not leave"
        );
        let mut reports = Vec::new();
        tx.drain_reports(|conn, report| reports.push((conn, report)));
        assert_eq!(
            reports,
            vec![
                (
                    run,
                    TxReport::Dropped {
                        tx: TxSeqRange { start: 0, end: 3 },
                        reason: DropReason::LocalQueue,
                    }
                ),
                (
                    single,
                    TxReport::Flushed {
                        tx: TxSeqRange { start: 0, end: 1 }
                    }
                ),
            ]
        );
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                calls: 2,
                messages: 1,
                messages_per_call: [1, 0, 0, 0, 0, 0, 0, 0],
                tx_enobufs: 1,
                send_errors: send_errors(&[(SendError::NoBufs, 1)]),
                ..TxCounters::default()
            },
            "the call refused with ENOBUFS, which is neither a GSO retry nor partial and counts \
             by its errno, then the single datagram's call"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_due_drain_that_finds_no_report_waits_1_ms_and_twice_as_long_after_each_further_one() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let release = 8_000_000_000;
        tx.settle.until_sample = 1;
        queue_stamped(&mut tx, fd, (conn, 0), dst, Tick(release));
        assert_eq!(tx.send(fd), 1);
        let report = tx_report(0, realtime_of(release));
        // The kernel's own report is dropped, so that only injected ones come.
        let mut control = CmsgSpace::default();
        while sys::recv_error(socket.as_raw_fd(), &mut control.0).is_ok() {}

        // The report has not come when the message is due, nor 1 ms later.
        let due = release + DUE_NS;
        tx.drain_due_at(fd, due);
        tx.injected_reports.push_back(report.clone());
        tx.drain_due_at(fd, due + 999_999);
        assert_eq!(tx.injected_reports.len(), 1, "no read within 1 ms");
        tx.injected_reports.clear();
        tx.drain_due_at(fd, due + 1_000_000);
        tx.injected_reports.push_back(report);
        tx.drain_due_at(fd, due + 2_999_999);
        assert_eq!(tx.injected_reports.len(), 1, "no read within 2 ms more");
        tx.drain_due_at(fd, due + 3_000_000);
        assert!(tx.injected_reports.is_empty(), "the report is read");
        assert_eq!(tx.lateness().seen(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn equal_releases_then_an_ack_only_run_reach_sendmmsg_in_build_order_with_stamps_that_never_decrease()
     {
        // fq keeps ties in a flow first in first out, so the socket must keep build order.
        let release = Tick(9_000_000_000);
        for (batch, calls) in [(64, vec![3]), (2, vec![2, 1])] {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let fd = socket.as_fd();
            let mut tx = sampling_tx(&socket);
            tx.batch = batch;
            let conn = ConnKey {
                index: 3,
                generation: 1,
            };
            tx.begin_sink(conn);
            for (seq, class) in [TxClass::Data, TxClass::Data, TxClass::Urgent]
                .into_iter()
                .enumerate()
            {
                let (_, slot) = tx.lend(fd, conn, 100, class).expect("a slot");
                slot.fill(seq as u8);
                tx.end_segment(conn, 100);
                tx.end_run(
                    fd,
                    conn,
                    TxMeta {
                        path: PathId(0),
                        dst: peer.local_addr().unwrap(),
                        src_ip: None,
                        tos: 0,
                        segment_size: 100,
                        segments: 1,
                        release: Release::At(release),
                        class,
                        tx: TxSeqRange {
                            start: seq as u64,
                            end: seq as u64 + 1,
                        },
                        sealed: true,
                    },
                );
            }
            tx.end_sink(conn);
            // With a batch of 2, the second run's end sent the first two.
            tx.send(fd);

            let stamps: Vec<Vec<Option<u64>>> =
                calls.iter().map(|&n| vec![Some(release.0); n]).collect();
            assert_eq!(tx.stamps_sent, stamps, "batch {batch}");
            let mut buf = [0; 100];
            let order: Vec<u8> = (0..3)
                .map(|_| {
                    peer.recv(&mut buf).unwrap();
                    buf[0]
                })
                .collect();
            assert_eq!(order, [0, 1, 2], "batch {batch}");
        }
    }

    /// Queues and sends a sampled message of `conn` numbered `seq` with `release` on `tx`, and
    /// drops the kernel's report for it, so that only injected ones come.
    fn send_sampled(
        tx: &mut Tx,
        socket: &UdpSocket,
        (conn, seq): (ConnKey, u64),
        dst: SocketAddr,
        release: u64,
    ) {
        let fd = socket.as_fd();
        tx.settle.until_sample = 1;
        queue_stamped(tx, fd, (conn, seq), dst, Tick(release));
        assert_eq!(tx.send(fd), 1);
        let mut control = CmsgSpace::default();
        while sys::recv_error(socket.as_raw_fd(), &mut control.0).is_ok() {}
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_report_read_restarts_the_wait_after_a_due_drain_that_finds_none_at_1_ms() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        // Message 0's report comes after two due drains that do not find it, so the wait is 4 ms.
        let first = 8_000_000_000;
        send_sampled(&mut tx, &socket, (conn, 0), dst, first);
        tx.drain_due_at(fd, first + DUE_NS);
        tx.drain_due_at(fd, first + DUE_NS + 1_000_000);
        tx.injected_reports
            .push_back(tx_report(0, realtime_of(first)));
        tx.drain_due_at(fd, first + DUE_NS + 3_000_000);
        assert!(tx.injected_reports.is_empty());

        let second = first + 10_000_000;
        send_sampled(&mut tx, &socket, (conn, 1), dst, second);
        tx.drain_due_at(fd, second + DUE_NS);
        tx.injected_reports
            .push_back(tx_report(1, realtime_of(second)));
        tx.drain_due_at(fd, second + DUE_NS + 1_000_000);
        assert!(tx.injected_reports.is_empty(), "the wait is 1 ms again");
        assert_eq!(tx.lateness().seen(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_report_read_on_a_wake_restarts_the_wait_after_due_drains_that_find_none() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let clocks = host_clocks();
        // Message 0's report comes after two due drains that do not find it, so the wait is 4 ms
        // when the wake that the report causes reads it.
        let first = 8_000_000_000;
        send_sampled(&mut tx, &socket, (conn, 0), dst, first);
        tx.drain_due_at(fd, first + DUE_NS);
        tx.drain_due_at(fd, first + DUE_NS + 1_000_000);
        tx.injected_reports.push_back(tx_report(0, clocks(first).0));
        tx.drain_errors(fd);
        assert!(tx.injected_reports.is_empty());

        let second = first + 10_000_000;
        send_sampled(&mut tx, &socket, (conn, 1), dst, second);
        tx.drain_due_at(fd, second + DUE_NS);
        tx.injected_reports
            .push_back(tx_report(1, clocks(second).0));
        tx.drain_due_at(fd, second + DUE_NS + 1_000_000);
        assert!(tx.injected_reports.is_empty(), "the wait is 1 ms again");
        assert_eq!(tx.lateness().seen(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_message_whose_report_has_not_come_1_s_after_its_release_stops_waiting() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let lost = 8_000_000_000;
        send_sampled(&mut tx, &socket, (conn, 0), dst, lost);
        for ms in 0..=1000 {
            tx.drain_due_at(fd, lost + DUE_NS + ms * 1_000_000);
        }

        // The next message's report comes 1 ms after it is due, with the lost one's after all.
        let next = lost + 1_200_000_000;
        send_sampled(&mut tx, &socket, (conn, 1), dst, next);
        tx.drain_due_at(fd, next + DUE_NS);
        tx.injected_reports.extend([
            tx_report(0, realtime_of(next)),
            tx_report(1, realtime_of(next)),
        ]);
        tx.drain_due_at(fd, next + DUE_NS + 1_000_000);
        assert!(tx.injected_reports.is_empty(), "the wait is 1 ms again");
        assert_eq!(tx.lateness().seen(), 1, "only the next message waited");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn messages_do_not_request_a_tx_timestamp_while_16_wait_for_theirs() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        for seq in 0..17 {
            tx.settle.until_sample = 1;
            queue_stamped(&mut tx, fd, (conn, seq), dst, Tick(8_000_000_000));
            assert_eq!(tx.send(fd), 1);
        }
        let mut control = CmsgSpace::default();
        let mut reports = 0;
        while sys::recv_error(socket.as_raw_fd(), &mut control.0).is_ok() {
            reports += 1;
        }
        assert_eq!(reports, 16, "the 17th message did not request one");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_lateness_reservoir_keeps_at_most_256_samples() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        for seq in 0..300 {
            let release = 8_000_000_000 + seq * 1_000_000;
            tx.settle.until_sample = 1;
            queue_stamped(&mut tx, fd, (conn, seq), dst, Tick(release));
            assert_eq!(tx.send(fd), 1);
            tx.injected_reports
                .push_back(tx_report(seq as u32, realtime_of(release + 1000)));
            tx.drain(fd, Some(CLOCKS));
        }
        let lateness = tx.lateness();
        assert_eq!((lateness.samples().len(), lateness.seen()), (256, 300));
        assert!(lateness.samples().iter().all(|&late| late == 1));
    }

    /// Waits until the error queue of `socket` holds an entry.
    fn wait_for_report(socket: &impl AsRawFd) {
        let mut errors = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one live `pollfd`; the timeout only guards against a hang.
        assert_eq!(unsafe { libc::poll(&raw mut errors, 1, 20_000) }, 1);
        assert_ne!(errors.revents & libc::POLLERR, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_kernel_reports_the_tx_timestamps_of_an_early_and_a_held_message_by_key() {
        // Loopback does not have fq: a message released 10 ms ahead leaves at once, 10 ms early,
        // and so does one released 5 ms ago, 5 ms late.
        let socket = socket2::Socket::from(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        crate::socket::tx_timestamps(&socket, true).unwrap();
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let now = sys::monotonic_ns();
        for (seq, release) in [(0, now + 10_000_000), (1, now - 5_000_000)] {
            tx.settle.until_sample = 1;
            queue_stamped(&mut tx, fd, (conn, seq), dst, Tick(release));
            assert_eq!(tx.send(fd), 1);
        }
        wait_for_report(&socket);

        tx.drain(fd, None);
        let lateness = tx.lateness().samples().to_vec();
        let [early, held] = lateness[..] else {
            panic!("two samples: {lateness:?}");
        };
        assert!((-10_000..-5_000).contains(&early), "{lateness:?}");
        assert!((5_000..10_000).contains(&held), "{lateness:?}");
        let counters = tx.take_counters();
        assert_eq!((counters.txtime_early, counters.txtime_held), (1, 1));
        assert_eq!(
            sys::recv_error(socket.as_raw_fd(), &mut CmsgSpace::default().0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
            "the error queue is empty"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn later_tx_reports_land_after_a_sampled_send_fails_whether_or_not_the_kernel_took_its_key() {
        // Without UDP checksums the kernel refuses every GSO send with EINVAL, after the send took
        // its key. An injected EAGAIN never reaches the kernel, so its send does not take a key.
        for (case, accepted_first, injected) in [
            ("refused alone", false, None),
            ("refused after an accepted message", true, None),
            ("failed before the kernel", false, Some(libc::EAGAIN)),
        ] {
            let socket = socket2::Socket::from(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
            let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let fd = socket.as_fd();
            let dst = peer.local_addr().unwrap();
            let mut tx = sampling_tx(&socket);
            crate::socket::tx_timestamps(&socket, true).unwrap();
            sys::set_int(&socket, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
            tx.max_segments = 2;
            let conn = ConnKey {
                index: 3,
                generation: 1,
            };
            let mut seq = 0;
            tx.settle.until_sample = if accepted_first { 2 } else { 1 };
            if accepted_first {
                queue_stamped(&mut tx, fd, (conn, seq), dst, Tick(sys::monotonic_ns()));
                seq += 1;
            }
            queue_stamped_run(&mut tx, fd, (conn, seq), dst, Tick(sys::monotonic_ns()), 2);
            seq += 2;
            tx.injected.extend(injected);
            // The sampled GSO send fails and then goes again as single datagrams, unsampled.
            assert_eq!(tx.send(fd) + tx.send(fd), seq as u32, "{case}");

            // A message released 10 ms ahead leaves 10 ms early, and one released 5 ms ago 5 ms
            // late.
            for ahead in [10_000_000, -5_000_000] {
                tx.settle.until_sample = 1;
                let release = Tick(sys::monotonic_ns().wrapping_add_signed(ahead));
                queue_stamped(&mut tx, fd, (conn, seq), dst, release);
                seq += 1;
                assert_eq!(tx.send(fd), 1, "{case}");
                wait_for_report(&socket);
                tx.drain(fd, None);
            }
            let lateness = tx.lateness().samples().to_vec();
            let [early, held] = lateness[..] else {
                panic!("{case}: two samples: {lateness:?}");
            };
            assert!((-10_000..-5_000).contains(&early), "{case}: {lateness:?}");
            assert!((5_000..10_000).contains(&held), "{case}: {lateness:?}");
        }
    }

    /// Reads every entry of the error queue of `socket`, and returns how many there were.
    fn kernel_reports(socket: &impl AsRawFd) -> usize {
        let mut control = CmsgSpace::default();
        let mut reports = 0;
        while sys::recv_error(socket.as_raw_fd(), &mut control.0).is_ok() {
            reports += 1;
        }
        reports
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn after_a_refused_sampled_send_one_message_is_sampled_alone_once_earlier_ones_resolve() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let releases: Vec<u64> = (0..7).map(|i| 8_000_000_000 + i * 1_000_000).collect();
        let sample = |tx: &mut Tx, seq: u64| {
            tx.settle.until_sample = 1;
            queue_stamped(tx, fd, (conn, seq), dst, Tick(releases[seq as usize]));
            assert_eq!(tx.send(fd), 1, "message {seq}");
        };
        // Message 0 is taken with key 0, and message 1 fails. Messages 2 and 3 do not request a
        // timestamp while message 0 waits.
        sample(&mut tx, 0);
        assert_eq!(kernel_reports(&socket), 1);
        tx.settle.until_sample = 1;
        tx.injected.push_back(libc::EPERM);
        queue_stamped(&mut tx, fd, (conn, 1), dst, Tick(releases[1]));
        assert_eq!(tx.send(fd), 0);
        sample(&mut tx, 2);
        sample(&mut tx, 3);
        assert_eq!(
            kernel_reports(&socket),
            0,
            "messages 2 and 3 did not request one while message 0 waits"
        );
        tx.injected_reports
            .push_back(tx_report(0, realtime_of(releases[0])));
        tx.drain(fd, Some(CLOCKS));
        assert_eq!(tx.lateness().samples(), [0]);

        // Message 4 then requests one alone, with key 1 or 2, and message 5 does not while it
        // waits. Its report has key 2, so message 1 took key 1.
        sample(&mut tx, 4);
        sample(&mut tx, 5);
        assert_eq!(kernel_reports(&socket), 1, "only message 4 requested one");
        tx.injected_reports
            .push_back(tx_report(2, realtime_of(releases[4] + 4_000)));
        tx.drain(fd, Some(CLOCKS));
        assert_eq!(tx.lateness().samples(), [0, 4]);

        // Sampling resumes, and message 6 has key 3.
        sample(&mut tx, 6);
        assert_eq!(kernel_reports(&socket), 1, "message 6 requested one");
        tx.injected_reports
            .push_back(tx_report(3, realtime_of(releases[6] + 6_000)));
        tx.drain(fd, Some(CLOCKS));
        assert_eq!(tx.lateness().samples(), [0, 4, 6]);
    }

    /// Makes a sampled send of message 0 of `conn` fail with EPERM, then sends message 1 sampled
    /// with `release`, so that its key is 0 or 1.
    fn fail_then_send_sampled(
        tx: &mut Tx,
        socket: &UdpSocket,
        conn: ConnKey,
        dst: SocketAddr,
        release: u64,
    ) {
        tx.settle.until_sample = 1;
        tx.injected.push_back(libc::EPERM);
        queue_stamped(tx, socket.as_fd(), (conn, 0), dst, Tick(release));
        assert_eq!(tx.send(socket.as_fd()), 0);
        send_sampled(tx, socket, (conn, 1), dst, release);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_report_that_came_before_its_message_stops_waiting_lands_on_it() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let clocks = host_clocks();
        // Message 1 has key 0 or 1, and the kernel gave it 1. Due drains that do not find a report
        // put the next read 1,023 ms after it is due, past its expiry; its report comes earlier.
        let first = sys::monotonic_ns() + 1_000_000_000;
        fail_then_send_sampled(&mut tx, &socket, conn, dst, first);
        for ms in 0..=900 {
            tx.drain_due_at(fd, first + DUE_NS + ms * 1_000_000);
        }
        tx.injected_reports
            .push_back(tx_report(1, clocks(first + 300_500).0));
        tx.drain_due_at(fd, first + EXPIRY_NS + 1);
        assert!(
            tx.injected_reports.is_empty(),
            "the queue is read before message 1 stops waiting"
        );
        // The drain reads the host's clocks, so allow for the time between their readings.
        let lateness = tx.lateness().samples().to_vec();
        assert!(
            matches!(lateness[..], [late] if (290..=310).contains(&late)),
            "{lateness:?}"
        );

        // The report showed that message 0 took key 0, so messages 2 and 3 have keys 2 and 3.
        let second = first + 2_000_000_000;
        for (seq, late) in [(2, 2_000_500), (3, 4_000_500)] {
            send_sampled(&mut tx, &socket, (conn, seq), dst, second);
            tx.injected_reports
                .push_back(tx_report(seq as u32, clocks(second + late).0));
            tx.drain(fd, Some(clocks(second + 1_000_000_000)));
        }
        assert_eq!(tx.lateness().samples()[1..], [2000, 4000]);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_late_report_of_a_message_sampled_alone_that_stopped_waiting_gives_no_sample() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let clocks = host_clocks();
        // Message 1, released 2 s ago, has key 0 or 1, and the kernel gave it 1. It is held past
        // its expiry and leaves after message 2, the next stamped message to be picked, was sent.
        let first = sys::monotonic_ns() - 2_000_000_000;
        fail_then_send_sampled(&mut tx, &socket, conn, dst, first);
        tx.drain_due_at(fd, first + EXPIRY_NS + 1);
        let second = sys::monotonic_ns() + 1_000_000_000;
        send_sampled(&mut tx, &socket, (conn, 2), dst, second);
        let left = sys::monotonic_ns();
        tx.take_counters();

        tx.injected_reports.extend([
            tx_report(1, clocks(left).0),
            tx_report(2, clocks(second + 2_000_500).0),
        ]);
        let due = clocks(second + 1_000_000_000);
        tx.drain(fd, Some(due));
        tx.drain(fd, Some(due));
        assert!(tx.injected_reports.is_empty());
        let lateness = tx.lateness().samples().to_vec();
        assert!(lateness.is_empty(), "{lateness:?}");
        let counters = tx.take_counters();
        assert_eq!((counters.txtime_early, counters.txtime_held), (0, 0));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_message_sampled_alone_that_stops_waiting_without_a_report_stops_sampling_for_good() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let first = 8_000_000_000;
        fail_then_send_sampled(&mut tx, &socket, conn, dst, first);
        tx.take_counters();
        tx.drain_due_at(fd, first + EXPIRY_NS + 1);
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                txtime_sampling_stopped: 1,
                ..TxCounters::default()
            }
        );

        for seq in 2..5 {
            tx.settle.until_sample = 1;
            queue_stamped(&mut tx, fd, (conn, seq), dst, Tick(first + seq * EXPIRY_NS));
            assert_eq!(tx.send(fd), 1);
        }
        assert_eq!(
            kernel_reports(&socket),
            0,
            "messages 2 to 4 did not request one"
        );
        assert_eq!(
            tx.take_counters().txtime_sampling_stopped,
            0,
            "counted once"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_report_of_a_message_sampled_alone_lands_with_either_key_and_sets_the_count() {
        for key in [0, 1] {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let fd = socket.as_fd();
            let dst = peer.local_addr().unwrap();
            let mut tx = sampling_tx(&socket);
            let conn = ConnKey {
                index: 3,
                generation: 1,
            };
            let clocks = host_clocks();
            // Message 1 has key 0 or 1: 0 if the kernel gave back the key of the failed message 0.
            let release = sys::monotonic_ns() + 1_000_000_000;
            fail_then_send_sampled(&mut tx, &socket, conn, dst, release);
            tx.injected_reports
                .push_back(tx_report(key, clocks(release + 1_000).0));
            let due = clocks(release + 1_000_000_000);
            tx.drain(fd, Some(due));
            assert_eq!(tx.lateness().samples(), [1], "key {key}");

            // Message 2 has the next key, and a second report with message 1's key is dropped.
            send_sampled(&mut tx, &socket, (conn, 2), dst, release);
            tx.injected_reports.extend([
                tx_report(key, clocks(release + 3_000).0),
                tx_report(key + 1, clocks(release + 2_000).0),
            ]);
            tx.drain(fd, Some(due));
            tx.drain(fd, Some(due));
            assert!(tx.injected_reports.is_empty(), "key {key}");
            assert_eq!(tx.lateness().samples(), [1, 2], "key {key}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn after_two_refused_sampled_sends_the_message_sampled_alone_lands_with_any_of_three_keys() {
        for key in [0, 1, 2] {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let fd = socket.as_fd();
            let dst = peer.local_addr().unwrap();
            let mut tx = sampling_tx(&socket);
            let conn = ConnKey {
                index: 3,
                generation: 1,
            };
            let clocks = host_clocks();
            // Messages 0 and 1 fail, each maybe after the kernel took a key, so message 2 has key
            // 0, 1 or 2, and a report with key 3 is not its own.
            let release = sys::monotonic_ns() + 1_000_000_000;
            for seq in 0..2 {
                tx.settle.until_sample = 1;
                tx.injected.push_back(libc::EPERM);
                queue_stamped(&mut tx, fd, (conn, seq), dst, Tick(release));
                assert_eq!(tx.send(fd), 0, "key {key}");
            }
            send_sampled(&mut tx, &socket, (conn, 2), dst, release);
            tx.injected_reports.extend([
                tx_report(3, clocks(release + 3_000).0),
                tx_report(key, clocks(release + 1_000).0),
            ]);
            tx.drain(fd, Some(clocks(release + 1_000_000_000)));
            assert!(tx.injected_reports.is_empty(), "key {key}");
            assert_eq!(tx.lateness().samples(), [1], "key {key}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_late_report_of_a_message_with_an_exact_key_that_stopped_waiting_is_dropped() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let dst = peer.local_addr().unwrap();
        let mut tx = sampling_tx(&socket);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let clocks = host_clocks();
        // Messages 0 and 1 have keys 0 and 1. Message 0 stops waiting while message 1 waits, and
        // its report comes after message 2, with key 2, was sent.
        let first = sys::monotonic_ns() - 2_000_000_000;
        let releases = [first, first + 500_000_000, first + 600_000_000];
        send_sampled(&mut tx, &socket, (conn, 0), dst, releases[0]);
        send_sampled(&mut tx, &socket, (conn, 1), dst, releases[1]);
        tx.drain_due_at(fd, releases[0] + EXPIRY_NS + 1);
        send_sampled(&mut tx, &socket, (conn, 2), dst, releases[2]);
        let left = sys::monotonic_ns();
        tx.injected_reports.extend([
            tx_report(0, clocks(left).0),
            tx_report(1, clocks(releases[1] + 1_000).0),
            tx_report(2, clocks(releases[2] + 2_000).0),
        ]);
        let due = clocks(releases[2] + 1_000_000_000);
        tx.drain(fd, Some(due));
        assert_eq!(tx.lateness().samples(), [1, 2]);
        assert!(tx.injected_reports.is_empty());

        // Message 3 fails, so message 4 is sampled alone with key 3 or 4. The late report of
        // message 0 is still dropped, and message 4's own report lands.
        tx.settle.until_sample = 1;
        tx.injected.push_back(libc::EPERM);
        queue_stamped(&mut tx, fd, (conn, 3), dst, Tick(releases[2]));
        assert_eq!(tx.send(fd), 0);
        let fourth = sys::monotonic_ns() + 1_000_000_000;
        send_sampled(&mut tx, &socket, (conn, 4), dst, fourth);
        tx.injected_reports.extend([
            tx_report(0, clocks(fourth + 3_000).0),
            tx_report(4, clocks(fourth + 4_000).0),
        ]);
        tx.drain(fd, Some(clocks(fourth + 1_000_000_000)));
        tx.drain(fd, Some(clocks(fourth + 1_000_000_000)));
        assert_eq!(tx.lateness().samples(), [1, 2, 4]);
        assert!(tx.injected_reports.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn every_gso_send_cut_from_a_stamped_run_carries_its_release() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = socket.as_fd();
        let kernel = ReleaseSupport::Kernel {
            horizon: Duration::from_millis(100),
            epoch: ClockEpoch {
                instant: Instant::now(),
                tick: Tick(1 << 40),
            },
        };
        let mut tx = tx(4, kernel);
        let conn = ConnKey {
            index: 3,
            generation: 1,
        };
        let release = Tick((1 << 40) + 5_000_000);
        tx.begin_sink(conn);
        for _ in 0..10 {
            let (_, slot) = tx.lend(fd, conn, 1452, TxClass::Data).expect("a slot");
            slot.fill(7);
            tx.end_segment(conn, 1452);
        }
        tx.end_run(
            fd,
            conn,
            TxMeta {
                path: PathId(0),
                dst: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
                src_ip: None,
                tos: 0,
                segment_size: 1452,
                segments: 10,
                release: Release::At(release),
                class: TxClass::Data,
                tx: TxSeqRange { start: 0, end: 10 },
                sealed: true,
            },
        );
        tx.end_sink(conn);

        let n = tx.prepare();
        assert_eq!(n, 3, "sends of 4, 4 and 2 segments");
        for (i, hdr) in tx.hdrs.iter().enumerate() {
            #[allow(clippy::unnecessary_cast, reason = "msg_controllen is u32 on musl")]
            let control = &tx.control[i].0[..hdr.msg_hdr.msg_controllen as usize];
            let stamps: Vec<Vec<u8>> = Decoder::new(control)
                .filter(|&(level, ty, _)| (level, ty) == (libc::SOL_SOCKET, 61))
                .map(|(_, _, data)| data.to_vec())
                .collect();
            assert_eq!(stamps, vec![release.0.to_ne_bytes().to_vec()], "send {i}");
        }
    }

    #[test]
    fn hand_off_lateness_falls_in_buckets_whose_upper_edges_are_inclusive_in_nanoseconds() {
        const US: u64 = 1_000;
        let read = 10_000_000_000;
        let late = |ns: u64| (read, read - ns);
        let cases = [
            ((0, u64::MAX), 0),
            ((read, read + 1), 0),
            (late(0), 0),
            (late(1), 1),
            (late(10 * US), 1),
            (late(10 * US + 1), 2),
            (late(25 * US), 2),
            (late(25 * US + 1), 3),
            (late(50 * US), 3),
            (late(50 * US + 1), 4),
            (late(100 * US), 4),
            (late(100 * US + 1), 5),
            (late(250 * US), 5),
            (late(250 * US + 1), 6),
            (late(1_000 * US), 6),
            (late(1_000 * US + 1), 7),
            ((u64::MAX, 0), 7),
        ];
        let got: Vec<((u64, u64), usize)> = cases
            .iter()
            .map(|&((read, tick), _)| ((read, tick), lateness_bucket(read, tick)))
            .collect();
        assert_eq!(
            got, cases,
            "((read, release), bucket): early or on time, then up to 10, 25, 50, 100, 250 and \
             1,000 µs, then later"
        );
    }

    #[test]
    fn calls_fall_in_buckets_of_accepted_messages_by_powers_of_two() {
        let cases = [
            (1, 0),
            (2, 1),
            (3, 1),
            (4, 2),
            (7, 2),
            (8, 3),
            (15, 3),
            (16, 4),
            (31, 4),
            (32, 5),
            (63, 5),
            (64, 6),
            (127, 6),
            (128, 7),
            (1024, 7),
        ];
        let got: Vec<(usize, usize)> = cases
            .iter()
            .map(|&(messages, _)| (messages, messages_per_call_bucket(messages)))
            .collect();
        assert_eq!(
            got, cases,
            "(messages, bucket): 1, 2-3, 4-7, 8-15, 16-31, 32-63, 64-127, then 128 or more"
        );
    }

    /// Returns kernel release support whose clock epoch is now.
    fn kernel_release() -> ReleaseSupport {
        ReleaseSupport::Kernel {
            horizon: Duration::from_millis(100),
            epoch: ClockEpoch {
                instant: Instant::now(),
                tick: Tick(sys::monotonic_ns()),
            },
        }
    }

    /// Returns a loopback socket with SO_TXTIME on CLOCK_MONOTONIC, without which the kernel
    /// refuses a send that carries a release, and a peer socket to send to.
    fn txtime_pair() -> (UdpSocket, UdpSocket) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sys::set_txtime(&socket, libc::CLOCK_MONOTONIC).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        (socket, peer)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_call_whose_messages_are_sent_at_once_does_not_read_the_clock_and_counts_only_its_size() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        let conn = ConnKey {
            index: 4,
            generation: 1,
        };
        // A socket without release support, as timer and client sockets are, and one with it.
        for release in [ReleaseSupport::None, kernel_release()] {
            let mut tx = tx(4, release);
            // GSO sends of three, of four and one, and a single datagram: four messages.
            queue_run(&mut tx, fd, conn, to, &[100; 3]);
            queue_run(&mut tx, fd, conn, to, &[100; 5]);
            queue_run(&mut tx, fd, conn, to, &[100]);
            assert_eq!(tx.send(fd), 9);
            assert_eq!(
                tx.clock_reads, 0,
                "a call whose messages do not carry a release does not read the clock: {release:?}"
            );
            assert_eq!(
                tx.take_counters(),
                TxCounters {
                    calls: 1,
                    messages: 4,
                    messages_per_call: [0, 0, 1, 0, 0, 0, 0, 0],
                    ..TxCounters::default()
                },
                "one call of four messages, in the bucket of 4-7, whose messages do not carry a \
                 release: {release:?}"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_call_with_released_messages_reads_the_clock_once_and_counts_each_by_its_lateness() {
        let (socket, peer) = txtime_pair();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(4, kernel_release());
        let conn = ConnKey {
            index: 6,
            generation: 1,
        };
        // Releases a second ahead of the call and two seconds behind it, so that the bucket does
        // not depend on how long the call takes.
        let now = sys::monotonic_ns();
        let early = Release::At(Tick(now + 1_000_000_000));
        let late = Release::At(Tick(now.saturating_sub(2_000_000_000)));
        // A GSO send released early, a datagram sent at once, GSO sends of four and one released
        // late, and a late single datagram: five messages, four of them with a release.
        queue_released(&mut tx, fd, conn, to, &[100; 3], early);
        queue_released(&mut tx, fd, conn, to, &[100], Release::Asap);
        queue_released(&mut tx, fd, conn, to, &[100; 5], late);
        queue_released(&mut tx, fd, conn, to, &[100], late);
        assert_eq!(tx.send(fd), 10);
        assert_eq!(
            tx.clock_reads, 1,
            "one reading serves every message of the call"
        );
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                calls: 1,
                messages: 5,
                release_lateness: [1, 0, 0, 0, 0, 0, 0, 3],
                messages_per_call: [0, 0, 1, 0, 0, 0, 0, 0],
                ..TxCounters::default()
            },
            "each message with a release counted once, however many datagrams it carries, and the \
             one sent at once not at all"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn only_accepted_messages_are_counted_and_only_calls_that_accept_one_read_the_clock() {
        let (socket, peer) = txtime_pair();
        let to = peer.local_addr().unwrap();
        let fd = socket.as_fd();
        let mut tx = tx(4, kernel_release());
        let conn = ConnKey {
            index: 8,
            generation: 1,
        };
        let late = Release::At(Tick(sys::monotonic_ns().saturating_sub(2_000_000_000)));
        // An IPv6 destination on an IPv4 socket fails with EAFNOSUPPORT.
        let unreachable = SocketAddr::from((Ipv6Addr::LOCALHOST, 9));
        queue_released(&mut tx, fd, conn, to, &[100; 2], late);
        queue_released(&mut tx, fd, conn, to, &[100], late);
        queue_released(&mut tx, fd, conn, unreachable, &[100], late);
        queue_released(&mut tx, fd, conn, to, &[100], late);

        tx.injected.push_back(libc::EAGAIN);
        assert_eq!(tx.send(fd), 0);
        assert!(tx.blocked());
        assert_eq!(
            tx.clock_reads, 0,
            "the call met EAGAIN and did not take a message"
        );

        // The kernel takes the two messages before the IPv6 one, a call of its own refuses that
        // one, and a last call takes the fourth.
        assert_eq!(tx.send(fd), 4);
        assert_eq!(
            tx.clock_reads, 2,
            "one reading for each call that took messages"
        );
        assert_eq!(
            tx.take_counters(),
            TxCounters {
                calls: 4,
                messages: 3,
                release_lateness: [0, 0, 0, 0, 0, 0, 0, 3],
                messages_per_call: [1, 1, 0, 0, 0, 0, 0, 0],
                tx_partial: 1,
                send_errors: send_errors(&[(SendError::Again, 1), (SendError::Other, 1)]),
                ..TxCounters::default()
            },
            "the calls that took two messages and one, the first of them partial; the EAGAIN and \
             the refused message count as calls and by their errno"
        );
    }
}
