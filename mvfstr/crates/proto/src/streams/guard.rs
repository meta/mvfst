/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The stream guard.
//!
//! Per-stream mutations go through the one crate-private guard. Its `Drop` runs the stream's
//! `reindex()`, which recomputes membership of every per-stream intrusive list (readable,
//! writable and pull-ready, control-pending, demand, scheduler) from state.
//! [`StreamMut`](crate::StreamMut) is its public face. Two mutations go without a guard. Taking an
//! `Opened`, `Readable` or `Finished` edge, or all of a stream's pending ones at once while
//! coalescing is on, changes only the readiness list (see [`Streams::take_list_edge`]). The flush
//! that ends a receive batch only publishes received bytes, which no list reads (see
//! [`Streams::flush`]).
//!
//! [`Streams`] owns the stream table, the lists and the prioritizer, and hands out a stream only
//! as a [`StreamGuard`], so a mutation cannot skip the reindex. A stream's state is its two half
//! state machines, its undelivered readiness edges, its owed control frames and its producer
//! state, plus the data parts (send and receive buffers, flow control) behind [`StreamData`].
//! The lists are:
//!
//! - readiness: an edge is undelivered, or the stream is closed and its `Closed` edge is not
//!   delivered yet;
//! - pull-ready: the send half takes new bytes, the producer is not pending and the data parts
//!   have room. A new stream's producer is pending until it is first woken;
//! - demand: the send half takes new bytes and the stream is pull-ready, has staged bytes or
//!   keeps an undelivered `Writable` edge; these streams share the staging budget;
//! - control: an owed MAX_STREAM_DATA, STOP_SENDING, RESET_STREAM or STREAM_DATA_BLOCKED that
//!   the half states still permit;
//! - the scheduler, the prioritizer's wire order: the send half may send STREAM frames and the
//!   data parts have bytes or a FIN for the wire. Connection credit is not considered; it is
//!   checked when frames are written.
//!
//! The flush list is apart from these: a STREAM frame that leaves received bytes unpublished puts
//! its stream on it, and the flush that ends the receive batch takes every stream off it. It is
//! singly linked, through one `u32` per stream, since the flush takes the whole list at once.
//!
//! The reindex schedules, moves or unschedules a stream in the prioritizer only where that can
//! change something: each stream keeps whether the prioritizer schedules it, and whether at its
//! order.
//!
//! The same reindex lets the [`Prioritizer`] record each stream that is on the demand list or
//! leaves it, for the staging split, except while the prioritizer has marked the stream alone and
//! it keeps its demand and its order.
//!
//! A closed stream whose `Closed` edge has been delivered is reaped by the same reindex.

use std::ops::ControlFlow;

use mvfstr_wire::Dir;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::TransportErrorCode;

use super::conn::dir_index;
use super::map::Half;
use super::map::PeerStream;
use super::map::StreamTable;
#[cfg(test)]
use super::prioritizer::FairShare;
use super::prioritizer::Figures;
use super::prioritizer::MvfstOrder;
use super::prioritizer::Peer;
use super::prioritizer::Peers;
use super::prioritizer::PeersMut;
use super::prioritizer::Prioritizer;
use super::send_buf::Pending;
use super::state::Halves;
use super::state::InvalidTransition;
use super::state::RecvState;
use super::state::SendState;
use super::state::Transition;
use crate::AppCode;
use crate::OpenError;
use crate::SendOrder;
use crate::StreamReady;
use crate::connection::add;
use crate::connection::bump;

/// What a stream's data parts (send and receive buffers, flow control) contribute to its list
/// membership.
pub(crate) trait StreamData {
    /// Returns what the next STREAM frame would carry: lost bytes or a lost FIN, staged bytes
    /// within stream credit, or an unsent FIN alone; `None` if the stream does not have anything
    /// for the wire. Connection credit is not considered.
    fn wire_data(&self) -> Option<Pending>;

    /// Returns whether the stream accepts more application bytes: it has stream credit beyond its
    /// staged bytes, its staged bytes are below the per-stream cap, and the FIN is not staged.
    fn has_pull_room(&self) -> bool;

    /// Returns whether the stream has staged bytes, or its push sender was refused bytes and
    /// waits for `Writable`.
    fn has_demand(&self) -> bool;

    /// Returns what the staging budget's split reads of the stream: its room, its stream credit
    /// beyond its staged bytes, and its staged bytes.
    fn figures(&self) -> Figures;

    /// Returns whether staged bytes were never sent. A RESET_STREAM_AT waits for them, since its
    /// final size counts them toward the peer's flow control.
    fn has_unsent(&self) -> bool;
}

/// A readiness edge the connection marks after updating the data parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Edge {
    /// New in-order bytes are readable.
    Readable,
    /// The FIN arrived and every byte before it is readable.
    Finished,
    /// The allowance rose to the low-water mark (push senders).
    Writable,
    /// The acknowledged bytes reached the tracked offset.
    Progress,
    /// The peer's limit on the send half rose above the armed value.
    CreditRaised,
    /// The sent bytes reached the offset tracked for sending.
    Sent,
}

/// Undelivered readiness edges, as bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Edges(u16);

impl Edges {
    const OPENED: u16 = 1;
    const READABLE: u16 = 1 << 1;
    const FINISHED: u16 = 1 << 2;
    const RESET: u16 = 1 << 3;
    const STOPPED: u16 = 1 << 4;
    const WRITABLE: u16 = 1 << 5;
    const PROGRESS: u16 = 1 << 6;
    const CREDIT: u16 = 1 << 7;
    const SENT: u16 = 1 << 8;
    /// The data edges, which a coalescing take takes together.
    const DATA: u16 = Self::OPENED | Self::READABLE | Self::FINISHED;

    /// Clears `bit`, returning whether it was set.
    fn take(&mut self, bit: u16) -> bool {
        let had = self.0 & bit != 0;
        self.0 &= !bit;
        had
    }

    /// Takes the first pending data edge in the order `Opened`, `Readable`, `Finished`, and with
    /// `coalesce` the other pending data edges with it.
    fn take_data(&mut self, coalesce: bool) -> Option<StreamReady> {
        let (bit, edge) = if self.0 & Self::OPENED != 0 {
            (Self::OPENED, StreamReady::Opened)
        } else if self.0 & Self::READABLE != 0 {
            (Self::READABLE, StreamReady::Readable)
        } else if self.0 & Self::FINISHED != 0 {
            (Self::FINISHED, StreamReady::Finished)
        } else {
            return None;
        };
        self.0 &= !if coalesce { Self::DATA } else { bit };
        Some(edge)
    }
}

/// Control frames owed to the peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Owed(u8);

impl Owed {
    /// A MAX_STREAM_DATA with the current receive limit.
    pub(crate) const MAX_STREAM_DATA: Owed = Owed(1);
    /// A STOP_SENDING with the application's code.
    pub(crate) const STOP_SENDING: Owed = Owed(1 << 1);
    /// A RESET_STREAM, or a RESET_STREAM_AT in Reliable Reset, with the send half's code and
    /// final size.
    pub(crate) const RESET_STREAM: Owed = Owed(1 << 2);
    /// A STREAM_DATA_BLOCKED at the current send limit.
    pub(crate) const STREAM_DATA_BLOCKED: Owed = Owed(1 << 3);

    /// Returns whether every frame in `other` is owed.
    pub(crate) const fn contains(self, other: Owed) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns whether the set is empty.
    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The per-stream lists other than the scheduler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum List {
    /// Streams with an undelivered readiness edge.
    Readiness = 0,
    /// Streams whose producer should be polled for data.
    PullReady = 1,
    /// Streams with an owed control frame that the half states still permit.
    Control = 2,
    /// Streams that are pull-ready, have demand (see [`StreamData::has_demand`]) or keep an
    /// undelivered `Writable` edge: the peers that share the staging budget in the wire order.
    Demand = 3,
}

const LISTS: usize = 4;

/// The null slot index, at the ends of a list and in an unlinked stream's links.
const NIL: u32 = u32::MAX;

/// One stream's state. Private to this module: every change goes through [`StreamGuard`].
struct Stream<D> {
    order: SendOrder,
    halves: Halves,
    edges: Edges,
    owed: Owed,
    /// The code of our STOP_SENDING, set by [`StreamGuard::stop_sending`].
    stop_code: Option<AppCode>,
    /// The code of the peer's STOP_SENDING, once it arrived.
    peer_stop: Option<AppCode>,
    /// The code and final size of the peer's RESET_STREAM that arrived after every byte was read,
    /// set by [`StreamGuard::on_reset_after_end`].
    read_reset: Option<(AppCode, u64)>,
    /// Whether the RESET_STREAM of a send half the peer's STOP_SENDING reset waits for the
    /// application's reset, set by [`StreamGuard::hold_reset`].
    reset_held: bool,
    /// Whether the producer returned `Pending`, or the stream is new, and has not been woken since.
    producer_pending: bool,
    /// Whether the `Closed` edge was delivered.
    closed_delivered: bool,
    data: D,
}

/// A stream with its list links.
struct Entry<D> {
    stream: Stream<D>,
    links: [Link; LISTS],
    /// One bit per [`List`] the stream is on, and [`LOST_DATA`] or [`FIN_ONLY`] while it is counted
    /// in [`Streams::lost`] or [`Streams::fin_only`].
    member: u8,
    /// Whether the prioritizer marked the stream alone (see [`PeersMut::set_alone`]), as the
    /// default plug marks the newest peer of a sequential group, or the only peer of an
    /// incremental group; cleared when the order changes, until the next reshare marks it again.
    alone: bool,
    /// Whether the prioritizer schedules the stream, at any order: set by the reindex that
    /// schedules it and cleared by the one that unschedules it.
    scheduled: bool,
    /// Whether the prioritizer schedules the stream at its order: set and cleared with
    /// `scheduled`, and cleared by an order change too. It is separate from `scheduled` because a
    /// stream that changes its order and stops sending before one reindex is still scheduled, and
    /// that reindex has to unschedule it.
    placed: bool,
    /// The next stream on the flush list, the stream's own slot at the end of the list, or
    /// [`NIL`] while the stream is not on it.
    flush: u32,
}

#[derive(Clone, Copy)]
struct Link {
    prev: u32,
    next: u32,
}

const UNLINKED: Link = Link {
    prev: NIL,
    next: NIL,
};

#[derive(Clone, Copy)]
struct ListHead {
    head: u32,
    tail: u32,
    len: u32,
}

const EMPTY_LIST: ListHead = ListHead {
    head: NIL,
    tail: NIL,
    len: 0,
};

/// The membership a stream's state calls for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Membership {
    /// One bit per [`List`], and [`LOST_DATA`] or [`FIN_ONLY`] if the stream counts in
    /// [`Streams::lost`] or [`Streams::fin_only`].
    lists: u8,
    scheduled: Option<SendOrder>,
    reap: bool,
}

/// The membership bit of a stream whose send buffer holds lost bytes or a lost FIN. It sits
/// beside the [`List`] bits, so a reindex counts the stream without another load.
const LOST_DATA: u8 = 1 << 7;
/// The membership bit of a stream whose next frame is its FIN alone: every byte was sent, and the
/// stream does not have lost data.
const FIN_ONLY: u8 = 1 << 6;
// The list bits sit below `FIN_ONLY` and `LOST_DATA`; bits `LISTS` to 5 are free.
const _: () = assert!(LISTS < 7);

impl List {
    pub(crate) const ALL: [List; LISTS] = [
        List::Readiness,
        List::PullReady,
        List::Control,
        List::Demand,
    ];

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

impl<D: StreamData> Stream<D> {
    /// Returns the owed control frames that the half states, and for RESET_STREAM_AT the data
    /// parts, still permit.
    fn due(&self) -> Owed {
        if self.owed.0 == 0 {
            return self.owed;
        }
        let (send, recv) = (self.halves.send, self.halves.recv);
        let mut permitted = 0;
        let reset = match send {
            Some(SendState::ResetSent { .. }) => true,
            Some(SendState::ReliableReset { .. }) => !self.data.has_unsent(),
            _ => false,
        };
        if reset {
            permitted |= Owed::RESET_STREAM.0;
        }
        if send.is_some_and(|s| s.may_send_data_blocked()) {
            permitted |= Owed::STREAM_DATA_BLOCKED.0;
        }
        if recv.is_some_and(|r| r.may_send_stop_sending()) {
            permitted |= Owed::STOP_SENDING.0;
        }
        if recv.is_some_and(|r| r.may_send_max_stream_data()) {
            permitted |= Owed::MAX_STREAM_DATA.0;
        }
        Owed(self.owed.0 & permitted)
    }

    /// Returns whether the stream belongs on the readiness list: an edge is undelivered, or the
    /// stream is closed and its `Closed` edge is not delivered yet.
    fn ready(&self) -> bool {
        self.edges.0 != 0 || (self.halves.is_closed() && !self.closed_delivered)
    }

    fn membership(&self) -> Membership {
        let mut lists = 0;
        if self.ready() {
            lists |= List::Readiness.bit();
        }
        let send = self.halves.send;
        if send.is_some_and(|s| s.takes_new_data()) {
            let pull = !self.producer_pending && self.data.has_pull_room();
            if pull {
                lists |= List::PullReady.bit();
            }
            // A ready producer and staged bytes, at the cap or not, are demand, and a refused
            // sender keeps its demand until its `Writable` edge is delivered.
            if pull || self.data.has_demand() || self.edges.0 & Edges::WRITABLE != 0 {
                lists |= List::Demand.bit();
            }
        }
        if !self.due().is_empty() {
            lists |= List::Control.bit();
        }
        // Lost data and a lone FIN are a sendable stream's wire data, so only a scheduled stream
        // carries either bit.
        let wire = if send.is_some_and(|s| s.may_send_stream()) {
            self.data.wire_data()
        } else {
            None
        };
        match wire {
            Some(Pending::Retransmit) => lists |= LOST_DATA,
            Some(Pending::Fin) => lists |= FIN_ONLY,
            Some(Pending::New { .. }) | None => {}
        }
        Membership {
            lists,
            scheduled: wire.is_some().then_some(self.order),
            reap: self.halves.is_closed() && self.closed_delivered && self.edges.0 == 0,
        }
    }
}

/// The stream events a connection counts in its [`ConnCounters`](crate::ConnCounters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamCounters {
    /// Streams created.
    pub(crate) opened: u32,
    /// Streams removed once closed, and those left when the connection ends or discards them.
    pub(crate) closed: u32,
    /// Peer streams opened up to the limit the peer was given, bidirectional then
    /// unidirectional.
    pub(crate) saturated: [u32; 2],
    /// STREAM frames outside probes that carried bytes or a FIN declared lost.
    pub(crate) retransmissions: u32,
    /// MAX_DATA frames written.
    pub(crate) conn_flow_updates: u32,
    /// MAX_STREAM_DATA frames written.
    pub(crate) stream_flow_updates: u32,
    /// Times the sender was blocked at a new connection limit.
    pub(crate) conn_flow_blocked: u32,
    /// Times a stream's sender was blocked at a new stream limit.
    pub(crate) stream_flow_blocked: u32,
}

/// A connection's streams with their lists, and the prioritizer `P`, which holds their wire order
/// and the split of the staging budget among the streams on the demand list.
pub(crate) struct Streams<D, P = MvfstOrder> {
    table: StreamTable<Entry<D>>,
    lists: [ListHead; LISTS],
    plug: P,
    /// How many streams have lost bytes or a lost FIN in their send buffers, kept by the reindex
    /// that every guard runs when dropped, so every change to a send buffer's lost state is
    /// counted: a loss, a retransmission, an acknowledgment of lost bytes or a reset.
    lost: u32,
    /// How many streams have only an unsent FIN to send, kept by the same reindex.
    fin_only: u32,
    /// Whether taking a stream's `Opened`, `Readable` or `Finished` edge takes all of its pending
    /// data edges at once (see
    /// [`Connection::coalesce_data_edges`](crate::Connection::coalesce_data_edges)).
    coalesce: bool,
    /// The first stream on the flush list, or [`NIL`].
    flush_head: u32,
    /// The stream events counted since the connection last took them.
    pub(crate) counters: StreamCounters,
    /// Whether [`close_counts`](Self::close_counts) counted every stream left as closed, after
    /// which opening and reaping streams do not count.
    counts_closed: bool,
    /// The reindexes run so far, one per dropped guard.
    #[cfg(test)]
    reindexes: u64,
    /// Whether [`take_list_edge`](Self::take_list_edge) takes edges, so that tests can compare
    /// its path with the guard's.
    #[cfg(test)]
    list_edges: bool,
}

/// Exclusive access to one stream; dropping it reindexes the stream.
pub(crate) struct StreamGuard<'a, D: StreamData, P: Prioritizer = MvfstOrder> {
    streams: &'a mut Streams<D, P>,
    slot: u32,
    id: StreamId,
}

/// Read-only access to one stream, so that frame sources pick candidates without changing state.
pub(crate) struct StreamRef<'a, D> {
    stream: &'a Stream<D>,
    /// The lists the stream is on, as [`Entry::member`] holds them.
    member: u8,
    slot: u32,
    id: StreamId,
}

/// Returns the stream `id`, whose state is `stream` and whose list bits are `member`, as the
/// prioritizer reads it.
fn peer<D: StreamData>(id: StreamId, stream: &Stream<D>, member: u8) -> Peer {
    Peer {
        id,
        order: stream.order,
        demand: member & List::Demand.bit() != 0,
        pull: member & List::PullReady.bit() != 0,
        figures: stream.data.figures(),
    }
}

/// The streams as the prioritizer reads them, and read-only beside a split's calls.
pub(crate) struct View<'a, D>(&'a StreamTable<Entry<D>>);

impl<'a, D> View<'a, D> {
    /// Returns the stream in slab slot `slot`, read-only.
    pub(crate) fn get_slot(&self, slot: u32) -> Option<StreamRef<'a, D>> {
        let (_, id, entry) = self.0.map().get_slot(slot)?;
        Some(StreamRef {
            stream: &entry.stream,
            member: entry.member,
            slot,
            id,
        })
    }
}

impl<D: StreamData> Peers for View<'_, D> {
    fn peer(&self, slot: u32) -> Option<Peer> {
        let (_, id, entry) = self.0.map().get_slot(slot)?;
        Some(peer(id, &entry.stream, entry.member))
    }
}

/// The streams as the prioritizer reads them, with the alone marks it sets.
struct ViewMut<'a, D>(&'a mut StreamTable<Entry<D>>);

impl<D: StreamData> Peers for ViewMut<'_, D> {
    fn peer(&self, slot: u32) -> Option<Peer> {
        let (_, id, entry) = self.0.map().get_slot(slot)?;
        Some(peer(id, &entry.stream, entry.member))
    }
}

impl<D: StreamData> PeersMut for ViewMut<'_, D> {
    fn set_alone(&mut self, slot: u32, alone: bool) {
        match self.0.get_slot_mut(slot) {
            Some((_, _, entry)) => entry.alone = alone,
            // Invariant: the prioritizer marks only live streams.
            None => unreachable!("slot {slot} is not a live stream"),
        }
    }
}

impl<D: StreamData, P: Prioritizer> Streams<D, P> {
    /// Creates an empty set for the endpoint whose role is `side`, advertising `max_streams_bidi`
    /// and `max_streams_uni`, with `quantum` for a prioritizer that counts turns in bytes (see
    /// [`Prioritizer::new`]).
    pub(crate) fn new(
        side: Side,
        max_streams_bidi: u64,
        max_streams_uni: u64,
        quantum: u64,
    ) -> Self {
        Streams {
            table: StreamTable::new(side, max_streams_bidi, max_streams_uni),
            lists: [EMPTY_LIST; LISTS],
            plug: P::new(quantum),
            lost: 0,
            fin_only: 0,
            coalesce: false,
            flush_head: NIL,
            counters: StreamCounters::default(),
            counts_closed: false,
            #[cfg(test)]
            reindexes: 0,
            #[cfg(test)]
            list_edges: true,
        }
    }

    /// Returns how many streams have lost bytes or a lost FIN in their send buffers.
    pub(crate) fn lost(&self) -> u32 {
        self.lost
    }

    /// Returns how many streams have only an unsent FIN to send: every byte is sent, and the stream
    /// does not count in [`lost`](Self::lost).
    pub(crate) fn fin_only(&self) -> u32 {
        self.fin_only
    }

    /// Returns how many reindexes ran, one per dropped guard.
    #[cfg(test)]
    pub(crate) fn reindexes(&self) -> u64 {
        self.reindexes
    }

    /// Turns [`take_list_edge`](Self::take_list_edge) on or off; while it is off, every edge goes
    /// through the guard.
    #[cfg(test)]
    pub(crate) fn set_list_edges(&mut self, on: bool) {
        self.list_edges = on;
    }

    /// Turns coalescing of each stream's pending `Opened`, `Readable` and `Finished` edges on or
    /// off, from the next take.
    pub(crate) fn set_coalesce(&mut self, on: bool) {
        self.coalesce = on;
    }

    /// Counts every stream still here as closed, once, as the connection ends or discards them,
    /// so that each stream counted opened is counted closed once, as mvfst counts the streams it
    /// clears on close. Streams opened or reaped afterwards are not counted.
    pub(crate) fn close_counts(&mut self) {
        if self.counts_closed {
            return;
        }
        self.counts_closed = true;
        let live = u32::try_from(self.table.map().len()).unwrap_or(u32::MAX);
        add(&mut self.counters.closed, live);
    }

    /// Counts a stream opened, unless [`close_counts`](Self::close_counts) ran.
    fn count_opened(&mut self) {
        if !self.counts_closed {
            bump(&mut self.counters.opened);
        }
    }

    /// Counts peer stream `id` opened by a frame, and the peer reaching its stream limit if `id`
    /// took it there. Kept out of [`peer_frame`](Self::peer_frame), which runs for each STREAM
    /// frame, so that it stays small enough to inline.
    #[cold]
    fn count_peer_opened(&mut self, id: StreamId) {
        self.count_opened();
        if self.table.saturates(id) {
            bump(&mut self.counters.saturated[dir_index(id.dir())]);
        }
    }

    /// Opens a local stream at `order` with data parts `data`.
    pub(crate) fn open_local(
        &mut self,
        dir: Dir,
        order: SendOrder,
        data: D,
    ) -> Result<StreamGuard<'_, D, P>, OpenError> {
        let side = self.table.side();
        let (id, key) = self
            .table
            .open_local(dir, |id| Entry::new(Halves::new(side, id), order, data))?;
        self.count_opened();
        Ok(self.guard(key.slot(), id))
    }

    /// Returns the stream a peer frame names (see [`StreamTable::peer_frame`]), or `None` if it
    /// was reaped. A stream the frame opens gets its order and data parts from `make` and an
    /// `Opened` edge.
    pub(crate) fn peer_frame(
        &mut self,
        id: StreamId,
        half: Half,
        make: impl FnOnce(StreamId) -> (SendOrder, D),
    ) -> Result<Option<StreamGuard<'_, D, P>>, TransportErrorCode> {
        let side = self.table.side();
        let found = self.table.peer_frame(id, half, |id| {
            let (order, data) = make(id);
            Entry::new(Halves::new(side, id), order, data)
        })?;
        Ok(match found {
            PeerStream::Live(key) => Some(self.guard(key.slot(), id)),
            PeerStream::Opened(key) => {
                self.count_peer_opened(id);
                self.entry_mut(key.slot()).stream.edges.0 |= Edges::OPENED;
                Some(self.guard(key.slot(), id))
            }
            PeerStream::Closed => None,
        })
    }

    /// Materializes `id` if it is a peer stream opened implicitly and not yet named by a frame
    /// (see [`StreamTable::materialize`]), with the order and data parts `make` gives; returns
    /// whether it did. The application looked it up by ID, so it does not get an `Opened` edge.
    pub(crate) fn materialize(
        &mut self,
        id: StreamId,
        make: impl FnOnce(StreamId) -> (SendOrder, D),
    ) -> bool {
        let side = self.table.side();
        let Some(key) = self.table.materialize(id, |id| {
            let (order, data) = make(id);
            Entry::new(Halves::new(side, id), order, data)
        }) else {
            return false;
        };
        self.count_opened();
        self.reindex(key.slot(), id);
        true
    }

    /// Returns every open stream, read-only, for the empty-attempt digest.
    #[cfg(debug_assertions)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = StreamRef<'_, D>> {
        self.table.map().iter().map(|(key, id, entry)| StreamRef {
            stream: &entry.stream,
            member: entry.member,
            slot: key.slot(),
            id,
        })
    }

    /// Returns `id`'s stream, read-only, if it is open.
    pub(crate) fn get(&self, id: StreamId) -> Option<StreamRef<'_, D>> {
        self.get_slot(self.table.map().key(id)?.slot())
    }

    /// Returns the stream in slab slot `slot`, read-only.
    pub(crate) fn get_slot(&self, slot: u32) -> Option<StreamRef<'_, D>> {
        View(&self.table).get_slot(slot)
    }

    /// Returns `id`'s stream, or `None` if `id` never opened or was reaped.
    pub(crate) fn stream(&mut self, id: StreamId) -> Option<StreamGuard<'_, D, P>> {
        let key = self.table.map().key(id)?;
        Some(self.guard(key.slot(), id))
    }

    /// Returns the stream in slab slot `slot`, as named by a list or the scheduler.
    pub(crate) fn by_slot(&mut self, slot: u32) -> Option<StreamGuard<'_, D, P>> {
        let (_, id, _) = self.table.map().get_slot(slot)?;
        Some(self.guard(slot, id))
    }

    /// Takes the next readiness edge of the stream in `slot` without a guard if it is `Opened`,
    /// `Readable` or `Finished`, the first three in [`StreamGuard::take_edge`]'s order, and returns
    /// it with the stream's ID. While [coalescing](Self::set_coalesce) is on, it takes the stream's
    /// other pending data edges with it. For any other edge, or a stream without one, it returns
    /// `None` and changes nothing, and the edge goes through the guard.
    ///
    /// Taking these edges clears their bits and changes no other input of list membership,
    /// scheduling or the shares: the halves, the `Closed` delivery, the order, the producer, the
    /// data parts, the owed frames and the `Writable` bit stay as the last reindex left them. So
    /// only the edge bits, the readiness bit and the readiness links change, and the stream leaves
    /// the readiness list at the edge where a reindex would take it off. This is not a general
    /// unguarded accessor: lost data, the lone FIN, the prioritizer, the shares and reaping are
    /// left to the guard.
    pub(crate) fn take_list_edge(&mut self, slot: u32) -> Option<(StreamId, StreamReady)> {
        #[cfg(test)]
        if !self.list_edges {
            return None;
        }
        let (_, id, entry) = self.table.get_slot_mut(slot)?;
        let stream = &mut entry.stream;
        let edge = stream.edges.take_data(self.coalesce)?;
        #[cfg(test)]
        census::count(|c| c.list_edges += 1);
        if !stream.ready() {
            entry.member &= !List::Readiness.bit();
            self.unlink(List::Readiness, slot);
        }
        #[cfg(debug_assertions)]
        self.check_list_edge(slot, id);
        Some((id, edge))
    }

    /// Checks that the stream in `slot`, `id`, is indexed as a full reindex would leave it after a
    /// list edge.
    #[cfg(debug_assertions)]
    fn check_list_edge(&self, slot: u32, id: StreamId) {
        let entry = self
            .entry(slot)
            .expect("a list edge leaves its stream live");
        let want = entry.stream.membership();
        assert_eq!(
            want.lists, entry.member,
            "taking an Opened, Readable or Finished edge changes only the readiness membership of \
             stream {id}"
        );
        assert_eq!(
            want.scheduled,
            self.plug.order(slot),
            "taking an Opened, Readable or Finished edge does not change the scheduling of stream \
             {id}"
        );
        assert!(
            !want.reap,
            "taking an Opened, Readable or Finished edge does not reap stream {id}: only its Closed \
             edge does"
        );
    }

    /// Takes every stream off the flush list and hands `publish` its data parts, without a guard.
    /// `publish` only publishes received bytes, which changes no input of list membership,
    /// scheduling or the shares, so a reindex would not change anything.
    pub(crate) fn flush(&mut self, mut publish: impl FnMut(&mut D)) {
        let mut slot = std::mem::replace(&mut self.flush_head, NIL);
        while slot != NIL {
            let entry = self.entry_mut(slot);
            let next = std::mem::replace(&mut entry.flush, NIL);
            #[cfg(debug_assertions)]
            let before = entry.stream.membership();
            publish(&mut entry.stream.data);
            #[cfg(debug_assertions)]
            assert_eq!(
                entry.stream.membership(),
                before,
                "publishing received bytes does not change the membership of the stream in slot \
                 {slot}"
            );
            slot = if next == slot { NIL } else { next };
        }
    }

    /// Takes the stream in `slot` off the flush list. A stream is reaped on the list only where
    /// its receive batch did not end in a flush, as in tests that drive the streams directly.
    #[cold]
    fn unqueue_flush(&mut self, slot: u32) {
        let next = std::mem::replace(&mut self.entry_mut(slot).flush, NIL);
        let after = if next == slot { NIL } else { next };
        if self.flush_head == slot {
            self.flush_head = after;
            return;
        }
        let mut at = self.flush_head;
        while at != NIL {
            let entry = self.entry_mut(at);
            if entry.flush == slot {
                entry.flush = if after == NIL { at } else { after };
                return;
            }
            at = if entry.flush == at { NIL } else { entry.flush };
        }
        unreachable!("stream {slot} links into the flush list but is not on it");
    }

    /// Returns the first stream on `list`.
    pub(crate) fn first(&self, list: List) -> Option<u32> {
        let head = self.lists[list as usize].head;
        (head != NIL).then_some(head)
    }

    /// Returns the stream after `slot` on `list`.
    #[cfg(test)]
    pub(crate) fn next_on(&self, list: List, slot: u32) -> Option<u32> {
        let next = self.entry(slot)?.links[list as usize].next;
        (next != NIL).then_some(next)
    }

    /// Returns whether the stream in `slot` is on `list`.
    #[cfg(test)]
    pub(crate) fn is_on(&self, list: List, slot: u32) -> bool {
        self.entry(slot)
            .is_some_and(|entry| entry.member & list.bit() != 0)
    }

    /// Returns the number of streams on `list`.
    #[cfg(any(test, debug_assertions))]
    pub(crate) fn len(&self, list: List) -> usize {
        self.lists[list as usize].len as usize
    }

    /// Returns the prioritizer, for a packet build to walk the wire order with its cursor.
    pub(crate) fn prioritizer(&self) -> &P {
        &self.plug
    }

    /// Commits `bytes` of stream `id`, in `slot`, sealed in a packet, whether or not the build has
    /// since unscheduled the stream (see [`Prioritizer::commit`]).
    pub(crate) fn commit(&mut self, slot: u32, id: StreamId, bytes: u64) {
        self.plug.commit(slot, id, bytes, &View(&self.table));
    }

    /// Returns the allowance the prioritizer gives `asker` of `left` free bytes of the staging
    /// budget (see [`Prioritizer::allowance`]).
    pub(crate) fn allowance(&self, asker: Peer, left: u64) -> u64 {
        self.plug.allowance(asker, left, &View(&self.table))
    }

    /// Splits as [`split_with`](Self::split_with) does, without passing the streams.
    #[cfg(test)]
    pub(crate) fn split(
        &mut self,
        left: u64,
        mut f: impl FnMut(u32, Peer, u64, u64) -> ControlFlow<()>,
    ) {
        self.split_with(left, |_, slot, peer, allowance, share| {
            f(slot, peer, allowance, share)
        });
    }

    /// Splits `left` free bytes of the staging budget among the streams on the demand list in wire
    /// order (see [`Prioritizer::split`]), and passes `f` the streams as well, so that it can read
    /// what a [`Peer`] leaves out.
    pub(crate) fn split_with(
        &mut self,
        left: u64,
        mut f: impl FnMut(&View<'_, D>, u32, Peer, u64, u64) -> ControlFlow<()>,
    ) {
        let view = View(&self.table);
        self.plug
            .split(left, &view, |slot, peer, allowance, share| {
                #[cfg(test)]
                census::count(|c| c.split_visits += 1);
                f(&view, slot, peer, allowance, share)
            });
    }

    /// Returns the limit for peer streams in direction `dir` that the next MAX_STREAMS carries.
    pub(crate) fn max_streams(&self, dir: Dir) -> u64 {
        self.table.max_streams(dir)
    }

    /// Returns the highest limit for peer streams in direction `dir` sent (see
    /// [`StreamTable::sent_max_streams`]).
    pub(crate) fn sent_max_streams(&self, dir: Dir) -> u64 {
        self.table.sent_max_streams(dir)
    }

    /// Records that a MAX_STREAMS carrying `max` for direction `dir` was sealed (see
    /// [`StreamTable::on_max_streams_sent`]).
    pub(crate) fn on_max_streams_sent(&mut self, dir: Dir, max: u64) {
        self.table.on_max_streams_sent(dir, max);
    }

    /// Returns how many more local streams in direction `dir` can be opened (see
    /// [`StreamTable::openable_local`]).
    pub(crate) fn openable_local(&self, dir: Dir) -> u64 {
        self.table.openable_local(dir)
    }

    /// Returns the peer's limit for `dir` if it stops the next local open.
    pub(crate) fn streams_blocked(&self, dir: Dir) -> Option<u64> {
        self.table.streams_blocked(dir)
    }

    /// Returns the peer's limit on local streams in direction `dir`, and the index of the next one.
    pub(crate) fn local_limit(&self, dir: Dir) -> (u64, u64) {
        self.table.local_limit(dir)
    }

    /// Applies the peer's stream limit for `dir` (see [`StreamTable::on_peer_max_streams`]).
    pub(crate) fn on_peer_max_streams(
        &mut self,
        dir: Dir,
        max: u64,
    ) -> Result<bool, TransportErrorCode> {
        self.table.on_peer_max_streams(dir, max)
    }

    /// Stops new streams (see [`StreamTable::shutdown`]).
    pub(crate) fn shutdown(&mut self) {
        self.table.shutdown();
    }

    /// Returns whether any stream is open (see [`StreamTable::has_open`]).
    pub(crate) fn has_open(&self) -> bool {
        self.table.has_open()
    }

    fn guard(&mut self, slot: u32, id: StreamId) -> StreamGuard<'_, D, P> {
        StreamGuard {
            streams: self,
            slot,
            id,
        }
    }

    fn entry(&self, slot: u32) -> Option<&Entry<D>> {
        self.table.map().get_slot(slot).map(|(_, _, entry)| entry)
    }

    fn entry_mut(&mut self, slot: u32) -> &mut Entry<D> {
        match self.table.get_slot_mut(slot) {
            Some((_, _, entry)) => entry,
            // Invariant: guards and list links name only live slots.
            None => unreachable!("slot {slot} is not a live stream"),
        }
    }

    /// Recomputes the stream's list and scheduler membership from its state, and reaps it if
    /// it is closed and its last edge was delivered.
    fn reindex(&mut self, slot: u32, id: StreamId) {
        #[cfg(test)]
        {
            self.reindexes += 1;
            census::count(|c| c.reindexes += 1);
        }
        let Some(entry) = self.entry(slot) else {
            return;
        };
        let want = entry.stream.membership();
        let (have, alone) = (entry.member, entry.alone);
        let (scheduled, placed) = (entry.scheduled, entry.placed);
        let queued = entry.flush != NIL;
        debug_assert_eq!(
            scheduled,
            self.plug.order(slot).is_some(),
            "the scheduled bit of stream {id} says whether the prioritizer schedules it"
        );
        debug_assert!(
            !placed || self.plug.order(slot) == Some(entry.stream.order),
            "the placed bit of stream {id} means that the prioritizer schedules it at its order"
        );
        let changed = want.lists ^ have;
        if changed != 0 {
            for list in List::ALL {
                if changed & list.bit() != 0 {
                    if want.lists & list.bit() != 0 {
                        self.link(list, slot);
                    } else {
                        self.unlink(list, slot);
                    }
                }
            }
            self.entry_mut(slot).member = want.lists;
            if changed & LOST_DATA != 0 {
                if want.lists & LOST_DATA != 0 {
                    self.lost += 1;
                } else {
                    self.lost -= 1;
                }
            }
            if changed & FIN_ONLY != 0 {
                if want.lists & FIN_ONLY != 0 {
                    self.fin_only += 1;
                } else {
                    self.fin_only -= 1;
                }
            }
        }
        let moved = match want.scheduled {
            // Scheduled at its order already: an insert would change nothing.
            Some(_) if placed => false,
            Some(order) => {
                #[cfg(test)]
                census::count(|c| c.plug_inserts += 1);
                let moved = self.plug.insert(slot, id, order);
                self.set_place(slot, true);
                moved
            }
            // Not scheduled: a remove would change nothing.
            None if !scheduled => false,
            None => {
                #[cfg(test)]
                census::count(|c| c.plug_removes += 1);
                let moved = self.plug.remove(slot);
                self.set_place(slot, false);
                moved
            }
        };
        let demand = List::Demand.bit();
        if (have | want.lists) & demand == 0 {
            // The prioritizer holds only streams on the demand list, and a stream that leaves it
            // is reshared, which clears `alone`.
            debug_assert!(
                !alone && !self.plug.is_peer(slot),
                "stream {id} without demand is marked alone or is in the shares"
            );
        } else if !alone || want.lists & demand == 0 {
            // The prioritizer does not follow a stream marked alone that keeps its demand: for the
            // default plug, the newest peer of a sequential group, or the only peer of an
            // incremental group.
            self.plug
                .reshare(slot, moved, &mut ViewMut(&mut self.table));
        }
        if want.reap {
            debug_assert!(want.lists == 0 && want.scheduled.is_none());
            if queued {
                self.unqueue_flush(slot);
            }
            self.plug.forget(slot);
            self.table.reap(id);
            if !self.counts_closed {
                bump(&mut self.counters.closed);
            }
        }
    }

    /// Records that the prioritizer schedules the stream in `slot` at its order, or that it does
    /// not schedule it.
    fn set_place(&mut self, slot: u32, scheduled: bool) {
        let entry = self.entry_mut(slot);
        (entry.scheduled, entry.placed) = (scheduled, scheduled);
    }

    fn link(&mut self, list: List, slot: u32) {
        let tail = self.lists[list as usize].tail;
        self.entry_mut(slot).links[list as usize] = Link {
            prev: tail,
            next: NIL,
        };
        if tail == NIL {
            self.lists[list as usize].head = slot;
        } else {
            #[cfg(test)]
            census::count(|c| c.neighbour_link_writes += 1);
            self.entry_mut(tail).links[list as usize].next = slot;
        }
        let head = &mut self.lists[list as usize];
        head.tail = slot;
        head.len += 1;
    }

    fn unlink(&mut self, list: List, slot: u32) {
        let Link { prev, next } = self.entry_mut(slot).links[list as usize];
        self.entry_mut(slot).links[list as usize] = UNLINKED;
        if prev == NIL {
            self.lists[list as usize].head = next;
        } else {
            #[cfg(test)]
            census::count(|c| c.neighbour_link_writes += 1);
            self.entry_mut(prev).links[list as usize].next = next;
        }
        if next == NIL {
            self.lists[list as usize].tail = prev;
        } else {
            #[cfg(test)]
            census::count(|c| c.neighbour_link_writes += 1);
            self.entry_mut(next).links[list as usize].prev = prev;
        }
        self.lists[list as usize].len -= 1;
    }
}

/// Returns the send half, or the error for an event on a stream that lacks one.
fn send_half<'a>(
    halves: &'a mut Halves,
    event: &'static str,
) -> Result<&'a mut SendState, InvalidTransition> {
    halves.send.as_mut().ok_or(InvalidTransition {
        state: "absent",
        event,
    })
}

/// Returns the receive half, or the error for an event on a stream that lacks one.
fn recv_half<'a>(
    halves: &'a mut Halves,
    event: &'static str,
) -> Result<&'a mut RecvState, InvalidTransition> {
    halves.recv.as_mut().ok_or(InvalidTransition {
        state: "absent",
        event,
    })
}

impl<D> Entry<D> {
    fn new(halves: Halves, order: SendOrder, data: D) -> Self {
        Entry {
            stream: Stream {
                order,
                halves,
                edges: Edges::default(),
                owed: Owed::default(),
                stop_code: None,
                peer_stop: None,
                read_reset: None,
                reset_held: false,
                producer_pending: true,
                closed_delivered: false,
                data,
            },
            links: [UNLINKED; LISTS],
            member: 0,
            alone: false,
            scheduled: false,
            placed: false,
            flush: NIL,
        }
    }
}

impl<D: StreamData, P: Prioritizer> StreamGuard<'_, D, P> {
    /// Returns the stream's ID.
    pub(crate) fn id(&self) -> StreamId {
        self.id
    }

    /// Returns the stream's state, read-only.
    pub(crate) fn view(&self) -> StreamRef<'_, D> {
        match self.streams.get_slot(self.slot) {
            Some(view) => view,
            // Invariant: a guard names a live slot; only its own drop reaps it.
            None => unreachable!("guarded slot {} is not live", self.slot),
        }
    }

    fn stream_mut(&mut self) -> &mut Stream<D> {
        &mut self.streams.entry_mut(self.slot).stream
    }

    /// Moves the stream to `order` in the wire order.
    pub(crate) fn set_order(&mut self, order: SendOrder) {
        let entry = self.streams.entry_mut(self.slot);
        entry.stream.order = order;
        entry.alone = false;
        entry.placed = false;
    }

    /// Records whether the stream's producer is pending: it returned `Pending`, or it has not
    /// been woken since the stream opened. A pending producer's stream is not pull-ready.
    pub(crate) fn set_producer_pending(&mut self, pending: bool) {
        self.stream_mut().producer_pending = pending;
    }

    /// Puts the stream on the flush list, unless it is on it: its receive buffer holds bytes for
    /// the flush that ends the receive batch.
    pub(crate) fn queue_flush(&mut self) {
        let (slot, head) = (self.slot, self.streams.flush_head);
        let entry = self.streams.entry_mut(slot);
        if entry.flush == NIL {
            entry.flush = if head == NIL { slot } else { head };
            self.streams.flush_head = slot;
        }
    }

    /// Records that a STREAM frame (with the FIN bit if `fin`) or a STREAM_DATA_BLOCKED frame
    /// (`fin` false) was sealed.
    pub(crate) fn on_sent(&mut self, fin: bool) -> Result<Transition, InvalidTransition> {
        send_half(&mut self.stream_mut().halves, "on_sent")?.on_sent(fin)
    }

    /// Records that every byte and the FIN are acknowledged.
    pub(crate) fn on_all_acked(&mut self) -> Result<Transition, InvalidTransition> {
        send_half(&mut self.stream_mut().halves, "on_all_acked")?.on_all_acked()
    }

    /// Abandons the send half with RESET_STREAM carrying `code` and `final_size` (the bytes sent
    /// so far), and marks the frame owed. Pending writable, progress, sent and credit edges are
    /// dropped: the half does not take bytes, and the reset cancels the tracked offsets and the
    /// armed credit value.
    pub(crate) fn reset(
        &mut self,
        code: AppCode,
        final_size: u64,
    ) -> Result<Transition, InvalidTransition> {
        let stream = self.stream_mut();
        let transition = send_half(&mut stream.halves, "reset")?.reset(code, final_size)?;
        stream.owed.0 |= Owed::RESET_STREAM.0;
        stream.edges.0 &= !(Edges::WRITABLE | Edges::PROGRESS | Edges::SENT | Edges::CREDIT);
        Ok(transition)
    }

    /// Resets the send half with RESET_STREAM_AT carrying `code` and `final_size`, and marks the
    /// frame due. Pending writable and credit edges are dropped, as the half does not take bytes
    /// and the reset cancels the armed credit value. A pending progress edge stays if
    /// `keep_progress`, when its offset is up to the reliable size, since those bytes are still
    /// delivered; one past it is cancelled. A pending sent edge stays, as its bytes were sent.
    pub(crate) fn reset_at(
        &mut self,
        code: AppCode,
        final_size: u64,
        keep_progress: bool,
    ) -> Result<Transition, InvalidTransition> {
        let stream = self.stream_mut();
        let transition = send_half(&mut stream.halves, "reset_at")?.reset_at(code, final_size)?;
        stream.owed.0 |= Owed::RESET_STREAM.0;
        stream.edges.0 &= !(Edges::WRITABLE | Edges::CREDIT);
        if !keep_progress {
            stream.edges.0 &= !Edges::PROGRESS;
        }
        Ok(transition)
    }

    /// Records that the application staged the FIN, and drops a pending writable edge: the half
    /// does not take more bytes.
    pub(crate) fn on_fin_staged(&mut self) {
        self.stream_mut().edges.0 &= !Edges::WRITABLE;
    }

    /// Records that the application tracks a new offset, and drops a pending progress edge, which
    /// was for the offset tracked before.
    pub(crate) fn on_track(&mut self) {
        self.stream_mut().edges.0 &= !Edges::PROGRESS;
    }

    /// Records that the application arms a new credit value, and drops a pending credit edge,
    /// which was for the value armed before.
    pub(crate) fn on_credit_armed(&mut self) {
        self.stream_mut().edges.0 &= !Edges::CREDIT;
    }

    /// Records that the application tracks a new offset for sending, and drops a pending sent
    /// edge: it reported the offset tracked before.
    pub(crate) fn on_track_sent(&mut self) {
        self.stream_mut().edges.0 &= !Edges::SENT;
    }

    /// Records that a packet carrying the RESET_STREAM was acknowledged.
    pub(crate) fn on_reset_acked(&mut self) -> Result<Transition, InvalidTransition> {
        let stream = self.stream_mut();
        let transition = send_half(&mut stream.halves, "on_reset_acked")?.on_reset_acked()?;
        stream.owed.0 &= !Owed::RESET_STREAM.0;
        Ok(transition)
    }

    /// Owes `frames`: a receive limit worth advertising, a send limit that blocks staged bytes,
    /// or a lost frame that is due again. A frame the half states no longer permit stays off the
    /// control list. Returns whether any of them became due for the control source to send.
    pub(crate) fn owe(&mut self, frames: Owed) -> bool {
        let stream = self.stream_mut();
        let before = stream.due().0;
        stream.owed.0 |= frames.0;
        stream.due().0 & !before != 0
    }

    /// Records that `frames` were sealed in a packet and are no longer owed.
    pub(crate) fn on_control_sent(&mut self, frames: Owed) {
        self.stream_mut().owed.0 &= !frames.0;
    }

    /// Requests that the peer stop sending: a STOP_SENDING carrying `code` is owed while the
    /// receive half is in Recv or Size Known. Repeat requests are ignored. Ingress is dropped from
    /// now on, and so are pending data edges.
    pub(crate) fn stop_sending(&mut self, code: AppCode) -> Result<Transition, InvalidTransition> {
        let stream = self.stream_mut();
        let recv = recv_half(&mut stream.halves, "stop_sending")?;
        if stream.stop_code.is_some() {
            return Ok(Transition::Unchanged);
        }
        if !recv.may_send_stop_sending() {
            return Err(InvalidTransition {
                state: recv.name(),
                event: "stop_sending",
            });
        }
        stream.stop_code = Some(code);
        stream.owed.0 |= Owed::STOP_SENDING.0;
        stream.edges.0 &= !(Edges::READABLE | Edges::FINISHED);
        Ok(Transition::Moved)
    }

    /// Records that a STREAM frame with the FIN bit arrived.
    pub(crate) fn on_fin(&mut self) -> Transition {
        let stream = self.stream_mut();
        stream
            .halves
            .recv
            .as_mut()
            .map_or(Transition::Unchanged, RecvState::on_fin)
    }

    /// Records that every byte up to the final size has arrived.
    pub(crate) fn on_all_received(&mut self) -> Result<Transition, InvalidTransition> {
        recv_half(&mut self.stream_mut().halves, "on_all_received")?.on_all_received()
    }

    /// Records that the application has read every byte up to the final size.
    pub(crate) fn on_all_data_read(&mut self) -> Result<Transition, InvalidTransition> {
        recv_half(&mut self.stream_mut().halves, "on_all_data_read")?.on_data_read()
    }

    /// Marks a readiness edge after the data parts changed: new in-order bytes, the FIN made
    /// readable, the allowance back at its low-water mark, the tracked offset acknowledged, or
    /// the offset tracked for sending sent, or the send limit raised above the armed value. Data
    /// edges after the receive half was reset or read to the end, and writable edges after the
    /// send half ended, are dropped; a reset cancels both tracked offsets and the armed value, so
    /// no progress, sent or credit edge is marked after it. RESET_STREAM_AT cancels the armed
    /// value and only the offsets past its reliable size.
    pub(crate) fn mark(&mut self, edge: Edge) {
        let stream = self.stream_mut();
        let delivering = matches!(
            stream.halves.recv,
            Some(RecvState::Recv | RecvState::SizeKnown | RecvState::DataRecvd)
        );
        let (bit, permitted) = match edge {
            Edge::Readable => (Edges::READABLE, delivering),
            Edge::Finished => (Edges::FINISHED, delivering),
            Edge::Writable => (
                Edges::WRITABLE,
                stream.halves.send.is_some_and(|s| s.takes_new_data()),
            ),
            Edge::Progress => (Edges::PROGRESS, true),
            Edge::CreditRaised => (Edges::CREDIT, true),
            Edge::Sent => (Edges::SENT, true),
        };
        if permitted {
            stream.edges.0 |= bit;
        }
    }

    /// Records that a RESET_STREAM arrived (the table has checked the stream has a receive
    /// half). Unless the receive half already ended, delivery is interrupted: pending data edges
    /// are dropped and a reset edge is marked. The connection releases the unread bytes.
    pub(crate) fn on_reset_received(&mut self, code: AppCode, final_size: u64) -> Transition {
        let stream = self.stream_mut();
        let Some(recv) = stream.halves.recv.as_mut() else {
            return Transition::Unchanged;
        };
        let transition = recv.on_reset(code, final_size);
        if transition == Transition::Moved {
            stream.edges.0 &= !(Edges::READABLE | Edges::FINISHED);
            stream.edges.0 |= Edges::RESET;
        }
        transition
    }

    /// Records a RESET_STREAM that arrived after every byte, its final size checked, for an
    /// application that takes such a reset ([`TransportConfig::reset_after_end`]). In Data Recvd
    /// delivery is interrupted as by [`on_reset_received`](Self::on_reset_received). In Data Read
    /// the half stays read: the first such frame marks a reset edge, which carries its code and
    /// final size.
    ///
    /// [`TransportConfig::reset_after_end`]: crate::TransportConfig::reset_after_end
    pub(crate) fn on_reset_after_end(&mut self, code: AppCode, final_size: u64) {
        let stream = self.stream_mut();
        match stream.halves.recv.as_mut() {
            Some(recv @ RecvState::DataRecvd) => {
                recv.on_reset_after_end(code, final_size);
                stream.edges.0 &= !(Edges::READABLE | Edges::FINISHED);
            }
            Some(RecvState::DataRead) if stream.read_reset.is_none() => {
                stream.read_reset = Some((code, final_size));
            }
            _ => return,
        }
        stream.edges.0 |= Edges::RESET;
    }

    /// Records that a STOP_SENDING arrived (the table has checked the stream has a send half).
    /// The first one marks a stopped edge in place of pending writable and credit edges, and the
    /// send half resets with the peer's code and `final_size` (the bytes sent so far) unless it
    /// already ended, queueing RESET_STREAM whatever the application does, as RFC 9000 requires
    /// until the FIN is sent, and dropping a pending progress edge.
    pub(crate) fn on_stop_sending(&mut self, code: AppCode, final_size: u64) -> Transition {
        let stream = self.stream_mut();
        let Some(send) = stream.halves.send.as_mut() else {
            return Transition::Unchanged;
        };
        if stream.peer_stop.is_some() {
            return Transition::Unchanged;
        }
        stream.peer_stop = Some(code);
        stream.edges.0 &= !(Edges::WRITABLE | Edges::CREDIT);
        stream.edges.0 |= Edges::STOPPED;
        if send.reset(code, final_size).is_ok() {
            stream.owed.0 |= Owed::RESET_STREAM.0;
            stream.edges.0 &= !Edges::PROGRESS;
        }
        Transition::Moved
    }

    /// Holds the RESET_STREAM that [`on_stop_sending`](Self::on_stop_sending) just owed until
    /// [`release_reset`](Self::release_reset) gives it the application's code.
    pub(crate) fn hold_reset(&mut self) {
        let stream = self.stream_mut();
        if stream.owed.0 & Owed::RESET_STREAM.0 != 0 {
            stream.owed.0 &= !Owed::RESET_STREAM.0;
            stream.reset_held = true;
        }
    }

    /// Owes the RESET_STREAM a STOP_SENDING holds, with `code` in place of the peer's. Returns
    /// whether one was held.
    pub(crate) fn release_reset(&mut self, code: AppCode) -> bool {
        let stream = self.stream_mut();
        if !std::mem::take(&mut stream.reset_held) {
            return false;
        }
        if let Some(SendState::ResetSent { code: held, .. }) = stream.halves.send.as_mut() {
            *held = code;
        }
        stream.owed.0 |= Owed::RESET_STREAM.0;
        true
    }

    /// Delivers the stream's next readiness edge, in the order opened, readable, finished,
    /// reset, writable, sent, stopped, credit raised, progress, and last closed. A sent edge goes
    /// before a stopped one, as the bytes it reports left before the STOP_SENDING was read; a
    /// stopped edge drops writable and credit raised ones, so neither waits with it. While
    /// coalescing is on, delivering opened, readable or finished takes the stream's other pending
    /// ones of the three with it. Delivering a reset moves the receive half to Reset Read.
    pub(crate) fn take_edge(&mut self) -> Option<StreamReady> {
        let coalesce = self.streams.coalesce;
        let stream = self.stream_mut();
        if let Some(edge) = stream.edges.take_data(coalesce) {
            return Some(edge);
        }
        let edges = &mut stream.edges;
        // A move to Reset Recvd marks the reset edge, and only its delivery leaves it; a reset
        // after every byte was read marks it with the half left in Data Read.
        if edges.take(Edges::RESET) {
            if let Some(recv) = stream.halves.recv.as_mut()
                && let RecvState::ResetRecvd { code, final_size } = *recv
            {
                let _ = recv.on_reset_read();
                return Some(StreamReady::Reset { code, final_size });
            }
            if let Some((code, final_size)) = stream.read_reset {
                return Some(StreamReady::Reset { code, final_size });
            }
        }
        if edges.take(Edges::WRITABLE) {
            return Some(StreamReady::Writable);
        }
        if edges.take(Edges::SENT) {
            return Some(StreamReady::Sent);
        }
        if edges.take(Edges::STOPPED)
            && let Some(code) = stream.peer_stop
        {
            return Some(StreamReady::Stopped { code });
        }
        if edges.take(Edges::CREDIT) {
            return Some(StreamReady::CreditRaised);
        }
        if edges.take(Edges::PROGRESS) {
            return Some(StreamReady::Progress);
        }
        if stream.halves.is_closed() && !stream.closed_delivered {
            stream.closed_delivered = true;
            return Some(StreamReady::Closed);
        }
        None
    }

    /// Returns the data parts, mutably: staging, sending, acknowledging and losing bytes,
    /// receiving and consuming them, and credit updates all change them.
    pub(crate) fn data_mut(&mut self) -> &mut D {
        &mut self.stream_mut().data
    }
}

impl<'a, D> StreamRef<'a, D> {
    /// Returns the stream's ID.
    pub(crate) fn id(&self) -> StreamId {
        self.id
    }

    /// Returns the stream's slab slot, which the scheduler and the lists name it by.
    pub(crate) fn slot(&self) -> u32 {
        self.slot
    }

    /// Returns the stream's place in the wire order.
    pub(crate) fn order(&self) -> SendOrder {
        self.stream.order
    }

    /// Returns the send half, if the stream has one here.
    pub(crate) fn send_state(&self) -> Option<SendState> {
        self.stream.halves.send
    }

    /// Returns the receive half, if the stream has one here.
    pub(crate) fn recv_state(&self) -> Option<RecvState> {
        self.stream.halves.recv
    }

    /// Returns the stream's owed control frames, whether or not its state still permits them.
    #[cfg(test)]
    pub(crate) fn owed(&self) -> Owed {
        self.stream.owed
    }

    /// Returns the owed control frames its state still permits: what the control source sends.
    pub(crate) fn due(&self) -> Owed
    where
        D: StreamData,
    {
        self.stream.due()
    }

    /// Returns the code of our STOP_SENDING, set by [`StreamGuard::stop_sending`].
    pub(crate) fn stop_code(&self) -> Option<AppCode> {
        self.stream.stop_code
    }

    /// Returns the code of the peer's STOP_SENDING, once one arrived.
    pub(crate) fn peer_stop(&self) -> Option<AppCode> {
        self.stream.peer_stop
    }

    /// Returns the code of the peer's RESET_STREAM that arrived after every byte was read, set by
    /// [`StreamGuard::on_reset_after_end`].
    pub(crate) fn read_reset(&self) -> Option<AppCode> {
        self.stream.read_reset.map(|(code, _)| code)
    }

    /// Returns the data parts.
    pub(crate) fn data(&self) -> &'a D {
        &self.stream.data
    }

    /// Returns the stream as the prioritizer reads it.
    pub(crate) fn peer(&self) -> Peer
    where
        D: StreamData,
    {
        peer(self.id, self.stream, self.member)
    }

    /// Returns the stream's own state, for the empty-attempt digest.
    #[cfg(debug_assertions)]
    pub(crate) fn digest(&self) -> impl std::fmt::Debug {
        let s = self.stream;
        (
            s.order,
            s.halves,
            s.edges,
            s.owed,
            s.stop_code,
            s.peer_stop,
            s.read_reset,
            s.reset_held,
            s.producer_pending,
            s.closed_delivered,
        )
    }
}

impl<D: StreamData, P: Prioritizer> Drop for StreamGuard<'_, D, P> {
    fn drop(&mut self) {
        self.streams.reindex(self.slot, self.id);
    }
}

/// Counts of the bookkeeping the streams do, kept per thread in tests: a test resets the census,
/// runs an operation and reads how much of each kind of work it did.
#[cfg(test)]
pub(crate) mod census {
    use std::cell::Cell;

    /// What the census counted on this thread since its last [`reset`].
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Census {
        /// Reindexes of a stream: one per dropped guard or materialized stream.
        pub(crate) reindexes: u64,
        /// Calls of the reshare that brings a stream's record in the shares up to date.
        pub(crate) reshares: u64,
        /// Rankings of the streams with demand.
        pub(crate) ranks: u64,
        /// Streams that splits of the staging budget reached: one per call of a split's callback.
        pub(crate) split_visits: u64,
        /// Streams that scheduler walks reached: one per stream a cursor steps onto.
        pub(crate) scheduler_visits: u64,
        /// Moves of a peer to a new place in its bucket of the shares, by a reshare or a commit,
        /// while it stays a peer of that bucket.
        pub(crate) share_rekeys: u64,
        /// Inserts, removes, reweighs and rekeys in the treaps that sum the rooms of the default
        /// plug's sequential peers.
        pub(crate) rooms_ops: u64,
        /// Inserts and removes in the treaps that order the default plug's scheduled sequential
        /// streams.
        pub(crate) wire_ops: u64,
        /// Moves of a bucket's scheduled sequential streams from the default plug's lane into its
        /// wire treap, at an insert below the lane's last stream.
        pub(crate) lane_conversions: u64,
        /// Writes to the links of another stream's list entry while a stream joins or leaves a
        /// list.
        pub(crate) neighbour_link_writes: u64,
        /// Computations of a stream's allowance for its sender.
        pub(crate) allowances: u64,
        /// Readiness edges taken without a guard (see
        /// [`Streams::take_list_edge`](super::Streams::take_list_edge)).
        pub(crate) list_edges: u64,
        /// Calls of the prioritizer's `insert` by a reindex.
        pub(crate) plug_inserts: u64,
        /// Calls of the prioritizer's `remove` by a reindex.
        pub(crate) plug_removes: u64,
        /// Comparisons of two sequential peers' keys by the default plug's split.
        pub(crate) split_compares: u64,
    }

    thread_local! {
        static COUNTS: Cell<Census> = const {
            Cell::new(Census {
                reindexes: 0,
                reshares: 0,
                ranks: 0,
                split_visits: 0,
                scheduler_visits: 0,
                share_rekeys: 0,
                rooms_ops: 0,
                wire_ops: 0,
                lane_conversions: 0,
                neighbour_link_writes: 0,
                allowances: 0,
                list_edges: 0,
                plug_inserts: 0,
                plug_removes: 0,
                split_compares: 0,
            })
        };
    }

    /// Sets every count of this thread to zero.
    pub(crate) fn reset() {
        COUNTS.set(Census::default());
    }

    /// Returns the counts of this thread.
    pub(crate) fn read() -> Census {
        COUNTS.get()
    }

    /// Adds what `f` adds to the counts of this thread.
    pub(crate) fn count(f: impl FnOnce(&mut Census)) {
        COUNTS.with(|counts| {
            let mut census = counts.get();
            f(&mut census);
            counts.set(census);
        });
    }
}

#[cfg(test)]
impl<D: StreamData> Streams<D, FairShare> {
    /// Returns the byte-fair plug's wire scheduler.
    pub(crate) fn scheduler(&self) -> &super::scheduler::Scheduler {
        self.plug.scheduler()
    }

    /// Returns the byte-fair plug's shares of the staging budget.
    pub(crate) fn shares(&self) -> &super::share::Shares {
        self.plug.shares()
    }

    /// Brings the incremental buckets of the shares up to the scheduler's turns.
    pub(crate) fn settle_shares(&mut self) {
        self.plug.settle();
    }
}

#[cfg(test)]
impl<D: StreamData, P: Prioritizer> Streams<D, P> {
    /// Returns the list bits of the stream in `slot` and its alone mark.
    pub(crate) fn marks(&self, slot: u32) -> Option<(u8, bool)> {
        self.entry(slot).map(|entry| (entry.member, entry.alone))
    }

    /// Checks that every list and the wire order hold exactly the streams whose state calls for
    /// them, that every list's links are consistent, and that the prioritizer records exactly the
    /// streams on the demand list as peers of the split.
    pub(crate) fn assert_indexed(&self) {
        for (key, id, entry) in self.table.map().iter() {
            let want = entry.stream.membership();
            assert_eq!(entry.member, want.lists, "lists of stream {id}");
            let order = self.plug.order(key.slot());
            assert_eq!(order, want.scheduled, "scheduling of stream {id}");
            assert_eq!(
                entry.scheduled,
                order.is_some(),
                "the scheduled bit of stream {id} says whether the prioritizer schedules it"
            );
            assert!(
                !entry.placed || order == Some(entry.stream.order),
                "the placed bit of stream {id} means that the prioritizer schedules it at its order"
            );
            assert!(!want.reap, "stream {id} should have been reaped");
            self.plug.assert_stream(
                key.slot(),
                entry.alone,
                peer(id, &entry.stream, entry.member),
            );
        }
        assert_eq!(
            self.plug.assert_consistent(),
            self.len(List::Demand),
            "the prioritizer records the demand list"
        );
        for list in List::ALL {
            let mut count = 0;
            let mut prev = NIL;
            let mut at = self.first(list);
            while let Some(slot) = at {
                let entry = self.entry(slot).expect("list members are live");
                assert_eq!(entry.links[list as usize].prev, prev, "{list:?} links");
                assert_ne!(entry.member & (1 << list as u8), 0, "{list:?} member bit");
                count += 1;
                prev = slot;
                at = self.next_on(list, slot);
            }
            assert_eq!(count, self.len(list), "{list:?} length");
            assert_eq!(self.lists[list as usize].tail, prev, "{list:?} tail");
        }
        assert_eq!(
            self.plug.len(),
            self.table
                .map()
                .iter()
                .filter(|(_, _, e)| e.stream.membership().scheduled.is_some())
                .count()
        );
        let mut flushed = 0;
        let mut at = self.flush_head;
        while at != NIL {
            let entry = self.entry(at).expect("flush list members are live");
            flushed += 1;
            assert!(flushed <= self.table.map().len(), "the flush list ends");
            at = if entry.flush == at { NIL } else { entry.flush };
        }
        let linked = self
            .table
            .map()
            .iter()
            .filter(|(_, _, e)| e.flush != NIL)
            .count();
        assert_eq!(
            flushed, linked,
            "the flush list holds the streams that link into it"
        );
        let lost = self
            .table
            .map()
            .iter()
            .filter(|(_, _, e)| e.member & LOST_DATA != 0)
            .count();
        assert_eq!(self.lost as usize, lost, "streams with lost data");
        let fin_only = self
            .table
            .map()
            .iter()
            .filter(|(_, _, e)| e.member & FIN_ONLY != 0)
            .count();
        assert_eq!(self.fin_only as usize, fin_only, "streams with a lone FIN");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streams::share::share_key;
    use crate::testing::TestRng;

    #[derive(Debug, Default)]
    struct Data {
        wire: bool,
        room: bool,
    }

    impl StreamData for Data {
        fn wire_data(&self) -> Option<Pending> {
            self.wire.then_some(Pending::New { bytes: 1 })
        }

        fn has_pull_room(&self) -> bool {
            self.room
        }

        fn has_demand(&self) -> bool {
            false
        }

        fn figures(&self) -> Figures {
            Figures::default()
        }

        fn has_unsent(&self) -> bool {
            false
        }
    }

    const ORDER: SendOrder = SendOrder {
        class: 1,
        urgency: 3,
        incremental: false,
        order: 0,
    };

    const CODE: AppCode = AppCode::from_u32(9);

    /// Returns a server's streams, ordered by `P`, with room for ten streams of each type both
    /// ways.
    fn streams_with<P: Prioritizer>() -> Streams<Data, P> {
        let mut s = Streams::new(Side::Server, 10, 10, 1200);
        s.on_peer_max_streams(Dir::Bi, 10).unwrap();
        s.on_peer_max_streams(Dir::Uni, 10).unwrap();
        s
    }

    /// Returns a server's streams, ordered by the default plug.
    fn streams() -> Streams<Data> {
        streams_with()
    }

    /// Where a stream is indexed.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct On {
        readiness: bool,
        pull_ready: bool,
        control: bool,
        scheduled: Option<SendOrder>,
    }

    const NOWHERE: On = On {
        readiness: false,
        pull_ready: false,
        control: false,
        scheduled: None,
    };

    fn on<P: Prioritizer>(s: &Streams<Data, P>, id: StreamId) -> On {
        s.assert_indexed();
        let listed = |list| {
            let mut at = s.first(list);
            while let Some(slot) = at {
                if s.table.map().get_slot(slot).map(|(_, i, _)| i) == Some(id) {
                    return true;
                }
                at = s.next_on(list, slot);
            }
            false
        };
        let key = s.table.map().key(id).expect("stream is live");
        On {
            readiness: listed(List::Readiness),
            pull_ready: listed(List::PullReady),
            control: listed(List::Control),
            scheduled: s.prioritizer().order(key.slot()),
        }
    }

    /// Opens a local stream with its producer woken, as at a pull driver's first poll.
    fn open<P: Prioritizer>(s: &mut Streams<Data, P>, dir: Dir, data: Data) -> StreamId {
        let mut stream = s.open_local(dir, ORDER, data).unwrap();
        stream.set_producer_pending(false);
        stream.id()
    }

    #[test]
    fn a_new_stream_with_room_is_pull_ready_once_its_producer_is_woken() {
        let mut s = streams();
        let room = || Data {
            wire: false,
            room: true,
        };
        let with_room = s.open_local(Dir::Uni, ORDER, room()).unwrap().id();
        let without = open(&mut s, Dir::Uni, Data::default());
        assert_eq!(on(&s, with_room), NOWHERE, "its producer starts pending");
        s.stream(with_room).unwrap().set_producer_pending(false);
        assert_eq!(
            on(&s, with_room),
            On {
                pull_ready: true,
                ..NOWHERE
            }
        );
        assert_eq!(on(&s, without), NOWHERE);
    }

    fn peer<P: Prioritizer>(s: &mut Streams<Data, P>, dir: Dir, index: u64) -> StreamId {
        let id = StreamId::new(Side::Client, dir, index).unwrap();
        let guard = s.peer_frame(id, Half::Recv, |_| (ORDER, Data::default()));
        assert!(matches!(guard, Ok(Some(_))));
        id
    }

    fn take_edge<P: Prioritizer>(s: &mut Streams<Data, P>, id: StreamId) -> Option<StreamReady> {
        s.stream(id).unwrap().take_edge()
    }

    #[test]
    fn a_stream_the_peer_opens_is_readable_until_its_opened_edge_is_delivered() {
        let mut s = streams();
        let id = peer(&mut s, Dir::Uni, 0);
        assert_eq!(
            on(&s, id),
            On {
                readiness: true,
                ..NOWHERE
            }
        );
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Opened));
        assert_eq!(on(&s, id), NOWHERE);
        assert_eq!(take_edge(&mut s, id), None);
        // A later frame for the same stream does not mark a new edge.
        drop(s.peer_frame(id, Half::Recv, |_| unreachable!()).unwrap());
        assert_eq!(on(&s, id), NOWHERE);
    }

    #[test]
    fn bytes_for_the_wire_schedule_the_stream_at_its_order() {
        let mut s = streams();
        let id = open(&mut s, Dir::Uni, Data::default());
        s.stream(id).unwrap().data_mut().wire = true;
        assert_eq!(
            on(&s, id),
            On {
                scheduled: Some(ORDER),
                ..NOWHERE
            }
        );
        let urgent = SendOrder {
            urgency: 0,
            ..ORDER
        };
        s.stream(id).unwrap().set_order(urgent);
        assert_eq!(s.get(id).unwrap().order(), urgent);
        assert_eq!(
            on(&s, id),
            On {
                scheduled: Some(urgent),
                ..NOWHERE
            }
        );
        s.stream(id).unwrap().data_mut().wire = false;
        assert_eq!(on(&s, id), NOWHERE);
    }

    #[test]
    fn a_stream_that_keeps_its_demand_takes_its_share_to_its_new_order() {
        let mut s = streams_with::<FairShare>();
        let ready = Data {
            wire: false,
            room: true,
        };
        let id = open(&mut s, Dir::Uni, ready);
        assert!(
            on(&s, id).pull_ready,
            "a ready producer with room has demand"
        );
        let slot = s.table.map().key(id).unwrap().slot();
        for order in [
            SendOrder {
                urgency: 0,
                ..ORDER
            },
            SendOrder {
                incremental: true,
                ..ORDER
            },
            SendOrder { order: 5, ..ORDER },
        ] {
            s.stream(id).unwrap().set_order(order);
            s.assert_indexed();
            let share = s.shares().recorded(slot).map(|p| p.key);
            assert_eq!(share, Some(share_key(order)), "the share follows {order:?}");
        }
    }

    #[test]
    fn data_edges_are_delivered_once_and_consuming_does_not_redeliver() {
        let mut s = streams();
        let id = peer(&mut s, Dir::Bi, 0);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Opened));
        s.stream(id).unwrap().mark(Edge::Readable);
        assert!(on(&s, id).readiness);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Readable));
        assert_eq!(take_edge(&mut s, id), None);
        assert!(!on(&s, id).readiness);
        // Consuming changes the data parts but does not mark an edge.
        let mut guard = s.stream(id).unwrap();
        let _ = guard.data_mut();
        drop(guard);
        assert!(!on(&s, id).readiness);
        let mut guard = s.stream(id).unwrap();
        guard.mark(Edge::Writable);
        guard.mark(Edge::Finished);
        guard.mark(Edge::Readable);
        drop(guard);
        assert!(on(&s, id).readiness);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Readable));
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Finished));
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Writable));
        assert_eq!(take_edge(&mut s, id), None);
        assert_eq!(on(&s, id), NOWHERE);
    }

    #[test]
    fn a_peer_reset_replaces_pending_data_edges_and_is_read_on_delivery() {
        let mut s = streams();
        let id = peer(&mut s, Dir::Uni, 0);
        let mut guard = s.stream(id).unwrap();
        guard.mark(Edge::Readable);
        assert_eq!(guard.on_reset_received(CODE, 40), Transition::Moved);
        drop(guard);
        assert!(on(&s, id).readiness);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Opened));
        // A repeated RESET_STREAM does not mark a new edge.
        assert_eq!(
            s.stream(id).unwrap().on_reset_received(CODE, 40),
            Transition::Unchanged
        );
        assert_eq!(
            take_edge(&mut s, id),
            Some(StreamReady::Reset {
                code: CODE,
                final_size: 40
            })
        );
        assert_eq!(
            s.get(id).unwrap().recv_state(),
            Some(RecvState::ResetRead {
                code: CODE,
                final_size: 40
            })
        );
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Closed));
    }

    #[test]
    fn a_peer_stop_sending_resets_the_send_half_and_owes_reset_stream() {
        let mut s = streams();
        let id = open(
            &mut s,
            Dir::Bi,
            Data {
                wire: true,
                room: true,
            },
        );
        assert_eq!(
            on(&s, id),
            On {
                pull_ready: true,
                scheduled: Some(ORDER),
                ..NOWHERE
            }
        );
        let mut guard = s
            .peer_frame(id, Half::Send, |_| unreachable!())
            .unwrap()
            .unwrap();
        assert_eq!(guard.on_stop_sending(CODE, 100), Transition::Moved);
        drop(guard);
        // The send buffer still holds bytes, but a reset stream does not send STREAM frames.
        assert_eq!(
            on(&s, id),
            On {
                readiness: true,
                control: true,
                ..NOWHERE
            }
        );
        assert_eq!(
            s.get(id).unwrap().send_state(),
            Some(SendState::ResetSent {
                code: CODE,
                final_size: 100
            })
        );
        assert!(s.get(id).unwrap().owed().contains(Owed::RESET_STREAM));
        assert_eq!(
            s.stream(id)
                .unwrap()
                .on_stop_sending(AppCode::from_u32(1), 100),
            Transition::Unchanged
        );
        assert_eq!(
            take_edge(&mut s, id),
            Some(StreamReady::Stopped { code: CODE })
        );
        assert_eq!(take_edge(&mut s, id), None);
        assert_eq!(
            on(&s, id),
            On {
                control: true,
                ..NOWHERE
            }
        );
    }

    #[test]
    fn stop_sending_for_a_stream_without_a_send_half_changes_nothing() {
        // The table rejects such a frame with STREAM_STATE_ERROR before a guard exists for it.
        let mut s = streams();
        let id = peer(&mut s, Dir::Uni, 0);
        assert_eq!(
            s.stream(id).unwrap().on_stop_sending(CODE, 0),
            Transition::Unchanged
        );
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Opened));
        assert_eq!(take_edge(&mut s, id), None);
        assert_eq!(on(&s, id), NOWHERE);
    }

    #[test]
    fn an_application_reset_owes_reset_stream_until_sent_and_again_only_while_unacknowledged() {
        let mut s = streams();
        let id = open(
            &mut s,
            Dir::Uni,
            Data {
                wire: true,
                room: true,
            },
        );
        assert_eq!(s.stream(id).unwrap().reset(CODE, 7), Ok(Transition::Moved));
        assert_eq!(
            on(&s, id),
            On {
                control: true,
                ..NOWHERE
            }
        );
        s.stream(id).unwrap().on_control_sent(Owed::RESET_STREAM);
        assert_eq!(on(&s, id), NOWHERE);
        // Lost: owed again.
        s.stream(id).unwrap().owe(Owed::RESET_STREAM);
        assert!(on(&s, id).control);
        s.stream(id).unwrap().on_control_sent(Owed::RESET_STREAM);
        assert_eq!(
            s.stream(id).unwrap().on_reset_acked(),
            Ok(Transition::Moved)
        );
        // Once the reset is acknowledged, a lost copy is not sent again.
        s.stream(id).unwrap().owe(Owed::RESET_STREAM);
        assert_eq!(
            on(&s, id),
            On {
                readiness: true,
                ..NOWHERE
            },
            "closed, with its closed edge to deliver"
        );
        assert_eq!(
            s.stream(id).unwrap().reset(CODE, 7),
            Err(InvalidTransition {
                state: "Reset Recvd",
                event: "reset"
            })
        );
    }

    #[test]
    fn stop_sending_is_owed_until_sent_or_every_byte_has_arrived() {
        let mut s = streams();
        let id = peer(&mut s, Dir::Bi, 0);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Opened));
        assert_eq!(
            s.stream(id).unwrap().stop_sending(CODE),
            Ok(Transition::Moved)
        );
        assert_eq!(s.get(id).unwrap().stop_code(), Some(CODE));
        assert_eq!(
            on(&s, id),
            On {
                control: true,
                ..NOWHERE
            }
        );
        assert_eq!(
            s.stream(id).unwrap().stop_sending(AppCode::from_u32(1)),
            Ok(Transition::Unchanged)
        );
        assert_eq!(s.get(id).unwrap().stop_code(), Some(CODE));
        assert_eq!(s.stream(id).unwrap().on_fin(), Transition::Moved);
        assert!(on(&s, id).control, "still useful in Size Known");
        assert_eq!(
            s.stream(id).unwrap().on_all_received(),
            Ok(Transition::Moved)
        );
        assert_eq!(on(&s, id), NOWHERE);
        // `stop_sending` fails on a stream whose bytes have all arrived.
        let complete = peer(&mut s, Dir::Bi, 1);
        let mut guard = s.stream(complete).unwrap();
        guard.on_fin();
        guard.on_all_received().unwrap();
        assert_eq!(
            guard.stop_sending(CODE),
            Err(InvalidTransition {
                state: "Data Recvd",
                event: "stop_sending"
            })
        );
        drop(guard);
        assert!(!on(&s, complete).control);
        let local_uni = open(&mut s, Dir::Uni, Data::default());
        assert_eq!(
            s.stream(local_uni).unwrap().stop_sending(CODE),
            Err(InvalidTransition {
                state: "absent",
                event: "stop_sending"
            })
        );
    }

    #[test]
    fn max_stream_data_is_owed_only_while_the_final_size_is_unknown() {
        let mut s = streams();
        let id = peer(&mut s, Dir::Uni, 0);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Opened));
        s.stream(id).unwrap().owe(Owed::MAX_STREAM_DATA);
        assert_eq!(
            on(&s, id),
            On {
                control: true,
                ..NOWHERE
            }
        );
        s.stream(id).unwrap().on_control_sent(Owed::MAX_STREAM_DATA);
        assert_eq!(on(&s, id), NOWHERE);
        s.stream(id).unwrap().owe(Owed::MAX_STREAM_DATA);
        assert!(on(&s, id).control);
        // RFC 9000 permits MAX_STREAM_DATA only in Recv, so not once the FIN has arrived.
        s.stream(id).unwrap().on_fin();
        assert_eq!(on(&s, id), NOWHERE);
    }

    #[test]
    fn stream_data_blocked_is_owed_only_until_the_fin_is_sent() {
        let mut s = streams();
        let id = open(&mut s, Dir::Uni, Data::default());
        s.stream(id).unwrap().owe(Owed::STREAM_DATA_BLOCKED);
        assert_eq!(
            on(&s, id),
            On {
                control: true,
                ..NOWHERE
            }
        );
        assert_eq!(s.stream(id).unwrap().on_sent(false), Ok(Transition::Moved));
        assert!(on(&s, id).control);
        assert_eq!(s.stream(id).unwrap().on_sent(true), Ok(Transition::Moved));
        assert_eq!(s.get(id).unwrap().send_state(), Some(SendState::DataSent));
        assert_eq!(on(&s, id), NOWHERE);
    }

    #[test]
    fn a_pending_producer_is_not_pull_ready_until_woken() {
        let mut s = streams();
        let id = open(
            &mut s,
            Dir::Bi,
            Data {
                wire: false,
                room: true,
            },
        );
        assert!(on(&s, id).pull_ready);
        s.stream(id).unwrap().set_producer_pending(true);
        assert_eq!(on(&s, id), NOWHERE);
        s.stream(id).unwrap().set_producer_pending(false);
        assert!(on(&s, id).pull_ready);
        // Without room (credit or staging space) a woken producer is still not polled.
        s.stream(id).unwrap().data_mut().room = false;
        assert_eq!(on(&s, id), NOWHERE);
    }

    #[test]
    fn lost_bytes_reschedule_a_finished_stream_until_everything_is_acknowledged() {
        let mut s = streams();
        let id = open(
            &mut s,
            Dir::Uni,
            Data {
                wire: true,
                room: false,
            },
        );
        let mut guard = s.stream(id).unwrap();
        guard.on_sent(true).unwrap();
        guard.data_mut().wire = false;
        drop(guard);
        assert_eq!(on(&s, id), NOWHERE);
        // Loss: the retransmission is wire data again.
        s.stream(id).unwrap().data_mut().wire = true;
        assert_eq!(on(&s, id).scheduled, Some(ORDER));
        // The last ACK ends the half, so the stream leaves the scheduler whatever its buffer holds.
        assert_eq!(s.stream(id).unwrap().on_all_acked(), Ok(Transition::Moved));
        assert_eq!(
            on(&s, id),
            On {
                readiness: true,
                ..NOWHERE
            }
        );
    }

    #[test]
    fn the_streams_left_count_as_closed_once() {
        let mut s = streams();
        open(&mut s, Dir::Bi, Data::default());
        open(&mut s, Dir::Uni, Data::default());
        s.close_counts();
        s.close_counts();
        assert_eq!((s.counters.opened, s.counters.closed), (2, 2));
    }

    #[test]
    fn a_closed_stream_is_reaped_once_its_closed_edge_is_delivered() {
        let mut s = streams();
        // A local bidirectional stream: both halves end, then the edge goes out.
        let id = open(&mut s, Dir::Bi, Data::default());
        let mut guard = s.stream(id).unwrap();
        guard.on_sent(true).unwrap();
        guard.on_all_acked().unwrap();
        guard.on_fin();
        guard.on_all_received().unwrap();
        guard.mark(Edge::Finished);
        assert_eq!(guard.on_all_data_read(), Ok(Transition::Moved));
        drop(guard);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Finished));
        assert!(on(&s, id).readiness);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Closed));
        assert!(s.stream(id).is_none());
        assert_eq!(s.len(List::Readiness), 0);
        s.assert_indexed();
        // Reaping peer streams returns their credit with MAX_STREAMS (window 5 of 10).
        for index in 0..5 {
            let id = peer(&mut s, Dir::Uni, index);
            s.stream(id).unwrap().on_reset_received(CODE, 0);
            while take_edge(&mut s, id) != Some(StreamReady::Closed) {}
            assert!(s.stream(id).is_none());
            let frame = s.peer_frame(id, Half::Recv, |_| unreachable!());
            assert!(
                matches!(frame, Ok(None)),
                "frames for reaped streams are ignored"
            );
        }
        assert_eq!(s.max_streams(Dir::Uni), 15);
        assert_eq!(s.table.map().len(), 0);
        assert_eq!(s.prioritizer().len(), 0);
        s.assert_indexed();
        // The peer may use the new credit once the MAX_STREAMS carrying it is sent.
        let above = StreamId::new(Side::Client, Dir::Uni, 10).unwrap();
        assert!(matches!(
            s.peer_frame(above, Half::Recv, |_| (ORDER, Data::default())),
            Err(TransportErrorCode::STREAM_LIMIT_ERROR)
        ));
        s.on_max_streams_sent(Dir::Uni, 15);
        peer(&mut s, Dir::Uni, 10);
        s.assert_indexed();
    }

    #[test]
    fn data_edges_are_not_marked_on_halves_that_ended() {
        let mut s = streams();
        let id = peer(&mut s, Dir::Bi, 0);
        assert_eq!(take_edge(&mut s, id), Some(StreamReady::Opened));
        let mut guard = s.stream(id).unwrap();
        guard.on_reset_received(CODE, 0);
        guard.reset(CODE, 0).unwrap();
        drop(guard);
        assert!(matches!(
            take_edge(&mut s, id),
            Some(StreamReady::Reset { .. })
        ));
        assert_eq!(take_edge(&mut s, id), None);
        // Bytes arriving after the peer's reset, or credit after our reset, do not mark an edge.
        let mut guard = s.stream(id).unwrap();
        guard.mark(Edge::Readable);
        guard.mark(Edge::Finished);
        guard.mark(Edge::Writable);
        drop(guard);
        assert_eq!(take_edge(&mut s, id), None);
        assert!(!on(&s, id).readiness);
    }

    #[test]
    fn a_build_that_drains_each_stream_it_visits_reaches_every_scheduled_stream() {
        let mut s = streams();
        let incremental = SendOrder {
            incremental: true,
            ..ORDER
        };
        let wire = || Data {
            wire: true,
            room: false,
        };
        let ids: Vec<_> = [ORDER, ORDER, incremental, incremental, incremental]
            .into_iter()
            .map(|order| s.open_local(Dir::Uni, order, wire()).unwrap().id())
            .collect();
        let mut cursor = Default::default();
        let mut written = Vec::new();
        while let Some(slot) = s.prioritizer().next(&mut cursor) {
            let mut guard = s.by_slot(slot).unwrap();
            written.push(guard.id());
            guard.data_mut().wire = false;
        }
        assert_eq!(written, ids);
        assert!(s.prioritizer().is_empty());
        s.assert_indexed();
    }

    #[test]
    fn a_stream_the_build_drained_is_charged_for_what_it_sealed() {
        // Stream a's GSO run of ten packets drains it, so its guard unschedules it before the
        // run is committed, and its producer refills it before the next run.
        let mut s = streams_with::<FairShare>();
        let incremental = SendOrder {
            incremental: true,
            ..ORDER
        };
        let wire = || Data {
            wire: true,
            room: false,
        };
        let a = s.open_local(Dir::Uni, incremental, wire()).unwrap().id();
        s.open_local(Dir::Uni, incremental, wire()).unwrap();
        let mut sent = [0u64; 2];
        for _ in 0..1000 {
            let slot = s.scheduler().iter().next().unwrap();
            let mut guard = s.by_slot(slot).unwrap();
            let guard_id = guard.id();
            let drained = guard_id == a;
            if drained {
                guard.data_mut().wire = false;
            }
            drop(guard);
            let bytes = if drained { 12_000 } else { 1_200 };
            s.commit(slot, guard_id, bytes);
            sent[usize::from(!drained)] += bytes;
            s.stream(a).unwrap().data_mut().wire = true;
        }
        assert!(
            sent[0].abs_diff(sent[1]) <= 12_000,
            "bytes per stream: {sent:?}"
        );
        s.assert_indexed();
    }

    #[test]
    fn a_commit_that_raises_the_front_stream_moves_its_share_to_its_new_place() {
        let mut s = streams_with::<FairShare>();
        let incremental = SendOrder {
            incremental: true,
            ..ORDER
        };
        let ready = || Data {
            wire: true,
            room: true,
        };
        let slots = [(); 4].map(|()| {
            let mut guard = s.open_local(Dir::Uni, incremental, ready()).unwrap();
            guard.set_producer_pending(false);
            let id = guard.id();
            drop(guard);
            (s.table.map().key(id).unwrap().slot(), id)
        });
        let [(f, _), (y, y_id), (z, z_id), (x, x_id)] = slots;
        // Y moves to turn 1 and X to turn 3, with F still on turn 0 in front; X's next commit
        // raises F to a quantum, behind Y on turn 1. Z reaches turn 1 after that, behind F.
        s.commit(y, y_id, 1200);
        s.commit(x, x_id, 3 * 1200);
        s.commit(x, x_id, 1);
        s.commit(z, z_id, 1200);
        let in_order: Vec<_> = s.scheduler().iter().collect();
        assert_eq!(in_order, [y, f, z, x]);
        s.settle_shares();
        let shares = s.shares();
        let bucket = shares.bucket(share_key(incremental)).unwrap();
        let members: Vec<_> = shares.members(bucket).collect();
        assert_eq!(members, in_order, "the shares list the scheduler's order");
    }

    #[test]
    fn a_stream_in_a_reaped_streams_slot_owes_nothing_for_it() {
        let mut s = streams_with::<FairShare>();
        let incremental = SendOrder {
            incremental: true,
            ..ORDER
        };
        let wire = || Data {
            wire: true,
            room: false,
        };
        let id = s.open_local(Dir::Uni, incremental, wire()).unwrap().id();
        let a = s.get(id).unwrap().slot();
        let b_guard = s.open_local(Dir::Uni, incremental, wire()).unwrap();
        let (b, b_id) = (b_guard.view().slot(), b_guard.id());
        drop(b_guard);
        s.stream(id).unwrap().data_mut().wire = false;
        s.commit(a, id, 5 * 1200);
        let mut guard = s.stream(id).unwrap();
        guard.reset(CODE, 0).unwrap();
        guard.on_reset_acked().unwrap();
        drop(guard);
        while take_edge(&mut s, id) != Some(StreamReady::Closed) {}
        assert!(s.stream(id).is_none());
        let c = s
            .open_local(Dir::Uni, incremental, wire())
            .unwrap()
            .view()
            .slot();
        assert_eq!(c, a, "the slot is reused");
        let order = |s: &Streams<Data, FairShare>| s.scheduler().iter().collect::<Vec<_>>();
        assert_eq!(order(&s), [b, c]);
        s.commit(b, b_id, 1200);
        assert_eq!(order(&s), [c, b]);
        s.assert_indexed();
    }

    #[test]
    fn a_late_commit_for_a_reaped_stream_charges_no_stream() {
        // Drain, reap, reuse, then a late commit. A commit for a stream that was reaped, before
        // or after another stream takes its slot, does not change the order.
        let mut s = streams_with::<FairShare>();
        let incremental = SendOrder {
            incremental: true,
            ..ORDER
        };
        let wire = || Data {
            wire: true,
            room: false,
        };
        let open = |s: &mut Streams<Data, FairShare>| {
            let guard = s.open_local(Dir::Uni, incremental, wire()).unwrap();
            (guard.view().slot(), guard.id())
        };
        let (a, x) = open(&mut s);
        let (z, _) = open(&mut s);
        let (w, w_id) = open(&mut s);
        s.commit(a, x, 10 * 1200);
        s.commit(w, w_id, 3 * 1200);
        let order = |s: &Streams<Data, FairShare>| s.scheduler().iter().collect::<Vec<_>>();
        assert_eq!(order(&s), [z, w, a]);
        // Stream x drains, ends and is reaped.
        s.stream(x).unwrap().data_mut().wire = false;
        let mut guard = s.stream(x).unwrap();
        guard.reset(CODE, 0).unwrap();
        guard.on_reset_acked().unwrap();
        drop(guard);
        while take_edge(&mut s, x) != Some(StreamReady::Closed) {}
        assert!(s.stream(x).is_none());
        s.commit(a, x, 1200);
        assert_eq!(
            order(&s),
            [z, w],
            "z is not held to the reaped stream's bytes"
        );
        let (c, _) = open(&mut s);
        assert_eq!(c, a, "the slot is reused");
        assert_eq!(order(&s), [z, c, w]);
        s.commit(a, x, 5 * 1200);
        assert_eq!(order(&s), [z, c, w], "the new stream owes nothing for x");
        s.assert_indexed();
    }

    #[test]
    fn credit_from_max_stream_data_reindexes_a_blocked_stream() {
        // MAX_STREAM_DATA must reschedule a blocked stream whatever the connection credit, which
        // the scheduler does not consider.
        let mut s = streams();
        let id = open(&mut s, Dir::Bi, Data::default());
        assert_eq!(on(&s, id), NOWHERE);
        let mut guard = s
            .peer_frame(id, Half::Send, |_| unreachable!())
            .unwrap()
            .unwrap();
        let data = guard.data_mut();
        data.wire = true;
        data.room = true;
        drop(guard);
        assert_eq!(
            on(&s, id),
            On {
                pull_ready: true,
                scheduled: Some(ORDER),
                ..NOWHERE
            }
        );
    }

    #[test]
    fn lists_keep_the_order_streams_joined_them() {
        let mut s = streams();
        let ids: Vec<_> = (0..3)
            .map(|_| open(&mut s, Dir::Bi, Data::default()))
            .collect();
        for &i in [1, 0, 2].iter() {
            s.stream(ids[i]).unwrap().owe(Owed::MAX_STREAM_DATA);
        }
        // Owing more does not move a stream already listed.
        s.stream(ids[1]).unwrap().owe(Owed::STREAM_DATA_BLOCKED);
        let mut listed = Vec::new();
        let mut at = s.first(List::Control);
        while let Some(slot) = at {
            listed.push(s.by_slot(slot).unwrap().id());
            at = s.next_on(List::Control, slot);
        }
        assert_eq!(listed, [ids[1], ids[0], ids[2]]);
        s.assert_indexed();
    }

    #[test]
    fn due_frames_are_the_owed_ones_the_half_states_permit() {
        let mut s = streams();
        let id = open(&mut s, Dir::Bi, Data::default());
        let mut guard = s.stream(id).unwrap();
        for frames in [
            Owed::MAX_STREAM_DATA,
            Owed::STOP_SENDING,
            Owed::RESET_STREAM,
            Owed::STREAM_DATA_BLOCKED,
        ] {
            guard.owe(frames);
        }
        drop(guard);
        let due = s.get(id).unwrap().due();
        assert!(due.contains(Owed::MAX_STREAM_DATA));
        assert!(due.contains(Owed::STOP_SENDING));
        assert!(due.contains(Owed::STREAM_DATA_BLOCKED));
        assert!(!due.contains(Owed::RESET_STREAM), "not reset");
        s.stream(id).unwrap().reset(CODE, 0).unwrap();
        let due = s.get(id).unwrap().due();
        assert!(due.contains(Owed::RESET_STREAM));
        assert!(!due.contains(Owed::STREAM_DATA_BLOCKED), "reset");
        assert!(due.contains(Owed::MAX_STREAM_DATA));
        assert!(on(&s, id).control);
    }

    #[test]
    fn the_census_counts_a_reindex_per_dropped_guard() {
        let mut s = streams();
        census::reset();
        let before = s.reindexes();
        let id = open(&mut s, Dir::Uni, Data::default());
        for _ in 0..3 {
            drop(s.stream(id).unwrap());
        }
        assert_eq!(s.reindexes() - before, 4, "one reindex per guard");
        assert_eq!(census::read().reindexes, 4);
        census::reset();
        assert_eq!(
            census::read(),
            census::Census::default(),
            "a reset zeroes every count"
        );
    }

    /// Opens a local unidirectional stream at `order` whose woken producer has room: it has demand.
    fn open_with_demand<P: Prioritizer>(
        s: &mut Streams<Data, P>,
        order: SendOrder,
        wire: bool,
    ) -> (u32, StreamId) {
        let mut guard = s
            .open_local(Dir::Uni, order, Data { wire, room: true })
            .unwrap();
        guard.set_producer_pending(false);
        let id = guard.id();
        drop(guard);
        (s.table.map().key(id).unwrap().slot(), id)
    }

    #[test]
    fn the_census_counts_the_reshares_of_a_peer_among_others_but_not_of_a_lone_one() {
        let mut s = streams();
        let (_, among) = open_with_demand(&mut s, ORDER, false);
        open_with_demand(&mut s, ORDER, false);
        let urgent = SendOrder {
            urgency: 0,
            ..ORDER
        };
        let (_, lone) = open_with_demand(&mut s, urgent, false);
        census::reset();
        for _ in 0..3 {
            drop(s.stream(among).unwrap());
        }
        assert_eq!(
            census::read().reshares,
            3,
            "a peer among others is reshared per reindex"
        );
        for _ in 0..3 {
            drop(s.stream(lone).unwrap());
        }
        assert_eq!(
            census::read().reshares,
            3,
            "a lone peer that keeps its demand is not reshared"
        );
    }

    /// A request stream's data parts as an HTTP/3 response stages them: the bytes it has staged,
    /// the room it has left, whether its FIN is staged, and whether all of it went out. Its producer
    /// stays pending, so only staged bytes give it demand.
    #[derive(Debug, Default)]
    struct Response {
        staged: u64,
        room: u64,
        fin: bool,
        sent: bool,
    }

    impl StreamData for Response {
        fn wire_data(&self) -> Option<Pending> {
            match (self.sent, self.staged, self.fin) {
                (true, _, _) | (false, 0, false) => None,
                (false, 0, true) => Some(Pending::Fin),
                (false, bytes, _) => Some(Pending::New { bytes }),
            }
        }

        fn has_pull_room(&self) -> bool {
            self.room > 0
        }

        fn has_demand(&self) -> bool {
            self.staged > 0
        }

        fn figures(&self) -> Figures {
            Figures {
                room: self.room,
                credit: self.room,
                staged: self.staged,
            }
        }

        fn has_unsent(&self) -> bool {
            self.staged > 0
        }
    }

    /// A request stream's room before it stages anything.
    const CREDIT: u64 = 1 << 20;

    /// The bytes of a response's headers.
    const HEADERS: u64 = 300;

    /// The bytes of a response's body.
    const BODY: u64 = 1_000;

    /// Returns a server's streams, ordered by the default plug, with room for 64 streams of each
    /// type both ways.
    fn request_streams() -> Streams<Response> {
        request_streams_with()
    }

    /// Returns a server's streams, ordered by `P`, with room for 64 streams of each type both ways.
    fn request_streams_with<P: Prioritizer>() -> Streams<Response, P> {
        let mut s = Streams::new(Side::Server, 64, 64, 1200);
        s.on_peer_max_streams(Dir::Bi, 64).unwrap();
        s.on_peer_max_streams(Dir::Uni, 64).unwrap();
        s
    }

    /// Opens a local unidirectional stream at `order` with `room` and nothing staged, its producer
    /// pending, so that it does not have demand, as a request stream before its response.
    fn open_request<P: Prioritizer>(
        s: &mut Streams<Response, P>,
        order: SendOrder,
        room: u64,
    ) -> (u32, StreamId) {
        let data = Response {
            room,
            ..Response::default()
        };
        let id = s.open_local(Dir::Uni, order, data).unwrap().id();
        (s.table.map().key(id).unwrap().slot(), id)
    }

    /// Leaves `staged` bytes staged on stream `id` with `room` left, as a push does, or a
    /// MAX_STREAM_DATA that gives the stream room again.
    fn stage<P: Prioritizer>(s: &mut Streams<Response, P>, id: StreamId, staged: u64, room: u64) {
        let mut stream = s.stream(id).unwrap();
        let data = stream.data_mut();
        (data.staged, data.room) = (staged, room);
    }

    /// Stages the FIN of stream `id`, which leaves it no room.
    fn finish<P: Prioritizer>(s: &mut Streams<Response, P>, id: StreamId) {
        let mut stream = s.stream(id).unwrap();
        stream.on_fin_staged();
        let data = stream.data_mut();
        (data.fin, data.room) = (true, 0);
    }

    /// Sends every staged byte of stream `id` with its FIN: it leaves the demand list and the wire
    /// order.
    fn transmit<P: Prioritizer>(s: &mut Streams<Response, P>, id: StreamId) {
        let mut stream = s.stream(id).unwrap();
        stream.on_sent(true).unwrap();
        let data = stream.data_mut();
        (data.staged, data.sent) = (0, true);
    }

    #[test]
    fn a_default_round_keeps_the_rooms_treap_empty() {
        // 64 request streams in the default bucket each stage a response's headers, then its body,
        // then its FIN, and then each sends it all and leaves, in stream order, as at H3-base. Only
        // a stream's join and its leave reshare it, as it is the newest peer through its stages,
        // and each older peer has no room left when it is recorded, so none goes into the treap.
        let mut s = request_streams();
        let ids: Vec<StreamId> = (0..64)
            .map(|_| open_request(&mut s, ORDER, CREDIT).1)
            .collect();
        census::reset();
        for &id in &ids {
            stage(&mut s, id, HEADERS, CREDIT - HEADERS);
            stage(&mut s, id, HEADERS + BODY, CREDIT - HEADERS - BODY);
            finish(&mut s, id);
            s.assert_indexed();
        }
        let staging = census::read().reshares;
        for &id in &ids {
            transmit(&mut s, id);
            s.assert_indexed();
        }
        let counted = census::read();
        assert_eq!(
            (
                staging,
                counted.reshares - staging,
                counted.rooms_ops,
                s.prioritizer().rooms_capacity()
            ),
            (64, 64, 0, 0),
            "reshares while staging and while sending, rooms treap operations, and the rooms \
             treap's capacity"
        );
    }

    #[test]
    fn the_newest_sequential_peer_is_not_reshared_while_it_keeps_its_demand() {
        let mut s = request_streams();
        let (older, older_id) = open_request(&mut s, ORDER, CREDIT);
        let (newer, newer_id) = open_request(&mut s, ORDER, CREDIT);
        stage(&mut s, older_id, HEADERS, CREDIT - HEADERS);
        stage(&mut s, newer_id, HEADERS, CREDIT - HEADERS);
        census::reset();
        stage(&mut s, newer_id, HEADERS + BODY, CREDIT - HEADERS - BODY);
        finish(&mut s, newer_id);
        let alone = |s: &Streams<Response>, slot| s.marks(slot).unwrap().1;
        assert_eq!(
            (census::read().reshares, alone(&s, newer), alone(&s, older)),
            (0, true, false),
            "reshares of the newer peer after its join, and the alone marks of the newer and the \
             older peer"
        );
        s.assert_indexed();
        stage(&mut s, older_id, HEADERS + BODY, CREDIT - HEADERS - BODY);
        finish(&mut s, older_id);
        assert_eq!(
            census::read().reshares,
            2,
            "the older peer is reshared on each of its own changes"
        );
        s.assert_indexed();
    }

    #[test]
    fn a_free_peer_with_room_goes_into_the_treap_when_the_next_peer_joins() {
        let mut s = request_streams();
        let (free, free_id) = open_request(&mut s, ORDER, CREDIT);
        let (_, newcomer) = open_request(&mut s, ORDER, CREDIT);
        stage(&mut s, free_id, 100, 1_000);
        census::reset();
        stage(&mut s, newcomer, 100, 50_000);
        let asker = s.get(newcomer).unwrap().peer();
        assert_eq!(
            (
                s.prioritizer().rooms_members(ORDER),
                census::read().rooms_ops,
                s.allowance(asker, 4_000)
            ),
            (vec![free], 1, 3_000),
            "the rooms treap holds only the previous free peer, inserted once, and its room of \
             1,000 comes off the newcomer's allowance of 4,000"
        );
        s.assert_indexed();
    }

    #[test]
    fn an_idle_peer_whose_room_returns_moves_into_the_treap() {
        // The stream opened between the idle peer and the newest asks without demand.
        let mut s = request_streams();
        let (idle, idle_id) = open_request(&mut s, ORDER, CREDIT);
        let (_, asker) = open_request(&mut s, ORDER, 50_000);
        let (_, newest) = open_request(&mut s, ORDER, CREDIT);
        stage(&mut s, idle_id, 100, 0);
        stage(&mut s, newest, 100, 50_000);
        let allowances = |s: &Streams<Response>| {
            [asker, newest].map(|id| s.allowance(s.get(id).unwrap().peer(), 10_000))
        };
        let plug = s.prioritizer();
        let before = (
            plug.is_peer(idle),
            plug.rooms_members(ORDER).contains(&idle),
            allowances(&s),
        );
        s.assert_indexed();
        stage(&mut s, idle_id, 100, 2_000);
        let after = (s.prioritizer().rooms_members(ORDER), allowances(&s));
        assert_eq!(
            (before, after),
            ((true, false, [10_000; 2]), (vec![idle], [8_000; 2])),
            "the idle peer is recorded out of the rooms treap until its room of 2,000 returns, \
             which comes off the allowances of 10,000 behind it"
        );
        s.assert_indexed();
    }

    #[test]
    fn idle_peers_out_of_key_order_go_to_the_treap_and_the_split_stays_in_wire_order() {
        // Each peer joins at a lower order than the one before, as a relay's keys may, and has no
        // room left when the next joins; the newest has room.
        let mut s = request_streams();
        let slots: Vec<u32> = (0..5u128)
            .map(|k| {
                let order = SendOrder {
                    order: 4 - k,
                    ..ORDER
                };
                let (slot, id) = open_request(&mut s, order, CREDIT);
                stage(&mut s, id, 1200, if k == 4 { 1_000 } else { 0 });
                slot
            })
            .collect();
        let wire: Vec<u32> = slots.iter().rev().copied().collect();
        assert_eq!(
            s.prioritizer().iter().collect::<Vec<_>>(),
            wire,
            "the wire order goes by order"
        );
        let mut calls = Vec::new();
        s.split(1 << 40, |slot, _, allowance, _| {
            calls.push((slot, allowance));
            ControlFlow::Continue(())
        });
        let want: Vec<(u32, u64)> = wire
            .iter()
            .map(|&slot| (slot, if slot == slots[4] { 1_000 } else { 0 }))
            .collect();
        assert_eq!(calls, want, "the split calls back in wire order");
        let plug = s.prioritizer();
        assert_eq!(
            (plug.is_peer(slots[0]), plug.rooms_members(ORDER)),
            (true, vec![slots[3], slots[2], slots[1]]),
            "the first recorded peer starts the idle list, and each later one, below it, goes \
             into the rooms treap"
        );
        s.assert_indexed();
    }

    /// Opens 64 request streams at `ORDER` and stages each, in stream order, with the room `room`
    /// gives its index, so that the newest is free. Returns the streams and their slots in stream
    /// order.
    fn sixty_four_staged(
        room: impl Fn(usize) -> u64,
    ) -> (Streams<Response>, Vec<StreamId>, Vec<u32>) {
        let mut s = request_streams();
        let (slots, ids): (Vec<u32>, Vec<StreamId>) =
            (0..64).map(|_| open_request(&mut s, ORDER, CREDIT)).unzip();
        for (index, &id) in ids.iter().enumerate() {
            stage(&mut s, id, HEADERS, room(index));
        }
        (s, ids, slots)
    }

    /// Splits 2^40 bytes among the streams of `s`, and returns the slots it called back in order
    /// and the key comparisons it counted.
    fn split_counting_compares(s: &mut Streams<Response>) -> (Vec<u32>, u64) {
        census::reset();
        let mut calls = Vec::new();
        s.split(1 << 40, |slot, _, _, _| {
            calls.push(slot);
            ControlFlow::Continue(())
        });
        (calls, census::read().split_compares)
    }

    #[test]
    fn the_sequential_split_compares_keys_where_its_sources_meet_not_at_each_peer() {
        // 64 request streams in the default bucket stage in stream order, so each source's keys
        // rise with the stream ID and the newest stream is free and last. Choosing the first
        // source takes a comparison per other source, and one more for the bound with three. A
        // source whose keys all come before the next source's head is walked without comparing
        // once its second key and its last key have each been compared with that head.
        let (mut s, _, slots) = sixty_four_staged(|_| 1_000);
        assert_eq!(
            s.prioritizer().sequential_places(ORDER),
            (slots[..63].to_vec(), Vec::new(), Some(slots[63])),
            "with room, every peer but the newest is in the treap"
        );
        let (calls, treap_then_free) = split_counting_compares(&mut s);
        assert_eq!(
            calls, slots,
            "the treap, then the free peer, in stream order"
        );
        s.assert_indexed();

        let (mut s, _, slots) = sixty_four_staged(|_| 0);
        assert_eq!(
            s.prioritizer().sequential_places(ORDER),
            (Vec::new(), slots[..63].to_vec(), Some(slots[63])),
            "without room, every peer but the newest is on the idle list"
        );
        let (calls, idle_then_free) = split_counting_compares(&mut s);
        assert_eq!(
            calls, slots,
            "the idle list, then the free peer, in stream order"
        );
        s.assert_indexed();

        let (mut s, ids, slots) = sixty_four_staged(|_| 1_000);
        finish(&mut s, ids[63]);
        transmit(&mut s, ids[63]);
        assert_eq!(
            s.prioritizer().sequential_places(ORDER),
            (slots[..63].to_vec(), Vec::new(), None),
            "once the free peer leaves, the treap holds every peer and none is free"
        );
        let (calls, treap_alone) = split_counting_compares(&mut s);
        assert_eq!(calls, slots[..63], "the treap alone, in stream order");
        s.assert_indexed();

        let (mut s, _, slots) = sixty_four_staged(|index| if index % 2 == 0 { 0 } else { 1_000 });
        let every_other = |from: usize| -> Vec<u32> {
            slots[..63].iter().skip(from).step_by(2).copied().collect()
        };
        assert_eq!(
            s.prioritizer().sequential_places(ORDER),
            (every_other(1), every_other(0), Some(slots[63])),
            "with rooms alternating, the even streams are idle and the odd ones in the treap"
        );
        let (calls, interleaved) = split_counting_compares(&mut s);
        assert_eq!(
            calls, slots,
            "the treap and the idle list interleaved, then the free peer"
        );
        s.assert_indexed();

        assert_eq!(
            [treap_then_free, idle_then_free, treap_alone],
            [3, 3, 0],
            "key comparisons with the free peer after the treap, after the idle list, and with \
             the treap alone (interleaved: {interleaved})"
        );
        assert!(
            interleaved <= 2 * 64 + 3,
            "at most two key comparisons per peer, and three to choose the first source, with the \
             treap and the idle list interleaved: {interleaved}"
        );
    }

    /// A request stream with demand in a history of
    /// [`the_sequential_split_merges_the_treap_the_idle_list_and_the_free_peer_in_key_order`]:
    /// its slot, its ID, its order field and its room.
    #[derive(Clone, Copy, Debug)]
    struct Joined {
        slot: u32,
        id: StreamId,
        order: u128,
        room: u64,
    }

    impl Joined {
        /// Returns the stream's key among the sequential peers of its bucket.
        fn key(&self) -> (u128, u64) {
            (self.order, self.id.into_inner())
        }
    }

    /// Where the default plug keeps a sequential peer of the split.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Source {
        Treap,
        Idle,
        Free,
    }

    /// The splits that reached each case in the histories of
    /// [`the_sequential_split_merges_the_treap_the_idle_list_and_the_free_peer_in_key_order`].
    #[derive(Debug, Default)]
    struct Reached {
        /// Splits with peers in the treap and on the idle list, and a free peer.
        three_sources: u32,
        /// Splits that called the free peer first, between two recorded peers, and last.
        free_first: u32,
        free_between: u32,
        free_last: u32,
        /// Splits whose calls changed source at least four times.
        four_changes: u32,
        /// Splits that left nothing at a peer before the last of its run.
        spent_inside_a_run: u32,
        /// Splits that left nothing at the last peer of a run that other peers follow.
        spent_at_a_run_end: u32,
    }

    /// The streams a history may open.
    const OPENS: u64 = 400;

    /// The peers with demand a history keeps at most.
    const MAX_PEERS: usize = 40;

    fn below(rng: &mut TestRng, n: u64) -> u64 {
        rng.next_u64() % n
    }

    /// Returns a room for a peer of a history: none one time in two, and 1 to 5,000 bytes
    /// otherwise.
    fn any_room(rng: &mut TestRng) -> u64 {
        if below(rng, 2) == 0 {
            0
        } else {
            1 + below(rng, 5_000)
        }
    }

    /// Takes a random step of a history over `peers`, the streams of `s` with demand: a stream
    /// joins at an order field from 0 to 3, a peer gets a new room or a new order field, or a
    /// peer, the free one one time in four, sends everything and leaves.
    fn history_step(s: &mut Streams<Response>, peers: &mut Vec<Joined>, rng: &mut TestRng) {
        let can_join = peers.len() < MAX_PEERS && s.local_limit(Dir::Uni).1 < OPENS;
        let op = if peers.is_empty() { 0 } else { below(rng, 10) };
        if op < 4 && !can_join {
            return;
        }
        if op < 4 {
            let (order, room) = (u128::from(below(rng, 4)), any_room(rng));
            let (slot, id) = open_request(s, SendOrder { order, ..ORDER }, CREDIT);
            stage(s, id, HEADERS, room);
            peers.push(Joined {
                slot,
                id,
                order,
                room,
            });
            return;
        }
        let free = s.prioritizer().sequential_places(ORDER).2;
        let at = match free {
            Some(free) if op >= 8 && below(rng, 4) == 0 => peers
                .iter()
                .position(|p| p.slot == free)
                .expect("the free peer has demand"),
            _ => below(rng, peers.len() as u64) as usize,
        };
        match op {
            4 | 5 => {
                peers[at].room = any_room(rng);
                stage(s, peers[at].id, HEADERS, peers[at].room);
            }
            6 | 7 => {
                peers[at].order = u128::from(below(rng, 4));
                let order = SendOrder {
                    order: peers[at].order,
                    ..ORDER
                };
                s.stream(peers[at].id).unwrap().set_order(order);
            }
            _ => {
                let gone = peers.swap_remove(at);
                finish(s, gone.id);
                transmit(s, gone.id);
            }
        }
    }

    /// The peers of a history after a step, sorted by key, with where the default plug keeps each.
    struct Sorted<'a> {
        peers: &'a [Joined],
        sources: Vec<Source>,
        /// The index after the last peer of each run of peers from one source.
        ends: Vec<usize>,
        /// The rooms of the peers before each index.
        through: Vec<u64>,
        at: String,
    }

    impl<'a> Sorted<'a> {
        /// Reads where the plug of `s` keeps each of `peers`, its streams with demand in key order.
        fn new(s: &Streams<Response>, peers: &'a [Joined], at: String) -> Self {
            let (treap, idle, free) = s.prioritizer().sequential_places(ORDER);
            assert_eq!(
                treap.len() + idle.len() + usize::from(free.is_some()),
                peers.len(),
                "{at}: each peer with demand has one place"
            );
            let sources: Vec<Source> = peers
                .iter()
                .map(|p| match p.slot {
                    slot if free == Some(slot) => Source::Free,
                    slot if idle.contains(&slot) => Source::Idle,
                    slot if treap.contains(&slot) => Source::Treap,
                    slot => panic!("{at}: slot {slot} has demand and no place"),
                })
                .collect();
            let ends = (1..=peers.len())
                .filter(|&i| i == peers.len() || sources[i] != sources[i - 1])
                .collect();
            let through = std::iter::once(0)
                .chain(peers.iter().scan(0, |sum, p| {
                    *sum += p.room;
                    Some(*sum)
                }))
                .collect();
            Sorted {
                peers,
                sources,
                ends,
                through,
                at,
            }
        }

        /// Returns the points to split at: 1 byte, 1,200 and 2^40, and for each run the rooms
        /// through its last peer, one byte either side of that, and a point inside the run.
        fn points(&self, rng: &mut TestRng) -> Vec<u64> {
            let mut points = vec![1, 1_200, 1 << 40];
            let mut start = 0;
            for &end in &self.ends {
                let (before, sum) = (self.through[start], self.through[end]);
                points.extend([sum.saturating_sub(1), sum, sum + 1]);
                if sum - before >= 2 {
                    points.push(before + 1 + below(rng, sum - before - 1));
                }
                start = end;
            }
            points
        }

        /// Splits `left` among the streams of `s` and checks each call against the peers, each of
        /// which takes its room from what is left while anything is left, and tallies what the
        /// split reached in `reached`.
        fn check(&self, s: &mut Streams<Response>, left: u64, reached: &mut Reached) {
            let (peers, sources, at) = (self.peers, &self.sources, &self.at);
            let mut calls = Vec::new();
            s.split(left, |slot, peer, allowance, share| {
                calls.push((slot, peer.id, allowance, share));
                ControlFlow::Continue(())
            });
            let want: Vec<(u32, StreamId, u64, u64)> = peers
                .iter()
                .scan(left, |left, p| {
                    (*left > 0).then(|| {
                        let allowance = p.room.min(*left);
                        let call = (p.slot, p.id, allowance, *left);
                        *left -= allowance;
                        call
                    })
                })
                .collect();
            assert_eq!(calls, want, "{at}: the split of {left}");

            let three = [Source::Treap, Source::Idle, Source::Free];
            reached.three_sources += u32::from(three.iter().all(|source| sources.contains(source)));
            if let Some(free) = sources.iter().position(|&source| source == Source::Free)
                && free < calls.len()
                && peers.len() > 1
            {
                if free == 0 {
                    reached.free_first += 1;
                } else if free == peers.len() - 1 {
                    reached.free_last += 1;
                } else {
                    reached.free_between += 1;
                }
            }
            let changes = (1..calls.len())
                .filter(|&i| sources[i] != sources[i - 1])
                .count();
            reached.four_changes += u32::from(changes >= 4);
            if let Some(&(_, _, allowance, share)) = want.last()
                && allowance == share
            {
                let last = want.len() - 1;
                let end = self
                    .ends
                    .iter()
                    .copied()
                    .find(|&end| end > last)
                    .expect("every peer is in a run");
                if end > last + 1 {
                    reached.spent_inside_a_run += 1;
                } else if end < peers.len() {
                    reached.spent_at_a_run_end += 1;
                }
            }
        }
    }

    #[test]
    fn the_sequential_split_merges_the_treap_the_idle_list_and_the_free_peer_in_key_order() {
        // Random histories in the default bucket. Streams join in stream order at order fields 0
        // to 3, so their keys often come out of order, and half of them have no room. Peers with
        // demand get new rooms and new order fields, and some send everything and leave, the free
        // peer among them. After each step, the split of 1 byte, of 1,200 and of 2^40, and of the
        // rooms through the last peer of each run of peers from one source, one byte either side
        // of that, and a point inside the run, calls back as a sorted reference does.
        let mut reached = Reached::default();
        for seed in 1..=6 {
            let mut rng = TestRng::new(seed);
            let mut s = request_streams();
            s.on_peer_max_streams(Dir::Uni, OPENS).unwrap();
            let mut peers: Vec<Joined> = Vec::new();
            for step in 0..400 {
                history_step(&mut s, &mut peers, &mut rng);
                s.assert_indexed();
                peers.sort_by_key(Joined::key);
                let sorted = Sorted::new(&s, &peers, format!("seed {seed} step {step}"));
                for left in sorted.points(&mut rng) {
                    sorted.check(&mut s, left, &mut reached);
                }
            }
        }
        println!("{reached:?}");
        // Floors at about four fifths of what the seeds reach, so that a change to the histories
        // that stops reaching a case fails here.
        let r = &reached;
        let floors = [
            (r.three_sources, 42_000),
            (r.free_first, 290),
            (r.free_between, 21_000),
            (r.free_last, 2_300),
            (r.four_changes, 18_000),
            (r.spent_inside_a_run, 16_800),
            (r.spent_at_a_run_end, 20_700),
        ];
        assert!(
            floors.iter().all(|&(n, floor)| n >= floor),
            "the histories reached too little: {reached:?}"
        );
    }

    /// Checks that the stream `id` in `slot`, the last peer of the default bucket, is the bucket's
    /// free peer: marked alone, out of the rooms treap, and not reshared when it stages its body
    /// and its FIN.
    fn check_freed(s: &mut Streams<Response>, slot: u32, id: StreamId, at: &str) {
        let alone = s.marks(slot).unwrap().1;
        census::reset();
        stage(s, id, HEADERS + BODY, 500);
        finish(s, id);
        assert_eq!(
            (alone, census::read().reshares),
            (true, 0),
            "{at}: the last peer is alone, and its holds are not reshared"
        );
        assert_eq!(
            s.prioritizer().rooms_members(ORDER),
            Vec::<u32>::new(),
            "{at}: the last peer is out of the rooms treap"
        );
        s.assert_indexed();
    }

    #[test]
    fn the_last_recorded_peer_is_freed_when_its_group_drops_to_one() {
        // The free peer leaves one recorded peer behind, in the rooms treap or on the idle list.
        for room in [1_000, 0] {
            let mut s = request_streams();
            let (last, last_id) = open_request(&mut s, ORDER, CREDIT);
            let (_, free) = open_request(&mut s, ORDER, CREDIT);
            stage(&mut s, last_id, HEADERS, room);
            stage(&mut s, free, HEADERS, 50_000);
            transmit(&mut s, free);
            check_freed(&mut s, last, last_id, &format!("recorded with room {room}"));
        }
        // The free peer leaves two recorded peers behind, and then one of them leaves.
        let mut s = request_streams();
        let (last, last_id) = open_request(&mut s, ORDER, CREDIT);
        let (_, other) = open_request(&mut s, ORDER, CREDIT);
        let (_, free) = open_request(&mut s, ORDER, CREDIT);
        stage(&mut s, last_id, HEADERS, 1_000);
        stage(&mut s, other, HEADERS, 0);
        stage(&mut s, free, HEADERS, 50_000);
        transmit(&mut s, free);
        census::reset();
        stage(&mut s, last_id, HEADERS, 2_000);
        assert_eq!(
            (census::read().reshares, s.marks(last).unwrap().1),
            (1, false),
            "with another recorded peer left, a change reshares the peer, which is not alone"
        );
        s.assert_indexed();
        transmit(&mut s, other);
        check_freed(&mut s, last, last_id, "after the other recorded peer left");
    }

    #[test]
    fn a_new_key_keeps_an_idle_peer_on_the_list_only_while_the_list_stays_in_key_order() {
        // Four streams without room join in stream order: the first three are recorded on the idle
        // list, and the fourth is free until the fifth joins.
        let mut s = request_streams();
        let [p0, p1, p2, p3, p4]: [(u32, StreamId); 5] =
            std::array::from_fn(|_| open_request(&mut s, ORDER, CREDIT));
        for (_, id) in [p0, p1, p2, p3] {
            stage(&mut s, id, HEADERS, 0);
        }
        let reorder = |s: &mut Streams<Response>, id, order| {
            s.stream(id)
                .unwrap()
                .set_order(SendOrder { order, ..ORDER });
        };
        let counted = |s: &Streams<Response>| {
            let census = census::read();
            let members = s.prioritizer().rooms_members(ORDER);
            (census.share_rekeys, census.rooms_ops, members)
        };
        census::reset();
        reorder(&mut s, p2.1, 5);
        stage(&mut s, p4.1, HEADERS, 0);
        assert_eq!(
            counted(&s),
            (1, 1, vec![p3.0]),
            "the last idle peer stays last at its new key, so the free peer, below that key, goes \
             into the treap when the next stream joins"
        );
        s.assert_indexed();
        reorder(&mut s, p0.1, 3);
        assert_eq!(
            counted(&s),
            (2, 2, vec![p3.0, p0.0]),
            "the first idle peer, moved above the second, goes into the treap at weight 0"
        );
        s.assert_indexed();
        let split_and_wire = |s: &mut Streams<Response>| {
            let mut calls = Vec::new();
            s.split(1 << 40, |slot, _, _, _| {
                calls.push(slot);
                ControlFlow::Continue(())
            });
            (calls, s.prioritizer().iter().collect::<Vec<_>>())
        };
        let wire = vec![p1.0, p3.0, p4.0, p0.0, p2.0];
        assert_eq!(
            split_and_wire(&mut s),
            (wire.clone(), wire),
            "the split and the wire order go by order and stream ID"
        );
        reorder(&mut s, p1.1, 4);
        assert_eq!(
            counted(&s),
            (3, 2, vec![p3.0, p0.0]),
            "the first idle peer, at a new key still below the second's, stays on the list"
        );
        s.assert_indexed();
        reorder(&mut s, p2.1, 3);
        assert_eq!(
            counted(&s),
            (4, 3, vec![p3.0, p0.0, p2.0]),
            "the second idle peer, moved below the first, goes into the treap at weight 0"
        );
        s.assert_indexed();
        let wire = vec![p3.0, p4.0, p0.0, p2.0, p1.0];
        assert_eq!(
            split_and_wire(&mut s),
            (wire.clone(), wire),
            "after the moves, the split and the wire order go by order and stream ID"
        );
    }

    /// Returns the share rekeys counted after each step, for streams ordered by `P`: a sequential
    /// peer among others takes a new order within its bucket and is then reindexed in place, an
    /// incremental peer seals a quantum, and another seals less.
    fn share_rekeys_per_step<P: Prioritizer>() -> [u64; 4] {
        let mut s = streams_with::<P>();
        let (_, a) = open_with_demand(&mut s, ORDER, false);
        open_with_demand(&mut s, ORDER, false);
        let incremental = SendOrder {
            incremental: true,
            ..ORDER
        };
        let (x, x_id) = open_with_demand(&mut s, incremental, true);
        let (y, y_id) = open_with_demand(&mut s, incremental, true);
        census::reset();
        s.stream(a)
            .unwrap()
            .set_order(SendOrder { order: 5, ..ORDER });
        let moved = census::read().share_rekeys;
        drop(s.stream(a).unwrap());
        let in_place = census::read().share_rekeys;
        s.commit(x, x_id, 1200);
        let quantum = census::read().share_rekeys;
        s.commit(y, y_id, 100);
        let less = census::read().share_rekeys;
        s.assert_indexed();
        [moved, in_place, quantum, less]
    }

    #[test]
    fn the_census_counts_a_share_rekey_per_move_within_a_bucket() {
        // A new order within the bucket moves the peer once, and a reshare in place does not; a
        // commit that takes an incremental peer to its next turn moves it, and one within its
        // quantum does not.
        assert_eq!(
            share_rekeys_per_step::<FairShare>(),
            [1, 1, 2, 2],
            "FairShare"
        );
        // The default plug keeps its incremental peers in counters, which commits do not touch.
        assert_eq!(
            share_rekeys_per_step::<MvfstOrder>(),
            [1, 1, 1, 1],
            "MvfstOrder"
        );
    }

    /// Moves a lone sequential peer, ordered by `P`, to a new order within its bucket, then opens
    /// a second peer in the bucket ahead of it, checking the indexes after each step.
    fn reorder_a_lone_sequential_peer<P: Prioritizer>() {
        let mut s = streams_with::<P>();
        let (_, lone) = open_with_demand(&mut s, ORDER, false);
        s.assert_indexed();
        s.stream(lone)
            .unwrap()
            .set_order(SendOrder { order: 5, ..ORDER });
        s.assert_indexed();
        open_with_demand(&mut s, ORDER, false);
        s.assert_indexed();
    }

    #[test]
    fn a_lone_sequential_peer_keeps_its_indexes_through_a_new_order_within_its_bucket() {
        reorder_a_lone_sequential_peer::<FairShare>();
        reorder_a_lone_sequential_peer::<MvfstOrder>();
    }

    #[test]
    fn the_census_counts_link_writes_into_neighbouring_entries() {
        let mut s = streams();
        let [a, b, c] = [(); 3].map(|()| open(&mut s, Dir::Bi, Data::default()));
        census::reset();
        // Joining writes the old tail's link, except for the first stream on the list.
        for id in [a, b, c] {
            s.stream(id).unwrap().owe(Owed::MAX_STREAM_DATA);
        }
        assert_eq!(census::read().neighbour_link_writes, 2);
        // Leaving from the middle writes both neighbours' links, and from the head the next one's.
        s.stream(b).unwrap().on_control_sent(Owed::MAX_STREAM_DATA);
        s.stream(a).unwrap().on_control_sent(Owed::MAX_STREAM_DATA);
        assert_eq!(census::read().neighbour_link_writes, 5);
        assert_eq!(s.first(List::Control), s.get(c).map(|r| r.slot()));
        s.assert_indexed();
    }

    /// A plug for tests: `P`, counting the calls of its `insert` and `remove`.
    struct Counting<P> {
        plug: P,
        inserts: u64,
        removes: u64,
    }

    impl<P> Counting<P> {
        /// Returns how many times `insert` and `remove` were called.
        fn calls(&self) -> (u64, u64) {
            (self.inserts, self.removes)
        }
    }

    impl<P: Prioritizer> Prioritizer for Counting<P> {
        type Cursor = P::Cursor;

        fn new(quantum: u64) -> Self {
            Counting {
                plug: P::new(quantum),
                inserts: 0,
                removes: 0,
            }
        }

        fn len(&self) -> usize {
            self.plug.len()
        }

        fn insert(&mut self, slot: u32, id: StreamId, order: SendOrder) -> bool {
            self.inserts += 1;
            self.plug.insert(slot, id, order)
        }

        fn remove(&mut self, slot: u32) -> bool {
            self.removes += 1;
            self.plug.remove(slot)
        }

        fn forget(&mut self, slot: u32) {
            self.plug.forget(slot);
        }

        fn order(&self, slot: u32) -> Option<SendOrder> {
            self.plug.order(slot)
        }

        fn next(&self, cursor: &mut P::Cursor) -> Option<u32> {
            self.plug.next(cursor)
        }

        fn commit(&mut self, slot: u32, id: StreamId, bytes: u64, streams: &impl Peers) {
            self.plug.commit(slot, id, bytes, streams);
        }

        fn reshare(&mut self, slot: u32, moved: bool, streams: &mut impl PeersMut) {
            self.plug.reshare(slot, moved, streams);
        }

        fn is_peer(&self, slot: u32) -> bool {
            self.plug.is_peer(slot)
        }

        fn allowance(&self, asker: Peer, left: u64, streams: &impl Peers) -> u64 {
            self.plug.allowance(asker, left, streams)
        }

        fn split(
            &mut self,
            left: u64,
            streams: &impl Peers,
            f: impl FnMut(u32, Peer, u64, u64) -> ControlFlow<()>,
        ) {
            self.plug.split(left, streams, f);
        }

        fn digest(&self, slot: u32) -> Option<impl std::fmt::Debug> {
            self.plug.digest(slot)
        }

        fn assert_stream(&self, slot: u32, alone: bool, stream: Peer) {
            self.plug.assert_stream(slot, alone, stream);
        }

        fn assert_consistent(&self) -> usize {
            self.plug.assert_consistent()
        }
    }

    /// Returns the calls of `insert` and `remove` that `s`'s plug got since it had made `before`.
    fn calls_since<D: StreamData, P: Prioritizer>(
        s: &Streams<D, Counting<P>>,
        before: (u64, u64),
    ) -> (u64, u64) {
        let (inserts, removes) = s.prioritizer().calls();
        (inserts - before.0, removes - before.1)
    }

    /// Returns the plug calls of five reindexes of a stream, ordered by `P`, that does not have
    /// demand or bytes for the wire.
    fn calls_of_unscheduled_reindexes<P: Prioritizer>() -> (u64, u64) {
        let mut s = streams_with::<Counting<P>>();
        let id = open(&mut s, Dir::Uni, Data::default());
        let before = s.prioritizer().calls();
        for _ in 0..5 {
            drop(s.stream(id).unwrap());
        }
        assert_eq!(on(&s, id), NOWHERE);
        calls_since(&s, before)
    }

    #[test]
    fn a_reindex_of_an_unscheduled_stream_does_not_call_the_prioritizer() {
        // Removing a stream that the plug does not schedule changes nothing.
        assert_eq!(
            [
                calls_of_unscheduled_reindexes::<MvfstOrder>(),
                calls_of_unscheduled_reindexes::<FairShare>(),
            ],
            [(0, 0); 2],
            "insert and remove calls of five reindexes, with the default plug and with FairShare"
        );
    }

    /// Returns the plug calls while a response stream, ordered by `P`, stages its headers, then its
    /// body, then its FIN, all at the order it opened with.
    fn calls_of_a_staged_response<P: Prioritizer>() -> (u64, u64) {
        let mut s = request_streams_with::<Counting<P>>();
        let (slot, id) = open_request(&mut s, ORDER, CREDIT);
        let before = s.prioritizer().calls();
        stage(&mut s, id, HEADERS, CREDIT - HEADERS);
        stage(&mut s, id, HEADERS + BODY, CREDIT - HEADERS - BODY);
        finish(&mut s, id);
        assert_eq!(s.prioritizer().order(slot), Some(ORDER));
        s.assert_indexed();
        calls_since(&s, before)
    }

    #[test]
    fn a_reindex_at_an_unchanged_order_does_not_insert() {
        // Only the first stage schedules the stream; the body and the FIN leave it where it is.
        assert_eq!(
            [
                calls_of_a_staged_response::<MvfstOrder>(),
                calls_of_a_staged_response::<FairShare>(),
            ],
            [(1, 0); 2],
            "insert and remove calls while the headers, the body and the FIN are staged, with the \
             default plug and with FairShare"
        );
    }

    /// Stages a response's headers on a stream ordered by `P`, then, in one guard, moves the stream
    /// to another bucket and sends all it staged with its FIN, so that it loses its demand and its
    /// bytes for the wire. Checks that the guard's reindex unschedules it.
    fn unschedule_at_a_new_order<P: Prioritizer>(plug: &str) {
        let mut s = request_streams_with::<Counting<P>>();
        let (slot, id) = open_request(&mut s, ORDER, CREDIT);
        stage(&mut s, id, HEADERS, CREDIT - HEADERS);
        assert_eq!(s.prioritizer().order(slot), Some(ORDER), "{plug}");
        let before = s.prioritizer().calls();
        let mut stream = s.stream(id).unwrap();
        stream.set_order(SendOrder {
            urgency: 0,
            ..ORDER
        });
        stream.on_sent(true).unwrap();
        let data = stream.data_mut();
        (data.staged, data.sent) = (0, true);
        drop(stream);
        assert_eq!(
            (calls_since(&s, before), s.prioritizer().order(slot)),
            ((0, 1), None),
            "{plug}: the reindex removes the stream, which the plug then does not schedule"
        );
        s.assert_indexed();
    }

    #[test]
    fn a_new_order_and_lost_demand_in_one_reindex_unschedule_the_stream() {
        // The new order means the stream is not scheduled at its order, but it is scheduled, so
        // the reindex has to remove it.
        unschedule_at_a_new_order::<MvfstOrder>("MvfstOrder");
        unschedule_at_a_new_order::<FairShare>("FairShare");
    }

    #[test]
    fn a_connections_stream_entry_keeps_its_size() {
        assert_eq!(
            size_of::<Entry<crate::streams::conn::StreamParts>>(),
            784,
            "bytes of a stream's entry in a connection's stream table"
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "without demand is marked alone or is in the shares")]
    fn a_reindex_asserts_that_a_stream_without_demand_is_not_alone() {
        let mut s = streams();
        let id = open(&mut s, Dir::Uni, Data::default());
        let slot = s.table.map().key(id).unwrap().slot();
        s.entry_mut(slot).alone = true;
        drop(s.stream(id).unwrap());
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "without demand is marked alone or is in the shares")]
    fn a_reindex_asserts_that_the_shares_do_not_hold_a_stream_without_demand() {
        let mut s = streams();
        let (slot, id) = open_with_demand(&mut s, ORDER, false);
        // Clearing the stream's demand without a reindex leaves it in the shares.
        let entry = s.entry_mut(slot);
        entry.member &= !List::Demand.bit();
        entry.alone = false;
        entry.stream.data.room = false;
        drop(s.stream(id).unwrap());
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "changes only the readiness membership")]
    fn a_list_edge_asserts_that_only_the_readiness_membership_changes() {
        let mut s = streams();
        let id = peer(&mut s, Dir::Bi, 0);
        let slot = s.table.map().key(id).unwrap().slot();
        // A woken producer with room, recorded without a reindex, calls for the pull-ready and
        // demand lists.
        let stream = &mut s.entry_mut(slot).stream;
        (stream.producer_pending, stream.data.room) = (false, true);
        s.take_list_edge(slot);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "does not change the scheduling")]
    fn a_list_edge_asserts_that_the_scheduling_does_not_change() {
        let mut s = streams();
        let id = peer(&mut s, Dir::Bi, 0);
        let slot = s.table.map().key(id).unwrap().slot();
        // Bytes for the wire, recorded without a reindex, call for scheduling alone.
        s.entry_mut(slot).stream.data.wire = true;
        s.take_list_edge(slot);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "only its Closed edge does")]
    fn a_list_edge_asserts_that_it_leaves_reaping_to_the_closed_edge() {
        let mut s = streams();
        let id = open(&mut s, Dir::Bi, Data::default());
        let mut guard = s.stream(id).unwrap();
        guard.on_sent(true).unwrap();
        guard.on_all_acked().unwrap();
        guard.on_fin();
        guard.on_all_received().unwrap();
        guard.mark(Edge::Finished);
        guard.on_all_data_read().unwrap();
        drop(guard);
        // A closed stream with its `Closed` edge marked delivered while its `Finished` edge is
        // not would be reaped once that edge goes.
        let slot = s.table.map().key(id).unwrap().slot();
        s.entry_mut(slot).stream.closed_delivered = true;
        s.take_list_edge(slot);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "scheduled bit")]
    fn a_reindex_asserts_that_the_scheduled_bit_matches_the_prioritizer() {
        let mut s = streams();
        let id = open(
            &mut s,
            Dir::Uni,
            Data {
                wire: true,
                room: false,
            },
        );
        let slot = s.table.map().key(id).unwrap().slot();
        // A new order leaves the stream scheduled, but not at its order; unscheduling it without
        // a reindex leaves only its scheduled bit wrong.
        let mut stream = s.stream(id).unwrap();
        stream.set_order(SendOrder {
            urgency: 0,
            ..ORDER
        });
        stream.streams.plug.remove(slot);
        drop(stream);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "placed bit")]
    fn a_reindex_asserts_that_the_placed_bit_matches_the_prioritizer() {
        let mut s = streams();
        let id = open(
            &mut s,
            Dir::Uni,
            Data {
                wire: true,
                room: false,
            },
        );
        let slot = s.table.map().key(id).unwrap().slot();
        // Moving the stream without a reindex leaves it scheduled, but not at its order.
        let urgent = SendOrder {
            urgency: 0,
            ..ORDER
        };
        s.plug.insert(slot, id, urgent);
        drop(s.stream(id).unwrap());
    }

    #[test]
    #[should_panic(expected = "scheduled bit")]
    fn the_index_check_asserts_that_the_scheduled_bit_matches_the_prioritizer() {
        let mut s = streams();
        let id = open(
            &mut s,
            Dir::Uni,
            Data {
                wire: true,
                room: false,
            },
        );
        let slot = s.table.map().key(id).unwrap().slot();
        // The stream is scheduled at its order; its bits say that it is not scheduled at all.
        let entry = s.entry_mut(slot);
        (entry.scheduled, entry.placed) = (false, false);
        s.assert_indexed();
    }

    #[test]
    #[should_panic(expected = "placed bit")]
    fn the_index_check_asserts_that_the_placed_bit_matches_the_prioritizer() {
        let mut s = streams();
        let id = open(&mut s, Dir::Uni, Data::default());
        let slot = s.table.map().key(id).unwrap().slot();
        // The stream is not scheduled; its placed bit says that it is scheduled at its order.
        s.entry_mut(slot).placed = true;
        s.assert_indexed();
    }
}
