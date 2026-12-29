/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A connection's streams: the stream table with its lists and prioritizer, each stream's data
//! parts (send buffer and credit, receive buffer and window), connection flow control both ways,
//! and the staged bytes, which the application has handed a stream and which are not sent yet.
//!
//! The staging budget ([`staging_budget`]) bounds the staged bytes of all streams. It is split in
//! the wire order among the streams with demand. A stream's allowance, the bytes it may stage now,
//! is its part, within its stream credit and the per-stream cap on staged bytes, [`STREAM_CAP`].
//!
//! The Control and Scheduled frame sources and the connection's receive dispatch work on this
//! state; every per-stream change goes through the stream guard, whose drop recomputes the
//! stream's list and scheduler membership from what [`StreamData`] reports, except taking a
//! readiness edge that changes only the readiness list.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::ops::ControlFlow;
use std::ops::Range;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::Dir;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::TransportErrorCode;
use mvfstr_wire::TransportParameters;
use roxygen_bufqueue::BufQueue;

use super::guard::Edge;
use super::guard::List;
use super::guard::Owed;
use super::guard::StreamData;
use super::guard::StreamGuard;
use super::guard::Streams;
use super::guard::View;
use super::map::Half;
use super::prioritizer::Figures;
use super::prioritizer::MvfstOrder;
use super::prioritizer::Prioritizer;
use super::recv_buf::PagePool;
use super::recv_buf::RecvBuffer;
use super::recv_buf::RecvError;
use super::send_buf::Pending;
use super::send_buf::PushError;
use super::send_buf::SendBuffer;
use super::state::RecvState;
use super::state::SendState;
use super::state::Transition;
use crate::AppCode;
use crate::CreditDue;
use crate::OpenError;
use crate::SendError;
use crate::SendOrder;
use crate::StreamError;
use crate::StreamReady;
use crate::StreamSendCounts;
use crate::TransportConfig;
use crate::connection::ConnError;
use crate::connection::bump;
use crate::datagram::SendQueue;
use crate::flow_control::RecvWindow;
use crate::flow_control::SendCredit;
use crate::flow_control::StreamRecvFlow;
use crate::recovery::sent::ControlKind;
use crate::recovery::sent::SentFrame;
use crate::sources::delivery::IncrementalValue;
use crate::tap::StreamAck;
use crate::tap::StreamProgress;
use crate::tap::StreamStage;
use crate::tap::mask;
use crate::tap::progress;
use crate::tap::stream;

/// The bytes an incremental stream is served per turn: about one packet's payload.
const QUANTUM: u64 = 1200;

/// The per-stream cap: the most bytes one stream stages.
pub(crate) const STREAM_CAP: u64 = 64 * 1024;

/// A stream's low-water mark: the allowance it must have before it is polled or gets a `Writable`
/// edge again, `min(16 KiB, STREAM_CAP / 4)` or less (see [`reaches_low_water`]).
const LOW_WATER: u64 = 16 * 1024;

/// The smallest staging budget of a connection.
const MIN_STAGING_BUDGET: u64 = 256 * 1024;

/// The most out-of-order ranges the receive buffers of a connection's streams hold together;
/// each stream's buffer holds at most [`MAX_RANGES`](super::recv_buf::MAX_RANGES).
const MAX_CONN_RANGES: usize = 8192;

/// The number of the latest reaped streams whose final sizes later frames are still checked
/// against. RFC 9000 makes the check after a stream closes a SHOULD, so older ones are forgotten
/// to bound the memory.
const REAPED_SIZES: usize = 128;

/// Returns the staging budget of a connection with congestion window `cwnd`: the most bytes it
/// stages on all its streams, twice the window and at least [`MIN_STAGING_BUDGET`].
pub(crate) fn staging_budget(cwnd: u64) -> u64 {
    cwnd.saturating_mul(2).max(MIN_STAGING_BUDGET)
}

/// Marks a [`SendPart`] field that holds a stream limit, or a value compared with one, as unset.
/// Every peer limit stays below it, since a limit is below 2^62, and a plain `u64` with this value
/// takes half the room of an `Option<u64>` in every stream.
const NO_LIMIT: u64 = u64::MAX;

/// A stream's sending part.
#[derive(Debug)]
pub(crate) struct SendPart {
    pub(crate) buf: SendBuffer,
    /// Credit from the peer's MAX_STREAM_DATA.
    pub(crate) credit: SendCredit,
    /// Whether a push sender was refused bytes and waits for a `Writable` edge.
    pub(crate) push_blocked: bool,
    /// The limit of the last STREAM_DATA_BLOCKED the peer acknowledged, or [`NO_LIMIT`].
    blocked_delivered: u64,
    /// The value armed by `notify_credit_above`, or [`NO_LIMIT`]: a raise of the credit limit
    /// above it marks a `CreditRaised` edge and disarms it.
    credit_armed: u64,
    /// Packets loss detection declared lost that made the stream's bytes or FIN pending again,
    /// for [`StreamSendCounts::losses`]; it stays at its maximum once there.
    pub(crate) losses: u32,
}

impl SendPart {
    /// Returns whether the credit limit is above the armed value, and disarms it if so.
    fn take_credit_raise(&mut self) -> bool {
        let raised = self.credit.limit() > self.credit_armed;
        if raised {
            self.credit_armed = NO_LIMIT;
        }
        raised
    }

    /// Returns the stream credit beyond the staged bytes, or zero once the FIN is staged.
    fn credit_room(&self) -> u64 {
        if self.buf.final_size().is_some() {
            return 0;
        }
        self.credit.limit().saturating_sub(self.buf.staged_end())
    }

    /// Returns the bytes the stream itself may stage now: its stream credit beyond the staged
    /// bytes, up to the per-stream cap, or zero once the FIN is staged.
    fn room(&self) -> u64 {
        self.credit_room()
            .min(STREAM_CAP.saturating_sub(self.buf.staged()))
    }

    /// Returns what the split of the staging budget reads of the stream.
    fn figures(&self) -> Figures {
        Figures {
            room: self.room(),
            credit: self.credit_room(),
            staged: self.buf.staged(),
        }
    }
}

/// A stream's receiving part.
#[derive(Debug)]
pub(crate) struct RecvPart {
    pub(crate) buf: RecvBuffer,
    pub(crate) flow: StreamRecvFlow,
    /// Whether the peer acknowledged our STOP_SENDING.
    stop_delivered: bool,
    /// The code of the peer's RESET_STREAM_AT while the application reads the bytes below its
    /// reliable size.
    reset_at: Option<AppCode>,
}

impl RecvPart {
    /// Returns the code of the peer's earlier reset of a receive half in `state`, which a later
    /// RESET_STREAM or RESET_STREAM_AT must keep: the code of the reset the half ended with, of
    /// one that arrived after every byte was read (`read_reset`), or of a pending
    /// RESET_STREAM_AT.
    fn reset_code(&self, state: Option<RecvState>, read_reset: Option<AppCode>) -> Option<AppCode> {
        match state {
            Some(RecvState::ResetRecvd { code, .. } | RecvState::ResetRead { code, .. }) => {
                Some(code)
            }
            _ => read_reset.or(self.reset_at),
        }
    }
}

/// Ends `stream`'s pending RESET_STREAM_AT once the application has consumed the bytes below its
/// reliable size or stopped reading: drops the rest of the stream and all later ingress as a
/// RESET_STREAM does, releases the unread bytes to the connection window `conn`, and marks the
/// reset edge. `ranges` counts the connection's out-of-order ranges. Returns whether a MAX_DATA is
/// due, or `None` without a pending RESET_STREAM_AT.
fn end_reset_at<P: Prioritizer>(
    stream: &mut StreamGuard<'_, StreamParts, P>,
    pool: &PagePool,
    conn: &mut RecvWindow,
    ranges: &mut usize,
    now: Instant,
    srtt: Duration,
) -> Option<CreditDue> {
    let recv = stream.data_mut().recv.as_mut()?;
    let code = recv.reset_at.take()?;
    let final_size = recv.buf.final_size()?;
    let held = recv.buf.ranges();
    let reset = recv.buf.on_reset(final_size, pool);
    debug_assert!(reset.is_ok(), "the final size was checked on arrival");
    // The final size was counted on arrival, so the limit is not checked again.
    let due = recv
        .flow
        .on_reset(conn, final_size, now, srtt)
        .unwrap_or(CreditDue::NotDue);
    *ranges -= held;
    stream.on_reset_received(code, final_size);
    Some(due)
}

/// A stream's data parts; a half the stream does not have here is `None`.
#[derive(Debug)]
pub(crate) struct StreamParts {
    pub(crate) send: Option<SendPart>,
    pub(crate) recv: Option<RecvPart>,
}

/// Returns the send buffer of `stream` for `offset` to track in it: refused without a send half,
/// once the half was reset, by the application or by the peer's STOP_SENDING, and after
/// RESET_STREAM_AT for an offset past its reliable size.
fn tracked_buf<'a, P: Prioritizer>(
    stream: &'a mut StreamGuard<'_, StreamParts, P>,
    offset: u64,
) -> Result<&'a mut SendBuffer, SendError> {
    let view = stream.view();
    let reset = matches!(
        view.send_state(),
        Some(SendState::ResetSent { .. } | SendState::ResetRecvd { .. })
    );
    let peer_stop = view.peer_stop();
    let send = stream
        .data_mut()
        .send
        .as_mut()
        .ok_or(SendError::NoSendHalf)?;
    if reset {
        return Err(peer_stop.map_or(SendError::Ended, |code| SendError::Stopped { code }));
    }
    // After RESET_STREAM_AT, the bytes past its reliable size are not delivered, and those not
    // sent yet do not go.
    if send
        .buf
        .reliable_size()
        .is_some_and(|reliable| offset > reliable)
    {
        return Err(SendError::Ended);
    }
    Ok(&mut send.buf)
}

impl StreamData for StreamParts {
    fn wire_data(&self) -> Option<Pending> {
        let send = self.send.as_ref()?;
        send.buf.pending(send.credit.limit())
    }

    fn has_pull_room(&self) -> bool {
        self.send.as_ref().is_some_and(|send| send.room() > 0)
    }

    fn has_demand(&self) -> bool {
        self.send
            .as_ref()
            .is_some_and(|send| send.buf.staged() > 0 || send.push_blocked)
    }

    fn figures(&self) -> Figures {
        self.send
            .as_ref()
            .map_or_else(Figures::default, SendPart::figures)
    }

    fn has_unsent(&self) -> bool {
        self.send.as_ref().is_some_and(|send| send.buf.staged() > 0)
    }
}

/// What the streams hold back from the wire, for the app-limited test of a controller that
/// takes rate samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SendBacklog {
    /// Bytes staged on every stream and not yet sent, those connection flow control holds back
    /// included.
    pub(crate) staged: u64,
    /// Whether a push sender was refused bytes and waits for `Writable`.
    pub(crate) push_blocked: bool,
    /// Whether a producer is pull-ready.
    pub(crate) pull_ready: bool,
    /// Whether a stream's lost bytes or lost FIN wait for retransmission.
    pub(crate) lost: bool,
}

/// A stream with demand and its allowance, from [`StreamState::rank`].
#[derive(Clone, Copy, Debug)]
struct Ranked {
    id: StreamId,
    slot: u32,
    /// Whether it is on the pull-ready list.
    pull: bool,
    /// The allowance if it reaches the stream's low-water mark, zero otherwise.
    allowance: u64,
}

const _: () = assert!(size_of::<Ranked>() == 24);

/// Initial stream windows of one side, by the kind of stream they apply to.
#[derive(Clone, Copy, Debug, Default)]
struct Windows {
    /// initial_max_stream_data_bidi_local: bidirectional streams the side itself opens.
    bidi_local: u64,
    /// initial_max_stream_data_bidi_remote: bidirectional streams its peer opens.
    bidi_remote: u64,
    /// initial_max_stream_data_uni: unidirectional streams its peer opens.
    uni: u64,
}

/// What a new stream's data parts start from.
#[derive(Clone, Copy, Debug)]
struct PartsConfig {
    side: Side,
    /// Our receive windows.
    local: Windows,
    /// The ceiling our stream receive windows autotune to.
    autotune: Option<u64>,
    /// The peer's receive windows: our send credit.
    peer: Windows,
    /// The urgency of the streams the peer opens.
    peer_urgency: u8,
    /// Whether the streams the peer opens are incremental.
    peer_incremental: bool,
}

// Each received frame copies the parts config; the peer streams' priority sits in the padding
// after `side`, so the copy does not grow.
const _: () = assert!(size_of::<PartsConfig>() == 72);

impl PartsConfig {
    /// Returns the place of a stream the peer opens until the application moves it: the
    /// configured urgency and incremental flag, in the class after the control streams'.
    fn peer_order(&self) -> SendOrder {
        SendOrder {
            class: 1,
            urgency: self.peer_urgency,
            incremental: self.peer_incremental,
            order: 0,
        }
    }

    /// Returns the data parts of a stream opened by `initiator` in direction `dir`: the halves
    /// it has here, with their initial windows.
    fn parts(&self, initiator: Side, dir: Dir) -> StreamParts {
        let (send, recv) = match (dir, initiator == self.side) {
            (Dir::Bi, true) => (Some(self.peer.bidi_remote), Some(self.local.bidi_local)),
            (Dir::Bi, false) => (Some(self.peer.bidi_local), Some(self.local.bidi_remote)),
            (Dir::Uni, true) => (Some(self.peer.uni), None),
            (Dir::Uni, false) => (None, Some(self.local.uni)),
        };
        StreamParts {
            send: send.map(|limit| SendPart {
                buf: SendBuffer::new(),
                credit: SendCredit::new(limit),
                push_blocked: false,
                blocked_delivered: NO_LIMIT,
                credit_armed: NO_LIMIT,
                losses: 0,
            }),
            recv: recv.map(|window| RecvPart {
                buf: RecvBuffer::new(),
                flow: StreamRecvFlow::new(window, self.autotune),
                stop_delivered: false,
                reset_at: None,
            }),
        }
    }
}

/// Takes a new peer limit for `stream`'s send half, from MAX_STREAM_DATA or a 0-RTT server's
/// transport parameters. A limit that rises makes a pending STREAM_DATA_BLOCKED stale, and one
/// that rises above the armed value marks `CreditRaised`. On a stream that is not armed, a raise
/// costs one comparison more.
fn raise_credit<P: Prioritizer>(stream: &mut StreamGuard<'_, StreamParts, P>, limit: u64) {
    let Some(send) = stream.data_mut().send.as_mut() else {
        return;
    };
    if !send.credit.on_max(limit) {
        return;
    }
    let raised = send.take_credit_raise();
    stream.on_control_sent(Owed::STREAM_DATA_BLOCKED);
    if raised {
        stream.mark(Edge::CreditRaised);
    }
}

/// Returns whether an `allowance` reaches its stream's low-water mark: [`LOW_WATER`], but never
/// more than the stream's `share` (an incremental peer's entitlement, or what the streams ahead
/// leave a sequential one) or the stream credit it has beyond its staged bytes (`credit`), so a
/// stream with demand reaches it once its share or credit is free. The per-stream cap does not
/// lower it: a stream near the cap waits until a quarter of the cap is free again.
fn reaches_low_water(allowance: u64, share: u64, credit: u64) -> bool {
    allowance > 0 && allowance >= LOW_WATER.min(share).min(credit)
}

/// Returns the index of direction `dir` in per-direction arrays.
pub(crate) fn dir_index(dir: Dir) -> usize {
    match dir {
        Dir::Bi => 0,
        Dir::Uni => 1,
    }
}

/// A run of one stream's bytes that one ACK frame acknowledged, as it reaches the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Delivery {
    pub(crate) id: StreamId,
    /// The first byte.
    pub(crate) offset: u64,
    /// The bytes.
    pub(crate) len: u64,
    /// Whether the run ends with the FIN.
    pub(crate) fin: bool,
    /// Whether its frames had the retransmission bit.
    pub(crate) retx: bool,
    /// Whether their packets were acknowledged after they were declared lost.
    pub(crate) after_loss: bool,
    /// The packet number of the packet whose frame started the run.
    pub(crate) pn: u64,
}

/// Applies `run`, of `len` bytes, to `buf` as [`SendBuffer::on_ack_run`] does, and stages the
/// stream tap's records of it in `stage` under its bits: under [`mask::STREAM_PROGRESS`], the
/// bytes it credits to [`SendBuffer::retx_acked`] and the stream's StreamProgress values after it;
/// under [`mask::VERBOSE`], a StreamAck record per interval it newly delivered, the last with
/// [`stream::FIN`] when the run newly acknowledges the FIN and that record ends at it.
#[inline(never)]
fn staged_ack(buf: &mut SendBuffer, run: &Delivery, len: usize, stage: &mut StreamStage) {
    let credit = run.retx && !run.after_loss && stage.mask & mask::STREAM_PROGRESS != 0;
    if stage.mask & mask::VERBOSE == 0 {
        buf.on_ack_run(run.offset, len, run.fin, credit, None);
    } else {
        let first = stage.acks.len();
        let flags = if run.retx { stream::RETX } else { 0 }
            | if run.after_loss {
                stream::AFTER_LOSS
            } else {
                0
            };
        let record = StreamAck {
            id: run.id.into_inner(),
            pn: run.pn,
            flags,
            ..StreamAck::default()
        };
        let fin_newly = run.fin && !buf.fin_acked();
        let mut newly = |interval: Range<u64>| stage.newly_delivered(record, interval);
        buf.on_ack_run(run.offset, len, run.fin, credit, Some(&mut newly));
        if fin_newly
            && let Some(last) = stage.acks.get_mut(first..).and_then(<[_]>::last_mut)
            && last.offset + u64::from(last.len) == run.offset + run.len
        {
            last.flags |= stream::FIN;
        }
    }
    if stage.mask & mask::STREAM_PROGRESS != 0 {
        let fin = if buf.fin_acked() {
            progress::FIN_ACKED
        } else {
            0
        };
        let newly = if run.len == 0 || run.after_loss {
            0
        } else {
            progress::NEWLY_ACKED
        };
        let record = StreamProgress {
            id: run.id.into_inner(),
            acked_end: buf.acked_end(),
            sent_end: buf.sent_end(),
            retx_acked: buf.retx_acked(),
            t_recv: 0,
            flags: fin | newly,
            reserved: [0; 3],
        };
        let mark = stage.progress(buf.mark(), record);
        buf.set_mark(mark);
    }
}

/// A connection's streams and flow control, and the datagrams it sends in the streams' wire order,
/// which the prioritizer `P` sets.
pub(crate) struct StreamState<P: Prioritizer = MvfstOrder> {
    pub(crate) streams: Streams<StreamParts, P>,
    /// The DATAGRAM frames (RFC 9221) waiting to be sent.
    pub(crate) datagrams: SendQueue,
    config: PartsConfig,
    /// Connection send credit from the peer's MAX_DATA.
    pub(crate) conn_send: SendCredit,
    /// The connection receive window our MAX_DATA advertises.
    pub(crate) conn_recv: RecvWindow,
    /// DATA_BLOCKED at the peer's connection limit.
    pub(crate) data_blocked: IncrementalValue,
    /// MAX_STREAMS for peer streams, by direction.
    pub(crate) max_streams: [IncrementalValue; 2],
    /// STREAMS_BLOCKED at the peer's stream limit, by direction.
    pub(crate) streams_blocked: [IncrementalValue; 2],
    /// Whether an open failed at the peer's stream limit, by direction: `StreamsAvailable`
    /// follows a rise.
    open_refused: [bool; 2],
    /// Whether every rise of the peer's stream limit makes `StreamsAvailable` due
    /// ([`TransportConfig::streams_available_on_every_rise`]).
    every_rise: bool,
    /// Whether a STREAM frame that spends a stream's last credit before its FIN makes
    /// STREAM_DATA_BLOCKED due without a refusal
    /// ([`TransportConfig::preemptive_stream_data_blocked`]).
    pub(crate) preemptive_blocked: bool,
    /// Bytes staged on every stream and not yet sent.
    pub(crate) staged: u64,
    /// STREAM bytes written again outside probe packets, as
    /// [`ConnStats::retransmitted_bytes`](crate::ConnStats::retransmitted_bytes) counts them.
    pub(crate) retransmitted_bytes: u64,
    /// The number of streams whose push sender was refused bytes and waits for `Writable`.
    push_blocked: u32,
    /// Whether a `Writable` edge was delivered since the last wake: its stream's demand may have
    /// ended, which raises the shares of the streams after it.
    rewake: bool,
    /// Whether a reap made MAX_STREAMS due since the last
    /// [`take_frames_due`](Self::take_frames_due).
    frames_due: bool,
    /// The endpoint's pages for received STREAM and CRYPTO data.
    pool: PagePool,
    /// The out-of-order ranges the streams' receive buffers hold.
    ranges: usize,
    /// What `readable` shows for a stream without received bytes.
    empty: BufQueue,
    /// The streams the last [`rank`](Self::rank) kept, in wire order; after
    /// [`collect_pull_ready_limited`](Self::collect_pull_ready_limited), the pull-ready ones with
    /// an allowance.
    ranked: Vec<Ranked>,
    /// The final sizes of the latest reaped streams that had a receive half, oldest first.
    reaped_sizes: VecDeque<(StreamId, u64)>,
    /// Growths of the acknowledged prefixes of send halves not yet polled; only a client with
    /// `stream_ack_progress` on has them.
    acked: Option<AckedProgress>,
    /// Whether the RESET_STREAM that answers a peer's STOP_SENDING waits for the application's
    /// reset ([`TransportConfig::hold_stop_sending_reset`]).
    hold_stop_sending_reset: bool,
    /// Whether a peer's RESET_STREAM after every byte arrived gives a reset edge
    /// ([`TransportConfig::reset_after_end`]).
    reset_after_end: bool,
    /// The streams that [`flush_received`](Self::flush_received) has taken off the flush list.
    #[cfg(test)]
    flushed: u64,
}

/// Growths of acknowledged prefixes in the order they happened, one entry per stream with the
/// latest value.
#[derive(Debug, Default)]
struct AckedProgress {
    order: VecDeque<StreamId>,
    latest: HashMap<StreamId, u64>,
}

impl AckedProgress {
    fn record(&mut self, id: StreamId, acked: u64) {
        if self.latest.insert(id, acked).is_none() {
            self.order.push_back(id);
        }
    }

    fn pop(&mut self) -> Option<(StreamId, u64)> {
        let id = self.order.pop_front()?;
        self.latest.remove(&id).map(|acked| (id, acked))
    }
}

impl<P: Prioritizer> std::fmt::Debug for StreamState<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamState")
            .field("conn_send", &self.conn_send)
            .field("conn_recv", &self.conn_recv)
            .field("staged", &self.staged)
            .finish_non_exhaustive()
    }
}

/// Feeds formatted text to a hasher, so the empty-attempt digest hashes `Debug` output without
/// building a `String`.
#[cfg(debug_assertions)]
pub(crate) struct HashWriter<'a, H>(pub(crate) &'a mut H);

#[cfg(debug_assertions)]
impl<H: std::hash::Hasher> std::fmt::Write for HashWriter<'_, H> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.write(s.as_bytes());
        Ok(())
    }
}

impl<P: Prioritizer> StreamState<P> {
    /// Creates the streams of a new connection at the endpoint whose role is `side`, with the
    /// endpoint's receive pages.
    pub(crate) fn new(side: Side, config: &TransportConfig, pool: PagePool) -> Self {
        Self {
            streams: Streams::new(
                side,
                config.max_streams_bidi(),
                config.max_streams_uni(),
                QUANTUM,
            ),
            datagrams: SendQueue::new(config.datagram_send_queue()),
            config: PartsConfig {
                side,
                local: Windows {
                    bidi_local: config.max_stream_data_bidi_local(),
                    bidi_remote: config.max_stream_data_bidi_remote(),
                    uni: config.max_stream_data_uni(),
                },
                autotune: config.max_stream_data_autotune(),
                peer: Windows::default(),
                peer_urgency: config.peer_stream_priority().0,
                peer_incremental: config.peer_stream_priority().1,
            },
            conn_send: SendCredit::new(0),
            conn_recv: RecvWindow::new(config.max_data(), config.max_data_autotune()),
            data_blocked: IncrementalValue::idle(),
            max_streams: [
                IncrementalValue::delivered(config.max_streams_bidi()),
                IncrementalValue::delivered(config.max_streams_uni()),
            ],
            streams_blocked: [IncrementalValue::idle(); 2],
            open_refused: [false; 2],
            every_rise: config.streams_available_on_every_rise(),
            preemptive_blocked: config.preemptive_stream_data_blocked(),
            staged: 0,
            retransmitted_bytes: 0,
            push_blocked: 0,
            rewake: false,
            frames_due: false,
            pool,
            ranges: 0,
            empty: BufQueue::new(0),
            ranked: Vec::new(),
            reaped_sizes: VecDeque::new(),
            acked: (side == Side::Client && config.stream_ack_progress())
                .then(AckedProgress::default),
            hold_stop_sending_reset: config.hold_stop_sending_reset(),
            reset_after_end: config.reset_after_end(),
            #[cfg(test)]
            flushed: 0,
        }
    }

    /// Returns the endpoint's receive pages.
    pub(crate) fn pool(&self) -> &PagePool {
        &self.pool
    }

    /// Takes the next growth of a send half's acknowledged prefix (see
    /// [`Connection::poll_stream_acked`](crate::Connection::poll_stream_acked)).
    pub(crate) fn poll_acked(&mut self) -> Option<(StreamId, u64)> {
        self.acked.as_mut()?.pop()
    }

    /// Returns how many streams have a growth queued for [`poll_acked`](Self::poll_acked).
    #[cfg(test)]
    pub(crate) fn acked_len(&self) -> usize {
        self.acked.as_ref().map_or(0, |acked| acked.order.len())
    }

    /// Hashes what a later transmit attempt reads of the streams, for the empty-attempt digest:
    /// the connection's flow control and lists, and each stream's state, data parts and scheduler
    /// record.
    #[cfg(debug_assertions)]
    pub(crate) fn digest(&self, h: &mut impl std::hash::Hasher) {
        use std::fmt::Write;

        let lists = List::ALL.map(|l| self.streams.len(l));
        let mut out = HashWriter(h);
        let _ = write!(
            out,
            "{:?} {:?} {} {} {:?} {:?} {:?} {:?} {}",
            self.conn_send,
            self.conn_recv,
            self.staged,
            self.push_blocked,
            self.data_blocked,
            self.max_streams,
            self.streams_blocked,
            lists,
            self.streams.prioritizer().len(),
        );
        for stream in self.streams.iter() {
            let parts = stream.data();
            let send = parts.send.as_ref().map(|send| {
                (
                    send.buf.digest(),
                    send.credit,
                    send.push_blocked,
                    send.blocked_delivered,
                )
            });
            let recv = parts
                .recv
                .as_ref()
                .map(|recv| (recv.buf.digest(), &recv.flow, recv.stop_delivered));
            let _ = write!(
                out,
                "; {} {:?} {:?} {:?} {:?}",
                stream.id(),
                stream.digest(),
                send,
                recv,
                self.streams.prioritizer().digest(stream.slot()),
            );
        }
    }

    /// Takes the peer's transport parameters: our stream limits and send credit. Returns, by
    /// direction, whether `StreamsAvailable` is due, as for MAX_STREAMS. Fails with
    /// TRANSPORT_PARAMETER_ERROR when a stream limit is above 2^60, as RFC 9000 requires.
    pub(crate) fn on_peer_params(
        &mut self,
        peer: &TransportParameters,
    ) -> Result<[bool; 2], TransportErrorCode> {
        self.conn_send = SendCredit::new(peer.initial_max_data.into_inner());
        self.config.peer = Windows {
            bidi_local: peer.initial_max_stream_data_bidi_local.into_inner(),
            bidi_remote: peer.initial_max_stream_data_bidi_remote.into_inner(),
            uni: peer.initial_max_stream_data_uni.into_inner(),
        };
        let mut available = [false; 2];
        for (dir, max) in [
            (Dir::Bi, peer.initial_max_streams_bidi),
            (Dir::Uni, peer.initial_max_streams_uni),
        ] {
            available[dir_index(dir)] = self
                .raise_stream_limit(dir, max.into_inner())
                .map_err(|_| TransportErrorCode::TRANSPORT_PARAMETER_ERROR)?;
        }
        Ok(available)
    }

    /// Takes the transport parameters of a server that accepted 0-RTT sent under the
    /// remembered ones, which they may only raise: the connection credit, the windows of
    /// streams already open and to come, and the stream limits rise without forgetting what
    /// 0-RTT used. Returns, by direction, whether `StreamsAvailable` is due.
    pub(crate) fn raise_peer_params(
        &mut self,
        peer: &TransportParameters,
    ) -> Result<[bool; 2], TransportErrorCode> {
        self.on_max_data(peer.initial_max_data.into_inner());
        self.config.peer = Windows {
            bidi_local: peer.initial_max_stream_data_bidi_local.into_inner(),
            bidi_remote: peer.initial_max_stream_data_bidi_remote.into_inner(),
            uni: peer.initial_max_stream_data_uni.into_inner(),
        };
        // 0-RTT opened local streams below the remembered limits only.
        let side = self.config.side;
        let opened = [Dir::Bi, Dir::Uni].into_iter().flat_map(|dir| {
            let (_, next) = self.streams.local_limit(dir);
            (0..next).filter_map(move |index| StreamId::new(side, dir, index))
        });
        for id in opened.collect::<Vec<_>>() {
            let window = match id.dir() {
                Dir::Bi => self.config.peer.bidi_remote,
                Dir::Uni => self.config.peer.uni,
            };
            let Some(mut stream) = self.streams.stream(id) else {
                continue;
            };
            raise_credit(&mut stream, window);
        }
        let mut available = [false; 2];
        for (dir, max) in [
            (Dir::Bi, peer.initial_max_streams_bidi),
            (Dir::Uni, peer.initial_max_streams_uni),
        ] {
            available[dir_index(dir)] = self
                .raise_stream_limit(dir, max.into_inner())
                .map_err(|_| TransportErrorCode::TRANSPORT_PARAMETER_ERROR)?;
        }
        Ok(available)
    }

    /// Returns whether stream `id` is open here, materializing a peer stream opened implicitly
    /// and not yet named by a frame.
    pub(crate) fn is_open(&mut self, id: StreamId) -> bool {
        let config = self.config;
        self.streams.get(id).is_some()
            || self.streams.materialize(id, |id| {
                (config.peer_order(), config.parts(id.initiator(), id.dir()))
            })
    }

    /// Returns the allowance of stream `id` when the connection stages at most `budget` bytes:
    /// its room, up to its part of what the budget has left as [`rank`](Self::rank) splits it,
    /// counting the stream among its bucket's peers, as a stream offering bytes has demand.
    pub(crate) fn allowance(&self, id: StreamId, budget: u64) -> u64 {
        #[cfg(test)]
        super::guard::census::count(|c| c.allowances += 1);
        self.uncounted_allowance(id, budget)
    }

    /// Returns the allowance of stream `id` as [`allowance`](Self::allowance) does, without
    /// counting it in the census.
    fn uncounted_allowance(&self, id: StreamId, budget: u64) -> u64 {
        let Some(stream) = self.streams.get(id) else {
            return 0;
        };
        if !stream.send_state().is_some_and(|s| s.takes_new_data()) {
            return 0;
        }
        let asker = stream.peer();
        if asker.figures.room == 0 {
            return 0;
        }
        self.streams
            .allowance(asker, budget.saturating_sub(self.staged))
    }

    /// Checks that stream `id`'s send half takes bytes, and fails with the reason if not.
    fn check_send(&self, id: StreamId) -> Result<(), SendError> {
        let Some(stream) = self.streams.get(id) else {
            return Err(SendError::Ended);
        };
        let Some(send) = stream.data().send.as_ref() else {
            return Err(SendError::NoSendHalf);
        };
        if let Some(code) = stream.peer_stop() {
            return Err(SendError::Stopped { code });
        }
        if !stream.send_state().is_some_and(|s| s.takes_new_data())
            || send.buf.final_size().is_some()
        {
            return Err(SendError::Ended);
        }
        Ok(())
    }

    /// Stages the longest prefix of `data` that stream `id`'s allowance takes (see
    /// [`allowance`](Self::allowance)) and returns its length.
    pub(crate) fn send(
        &mut self,
        id: StreamId,
        data: &mut Bytes,
        budget: u64,
    ) -> Result<usize, SendError> {
        self.check_send(id)?;
        let allowance = usize::try_from(self.allowance(id, budget)).unwrap_or(usize::MAX);
        let take = allowance.min(data.len());
        let chunk = data.split_to(take);
        self.stage(id, !data.is_empty(), |buf| buf.push(chunk))?;
        Ok(take)
    }

    /// Stages a per-stream `header` and a `shared` payload on stream `id`, both or neither.
    pub(crate) fn send_parts(
        &mut self,
        id: StreamId,
        header: Bytes,
        shared: Bytes,
        budget: u64,
    ) -> Result<(), SendError> {
        self.check_send(id)?;
        let len = header.len() as u64 + shared.len() as u64;
        if len > self.allowance(id, budget) {
            self.stage(id, true, |_| Ok(()))?;
            return Err(SendError::OverAllowance);
        }
        self.stage(id, false, |buf| buf.push_parts(header, shared))
    }

    /// Stages on stream `id`, whose send half takes bytes, what `push` hands its send buffer
    /// within the allowance; `refused` records that some of the sender's bytes were refused, so
    /// it waits for `Writable`.
    fn stage(
        &mut self,
        id: StreamId,
        refused: bool,
        push: impl FnOnce(&mut SendBuffer) -> Result<(), PushError>,
    ) -> Result<(), SendError> {
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(SendError::Ended);
        };
        let Some(send) = stream.data_mut().send.as_mut() else {
            return Err(SendError::NoSendHalf);
        };
        let before = send.buf.staged_end();
        push(&mut send.buf).expect("should take bytes within the allowance of an open send half");
        let staged = send.buf.staged_end() - before;
        let blocked = refused && !std::mem::replace(&mut send.push_blocked, true);
        // Refused with every byte of stream credit sent, as at a zero initial limit: a later STREAM
        // frame does not spend the credit and note the block, so STREAM_DATA_BLOCKED is due now, as
        // RFC 9000 recommends.
        let credit_blocked = refused && send.credit.note_blocked().is_some();
        if credit_blocked {
            stream.owe(Owed::STREAM_DATA_BLOCKED);
        }
        drop(stream);
        if credit_blocked {
            bump(&mut self.streams.counters.stream_flow_blocked);
        }
        if blocked {
            self.push_blocked += 1;
        }
        self.staged += staged;
        self.note_conn_blocked();
        Ok(())
    }

    /// Makes DATA_BLOCKED due, once per limit, when staged bytes wait for connection credit alone
    /// (the allowance keeps staged bytes within stream credit).
    pub(crate) fn note_conn_blocked(&mut self) {
        if self.staged > 0
            && let Some(limit) = self.conn_send.note_blocked()
        {
            self.data_blocked.raise(limit);
            bump(&mut self.streams.counters.conn_flow_blocked);
        }
    }

    /// Marks `Writable` on every stream whose push sender was refused bytes and whose allowance
    /// is back at its low-water mark (see [`rank`](Self::rank)) when the connection stages at
    /// most `budget` bytes, whether or not it is pull-ready: a refused sender has demand, so it
    /// is ranked. The ranking stops once it has found every refused sender it wakes.
    pub(crate) fn wake_writable(&mut self, budget: u64) {
        self.rewake = false;
        if self.push_blocked == 0 || self.staged >= budget {
            return;
        }
        // Read without a guard: the reindex on a guard's drop changes nothing for a stream that
        // was not refused.
        self.rank(budget, self.push_blocked as usize, |streams, ranked| {
            ranked.allowance > 0
                && streams
                    .get_slot(ranked.slot)
                    .and_then(|stream| stream.data().send.as_ref())
                    .is_some_and(|send| send.push_blocked)
        });
        for index in 0..self.ranked.len() {
            let Some(mut stream) = self.streams.by_slot(self.ranked[index].slot) else {
                continue;
            };
            if let Some(send) = stream.data_mut().send.as_mut() {
                send.push_blocked = false;
            }
            stream.mark(Edge::Writable);
            self.push_blocked -= 1;
        }
        self.ranked.clear();
    }

    /// Returns what the streams hold back from the wire, read from counters without visiting a
    /// stream.
    pub(crate) fn backlog(&self) -> SendBacklog {
        SendBacklog {
            staged: self.staged,
            push_blocked: self.push_blocked > 0,
            pull_ready: self.has_pull_ready(),
            lost: self.streams.lost() > 0,
        }
    }

    /// Returns whether any stream's producer should be polled for data.
    pub(crate) fn has_pull_ready(&self) -> bool {
        self.streams.first(List::PullReady).is_some()
    }

    /// Returns whether the streams have work for the application: a readiness edge, a pull-ready
    /// stream, a refused push sender, or a `Writable` edge delivered since the last wake. It reads
    /// only counters and list heads.
    pub(crate) fn wants_app(&self) -> bool {
        self.streams.first(List::Readiness).is_some()
            || self.has_pull_ready()
            || self.push_blocked > 0
            || self.rewake
    }

    /// Collects every pull-ready stream with an allowance (see
    /// [`collect_pull_ready_limited`](Self::collect_pull_ready_limited)).
    #[cfg(test)]
    pub(crate) fn collect_pull_ready(&mut self, budget: u64) {
        self.collect_pull_ready_limited(budget, usize::MAX);
    }

    /// Collects the first `want` pull-ready streams in the prioritizer's order, which is the wire
    /// order for the streams it schedules, with their allowances when the connection stages at
    /// most `budget` bytes, for [`pulled`](Self::pulled). Its ranking stops once it has them.
    pub(crate) fn collect_pull_ready_limited(&mut self, budget: u64, want: usize) {
        // Every allowance is at most what the budget has left, so all are zero once the staged
        // bytes reach the budget.
        if want == 0 || self.staged >= budget || !self.has_pull_ready() {
            self.ranked.clear();
            return;
        }
        self.rank(budget, want, |_, ranked| {
            ranked.pull && ranked.allowance > 0
        });
    }

    /// Returns whether a pull-ready stream has an allowance when the connection stages at most
    /// `budget` bytes. Its ranking stops at the first.
    pub(crate) fn has_pull_producer(&mut self, budget: u64) -> bool {
        self.collect_pull_ready_limited(budget, 1);
        let found = !self.ranked.is_empty();
        self.ranked.clear();
        found
    }

    /// Ranks the streams with demand in wire order with their allowances when the connection
    /// stages at most `budget` bytes, as the prioritizer splits what the budget has left, and
    /// keeps those that `keep` accepts, stopping the split once it has kept `want` of them. An
    /// allowance below the stream's low-water mark, 16 KiB capped by its share and by its stream
    /// credit, is zero. The streams the split leaves out are not ranked, so their allowances are
    /// zero.
    fn rank(
        &mut self,
        budget: u64,
        want: usize,
        mut keep: impl FnMut(&View<'_, StreamParts>, &Ranked) -> bool,
    ) {
        #[cfg(test)]
        super::guard::census::count(|c| c.ranks += 1);
        let mut ranked = std::mem::take(&mut self.ranked);
        ranked.clear();
        let left = budget.saturating_sub(self.staged);
        self.streams
            .split_with(left, |streams, slot, stream, allowance, share| {
                let reached = reaches_low_water(allowance, share, stream.figures.credit);
                let candidate = Ranked {
                    id: stream.id,
                    slot,
                    pull: stream.pull,
                    allowance: if reached { allowance } else { 0 },
                };
                if !keep(streams, &candidate) {
                    return ControlFlow::Continue(());
                }
                if ranked.len() < want {
                    ranked.push(candidate);
                }
                if ranked.len() >= want {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            });
        self.ranked = ranked;
    }

    /// Returns the `index`th collected pull-ready stream and its allowance, if any.
    pub(crate) fn pulled(&self, index: usize) -> Option<(StreamId, u64)> {
        self.ranked.get(index).map(|r| (r.id, r.allowance))
    }

    /// Ends stream `id`'s send half after its staged bytes.
    pub(crate) fn finish(&mut self, id: StreamId) -> Result<(), SendError> {
        self.check_send(id)?;
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(SendError::Ended);
        };
        let Some(send) = stream.data_mut().send.as_mut() else {
            return Err(SendError::NoSendHalf);
        };
        send.buf.finish().map_err(|_| SendError::Ended)?;
        let was_blocked = std::mem::take(&mut send.push_blocked);
        stream.on_fin_staged();
        drop(stream);
        self.push_blocked -= u32::from(was_blocked);
        Ok(())
    }

    /// Abandons stream `id`'s send half with RESET_STREAM carrying `code` and the bytes sent so
    /// far as the final size; staged and lost bytes are dropped. A send half the peer's
    /// STOP_SENDING reset while its RESET_STREAM is held sends that frame now, with `code`.
    /// Returns the code the frame carries, which after RESET_STREAM_AT is that frame's.
    pub(crate) fn reset(&mut self, id: StreamId, code: AppCode) -> Result<AppCode, SendError> {
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(SendError::Ended);
        };
        if stream.release_reset(code) {
            return Ok(code);
        }
        let state = stream.view().send_state();
        let resettable = state.is_some_and(|s| s.may_send_stream());
        let sent = match state {
            Some(SendState::ReliableReset { code: first, .. }) => first,
            _ => code,
        };
        let Some(send) = stream.data_mut().send.as_mut() else {
            return Err(SendError::NoSendHalf);
        };
        if !resettable {
            return Err(SendError::Ended);
        }
        let unsent = send.buf.staged();
        let final_size = send.buf.reset();
        let was_blocked = std::mem::take(&mut send.push_blocked);
        send.credit_armed = NO_LIMIT;
        let reset = stream.reset(code, final_size);
        debug_assert!(reset.is_ok(), "a send half that may send may reset");
        drop(stream);
        self.drop_staged(unsent);
        self.push_blocked -= u32::from(was_blocked);
        Ok(sent)
    }

    /// Resets stream `id`'s send half with RESET_STREAM_AT carrying `code`: the bytes below
    /// `reliable`, which must be staged, still go, and are retransmitted, until acknowledged, while
    /// the staged and lost bytes past them are dropped. `supported` is whether the peer advertised
    /// reset_stream_at. With a reliable size of zero it is a [`reset`](Self::reset), which every
    /// peer takes. Like `reset`, it releases a RESET_STREAM that a STOP_SENDING holds, with
    /// `code`, and returns the code the frame carries. The armed credit value is dropped.
    pub(crate) fn reset_at(
        &mut self,
        id: StreamId,
        code: AppCode,
        reliable: u64,
        supported: bool,
    ) -> Result<AppCode, SendError> {
        if reliable == 0 {
            return self.reset(id, code);
        }
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(SendError::Ended);
        };
        // The peer's STOP_SENDING already dropped every byte, so its held RESET_STREAM goes.
        if stream.release_reset(code) {
            return Ok(code);
        }
        let resettable = matches!(
            stream.view().send_state(),
            Some(SendState::Ready | SendState::Send | SendState::DataSent)
        );
        let Some(send) = stream.data_mut().send.as_mut() else {
            return Err(SendError::NoSendHalf);
        };
        if !resettable {
            return Err(SendError::Ended);
        }
        if !supported {
            return Err(SendError::Unsupported);
        }
        if reliable > send.buf.staged_end() {
            return Err(SendError::BeyondStaged);
        }
        let staged = send.buf.staged();
        // A progress edge not yet taken for an offset past the reliable size is cancelled.
        let keep_progress = send.buf.reached() <= reliable;
        let final_size = send.buf.reset_at(reliable);
        let unsent = staged - send.buf.staged();
        let was_blocked = std::mem::take(&mut send.push_blocked);
        send.credit_armed = NO_LIMIT;
        let reset = stream.reset_at(code, final_size, keep_progress);
        debug_assert!(
            reset.is_ok(),
            "a send half that may send new data may reset"
        );
        drop(stream);
        self.drop_staged(unsent);
        self.push_blocked -= u32::from(was_blocked);
        Ok(code)
    }

    /// Records that `unsent` staged bytes were dropped without being sent, by a reset or the
    /// peer's STOP_SENDING.
    fn drop_staged(&mut self, unsent: u64) {
        self.staged -= unsent;
        self.drop_stale_data_blocked();
    }

    /// Drops a pending DATA_BLOCKED once zero bytes are staged, since it is no longer current;
    /// bytes that later wait at the same limit make it due again. A copy in flight is checked
    /// again once lost, so it still covers bytes staged before then.
    fn drop_stale_data_blocked(&mut self) {
        if self.staged == 0 && self.data_blocked.pending().is_some() {
            self.data_blocked.cancel();
            self.conn_send.forget_blocked();
        }
    }

    /// Requests that the peer stop sending on stream `id` with `code`, and drops its ingress: the
    /// unread bytes return to the connection window. The receive half ends once every byte up to
    /// the final size or the peer's RESET_STREAM arrives, and until then STOP_SENDING is owed, as
    /// RFC 9000 describes. A pending RESET_STREAM_AT ends it at once, with its reset.
    pub(crate) fn stop_sending(
        &mut self,
        id: StreamId,
        code: AppCode,
        now: Instant,
        srtt: Duration,
    ) -> Result<(), StreamError> {
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(StreamError::Closed);
        };
        let view = stream.view();
        let (state, stopped) = (view.recv_state(), view.stop_code().is_some());
        let Some(state) = state else {
            return Err(StreamError::NoReceiveHalf);
        };
        if stopped || !state.may_send_stop_sending() {
            return Err(StreamError::ReceiveEnded);
        }
        let asked = stream.stop_sending(code);
        debug_assert!(
            asked.is_ok(),
            "a receive half in Recv or Size Known may stop"
        );
        stream.on_control_sent(Owed::MAX_STREAM_DATA);
        if let Some(recv) = stream.data_mut().recv.as_mut() {
            recv.buf.stop(&self.pool);
            recv.flow.stop(&mut self.conn_recv, now, srtt);
        }
        // The bytes below a pending RESET_STREAM_AT's reliable size are not read either.
        end_reset_at(
            &mut stream,
            &self.pool,
            &mut self.conn_recv,
            &mut self.ranges,
            now,
            srtt,
        );
        Ok(())
    }

    /// Tracks `offset` on stream `id`, for a `Progress` edge once every byte below it is
    /// acknowledged. After RESET_STREAM_AT only an offset up to its reliable size can be reached.
    pub(crate) fn track(&mut self, id: StreamId, offset: u64) -> Result<(), SendError> {
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(SendError::Ended);
        };
        let reached = tracked_buf(&mut stream, offset)?.track(offset);
        stream.on_track();
        if reached {
            stream.mark(Edge::Progress);
        }
        Ok(())
    }

    /// Arms stream `id` for a `CreditRaised` edge once its send credit limit is above `limit`,
    /// at once if it is already. Refused once the send half was reset, RESET_STREAM_AT included.
    pub(crate) fn notify_credit_above(
        &mut self,
        id: StreamId,
        limit: u64,
    ) -> Result<(), SendError> {
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(SendError::Ended);
        };
        let view = stream.view();
        let reset = matches!(
            view.send_state(),
            Some(
                SendState::ResetSent { .. }
                    | SendState::ResetRecvd { .. }
                    | SendState::ReliableReset { .. }
            )
        );
        let peer_stop = view.peer_stop();
        let Some(send) = stream.data_mut().send.as_mut() else {
            return Err(SendError::NoSendHalf);
        };
        if let Some(code) = peer_stop {
            return Err(SendError::Stopped { code });
        }
        if reset {
            return Err(SendError::Ended);
        }
        send.credit_armed = limit;
        let raised = send.take_credit_raise();
        stream.on_credit_armed();
        if raised {
            stream.mark(Edge::CreditRaised);
        }
        Ok(())
    }

    /// Returns the peer's absolute limit on stream `id`'s send half, or zero without one.
    pub(crate) fn credit_limit(&self, id: StreamId) -> u64 {
        self.streams
            .get(id)
            .and_then(|stream| stream.data().send.as_ref())
            .map_or(0, |send| send.credit.limit())
    }

    /// Tracks `offset` on stream `id`, for a `Sent` edge once every byte below it is sent. After
    /// RESET_STREAM_AT only an offset up to its reliable size can be reached.
    pub(crate) fn track_sent(&mut self, id: StreamId, offset: u64) -> Result<(), SendError> {
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(SendError::Ended);
        };
        let reached = tracked_buf(&mut stream, offset)?.track_sent(offset);
        stream.on_track_sent();
        if reached {
            stream.mark(Edge::Sent);
        }
        Ok(())
    }

    /// Returns stream `id`'s send buffer, if the stream has a send half here.
    pub(crate) fn send_buf(&self, id: StreamId) -> Option<&SendBuffer> {
        self.streams
            .get(id)
            .and_then(|stream| stream.data().send.as_ref())
            .map(|send| &send.buf)
    }

    /// Returns what stream `id`'s send half counted, if the stream has one here.
    pub(crate) fn send_counts(&self, id: StreamId) -> Option<StreamSendCounts> {
        self.streams
            .get(id)
            .and_then(|stream| stream.data().send.as_ref())
            .map(|send| StreamSendCounts {
                new_data_packets: u32::try_from(send.buf.new_frames()).unwrap_or(u32::MAX),
                losses: send.losses,
            })
    }

    /// Publishes the bytes that STREAM frames left in their streams' receive buffers, one readable
    /// segment per page, at the end of a receive batch.
    pub(crate) fn flush_received(&mut self) {
        #[cfg(test)]
        let flushed = &mut self.flushed;
        self.streams.flush(|data| {
            #[cfg(test)]
            {
                *flushed += 1;
            }
            if let Some(recv) = data.recv.as_mut() {
                recv.buf.flush();
            }
        });
    }

    /// Returns how many streams the flushes that end receive batches have visited, for tests that
    /// count them.
    #[cfg(test)]
    pub(crate) fn flushed_streams(&self) -> u64 {
        self.flushed
    }

    /// Returns the in-order bytes of stream `id` not yet consumed.
    pub(crate) fn readable(&self, id: StreamId) -> &BufQueue {
        self.streams
            .get(id)
            .and_then(|stream| stream.data().recv.as_ref())
            .map_or(&self.empty, |recv| recv.buf.readable())
    }

    /// Returns whether the peer's FIN and every byte before it arrived on stream `id`, so that its
    /// receive half is in Data Recvd or Data Read, and this endpoint did not request STOP_SENDING.
    pub(crate) fn peer_finished(&self, id: StreamId) -> bool {
        self.streams.get(id).is_some_and(|stream| {
            stream.stop_code().is_none()
                && matches!(
                    stream.recv_state(),
                    Some(RecvState::DataRecvd | RecvState::DataRead)
                )
        })
    }

    /// Consumes `n` readable bytes of stream `id`, returning their credit to both receive
    /// windows, and returns whether an update is due.
    pub(crate) fn consume(
        &mut self,
        id: StreamId,
        n: usize,
        now: Instant,
        srtt: Duration,
    ) -> Result<CreditDue, StreamError> {
        let Some(mut stream) = self.streams.stream(id) else {
            return Err(StreamError::Closed);
        };
        let Some(recv) = stream.data_mut().recv.as_mut() else {
            return Err(StreamError::NoReceiveHalf);
        };
        recv.buf
            .consume(n, &self.pool)
            .map_err(|_| StreamError::BeyondReadable)?;
        let mut due = recv
            .flow
            .on_consumed(&mut self.conn_recv, n as u64, now, srtt);
        let (wants_update, finished) = (recv.flow.wants_update(), recv.buf.is_finished());
        if recv.buf.reliable_consumed()
            && let Some(released) = end_reset_at(
                &mut stream,
                &self.pool,
                &mut self.conn_recv,
                &mut self.ranges,
                now,
                srtt,
            )
        {
            if released == CreditDue::Due {
                due = CreditDue::Due;
            }
            return Ok(due);
        }
        if wants_update {
            stream.owe(Owed::MAX_STREAM_DATA);
        }
        if finished {
            let _ = stream.on_all_data_read();
        }
        Ok(due)
    }

    /// Returns whether a `Writable` edge was delivered since the last wake (see
    /// [`wake_writable`](Self::wake_writable)), and clears it.
    pub(crate) fn take_rewake(&mut self) -> bool {
        std::mem::take(&mut self.rewake)
    }

    /// Returns whether a reap made MAX_STREAMS due since the last call, and clears it.
    pub(crate) fn take_frames_due(&mut self) -> bool {
        std::mem::take(&mut self.frames_due)
    }

    /// Takes the next readiness edge of any stream.
    pub(crate) fn next_edge(&mut self) -> Option<(StreamId, StreamReady)> {
        while let Some(slot) = self.streams.first(List::Readiness) {
            if let Some(edge) = self.streams.take_list_edge(slot) {
                return Some(edge);
            }
            let mut stream = self.streams.by_slot(slot)?;
            if let Some(edge) = stream.take_edge() {
                let id = stream.id();
                let (final_size, held) = stream
                    .view()
                    .data()
                    .recv
                    .as_ref()
                    .map_or((None, 0), |recv| (recv.buf.final_size(), recv.buf.ranges()));
                // Delivering the last edge of a closed stream reaps it.
                drop(stream);
                match edge {
                    StreamReady::Closed => {
                        self.ranges -= held;
                        self.on_reaped(id, final_size);
                    }
                    StreamReady::Writable => self.rewake = true,
                    _ => {}
                }
                return Some((id, edge));
            }
        }
        None
    }

    /// Records that stream `id`, whose receive half ended at `final_size` if it had one, was
    /// reaped: makes MAX_STREAMS due for each direction whose limit that raised, and keeps the
    /// final size.
    fn on_reaped(&mut self, id: StreamId, final_size: Option<u64>) {
        for dir in [Dir::Bi, Dir::Uni] {
            self.frames_due |=
                self.max_streams[dir_index(dir)].raise(self.streams.max_streams(dir));
        }
        if let Some(size) = final_size {
            if self.reaped_sizes.len() == REAPED_SIZES {
                self.reaped_sizes.pop_front();
            }
            self.reaped_sizes.push_back((id, size));
        }
    }

    /// Returns the final size of reaped stream `id`'s receive half while it is recorded.
    pub(crate) fn reaped_final_size(&self, id: StreamId) -> Option<u64> {
        self.reaped_sizes
            .iter()
            .rev()
            .find_map(|&(of, size)| (of == id).then_some(size))
    }

    /// Checks a frame for reaped stream `id` whose data ends at `end` against the stream's final
    /// size while it is recorded: the end may not pass it, and must equal it for a FIN or a
    /// RESET_STREAM (`exact`), as RFC 9000 recommends for a closed stream.
    fn check_reaped(&self, id: StreamId, end: u64, exact: bool) -> Result<(), ConnError> {
        match self.reaped_final_size(id) {
            Some(size) if end > size || (exact && end != size) => Err(ConnError::new(
                TransportErrorCode::FINAL_SIZE_ERROR,
                "a frame for a closed stream against its final size",
            )),
            _ => Ok(()),
        }
    }

    /// Takes the peer's MAX_STREAMS for `dir`; returns whether `StreamsAvailable` is due: the
    /// limit rose after an open failed at it, or at all with
    /// [`TransportConfig::streams_available_on_every_rise`].
    pub(crate) fn on_max_streams(&mut self, dir: Dir, max: u64) -> Result<bool, ConnError> {
        self.raise_stream_limit(dir, max)
            .map_err(|code| ConnError::new(code, "MAX_STREAMS above 2^60"))
    }

    /// Applies the peer's stream limit for `dir`. A rise unblocks the next open, so a pending
    /// STREAMS_BLOCKED is no longer current; returns whether `StreamsAvailable` is due: after an
    /// open failed at the limit, or on every rise if configured, as mvfst reports them.
    fn raise_stream_limit(&mut self, dir: Dir, max: u64) -> Result<bool, TransportErrorCode> {
        if !self.streams.on_peer_max_streams(dir, max)? {
            return Ok(false);
        }
        self.streams_blocked[dir_index(dir)].cancel();
        let refused = std::mem::take(&mut self.open_refused[dir_index(dir)]);
        Ok(refused || self.every_rise)
    }

    /// Takes a STREAM frame for stream `id`: `data` at `offset`, with the FIN if `fin`. Its
    /// in-order bytes count as received at once and are readable from the next
    /// [`flush_received`](Self::flush_received).
    pub(crate) fn on_stream_frame(
        &mut self,
        id: StreamId,
        offset: u64,
        data: &[u8],
        fin: bool,
        now: Instant,
        srtt: Duration,
    ) -> Result<(), ConnError> {
        let config = self.config;
        let Some(mut stream) = self
            .streams
            .peer_frame(id, Half::Recv, |id| {
                (config.peer_order(), config.parts(id.initiator(), id.dir()))
            })
            .map_err(|code| ConnError::new(code, "STREAM frame for a stream not open here"))?
        else {
            return self.check_reaped(id, offset.saturating_add(data.len() as u64), fin);
        };
        let Some(recv) = stream.data_mut().recv.as_mut() else {
            return Ok(());
        };
        let end = offset.saturating_add(data.len() as u64);
        recv.flow
            .on_data(&mut self.conn_recv, end, fin, now, srtt)
            .map_err(|e| ConnError::new(e.code(), "STREAM data past the flow control limit"))?;
        let held = recv.buf.ranges();
        let inserted = recv
            .buf
            .insert_deferred(offset, data, fin, &self.pool)
            .map_err(|e| ConnError::new(e.code(), "STREAM data the receive buffer refuses"))?;
        self.ranges = self.ranges - held + recv.buf.ranges();
        if self.ranges > MAX_CONN_RANGES {
            return Err(ConnError::new(
                RecvError::TooManyRanges.code(),
                "more out-of-order ranges than a connection holds",
            ));
        }
        // Every byte before the FIN was read already, if the stream had any.
        let read = recv.buf.is_finished();
        let unpublished = recv.buf.has_unpublished();
        if inserted.readable > 0 {
            stream.mark(Edge::Readable);
        }
        if unpublished {
            stream.queue_flush();
        }
        if fin {
            stream.on_fin();
        }
        if inserted.complete {
            let _ = stream.on_all_received();
            // A stopped receive half does not deliver bytes, so it counts as read once complete.
            if stream.view().stop_code().is_some() {
                let _ = stream.on_all_data_read();
            } else {
                stream.mark(Edge::Finished);
                if read {
                    let _ = stream.on_all_data_read();
                }
            }
        }
        Ok(())
    }

    /// Applies what the frames of a sealed packet change only once sealed: each stream's bytes are
    /// committed to the prioritizer, which may move the stream in the wire order.
    pub(crate) fn on_sealed(&mut self, frames: &[SentFrame]) {
        for frame in frames {
            if let SentFrame::Stream { id, len, .. } = *frame
                && let Some(slot) = self.streams.get(id).map(|stream| stream.slot())
            {
                self.streams.commit(slot, id, u64::from(len));
            }
        }
    }

    /// Takes a RESET_STREAM for stream `id` with the peer's `code` and `final_size`. Unless the
    /// receive half already ended, delivery stops and the unread bytes return to the connection
    /// window; either way the final size must agree with what arrived, and the code with an
    /// earlier reset. With [`TransportConfig::reset_after_end`] a reset after every byte arrived
    /// also stops delivery, and one after every byte was read still gives the reset edge, once.
    pub(crate) fn on_reset_stream(
        &mut self,
        id: StreamId,
        code: AppCode,
        final_size: u64,
        now: Instant,
        srtt: Duration,
    ) -> Result<(), ConnError> {
        let config = self.config;
        let Some(mut stream) = self
            .streams
            .peer_frame(id, Half::Recv, |id| {
                (config.peer_order(), config.parts(id.initiator(), id.dir()))
            })
            .map_err(|code| ConnError::new(code, "RESET_STREAM for a stream not open here"))?
        else {
            return self.check_reaped(id, final_size, true);
        };
        let view = stream.view();
        let (state, read_reset) = (view.recv_state(), view.read_reset());
        let receiving = matches!(state, Some(RecvState::Recv | RecvState::SizeKnown));
        let after_end = self.reset_after_end;
        let Some(recv) = stream.data_mut().recv.as_mut() else {
            return Ok(());
        };
        // A RESET_STREAM lowers a RESET_STREAM_AT's reliable size to zero. The reliable stream
        // reset draft forbids a later reset from changing the code of an earlier one.
        if recv
            .reset_code(state, read_reset)
            .is_some_and(|earlier| earlier != code)
        {
            return Err(ConnError::new(
                TransportErrorCode::STREAM_STATE_ERROR,
                "RESET_STREAM changes the error code",
            ));
        }
        recv.reset_at = None;
        let final_size_error = || {
            ConnError::new(
                TransportErrorCode::FINAL_SIZE_ERROR,
                "RESET_STREAM against the final size",
            )
        };
        if !receiving && recv.buf.final_size() != Some(final_size) {
            return Err(final_size_error());
        }
        if receiving || (after_end && state == Some(RecvState::DataRecvd)) {
            let held = recv.buf.ranges();
            recv.buf
                .on_reset(final_size, &self.pool)
                .map_err(|_| final_size_error())?;
            self.ranges -= held;
            recv.flow
                .on_reset(&mut self.conn_recv, final_size, now, srtt)
                .map_err(|e| {
                    ConnError::new(e.code(), "RESET_STREAM past the flow control limit")
                })?;
        }
        if receiving {
            stream.on_reset_received(code, final_size);
        } else if after_end {
            stream.on_reset_after_end(code, final_size);
        }
        Ok(())
    }

    /// Takes a RESET_STREAM_AT for stream `id` with the peer's `code`, `final_size` and
    /// `reliable` size. Unless the receive half already ended, the bytes below the smallest
    /// reliable size received are still delivered, and the reset follows once the application has
    /// consumed them; either way the final size must agree with what arrived, and the code with an
    /// earlier reset.
    pub(crate) fn on_reset_stream_at(
        &mut self,
        id: StreamId,
        code: AppCode,
        final_size: u64,
        reliable: u64,
        now: Instant,
        srtt: Duration,
    ) -> Result<(), ConnError> {
        let config = self.config;
        let Some(mut stream) = self
            .streams
            .peer_frame(id, Half::Recv, |id| {
                (config.peer_order(), config.parts(id.initiator(), id.dir()))
            })
            .map_err(|code| ConnError::new(code, "RESET_STREAM_AT for a stream not open here"))?
        else {
            return self.check_reaped(id, final_size, true);
        };
        let view = stream.view();
        let (state, read_reset) = (view.recv_state(), view.read_reset());
        let receiving = matches!(state, Some(RecvState::Recv | RecvState::SizeKnown));
        let stopped = view.stop_code().is_some();
        let Some(recv) = stream.data_mut().recv.as_mut() else {
            return Ok(());
        };
        if recv
            .reset_code(state, read_reset)
            .is_some_and(|earlier| earlier != code)
        {
            return Err(ConnError::new(
                TransportErrorCode::STREAM_STATE_ERROR,
                "RESET_STREAM_AT changes the error code",
            ));
        }
        let final_size_error = || {
            ConnError::new(
                TransportErrorCode::FINAL_SIZE_ERROR,
                "RESET_STREAM_AT against the final size",
            )
        };
        if !receiving {
            return match recv.buf.final_size() {
                Some(size) if size == final_size => Ok(()),
                _ => Err(final_size_error()),
            };
        }
        recv.buf
            .on_reset_at(final_size, reliable)
            .map_err(|_| final_size_error())?;
        recv.flow
            .on_data(&mut self.conn_recv, final_size, true, now, srtt)
            .map_err(|e| ConnError::new(e.code(), "RESET_STREAM_AT past the flow control limit"))?;
        recv.reset_at = Some(code);
        // A reader that stopped does not read the reliable bytes.
        if stopped || recv.buf.reliable_consumed() {
            end_reset_at(
                &mut stream,
                &self.pool,
                &mut self.conn_recv,
                &mut self.ranges,
                now,
                srtt,
            );
            return Ok(());
        }
        stream.on_fin();
        Ok(())
    }

    /// Takes a STOP_SENDING for stream `id` with the peer's `code`: the send half resets with the
    /// peer's code at once, queueing RESET_STREAM whatever the application does, as RFC 9000
    /// requires until the FIN is sent, the armed credit value is dropped, and the application
    /// gets `Stopped`. With [`TransportConfig::hold_stop_sending_reset`] the frame waits for the
    /// application's reset, unless the application already reset the stream with RESET_STREAM_AT,
    /// whose code the RESET_STREAM keeps. Returns the code of the RESET_STREAM it queued, if it
    /// queued one.
    pub(crate) fn on_stop_sending(
        &mut self,
        id: StreamId,
        code: AppCode,
    ) -> Result<Option<AppCode>, ConnError> {
        let config = self.config;
        let Some(mut stream) = self
            .streams
            .peer_frame(id, Half::Send, |id| {
                (config.peer_order(), config.parts(id.initiator(), id.dir()))
            })
            .map_err(|code| ConnError::new(code, "STOP_SENDING for a stream not open here"))?
        else {
            return Ok(None);
        };
        let send_state = stream.view().send_state();
        let resets = send_state.is_some_and(|s| s.may_send_stream());
        let first = match send_state {
            Some(SendState::ReliableReset { code, .. }) => Some(code),
            _ => None,
        };
        let Some(final_size) = stream
            .view()
            .data()
            .send
            .as_ref()
            .map(|send| send.buf.sent_end())
        else {
            return Ok(None);
        };
        if stream.on_stop_sending(code, final_size) != Transition::Moved {
            return Ok(None);
        }
        let held = resets && self.hold_stop_sending_reset && first.is_none();
        if held {
            stream.hold_reset();
        }
        let Some(send) = stream.data_mut().send.as_mut() else {
            return Ok(None);
        };
        send.credit_armed = NO_LIMIT;
        if !resets {
            return Ok(None);
        }
        let unsent = send.buf.staged();
        send.buf.reset();
        let was_blocked = std::mem::take(&mut send.push_blocked);
        drop(stream);
        self.drop_staged(unsent);
        self.push_blocked -= u32::from(was_blocked);
        Ok((!held).then_some(first.unwrap_or(code)))
    }

    /// Takes the peer's MAX_DATA; the streams waiting for connection credit never left the
    /// scheduler, so they send again at once.
    pub(crate) fn on_max_data(&mut self, max: u64) {
        if self.conn_send.on_max(max) {
            self.data_blocked.cancel();
        }
    }

    /// Takes the peer's DATA_BLOCKED, which makes our MAX_DATA due.
    pub(crate) fn on_data_blocked(&mut self) {
        self.conn_recv.on_peer_blocked();
    }

    /// Takes the peer's MAX_STREAM_DATA for stream `id`.
    pub(crate) fn on_max_stream_data(&mut self, id: StreamId, max: u64) -> Result<(), ConnError> {
        let config = self.config;
        let Some(mut stream) = self
            .streams
            .peer_frame(id, Half::Send, |id| {
                (config.peer_order(), config.parts(id.initiator(), id.dir()))
            })
            .map_err(|code| ConnError::new(code, "MAX_STREAM_DATA for a stream not open here"))?
        else {
            return Ok(());
        };
        raise_credit(&mut stream, max);
        Ok(())
    }

    /// Takes the peer's STREAM_DATA_BLOCKED for stream `id`, which makes our MAX_STREAM_DATA due.
    pub(crate) fn on_stream_data_blocked(&mut self, id: StreamId) -> Result<(), ConnError> {
        let config = self.config;
        let Some(mut stream) = self
            .streams
            .peer_frame(id, Half::Recv, |id| {
                (config.peer_order(), config.parts(id.initiator(), id.dir()))
            })
            .map_err(|code| {
                ConnError::new(code, "STREAM_DATA_BLOCKED for a stream not open here")
            })?
        else {
            return Ok(());
        };
        let due = stream
            .data_mut()
            .recv
            .as_mut()
            .is_some_and(|recv| recv.flow.on_peer_blocked() == CreditDue::Due);
        if due {
            stream.owe(Owed::MAX_STREAM_DATA);
        }
        Ok(())
    }

    /// Records that the packets carrying stream `id`'s bytes `offset..offset + len` (and its FIN
    /// if `fin`) were acknowledged.
    pub(crate) fn on_stream_acked(&mut self, id: StreamId, offset: u64, len: u64, fin: bool) {
        let Some(mut stream) = self.streams.stream(id) else {
            return;
        };
        let Some(send) = stream.data_mut().send.as_mut() else {
            return;
        };
        let before = send.buf.acked_end();
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        send.buf.on_ack(offset, len, fin);
        let after = send.buf.acked_end();
        let all_acked = send.buf.is_acked();
        let progress = send.buf.take_progress();
        if after > before
            && let Some(acked) = &mut self.acked
        {
            acked.record(id, after);
        }
        if all_acked {
            let _ = stream.on_all_acked();
        }
        if progress {
            stream.mark(Edge::Progress);
        }
    }

    /// Records that the packets carrying `run` were acknowledged, as
    /// [`on_stream_acked`](Self::on_stream_acked) does, and stages the stream tap's records of
    /// the run in `stage`.
    pub(crate) fn on_stream_acked_staged(&mut self, run: &Delivery, stage: &mut StreamStage) {
        let id = run.id;
        let Some(mut stream) = self.streams.stream(id) else {
            return;
        };
        let Some(send) = stream.data_mut().send.as_mut() else {
            return;
        };
        let before = send.buf.acked_end();
        let len = usize::try_from(run.len).unwrap_or(usize::MAX);
        staged_ack(&mut send.buf, run, len, stage);
        let after = send.buf.acked_end();
        let all_acked = send.buf.is_acked();
        let progress = send.buf.take_progress();
        if after > before
            && let Some(acked) = &mut self.acked
        {
            acked.record(id, after);
        }
        if all_acked {
            let _ = stream.on_all_acked();
        }
        if progress {
            stream.mark(Edge::Progress);
        }
    }

    /// Records that a packet carrying stream `id`'s bytes `offset..offset + len` (and its FIN if
    /// `fin`) was lost, or never sealed: they go again unless the send half was reset. A loss
    /// that made any of them pending again counts in the stream's losses if `count`. Returns
    /// whether any of them became pending again.
    pub(crate) fn on_stream_lost(
        &mut self,
        id: StreamId,
        offset: u64,
        len: u16,
        fin: bool,
        count: bool,
    ) -> bool {
        let Some(mut stream) = self.streams.stream(id) else {
            return false;
        };
        if !stream
            .view()
            .send_state()
            .is_some_and(|s| s.may_send_stream())
        {
            return false;
        }
        stream.data_mut().send.as_mut().is_some_and(|send| {
            let pending = send.buf.on_lost(offset, usize::from(len), fin);
            if pending && count {
                bump(&mut send.losses);
            }
            pending
        })
    }

    /// Records that a packet carrying a control frame of `kind` about `key` with `value` was
    /// acknowledged. Cold, and out of line so that it does not grow every packet's ACK handling.
    #[inline(never)]
    pub(crate) fn on_control_acked(&mut self, kind: ControlKind, key: u64, value: u64) {
        match kind {
            ControlKind::MaxData => self.conn_recv.on_update_acked(value),
            ControlKind::MaxStreamData => {
                if let Ok(id) = StreamId::try_from(key)
                    && let Some(mut stream) = self.streams.stream(id)
                    && let Some(recv) = stream.data_mut().recv.as_mut()
                {
                    recv.flow.on_update_acked(value);
                    if !recv.flow.wants_update() {
                        stream.on_control_sent(Owed::MAX_STREAM_DATA);
                    }
                }
            }
            ControlKind::MaxStreamsBidi => self.max_streams[dir_index(Dir::Bi)].on_acked(value),
            ControlKind::MaxStreamsUni => self.max_streams[dir_index(Dir::Uni)].on_acked(value),
            ControlKind::DataBlocked => self.data_blocked.on_acked(value),
            ControlKind::StreamsBlockedBidi => {
                self.streams_blocked[dir_index(Dir::Bi)].on_acked(value);
            }
            ControlKind::StreamsBlockedUni => {
                self.streams_blocked[dir_index(Dir::Uni)].on_acked(value);
            }
            ControlKind::ResetStream => {
                if let Ok(id) = StreamId::try_from(key)
                    && let Some(mut stream) = self.streams.stream(id)
                {
                    let _ = stream.on_reset_acked();
                }
            }
            ControlKind::ResetStreamAt => {
                if let Ok(id) = StreamId::try_from(key)
                    && let Some(mut stream) = self.streams.stream(id)
                    && let Some(send) = stream.data_mut().send.as_mut()
                    && send.buf.on_reset_at_acked(value)
                {
                    let all_acked = send.buf.is_acked();
                    // The peer has the frame, so a copy due again after a loss does not go.
                    stream.on_control_sent(Owed::RESET_STREAM);
                    if all_acked {
                        let _ = stream.on_all_acked();
                    }
                }
            }
            ControlKind::StreamDataBlocked => {
                if let Ok(id) = StreamId::try_from(key)
                    && let Some(mut stream) = self.streams.stream(id)
                    && let Some(send) = stream.data_mut().send.as_mut()
                    && send.credit.limit() == value
                {
                    send.blocked_delivered = value;
                    stream.on_control_sent(Owed::STREAM_DATA_BLOCKED);
                }
            }
            ControlKind::StopSending => {
                if let Ok(id) = StreamId::try_from(key)
                    && let Some(mut stream) = self.streams.stream(id)
                    && let Some(recv) = stream.data_mut().recv.as_mut()
                {
                    recv.stop_delivered = true;
                    stream.on_control_sent(Owed::STOP_SENDING);
                }
            }
            _ => {}
        }
    }

    /// Records that a packet carrying a control frame of `kind` about `key` with `value` was
    /// lost, or never sealed: the frame is pending again only while `value` is current.
    /// Returns whether it became pending again. Cold, and out of line like
    /// [`Self::on_control_acked`].
    #[inline(never)]
    pub(crate) fn on_control_lost(&mut self, kind: ControlKind, key: u64, value: u64) -> bool {
        let dir = |bidi: bool| if bidi { Dir::Bi } else { Dir::Uni };
        match kind {
            ControlKind::MaxData => self.conn_recv.on_update_lost(value) == CreditDue::Due,
            ControlKind::MaxStreamsBidi | ControlKind::MaxStreamsUni => {
                let dir = dir(kind == ControlKind::MaxStreamsBidi);
                self.max_streams[dir_index(dir)].on_lost(value)
            }
            ControlKind::DataBlocked => {
                if !(self.conn_send.is_blocked_at(value) && self.data_blocked.on_lost(value)) {
                    return false;
                }
                self.drop_stale_data_blocked();
                self.data_blocked.pending().is_some()
            }
            ControlKind::StreamsBlockedBidi | ControlKind::StreamsBlockedUni => {
                let dir = dir(kind == ControlKind::StreamsBlockedBidi);
                self.streams.streams_blocked(dir) == Some(value)
                    && self.streams_blocked[dir_index(dir)].on_lost(value)
            }
            ControlKind::MaxStreamData
            | ControlKind::StreamDataBlocked
            | ControlKind::ResetStream
            | ControlKind::ResetStreamAt
            | ControlKind::StopSending => self.on_stream_control_lost(kind, key, value),
            _ => false,
        }
    }

    /// Records that a stream's control frame was lost. RESET_STREAM and STOP_SENDING are owed
    /// again and go out while the half states permit them; RESET_STREAM_AT while its reliable size
    /// is current; MAX_STREAM_DATA and STREAM_DATA_BLOCKED only while their limit is current. A
    /// frame is not owed again once the peer acknowledged another copy.
    fn on_stream_control_lost(&mut self, kind: ControlKind, key: u64, value: u64) -> bool {
        let Ok(id) = StreamId::try_from(key) else {
            return false;
        };
        let Some(mut stream) = self.streams.stream(id) else {
            return false;
        };
        let parts = stream.data_mut();
        let owed = match kind {
            ControlKind::MaxStreamData => parts
                .recv
                .as_mut()
                .is_some_and(|recv| recv.flow.on_update_lost(value) == CreditDue::Due)
                .then_some(Owed::MAX_STREAM_DATA),
            ControlKind::StreamDataBlocked => parts
                .send
                .as_ref()
                .filter(|send| send.credit.is_blocked_at(value) && send.blocked_delivered != value)
                .map(|_| Owed::STREAM_DATA_BLOCKED),
            ControlKind::ResetStream => Some(Owed::RESET_STREAM),
            ControlKind::ResetStreamAt => parts
                .send
                .as_ref()
                .filter(|send| send.buf.resends_reset_at(value))
                .map(|_| Owed::RESET_STREAM),
            ControlKind::StopSending => parts
                .recv
                .as_ref()
                .filter(|recv| !recv.stop_delivered)
                .map(|_| Owed::STOP_SENDING),
            _ => None,
        };
        owed.is_some_and(|owed| stream.owe(owed))
    }

    /// Opens a local stream in direction `dir` at `order`.
    pub(crate) fn open(&mut self, dir: Dir, order: SendOrder) -> Result<StreamId, OpenError> {
        let parts = self.config.parts(self.config.side, dir);
        let opened = self
            .streams
            .open_local(dir, order, parts)
            .map(|stream| stream.id());
        match opened {
            Ok(id) => Ok(id),
            Err(OpenError::StreamLimit) => {
                self.open_refused[dir_index(dir)] = true;
                if let Some(limit) = self.streams.streams_blocked(dir) {
                    self.streams_blocked[dir_index(dir)].raise(limit);
                }
                Err(OpenError::StreamLimit)
            }
            Err(e) => Err(e),
        }
    }
}

impl StreamState<MvfstOrder> {
    /// Stages a per-stream `header` and a `shared` payload on stream `id`, both or neither,
    /// against `allowance`, the stream's allowance as its sender carries it through a poll, and
    /// takes the staged bytes off it (see
    /// [`StreamMut::send_parts_within`](crate::StreamMut::send_parts_within)).
    pub(crate) fn send_parts_within(
        &mut self,
        id: StreamId,
        allowance: &mut u64,
        header: Bytes,
        shared: Bytes,
        budget: u64,
    ) -> Result<(), SendError> {
        debug_assert_eq!(
            self.uncounted_allowance(id, budget),
            *allowance,
            "the carried allowance went stale: a stream other than this one staged, or a call on \
             its handle changed it, after the allowance was read"
        );
        self.check_send(id)?;
        let len = header.len() as u64 + shared.len() as u64;
        let room = self
            .streams
            .get(id)
            .and_then(|stream| stream.data().send.as_ref())
            .map_or(0, SendPart::room);
        // A stale carried allowance can change the split between streams, but it never stages
        // past the stream's room or the staging budget.
        if len > *allowance || len > room || len > budget.saturating_sub(self.staged) {
            self.stage(id, true, |_| Ok(()))?;
            return Err(SendError::OverAllowance);
        }
        self.stage(id, false, |buf| buf.push_parts(header, shared))?;
        *allowance -= len;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use mvfstr_wire::VarInt;

    use super::*;
    use crate::recovery::test_epoch;
    use crate::streams::guard::census;
    use crate::streams::prioritizer::FairShare;
    use crate::streams::prioritizer::MirroredUrgency;
    use crate::streams::prioritizer::MvfstOrder;
    use crate::streams::recv_buf::MAX_RANGES;

    /// The place of a peer stream under the default config: RFC 9218's default urgency 3, not
    /// incremental.
    const PEER_ORDER: SendOrder = SendOrder {
        class: 1,
        urgency: 3,
        incremental: false,
        order: 0,
    };

    fn state() -> StreamState {
        let config = TransportConfig::builder()
            .build()
            .expect("a valid transport config");
        StreamState::new(Side::Server, &config, PagePool::new())
    }

    #[cfg(debug_assertions)]
    fn digest(s: &StreamState) -> u64 {
        use std::hash::Hasher;

        let mut h = std::hash::DefaultHasher::new();
        s.digest(&mut h);
        h.finish()
    }

    #[cfg(debug_assertions)]
    #[test]
    fn the_digest_covers_the_state_of_each_stream() {
        let now = test_epoch();
        let srtt = Duration::from_millis(20);
        let mut s = state();
        let a = StreamId::new(Side::Client, Dir::Bi, 0).unwrap();
        s.on_stream_frame(a, 0, &[0; 10], false, now, srtt).unwrap();
        let before = digest(&s);
        s.streams.stream(a).unwrap().set_order(SendOrder {
            urgency: 0,
            ..PEER_ORDER
        });
        let moved = digest(&s);
        assert_ne!(moved, before, "the stream's place in the wire order");
        // With the FIN staged, more stream credit does not change list or scheduler membership.
        s.finish(a).unwrap();
        let finished = digest(&s);
        s.on_max_stream_data(a, 100).unwrap();
        assert_ne!(digest(&s), finished, "the stream's send credit");
    }

    #[test]
    fn a_peer_stream_opens_at_the_configured_priority_on_each_path() {
        let now = test_epoch();
        let srtt = Duration::from_millis(20);
        let config = TransportConfig::builder()
            .peer_stream_priority(5, true)
            .build()
            .expect("a valid transport config");
        let configured = SendOrder {
            class: 1,
            urgency: 5,
            incremental: true,
            order: 0,
        };
        let bidi = |index| StreamId::new(Side::Client, Dir::Bi, index).unwrap();
        let uni = StreamId::new(Side::Client, Dir::Uni, 0).unwrap();
        let code = AppCode::from_u32(1);
        type Path<'a> = &'a dyn Fn(&mut StreamState, StreamId);
        let stream: Path<'_> = &|s, id| {
            s.on_stream_frame(id, 0, &[0; 10], false, now, srtt)
                .unwrap()
        };
        // Each path names `target`, after a STREAM frame for `opener`, if any, opened the streams
        // below it implicitly.
        let paths: [(&str, Option<StreamId>, StreamId, Path<'_>); 8] = [
            ("STREAM", None, bidi(0), stream),
            ("STREAM on a unidirectional stream", None, uni, stream),
            ("RESET_STREAM", None, bidi(0), &|s, id| {
                s.on_reset_stream(id, code, 0, now, srtt).unwrap();
            }),
            ("RESET_STREAM_AT", None, bidi(0), &|s, id| {
                s.on_reset_stream_at(id, code, 10, 5, now, srtt).unwrap();
            }),
            ("STOP_SENDING", None, bidi(0), &|s, id| {
                s.on_stop_sending(id, code).unwrap();
            }),
            ("MAX_STREAM_DATA", None, bidi(0), &|s, id| {
                s.on_max_stream_data(id, 100).unwrap();
            }),
            (
                "STREAM_DATA_BLOCKED for a stream opened implicitly",
                Some(bidi(2)),
                bidi(1),
                &|s, id| s.on_stream_data_blocked(id).unwrap(),
            ),
            (
                "is_open of a stream opened implicitly",
                Some(bidi(2)),
                bidi(1),
                &|s, id| assert!(s.is_open(id)),
            ),
        ];
        for (name, opener, target, path) in paths {
            let mut s = StreamState::new(Side::Server, &config, PagePool::new());
            if let Some(opener) = opener {
                stream(&mut s, opener);
                assert!(s.streams.get(target).is_none(), "{name}: opened lazily");
            }
            path(&mut s, target);
            let order = s.streams.get(target).map(|stream| stream.order());
            assert_eq!(order, Some(configured), "{name}");
        }
    }

    #[test]
    fn a_late_ack_of_a_frame_declared_lost_keeps_its_resent_copy_from_going_again() {
        let mut s = state();
        let limit = s.max_streams[0].state().0 + 1;
        s.max_streams[0].raise(limit);
        // Written into a packet declared lost, then into another.
        s.max_streams[0].on_written(limit);
        s.on_control_lost(ControlKind::MaxStreamsBidi, 0, limit);
        s.max_streams[0].on_written(limit);
        // The first packet is acknowledged after all, then the second is lost.
        s.on_control_acked(ControlKind::MaxStreamsBidi, 0, limit);
        s.on_control_lost(ControlKind::MaxStreamsBidi, 0, limit);
        assert_eq!(s.max_streams[0].pending(), None, "the peer has the limit");
    }

    #[test]
    fn a_late_ack_of_a_blocked_frame_declared_lost_keeps_its_resent_copy_from_going_again() {
        // Before the peer's transport parameters, the connection credit and the stream limits
        // are zero. A staged byte keeps DATA_BLOCKED owed.
        let mut s = state();
        s.staged = 1;
        assert!(s.conn_send.is_blocked_at(0));
        assert_eq!(s.streams.streams_blocked(Dir::Bi), Some(0));
        s.data_blocked.raise(0);
        s.streams_blocked[0].raise(0);
        fn machine(s: &mut StreamState, kind: ControlKind) -> &mut IncrementalValue {
            match kind {
                ControlKind::DataBlocked => &mut s.data_blocked,
                _ => &mut s.streams_blocked[0],
            }
        }
        for kind in [ControlKind::DataBlocked, ControlKind::StreamsBlockedBidi] {
            machine(&mut s, kind).on_written(0);
            s.on_control_lost(kind, 0, 0);
            machine(&mut s, kind).on_written(0);
            s.on_control_acked(kind, 0, 0);
            s.on_control_lost(kind, 0, 0);
            assert_eq!(
                machine(&mut s, kind).pending(),
                None,
                "the peer has {kind:?}"
            );
        }
    }

    #[test]
    fn a_late_loss_with_nothing_staged_leaves_a_data_blocked_frame_the_peer_has() {
        // Before the peer's transport parameters, the connection credit is zero.
        let mut s = state();
        s.staged = 1;
        s.note_conn_blocked();
        assert_eq!(s.data_blocked.pending(), Some(0));
        // Written into a packet declared lost, then into another; the bytes are dropped, and
        // the first packet is acknowledged after all before the second is lost.
        s.data_blocked.on_written(0);
        s.on_control_lost(ControlKind::DataBlocked, 0, 0);
        s.data_blocked.on_written(0);
        s.drop_staged(1);
        s.on_control_acked(ControlKind::DataBlocked, 0, 0);
        s.on_control_lost(ControlKind::DataBlocked, 0, 0);
        s.staged = 1;
        s.note_conn_blocked();
        assert_eq!(
            s.data_blocked.pending(),
            None,
            "the peer has DATA_BLOCKED(0)"
        );
    }

    #[test]
    fn a_reap_reports_frames_due_only_when_it_raises_a_stream_limit() {
        fn close(s: &mut StreamState, index: u64) {
            let id = StreamId::new(Side::Client, Dir::Uni, index).unwrap();
            s.on_stream_frame(id, 0, &[], true, test_epoch(), Duration::from_millis(20))
                .unwrap();
            let edges: Vec<_> = std::iter::from_fn(|| s.next_edge()).collect();
            assert_eq!(edges.last(), Some(&(id, StreamReady::Closed)), "{edges:?}");
        }
        let config = TransportConfig::builder()
            .max_streams_uni(4)
            .build()
            .expect("a valid transport config");
        let mut s = StreamState::new(Side::Server, &config, PagePool::new());
        close(&mut s, 0);
        assert!(
            !s.take_frames_due(),
            "one free stream of four leaves the limit where it was"
        );
        close(&mut s, 1);
        assert_eq!(s.max_streams[1].pending(), Some(6));
        assert!(
            s.take_frames_due(),
            "two free streams of four raise the limit to six"
        );
        assert!(!s.take_frames_due(), "taking it clears it");
    }

    #[test]
    fn the_census_counts_each_ranking() {
        let mut s = state();
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 20),
            initial_max_stream_data_uni: VarInt::from_u32(1 << 20),
            initial_max_streams_uni: VarInt::from_u32(1),
            ..TransportParameters::default()
        })
        .unwrap();
        let id = s.open(Dir::Uni, PEER_ORDER).unwrap();
        s.streams.stream(id).unwrap().set_producer_pending(false);
        assert!(s.has_pull_ready());
        census::reset();
        s.collect_pull_ready(1 << 20);
        s.collect_pull_ready(1 << 20);
        assert_eq!(s.pulled(0).map(|(pulled, _)| pulled), Some(id));
        assert_eq!(census::read().ranks, 2, "one ranking per collection");
    }

    /// A staging budget that gives each of 1,024 incremental peers 32 KiB, so a peer that has
    /// staged a poll of 1,000 bytes keeps an allowance above its low-water mark.
    const PULL_BUDGET: u64 = 1024 * 32 * 1024;

    /// Returns a server's streams with 1,024 incremental unidirectional streams in one bucket,
    /// each with room and its producer woken, in the order they opened.
    fn pull_ready_streams() -> (StreamState, Vec<StreamId>) {
        let mut s = state();
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 30),
            initial_max_stream_data_uni: VarInt::from_u32(1 << 20),
            initial_max_streams_uni: VarInt::from_u32(1024),
            ..TransportParameters::default()
        })
        .unwrap();
        let order = SendOrder {
            incremental: true,
            ..PEER_ORDER
        };
        let ids = (0..1024)
            .map(|_| {
                let id = s.open(Dir::Uni, order).unwrap();
                s.streams.stream(id).unwrap().set_producer_pending(false);
                id
            })
            .collect();
        (s, ids)
    }

    /// Returns the collected pull-ready streams and their allowances.
    fn pulled_all(s: &StreamState) -> Vec<(StreamId, u64)> {
        (0..).map_while(|index| s.pulled(index)).collect()
    }

    #[test]
    fn a_limited_listing_stops_once_it_has_the_streams_a_turn_can_poll() {
        // Three listings, each after the polls before it and with 8 polls left, are limited to
        // the streams already polled and 8 more. Each poll stages 1,000 bytes and leaves its
        // producer ready, so a polled stream keeps its place among the listed ones.
        let (mut s, _) = pull_ready_streams();
        let mut polled: Vec<StreamId> = Vec::new();
        for listing in 0..3 {
            s.collect_pull_ready(PULL_BUDGET);
            let full = pulled_all(&s);
            let want = polled.len() + 8;
            census::reset();
            s.collect_pull_ready_limited(PULL_BUDGET, want);
            let visits = census::read().split_visits;
            let listed = pulled_all(&s);
            assert!(
                visits <= polled.len() as u64 + 9,
                "listing {listing}, after {} polls with 8 left, visits {visits} streams",
                polled.len()
            );
            assert_eq!(
                listed,
                full[..want.min(full.len())],
                "listing {listing}: the first {want} streams of the full listing"
            );
            for &(id, _) in &listed {
                if !polled.contains(&id) {
                    let bytes = Bytes::from_static(&[0; 1_000]);
                    s.stage(id, false, |buf| buf.push(bytes)).unwrap();
                    polled.push(id);
                }
            }
        }
        assert_eq!(polled.len(), 24, "8 streams polled after each listing");
        s.streams.assert_indexed();
    }

    #[test]
    fn a_ranking_limited_to_zero_streams_keeps_an_empty_list() {
        let (mut s, _) = pull_ready_streams();
        s.rank(PULL_BUDGET, 0, |_, ranked| {
            ranked.pull && ranked.allowance > 0
        });
        assert_eq!(pulled_all(&s), [], "a ranking limited to zero streams");
    }

    #[test]
    fn the_check_for_a_pull_producer_visits_one_stream() {
        let (mut s, _) = pull_ready_streams();
        census::reset();
        let found = s.has_pull_producer(PULL_BUDGET);
        let counted = census::read();
        assert_eq!(
            (found, counted.ranks, counted.split_visits),
            (true, 1, 1),
            "a pull producer, found by one ranking that stops at the first stream"
        );
    }

    #[test]
    fn the_check_for_a_pull_producer_does_not_rank_once_the_budget_is_staged() {
        let (mut s, ids) = pull_ready_streams();
        let bytes = Bytes::from_static(&[0; 1_000]);
        s.stage(ids[0], false, |buf| buf.push(bytes)).unwrap();
        census::reset();
        let found = s.has_pull_producer(s.staged);
        let counted = census::read();
        assert_eq!(
            (found, counted.ranks, counted.split_visits),
            (false, 0, 0),
            "every allowance is zero once the staged bytes reach the budget"
        );
    }

    #[test]
    fn a_wake_stops_its_split_once_it_has_woken_every_refused_sender() {
        // A push sender at a more urgent order than the other 1,023 streams was refused bytes
        // for want of stream credit, which then arrives. Each of the others has staged its 100
        // bytes of credit, so every stream has demand and the split reaches all of them.
        const BUDGET: u64 = 1 << 20;
        let mut s = state();
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 30),
            initial_max_stream_data_uni: VarInt::from_u32(100),
            initial_max_streams_uni: VarInt::from_u32(1024),
            ..TransportParameters::default()
        })
        .unwrap();
        let urgent = SendOrder {
            urgency: 2,
            ..PEER_ORDER
        };
        let refused = s.open(Dir::Uni, urgent).unwrap();
        s.stage(refused, true, |_| Ok(())).unwrap();
        s.on_max_stream_data(refused, 1 << 16).unwrap();
        for _ in 1..1024 {
            let id = s.open(Dir::Uni, PEER_ORDER).unwrap();
            let bytes = Bytes::from_static(&[0; 100]);
            s.stage(id, false, |buf| buf.push(bytes)).unwrap();
        }
        assert_eq!(s.push_blocked, 1);
        census::reset();
        s.wake_writable(BUDGET);
        let visits = census::read().split_visits;
        assert_eq!(
            (visits, s.push_blocked),
            (1, 0),
            "the wake's split reaches the refused sender first and stops there, once it is woken"
        );
        assert_eq!(s.next_edge(), Some((refused, StreamReady::Writable)));
        s.streams.assert_indexed();
    }

    /// An edge, and the reindexes, reshares and edges taken without a guard that its delivery
    /// counted.
    type EdgeCounts = (StreamReady, u64, u64, u64);

    /// Delivers the edges of the eighth request stream of a client on a server whose streams `P`
    /// orders, taking edges without a guard if `list_edges`. The seven before it have staged
    /// responses. Its request arrives in one frame with the FIN, and its response is staged after
    /// its `Readable` edge, before its `Finished` edge; with `coalesce`, its data edges are taken
    /// as one `Opened` edge, and the response is staged after that. Then its request is read and
    /// its send half is reset and acknowledged, which closes it. Returns what the census counted
    /// around each edge's delivery alone, and whether the stream was reaped.
    fn request_edge_counts<P: Prioritizer>(
        list_edges: bool,
        coalesce: bool,
    ) -> (Vec<EdgeCounts>, bool) {
        const BUDGET: u64 = 1 << 20;
        let (now, srtt) = (test_epoch(), Duration::from_millis(20));
        let config = TransportConfig::builder()
            .build()
            .expect("a valid transport config");
        let mut s = StreamState::<P>::new(Side::Server, &config, PagePool::new());
        s.streams.set_list_edges(list_edges);
        s.streams.set_coalesce(coalesce);
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 20),
            initial_max_stream_data_bidi_local: VarInt::from_u32(1 << 16),
            ..TransportParameters::default()
        })
        .unwrap();
        let request = |s: &mut StreamState<P>, index| {
            let id = StreamId::new(Side::Client, Dir::Bi, index).unwrap();
            s.on_stream_frame(id, 0, &[0; 58], true, now, srtt).unwrap();
            id
        };
        let respond = |s: &mut StreamState<P>, id| {
            let head = Bytes::from_static(&[0; 15]);
            s.send_parts(id, head, Bytes::new(), BUDGET).unwrap();
        };
        for index in 0..7 {
            let id = request(&mut s, index);
            while s.next_edge().is_some() {}
            respond(&mut s, id);
        }
        let id = request(&mut s, 7);
        let mut counts = Vec::new();
        let mut deliver = |s: &mut StreamState<P>| {
            census::reset();
            let (of, edge) = s.next_edge().expect("an edge of the request stream");
            let counted = census::read();
            assert_eq!(of, id);
            counts.push((
                edge,
                counted.reindexes,
                counted.reshares,
                counted.list_edges,
            ));
        };
        deliver(&mut s);
        if !coalesce {
            deliver(&mut s);
        }
        respond(&mut s, id);
        s.finish(id).unwrap();
        if !coalesce {
            deliver(&mut s);
        }
        assert_eq!(
            s.streams.len(List::Demand),
            8,
            "eight responses share the budget"
        );
        s.streams.assert_indexed();
        s.consume(id, 58, now, srtt).unwrap();
        s.reset(id, AppCode::from_u32(1)).unwrap();
        s.on_control_acked(ControlKind::ResetStream, id.into_inner(), 0);
        deliver(&mut s);
        s.streams.assert_indexed();
        (counts, s.streams.get(id).is_none())
    }

    #[test]
    fn opened_readable_and_finished_edges_take_no_reindex() {
        let want = vec![
            (StreamReady::Opened, 0, 0, 1),
            (StreamReady::Readable, 0, 0, 1),
            (StreamReady::Finished, 0, 0, 1),
            (StreamReady::Closed, 1, 0, 0),
        ];
        assert_eq!(
            [
                ("FairShare", request_edge_counts::<FairShare>(true, false)),
                ("MvfstOrder", request_edge_counts::<MvfstOrder>(true, false)),
            ],
            [
                ("FairShare", (want.clone(), true)),
                ("MvfstOrder", (want, true))
            ],
            "by plug and edge: reindexes, reshares and edges taken without a guard; then whether \
             the Closed edge reaped the stream"
        );
        // Through the guard, each edge reindexes. At its `Finished` edge the stream has demand
        // among others: the byte-fair plug reshares it, and the default plug does not, as it
        // leaves the newest peer of a sequential group unrecorded.
        let guarded = |reshares| {
            vec![
                (StreamReady::Opened, 1, 0, 0),
                (StreamReady::Readable, 1, 0, 0),
                (StreamReady::Finished, 1, reshares, 0),
                (StreamReady::Closed, 1, 0, 0),
            ]
        };
        assert_eq!(
            [
                ("FairShare", request_edge_counts::<FairShare>(false, false)),
                (
                    "MvfstOrder",
                    request_edge_counts::<MvfstOrder>(false, false)
                ),
            ],
            [
                ("FairShare", (guarded(1), true)),
                ("MvfstOrder", (guarded(0), true)),
            ],
            "with list edges off"
        );
        // With coalescing on, the request's data edges arrive as one `Opened` edge, taken as one
        // list edge, and the response is staged after it, so its reindex through the guard does
        // not reshare. The `Closed` edge counts the same as without coalescing.
        let coalesced = |reindexes, list_edges| {
            vec![
                (StreamReady::Opened, reindexes, 0, list_edges),
                (StreamReady::Closed, 1, 0, 0),
            ]
        };
        assert_eq!(
            [
                ("FairShare", request_edge_counts::<FairShare>(true, true)),
                ("MvfstOrder", request_edge_counts::<MvfstOrder>(true, true)),
            ],
            [
                ("FairShare", (coalesced(0, 1), true)),
                ("MvfstOrder", (coalesced(0, 1), true)),
            ],
            "with coalescing on"
        );
        assert_eq!(
            [
                ("FairShare", request_edge_counts::<FairShare>(false, true)),
                ("MvfstOrder", request_edge_counts::<MvfstOrder>(false, true)),
            ],
            [
                ("FairShare", (coalesced(1, 0), true)),
                ("MvfstOrder", (coalesced(1, 0), true)),
            ],
            "with coalescing on and list edges off"
        );
    }

    /// An edge, and the reindexes and edges taken without a guard that its delivery counted.
    type GuardCounts = (StreamReady, u64, u64);

    /// Delivers the edges of a request stream on a server whose streams `P` orders, taking edges
    /// without a guard if `list_edges`. The request arrives in one frame without the FIN, which
    /// leaves its `Opened` and `Readable` edges pending. The server then arms credit below the
    /// stream's limit and, if `track`, tracks offset 0, each of which marks its edge at once.
    /// Returns what the census counted around each edge's delivery alone, and whether the stream
    /// is still on the readiness list after the last one.
    fn credit_edge_counts<P: Prioritizer>(
        list_edges: bool,
        track: bool,
    ) -> (Vec<GuardCounts>, bool) {
        const LIMIT: u32 = 1 << 16;
        let (now, srtt) = (test_epoch(), Duration::from_millis(20));
        let config = TransportConfig::builder()
            .build()
            .expect("a valid transport config");
        let mut s = StreamState::<P>::new(Side::Server, &config, PagePool::new());
        s.streams.set_list_edges(list_edges);
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 20),
            initial_max_stream_data_bidi_local: VarInt::from_u32(LIMIT),
            ..TransportParameters::default()
        })
        .unwrap();
        let id = StreamId::new(Side::Client, Dir::Bi, 0).unwrap();
        s.on_stream_frame(id, 0, &[0; 58], false, now, srtt)
            .unwrap();
        assert_eq!(s.notify_credit_above(id, u64::from(LIMIT) - 1), Ok(()));
        if track {
            assert_eq!(s.track(id, 0), Ok(()));
        }
        let mut counts = Vec::new();
        loop {
            census::reset();
            let Some((of, edge)) = s.next_edge() else {
                break;
            };
            let counted = census::read();
            assert_eq!(of, id);
            counts.push((edge, counted.reindexes, counted.list_edges));
        }
        s.streams.assert_indexed();
        let slot = s.streams.get(id).expect("the stream is open").slot();
        (counts, s.streams.is_on(List::Readiness, slot))
    }

    #[test]
    fn a_credit_edge_keeps_its_reindex_and_its_place_after_the_list_edges() {
        let listed = vec![
            (StreamReady::Opened, 0, 1),
            (StreamReady::Readable, 0, 1),
            (StreamReady::CreditRaised, 1, 0),
            (StreamReady::Progress, 1, 0),
        ];
        let guarded = vec![
            (StreamReady::Opened, 1, 0),
            (StreamReady::Readable, 1, 0),
            (StreamReady::CreditRaised, 1, 0),
            (StreamReady::Progress, 1, 0),
        ];
        for (list_edges, want) in [(true, listed), (false, guarded)] {
            assert_eq!(
                [
                    (
                        "FairShare",
                        credit_edge_counts::<FairShare>(list_edges, true)
                    ),
                    (
                        "MvfstOrder",
                        credit_edge_counts::<MvfstOrder>(list_edges, true)
                    ),
                ],
                [
                    ("FairShare", (want.clone(), false)),
                    ("MvfstOrder", (want, false)),
                ],
                "list edges {list_edges}: by plug and edge, reindexes and edges taken without a \
                 guard; then whether the stream is still on the readiness list"
            );
        }
        // Without a tracked offset, the pending credit edge alone keeps the stream on the readiness
        // list once its data edges are taken without a guard.
        let want = vec![
            (StreamReady::Opened, 0, 1),
            (StreamReady::Readable, 0, 1),
            (StreamReady::CreditRaised, 1, 0),
        ];
        assert_eq!(
            [
                ("FairShare", credit_edge_counts::<FairShare>(true, false)),
                ("MvfstOrder", credit_edge_counts::<MvfstOrder>(true, false)),
            ],
            [
                ("FairShare", (want.clone(), false)),
                ("MvfstOrder", (want, false)),
            ],
            "without a tracked offset"
        );
    }

    #[test]
    fn a_writable_edge_keeps_its_reindex() {
        const BUDGET: u64 = 1 << 20;
        let (mut s, id) = one_stream(10);
        let refused = s.send_parts(id, Bytes::from_static(&[0; 20]), Bytes::new(), BUDGET);
        assert_eq!(refused, Err(SendError::OverAllowance));
        s.on_max_stream_data(id, 1 << 20).unwrap();
        s.wake_writable(BUDGET);
        let slot = s.streams.get(id).unwrap().slot();
        assert!(
            s.streams.is_on(List::Demand, slot),
            "the refused sender keeps its demand until its Writable edge is delivered"
        );
        census::reset();
        assert_eq!(s.next_edge(), Some((id, StreamReady::Writable)));
        let counted = census::read();
        assert_eq!(
            (counted.reindexes, counted.list_edges),
            (1, 0),
            "the Writable edge goes through the guard"
        );
        assert!(
            !s.streams.is_on(List::Demand, slot),
            "its delivery releases the demand"
        );
        assert!(s.take_rewake(), "the senders after it are woken again");
        s.streams.assert_indexed();
    }

    #[test]
    fn the_census_counts_one_allowance_per_poll() {
        let (mut s, id) = one_stream(1 << 20);
        census::reset();
        let mut allowance = s.allowance(id, 1 << 20);
        for part in [&b"head"[..], b"body"] {
            s.send_parts_within(
                id,
                &mut allowance,
                Bytes::from_static(part),
                Bytes::new(),
                1 << 20,
            )
            .unwrap();
        }
        assert_eq!(allowance, STREAM_CAP - 8);
        assert_eq!(
            census::read().allowances,
            1,
            "one computation, for the read before the pushes"
        );
    }

    #[test]
    fn arming_credit_leaves_a_carried_allowance_fresh() {
        const BUDGET: u64 = 1 << 20;
        const WINDOW: u64 = 10_000;
        let mut s = state();
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 20),
            initial_max_stream_data_uni: VarInt::from_u64(WINDOW).unwrap(),
            initial_max_streams_uni: VarInt::from_u32(2),
            ..TransportParameters::default()
        })
        .unwrap();
        // Both streams have staged bytes, so they have demand, and a reindex after an arm may
        // reshare the budget between them.
        let [a, b] = [(); 2].map(|()| s.open(Dir::Uni, PEER_ORDER).unwrap());
        for id in [a, b] {
            let staged = Bytes::from_static(&[0; 1_000]);
            s.send_parts(id, staged, Bytes::new(), BUDGET).unwrap();
        }
        let mut allowance = s.allowance(a, BUDGET);
        assert_eq!(
            allowance,
            WINDOW - 1_000,
            "the stream credit beyond the staged bytes bounds the allowance"
        );
        // Below the limit, which gives the edge at once, then at the limit, which drops it.
        assert_eq!(s.notify_credit_above(a, WINDOW - 1), Ok(()));
        assert_eq!(s.notify_credit_above(a, WINDOW), Ok(()));
        for part in [&b"head"[..], b"body"] {
            let pushed = s.send_parts_within(
                a,
                &mut allowance,
                Bytes::from_static(part),
                Bytes::new(),
                BUDGET,
            );
            assert_eq!(pushed, Ok(()), "the carried allowance takes the push");
        }
        assert_eq!(allowance, WINDOW - 1_008);
        assert_eq!(
            allowance,
            s.allowance(a, BUDGET),
            "arming leaves every input of the allowance as it was"
        );
    }

    /// Returns a server's streams with one unidirectional stream of `window` bytes of stream
    /// credit, and the stream.
    fn one_stream(window: u32) -> (StreamState, StreamId) {
        let mut s = state();
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 20),
            initial_max_stream_data_uni: VarInt::from_u32(window),
            initial_max_streams_uni: VarInt::from_u32(1),
            ..TransportParameters::default()
        })
        .unwrap();
        let id = s.open(Dir::Uni, PEER_ORDER).unwrap();
        (s, id)
    }

    /// What a push left on stream `id`: the result, whether its sender waits for `Writable`, the
    /// number of such senders, whether STREAM_DATA_BLOCKED is owed, and the staged bytes.
    fn after_push(
        s: &StreamState,
        id: StreamId,
        result: Result<(), SendError>,
    ) -> (Result<(), SendError>, bool, u32, bool, u64) {
        let stream = s.streams.get(id).unwrap();
        let blocked = stream.data().send.as_ref().unwrap().push_blocked;
        let owed = stream.owed().contains(Owed::STREAM_DATA_BLOCKED);
        (result, blocked, s.push_blocked, owed, s.staged)
    }

    #[test]
    fn a_carried_allowance_keeps_the_send_parts_errors() {
        const BUDGET: u64 = 1 << 20;
        const CODE: AppCode = AppCode::from_u32(7);
        let stop = |s: &mut StreamState, id| {
            s.on_stop_sending(id, CODE).unwrap();
        };
        let finish = |s: &mut StreamState, id| s.finish(id).unwrap();
        let none = |_: &mut StreamState, _: StreamId| {};
        let cases: [(&str, u32, &dyn Fn(&mut StreamState, StreamId), usize, _); 4] = [
            (
                "stopped",
                10_000,
                &stop,
                100,
                SendError::Stopped { code: CODE },
            ),
            ("finished", 10_000, &finish, 100, SendError::Ended),
            (
                "over the allowance",
                10_000,
                &none,
                10_001,
                SendError::OverAllowance,
            ),
            (
                "at zero stream credit",
                0,
                &none,
                1,
                SendError::OverAllowance,
            ),
        ];
        for (name, window, setup, len, error) in cases {
            let push = || Bytes::from(vec![0; len]);
            let (mut by_parts, id) = one_stream(window);
            setup(&mut by_parts, id);
            let result = by_parts.send_parts(id, push(), Bytes::new(), BUDGET);
            let wanted = after_push(&by_parts, id, result);
            let (mut within, id) = one_stream(window);
            setup(&mut within, id);
            let mut allowance = within.allowance(id, BUDGET);
            let before = allowance;
            let result = within.send_parts_within(id, &mut allowance, push(), Bytes::new(), BUDGET);
            assert_eq!(after_push(&within, id, result), wanted, "{name}");
            assert_eq!(result, Err(error), "{name}");
            assert_eq!(
                allowance, before,
                "{name}: a refused push keeps the carried allowance"
            );
            let refused = error == SendError::OverAllowance;
            assert_eq!(wanted.1, refused, "{name}: the sender waits for Writable");
            assert_eq!(wanted.3, window == 0, "{name}: STREAM_DATA_BLOCKED");
        }
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn a_wrong_carried_allowance_does_not_pass_the_room_or_the_budget() {
        // Release builds do not check a carried allowance against a fresh one. A value above the
        // stream's room, or above what the staging budget leaves, still refuses a push past them
        // as over the allowance.
        let (mut s, id) = one_stream(10_000);
        let mut allowance = 20_000;
        let push = Bytes::from(vec![0; 15_000]);
        let result = s.send_parts_within(id, &mut allowance, push, Bytes::new(), 1 << 20);
        assert_eq!(
            after_push(&s, id, result),
            (Err(SendError::OverAllowance), true, 1, false, 0),
            "past the room"
        );
        assert_eq!(allowance, 20_000);

        let (mut s, id) = one_stream(10_000);
        let mut allowance = 5_000;
        let push = Bytes::from(vec![0; 2_000]);
        let result = s.send_parts_within(id, &mut allowance, push, Bytes::new(), 1_000);
        assert_eq!(
            after_push(&s, id, result),
            (Err(SendError::OverAllowance), true, 1, false, 0),
            "past the budget"
        );
        assert_eq!(allowance, 5_000);
        let push = Bytes::from(vec![0; 1_000]);
        let result = s.send_parts_within(id, &mut allowance, push, Bytes::new(), 1_000);
        assert_eq!(result, Ok(()), "within both");
        assert_eq!((allowance, s.staged), (4_000, 1_000));
    }

    #[test]
    fn a_new_data_count_reads_as_u32_max_once_it_reaches_it() {
        let mut s = state();
        s.on_peer_params(&TransportParameters {
            initial_max_streams_uni: VarInt::from_u32(1),
            ..TransportParameters::default()
        })
        .unwrap();
        let id = s.open(Dir::Uni, PEER_ORDER).unwrap();
        let max = u64::from(u32::MAX);
        for (frames, read) in [
            (7, 7),
            (max - 1, u32::MAX - 1),
            (max, u32::MAX),
            (max + 1, u32::MAX),
            (1 << 40 | 5, u32::MAX),
        ] {
            let mut stream = s.streams.stream(id).unwrap();
            let send = stream.data_mut().send.as_mut().unwrap();
            send.buf.set_new_frames(frames);
            drop(stream);
            let counts = s.send_counts(id).unwrap();
            assert_eq!(counts.new_data_packets, read, "{frames} frames written");
        }
    }

    /// Returns a client's streams after the server's transport parameters, which give the send
    /// halves of the server's bidirectional streams credit.
    fn client() -> StreamState {
        let config = TransportConfig::builder()
            .build()
            .expect("a valid transport config");
        let mut s = StreamState::new(Side::Client, &config, PagePool::new());
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 20),
            initial_max_stream_data_bidi_local: VarInt::from_u32(1 << 20),
            ..TransportParameters::default()
        })
        .unwrap();
        s
    }

    /// Delivers `frames` STREAM frames of 1,200 bytes in order on peer stream `id` from offset 0
    /// in one receive batch, and returns what the census counted for them.
    fn receive(s: &mut StreamState, id: StreamId, frames: u64) -> census::Census {
        let (now, srtt) = (test_epoch(), Duration::from_millis(20));
        census::reset();
        for frame in 0..frames {
            s.on_stream_frame(id, frame * 1200, &[0; 1200], false, now, srtt)
                .unwrap();
        }
        s.flush_received();
        census::read()
    }

    #[test]
    fn receive_only_frames_do_not_reshare() {
        let mut s = client();
        let uni = StreamId::new(Side::Server, Dir::Uni, 0).unwrap();
        let bidi = StreamId::new(Side::Server, Dir::Bi, 0).unwrap();
        let on_uni = receive(&mut s, uni, 10);
        let on_bidi = receive(&mut s, bidi, 10);
        assert_eq!(
            (on_uni.reindexes, on_bidi.reindexes),
            (10, 10),
            "one reindex per frame"
        );
        assert!(s.check_send(bidi).is_ok(), "the send half takes bytes");
        assert_eq!(s.streams.len(List::Demand), 0, "neither stream has demand");
        assert_eq!(
            (on_uni.reshares, on_bidi.reshares),
            (0, 0),
            "a frame on a stream without demand does not reshare it"
        );
        s.streams.assert_indexed();

        // A reindex that adds or removes demand still records the stream in the shares.
        census::reset();
        let mut bytes = Bytes::from_static(&[0; 100]);
        assert_eq!(s.send(bidi, &mut bytes, 1 << 20), Ok(100));
        assert_eq!(census::read().reshares, 1, "joining the demand list");
        s.streams.assert_indexed();
        s.reset(bidi, AppCode::from_u32(1)).unwrap();
        assert_eq!(census::read().reshares, 2, "leaving the demand list");
        assert_eq!(s.streams.len(List::Demand), 0);
        s.streams.assert_indexed();
        assert_eq!(
            receive(&mut s, bidi, 1).reshares,
            0,
            "a frame after the reset"
        );
    }

    #[test]
    fn reading_streams_without_demand_does_not_reshare() {
        let mut s = client();
        let uni = StreamId::new(Side::Server, Dir::Uni, 0).unwrap();
        let bidi = StreamId::new(Side::Server, Dir::Bi, 0).unwrap();
        receive(&mut s, uni, 10);
        receive(&mut s, bidi, 10);
        census::reset();
        let edges: Vec<_> = std::iter::from_fn(|| s.next_edge()).collect();
        for id in [uni, bidi] {
            let len = s.readable(id).chain_length();
            assert_eq!(len, 12_000, "every byte of stream {id} is readable");
            s.consume(id, len, test_epoch(), Duration::from_millis(20))
                .unwrap();
        }
        let counted = census::read();
        assert_eq!(
            edges,
            [
                (uni, StreamReady::Opened),
                (uni, StreamReady::Readable),
                (bidi, StreamReady::Opened),
                (bidi, StreamReady::Readable),
            ]
        );
        assert_eq!(
            (counted.reindexes, counted.list_edges),
            (2, 4),
            "one reindex per consume, and the edges taken without a guard"
        );
        assert_eq!(
            counted.reshares, 0,
            "reading a stream without demand does not reshare it"
        );
        s.streams.assert_indexed();
    }

    #[test]
    fn a_stream_reaped_before_the_flush_leaves_the_flush_list() {
        let (now, srtt) = (test_epoch(), Duration::from_millis(20));
        let ids = [0, 1, 2].map(|index| StreamId::new(Side::Client, Dir::Uni, index).unwrap());
        // The streams join the flush list in turn, so the one reaped is at its end, in its middle
        // and at its head.
        for reaped in 0..ids.len() {
            let mut s = state();
            for id in ids {
                s.on_stream_frame(id, 0, &[7; 100], false, now, srtt)
                    .unwrap();
            }
            // The peer resets one stream, and taking its edges reaps it.
            s.on_reset_stream(ids[reaped], AppCode::from_u32(1), 100, now, srtt)
                .unwrap();
            while s.next_edge().is_some() {}
            assert!(
                s.streams.get(ids[reaped]).is_none(),
                "stream {reaped} is reaped"
            );
            s.streams.assert_indexed();
            s.flush_received();
            assert_eq!(
                s.flushed_streams(),
                2,
                "reaped {reaped}: the flush visits the others"
            );
            let readable = ids.map(|id| s.readable(id).chain_length());
            let mut expected = [100; 3];
            expected[reaped] = 0;
            assert_eq!(readable, expected, "reaped {reaped}");
            s.streams.assert_indexed();
        }
    }

    /// Opens sequential streams of class 1 at urgencies 0 and 7 on a server whose streams `P`
    /// orders and makes both pull-ready, checking the streams' indexes. Returns them, their
    /// allowances and the collected pull-ready streams when the connection stages at most one
    /// stream's cap.
    fn split_one_cap<P: Prioritizer>() -> ([StreamId; 2], [u64; 2], Vec<(StreamId, u64)>) {
        let config = TransportConfig::builder()
            .build()
            .expect("a valid transport config");
        let mut s = StreamState::<P>::new(Side::Server, &config, PagePool::new());
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 20),
            initial_max_stream_data_uni: VarInt::from_u32(1 << 20),
            initial_max_streams_uni: VarInt::from_u32(2),
            ..TransportParameters::default()
        })
        .unwrap();
        let ids = [0, 7].map(|urgency| {
            let order = SendOrder {
                urgency,
                ..PEER_ORDER
            };
            let id = s.open(Dir::Uni, order).unwrap();
            s.streams.stream(id).unwrap().set_producer_pending(false);
            id
        });
        s.streams.assert_indexed();
        s.collect_pull_ready(STREAM_CAP);
        s.streams.assert_indexed();
        let pulled = (0..).map_while(|index| s.pulled(index)).collect();
        (ids, ids.map(|id| s.allowance(id, STREAM_CAP)), pulled)
    }

    #[test]
    fn the_staging_budget_is_split_in_the_wire_order_of_the_plug() {
        // Either stream could stage the whole budget; the one first in the wire order takes it.
        let ([urgent, _], allowances, pulled) = split_one_cap::<FairShare>();
        assert_eq!(
            allowances,
            [STREAM_CAP, 0],
            "the byte-fair plug gives the budget to the most urgent stream"
        );
        assert_eq!(pulled, [(urgent, STREAM_CAP)]);

        let ([_, background], allowances, pulled) = split_one_cap::<MirroredUrgency<FairShare>>();
        assert_eq!(
            allowances,
            [0, STREAM_CAP],
            "a plug that mirrors urgencies gives the budget to the least urgent stream"
        );
        assert_eq!(pulled, [(background, STREAM_CAP)]);
    }

    /// Opens four streams of class 1 on a server whose streams `P` orders, with stream windows of
    /// 10,000 bytes: `first`, sequential at urgency 1 with 1,000 bytes staged; `full` and `free`,
    /// incremental at urgency 2, `full` with more stream credit and 60,000 bytes staged, its room
    /// cut to 5,536 by the per-stream cap, and `free` pull-ready without staged bytes; and
    /// `behind`, sequential at urgency 5 and pull-ready. Returns the state and the streams in that
    /// order.
    fn behind_an_incremental_bucket<P: Prioritizer>() -> (StreamState<P>, [StreamId; 4]) {
        let config = TransportConfig::builder()
            .build()
            .expect("a valid transport config");
        let mut s = StreamState::<P>::new(Side::Server, &config, PagePool::new());
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 24),
            initial_max_stream_data_uni: VarInt::from_u32(10_000),
            initial_max_streams_uni: VarInt::from_u32(4),
            ..TransportParameters::default()
        })
        .unwrap();
        let ids = [(1, false), (2, true), (2, true), (5, false)].map(|(urgency, incremental)| {
            let order = SendOrder {
                urgency,
                incremental,
                ..PEER_ORDER
            };
            s.open(Dir::Uni, order).unwrap()
        });
        let [first, full, free, behind] = ids;
        s.on_max_stream_data(full, 1 << 20).unwrap();
        for (id, len) in [(first, 1_000), (full, 60_000)] {
            let bytes = Bytes::from(vec![0; len]);
            s.stage(id, false, |buf| buf.push(bytes)).unwrap();
        }
        for id in [free, behind] {
            s.streams.stream(id).unwrap().set_producer_pending(false);
        }
        assert_eq!(s.staged, 61_000);
        (s, ids)
    }

    /// Returns the allowances of `ids` and the pull-ready streams when the connection stages at
    /// most 91,000 bytes, 30,000 more than the streams hold.
    fn split_behind<P: Prioritizer>(
        s: &mut StreamState<P>,
        ids: [StreamId; 4],
    ) -> ([u64; 4], Vec<(StreamId, u64)>) {
        let budget = 91_000;
        let allowances = ids.map(|id| s.allowance(id, budget));
        s.collect_pull_ready(budget);
        let pulled = (0..).map_while(|index| s.pulled(index)).collect();
        (allowances, pulled)
    }

    #[test]
    fn mvfst_order_leaves_a_later_bucket_what_the_rooms_of_an_incremental_bucket_leave() {
        // 30,000 bytes are free. `first` takes its room, 9,000, and 21,000 reach the incremental
        // bucket, whose two peers, holding 60,000, are entitled to 40,500 each: `full` already
        // holds more and gets an allowance of 0, and `free` gets its room, 10,000.
        let (mut s, ids) = behind_an_incremental_bucket::<FairShare>();
        let [_, _, free, behind] = ids;
        let (allowances, pulled) = split_behind(&mut s, ids);
        // The byte-fair plug passes on what its incremental peers do not take: 11,000.
        assert_eq!(allowances, [9_000, 0, 10_000, 10_000], "FairShare");
        assert_eq!(pulled, [(free, 10_000), (behind, 10_000)], "FairShare");
        s.streams.assert_indexed();

        // The counter split passes on what the incremental peers' rooms leave: 21,000 less
        // 5,536 and 10,000, whatever the peers take.
        let (mut s, ids) = behind_an_incremental_bucket::<MvfstOrder>();
        let [_, _, free, behind] = ids;
        let (allowances, pulled) = split_behind(&mut s, ids);
        assert_eq!(allowances, [9_000, 0, 10_000, 5_464], "MvfstOrder");
        assert_eq!(pulled, [(free, 10_000), (behind, 5_464)], "MvfstOrder");
        s.streams.assert_indexed();
    }

    #[test]
    fn commits_of_incremental_peers_leave_the_default_split_alone() {
        let mut s = state();
        s.on_peer_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1 << 20),
            initial_max_stream_data_uni: VarInt::from_u32(1 << 20),
            initial_max_streams_uni: VarInt::from_u32(2),
            ..TransportParameters::default()
        })
        .unwrap();
        let order = SendOrder {
            incremental: true,
            ..PEER_ORDER
        };
        let ids = [(); 2].map(|()| s.open(Dir::Uni, order).unwrap());
        for id in ids {
            let bytes = Bytes::from(vec![0; 20_000]);
            s.stage(id, false, |buf| buf.push(bytes)).unwrap();
        }
        s.streams.assert_indexed();
        census::reset();
        // Ten packets, each carrying a full datagram of one peer, taking turns.
        for packet in 0..10u64 {
            let id = ids[(packet % 2) as usize];
            let offset = packet / 2 * 1200;
            s.on_sealed(&[SentFrame::Stream {
                id,
                offset,
                len: 1200,
                fin: false,
                retx: false,
            }]);
        }
        let counted = census::read();
        assert_eq!(
            (counted.share_rekeys, counted.reshares),
            (0, 0),
            "a commit moves an incremental peer in the wire order only"
        );
        s.streams.assert_indexed();
    }

    /// Hands `s` one-byte STREAM frames for stream `id` at offsets 2, 4, ..., `2 * ranges`, each
    /// with a gap before it, so that the stream holds `ranges` out-of-order ranges.
    fn out_of_order(s: &mut StreamState, id: StreamId, ranges: usize) -> Result<(), ConnError> {
        let now = test_epoch();
        let srtt = Duration::from_millis(20);
        for k in 1..=ranges as u64 {
            s.on_stream_frame(id, 2 * k, b"x", false, now, srtt)?;
        }
        Ok(())
    }

    #[test]
    fn a_1025th_out_of_order_range_on_a_stream_closes_with_internal_error() {
        let mut s = state();
        let id = StreamId::new(Side::Client, Dir::Bi, 0).unwrap();
        out_of_order(&mut s, id, MAX_RANGES).unwrap();
        let (now, srtt) = (test_epoch(), Duration::from_millis(20));
        let past = 2 * (MAX_RANGES as u64 + 1);
        let err = s
            .on_stream_frame(id, past, b"x", false, now, srtt)
            .unwrap_err();
        assert_eq!(
            err.code,
            TransportErrorCode::INTERNAL_ERROR,
            "reaching a stream's range limit is a local error, as in mvfst"
        );
    }

    #[test]
    fn an_8193rd_out_of_order_range_on_a_connection_closes_with_internal_error() {
        let mut s = state();
        let bidi = |index| StreamId::new(Side::Client, Dir::Bi, index).unwrap();
        // Streams at their own limit fill the connection's, and one more range on another stream
        // passes it.
        let full = (MAX_CONN_RANGES / MAX_RANGES) as u64;
        for index in 0..full {
            out_of_order(&mut s, bidi(index), MAX_RANGES).unwrap();
        }
        assert_eq!(s.ranges, MAX_CONN_RANGES);
        let err = out_of_order(&mut s, bidi(full), 1).unwrap_err();
        assert_eq!(
            err.code,
            TransportErrorCode::INTERNAL_ERROR,
            "reaching the connection's range limit is a local error, as in mvfst"
        );
    }
}
