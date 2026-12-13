/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The connection's side of the stream API: the methods [`StreamMut`](crate::StreamMut) calls,
//! which supply the connection's clock, RTT and congestion window to the stream state.

use bytes::Bytes;
use mvfstr_wire::StreamId;
use roxygen_bufqueue::BufQueue;

use super::Connection;
use crate::AppCode;
use crate::CreditDue;
use crate::MvfstOrder;
use crate::Prioritizer;
use crate::SendError;
use crate::SendOrder;
use crate::StreamError;
use crate::StreamSendCounts;
use crate::streams::conn::staging_budget;
use crate::streams::send_buf::SendBuffer;
use crate::streams::state::SendState;

impl<P: Prioritizer> Connection<P> {
    /// Returns the bytes the connection may stage on all its streams, from its congestion window.
    pub(super) fn staging_budget(&self) -> u64 {
        staging_budget(self.cc.cwnd())
    }

    /// Marks `Writable` on the streams of refused push senders whose allowance is back, after a
    /// receive batch (credit, acknowledgments) or a transmit attempt (staged bytes sent).
    pub(super) fn wake_writable(&mut self) {
        let budget = self.staging_budget();
        self.sources.streams.wake_writable(budget);
    }

    /// Returns stream `id`'s allowance: the bytes it may stage now.
    pub(crate) fn stream_allowance(&self, id: StreamId) -> u64 {
        self.sources.streams.allowance(id, self.staging_budget())
    }

    /// Stages the longest prefix of `data` that stream `id`'s allowance takes and returns its
    /// length.
    pub(crate) fn stream_send(
        &mut self,
        id: StreamId,
        data: &mut Bytes,
    ) -> Result<usize, SendError> {
        let budget = self.staging_budget();
        self.sources.streams.send(id, data, budget)
    }

    /// Stages a header and a shared payload on stream `id`, both or neither.
    pub(crate) fn stream_send_parts(
        &mut self,
        id: StreamId,
        header: Bytes,
        shared: Bytes,
    ) -> Result<(), SendError> {
        let budget = self.staging_budget();
        self.sources.streams.send_parts(id, header, shared, budget)
    }

    /// Ends stream `id`'s send half.
    pub(crate) fn stream_finish(&mut self, id: StreamId) -> Result<(), SendError> {
        self.sources.streams.finish(id)
    }

    /// Abandons stream `id`'s send half with RESET_STREAM carrying `code`, counted under the
    /// code the frame carries.
    pub(crate) fn stream_reset(&mut self, id: StreamId, code: AppCode) -> Result<(), SendError> {
        let sent = self.sources.streams.reset(id, code)?;
        self.counters.local_resets.add(sent);
        Ok(())
    }

    /// Resets stream `id`'s send half with RESET_STREAM_AT carrying `code` and `reliable_size`,
    /// counted as [`stream_reset`](Self::stream_reset) counts.
    pub(crate) fn stream_reset_at(
        &mut self,
        id: StreamId,
        code: AppCode,
        reliable_size: u64,
    ) -> Result<(), SendError> {
        let supported = self.peer_reset_stream_at();
        let sent = self
            .sources
            .streams
            .reset_at(id, code, reliable_size, supported)?;
        self.counters.local_resets.add(sent);
        Ok(())
    }

    /// Requests that the peer stop sending on stream `id` with `code`, and drops its ingress.
    pub(crate) fn stream_stop_sending(
        &mut self,
        id: StreamId,
        code: AppCode,
    ) -> Result<(), StreamError> {
        let srtt = self.recovery.rtt().smoothed();
        self.sources.streams.stop_sending(id, code, self.now, srtt)
    }

    /// Moves stream `id` to `order` in the wire order.
    pub(crate) fn stream_set_order(&mut self, id: StreamId, order: SendOrder) {
        let streams = &mut self.sources.streams.streams;
        let Some(stream) = streams.get(id) else {
            return;
        };
        // At the order it has, the stream is where its last reindex left it, alone mark included,
        // and another reindex would change nothing.
        if stream.order() == order {
            return;
        }
        let slot = stream.slot();
        if let Some(mut stream) = streams.by_slot(slot) {
            stream.set_order(order);
        }
    }

    /// Marks stream `id`'s producer pending or ready.
    pub(crate) fn stream_set_producer_pending(&mut self, id: StreamId, pending: bool) {
        if let Some(mut stream) = self.sources.streams.streams.stream(id) {
            stream.set_producer_pending(pending);
        }
    }

    /// Tracks `offset` on stream `id`, for a `Progress` edge once every byte below it is
    /// acknowledged.
    pub(crate) fn stream_track(&mut self, id: StreamId, offset: u64) -> Result<(), SendError> {
        self.sources.streams.track(id, offset)
    }

    /// Arms stream `id` for a `CreditRaised` edge once its send credit limit is above `limit`.
    pub(crate) fn stream_notify_credit_above(
        &mut self,
        id: StreamId,
        limit: u64,
    ) -> Result<(), SendError> {
        self.sources.streams.notify_credit_above(id, limit)
    }

    /// Returns the peer's absolute limit on stream `id`'s send half, or zero without one.
    pub(crate) fn stream_credit_limit(&self, id: StreamId) -> u64 {
        self.sources.streams.credit_limit(id)
    }

    /// Asks for a `Sent` edge on stream `id` once every byte below `offset` is sent.
    pub(crate) fn stream_track_sent(&mut self, id: StreamId, offset: u64) -> Result<(), SendError> {
        self.sources.streams.track_sent(id, offset)
    }

    /// Returns stream `id`'s send buffer, if it has a send half here.
    pub(crate) fn stream_send_buf(&self, id: StreamId) -> Option<&SendBuffer> {
        self.sources.streams.send_buf(id)
    }

    /// Returns what stream `id`'s send half counted, if it has one here.
    pub(crate) fn stream_send_counts(&self, id: StreamId) -> Option<StreamSendCounts> {
        self.sources.streams.send_counts(id)
    }

    /// Returns the state of stream `id`'s send half, if it has one here.
    pub(crate) fn stream_send_state(&self, id: StreamId) -> Option<SendState> {
        self.sources
            .streams
            .streams
            .get(id)
            .and_then(|stream| stream.send_state())
    }

    /// Returns stream `id`'s readable bytes.
    pub(crate) fn stream_readable(&self, id: StreamId) -> &BufQueue {
        self.sources.streams.readable(id)
    }

    /// Returns whether stream `id`'s peer FIN and every byte before it arrived.
    pub(crate) fn stream_peer_finished(&self, id: StreamId) -> bool {
        self.sources.streams.peer_finished(id)
    }

    /// Consumes `n` of stream `id`'s readable bytes.
    pub(crate) fn stream_consume(
        &mut self,
        id: StreamId,
        n: usize,
    ) -> Result<CreditDue, StreamError> {
        let srtt = self.recovery.rtt().smoothed();
        self.sources.streams.consume(id, n, self.now, srtt)
    }
}

impl Connection<MvfstOrder> {
    /// Stages a header and a shared payload on stream `id`, both or neither, against the
    /// allowance its sender carries, and takes the staged bytes off it.
    pub(crate) fn stream_send_parts_within(
        &mut self,
        id: StreamId,
        allowance: &mut usize,
        header: Bytes,
        shared: Bytes,
    ) -> Result<(), SendError> {
        let budget = self.staging_budget();
        let mut carried = u64::try_from(*allowance).unwrap_or(u64::MAX);
        let staged =
            self.sources
                .streams
                .send_parts_within(id, &mut carried, header, shared, budget);
        *allowance = usize::try_from(carried).unwrap_or(usize::MAX);
        staged
    }
}
