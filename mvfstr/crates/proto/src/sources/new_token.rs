/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The NEW_TOKEN frame a server sends once its handshake is done (RFC 9000), part of the Control
//! source. A lost frame goes again with the same token until the peer acknowledges it, and the
//! token is freed then.

use mvfstr_wire::Frame;
use mvfstr_wire::Full;
use mvfstr_wire::PacketWriter;

use super::FrameSource;
use super::SendCx;
use super::delivery::Delivery;
use crate::recovery::Space;
use crate::recovery::sent::ControlKind;
use crate::recovery::sent::SentFrame;
use crate::transmit::admission::Class;

/// The NEW_TOKEN frame's token and its delivery.
#[derive(Debug)]
pub(crate) struct NewTokenSource {
    /// The token, until the peer acknowledges a frame that carried it.
    token: Option<Box<[u8]>>,
    state: Delivery,
}

impl NewTokenSource {
    /// Creates a source with nothing to send.
    pub(crate) fn new() -> Self {
        Self {
            token: None,
            state: Delivery::Idle,
        }
    }

    /// Queues a NEW_TOKEN frame carrying `token`.
    pub(crate) fn send(&mut self, token: Box<[u8]>) {
        self.token = Some(token);
        self.state = Delivery::Pending;
    }

    /// Returns whether the frame waits to be sent.
    #[inline]
    pub(crate) fn is_pending(&self) -> bool {
        self.state == Delivery::Pending
    }

    /// Records that a packet carrying the frame was acknowledged, and frees the token.
    pub(crate) fn on_acked(&mut self) {
        self.token = None;
        self.state = Delivery::Delivered;
    }

    /// Records that a packet carrying the frame was lost or not sealed, and returns whether the
    /// frame became pending again.
    pub(crate) fn on_lost(&mut self) -> bool {
        let in_flight = self.state == Delivery::InFlight;
        if in_flight {
            self.state = Delivery::Pending;
        }
        in_flight
    }

    /// Returns the token and its delivery state.
    #[cfg(test)]
    pub(crate) fn state(&self) -> (Option<&[u8]>, Delivery) {
        (self.token.as_deref(), self.state)
    }
}

impl FrameSource for NewTokenSource {
    type Cand = ();

    fn next(&self, cx: &SendCx<'_>) -> Option<(Class, ())> {
        (cx.space == Space::Data && self.state == Delivery::Pending).then_some((Class::Control, ()))
    }

    fn min_len(&self, _cand: (), _cx: &SendCx<'_>) -> usize {
        self.token
            .as_deref()
            .map_or(0, |token| Frame::NewToken { token }.encoded_len())
    }

    fn write(
        &mut self,
        _cand: (),
        w: &mut PacketWriter<'_>,
        cx: &mut SendCx<'_>,
    ) -> Result<(), Full> {
        let token = self.token.as_deref().ok_or(Full)?;
        w.frame(&Frame::NewToken { token }).map_err(|_| Full)?;
        self.state = Delivery::InFlight;
        cx.sent.push(SentFrame::Control {
            kind: ControlKind::NewToken,
            key: 0,
            value: 0,
        });
        Ok(())
    }
}
