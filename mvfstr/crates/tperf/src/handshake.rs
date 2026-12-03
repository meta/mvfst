/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Handshake mode, under `--handshakes`, which measures what a connection's handshake costs on the
//! server. The client makes its connections one after another; each opens one bidirectional
//! stream, sends a request of [`MESSAGE_LEN`] bytes and its FIN, and closes with no error once the
//! server's answer of as many bytes and its FIN has arrived and the handshake is confirmed, by
//! when the server's session ticket has arrived too. The server opens no stream of its own and
//! answers every request.
//!
//! A full handshake runs with resumption off. A resumed or 0-RTT one keeps the session tickets of
//! the client's earlier connections, the first of which is a warm-up that fetches a ticket and is
//! not counted; a 0-RTT one also sends its request in 0-RTT.

use std::fmt::Debug;
use std::sync::mpsc;
use std::task::Context;
use std::task::Poll;

use mvfstr_driver::Conn;
use mvfstr_driver::ConnInfo;
use mvfstr_driver::QuicApplication;
use mvfstr_driver::QuicSession;
use mvfstr_driver::Refusal;
use mvfstr_driver::SendSink;
use mvfstr_proto::AppCode;
use mvfstr_proto::Bytes;
use mvfstr_proto::CloseReason;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::Dir;
use mvfstr_proto::SendOrder;
use mvfstr_proto::StreamId;
use mvfstr_proto::StreamReady;

use crate::flags::HandshakeKind;

/// The length of the client's request and of the server's answer.
pub(crate) const MESSAGE_LEN: usize = 64;

/// The bytes of a request and of an answer.
static MESSAGE: [u8; MESSAGE_LEN] = [0; MESSAGE_LEN];

/// Returns a request or an answer.
pub(crate) fn message() -> Bytes {
    Bytes::from_static(&MESSAGE)
}

/// The wire order of the request's stream, the connection's only one.
const ORDER: SendOrder = SendOrder {
    class: 1,
    urgency: 3,
    incremental: false,
    order: 0,
};

/// What a handshake client's connection reports to the thread running the client.
#[derive(Debug)]
pub(crate) enum HandshakeOutcome {
    /// The answer arrived, the handshake is confirmed, and the client closed the connection.
    Answered(Handshake),
    /// The connection closed before then.
    Closed(CloseReason),
    /// The connection could not start.
    NotStarted(String),
    /// The connection is drained.
    Drained,
}

/// What one connection's handshake negotiated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Handshake {
    /// Whether it resumed a session.
    pub(crate) resumed: bool,
    /// Whether the request went in 0-RTT and the server accepted it.
    pub(crate) early_accepted: bool,
    /// The key exchange group.
    pub(crate) group: Option<rustls::NamedGroup>,
    /// The cipher suite.
    pub(crate) suite: Option<rustls::CipherSuite>,
}

/// The client application of handshake mode; it only opens connections.
#[derive(Debug)]
pub(crate) struct HandshakeApp;

impl QuicApplication for HandshakeApp {
    type Session = HandshakeSession;

    fn accept(
        &mut self,
        _info: &ConnInfo,
        _options: &mut ConnOptions,
    ) -> Result<HandshakeSession, Refusal> {
        Err(Refusal::Refuse)
    }
}

/// One connection of a handshake client.
#[derive(Debug)]
pub(crate) struct HandshakeSession {
    outcomes: mpsc::Sender<HandshakeOutcome>,
    /// The stream of the request, once opened; a server that rejects early data discards it.
    stream: Option<StreamId>,
    /// Whether the request went in 0-RTT.
    early: bool,
    /// Whether the server accepted the request's early data.
    early_accepted: bool,
    /// The answer's bytes that have arrived.
    answer: usize,
    /// Whether the answer's FIN has arrived.
    answered: bool,
    /// Whether the handshake is confirmed.
    confirmed: bool,
    /// Whether the outcome has been reported.
    reported: bool,
}

impl HandshakeSession {
    /// Creates a connection that reports to `outcomes`.
    pub(crate) fn new(outcomes: mpsc::Sender<HandshakeOutcome>) -> Self {
        Self {
            outcomes,
            stream: None,
            early: false,
            early_accepted: false,
            answer: 0,
            answered: false,
            confirmed: false,
            reported: false,
        }
    }

    /// Opens the request's stream and queues the request and its FIN.
    fn request(&mut self, conn: &mut Conn<'_>) {
        let Ok(id) = conn.open_stream(Dir::Bi, ORDER) else {
            return;
        };
        let Ok(mut stream) = conn.stream(id) else {
            return;
        };
        let mut request = message();
        if stream.send(&mut request).is_ok() && request.is_empty() && stream.finish().is_ok() {
            self.stream = Some(id);
        }
    }

    /// Closes the connection and reports its handshake once the answer has arrived and the
    /// handshake is confirmed; a connection whose answer is not the server's [`MESSAGE_LEN`]
    /// bytes closes with an application error of 1 and reports that.
    fn close_if_done(&mut self, conn: &mut Conn<'_>) {
        if self.reported || !self.answered || !self.confirmed {
            return;
        }
        self.reported = true;
        let now = conn.now();
        if self.answer != MESSAGE_LEN {
            let reason = Bytes::from(format!("an answer of {} bytes", self.answer));
            conn.close(now, AppCode::from_u32(1), reason.clone());
            let _ = self
                .outcomes
                .send(HandshakeOutcome::Closed(CloseReason::Application {
                    code: AppCode::from_u32(1),
                    reason,
                }));
            return;
        }
        conn.close(now, AppCode::from_u32(0), Bytes::new());
        let info = conn.tls_info();
        let _ = self.outcomes.send(HandshakeOutcome::Answered(Handshake {
            resumed: info.as_ref().is_some_and(|info| info.resumed),
            early_accepted: self.early_accepted,
            group: info.as_ref().and_then(|info| info.group),
            suite: info.and_then(|info| info.suite),
        }));
    }
}

impl QuicSession for HandshakeSession {
    fn on_event(&mut self, conn: &mut Conn<'_>, event: ConnEvent) {
        match event {
            ConnEvent::EarlyDataWritable => {
                self.request(conn);
                self.early = self.stream.is_some();
            }
            ConnEvent::EarlyData { accepted } => {
                self.early_accepted = accepted && self.early;
                if !accepted {
                    self.stream = None;
                }
            }
            ConnEvent::Connected if self.stream.is_none() => self.request(conn),
            ConnEvent::Confirmed => {
                self.confirmed = true;
                self.close_if_done(conn);
            }
            ConnEvent::Closed { reason, .. } if !self.reported => {
                self.reported = true;
                let _ = self.outcomes.send(HandshakeOutcome::Closed(reason));
            }
            ConnEvent::Drained => {
                let _ = self.outcomes.send(HandshakeOutcome::Drained);
            }
            _ => {}
        }
    }

    fn on_stream(&mut self, conn: &mut Conn<'_>, id: StreamId, ready: StreamReady) {
        if self.stream != Some(id) {
            return;
        }
        if let Ok(mut stream) = conn.stream(id) {
            let len = stream.readable().chain_length();
            if len > 0 && stream.consume(len).is_ok() {
                self.answer += len;
            }
        }
        if ready == StreamReady::Finished {
            self.answered = true;
        }
        self.close_if_done(conn);
    }

    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        _id: StreamId,
        _sink: &mut SendSink<'_>,
    ) -> Poll<()> {
        Poll::Pending
    }

    fn poll_session(&mut self, _cx: &mut Context<'_>, _conn: &mut Conn<'_>) -> Poll<()> {
        Poll::Pending
    }
}

/// What a handshake client's measured connections did, for its summary line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HandshakeTally {
    kind: HandshakeKind,
    /// The connections made before the measured ones.
    warmup: u32,
    connections: u64,
    resumed: u64,
    early_accepted: u64,
    group: Agreed,
    suite: Agreed,
}

/// What every measured connection negotiated: nothing yet, one value, or several.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Agreed {
    Nothing,
    One(String),
    Mixed,
}

impl Agreed {
    /// Adds what one more connection negotiated.
    fn add(&mut self, value: Option<impl Debug>) {
        let value = value.map_or_else(|| "none".to_owned(), |value| format!("{value:?}"));
        *self = match std::mem::replace(self, Agreed::Nothing) {
            Agreed::Nothing => Agreed::One(value),
            Agreed::One(one) if one == value => Agreed::One(one),
            _ => Agreed::Mixed,
        };
    }

    fn as_str(&self) -> &str {
        match self {
            Agreed::Nothing => "none",
            Agreed::One(value) => value,
            Agreed::Mixed => "mixed",
        }
    }
}

impl HandshakeTally {
    /// Creates the tally of a client whose measured handshakes are of `kind`, after `warmup`
    /// connections.
    pub(crate) fn new(kind: HandshakeKind, warmup: u32) -> Self {
        Self {
            kind,
            warmup,
            connections: 0,
            resumed: 0,
            early_accepted: 0,
            group: Agreed::Nothing,
            suite: Agreed::Nothing,
        }
    }

    /// Counts a measured connection's handshake.
    pub(crate) fn add(&mut self, handshake: &Handshake) {
        self.connections += 1;
        self.resumed += u64::from(handshake.resumed);
        self.early_accepted += u64::from(handshake.early_accepted);
        self.group.add(handshake.group);
        self.suite.add(handshake.suite);
    }

    /// Returns the client's summary line: the kind, the measured connections and the warm-up
    /// ones, how many measured ones resumed and had their 0-RTT request accepted, and the group
    /// and suite they negotiated, `mixed` if they differ.
    pub(crate) fn line(&self) -> String {
        let kind = match self.kind {
            HandshakeKind::Full => "full",
            HandshakeKind::Resumed => "resumed",
            HandshakeKind::ZeroRtt => "zero_rtt",
        };
        format!(
            "tperf_handshake_summary kind={kind} connections={} warmup={} resumed={} \
             early_accepted={} group={} suite={}",
            self.connections,
            self.warmup,
            self.resumed,
            self.early_accepted,
            self.group.as_str(),
            self.suite.as_str(),
        )
    }
}

/// What a server in handshake mode counted over the connections it served.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HandshakeServerTally {
    /// The connections the server served.
    pub(crate) conns: u64,
    /// The connections whose early data the server accepted.
    pub(crate) zero_rtt_accepted: u64,
    /// The connections whose early data the server's app-token check refused.
    pub(crate) zero_rtt_rejected: u64,
    /// The packets the connections kept until they could open them: those that waited for keys
    /// from the TLS host, and the 0-RTT packets that waited for the server's decision on early
    /// data. The driver does not count the 0-RTT ones apart, so they show only as what a server
    /// that makes 0-RTT handshakes keeps beyond one that makes as many resumed handshakes.
    pub(crate) buffered_for_keys: u64,
    /// The 0-RTT datagrams the endpoint kept for connections it did not know yet.
    pub(crate) zero_rtt_buffered: u64,
}

impl HandshakeServerTally {
    /// Returns the server's summary line in handshake mode: these counts, and the packets kept
    /// for their keys per connection, 0-RTT ones included.
    pub(crate) fn line(&self) -> String {
        let per_conn = if self.conns == 0 {
            0.0
        } else {
            self.buffered_for_keys as f64 / self.conns as f64
        };
        format!(
            "tperf_handshake_server_summary conns={} zero_rtt_accepted={} zero_rtt_rejected={} \
             buffered_for_keys={} buffered_per_conn={per_conn:.3} zero_rtt_buffered={}",
            self.conns,
            self.zero_rtt_accepted,
            self.zero_rtt_rejected,
            self.buffered_for_keys,
            self.zero_rtt_buffered,
        )
    }
}
