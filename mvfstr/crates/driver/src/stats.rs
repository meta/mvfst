/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The driver's QUIC stats, for the names of mvfst's `QuicTransportStatsCallback`: what its
//! connections, its endpoint and its server socket counted, handed over by
//! [`EndpointHandle::take_stats`](crate::EndpointHandle::take_stats).
//!
//! The driver counts in one [`StatsBlock`]. A connection's [`ConnCounters`] are harvested into it
//! inside the unit of work that touches it: by transport work that is its first touch since the
//! last take or empties its bytes in flight; at the end of its session's turn when that is its
//! first touch since the last take, or leaves it holding counts and no bytes in flight, which takes
//! the streams the turn reaps after the acknowledgment that emptied them; and when it is freed or
//! torn down. Any other touch marks the connection in a bit set if it may hold counts: with bytes
//! in flight, without looking, since the acknowledgment that empties them harvests it; without
//! bytes in flight, if it holds counts, as after any transmit attempt, which counts its scans, so
//! a connection that goes quiet is marked by its last attempt. A take harvests up to
//! [`IDLE_HARVESTS`] of the marked connections that no touch has harvested since the take before,
//! from the slot where the last take stopped. So a count reaches the next take if a harvest of its
//! connection follows it before then. Otherwise it reaches the take after: the connection's first
//! touch after the next take harvests it, and if no touch comes before the take after, that take
//! does, or a later one while more than [`IDLE_HARVESTS`] connections wait, one take later for each
//! [`IDLE_HARVESTS`] of them.
//! Each touch that transport work makes also writes the connection's smoothed RTT, bytes in
//! flight and bandwidth estimate into a dense side array indexed by slot, which a take reads whole,
//! 12 bytes a connection, for the samples.

use std::cell::Cell;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_io::SendError;
use mvfstr_io::TxCounters;
use mvfstr_proto::AppCode;
use mvfstr_proto::CID_ATTEMPTS;
use mvfstr_proto::CloseReason;
use mvfstr_proto::CongestionControl;
use mvfstr_proto::ConnCounters;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::Connection;
use mvfstr_proto::EndpointCounters;
use mvfstr_proto::INITIAL_VERSIONS;
use mvfstr_proto::Initiator;
use mvfstr_proto::PacketDrop;
use mvfstr_proto::RecvSummary;
use mvfstr_proto::ResetCodes;
use mvfstr_proto::Side;
use mvfstr_proto::StatelessKind;
use mvfstr_proto::Stop;
use mvfstr_proto::TransportErrorCode;
use mvfstr_proto::TxOutcome;
use mvfstr_proto::VarInt;

use crate::MeteredPhase;
use crate::PhaseTotals;
use crate::turn::add_buckets;

/// The code of a connection's close as mvfst's `QuicErrorCode` carries it: what a close is counted
/// under, and what a host's close command asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CloseCode {
    /// A transport error code (`TransportErrorCode`).
    Transport(u64),
    /// An application error code (`ApplicationErrorCode`).
    Application(u64),
    /// One of mvfst's local error codes (`LocalErrorCode`).
    Local(u64),
}

impl CloseCode {
    /// `LocalErrorCode::SHUTTING_DOWN`, which mvfst's worker closes its connections with as it
    /// shuts down.
    pub const SHUTTING_DOWN: CloseCode = CloseCode::Local(0x4000_0005);
    /// `LocalErrorCode::INTERNAL_ERROR`.
    pub const INTERNAL_ERROR: CloseCode = CloseCode::Local(0x4000_000e);
    /// `LocalErrorCode::CONNECTION_RESET`: a stateless reset ended the connection.
    pub const CONNECTION_RESET: CloseCode = CloseCode::Local(0x4000_0014);
    /// `LocalErrorCode::IDLE_TIMEOUT`.
    pub const IDLE_TIMEOUT: CloseCode = CloseCode::Local(0x4000_0015);
    /// `LocalErrorCode::CONNECTION_ABANDONED`, which mvfst closes with once its probe timeouts run
    /// out.
    pub const CONNECTION_ABANDONED: CloseCode = CloseCode::Local(0x4000_0019);
    /// `LocalErrorCode::NEW_VERSION_NEGOTIATED`, which an mvfst client closes with when the
    /// server's Version Negotiation lists no version it offered.
    pub const NEW_VERSION_NEGOTIATED: CloseCode = CloseCode::Local(0x4000_000a);

    /// Returns the code mvfst reports a connection's `Closed` event under: the code of the
    /// CONNECTION_CLOSE sent or received, or for a close without one, the local error mvfst
    /// closes with in the same case.
    pub fn of_close(reason: &CloseReason, initiator: Initiator) -> CloseCode {
        match reason {
            CloseReason::Transport { code, .. } => CloseCode::Transport(code.into_inner()).folded(),
            CloseReason::Application { code, .. } => CloseCode::Application(code.0.into_inner()),
            CloseReason::NoCommonVersion => CloseCode::NEW_VERSION_NEGOTIATED,
            CloseReason::Silent => match initiator {
                Initiator::IdleTimeout => CloseCode::IDLE_TIMEOUT,
                Initiator::StatelessReset => CloseCode::CONNECTION_RESET,
                Initiator::PtoLimit => CloseCode::CONNECTION_ABANDONED,
                Initiator::Internal => CloseCode::INTERNAL_ERROR,
                Initiator::Local | Initiator::Peer => CloseCode::SHUTTING_DOWN,
            },
        }
    }

    /// Closes `conn` as mvfst closes a connection with this code: with a CONNECTION_CLOSE that
    /// carries an application or transport code and `reason`; at once and without sending for a
    /// stateless reset or an abandoned connection; and for any other local code, with an
    /// INTERNAL_ERROR CONNECTION_CLOSE that carries mvfst's "Internal error" instead of `reason`.
    pub(crate) fn close(self, conn: &mut Connection, now: Instant, reason: Bytes) {
        match self {
            CloseCode::Application(code) => conn.close(now, AppCode(varint(code)), reason),
            CloseCode::Transport(code) => {
                conn.close_transport(now, TransportErrorCode::new(varint(code)), reason);
            }
            CloseCode::CONNECTION_RESET | CloseCode::CONNECTION_ABANDONED => conn.abort(),
            CloseCode::Local(_) => conn.close_transport(
                now,
                TransportErrorCode::INTERNAL_ERROR,
                Bytes::from_static(LOCAL_CLOSE_REASON),
            ),
        }
    }

    /// Returns the code a close with this code counts under: CRYPTO_ERROR for each code of its
    /// range, which a TLS alert maps into, and this code otherwise.
    fn folded(self) -> CloseCode {
        match self {
            CloseCode::Transport(CRYPTO_ERROR..=CRYPTO_ERROR_MAX) => {
                CloseCode::Transport(CRYPTO_ERROR)
            }
            code => code,
        }
    }

    /// Returns whether a close the host asked for with this code is the one `reason` and
    /// `initiator` describe, as [`close`](Self::close) makes it.
    fn caused(self, reason: &CloseReason, initiator: Initiator) -> bool {
        if initiator != Initiator::Local {
            return false;
        }
        match (self, reason) {
            (CloseCode::Application(code), CloseReason::Application { code: sent, .. }) => {
                varint(code) == sent.0
            }
            (CloseCode::Transport(code), CloseReason::Transport { code: sent, .. }) => {
                TransportErrorCode::new(varint(code)) == *sent
            }
            (
                CloseCode::CONNECTION_RESET | CloseCode::CONNECTION_ABANDONED,
                CloseReason::Silent,
            ) => true,
            (CloseCode::Local(_), CloseReason::Transport { code, .. }) => {
                *code == TransportErrorCode::INTERNAL_ERROR
            }
            _ => false,
        }
    }
}

/// The reason phrase of mvfst's CONNECTION_CLOSE for a local error code.
const LOCAL_CLOSE_REASON: &[u8] = b"Internal error";

/// `TransportErrorCode::CRYPTO_ERROR`, the first of the range a TLS alert maps into.
const CRYPTO_ERROR: u64 = 0x100;
/// The last code of that range.
const CRYPTO_ERROR_MAX: u64 = 0x1ff;

/// Returns `code` as a variable-length integer, the largest one if it does not fit.
fn varint(code: u64) -> VarInt {
    VarInt::from_u64(code).unwrap_or(VarInt::MAX)
}

/// Counts by [`CloseCode`]: up to [`CAPACITY`](Self::CAPACITY) codes in the order they first
/// came, and one count of the events whose codes came after them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeCounts {
    codes: [CloseCode; Self::CAPACITY],
    counts: [u64; Self::CAPACITY],
    len: usize,
    overflow: u64,
}

impl CodeCounts {
    /// The most codes counted apart.
    pub const CAPACITY: usize = 48;

    /// Returns each code counted apart with its count, in the order the codes first came.
    pub fn iter(&self) -> impl Iterator<Item = (CloseCode, u64)> + '_ {
        self.codes[..self.len]
            .iter()
            .copied()
            .zip(self.counts[..self.len].iter().copied())
    }

    /// Returns the count of `code` if it is counted apart, and 0 otherwise.
    pub fn get(&self, code: CloseCode) -> u64 {
        self.iter()
            .find(|&(counted, _)| counted == code)
            .map_or(0, |(_, count)| count)
    }

    /// Returns the count of the events whose codes came after [`CAPACITY`](Self::CAPACITY)
    /// others.
    pub fn overflow(&self) -> u64 {
        self.overflow
    }

    /// Returns the count of every event, the overflow included.
    pub fn total(&self) -> u64 {
        self.counts[..self.len].iter().sum::<u64>() + self.overflow
    }

    /// Counts one event with `code`.
    fn add(&mut self, code: CloseCode) {
        self.add_n(code, 1);
    }

    /// Counts `n` events with `code`.
    fn add_n(&mut self, code: CloseCode, n: u64) {
        if let Some(index) = self.codes[..self.len].iter().position(|&c| c == code) {
            self.counts[index] += n;
        } else if self.len < Self::CAPACITY {
            self.codes[self.len] = code;
            self.counts[self.len] = n;
            self.len += 1;
        } else {
            self.overflow += n;
        }
    }
}

impl Default for CodeCounts {
    fn default() -> Self {
        Self {
            codes: [CloseCode::Transport(0); Self::CAPACITY],
            counts: [0; Self::CAPACITY],
            len: 0,
            overflow: 0,
        }
    }
}

/// Declares [`ConnTotals`] with one `u64` field per [`ConnCounters`] field but the replayed
/// packets, their drops, the connection's own resets and its buffered 0-RTT packets, which
/// [`StatsBlock`] counts with the others: the counts, then after `;` the high waters.
macro_rules! conn_totals {
    (
        $($(#[$doc:meta])* $field:ident,)*;
        $($(#[$high_doc:meta])* $high:ident,)*
    ) => {
        /// The [`ConnCounters`] of the driver's connections: the counts summed, and the high
        /// waters the largest. The replayed packets, their drops, the connections' own resets and
        /// their buffered 0-RTT packets are counted in [`StatsBlock::packets_processed`],
        /// [`StatsBlock::drops`], [`StatsBlock::stream_resets`] and
        /// [`StatsBlock::buffered_for_keys`].
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        #[non_exhaustive]
        pub struct ConnTotals {
            $($(#[$doc])* pub $field: u64,)*
            $($(#[$high_doc])* pub $high: u64,)*
        }

        impl ConnTotals {
            /// Adds `counters`, and returns the ones counted apart: their replayed packets, the
            /// drops among them, their own resets and their buffered 0-RTT packets.
            fn add(
                &mut self,
                counters: ConnCounters,
            ) -> (u32, [u16; PacketDrop::COUNT], ResetCodes, u32) {
                // Every field is named, so that a field added to `ConnCounters` is added here.
                let ConnCounters {
                    replayed_packets,
                    drops,
                    local_resets,
                    buffered_zero_rtt,
                    $($field,)*
                    $($high,)*
                } = counters;
                $(self.$field += u64::from($field);)*
                $(self.$high = self.$high.max(u64::from($high));)*
                (replayed_packets, drops, local_resets, buffered_zero_rtt)
            }
        }
    };
}

conn_totals! {
    /// `duplicate_packet_received`.
    duplicates,
    /// `out_of_order_packet_received`.
    out_of_order,
    /// `packet_loss`.
    lost,
    /// `packet_loss_by_timeout`.
    lost_by_time,
    /// `packet_loss_by_reordering_threshold`.
    lost_by_reorder,
    /// `packet_spurious_loss`.
    spurious_losses,
    /// `persistent_congestion`.
    persistent_congestion,
    /// `pto`.
    ptos,
    /// `packet_retransmission`.
    retransmissions,
    /// `conn_flow_control_update`.
    conn_flow_updates,
    /// `stream_flow_control_update`.
    stream_flow_updates,
    /// `conn_flow_control_blocked`.
    conn_flow_blocked,
    /// `stream_flow_control_blocked`.
    stream_flow_blocked,
    /// `streams_opened`, and `streams_open` with [`streams_closed`](Self::streams_closed).
    streams_opened,
    /// `streams_open` with [`streams_opened`](Self::streams_opened).
    streams_closed,
    /// `peer_max_bidi_streams_limit_saturated`.
    bidi_limit_saturated,
    /// `peer_max_uni_streams_limit_saturated`.
    uni_limit_saturated,
    /// `key_update_attempt_initiated`.
    key_updates_initiated,
    /// `key_update_attempt_received`.
    key_updates_received,
    /// `key_update_attempt_succeeded`.
    key_updates_succeeded,
    /// `scone_packet_sent`.
    scone_packets_sent,
    /// `path_added`.
    paths_added,
    /// `path_validation_success`.
    path_validations_succeeded,
    /// `path_validation_failure`.
    path_validations_failed,
    /// `connection_migration`.
    migrations,
    /// `zero_rtt_accepted`.
    zero_rtt_accepted,
    /// `zero_rtt_rejected`.
    zero_rtt_rejected,
    /// `new_token_issued`.
    new_tokens_issued,
    /// `ack_receive_timestamps_received_legacy`.
    ack_timestamps_legacy,
    /// `ack_receive_timestamps_received_ack_extended`.
    ack_timestamps_extended,
    /// `ack_receive_timestamps_received_draft`.
    ack_timestamps_draft,
    /// Instrumentation records skipped because they would have passed the driver's buffer cap:
    /// one per skipped write (a start or write-start record skipped with its group counts once).
    tap_overflows,
    /// Datagrams dropped unsent (`datagram_write_dropped`).
    datagram_send_dropped,
    /// Received datagrams dropped unread (`datagram_read_dropped`).
    datagram_recv_dropped,
    /// Times the AckSample bit turned on after an ACK frame had newly acknowledged an
    /// ack-eliciting packet.
    tap_late_starts,
    /// Full scans of every space and source for the start of a datagram.
    full_scans,
    /// Datagrams sent with only an ACK frame whose ACK was due at once.
    ack_only_immediate,
    /// Those whose ACK was due because enough ack-eliciting packets had arrived.
    ack_only_threshold,
    /// Those whose ACK was due because its ACK timer had passed.
    ack_only_timer,
    /// Those whose ACK was due for another reason.
    ack_only_other,
    /// Probe packets that carried only a PING.
    ping_only_probes,
    /// Received 1-RTT packets whose frames were only ACK and PADDING.
    ack_only_received,
    ;
    /// The most steps an AckSample step log held.
    tap_step_log_high_water,
}

/// What one endpoint driver counted, for mvfst's QUIC stats; the name each field feeds is in its
/// description. The counts are those since the last take.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatsBlock {
    /// UDP datagrams read from the driver's sockets, each segment of a GRO buffer counted
    /// (`packet_received`, `quic.packet_received`).
    pub datagrams_received: u64,
    /// The bytes of those datagrams (`bytes_read`).
    pub bytes_received: u64,
    /// Packets the connections processed: those of their receive batches, those a TLS host's step
    /// replayed, and those of each new connection's first datagram and of the 0-RTT datagrams the
    /// endpoint kept for it (`packet_processed`).
    pub packets_processed: u64,
    /// Packets and datagrams dropped for an mvfst `PacketDropReason` named after a
    /// [`PacketDrop`], at its [`index`](PacketDrop::index) (`packet_drop_reason_<R>`): the
    /// connections' drops, and the endpoint's malformed long headers (`PARSE_ERROR_LONG_HEADER`),
    /// unsupported versions (`INVALID_PACKET_VERSION`), Initials in datagrams under 1,200 bytes
    /// (`INVALID_PACKET_SIZE`, as mvfst drops them), datagrams the server socket's kernel cut short
    /// (`INVALID_PACKET_SIZE`, which mvfst drops without counting), datagrams from blocked source
    /// ports (`INVALID_SRC_PORT`, counted once) and long headers for unknown connection IDs too
    /// short to be a server's (`INVALID_PACKET_CID`). [`PacketDrop::IntegrityLimit`] has no mvfst
    /// reason and feeds `quic_mvfstr_integrity_limit_drop` instead.
    pub drops: [u64; PacketDrop::COUNT],
    /// Packets the connections buffered until they could open them, in their receive batches and
    /// in the datagrams the endpoint hands each new connection, and the 0-RTT packets servers kept
    /// until they decided on early data (`packet_drop_reason_PARSE_ERROR_PACKET_BUFFERED`, as
    /// mvfst counts each 0-RTT or 1-RTT packet it buffers for its keys).
    pub buffered_for_keys: u64,
    /// Datagrams for unknown connections that no other worker took, that the endpoint neither kept
    /// as 0-RTT for an unknown connection ID nor dropped past that ID's limit (which mvfst does not
    /// count either), and that have no other reason, and short headers for this worker and process
    /// whether or not their stateless reset was built (`packet_drop_reason_CONNECTION_NOT_FOUND`).
    pub connection_not_found: u64,
    /// 0-RTT datagrams the endpoint kept for connection IDs it did not know yet, until an Initial
    /// created their connection (`zero_rtt_buffered`).
    pub zero_rtt_buffered: u64,
    /// Connection IDs whose kept 0-RTT datagrams the endpoint dropped to make room for a newer
    /// ID, each once however many datagrams it held (`zero_rtt_buffered_pruned`).
    pub zero_rtt_buffered_pruned: u64,
    /// Initials that came to an endpoint that does not serve
    /// (`packet_drop_reason_WORKER_NOT_INITIALIZED`).
    pub worker_not_initialized: u64,
    /// Initials dropped because too many waited for a later turn or for another worker
    /// (`packet_drop_reason_CANNOT_MAKE_TRANSPORT`).
    pub cannot_make_transport: u64,
    /// Datagrams too short to hold a first byte (`packet_drop_reason_INVALID_PACKET_INITIAL_BYTE`).
    /// It stays 0: mvfst's read path does not pass an empty datagram on, and the driver skips
    /// empty datagrams too.
    pub invalid_packet_initial_byte: u64,
    /// Route misses for a connection ID that mvfst does not parse
    /// (`packet_drop_reason_UNKNOWN_CID_VERSION`).
    pub unknown_cid_version: u64,
    /// Route misses for another host, whether or not their stateless reset was built
    /// (`packet_drop_reason_ROUTING_ERROR_WRONG_HOST`).
    pub wrong_host: u64,
    /// Route misses for this worker in the other process, whether or not their stateless reset
    /// was built (`packet_drop_reason_CANNOT_FORWARD_DATA`).
    pub cannot_forward: u64,
    /// Client Initials by the version at the same index of [`INITIAL_VERSIONS`]
    /// (`received_client_initial_<VERSION>`).
    pub initials: [u64; INITIAL_VERSIONS.len()],
    /// Client Initials of other versions not reserved for negotiation
    /// (`received_client_initial_unknown`).
    pub initials_unknown: u64,
    /// Client Initials of versions reserved for negotiation, which count only in the total
    /// (`received_client_initial`).
    pub initials_reserved: u64,
    /// Datagrams that ended in the SCONE flow indicator after a packet, in the connections'
    /// receive batches and in the datagrams the endpoint hands each new connection
    /// (`scone_flow_indicator_received`, which mvfst's server counts apart from drops).
    pub scone_flow_indicators: u64,
    /// Packets sent: the connections', and the stateless replies but the answers to the health
    /// check token, which mvfst does not count (`packet_sent`).
    pub packets_sent: u64,
    /// The bytes of the datagrams of those packets (`bytes_written`).
    pub bytes_sent: u64,
    /// Write checks that found the congestion window full (`cwnd_blocked`): at the end of a
    /// transmit attempt that sent, and before sending in one that a receive or one of the
    /// connection's own timers queued.
    pub cwnd_blocked: u64,
    /// Transmit attempts the anti-amplification limit stopped (`conns_amplification_limited`).
    pub amplification_limited: u64,
    /// Failed `sendmmsg` calls by errno, indexed by [`SendError`]
    /// (`udp_socket_write_error_<TYPE>`, and their sum `udp_socket_write_errors`).
    pub send_errors: [u64; SendError::ALL.len()],
    /// Sampled messages that left more than 100 µs before their kernel release
    /// (`quic_mvfstr_txtime_early`).
    pub txtime_early: u64,
    /// Sampled messages that left more than 1 ms after their kernel release
    /// (`quic_mvfstr_txtime_held`).
    pub txtime_held: u64,
    /// Sockets that stopped sampling TX timestamps for good.
    pub txtime_sampling_stopped: u64,
    /// Stateless resets built (`stateless_reset`).
    pub stateless_resets: u64,
    /// Version Negotiation packets built.
    pub version_negotiations: u64,
    /// Initial CONNECTION_CLOSE refusals built.
    pub refusals: u64,
    /// Answers to the health check token built.
    pub health_checks: u64,
    /// Stateless replies the rate limit refused (`quic_mvfstr_stateless_reply_rate_limited`).
    pub replies_rate_limited: u64,
    /// Datagrams for another worker's connection handed to that worker's driver
    /// (`quic_mvfstr_forwarded_out`).
    pub forwarded_out: u64,
    /// Datagrams other workers' drivers forwarded to this one (`quic_mvfstr_forwarded_in`).
    pub forwarded_in: u64,
    /// Datagrams for another worker's connection dropped instead of forwarded
    /// (`quic_mvfstr_forward_dropped`).
    pub forward_dropped: u64,
    /// Datagrams handed to the linked driver that routes them (`packet_routed_to_linked_worker`).
    pub routed_to_linked_worker: u64,
    /// Client Initials the new connection gate turned away (`new_connection_attempts_rejected`).
    pub gate_refusals: u64,
    /// Valid NEW_TOKEN tokens in client Initials (`new_token_received`).
    pub new_tokens_received: u64,
    /// Tokens in client Initials valid as neither a retry token nor a NEW_TOKEN token
    /// (`token_decrypt_failure`).
    pub token_decrypt_failures: u64,
    /// Initials that a limit on new connections answered with a Retry (`onConnectionRateLimited`).
    pub conns_rate_limited: u64,
    /// Initials dropped for a token valid as neither kind sent to a connection ID of this host
    /// (`INVALID_RETRY_TOKEN`).
    pub invalid_retry_tokens: u64,
    /// Connection attempts the application or a quiesce refused, ignored or shed
    /// (`new_connection_attempts_rejected`).
    pub accept_refusals: u64,
    /// Connections that completed their handshake (`onNewConnection`; `active_connections` with
    /// [`closes`](Self::closes)).
    pub connections_opened: u64,
    /// The closes of connections that completed their handshake, by code, the CRYPTO_ERROR range
    /// folded into CRYPTO_ERROR (`connection_close_reason_<R>`, one `onConnectionClose` each).
    pub closes: CodeCounts,
    /// RESET_STREAM frames by application code, those the peer sent and those the connections
    /// chose to send, as mvfst counts both (`stream_reset_reason_<R>`).
    pub stream_resets: CodeCounts,
    /// Server connections that ended without completing their handshake
    /// (`server_unfinished_handshakes`).
    pub unfinished_handshakes: u64,
    /// Server connections that ended without sending a byte, except those closed with
    /// `CONNECTION_ABANDONED` (`conn_close_zero_bytes_written`).
    pub zero_byte_closes: u64,
    /// New connections by congestion controller: NewReno, Cubic and BBR3 (`cc_type_<name>`).
    pub congestion_controllers: [u64; 3],
    /// Pacing wakes served more than a tick of the host's wheel after they came due.
    pub pacer_lag: u64,
    /// Transmit attempts by what queued them and what they built, at `cause * 3 + outcome`. The
    /// causes: 0, a receive alone since the connection's last attempt; 1, a timer of the
    /// connection that ran (its deadline, a held or late loss step, or a pacing wake), whatever
    /// else queued the attempt; 2, anything else, as the application, the TLS host, the session's
    /// deadline or a full batch's next attempt. A deadline served only to hold its loss step for
    /// the end of the receive phase adds no cause: the attempt it queues counts under 2 if nothing
    /// else queued it, and under 0 if only receives did, and the attempt that the step queues once
    /// it runs counts under 1. The outcomes: 0, no datagram; 1, one; 2, more.
    pub tx_attempts: [u64; 9],
    /// Deadline timers served, by what was due: 0, the loss detection timer; 1, an ACK timer; 2,
    /// another transport timer; 3, only the session's deadline; 4, nothing (a stale entry); 5, a
    /// loss step that a stop left to the intake. A serve counts once: under 5 for such a step;
    /// otherwise under the kind of the connection's earliest timer due, a tie going to 0 and then
    /// to 1; otherwise under 3 or 4.
    pub deadline_serves: [u64; 6],
    /// Resyncs of a connection's deadline timer, by how it moved: earlier, later, cleared, armed,
    /// and unchanged.
    pub deadline_moves: [u64; 5],
    /// Loss steps: held for the end of the receive phase; held and then declaring losses or
    /// making probes due; held and then finding nothing to do; left to the next intake by a stop;
    /// left so and then declaring losses or making probes due.
    pub loss_steps: [u64; 5],
    /// The `recv_batch` calls that [`EndpointStats::recv_batch_calls`] counts, by the datagrams
    /// each took: 1 (or none), 2-3, 4-7, 8-15, 16-31, and 32 or more.
    ///
    /// [`EndpointStats::recv_batch_calls`]: crate::EndpointStats::recv_batch_calls
    pub rx_batch_datagrams: [u64; 6],
    /// Application visits that only a receive had queued and that handed the session nothing, as
    /// the empty visits of [`EndpointStats::empty_app_visits`] do.
    ///
    /// [`EndpointStats::empty_app_visits`]: crate::EndpointStats::empty_app_visits
    pub empty_receive_visits: u64,
    /// Application visits that found no stream producer woken.
    pub empty_stream_takes: u64,
    /// Receive phases that a stop of the work budget ended while datagrams were still queued for
    /// them.
    pub receive_cut_short: u64,
    /// The connection IDs routed to the connections, by how many IDs were drawn for each, at
    /// index draws less one (`encoded_times_for_connection_id_creation`, one sample each).
    pub cid_draws: [u64; CID_ATTEMPTS],
    /// New connection IDs the endpoint refused to route, because another connection or another
    /// driver of its chain routes them (`quic_mvfstr_cid_collisions`).
    pub cid_collisions: u64,
    /// Sequence numbers of local connection IDs that were not issued, and Retries that were not
    /// sent, because no fresh ID was found (`quic_mvfstr_cid_exhausted`).
    pub cid_exhausted: u64,
    /// The connections' own counters.
    pub conn: ConnTotals,
    /// Panics contained without ending the driver, as [`EndpointStats::contained_panics`] counts
    /// them (`quic_mvfstr_contained_panics`, with the panics the host contains).
    ///
    /// [`EndpointStats::contained_panics`]: crate::EndpointStats::contained_panics
    pub contained_panics: u64,
}

/// The stats one take hands over: the counters, and the samples as reused vectors, which a take
/// empties and refills without allocating once they have grown.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct StatsDelta {
    /// What the driver counted since the last take.
    pub counters: StatsBlock,
    /// The smoothed RTT in whole milliseconds of each connection whose handshake is confirmed, as
    /// of its last touch (`quic_server_rtt`).
    pub rtt_ms: Vec<u32>,
    /// The bytes in flight of each connection with bytes in flight, as of its last touch
    /// (`quic_server_inflight_bytes`).
    pub inflight_bytes: Vec<u32>,
    /// The bandwidth estimate in bytes per second of each connection whose congestion controller
    /// keeps one, as of its last touch, saturating below `u32::MAX` (`quic_server_bandwidth`, in
    /// bits per second). Only BBR3 keeps one, which is 0 before its first rate sample, and mvfst
    /// samples that 0 too.
    pub bandwidth: Vec<u32>,
    /// The server socket's sampled receive delays in µs (`quic_rx_delay_us`).
    pub rx_delay_us: Vec<i64>,
    /// The server socket's sampled kernel release lateness in µs, negative for early
    /// (`quic_mvfstr_txtime_lateness_us`).
    pub txtime_lateness_us: Vec<i64>,
}

/// One connection's entry in the side array.
#[derive(Clone, Copy, Debug)]
struct Sample {
    /// The smoothed RTT in whole milliseconds, or [`NO_RTT`] before the handshake is confirmed or
    /// for a free slot.
    rtt_ms: u32,
    /// The bytes in flight.
    inflight: u32,
    /// The bitwise complement of the bandwidth estimate in bytes per second, or of
    /// [`NO_BANDWIDTH`], so 0, for a connection whose congestion controller keeps none or for a
    /// free slot. The take tests it against 0, which costs fewer instructions per connection than
    /// a test against `u32::MAX`.
    bandwidth_complement: u32,
}

/// The RTT of a slot without one.
const NO_RTT: u32 = u32::MAX;

/// The bandwidth of a slot without an estimate.
const NO_BANDWIDTH: u32 = u32::MAX;

/// The most connections a take harvests because no touch has, so that the take's cost stays
/// bounded however many connections went idle with counts left; the rest wait for later takes.
pub(crate) const IDLE_HARVESTS: usize = 32;

/// What queued a connection's next transmit attempt, or its next application visit, since its
/// last one, by rising precedence: a receive counts only alone, and a timer of the connection over
/// anything else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Queued {
    /// Nothing yet, as after the last one, or for a loss step held with nothing else of the
    /// connection due.
    #[default]
    Nothing,
    /// A receive.
    Receive,
    /// Anything else: the application, the TLS host, the session's deadline, a report, a socket
    /// or a full batch.
    Other,
    /// A timer of the connection that ran: its deadline, a loss step held or left late, or a
    /// pacing wake.
    Timer,
}

impl Queued {
    /// Notes that `by` queued the work too.
    pub(crate) fn note(&mut self, by: Queued) {
        *self = (*self).max(by);
    }
}

/// The kind of timer a served deadline found due, at its index in
/// [`StatsBlock::deadline_serves`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeadlineServe {
    /// The loss detection timer.
    Loss,
    /// An ACK timer.
    Ack,
    /// Another transport timer.
    Transport,
    /// Only the session's deadline.
    Session,
    /// Nothing.
    Stale,
    /// A loss step that a stop left to the intake.
    LateLoss,
}

/// How a resync moved a deadline timer, at its index in [`StatsBlock::deadline_moves`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeadlineMove {
    /// To an earlier time.
    Earlier,
    /// To a later time.
    Later,
    /// From a time to none.
    Cleared,
    /// From none to a time.
    Armed,
    /// Nowhere.
    Unchanged,
}

/// A loss step's turn, at its index in [`StatsBlock::loss_steps`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LossStepCount {
    /// Held for the end of the receive phase.
    Held,
    /// A held step that declared losses or made probes due.
    HeldActed,
    /// A held step that found nothing to do.
    HeldIdle,
    /// A held step that a stop left to the next intake.
    LeftLate,
    /// A step left so that declared losses or made probes due.
    LateActed,
}

/// The counts of the driver's work per event that live outside the block, each a cell add, so
/// that counting borrows nothing; each take moves them into the block.
#[derive(Debug, Default)]
pub(crate) struct EventCounts {
    deadline_serves: [Cell<u64>; 6],
    deadline_moves: [Cell<u64>; 5],
    loss_steps: [Cell<u64>; 5],
    rx_batch_datagrams: [Cell<u64>; 6],
    empty_receive_visits: Cell<u64>,
    empty_stream_takes: Cell<u64>,
    receive_cut_short: Cell<u64>,
}

/// Adds one to `cell`.
fn bump(cell: &Cell<u64>) {
    cell.set(cell.get() + 1);
}

impl EventCounts {
    /// Counts a served deadline that found `kind` due.
    pub(crate) fn deadline_served(&self, kind: DeadlineServe) {
        bump(&self.deadline_serves[kind as usize]);
    }

    /// Counts a resync that moved a deadline timer as `how` says.
    pub(crate) fn deadline_moved(&self, how: DeadlineMove) {
        bump(&self.deadline_moves[how as usize]);
    }

    /// Counts a loss step's turn.
    pub(crate) fn loss_step(&self, step: LossStepCount) {
        bump(&self.loss_steps[step as usize]);
    }

    /// Counts a `recv_batch` call on a connection that took `datagrams` datagrams.
    pub(crate) fn rx_batch(&self, datagrams: usize) {
        bump(&self.rx_batch_datagrams[datagrams.max(1).ilog2().min(5) as usize]);
    }

    /// Counts an empty application visit that only a receive had queued.
    pub(crate) fn empty_receive_visit(&self) {
        bump(&self.empty_receive_visits);
    }

    /// Counts an application visit that found no stream producer woken.
    pub(crate) fn empty_stream_take(&self) {
        bump(&self.empty_stream_takes);
    }

    /// Counts a receive phase that a stop ended with datagrams still queued for it.
    pub(crate) fn receive_cut_short(&self) {
        bump(&self.receive_cut_short);
    }
}

/// A free slot's entry.
const FREE: Sample = Sample {
    rtt_ms: NO_RTT,
    inflight: 0,
    bandwidth_complement: !NO_BANDWIDTH,
};

/// Returns `conn`'s bandwidth estimate in bytes per second, saturating, or [`NO_BANDWIDTH`] if its
/// congestion controller keeps none.
fn bandwidth(conn: &Connection) -> u32 {
    conn.bandwidth().map_or(NO_BANDWIDTH, |bw| {
        u32::try_from(bw).map_or(NO_BANDWIDTH - 1, |bw| bw.min(NO_BANDWIDTH - 1))
    })
}

/// Returns `rtt` in whole milliseconds, as mvfst's `quic_server_rtt` truncates it.
fn rtt_ms(rtt: std::time::Duration) -> u32 {
    u32::try_from(rtt.as_millis()).map_or(NO_RTT - 1, |ms| ms.min(NO_RTT - 1))
}

/// What the stats keep of one connection.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ConnMarks {
    /// The take epoch the connection was last harvested in.
    epoch: u32,
    /// Its handshake completed.
    connected: bool,
    /// Its handshake is confirmed.
    confirmed: bool,
    /// Its `Closed` event has been counted.
    closed: bool,
    /// It closed with `CONNECTION_ABANDONED`.
    abandoned: bool,
    /// Its handshake was confirmed after its last sample.
    resample: bool,
    /// The code of the host's close command, which a local close it caused is counted under.
    host_close: Option<CloseCode>,
}

impl ConnMarks {
    /// Notes the close the host asked for. The first close command closes the connection, so the
    /// first one's code is kept; a later CONNECTION_RESET or CONNECTION_ABANDONED command only
    /// ends the closing period at once.
    pub(crate) fn host_close(&mut self, code: CloseCode) {
        self.host_close.get_or_insert(code);
    }
}

/// The driver's stats state: the block it counts in, the side array, and what it needs to turn
/// the cumulative counts of its endpoint, sockets and driver into those since the last take.
#[derive(Debug, Default)]
pub(crate) struct Collector {
    block: StatsBlock,
    side: Vec<Sample>,
    /// One bit per slot, set while the connection may hold counts that no harvest took because a
    /// touch after its last harvest did not harvest it.
    unharvested: Vec<u64>,
    /// The bits of `unharvested` as the last take left them.
    carried: Vec<u64>,
    /// The slot where the next take's scan for idle connections to harvest starts.
    cursor: usize,
    /// The connections a take harvested because no touch had, for tests.
    #[cfg(test)]
    pub(crate) idle_harvests: u64,
    /// Bumped by each take; a connection last harvested in an older epoch is harvested at its next
    /// touch.
    epoch: u32,
    /// `UnknownConnection` drops that another worker or the endpoint's 0-RTT buffer took, which the
    /// endpoint's counters include.
    taken_unknown: u64,
    /// The packets the connections sent that carry an ack-eliciting frame, and their bytes, since
    /// the driver started.
    tracked: PhaseTotals,
    /// The datagrams read and their bytes that takes moved out of the block, so that a take inside
    /// a metered phase leaves its totals whole.
    taken: PhaseTotals,
    /// The driver's cumulative counts as of the last fold.
    seen_tx: TxCounters,
    seen_src_port_drops: u64,
    seen_dropped_initials: u64,
    /// The driver's forwarding counts as of the last fold: handed out, taken, dropped.
    seen_forwarding: [u64; 3],
    /// The driver's counts of datagrams handed to linked drivers and dropped instead, as of the
    /// last fold.
    seen_chained: [u64; 2],
    seen_contained_panics: u64,
}

impl Collector {
    /// Makes room in the side array for the connection in slot `index`.
    pub(crate) fn grow(&mut self, index: u32) {
        let index = index as usize;
        if index >= self.side.len() {
            self.side.resize(index + 1, FREE);
        }
        let words = index / 64 + 1;
        if words > self.unharvested.len() {
            self.unharvested.resize(words, 0);
            self.carried.resize(words, 0);
        }
    }

    /// Notes a touch of the connection in slot `index` by transport work, and writes its sample.
    pub(crate) fn sample(&mut self, index: u32, marks: &mut ConnMarks, conn: &mut Connection) {
        let Some(slot) = self.side.get_mut(index as usize) else {
            return;
        };
        let inflight = u32::try_from(conn.bytes_in_flight()).unwrap_or(u32::MAX);
        // A connection whose bytes in flight fall to zero has likely finished a burst of work, so
        // its counts reach the next take even if it is not touched again before it.
        let due = marks.epoch != self.epoch || (inflight == 0 && slot.inflight != 0);
        slot.inflight = inflight;
        slot.bandwidth_complement = !bandwidth(conn);
        if marks.confirmed {
            slot.rtt_ms = rtt_ms(conn.smoothed_rtt());
        }
        // A connection with bytes in flight is marked without looking, since the acknowledgment
        // that empties them harvests it.
        if due {
            self.harvest(index, marks, conn);
        } else if inflight != 0 || conn.has_counts() {
            self.mark_unharvested(index);
        }
    }

    /// Notes the end of a visit of the connection in slot `index` by its session's turn, which
    /// writes its sample only if its handshake was confirmed after its last one. A visit may count,
    /// as the streams it opens, resets or reaps, and one that leaves the connection with no bytes
    /// in flight may be its last touch for a while, since no acknowledgment is on its way, so it
    /// harvests the connection then if it holds counts, as when the harvest is due.
    pub(crate) fn visit(&mut self, index: u32, marks: &mut ConnMarks, conn: &mut Connection) {
        let inflight = u32::try_from(conn.bytes_in_flight()).unwrap_or(u32::MAX);
        if std::mem::take(&mut marks.resample)
            && let Some(slot) = self.side.get_mut(index as usize)
        {
            slot.inflight = inflight;
            slot.rtt_ms = rtt_ms(conn.smoothed_rtt());
            slot.bandwidth_complement = !bandwidth(conn);
        }
        if marks.epoch != self.epoch {
            self.harvest(index, marks, conn);
        } else if inflight != 0 {
            self.mark_unharvested(index);
        } else if conn.has_counts() {
            self.harvest(index, marks, conn);
        }
    }

    /// Calls `harvest` with the slot of each connection that may hold counts no harvest took and
    /// that no touch has harvested since the take before the last, for
    /// [`harvest_idle`](Self::harvest_idle) before this take, at most [`IDLE_HARVESTS`] of them,
    /// from the slot where the last call stopped. A connection gone idle with counts left reports
    /// them by the take after the next, or later while more than that many wait, and a busy one is
    /// left to the harvest at its first touch after each take.
    pub(crate) fn for_each_idle(&mut self, mut harvest: impl FnMut(&mut Self, u32)) {
        let words = self.unharvested.len();
        if words == 0 {
            return;
        }
        let start = self.cursor % (words * 64);
        let (first, shift) = (start / 64, start % 64);
        let mut left = IDLE_HARVESTS;
        // The scan starts at the slot where the last one stopped and wraps around to the slots
        // before it, so that a connection left by one take is not passed over again by the next.
        for step in 0..=words {
            let word = (first + step) % words;
            let mut bits = self.unharvested[word] & self.carried[word];
            if step == 0 {
                bits &= !0 << shift;
            } else if step == words {
                bits &= !(!0 << shift);
            }
            while bits != 0 {
                let index = word * 64 + bits.trailing_zeros() as usize;
                if left == 0 {
                    self.cursor = index;
                    return;
                }
                left -= 1;
                bits &= bits - 1;
                #[cfg(test)]
                {
                    self.idle_harvests += 1;
                }
                harvest(self, index as u32);
            }
        }
    }

    /// Harvests the connection in slot `index`, which [`for_each_idle`](Self::for_each_idle)
    /// named.
    pub(crate) fn harvest_idle(
        &mut self,
        index: u32,
        marks: &mut ConnMarks,
        conn: &mut Connection,
    ) {
        self.harvest(index, marks, conn);
    }

    /// Adds the counters of the connection in slot `index` since its last harvest.
    fn harvest(&mut self, index: u32, marks: &mut ConnMarks, conn: &mut Connection) {
        self.harvested(index, marks);
        self.add_conn(conn.take_counters());
    }

    /// Notes that the connection in slot `index` has just been harvested.
    fn harvested(&mut self, index: u32, marks: &mut ConnMarks) {
        marks.epoch = self.epoch;
        let (word, bit) = bit_of(index);
        if let (Some(unharvested), Some(carried)) =
            (self.unharvested.get_mut(word), self.carried.get_mut(word))
        {
            *unharvested &= !bit;
            *carried &= !bit;
        }
    }

    /// Marks every slot as holding counts no harvest took, for the timing harness's worst case.
    #[cfg(test)]
    pub(crate) fn mark_every_slot(&mut self) {
        for index in 0..self.side.len() as u32 {
            self.mark_unharvested(index);
        }
    }

    /// Notes that the connection in slot `index` may hold counts that no harvest took.
    fn mark_unharvested(&mut self, index: u32) {
        let (word, bit) = bit_of(index);
        if let Some(unharvested) = self.unharvested.get_mut(word) {
            *unharvested |= bit;
        }
    }

    /// Adds the counters harvested from a connection.
    fn add_conn(&mut self, counters: ConnCounters) {
        let (replayed, drops, local_resets, buffered_zero_rtt) = self.block.conn.add(counters);
        self.block.packets_processed += u64::from(replayed);
        self.block.buffered_for_keys += u64::from(buffered_zero_rtt);
        add_drops(&mut self.block.drops, drops.map(u32::from));
        let resets = &mut self.block.stream_resets;
        for (code, count) in local_resets.iter() {
            resets.add_n(
                CloseCode::Application(code.0.into_inner()),
                u64::from(count),
            );
        }
        resets.overflow += u64::from(local_resets.overflow());
    }

    /// Notes a connection event the session is handed.
    pub(crate) fn observe(&mut self, marks: &mut ConnMarks, event: &ConnEvent) {
        match event {
            ConnEvent::Connected => {
                marks.connected = true;
                self.block.connections_opened += 1;
            }
            ConnEvent::Confirmed => {
                marks.confirmed = true;
                marks.resample = true;
            }
            ConnEvent::Closed { reason, initiator } => {
                let code = match marks.host_close {
                    Some(host) if host.caused(reason, *initiator) => host.folded(),
                    _ => CloseCode::of_close(reason, *initiator),
                };
                marks.abandoned = code == CloseCode::CONNECTION_ABANDONED;
                // mvfst reports a close only for a connection it reported as new.
                if marks.connected && !marks.closed {
                    self.block.closes.add(code);
                }
                marks.closed = true;
            }
            _ => {}
        }
    }

    /// Counts a RESET_STREAM from the peer.
    pub(crate) fn stream_reset(&mut self, code: AppCode) {
        self.block
            .stream_resets
            .add(CloseCode::Application(code.0.into_inner()));
    }

    /// Harvests a connection whose slot is freed, and counts how it ended.
    pub(crate) fn retire(&mut self, index: u32, marks: &mut ConnMarks, conn: &mut Connection) {
        if let Some(slot) = self.side.get_mut(index as usize) {
            *slot = FREE;
        }
        self.harvest(index, marks, conn);
        if conn.side() == Side::Server {
            if !marks.connected {
                self.block.unfinished_handshakes += 1;
            }
            // As mvfst, a connection abandoned after its probes ran out is not counted.
            if conn.stats().sent_bytes == 0 && !marks.abandoned {
                self.block.zero_byte_closes += 1;
            }
        }
    }

    /// Harvests a connection torn down without draining, as [`retire`](Self::retire) does after
    /// noting the events its session was not handed, counting a close with `code` if it was open,
    /// and aborting it, which counts its live streams closed.
    pub(crate) fn tear(
        &mut self,
        index: u32,
        marks: &mut ConnMarks,
        conn: &mut Connection,
        code: CloseCode,
    ) {
        if let Some(slot) = self.side.get_mut(index as usize) {
            *slot = FREE;
        }
        while let Some(event) = conn.poll_event() {
            self.observe(marks, &event);
        }
        if !marks.closed {
            if marks.connected {
                self.block.closes.add(code);
            }
            marks.closed = true;
            marks.abandoned = code == CloseCode::CONNECTION_ABANDONED;
        }
        conn.abort();
        self.retire(index, marks, conn);
    }

    /// Counts datagrams read from a socket and their bytes.
    pub(crate) fn received(&mut self, datagrams: usize, bytes: u64) {
        self.block.datagrams_received += datagrams as u64;
        self.block.bytes_received += bytes;
    }

    /// Returns the counts that the totals of a metered phase of kind `phase` are the change in:
    /// the datagrams read and their bytes, or the packets sent with an ack-eliciting frame and
    /// their bytes.
    pub(crate) fn phase_totals(&self, phase: MeteredPhase) -> PhaseTotals {
        match phase {
            MeteredPhase::Receive => PhaseTotals {
                bytes: self.taken.bytes + self.block.bytes_received,
                packets: self.taken.packets + self.block.datagrams_received,
            },
            MeteredPhase::Transmit => self.tracked,
        }
    }

    /// Counts what a receive batch processed, buffered and dropped.
    pub(crate) fn summary(&mut self, summary: &RecvSummary) {
        self.block.packets_processed += u64::from(summary.packets);
        self.block.buffered_for_keys += u64::from(summary.buffered);
        self.block.scone_flow_indicators += u64::from(summary.scone_flow_indicators);
        if summary.drops != [0; PacketDrop::COUNT] {
            add_drops(&mut self.block.drops, summary.drops.map(u32::from));
        }
    }

    /// Counts what a transmit attempt sent, `packets` packets and those of them with an
    /// ack-eliciting frame, whether its write check found the congestion window full, and whether
    /// the anti-amplification limit stopped it. `rx_or_timer` is whether a receive, or one of the
    /// connection's own timers that ran, queued the attempt. A full window counts when the attempt
    /// sent, and otherwise only for a receive or such a timer, not for application work, which
    /// includes what the session does at its own deadline. `queued` is what queued the attempt,
    /// which [`StatsBlock::tx_attempts`] counts it under with the datagrams it built.
    pub(crate) fn attempt(
        &mut self,
        packets: u64,
        outcome: &TxOutcome,
        rx_or_timer: bool,
        queued: Queued,
    ) {
        let cause = match queued {
            Queued::Receive => 0,
            Queued::Timer => 1,
            Queued::Nothing | Queued::Other => 2,
        };
        self.block.tx_attempts[cause * 3 + usize::from(outcome.datagrams.min(2))] += 1;
        self.block.packets_sent += packets;
        self.block.bytes_sent += u64::from(outcome.bytes);
        self.tracked.packets += u64::from(outcome.tracked_packets);
        self.tracked.bytes += u64::from(outcome.tracked_bytes);
        if outcome.cwnd_blocked && (outcome.datagrams > 0 || rx_or_timer) {
            self.block.cwnd_blocked += 1;
        }
        if outcome.stop == Stop::Amplification {
            self.block.amplification_limited += 1;
        }
    }

    /// Counts a stateless reply of kind `kind` and `bytes` bytes queued on the server socket.
    pub(crate) fn stateless_sent(&mut self, kind: StatelessKind, bytes: usize) {
        // mvfst writes the answer to the health check token without counting it.
        if kind == StatelessKind::HealthCheck {
            return;
        }
        self.block.packets_sent += 1;
        self.block.bytes_sent += bytes as u64;
    }

    /// Counts an `UnknownConnection` drop that another worker took.
    pub(crate) fn steered_unknown(&mut self) {
        self.taken_unknown += 1;
    }

    /// Counts an `UnknownConnection` drop that the endpoint's 0-RTT buffer took.
    pub(crate) fn buffered_unknown(&mut self) {
        self.taken_unknown += 1;
    }

    /// Counts a connection attempt the application or a quiesce turned away.
    pub(crate) fn refused(&mut self) {
        self.block.accept_refusals += 1;
    }

    /// Counts a new connection with congestion controller `cc`.
    pub(crate) fn new_connection(&mut self, cc: CongestionControl) {
        let index = match cc {
            CongestionControl::NewReno => 0,
            CongestionControl::Cubic => 1,
            CongestionControl::Bbr3 => 2,
        };
        self.block.congestion_controllers[index] += 1;
    }

    /// Counts a pacing wake due at `due` and served at `at` if it was more than `tick` late.
    pub(crate) fn pacing_served(&mut self, due: Instant, at: Instant, tick: std::time::Duration) {
        if at.saturating_duration_since(due) > tick {
            self.block.pacer_lag += 1;
        }
    }

    /// Adds the endpoint's counters, taken since the last call.
    pub(crate) fn fold_endpoint(&mut self, counters: EndpointCounters) {
        // Every field is named, so that a field added to `EndpointCounters` is added here, and
        // those the endpoint does not count yet are bound to `_` until it does.
        let EndpointCounters {
            initials,
            initials_unknown,
            initials_reserved,
            malformed,
            unknown_connection,
            short_initial,
            unsupported_version,
            not_listening,
            // The driver counts what became of each: forwarded or dropped.
            other_worker: _,
            not_found,
            version_negotiations,
            stateless_resets,
            refusals,
            health_checks,
            replies_rate_limited,
            gate_refusals,
            accept_packets,
            accept_drops,
            accept_buffered,
            accept_scone_flow_indicators,
            wrong_host,
            unknown_cid_version,
            cannot_forward,
            invalid_packet_cid,
            conns_rate_limited,
            new_tokens_received,
            token_decrypt_failures,
            invalid_retry_tokens,
            zero_rtt_buffered,
            zero_rtt_buffered_pruned,
            routed_to_linked_worker: _,
            cid_collisions,
            cid_exhausted,
            cid_draws,
        } = counters;
        let taken = std::mem::take(&mut self.taken_unknown);
        let block = &mut self.block;
        for (total, &count) in block.initials.iter_mut().zip(&initials) {
            *total += u64::from(count);
        }
        block.initials_unknown += u64::from(initials_unknown);
        block.initials_reserved += u64::from(initials_reserved);
        block.drops[PacketDrop::ParseErrorLongHeader.index()] += u64::from(malformed);
        block.connection_not_found +=
            u64::from(unknown_connection).saturating_sub(taken) + u64::from(not_found);
        block.unknown_cid_version += u64::from(unknown_cid_version);
        block.wrong_host += u64::from(wrong_host);
        block.cannot_forward += u64::from(cannot_forward);
        block.drops[PacketDrop::InvalidPacketCid.index()] += u64::from(invalid_packet_cid);
        block.drops[PacketDrop::InvalidPacketSize.index()] += u64::from(short_initial);
        block.drops[PacketDrop::InvalidPacketVersion.index()] += u64::from(unsupported_version);
        block.worker_not_initialized += u64::from(not_listening);
        block.version_negotiations += u64::from(version_negotiations);
        block.stateless_resets += u64::from(stateless_resets);
        block.refusals += u64::from(refusals);
        block.health_checks += u64::from(health_checks);
        block.replies_rate_limited += u64::from(replies_rate_limited);
        block.gate_refusals += u64::from(gate_refusals);
        block.new_tokens_received += u64::from(new_tokens_received);
        block.token_decrypt_failures += u64::from(token_decrypt_failures);
        block.conns_rate_limited += u64::from(conns_rate_limited);
        block.invalid_retry_tokens += u64::from(invalid_retry_tokens);
        block.packets_processed += u64::from(accept_packets);
        add_drops(&mut block.drops, accept_drops);
        block.buffered_for_keys += u64::from(accept_buffered);
        block.scone_flow_indicators += u64::from(accept_scone_flow_indicators);
        for (total, &count) in block.cid_draws.iter_mut().zip(&cid_draws) {
            *total += u64::from(count);
        }
        block.cid_collisions += u64::from(cid_collisions);
        block.cid_exhausted += u64::from(cid_exhausted);
        block.zero_rtt_buffered += u64::from(zero_rtt_buffered);
        block.zero_rtt_buffered_pruned += u64::from(zero_rtt_buffered_pruned);
    }

    /// Adds what the driver's cumulative counts gained since the last call: the server and own
    /// sockets' transmit counters, the source port drops and the Initials dropped while waiting.
    pub(crate) fn fold_driver(
        &mut self,
        tx: TxCounters,
        src_port_drops: u64,
        dropped_initials: u64,
    ) {
        let seen = &self.seen_tx;
        let block = &mut self.block;
        for ((total, &now), &before) in block
            .send_errors
            .iter_mut()
            .zip(&tx.send_errors)
            .zip(&seen.send_errors)
        {
            *total += now.saturating_sub(before);
        }
        block.txtime_early += tx.txtime_early.saturating_sub(seen.txtime_early);
        block.txtime_held += tx.txtime_held.saturating_sub(seen.txtime_held);
        block.txtime_sampling_stopped += tx
            .txtime_sampling_stopped
            .saturating_sub(seen.txtime_sampling_stopped);
        block.drops[PacketDrop::InvalidSrcPort.index()] +=
            src_port_drops.saturating_sub(self.seen_src_port_drops);
        block.cannot_make_transport += dropped_initials.saturating_sub(self.seen_dropped_initials);
        self.seen_tx = tx;
        self.seen_src_port_drops = src_port_drops;
        self.seen_dropped_initials = dropped_initials;
    }

    /// Adds what the driver's cumulative forwarding counts gained since the last call: the
    /// datagrams handed to other workers, those taken from them, and those dropped instead of
    /// forwarded.
    pub(crate) fn fold_forwarding(&mut self, out: u64, taken: u64, dropped: u64) {
        let [seen_out, seen_taken, seen_dropped] = self.seen_forwarding;
        let block = &mut self.block;
        block.forwarded_out += out.saturating_sub(seen_out);
        block.forwarded_in += taken.saturating_sub(seen_taken);
        block.forward_dropped += dropped.saturating_sub(seen_dropped);
        self.seen_forwarding = [out, taken, dropped];
    }

    /// Adds what the driver's cumulative counts of datagrams handed to linked drivers, and of those
    /// dropped as their inboxes were full, gained since the last call. The drops count as
    /// connections not found.
    pub(crate) fn fold_chain(&mut self, handed: u64, dropped: u64) {
        let [seen_handed, seen_dropped] = self.seen_chained;
        self.block.routed_to_linked_worker += handed.saturating_sub(seen_handed);
        self.block.connection_not_found += dropped.saturating_sub(seen_dropped);
        self.seen_chained = [handed, dropped];
    }

    /// Adds what the driver's cumulative count of contained panics gained since the last call.
    pub(crate) fn fold_contained_panics(&mut self, contained_panics: u64) {
        self.block.contained_panics += contained_panics.saturating_sub(self.seen_contained_panics);
        self.seen_contained_panics = contained_panics;
    }

    /// Moves what `counts` counted since the last call into the block, and empties it.
    pub(crate) fn fold_events(&mut self, counts: &EventCounts) {
        let block = &mut self.block;
        let add = |total: &mut [u64], cells: &[Cell<u64>]| {
            for (total, cell) in total.iter_mut().zip(cells) {
                *total += cell.take();
            }
        };
        add(&mut block.deadline_serves, &counts.deadline_serves);
        add(&mut block.deadline_moves, &counts.deadline_moves);
        add(&mut block.loss_steps, &counts.loss_steps);
        add(&mut block.rx_batch_datagrams, &counts.rx_batch_datagrams);
        block.empty_receive_visits += counts.empty_receive_visits.take();
        block.empty_stream_takes += counts.empty_stream_takes.take();
        block.receive_cut_short += counts.receive_cut_short.take();
    }

    /// Hands the counts since the last take and the side array's samples to `delta`, and starts
    /// counting from zero again.
    pub(crate) fn take(&mut self, delta: &mut StatsDelta) {
        self.taken.bytes += self.block.bytes_received;
        self.taken.packets += self.block.datagrams_received;
        delta.counters = std::mem::take(&mut self.block);
        self.epoch = self.epoch.wrapping_add(1);
        self.carried.copy_from_slice(&self.unharvested);
        delta.inflight_bytes.clear();
        delta.rx_delay_us.clear();
        delta.txtime_lateness_us.clear();
        // Every RTT and bandwidth is written at the next place and kept by moving past it, so that
        // the sweep neither branches on it nor updates the vector's length per connection.
        delta.rtt_ms.resize(self.side.len(), 0);
        delta.bandwidth.resize(self.side.len(), 0);
        let rtt = delta.rtt_ms.as_mut_slice();
        let bandwidth = delta.bandwidth.as_mut_slice();
        let (mut kept, mut measured) = (0, 0);
        for sample in &self.side {
            if let Some(place) = rtt.get_mut(kept) {
                *place = sample.rtt_ms;
            }
            kept += usize::from(sample.rtt_ms != NO_RTT);
            if let Some(place) = bandwidth.get_mut(measured) {
                *place = !sample.bandwidth_complement;
            }
            measured += usize::from(sample.bandwidth_complement != !NO_BANDWIDTH);
            if sample.inflight > 0 {
                delta.inflight_bytes.push(sample.inflight);
            }
        }
        delta.rtt_ms.truncate(kept);
        delta.bandwidth.truncate(measured);
    }

    /// Frees the side array's entries and the harvest marks once the driver has ended.
    pub(crate) fn clear_samples(&mut self) {
        self.side.clear();
        self.unharvested.clear();
        self.carried.clear();
    }
}

/// Adds per-reason drops to `total`, but those of [`PacketDrop::InvalidSrcPort`], which the
/// driver takes from its source port drops so that each blocked datagram counts once.
fn add_drops(total: &mut [u64; PacketDrop::COUNT], drops: [u32; PacketDrop::COUNT]) {
    for (reason, (total, count)) in PacketDrop::ALL.iter().zip(total.iter_mut().zip(drops)) {
        if *reason != PacketDrop::InvalidSrcPort {
            *total += u64::from(count);
        }
    }
}

/// Returns the word and the bit of slot `index` in a bit set of slots.
fn bit_of(index: u32) -> (usize, u64) {
    (index as usize / 64, 1 << (index % 64))
}

/// Adds the transmit counters `counted` to `total`.
pub(crate) fn add_tx(total: &mut TxCounters, counted: &TxCounters) {
    total.calls += counted.calls;
    total.messages += counted.messages;
    total.multi_connection_calls += counted.multi_connection_calls;
    total.gso_retries += counted.gso_retries;
    total.gso_disabled += counted.gso_disabled;
    add_buckets(&mut total.release_lateness, counted.release_lateness);
    add_buckets(&mut total.messages_per_call, counted.messages_per_call);
    for (total, count) in total.send_errors.iter_mut().zip(counted.send_errors) {
        *total += count;
    }
    total.txtime_early += counted.txtime_early;
    total.txtime_held += counted.txtime_held;
    total.txtime_sampling_stopped += counted.txtime_sampling_stopped;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mvfstr_proto::ConnStats;
    use mvfstr_proto::Dir;
    use mvfstr_proto::Ecn;
    use mvfstr_proto::InlineSealer;
    use mvfstr_proto::ReceiveTimestamps;
    use mvfstr_proto::RxDatagram;
    use mvfstr_proto::RxMeta;
    use mvfstr_proto::RxTime;
    use mvfstr_proto::TimestampRequest;
    use mvfstr_proto::testing::Pair;
    use mvfstr_proto::testing::VecSink;
    use mvfstr_proto::testing::forge_one_rtt;
    use mvfstr_proto::testing::next_one_rtt_pn;

    use super::*;
    use crate::test_support::ORDER;
    use crate::test_support::handshaken_pair;
    use crate::test_support::handshaken_pair_with;

    /// Returns what `collector` counted, taken.
    fn take(collector: &mut Collector) -> StatsBlock {
        let mut delta = StatsDelta::default();
        collector.take(&mut delta);
        delta.counters
    }

    #[test]
    fn the_connections_high_waters_give_their_largest_and_their_counts_add() {
        let mut totals = ConnTotals::default();
        for (high_water, late_starts) in [(3, 1), (2, 1)] {
            totals.add(ConnCounters {
                tap_step_log_high_water: high_water,
                tap_late_starts: late_starts,
                ..ConnCounters::default()
            });
        }
        assert_eq!(
            (totals.tap_step_log_high_water, totals.tap_late_starts),
            (3, 2)
        );
    }

    #[test]
    fn closes_count_under_the_codes_mvfst_closes_with() {
        let transport = |code| {
            let reason = CloseReason::Transport {
                code: TransportErrorCode::new(VarInt::from_u32(code)),
                frame_type: None,
                reason: Bytes::new(),
            };
            CloseCode::of_close(&reason, Initiator::Peer)
        };
        assert_eq!(transport(0x1), CloseCode::Transport(0x1));
        assert_eq!(transport(0xff), CloseCode::Transport(0xff));
        // The CRYPTO_ERROR range folds into CRYPTO_ERROR.
        assert_eq!(transport(0x100), CloseCode::Transport(0x100));
        assert_eq!(transport(0x178), CloseCode::Transport(0x100));
        assert_eq!(transport(0x1ff), CloseCode::Transport(0x100));
        assert_eq!(transport(0x200), CloseCode::Transport(0x200));
        let silent = |initiator| CloseCode::of_close(&CloseReason::Silent, initiator);
        assert_eq!(silent(Initiator::IdleTimeout), CloseCode::IDLE_TIMEOUT);
        assert_eq!(
            silent(Initiator::StatelessReset),
            CloseCode::CONNECTION_RESET
        );
        assert_eq!(silent(Initiator::PtoLimit), CloseCode::CONNECTION_ABANDONED);
        assert_eq!(silent(Initiator::Internal), CloseCode::INTERNAL_ERROR);
        assert_eq!(silent(Initiator::Local), CloseCode::SHUTTING_DOWN);
        assert_eq!(
            CloseCode::of_close(&CloseReason::NoCommonVersion, Initiator::Local),
            CloseCode::Local(0x4000_000a),
            "NEW_VERSION_NEGOTIATED"
        );
    }

    #[test]
    fn a_host_close_in_the_crypto_error_range_counts_as_crypto_error() {
        let mut collector = Collector::default();
        let mut marks = ConnMarks {
            connected: true,
            ..ConnMarks::default()
        };
        marks.host_close(CloseCode::Transport(0x178));
        let reason = CloseReason::Transport {
            code: TransportErrorCode::new(VarInt::from_u32(0x178)),
            frame_type: None,
            reason: Bytes::new(),
        };
        collector.observe(
            &mut marks,
            &ConnEvent::Closed {
                reason,
                initiator: Initiator::Local,
            },
        );
        assert_eq!(
            take(&mut collector).closes.get(CloseCode::Transport(0x100)),
            1
        );
    }

    #[test]
    fn a_close_with_a_local_code_sends_internal_error_with_mvfst_s_reason() {
        let mut pair = handshaken_pair();
        let now = pair.now;
        CloseCode::SHUTTING_DOWN.close(
            pair.server.conn_mut(),
            now,
            Bytes::from_static(b"shutting down"),
        );
        pair.run(now + Duration::from_secs(1));
        let received = pair.client.events.iter().find_map(|event| match event {
            ConnEvent::Closed {
                reason: CloseReason::Transport { code, reason, .. },
                ..
            } => Some((*code, reason.clone())),
            _ => None,
        });
        assert_eq!(
            received,
            Some((
                TransportErrorCode::INTERNAL_ERROR,
                Bytes::from_static(b"Internal error")
            ))
        );
    }

    #[test]
    fn codes_past_the_capacity_count_as_overflow() {
        let mut counts = CodeCounts::default();
        for code in 0..CodeCounts::CAPACITY as u64 + 2 {
            counts.add(CloseCode::Application(code));
        }
        counts.add(CloseCode::Application(0));
        assert_eq!(counts.get(CloseCode::Application(0)), 2);
        assert_eq!(counts.overflow(), 2);
        assert_eq!(counts.total(), CodeCounts::CAPACITY as u64 + 3);
    }

    #[test]
    fn the_phase_totals_count_on_across_a_take() {
        let mut collector = Collector::default();
        let outcome = TxOutcome {
            datagrams: 1,
            bytes: 1_200,
            stop: Stop::Idle,
            pacing_at: None,
            ahead: None,
            due: true,
            cwnd_blocked: false,
            tracked_packets: 1,
            tracked_bytes: 1_150,
        };
        collector.received(3, 3_600);
        collector.attempt(2, &outcome, false, Queued::Other);
        let receive = collector.phase_totals(MeteredPhase::Receive);
        let transmit = collector.phase_totals(MeteredPhase::Transmit);
        // A take inside a phase, by a callback the phase makes.
        take(&mut collector);
        collector.received(2, 2_400);
        collector.attempt(2, &outcome, false, Queued::Other);
        assert_eq!(
            collector.phase_totals(MeteredPhase::Receive).since(receive),
            PhaseTotals {
                bytes: 2_400,
                packets: 2,
            }
        );
        assert_eq!(
            collector
                .phase_totals(MeteredPhase::Transmit)
                .since(transmit),
            PhaseTotals {
                bytes: 1_150,
                packets: 1,
            }
        );
    }

    #[test]
    fn an_attempt_counts_what_it_sent_its_write_check_and_the_amplification_stop() {
        let mut collector = Collector::default();
        let outcome = |stop, cwnd_blocked| TxOutcome {
            datagrams: 2,
            bytes: 2_400,
            stop,
            pacing_at: None,
            ahead: None,
            due: true,
            cwnd_blocked,
            tracked_packets: 0,
            tracked_bytes: 0,
        };
        collector.attempt(3, &outcome(Stop::Cwnd, false), false, Queued::Other);
        assert_eq!(
            take(&mut collector).cwnd_blocked,
            0,
            "a stop on the window whose write check does not count, as on a closing connection"
        );
        collector.attempt(3, &outcome(Stop::Idle, true), false, Queued::Other);
        collector.attempt(
            3,
            &outcome(Stop::Amplification, false),
            false,
            Queued::Other,
        );
        let counters = take(&mut collector);
        assert_eq!(
            (counters.cwnd_blocked, counters.amplification_limited),
            (1, 1)
        );
        assert_eq!((counters.packets_sent, counters.bytes_sent), (6, 4_800));
    }

    #[test]
    fn a_full_window_counts_at_the_end_of_a_write_and_before_one_only_for_a_receive_or_a_timer() {
        let mut collector = Collector::default();
        let outcome = |datagrams, cwnd_blocked| TxOutcome {
            datagrams,
            bytes: 1_200 * u32::from(datagrams),
            stop: Stop::Cwnd,
            pacing_at: None,
            ahead: None,
            due: datagrams > 0,
            cwnd_blocked,
            tracked_packets: 0,
            tracked_bytes: 0,
        };
        collector.attempt(1, &outcome(1, true), false, Queued::Other);
        collector.attempt(1, &outcome(1, true), true, Queued::Other);
        assert_eq!(take(&mut collector).cwnd_blocked, 2, "after a write");
        collector.attempt(0, &outcome(0, true), false, Queued::Other);
        assert_eq!(take(&mut collector).cwnd_blocked, 0, "for the application");
        collector.attempt(0, &outcome(0, true), true, Queued::Other);
        assert_eq!(
            take(&mut collector).cwnd_blocked,
            1,
            "for a receive or a timer"
        );
        collector.attempt(1, &outcome(1, false), true, Queued::Other);
        collector.attempt(0, &outcome(0, false), true, Queued::Other);
        assert_eq!(take(&mut collector).cwnd_blocked, 0, "with the window open");
    }

    /// Returns a handshaken pair whose server has opened one stream since its counters were last
    /// taken, so that its next harvest counts one stream opened.
    fn opened_one() -> Pair {
        let mut pair = handshaken_pair();
        let server = pair.server.conn_mut();
        server.take_counters();
        let id = server.open_stream(Dir::Uni, ORDER).expect("a stream opens");
        let mut stream = server.stream(id).expect("open");
        stream
            .send(&mut Bytes::from_static(&[7; 3_000]))
            .expect("room for it");
        stream.finish().expect("open");
        pair
    }

    /// Returns a handshaken pair whose server has bytes in flight and has counted one stream
    /// opened since its counters were last taken.
    fn in_flight() -> Pair {
        let mut pair = opened_one();
        pair.step();
        assert!(pair.server.conn().stats().bytes_in_flight > 0);
        pair
    }

    #[test]
    fn a_connection_is_harvested_at_its_first_touch_after_a_take() {
        let mut pair = in_flight();
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks::default();
        take(&mut collector);
        collector.sample(0, &mut marks, pair.server.conn_mut());
        assert_eq!(take(&mut collector).conn.streams_opened, 1);
    }

    #[test]
    fn the_receive_timestamps_of_an_advertised_ack_reach_their_count() {
        let mut pair = handshaken_pair_with(|transport| {
            transport.receive_timestamps(ReceiveTimestamps {
                legacy: true,
                request: Some(TimestampRequest {
                    max: 30,
                    exponent: 0,
                }),
                ..ReceiveTimestamps::default()
            })
        });
        let quiet = pair.now + Duration::from_secs(1);
        pair.run(quiet);
        let limits = pair.limits();
        let server = pair.server.conn_mut();
        let first = next_one_rtt_pn(server);
        for _ in 0..3 {
            server.ping();
            server.poll_transmit(&limits, &mut VecSink::new(1500), &mut InlineSealer, None);
        }
        assert_eq!(next_one_rtt_pn(server), first + 3, "three PINGs");
        // An ACK_RECEIVE_TIMESTAMPS of the PINGs, with a timestamp for each.
        let largest = first + 2;
        let mut frame = Vec::new();
        for field in [0xb0, largest, 0, 0, 2, largest, 0, 1, 0, 3, 1_000, 10, 10] {
            let value = VarInt::from_u64(field).expect("a field that fits a varint");
            let at = frame.len();
            frame.resize(at + value.encoded_size(), 0);
            value.encode(&mut frame[at..]).expect("room for the field");
        }
        let mut data = forge_one_rtt(pair.client.conn(), 0, &frame);
        let meta = RxMeta {
            src: pair.client.addr,
            dst_ip: None,
            ecn: Ecn::NotEct,
            ttl: None,
            stride: 0,
            rx_time: RxTime::at(limits.now),
        };
        let server = pair.server.conn_mut();
        let rx = &mut [RxDatagram {
            meta: &meta,
            data: &mut data,
        }];
        assert_eq!(server.recv_batch(limits.now, rx, None).packets, 1);
        let mut collector = Collector::default();
        collector.grow(0);
        take(&mut collector);
        collector.sample(0, &mut ConnMarks::default(), server);
        assert_eq!(take(&mut collector).conn.ack_timestamps_legacy, 3);
    }

    #[test]
    fn a_connection_whose_bytes_in_flight_fall_to_zero_is_harvested() {
        let mut pair = in_flight();
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks::default();
        collector.sample(0, &mut marks, pair.server.conn_mut());
        let quiet = pair.now + Duration::from_secs(1);
        pair.run(quiet);
        assert_eq!(pair.server.conn().stats().bytes_in_flight, 0);
        collector.sample(0, &mut marks, pair.server.conn_mut());
        assert_eq!(take(&mut collector).conn.streams_opened, 1);
    }

    /// Returns the bytes in flight and the RTT samples a take hands over for one confirmed
    /// connection whose stats are `stats`.
    fn samples_of(stats: &ConnStats) -> (Vec<u32>, Vec<u32>) {
        let inflight = u32::try_from(stats.bytes_in_flight).expect("a small flight");
        let rtt = u32::try_from(stats.smoothed_rtt.as_millis()).expect("a short RTT");
        let inflight = if inflight > 0 { vec![inflight] } else { vec![] };
        (inflight, vec![rtt])
    }

    #[test]
    fn a_touch_samples_the_bytes_in_flight_and_the_smoothed_rtt_the_connection_reports() {
        let mut pair = in_flight();
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks {
            confirmed: true,
            ..ConnMarks::default()
        };
        let mut delta = StatsDelta::default();
        collector.sample(0, &mut marks, pair.server.conn_mut());
        let stats = pair.server.conn().stats();
        assert!(stats.bytes_in_flight > 0 && stats.smoothed_rtt >= Duration::from_millis(1));
        collector.take(&mut delta);
        assert_eq!((delta.inflight_bytes, delta.rtt_ms), samples_of(&stats));
        // A visit after the handshake is confirmed samples again, here after the acknowledgments
        // came.
        let quiet = pair.now + Duration::from_secs(1);
        pair.run(quiet);
        marks.resample = true;
        let mut delta = StatsDelta::default();
        collector.visit(0, &mut marks, pair.server.conn_mut());
        let later = pair.server.conn().stats();
        assert_ne!(later.bytes_in_flight, stats.bytes_in_flight);
        collector.take(&mut delta);
        assert_eq!((delta.inflight_bytes, delta.rtt_ms), samples_of(&later));
    }

    /// Takes what `collector` counted as the driver's take does, first harvesting the connection
    /// in slot 0, `conn`, if the collector names it as idle with counts no touch took.
    fn take_idle(
        collector: &mut Collector,
        marks: &mut ConnMarks,
        conn: &mut Connection,
    ) -> StatsBlock {
        collector.for_each_idle(|collector, index| {
            assert_eq!(index, 0);
            collector.harvest_idle(index, marks, conn);
        });
        take(collector)
    }

    #[test]
    fn counts_after_a_connection_s_last_harvest_reach_the_take_after_the_next_without_a_touch() {
        let mut pair = in_flight();
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks::default();
        take(&mut collector);
        let server = pair.server.conn_mut();
        server.take_counters();
        collector.sample(0, &mut marks, server);
        // A later visit opens a stream, leaves bytes in flight and is the connection's last touch.
        server.open_stream(Dir::Uni, ORDER).expect("a stream opens");
        collector.visit(0, &mut marks, server);
        let opened: Vec<u64> = (0..3)
            .map(|_| {
                take_idle(&mut collector, &mut marks, server)
                    .conn
                    .streams_opened
            })
            .collect();
        assert_eq!(opened, [0, 1, 0]);
    }

    #[test]
    fn a_visit_that_leaves_no_bytes_in_flight_harvests_what_its_turn_counted_after_a_due_touch() {
        let mut pair = handshaken_pair();
        let client = pair.client.conn_mut();
        let id = client.open_stream(Dir::Uni, ORDER).expect("a stream opens");
        let mut stream = client.stream(id).expect("open");
        stream
            .send(&mut Bytes::from_static(&[7; 3_000]))
            .expect("room for it");
        stream.finish().expect("open");
        let quiet = pair.now + Duration::from_secs(1);
        pair.run(quiet);
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks::default();
        take(&mut collector);
        let server = pair.server.conn_mut();
        assert_eq!(server.stats().bytes_in_flight, 0);
        // The receive that opened the client's stream is the first touch after the take. The
        // session's turn after it reads the stream to its end and is handed its last edge, which
        // reaps it.
        collector.sample(0, &mut marks, server);
        let mut stream = server.stream(id).expect("the client's stream");
        let len = stream.readable().segments().map(Bytes::len).sum();
        stream.consume(len).expect("the bytes are readable");
        server.readiness().for_each(drop);
        collector.visit(0, &mut marks, server);
        let conn = take(&mut collector).conn;
        assert_eq!((conn.streams_opened, conn.streams_closed), (1, 1));
        let mut named = 0;
        collector.for_each_idle(|_, _| named += 1);
        assert_eq!(named, 0, "nothing is left for the take after");
    }

    #[test]
    fn a_take_leaves_a_connection_touched_since_the_last_take_to_its_touches() {
        let mut pair = in_flight();
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks::default();
        let server = pair.server.conn_mut();
        let named = |collector: &mut Collector| {
            let mut named = 0;
            collector.for_each_idle(|_, _| named += 1);
            named
        };
        take(&mut collector);
        collector.sample(0, &mut marks, server);
        collector.visit(0, &mut marks, server);
        take(&mut collector);
        // The first touch after the take harvests it; a later visit that leaves bytes in flight
        // leaves counts for later.
        collector.sample(0, &mut marks, server);
        collector.visit(0, &mut marks, server);
        assert_eq!(named(&mut collector), 0);
        take(&mut collector);
        assert_eq!(named(&mut collector), 1, "untouched since the last take");
    }

    #[test]
    fn a_touch_that_leaves_no_bytes_in_flight_and_no_counts_does_not_mark_its_connection() {
        let mut pair = handshaken_pair();
        let quiet = pair.now + Duration::from_secs(1);
        pair.run(quiet);
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks::default();
        take(&mut collector);
        let server = pair.server.conn_mut();
        assert_eq!(server.stats().bytes_in_flight, 0);
        collector.sample(0, &mut marks, server);
        // The touches after the harvest find nothing counted since it, as an acknowledgment sent
        // after the session's turn.
        collector.sample(0, &mut marks, server);
        collector.visit(0, &mut marks, server);
        take(&mut collector);
        let mut named = 0;
        collector.for_each_idle(|_, _| named += 1);
        assert_eq!(named, 0, "the take after has nothing to harvest");
    }

    /// Returns `n` connections' marks, each touched again after its harvest, so that each holds
    /// counts no harvest took.
    fn touched_again(collector: &mut Collector, n: usize) -> Vec<ConnMarks> {
        collector.grow(n as u32 - 1);
        let mut marks = vec![ConnMarks::default(); n];
        for (index, marks) in (0..).zip(&mut marks) {
            collector.harvested(index, marks);
            collector.mark_unharvested(index);
        }
        marks
    }

    /// Takes what `collector` counted as the driver's take does, after harvesting the connections
    /// it names as idle with counts no touch took; returns their slots.
    fn take_named(collector: &mut Collector, marks: &mut [ConnMarks]) -> Vec<u32> {
        let mut named = Vec::new();
        collector.for_each_idle(|collector, index| {
            collector.harvested(index, &mut marks[index as usize]);
            named.push(index);
        });
        take(collector);
        named
    }

    #[test]
    fn a_take_harvests_a_bounded_number_of_idle_connections_and_leaves_the_rest_to_later_takes() {
        let mut collector = Collector::default();
        let mut marks = touched_again(&mut collector, IDLE_HARVESTS * 2 + 10);
        take(&mut collector);
        let named: Vec<usize> = (0..4)
            .map(|_| take_named(&mut collector, &mut marks).len())
            .collect();
        assert_eq!(named, [IDLE_HARVESTS, IDLE_HARVESTS, 10, 0]);
    }

    #[test]
    fn a_take_harvests_idle_connections_from_where_the_take_before_stopped() {
        let mut collector = Collector::default();
        let mut marks = touched_again(&mut collector, IDLE_HARVESTS * 3);
        take(&mut collector);
        let first = take_named(&mut collector, &mut marks);
        // The connections the first take harvested are harvested and touched again.
        for &index in &first {
            collector.harvested(index, &mut marks[index as usize]);
            collector.mark_unharvested(index);
        }
        let second = take_named(&mut collector, &mut marks);
        let third = take_named(&mut collector, &mut marks);
        let cap = IDLE_HARVESTS as u32;
        assert_eq!(first, (0..cap).collect::<Vec<_>>());
        assert_eq!(second, (cap..2 * cap).collect::<Vec<_>>());
        assert_eq!(
            third,
            (2 * cap..3 * cap).collect::<Vec<_>>(),
            "those waiting longest go first"
        );
    }

    #[test]
    fn a_visit_harvests_a_connection_at_its_first_touch_after_a_take() {
        let mut pair = in_flight();
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks::default();
        take(&mut collector);
        collector.visit(0, &mut marks, pair.server.conn_mut());
        assert_eq!(take(&mut collector).conn.streams_opened, 1);
    }

    #[test]
    fn a_connection_s_own_resets_count_with_the_peer_s_by_code() {
        let mut pair = handshaken_pair();
        let server = pair.server.conn_mut();
        server.take_counters();
        for code in [1, 1, 2, 3, 4, 5] {
            let id = server.open_stream(Dir::Uni, ORDER).expect("a stream opens");
            let mut stream = server.stream(id).expect("open");
            stream.reset(AppCode::from_u32(code)).expect("open");
        }
        let mut collector = Collector::default();
        collector.stream_reset(AppCode::from_u32(1));
        collector.add_conn(server.take_counters());
        let resets = take(&mut collector).stream_resets;
        assert_eq!(resets.get(CloseCode::Application(1)), 3);
        // The connection keeps four codes apart, and the fifth counts only in the total.
        assert_eq!((resets.overflow(), resets.total()), (1, 7));
    }

    #[test]
    fn a_freed_connection_is_harvested() {
        let mut pair = opened_one();
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks::default();
        collector.sample(0, &mut marks, pair.server.conn_mut());
        collector.retire(0, &mut marks, pair.server.conn_mut());
        assert_eq!(take(&mut collector).conn.streams_opened, 1);
    }

    #[test]
    fn a_freed_connection_gives_no_samples() {
        let mut pair = opened_one();
        pair.step();
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks {
            confirmed: true,
            ..ConnMarks::default()
        };
        collector.sample(0, &mut marks, pair.server.conn_mut());
        collector.retire(0, &mut marks, pair.server.conn_mut());
        let mut delta = StatsDelta::default();
        collector.take(&mut delta);
        assert_eq!(
            (
                delta.rtt_ms.len(),
                delta.inflight_bytes.len(),
                delta.bandwidth.len()
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn a_visit_after_confirmation_gives_no_bandwidth_sample_for_a_controller_that_keeps_none() {
        let mut pair = handshaken_pair();
        let server = pair.server.conn_mut();
        assert_eq!(server.bandwidth(), None);
        let mut collector = Collector::default();
        collector.grow(0);
        let mut marks = ConnMarks {
            confirmed: true,
            resample: true,
            ..ConnMarks::default()
        };
        collector.visit(0, &mut marks, server);
        let mut delta = StatsDelta::default();
        collector.take(&mut delta);
        assert_eq!(delta.rtt_ms.len(), 1, "the visit wrote the sample");
        assert_eq!(delta.bandwidth, []);
    }

    #[test]
    fn a_bbr3_connection_before_its_first_rate_sample_gives_a_bandwidth_sample_of_0() {
        let mut collector = Collector::default();
        collector.grow(2);
        // BBR3 before its first rate sample, BBR3 with an estimate, and a free slot.
        collector.side[0] = Sample {
            bandwidth_complement: !0,
            ..FREE
        };
        collector.side[1] = Sample {
            bandwidth_complement: !5_000,
            ..FREE
        };
        let mut delta = StatsDelta::default();
        collector.take(&mut delta);
        assert_eq!(delta.bandwidth, [0, 5_000]);
    }

    #[test]
    fn harvested_replays_and_their_drops_count_with_the_receive_batches() {
        let mut collector = Collector::default();
        let mut counters = ConnCounters {
            replayed_packets: 4,
            ..ConnCounters::default()
        };
        counters.drops[PacketDrop::DuplicatePacket.index()] = 2;
        counters.drops[PacketDrop::InvalidSrcPort.index()] = 1;
        collector.add_conn(counters);
        let counted = take(&mut collector);
        assert_eq!(counted.packets_processed, 4);
        assert_eq!(counted.drops[PacketDrop::DuplicatePacket.index()], 2);
        assert_eq!(
            counted.drops[PacketDrop::InvalidSrcPort.index()],
            0,
            "the source port drops count it"
        );
    }

    #[test]
    fn harvested_0rtt_counts_reach_the_stats_block() {
        let mut collector = Collector::default();
        collector.add_conn(ConnCounters {
            zero_rtt_accepted: 1,
            zero_rtt_rejected: 2,
            buffered_zero_rtt: 3,
            ..ConnCounters::default()
        });
        collector.summary(&RecvSummary {
            buffered: 4,
            ..RecvSummary::default()
        });
        let counted = take(&mut collector);
        assert_eq!(
            (
                counted.conn.zero_rtt_accepted,
                counted.conn.zero_rtt_rejected
            ),
            (1, 2)
        );
        assert_eq!(
            counted.buffered_for_keys, 7,
            "buffered 0-RTT counts with the other packets buffered for their keys"
        );
    }

    #[test]
    fn a_receive_batch_counts_its_packets_and_drops() {
        let mut collector = Collector::default();
        let mut summary = RecvSummary {
            packets: 5,
            scone_flow_indicators: 2,
            ..RecvSummary::default()
        };
        summary.drops[PacketDrop::DecryptionError.index()] = 3;
        summary.drops[PacketDrop::InvalidSrcPort.index()] = 1;
        collector.summary(&summary);
        let counted = take(&mut collector);
        assert_eq!(counted.packets_processed, 5);
        assert_eq!(counted.drops[PacketDrop::DecryptionError.index()], 3);
        assert_eq!(counted.drops[PacketDrop::InvalidSrcPort.index()], 0);
        assert_eq!(counted.scone_flow_indicators, 2);
    }

    #[test]
    fn the_endpoint_counters_map_to_the_names_mvfst_counts() {
        let mut collector = Collector::default();
        let mut counters = EndpointCounters {
            initials_unknown: 2,
            initials_reserved: 3,
            malformed: 4,
            short_initial: 5,
            unsupported_version: 6,
            not_listening: 7,
            other_worker: 8,
            version_negotiations: 9,
            refusals: 10,
            health_checks: 11,
            replies_rate_limited: 12,
            gate_refusals: 13,
            accept_packets: 14,
            accept_buffered: 17,
            accept_scone_flow_indicators: 18,
            ..EndpointCounters::default()
        };
        counters.initials[0] = 1;
        counters.accept_drops[PacketDrop::DuplicatePacket.index()] = 15;
        counters.accept_drops[PacketDrop::InvalidSrcPort.index()] = 16;
        collector.fold_endpoint(counters);
        let c = take(&mut collector);
        assert_eq!(
            (c.initials[0], c.initials_unknown, c.initials_reserved),
            (1, 2, 3)
        );
        assert_eq!(c.drops[PacketDrop::ParseErrorLongHeader.index()], 4);
        assert_eq!(c.drops[PacketDrop::InvalidPacketSize.index()], 5);
        assert_eq!(c.drops[PacketDrop::InvalidPacketVersion.index()], 6);
        assert_eq!(c.worker_not_initialized, 7);
        assert_eq!(
            (c.forwarded_out, c.forward_dropped),
            (0, 0),
            "the driver counts what became of a datagram for another worker"
        );
        assert_eq!(
            (c.version_negotiations, c.refusals, c.health_checks),
            (9, 10, 11)
        );
        assert_eq!((c.replies_rate_limited, c.gate_refusals), (12, 13));
        assert_eq!(c.packets_processed, 14);
        assert_eq!(c.drops[PacketDrop::DuplicatePacket.index()], 15);
        assert_eq!(c.drops[PacketDrop::InvalidSrcPort.index()], 0);
        assert_eq!(c.buffered_for_keys, 17);
        assert_eq!(c.scone_flow_indicators, 18);
    }

    #[test]
    fn the_endpoint_s_token_counts_carry_over() {
        let mut collector = Collector::default();
        collector.fold_endpoint(EndpointCounters {
            new_tokens_received: 2,
            token_decrypt_failures: 3,
            conns_rate_limited: 4,
            invalid_retry_tokens: 5,
            ..EndpointCounters::default()
        });
        let c = take(&mut collector);
        assert_eq!(
            (
                c.new_tokens_received,
                c.token_decrypt_failures,
                c.conns_rate_limited,
                c.invalid_retry_tokens
            ),
            (2, 3, 4, 5)
        );
    }

    #[test]
    fn the_endpoint_s_connection_id_counts_carry_over() {
        let mut collector = Collector::default();
        let mut counters = EndpointCounters {
            cid_collisions: 2,
            cid_exhausted: 3,
            ..EndpointCounters::default()
        };
        counters.cid_draws[0] = 7;
        counters.cid_draws[2] = 1;
        collector.fold_endpoint(counters);
        let c = take(&mut collector);
        let mut draws = [0; CID_ATTEMPTS];
        draws[0] = 7;
        draws[2] = 1;
        assert_eq!(c.cid_draws, draws);
        assert_eq!((c.cid_collisions, c.cid_exhausted), (2, 3));
    }

    #[test]
    fn steered_unknown_connections_are_taken_out_of_the_endpoint_counts() {
        let mut collector = Collector::default();
        collector.steered_unknown();
        collector.fold_endpoint(EndpointCounters {
            unknown_connection: 3,
            ..EndpointCounters::default()
        });
        assert_eq!(take(&mut collector).connection_not_found, 2);
        // The correction applies once.
        collector.fold_endpoint(EndpointCounters {
            unknown_connection: 1,
            ..EndpointCounters::default()
        });
        assert_eq!(take(&mut collector).connection_not_found, 1);
    }

    #[test]
    fn route_miss_reasons_fold_apart_and_only_not_found_is_connection_not_found() {
        let mut collector = Collector::default();
        collector.steered_unknown();
        collector.fold_endpoint(EndpointCounters {
            unknown_connection: 3,
            not_found: 4,
            wrong_host: 5,
            unknown_cid_version: 6,
            cannot_forward: 7,
            invalid_packet_cid: 8,
            stateless_resets: 9,
            ..EndpointCounters::default()
        });
        let c = take(&mut collector);
        assert_eq!(
            (c.wrong_host, c.unknown_cid_version, c.cannot_forward),
            (5, 6, 7)
        );
        assert_eq!(c.drops[PacketDrop::InvalidPacketCid.index()], 8);
        // Every reset counts, whatever its miss, but only a miss not found is CONNECTION_NOT_FOUND.
        assert_eq!((c.connection_not_found, c.stateless_resets), (3 - 1 + 4, 9));
    }

    #[test]
    fn the_driver_s_cumulative_counts_are_taken_as_the_change_since_the_last_fold() {
        let mut collector = Collector::default();
        let mut tx = TxCounters::default();
        tx.send_errors[1] = 2;
        tx.txtime_early = 3;
        tx.txtime_held = 4;
        tx.txtime_sampling_stopped = 1;
        collector.fold_driver(tx, 5, 6);
        tx.send_errors[1] = 7;
        tx.txtime_early = 8;
        collector.fold_driver(tx, 9, 10);
        let c = take(&mut collector);
        assert_eq!(c.send_errors[1], 7);
        assert_eq!(
            (c.txtime_early, c.txtime_held, c.txtime_sampling_stopped),
            (8, 4, 1)
        );
        assert_eq!(c.drops[PacketDrop::InvalidSrcPort.index()], 9);
        assert_eq!(c.cannot_make_transport, 10);
        collector.fold_driver(tx, 9, 11);
        let c = take(&mut collector);
        assert_eq!((c.send_errors[1], c.txtime_early), (0, 0));
        assert_eq!(c.cannot_make_transport, 1);
    }

    #[test]
    fn transmit_counters_add_their_errors_and_release_samples() {
        let mut total = TxCounters::default();
        let mut counted = TxCounters::default();
        counted.calls = 1;
        counted.send_errors[5] = 2;
        counted.txtime_early = 3;
        counted.txtime_held = 4;
        counted.txtime_sampling_stopped = 1;
        add_tx(&mut total, &counted);
        add_tx(&mut total, &counted);
        assert_eq!(total.calls, 2);
        assert_eq!(total.send_errors[5], 4);
        assert_eq!(
            (
                total.txtime_early,
                total.txtime_held,
                total.txtime_sampling_stopped
            ),
            (6, 8, 2)
        );
    }

    /// Times the take over 50,000 idle connections, with the folds and the scan for idle
    /// connections to harvest that come with it. Run it on demand, with `--ignored`, in an
    /// optimized build.
    #[test]
    #[ignore = "a timing harness, run on demand in an optimized build"]
    fn time_a_take_over_50k_idle_connections() {
        const CONNECTIONS: u32 = 50_000;
        let mut collector = Collector::default();
        collector.grow(CONNECTIONS - 1);
        for (i, slot) in collector.side.iter_mut().enumerate() {
            *slot = Sample {
                rtt_ms: 20 + (i % 7) as u32,
                inflight: 0,
                bandwidth_complement: !1_000_000,
            };
        }
        let mut delta = StatsDelta::default();
        collector.take(&mut delta);
        let mut times: Vec<u128> = (0..1_000)
            .map(|_| {
                let start = Instant::now();
                collector.fold_endpoint(EndpointCounters::default());
                collector.fold_driver(TxCounters::default(), 0, 0);
                collector.for_each_idle(|_, _| unreachable!("no connection was touched"));
                collector.take(&mut delta);
                start.elapsed().as_nanos()
            })
            .collect();
        times.sort_unstable();
        eprintln!(
            "take over {CONNECTIONS} idle connections: min {} ns, median {} ns, p99 {} ns; \
             side array {} B and harvest marks 2 bits per connection",
            times[0],
            times[times.len() / 2],
            times[times.len() * 99 / 100],
            std::mem::size_of::<Sample>(),
        );
        assert_eq!(delta.rtt_ms.len(), CONNECTIONS as usize);
        assert!(delta.inflight_bytes.is_empty());
        assert_eq!(delta.bandwidth.len(), CONNECTIONS as usize);
    }
}
