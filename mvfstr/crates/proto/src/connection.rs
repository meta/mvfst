/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A QUIC connection and its public operations.
//!
//! A [`Connection`] is plain data driven through `&mut self`. It is `Send`, so it can move between
//! threads, and `!Sync`; it does not use interior mutability or refer to the endpoint or other
//! connections. Every input is a method call, and the connection calls back only into the sink
//! and sealer passed to [`Connection::poll_transmit`].
//!
//! The submodules hold packet processing (`recv`: header protection, decryption, frame dispatch,
//! the TLS glue and key installation), the transmit attempt (`send`), the transport parameters
//! (`params`), 1-RTT key phases (`key_update`, RFC 9001) and path validation with passive migration
//! (`path`, RFC 9000). This module holds the state they share, the timers (one
//! [`Connection::next_deadline`] for loss and PTO, delayed ACKs, the idle timeout, the closing and
//! draining periods, key discard and path validation), the methods that close the connection
//! (RFC 9000), connection ID issuance and the key update policy.

#[cfg(all(test, feature = "rustls"))]
mod accessor_tests;
#[cfg(all(test, feature = "rustls"))]
mod ack_tests;
mod buffered;
#[cfg(all(test, feature = "rustls"))]
mod cc_tests;
#[cfg(all(test, feature = "rustls"))]
mod client_auth_tests;
#[cfg(all(test, feature = "rustls"))]
mod client_tests;
#[cfg(all(test, feature = "rustls"))]
mod counter_tests;
#[cfg(all(test, feature = "rustls"))]
mod datagram_tests;
#[cfg(all(test, feature = "rustls"))]
mod deadline_tests;
#[cfg(all(test, feature = "rustls"))]
mod early_tests;
#[cfg(all(test, feature = "rustls"))]
mod horizon_tests;
mod key_update;
#[cfg(all(test, feature = "rustls"))]
mod manage_tests;
mod params;
mod path;
#[cfg(all(test, feature = "rustls"))]
mod publish_tests;
#[cfg(all(test, feature = "rustls"))]
mod rate_tests;
#[cfg(all(test, feature = "rustls"))]
mod receive_timestamp_tests;
mod recv;
#[cfg(all(test, feature = "rustls"))]
mod reset_at_tests;
#[cfg(feature = "ack-samples")]
mod sample;
#[cfg(all(test, feature = "rustls"))]
mod scone_tests;
mod send;
#[cfg(all(test, feature = "rustls"))]
mod share_tests;
#[cfg(all(test, feature = "rustls"))]
#[expect(
    clippy::single_range_in_vec_init,
    reason = "a one-element array of ranges is an ACK frame with one range"
)]
mod stream_tap_tests;
#[cfg(all(test, feature = "rustls"))]
mod stream_tests;
mod streams;
#[cfg(all(test, feature = "rustls"))]
#[expect(
    clippy::single_range_in_vec_init,
    reason = "a one-element array of ranges is an ACK frame with one range"
)]
mod tap_tests;
#[cfg(all(test, feature = "rustls"))]
mod tests;
#[cfg(all(test, feature = "rustls"))]
mod tls_tests;
#[cfg(all(test, feature = "rustls"))]
mod token_tests;

use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use buffered::BufferedPackets;
pub(crate) use buffered::DatagramPool;
use bytes::Bytes;
use key_update::KeyPhases;
use mvfstr_crypto::KeySet;
use mvfstr_crypto::PacketKeys;
use mvfstr_crypto::Sealer;
use mvfstr_tls::Level;
use mvfstr_tls::TlsError;
use mvfstr_tls::TlsFailure;
use mvfstr_tls::TlsInput;
use mvfstr_tls::TlsSession;
use mvfstr_tls::TlsStep;
use mvfstr_wire::AckForm;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Dir;
use mvfstr_wire::ResetToken;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::TransportErrorCode;
use mvfstr_wire::TransportParameters;
use mvfstr_wire::VarInt;
use mvfstr_wire::Version;
pub use params::RawTransportParams;
pub use params::RawTransportParamsIter;
use path::AltPath;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::ServerName;

use crate::AlpnPolicy;
use crate::AmplificationCredit;
use crate::AppCode;
use crate::BufQueue;
use crate::ClientTls;
use crate::CloseReason;
use crate::CongestionControl;
use crate::ConnEvent;
use crate::DatagramError;
use crate::DatagramStats;
use crate::EndpointEvent;
use crate::Initiator;
use crate::KeepAlive;
use crate::KeyUpdatePolicy;
use crate::LossRecoveryRules;
use crate::MvfstOrder;
use crate::OpenError;
use crate::PacketDrop;
use crate::Prioritizer;
use crate::Random;
use crate::RecvSummary;
use crate::RxDatagram;
use crate::SegmentSink;
use crate::SendOrder;
use crate::ServerTls;
use crate::StreamError;
use crate::StreamMut;
use crate::StreamReady;
use crate::TransportConfig;
use crate::TxExplain;
use crate::TxLimits;
use crate::TxOutcome;
use crate::TxReport;
use crate::cc::AckOrLoss;
use crate::cc::AckPart;
use crate::cc::Cc;
use crate::cc::CcConfig;
use crate::cc::CcStart;
use crate::cc::CongestionSignal;
use crate::cid::CidGenerator;
use crate::cid::Cids;
use crate::cid::ConnRng;
use crate::cid::DrawnCid;
use crate::cid::LocalCids;
use crate::cid::MAX_LOCAL_CIDS;
use crate::cid::PeerCids;
use crate::cid::Replaced;
use crate::config::ConfigError;
use crate::datagram;
use crate::endpoint::SrcPortState;
use crate::pacer::BurstProgram;
use crate::pacer::Bursts;
use crate::pacer::Pacer;
use crate::pacer::PacingUnavailable;
use crate::recovery::LossRecovery;
use crate::recovery::RecoveryConfig;
use crate::recovery::Space;
use crate::recovery::loss::TimeoutOutcome;
use crate::recovery::sent::LossSummary;
use crate::sources::AckedRun;
use crate::sources::CloseFrame;
use crate::sources::LossCause;
use crate::sources::Sources;
use crate::sources::path::ALTERNATE;
use crate::sources::path::CURRENT;
use crate::streams::conn::StreamState;
use crate::streams::guard::StreamCounters;
use crate::streams::recv_buf::PagePool;
use crate::streams::recv_buf::RecvBuffer;
use crate::streams::send_buf::SendBuffer;
use crate::tap::CcFacts;
use crate::tap::Cx;
use crate::tap::LossTap;
use crate::tap::TapBuf;
use crate::tap::TapState;
use crate::tap::Written;
use crate::tap::cause;
use crate::tap::mask;
use crate::token::TokenCipher;

/// The smallest datagram every QUIC path carries, and the least a datagram carrying a client's
/// Initial or any ack-eliciting Initial takes (RFC 9000).
pub(crate) const MIN_DATAGRAM: u16 = 1200;
/// The number of ACK ranges kept per space.
const MAX_ACK_RANGES: usize = 32;
/// The out-of-order CRYPTO bytes a level holds past the bytes TLS has read; RFC 9000 requires at
/// least 4,096.
const MAX_CRYPTO_BUFFER: u64 = 64 * 1024;
/// The timer granularity of loss recovery (RFC 9002).
const GRANULARITY: Duration = Duration::from_millis(1);

/// A throttling signal's token bucket: its level is `tokens` bytes at `at`, rises at `rate` bytes
/// per second up to `burst` bytes, and falls by each datagram sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThrottleBucket {
    /// The bytes per second the level rises by.
    pub rate: u64,
    /// The level at `at`, in bytes.
    pub tokens: u64,
    /// When the level was `tokens`.
    pub at: Instant,
    /// The highest level, in bytes.
    pub burst: u64,
}

/// A connection error: the CONNECTION_CLOSE sent for a protocol violation or TLS failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConnError {
    pub(crate) code: TransportErrorCode,
    pub(crate) frame_type: Option<VarInt>,
    pub(crate) reason: &'static str,
}

impl ConnError {
    pub(crate) fn new(code: TransportErrorCode, reason: &'static str) -> Self {
        Self {
            code,
            frame_type: None,
            reason,
        }
    }
}

/// The reason [`Connection::tls_deliver`] refused a step; the connection did not change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsDeliverError {
    /// The connection is not waiting for a step: its handshake runs on rustls inside it, or
    /// [`tls_input`](Connection::tls_input) has not returned an input since the last step.
    NotPending,
    /// The connection is closed. Its host's work is cancelled once
    /// [`take_tls_cancel`](Connection::take_tls_cancel) has returned `true` and the caller has
    /// called [`TlsHost::cancel`](mvfstr_tls::TlsHost::cancel).
    Closed,
}

impl fmt::Display for TlsDeliverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotPending => "the connection waits for no TLS step",
            Self::Closed => "the connection is closed",
        })
    }
}

impl std::error::Error for TlsDeliverError {}

/// One packet number space's keys and received CRYPTO bytes; its frame sources live in
/// [`Sources`].
#[derive(Debug, Default)]
struct PacketSpace {
    keys: Option<KeySet>,
    discarded: bool,
    crypto_recv: RecvBuffer,
}

/// What the TLS host of an External handshake holds for the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostState {
    /// The host does not hold state: it has not had an input, it has answered `Finish`, or its
    /// work was cancelled after a close.
    Idle,
    /// The handshake's state.
    Live,
    /// The state it frees once it answers the `Finish` input it has.
    Finishing,
}

/// Where the connection is in its life (RFC 9000).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Handshaking or established.
    Open,
    /// Sent CONNECTION_CLOSE; answers received packets with it until `deadline`.
    Closing {
        deadline: Instant,
        /// Packets received since closing.
        received: u32,
        /// The received count at which the CLOSE is sent again; doubles each time.
        next_reply: u32,
    },
    /// The peer closed; the connection does not send until `deadline`.
    Draining { deadline: Instant },
    /// Gone: `Drained` has been reported.
    Drained,
}

/// The current path's address validation (RFC 9000).
#[derive(Clone, Copy, Debug, Default)]
struct PathCredit {
    validated: bool,
    received: u64,
    sent: u64,
    /// The bytes each packet received grants under [`AmplificationCredit::PerPacket`]; 0 under
    /// [`AmplificationCredit::Rfc`].
    grant: u32,
    /// The bytes granted so far under [`AmplificationCredit::PerPacket`].
    granted: u64,
}

impl PathCredit {
    /// Returns the bytes that may still be sent before validation: three times those received, or
    /// the bytes granted under [`AmplificationCredit::PerPacket`], less those sent, counting every
    /// byte of every datagram.
    fn credit(&self) -> u64 {
        if self.validated {
            u64::MAX
        } else if self.grant == 0 {
            self.received.saturating_mul(3).saturating_sub(self.sent)
        } else {
            self.granted.saturating_sub(self.sent)
        }
    }
}

/// Handshake progress (RFC 9001).
#[derive(Debug, Default)]
struct Handshake {
    complete: bool,
    confirmed: bool,
    peer_params: Option<PeerParams>,
    /// What a handshake on rustls negotiated, taken when it completes: a server's rustls state is
    /// freed then.
    #[cfg(feature = "rustls")]
    tls_info: Option<TlsInfo>,
}

/// The peer's transport parameters, once checked and applied.
#[derive(Debug)]
struct PeerParams {
    decoded: TransportParameters,
    /// The extension as received.
    raw: Box<[u8]>,
}

/// The idle timer (RFC 9000).
#[derive(Clone, Copy, Debug)]
struct IdleTimer {
    /// When the timer last restarted.
    base: Instant,
    /// Whether an ack-eliciting packet was sent since the last packet was received; only the
    /// first one restarts the timer.
    sent_since_receive: bool,
}

/// The Retry a client followed (RFC 9000).
#[derive(Debug)]
struct RetryState {
    /// The token every later Initial carries.
    token: Bytes,
    /// The Retry's Source Connection ID.
    scid: ConnectionId,
}

/// What a server issues its NEW_TOKEN token with (RFC 9000): the endpoint's token cipher, and
/// the Unix time of the connection's creation, from which the token's issue time is counted.
#[derive(Debug)]
struct TokenIssue {
    cipher: Arc<TokenCipher>,
    unix_created_ms: u64,
}

/// 0-RTT state (RFC 9001).
#[derive(Debug)]
struct EarlyState {
    /// A client's 0-RTT write keys, until the handshake completes; a server's 0-RTT read keys,
    /// from the TLS output that accepts early data until three PTOs after the server opens its
    /// first 1-RTT packet.
    keys: Option<PacketKeys>,
    /// A client's view of the parameters the server remembered (RFC 9000), in force until the
    /// server's own arrive.
    params: Option<TransportParameters>,
    /// When a server drops its 0-RTT keys, once it has opened a 1-RTT packet (RFC 9001).
    discard_at: Option<Instant>,
}

/// What a connection is created with; the endpoint builds it.
#[derive(Clone, Debug)]
pub(crate) struct ConnSetup {
    pub(crate) now: Instant,
    pub(crate) version: Version,
    pub(crate) transport: Arc<TransportConfig>,
    pub(crate) alpn: AlpnPolicy,
    pub(crate) remote: SocketAddr,
    pub(crate) local_ip: Option<IpAddr>,
    /// This endpoint's connection ID.
    pub(crate) local_cid: ConnectionId,
    /// The peer's connection ID; for a client, the random first Destination Connection ID.
    pub(crate) remote_cid: ConnectionId,
    /// The Destination Connection ID of the client's first Initial.
    pub(crate) original_dcid: ConnectionId,
    /// The generator of the connection's later connection IDs and their reset tokens.
    pub(crate) cids: CidGenerator,
    /// The seed of the connection's random source.
    pub(crate) rng_seed: [u8; 32],
    /// How far ahead of now the connection may build paced runs.
    pub(crate) horizon: Duration,
    /// The endpoint's source port blocklist, which a server connection checks when its peer
    /// moves.
    pub(crate) src_ports: Option<Arc<SrcPortState>>,
    /// The endpoint's buffers for packets kept until their keys arrive.
    pub(crate) pool: DatagramPool,
    /// The endpoint's receive pages.
    pub(crate) pages: PagePool,
    /// Whether a valid NEW_TOKEN token validated the client's address.
    pub(crate) address_validated: bool,
    /// For a server, the Destination Connection ID of the client's first Initial when the client
    /// followed a Retry, from the retry token.
    pub(crate) retry_original: Option<ConnectionId>,
    /// The endpoint's token cipher and the Unix time at `now`, with which a server connection
    /// issues a NEW_TOKEN token once its handshake is done.
    /// When the client's Initial carried no token, no clock was read for it, and the time is the
    /// driver's Unix time rounded down to the second, so the token's issue time can be up to a
    /// second early.
    pub(crate) tokens: Option<(Arc<TokenCipher>, Duration)>,
}

impl ConnSetup {
    /// Returns the setup with its horizon lowered so that the advertised max_ack_delay stays below
    /// 2^14 ms, as RFC 9000 requires.
    fn with_capped_horizon(self) -> Self {
        let max_ack_delay = self.transport.ack_policy().max_ack_delay;
        Self {
            horizon: params::capped_horizon(self.horizon, max_ack_delay),
            ..self
        }
    }
}

/// Changes to the peer's connection IDs and the paths that a connection has yet to act on, as bits
/// of one byte. Both marks share the byte to keep the connection's inline size down.
#[derive(Clone, Copy, Debug)]
struct PeerChanges(u8);

impl PeerChanges {
    /// The peer's IDs, the first use of one, or a path's address changed, so the peer reset tokens
    /// may have changed.
    const IDS: Self = Self(1);
    /// Peer IDs were retired, so more of them may wait for an acknowledgment than the bound allows.
    /// An acknowledgment is not marked: it only lowers that count.
    const RETIRED: Self = Self(2);
    /// Both changes.
    const IDS_AND_RETIRED: Self = Self(Self::IDS.0 | Self::RETIRED.0);

    fn mark(&mut self, changes: Self) {
        self.0 |= changes.0;
    }

    fn contains(self, change: Self) -> bool {
        self.0 & change.0 != 0
    }

    /// Clears `change` and returns whether it was marked.
    fn take(&mut self, change: Self) -> bool {
        let marked = self.contains(change);
        self.0 &= !change.0;
        marked
    }
}

/// The SCONE packets (draft-ietf-scone-protocol) a server sends ahead of its 1-RTT packets.
#[derive(Clone, Copy, Debug, Default)]
struct SconeSend {
    /// Whether the connection sends them: a server configured with an interval does, to a client
    /// that sent scone_supported.
    armed: bool,
    /// When the last one went; `None` before the first and after the client moves.
    last_sent: Option<Instant>,
}

/// One QUIC connection, client or server, created by
/// [`Endpoint::accept`](crate::Endpoint::accept) or [`Endpoint::connect`](crate::Endpoint::connect).
///
/// Dropping a connection does not send anything. `P` is the [`Prioritizer`] that orders its
/// streams on the wire and splits its staging budget.
pub struct Connection<P: Prioritizer = MvfstOrder> {
    side: Side,
    version: Version,
    config: Arc<TransportConfig>,
    scone: SconeSend,
    alpn_policy: AlpnPolicy,
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
    local_cid: ConnectionId,
    original_dcid: ConnectionId,
    /// The Source Connection ID of the peer's first Initial, once known; the peer's
    /// initial_source_connection_id must match it (RFC 9000).
    peer_initial_scid: Option<ConnectionId>,
    tls: TlsSession,
    tls_host: HostState,
    /// Whether [`tls_input`](Self::tls_input) has handed out `Finish`. The session has no host
    /// input after it, so a receive batch need not read the boxed session to learn that.
    tls_done: bool,
    spaces: [PacketSpace; 3],
    sources: Sources<P>,
    cid_gen: CidGenerator,
    rng: ConnRng,
    /// The 1-RTT key phases, once 1-RTT keys exist.
    key_phases: Option<KeyPhases>,
    /// The number of received packets that failed authentication, across all keys (RFC 9001).
    auth_failures: u64,
    /// The smallest integrity limit of the read keys installed so far.
    integrity_limit: u64,
    /// Whether authentication failures exceeded the integrity limit; packets then stay unopened.
    integrity_exceeded: bool,
    recovery: LossRecovery,
    cc: Cc,
    /// Why the last transmit attempt left the window underused for want of data, so ACKs do not
    /// grow it: [`reason`](crate::tap::reason) bits, 0 when it did not.
    app_limited: u8,
    pacer: Pacer,
    /// The throttling signal's token bucket, if one is set.
    throttle: Option<Box<send::Throttle>>,
    /// H_conn, how far ahead of now paced runs are built, fixed at creation.
    horizon: Duration,
    path: PathCredit,
    alt: Option<AltPath>,
    /// The address a migration not yet validated left.
    migrated_from: Option<SocketAddr>,
    /// The endpoint's source port blocklist, which a server connection checks when its peer
    /// moves.
    src_ports: Option<Arc<SrcPortState>>,
    /// The largest 1-RTT packet number received in a packet with a non-probing frame.
    largest_non_probing: Option<u64>,
    /// The Destination Connection ID of the peer's latest such packet on the current path.
    rx_dcid: ConnectionId,
    handshake: Handshake,
    peer_ack_delay_exponent: u8,
    /// The size of the datagrams built.
    mtu: u16,
    idle: IdleTimer,
    state: State,
    shutdown: bool,
    /// Keeps its peak capacity: each receive batch that carries DATAGRAM frames queues an event.
    events: VecDeque<ConnEvent>,
    endpoint_events: VecDeque<EndpointEvent>,
    /// The peer reset tokens last reported to the endpoint.
    reported_tokens: [Option<(SocketAddr, ResetToken)>; 2],
    /// The changes to the peer's IDs and the paths that the endpoint event poll and the served
    /// deadlines have yet to look at. Every site of such a change marks it, so the polls and the
    /// deadlines in between skip the peer reset token lookups and the retire bound check.
    peer_changes: PeerChanges,
    buffered: BufferedPackets,
    /// Whether keys or handshake progress may have made buffered packets processable.
    replay_due: bool,
    /// Whether the sends wait for the application's release, from the write keys' install.
    write_keys_held: bool,
    /// TLS output, reused during the handshake.
    tls_out: Vec<u8>,
    /// The sent-frame records of the packets being built, one list per space, reused.
    sent_frames: [Vec<crate::recovery::SentFrame>; 3],
    /// The sequence number of the next datagram built.
    tx_seq: u64,
    /// The instrumentation mask and the state its records continue from.
    tap: TapState,
    /// The derivation of the AckSample records, while bit 11 of the mask is set.
    #[cfg(feature = "ack-samples")]
    sample: Option<Box<sample::Derivation>>,
    /// Whether an ACK frame has newly acknowledged an ack-eliciting packet: bit 11 turned on after
    /// that starts late.
    #[cfg(feature = "ack-samples")]
    eliciting_acked: bool,
    /// The packets without an ack-eliciting frame that the running transmit attempt has sent, and
    /// their bytes. The attempt takes them when it ends to count the others.
    tx_untracked_packets: u32,
    tx_untracked_bytes: u32,
    /// The DATAGRAM frames (RFC 9221) received and not yet read.
    datagrams_received: datagram::RecvQueue,
    /// What [`stats`](Self::stats) reports from the connection's own counts.
    stats: StatsCounts,
    /// The events counted since the last `take_counters`, but those the streams and the
    /// received-packet tracking count.
    counters: ConnCounters,
    /// The low 32 bits of the datagram drop totals `gather_counters` last folded into `counters`.
    /// Fewer than 2^32 drops come between two folds, so a wrapping difference is exact.
    dgram_dropped_seen: (u32, u32),
    /// What went wrong in a local TLS failure.
    local_tls_error: Option<Box<TlsFailure>>,
    /// The Retry a client followed.
    retry: Option<Box<RetryState>>,
    /// What a server issues its NEW_TOKEN token with once its handshake is done.
    token_issue: Option<TokenIssue>,
    /// The token a test client puts in its Initials without a Retry.
    #[cfg(test)]
    test_token: Option<Bytes>,
    /// The tokens of the NEW_TOKEN frames a test client received.
    #[cfg(test)]
    new_tokens: Vec<Vec<u8>>,
    /// The received datagrams whose header a client parsed to look for a Retry.
    #[cfg(test)]
    retry_probes: u64,
    /// Discard times computed for the previous 1-RTT read keys, for tests of their cost.
    #[cfg(test)]
    key_discard_times: u64,
    /// The times `tls_due` read the TLS session for host input, for tests of its cost.
    #[cfg(test)]
    tls_input_reads: Cell<u64>,
    /// The times [`peer_tokens`](Self::peer_tokens) looked up the peer reset tokens, for tests of
    /// its cost.
    #[cfg(test)]
    peer_token_computations: Cell<u64>,
    /// The times [`check_retire_bound`](Self::check_retire_bound) checked the bound on peer IDs
    /// retired without acknowledgment, for tests of its cost.
    #[cfg(test)]
    retire_bound_checks: u64,
    /// 0-RTT keys and parameters while they are in use.
    early: Option<Box<EarlyState>>,
    /// When an ack-eliciting packet last went out or the keepalive last fired: the keepalive
    /// interval runs from here.
    keepalive_base: Instant,
    /// The latest time passed to a receive batch, transmit attempt or timer: the clock of the
    /// stream API's flow-control updates.
    now: Instant,
    /// When the connection was created, which reports of its age count from.
    created_at: Instant,
    /// `Cell` makes the connection `!Sync` while keeping it `Send`.
    _not_sync: PhantomData<Cell<()>>,
}

impl<P: Prioritizer> Connection<P> {
    /// Creates a client connection and, on rustls, its ClientHello; an External client's host
    /// writes it from the first [`tls_input`](Self::tls_input).
    pub(crate) fn client(
        setup: ConnSetup,
        tls: &ClientTls,
        server_name: ServerName<'static>,
    ) -> Result<Self, TlsError> {
        let setup = setup.with_capped_horizon();
        let params = params::local_params(
            &setup.transport,
            setup.horizon,
            params::LocalIds {
                initial_scid: setup.local_cid,
                original_dcid: None,
                reset_token: None,
                retry_scid: None,
            },
        );
        Self::client_with_params(setup, tls, server_name, encode(&params))
    }

    /// Creates a client connection whose ClientHello carries the encoded transport parameters
    /// `params`.
    fn client_with_params(
        setup: ConnSetup,
        tls: &ClientTls,
        server_name: ServerName<'static>,
        params: Vec<u8>,
    ) -> Result<Self, TlsError> {
        let session = match tls {
            #[cfg(feature = "rustls")]
            ClientTls::Rustls(tls) => {
                TlsSession::client(tls.clone(), setup.version, server_name, params)?
            }
            ClientTls::External => {
                TlsSession::external_client(setup.version, &server_name.to_str(), params)?
            }
        };
        let mut conn = Self::new(setup.cids.reset_token(&setup.local_cid), setup, session)?;
        // A client does not need to validate the path, which it chose.
        conn.path.validated = true;
        let now = conn.idle.base;
        if let Err(error) = conn.drain_tls() {
            conn.close_on_error(now, error);
        }
        #[cfg(feature = "rustls")]
        conn.start_rustls_early_data();
        Ok(conn)
    }

    /// Creates a server connection for a client's first Initial, before processing it. With
    /// `without_alpn`, a ClientHello that does not offer ALPN gets that config instead of the
    /// rustls config in `tls`.
    pub(crate) fn server(
        setup: ConnSetup,
        tls: &ServerTls,
        #[cfg(feature = "rustls")] without_alpn: Option<Arc<rustls::ServerConfig>>,
    ) -> Result<Self, TlsError> {
        let mut setup = setup.with_capped_horizon();
        let (address_validated, tokens) = (setup.address_validated, setup.tokens.take());
        let token = setup.cids.reset_token(&setup.local_cid);
        let params = params::local_params(
            &setup.transport,
            setup.horizon,
            params::LocalIds {
                initial_scid: setup.local_cid,
                original_dcid: Some(setup.retry_original.unwrap_or(setup.original_dcid)),
                // With zero-length IDs every connection would share one token.
                reset_token: (!setup.local_cid.is_empty()).then_some(token),
                retry_scid: setup.retry_original.map(|_| setup.original_dcid),
            },
        );
        let params = params::encode_server_params(&setup.transport, setup.version, params);
        let session = match tls {
            #[cfg(feature = "rustls")]
            ServerTls::Rustls(tls) => match without_alpn {
                Some(without_alpn) => TlsSession::server_choosing_by_alpn(
                    tls.clone(),
                    without_alpn,
                    setup.version,
                    params,
                )?,
                None => TlsSession::server(tls.clone(), setup.version, params)?,
            },
            ServerTls::External => {
                TlsSession::external_server(setup.version, params, setup.remote.ip())?
            }
        };
        let peer_scid = setup.remote_cid;
        let mut conn = Self::new(token, setup, session)?;
        conn.peer_initial_scid = Some(peer_scid);
        // A valid NEW_TOKEN token validates the client's address, as mvfst's
        // verifiedClientAddress does.
        conn.path.validated = address_validated;
        conn.token_issue = tokens.map(|(cipher, unix_now)| TokenIssue {
            cipher,
            unix_created_ms: u64::try_from(unix_now.as_millis()).unwrap_or(u64::MAX),
        });
        if let AmplificationCredit::PerPacket { datagrams } = conn.config.amplification_credit() {
            let size = conn.config.datagram_size().initial();
            conn.path.grant = u32::from(datagrams) * u32::from(size);
        }
        Ok(conn)
    }

    /// Makes a test client put `token` in its Initials, as if it had kept it from a NEW_TOKEN
    /// frame.
    #[cfg(test)]
    pub(crate) fn set_test_token(&mut self, token: Vec<u8>) {
        self.test_token = Some(Bytes::from(token));
    }

    /// Returns the tokens of the NEW_TOKEN frames a test client received.
    #[cfg(test)]
    pub(crate) fn new_tokens(&self) -> &[Vec<u8>] {
        &self.new_tokens
    }

    fn new(token: ResetToken, setup: ConnSetup, tls: TlsSession) -> Result<Self, TlsError> {
        let (side, version) = (tls.side(), setup.version);
        let initial = mvfstr_crypto::initial_keys(version, &setup.original_dcid, side)
            .map_err(|_| TlsError::UnsupportedVersion(version))?;
        let config = setup.transport;
        let recovery = LossRecovery::new(recovery_config(&config), side, setup.now, [0; 3])
            .expect("should accept the loss settings of a validated transport config");
        let mut rng = ConnRng::new(setup.rng_seed);
        let mtu = config.datagram_size().initial();
        let (cc, pacer) = congestion_state(&config, mtu, setup.horizon, &recovery, &mut rng);
        let integrity_limit = initial.remote.integrity_limit();
        let mut spaces: [PacketSpace; 3] = Default::default();
        spaces[Space::Initial.index()].keys = Some(initial);
        let cids = Cids {
            local: LocalCids::new(setup.local_cid, token),
            peer: PeerCids::new(setup.remote_cid, config.active_connection_id_limit()),
        };
        Ok(Self {
            side,
            version,
            alpn_policy: setup.alpn,
            remote: setup.remote,
            local_ip: setup.local_ip,
            local_cid: setup.local_cid,
            original_dcid: setup.original_dcid,
            peer_initial_scid: None,
            tls,
            tls_host: HostState::Idle,
            tls_done: false,
            spaces,
            sources: Sources::new(
                MAX_ACK_RANGES,
                StreamState::new(side, &config, setup.pages),
                cids,
            ),
            cid_gen: setup.cids,
            rng,
            key_phases: None,
            auth_failures: 0,
            integrity_limit,
            integrity_exceeded: false,
            recovery,
            cc,
            app_limited: 0,
            pacer,
            throttle: None,
            horizon: setup.horizon,
            path: PathCredit::default(),
            alt: None,
            migrated_from: None,
            src_ports: setup.src_ports,
            largest_non_probing: None,
            rx_dcid: setup.local_cid,
            handshake: Handshake::default(),
            peer_ack_delay_exponent: 3,
            mtu,
            idle: IdleTimer {
                base: setup.now,
                sent_since_receive: false,
            },
            state: State::Open,
            shutdown: false,
            events: VecDeque::new(),
            endpoint_events: VecDeque::new(),
            reported_tokens: [None; 2],
            peer_changes: PeerChanges::IDS,
            buffered: BufferedPackets::new(setup.pool),
            replay_due: false,
            write_keys_held: false,
            tls_out: Vec::new(),
            sent_frames: Default::default(),
            tx_seq: 0,
            tap: TapState::default(),
            #[cfg(feature = "ack-samples")]
            sample: None,
            #[cfg(feature = "ack-samples")]
            eliciting_acked: false,
            tx_untracked_packets: 0,
            tx_untracked_bytes: 0,
            datagrams_received: datagram::RecvQueue::new(config.datagram_recv_queue()),
            stats: StatsCounts::default(),
            counters: ConnCounters {
                paths_added: 1,
                ..ConnCounters::default()
            },
            dgram_dropped_seen: (0, 0),
            local_tls_error: None,
            retry: None,
            token_issue: None,
            #[cfg(test)]
            test_token: None,
            #[cfg(test)]
            new_tokens: Vec::new(),
            #[cfg(test)]
            retry_probes: 0,
            #[cfg(test)]
            key_discard_times: 0,
            #[cfg(test)]
            tls_input_reads: Cell::new(0),
            #[cfg(test)]
            peer_token_computations: Cell::new(0),
            #[cfg(test)]
            retire_bound_checks: 0,
            early: None,
            keepalive_base: setup.now,
            now: setup.now,
            created_at: setup.now,
            config,
            scone: SconeSend::default(),
            _not_sync: PhantomData,
        })
    }

    /// Processes every datagram routed to this connection in one receive batch: removes header
    /// protection, decrypts in place, discards duplicates, dispatches frames, and makes the
    /// once-per-batch ACK decision. `now` is the batch's processing time; each datagram's
    /// receive time comes from its [`RxMeta`](crate::RxMeta).
    ///
    /// A SCONE packet (draft-ietf-scone-protocol) is skipped, on either side: its rate signal is
    /// not read, and its connection IDs are not checked against the connection's.
    ///
    /// With a mask set ([`set_tap_mask`](Self::set_tap_mask)), the connection writes its records
    /// into `tap`, as every entry point that takes one does.
    pub fn recv_batch(
        &mut self,
        now: Instant,
        datagrams: &mut [RxDatagram<'_>],
        tap: Option<&mut TapBuf>,
    ) -> RecvSummary {
        self.now = self.now.max(now);
        let summary = self.receive(now, datagrams, tap);
        self.refresh_pacing_rate();
        self.wake_writable();
        summary
    }

    /// Returns the next input for the [`TlsHost`](mvfstr_tls::TlsHost) of a connection whose
    /// handshake runs outside it ([`ServerTls::External`], [`ClientTls::External`]), or `None`
    /// while the handshake does not need one, the host has not answered the previous one, or the
    /// connection has closed. Hand it to the host and give its step to
    /// [`tls_deliver`](Self::tls_deliver), at once or later; timers and received packets go on
    /// meanwhile.
    pub fn tls_input(&mut self) -> Option<TlsInput<'_>> {
        if self.state != State::Open {
            return None;
        }
        let input = self.tls.tls_input()?;
        self.tls_host = match input {
            TlsInput::Finish => {
                self.tls_done = true;
                HostState::Finishing
            }
            _ => HostState::Live,
        };
        Some(input)
    }

    /// Applies the host's step for the input [`tls_input`](Self::tls_input) last returned: queues
    /// its CRYPTO bytes, installs its keys, takes what it negotiated, and opens the buffered
    /// packets the keys open. A step that fails the handshake, such as one with an alert, closes
    /// the connection. Call `tls_input` again afterwards, since the step may leave another input
    /// ready.
    pub fn tls_deliver(
        &mut self,
        now: Instant,
        step: TlsStep,
        mut tap: Option<&mut TapBuf>,
    ) -> Result<(), TlsDeliverError> {
        if self.state != State::Open {
            return Err(TlsDeliverError::Closed);
        }
        if !self.tls.is_pending() {
            return Err(TlsDeliverError::NotPending);
        }
        self.now = self.now.max(now);
        let verdict = step.app_token.as_ref().map(|verdict| {
            (
                verdict.client_address_verified,
                verdict.limit_writable_bytes,
            )
        });
        match self.tls.deliver(step) {
            Err(error) => self.close_on_error(now, recv::tls_failure(&error)),
            Ok(()) => {
                if let Some((verified, limited)) = verdict
                    && self.side == Side::Server
                {
                    self.credit_after_verdict(verified, limited);
                }
                if self.tls_host == HostState::Finishing {
                    self.tls_host = HostState::Idle;
                }
                match self.feed_tls() {
                    Ok(()) => self.replay_after_tls(now, tap.as_deref_mut()),
                    Err(error) => self.close_on_error(now, error),
                }
            }
        }
        // A server's step can confirm the handshake outside a received packet, and a later packet
        // may never come, so the step discards the Handshake keys, as RFC 9001 requires.
        if self.handshake.confirmed {
            self.discard_space(Space::Handshake, now, tap);
        }
        self.refresh_pacing_rate();
        self.wake_writable();
        Ok(())
    }

    /// Applies a resumed ticket's verdict to the current path's credit, as mvfst's app token check
    /// does. A verdict that limits the writable bytes undoes the validation a NEW_TOKEN token gave
    /// and, under the per-packet credit, restarts it at one grant counted against every byte sent.
    /// A ticket that lists the client's address validates it under the RFC 9000 credit only: under
    /// the per-packet credit mvfst's first packet has already set the limit that a match leaves.
    fn credit_after_verdict(&mut self, verified: bool, limited: bool) {
        let per_packet = self.path.grant != 0;
        if limited {
            self.path.validated = false;
            if per_packet {
                self.path.granted = u64::from(self.path.grant);
            }
        } else if verified && !per_packet {
            self.path.validated = true;
        }
    }

    /// Returns `true` once after the connection closed while its TLS host held state for it;
    /// the caller then calls [`TlsHost::cancel`](mvfstr_tls::TlsHost::cancel) for it, which also
    /// drops any step the host has not returned.
    pub fn take_tls_cancel(&mut self) -> bool {
        if self.state == State::Open || self.tls_host == HostState::Idle {
            return false;
        }
        self.tls_host = HostState::Idle;
        true
    }

    /// Returns whether [`tls_input`](Self::tls_input) or
    /// [`take_tls_cancel`](Self::take_tls_cancel) has work for the TLS host.
    fn tls_due(&self) -> bool {
        if self.state == State::Open {
            debug_assert!(
                !self.tls_done || !self.tls.has_tls_input(),
                "a TLS session that handed out Finish has host input"
            );
            !self.tls_done && {
                #[cfg(test)]
                self.tls_input_reads.set(self.tls_input_reads.get() + 1);
                self.tls.has_tls_input()
            }
        } else {
            self.tls_host != HostState::Idle
        }
    }

    /// Panics unless [`tls_due`](Self::tls_due) gives the TLS session's own answer while the
    /// connection is open. The pair harness calls it after every receive batch and every TLS host
    /// step it delivers, so `tls_due`'s own checks run there too. It does not count as a read of
    /// the session.
    #[cfg(test)]
    pub(crate) fn check_tls_due(&self) {
        if self.state != State::Open {
            return;
        }
        let reads = self.tls_input_reads.get();
        let due = self.tls_due();
        self.tls_input_reads.set(reads);
        assert_eq!(
            due,
            self.tls.has_tls_input(),
            "tls_due disagrees with the TLS session"
        );
    }

    /// Makes one transmit attempt: builds packets into slots from `sink`, seals each with
    /// `sealer`, and stops at the first limit, which the returned [`TxOutcome`] names. An attempt
    /// that does not build a packet does not change any state the next attempt depends on, with
    /// one exception: when sealing fails, the CRYPTO bytes the datagram held go back as lost, as
    /// for a lost packet, and the attempt ends [`Stop::Inconsistent`](crate::Stop::Inconsistent).
    pub fn poll_transmit<S: SegmentSink, Z: Sealer>(
        &mut self,
        limits: &TxLimits,
        sink: &mut S,
        sealer: &mut Z,
        tap: Option<&mut TapBuf>,
    ) -> TxOutcome {
        debug_assert!(
            limits.epoch.is_some() || self.horizon.is_zero(),
            "a connection with a build horizon was given no clock epoch"
        );
        self.now = self.now.max(limits.now);
        if !self.sources.streams.datagrams.is_empty() {
            let max_frame = usize::from(self.mtu.min(limits.max_datagram))
                .saturating_sub(self.one_rtt_overhead());
            self.sources.streams.datagrams.prune(limits.now, max_frame);
        }
        let outcome = self.transmit(limits, sink, sealer, tap);
        self.wake_writable();
        outcome
    }

    /// Applies a backend's report about datagrams this connection built: the packets of dropped
    /// datagrams are declared lost at once, without a congestion response, and counted as
    /// dropped rather than lost.
    pub fn on_tx_report(&mut self, now: Instant, report: TxReport, tap: Option<&mut TapBuf>) {
        let TxReport::Dropped { tx, .. } = report else {
            return;
        };
        let tap = self.tap.acks(tap);
        let cx = self.tap_cx(now);
        let Self {
            recovery,
            sources,
            stats,
            tap: state,
            ..
        } = self;
        let lost = match tap {
            None => recovery.on_tx_dropped(tx, |event| {
                sources.on_packet_event(None, event, LossCause::Dropped, None::<&mut AckedRun>);
            }),
            Some(buf) => {
                let mut lost = LossSummary::default();
                for space in Space::ALL {
                    let mut writer = LossTap::new(state, buf, cx, cause::DROPPED);
                    lost.merge(recovery.on_tx_dropped_in(space, tx, |event| {
                        writer.on_event(&event);
                        sources.on_packet_event(
                            None,
                            event,
                            LossCause::Dropped,
                            None::<&mut AckedRun>,
                        );
                    }));
                    writer.finish(space);
                }
                lost
            }
        };
        stats.tx_dropped_packets += u64::from(lost.lost_packets);
    }

    /// Describes what [`poll_transmit`](Self::poll_transmit) would do now and why, without
    /// changing anything.
    pub fn explain_transmit(&self, limits: &TxLimits) -> TxExplain {
        self.explain(limits)
    }

    /// Returns the earliest time [`on_deadline`](Self::on_deadline) must run: loss detection or
    /// PTO, ACK delay, idle timeout, drain, key discard and path validation. Pacing is not
    /// included; it comes from [`TxOutcome::pacing_at`].
    pub fn next_deadline(&self) -> Option<Instant> {
        self.deadline(true)
    }

    /// Returns the earliest time [`on_deadline_except_loss`](Self::on_deadline_except_loss) must
    /// run: [`next_deadline`](Self::next_deadline) without the loss detection timer.
    pub fn next_deadline_except_loss(&self) -> Option<Instant> {
        self.deadline(false)
    }

    /// Returns the earliest deadline, counting the loss detection timer only if `with_loss`.
    #[inline]
    fn deadline(&self, with_loss: bool) -> Option<Instant> {
        match self.state {
            State::Closing { deadline, .. } | State::Draining { deadline } => {
                return Some(deadline);
            }
            State::Drained => return None,
            State::Open => {}
        }
        let loss = with_loss
            .then(|| {
                self.recovery
                    .loss_detection_timer(self.amplification_blocked())
                    .map(|(at, _)| at)
            })
            .flatten();
        let key_discard = self.key_phases.as_ref().and_then(KeyPhases::discard_at);
        let early_discard = self.early.as_ref().and_then(|early| early.discard_at);
        let timers = [
            self.idle_deadline(),
            loss,
            key_discard,
            early_discard,
            self.path_deadline(),
            self.keepalive_deadline(),
        ];
        // Plain loops: some builds outline `Iterator::min` over the chained timers.
        let mut next = None;
        for at in timers {
            next = earliest(next, at);
        }
        for ack in &self.sources.ack {
            next = earliest(next, ack.deadline());
        }
        next
    }

    /// Returns when the loss detection timer fires (RFC 9002), which
    /// [`on_loss_deadline`](Self::on_loss_deadline) serves; `None` when the timer is not armed or
    /// the connection is closing, draining or drained.
    pub fn loss_deadline(&self) -> Option<Instant> {
        if self.state != State::Open {
            return None;
        }
        self.recovery
            .loss_detection_timer(self.amplification_blocked())
            .map(|(at, _)| at)
    }

    /// Returns which kinds of timer [`on_deadline`](Self::on_deadline) would run at `now`, from
    /// the timers [`next_deadline`](Self::next_deadline) reads, read once: a timer is due when
    /// `now` has reached it. One is due exactly when `next_deadline` has passed; the loss detection
    /// timer is due exactly when [`loss_deadline`](Self::loss_deadline) has, and the others exactly
    /// when [`next_deadline_except_loss`](Self::next_deadline_except_loss) has. The earliest due is
    /// the one at `next_deadline`.
    pub fn due_timers(&self, now: Instant) -> DueTimers {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        let timers = match self.state {
            State::Closing { deadline, .. } | State::Draining { deadline } => {
                DueTimers::at(now, None, None, Some(deadline))
            }
            State::Drained => DueTimers::default(),
            State::Open => {
                let loss = self
                    .recovery
                    .loss_detection_timer(self.amplification_blocked())
                    .map(|(at, _)| at);
                let mut ack = None;
                for space in &self.sources.ack {
                    ack = earliest(ack, space.deadline());
                }
                let mut other = None;
                for at in [
                    self.idle_deadline(),
                    self.key_phases.as_ref().and_then(KeyPhases::discard_at),
                    self.early.as_ref().and_then(|early| early.discard_at),
                    self.path_deadline(),
                    self.keepalive_deadline(),
                ] {
                    other = earliest(other, at);
                }
                DueTimers::at(now, loss, ack, other)
            }
        };
        debug_assert_eq!(
            (
                timers.any(),
                timers.loss,
                timers.ack || timers.other,
                timers.earliest == Some(TimerKind::Loss)
            ),
            (
                due(self.next_deadline()),
                due(self.loss_deadline()),
                due(self.next_deadline_except_loss()),
                due(self.next_deadline()) && self.loss_deadline() == self.next_deadline()
            ),
            "the due timers differ from the deadlines at {now:?}"
        );
        timers
    }

    /// Runs every timer due at `now`:
    /// [`on_deadline_except_loss`](Self::on_deadline_except_loss), then
    /// [`on_loss_deadline`](Self::on_loss_deadline). Returns what the loss step returns.
    pub fn on_deadline(&mut self, now: Instant, tap: Option<&mut TapBuf>) -> bool {
        self.on_deadline_except_loss(now);
        self.on_loss_deadline(now, tap)
    }

    /// Runs every timer due at `now` but the loss detection timer, which a caller may then run
    /// apart with [`on_loss_deadline`](Self::on_loss_deadline) once it has processed the datagrams
    /// already received.
    pub fn on_deadline_except_loss(&mut self, now: Instant) {
        self.now = self.now.max(now);
        match self.state {
            State::Closing { deadline, .. } | State::Draining { deadline } => {
                if now >= deadline {
                    self.drained();
                }
                return;
            }
            State::Drained => return,
            State::Open => {}
        }
        if self.idle_deadline().is_some_and(|at| now >= at) {
            // RFC 9000 discards an idle connection's state at once; mvfst drains it first.
            if self.config.drain_after_idle_timeout() {
                self.enter_draining(now, CloseReason::Silent, Initiator::IdleTimeout);
            } else {
                self.push_event(ConnEvent::Closed {
                    reason: CloseReason::Silent,
                    initiator: Initiator::IdleTimeout,
                });
                self.drained();
            }
            return;
        }
        for ack in &mut self.sources.ack {
            ack.on_deadline(now);
        }
        if let Some(phases) = &mut self.key_phases {
            phases.discard_due(now);
        }
        if self
            .early
            .as_ref()
            .is_some_and(|early| early.discard_at.is_some_and(|at| now >= at))
        {
            self.early = None;
        }
        self.on_path_deadline(now);
        debug_assert!(
            self.peer_changes.contains(PeerChanges::RETIRED)
                || self.sources.cids.peer.retire_bound().is_ok(),
            "peer IDs were retired past the bound without the retirement being marked"
        );
        if self.peer_changes.take(PeerChanges::RETIRED) {
            self.check_retire_bound(now);
        }
        if self.state != State::Open {
            return;
        }
        if self.keepalive_deadline().is_some_and(|at| now >= at) {
            self.sources.ping.queue();
            self.keepalive_base = now;
        }
    }

    /// Runs the loss detection timer if it is due at `now` (RFC 9002) and the connection is open:
    /// declares the packets past the time threshold lost, or makes probes due. The timer is read
    /// again here, so an acknowledgment processed since it came due cancels or moves it. Returns
    /// whether it declared losses or made probes due, which includes probes due when the limit
    /// on probe timeouts then closes the connection.
    pub fn on_loss_deadline(&mut self, now: Instant, tap: Option<&mut TapBuf>) -> bool {
        self.now = self.now.max(now);
        if self.state != State::Open {
            return false;
        }
        let amplification_blocked = self.amplification_blocked();
        let tap = self.tap.acks(tap);
        let cx = self.tap_cx(now);
        let Self {
            recovery,
            sources,
            stats,
            counters,
            cc,
            tap: state,
            ..
        } = self;
        let outcome = match tap {
            None => recovery.on_timeout(now, amplification_blocked, |event| {
                sources.on_packet_event(None, event, LossCause::Detected, None::<&mut AckedRun>);
            }),
            Some(buf) => {
                let mut writer = LossTap::new(state, buf, cx, cause::TIMEOUT);
                let outcome = recovery.on_timeout(now, amplification_blocked, |event| {
                    writer.on_event(&event);
                    sources.on_packet_event(
                        None,
                        event,
                        LossCause::Detected,
                        None::<&mut AckedRun>,
                    );
                });
                if let TimeoutOutcome::Lost(space, _) = outcome {
                    writer.finish(space);
                }
                outcome
            }
        };
        match outcome {
            TimeoutOutcome::Lost(_, lost) => {
                stats.count_losses(&lost);
                counters.count_losses(&lost, 0);
                on_losses(cc, now, &lost);
                if recovery.takes_rate_samples() {
                    on_ack_or_loss(cc, recovery, now, None, &lost, 0);
                }
            }
            TimeoutOutcome::Probe(_) => {
                bump(&mut counters.ptos);
                // A probe in a handshake space carries the unacknowledged CRYPTO bytes, so one
                // lost flight does not wait for loss detection (RFC 9002).
                for space in [Space::Initial, Space::Handshake] {
                    if recovery.probes_due(space) > 0 {
                        sources.crypto[space.index()].resend_unacked();
                    }
                }
                // Each 1-RTT probe carries the frames of the oldest packet still in flight that
                // has any left to send, and a PING only when it cannot carry anything else.
                let mut left = recovery.probes_due(Space::Data);
                for packet in recovery.space(Space::Data).outstanding() {
                    if left == 0 {
                        break;
                    }
                    if sources.requeue(packet) {
                        left -= 1;
                    }
                }
            }
            TimeoutOutcome::None => {}
        }
        // As mvfst does with maxNumPTOs, close silently on a peer that does not answer, since it
        // would not receive a CONNECTION_CLOSE.
        if matches!(outcome, TimeoutOutcome::Probe(_))
            && self
                .config
                .max_ptos()
                .is_some_and(|max| self.recovery.pto_count() >= max)
        {
            self.push_event(ConnEvent::Closed {
                reason: CloseReason::Silent,
                initiator: Initiator::PtoLimit,
            });
            self.drained();
            return true;
        }
        self.refresh_pacing_rate();
        !matches!(outcome, TimeoutOutcome::None)
    }

    /// Opens a stream in direction `dir` at place `order` in the wire order.
    pub fn open_stream(&mut self, dir: Dir, order: SendOrder) -> Result<StreamId, OpenError> {
        if self.state != State::Open {
            return Err(OpenError::Closed);
        }
        self.sources.streams.open(dir, order)
    }

    /// Gives mutable access to an open stream.
    pub fn stream(&mut self, id: StreamId) -> Result<StreamMut<'_, P>, StreamError> {
        if !self.sources.streams.is_open(id) {
            return Err(StreamError::Closed);
        }
        Ok(StreamMut::new(self, id))
    }

    /// Returns the in-order received bytes of stream `id` not yet consumed, as
    /// [`StreamMut::readable`] does, through a shared borrow; none for a stream without a receive
    /// half here.
    pub fn readable(&self, id: StreamId) -> &BufQueue {
        self.stream_readable(id)
    }

    /// Returns whether the peer's FIN arrived on stream `id` with every byte before it, as
    /// [`StreamMut::peer_finished`] does, through a shared borrow; false for a stream that is not
    /// open here.
    pub fn peer_finished(&self, id: StreamId) -> bool {
        self.stream_peer_finished(id)
    }

    /// Returns the offset below which the peer has acknowledged every byte of stream `id`, as
    /// [`StreamMut::acked_end`] does, through a shared borrow; zero without a send half here.
    pub fn acked_end(&self, id: StreamId) -> u64 {
        self.stream_send_buf(id).map_or(0, SendBuffer::acked_end)
    }

    /// Returns the offset after the highest byte sent on stream `id`, as [`StreamMut::sent_end`]
    /// does, through a shared borrow; zero without a send half here.
    pub fn sent_end(&self, id: StreamId) -> u64 {
        self.stream_send_buf(id).map_or(0, SendBuffer::sent_end)
    }

    /// Returns the bytes stream `id`'s send buffer pins, as [`StreamMut::buffered`] does, through
    /// a shared borrow; zero without a send half here.
    pub fn buffered(&self, id: StreamId) -> usize {
        self.stream_send_buf(id).map_or(0, SendBuffer::buffered)
    }

    /// Returns the final size of stream `id`'s receive half once the stream's `Closed` edge has
    /// reaped it, while the connection keeps it: for the latest reaped streams that had a receive
    /// half.
    pub fn reaped_final_size(&self, id: StreamId) -> Option<u64> {
        self.sources.streams.reaped_final_size(id)
    }

    /// Drains the streams whose readiness changed since the last call, each with its edge.
    pub fn readiness(&mut self) -> Readiness<'_, P> {
        Readiness { conn: self }
    }

    /// Returns whether taking readiness edges made a frame due since the last call, and clears
    /// it: MAX_STREAMS, once a [`StreamReady::Closed`] edge from [`readiness`](Self::readiness)
    /// reaps a peer's stream and so frees enough of the stream limit. A driver that makes transmit
    /// attempts only after the calls that give the connection something to send checks it after
    /// taking edges.
    pub fn take_frames_due(&mut self) -> bool {
        self.sources.streams.take_frames_due()
    }

    /// Turns on or off the coalescing of each stream's data edges, [`StreamReady::Opened`],
    /// [`StreamReady::Readable`] and [`StreamReady::Finished`]. It is off by default, and a change
    /// applies from the next edge that [`readiness`](Self::readiness) takes.
    ///
    /// While it is on, taking a stream's next edge takes all of its pending data edges at once and
    /// reports the first of them in that order. Any of the three then means that the stream may
    /// have just opened, may have new readable bytes and may have its FIN, so the session reads
    /// [`StreamMut::readable`] and [`StreamMut::peer_finished`] instead of inferring them from the
    /// edge's kind. A data edge marked after the take is delivered as usual, and the other edges
    /// do not change. Edges already taken stay as they were delivered: turning it off does not
    /// report again the data edges that an earlier take took together.
    pub fn coalesce_data_edges(&mut self, on: bool) {
        self.sources.streams.streams.set_coalesce(on);
    }

    /// Returns the streams whose producer should be polled for data, in wire order, each with its
    /// allowance. A stream with room is listed from [`StreamMut::wake_producer`] until
    /// [`StreamMut::park_producer`].
    pub fn pull_ready(&mut self) -> PullReady<'_, P> {
        self.pull_ready_limited(usize::MAX)
    }

    /// Returns the first `want` streams that [`pull_ready`](Self::pull_ready) lists, in its order
    /// and with its allowances. The streams after them are not visited.
    pub fn pull_ready_limited(&mut self, want: usize) -> PullReady<'_, P> {
        let budget = self.staging_budget();
        self.sources
            .streams
            .collect_pull_ready_limited(budget, want);
        PullReady {
            conn: self,
            index: 0,
        }
    }

    /// Returns whether [`pull_ready`](Self::pull_ready) lists a stream. Only the streams up to the
    /// first one it lists are visited, and the ranking is skipped while the staged bytes take the
    /// whole staging budget.
    pub fn has_pull_producer(&mut self) -> bool {
        let budget = self.staging_budget();
        self.sources.streams.has_pull_producer(budget)
    }

    /// Sends a PING in a 1-RTT packet, or a 0-RTT one before the 1-RTT keys: an application
    /// keepalive or RTT probe.
    pub fn ping(&mut self) {
        if self.state == State::Open {
            self.sources.ping.queue();
        }
    }

    /// Releases the sends a server configured with
    /// [`hold_at_write_keys`](crate::config::TransportConfigBuilder::hold_at_write_keys) holds
    /// from its write keys.
    pub fn release_write_keys_hold(&mut self) {
        self.write_keys_held = false;
    }

    /// Returns whether the sends wait for that release: from the write keys' install until the
    /// release or a close.
    pub fn write_keys_held(&self) -> bool {
        self.write_keys_held && self.state == State::Open
    }

    /// Takes the next connection event, if any.
    pub fn poll_event(&mut self) -> Option<ConnEvent> {
        self.events.pop_front()
    }

    /// Returns whether the application has work on this connection: an event waits to be taken,
    /// a stream has a readiness edge or is pull-ready, a push sender refused bytes beyond its
    /// staging allowance waits for `Writable`, or a `Writable` edge was taken since the refused
    /// senders were last woken. A refused sender counts even though a visit cannot serve it until
    /// its allowance is back and its stream gets `Writable`. The last term is always clear after
    /// [`poll_transmit`](Self::poll_transmit), which ends by waking the refused senders whose
    /// allowance is back. It reads only counters and list heads.
    pub fn wants_app(&self) -> bool {
        !self.events.is_empty() || self.sources.streams.wants_app()
    }

    /// Takes the next growth of a local send half's acknowledged prefix, oldest first: the stream
    /// and the bytes from offset 0 the peer has acknowledged without a gap, the FIN not counted.
    /// Growths of one stream not yet polled coalesce into one entry with the latest value. A
    /// stream's last value is queued no later than its [`StreamReady::Closed`] edge and stays
    /// queued after the stream is reaped. Only a client connection whose transport config turns
    /// on [`stream_ack_progress`](crate::config::TransportConfigBuilder::stream_ack_progress)
    /// queues growths; otherwise this returns `None`. After
    /// [`StreamMut::reset_at`](crate::StreamMut::reset_at) the prefix can pass the reliable size,
    /// as bytes past it that were in flight are acknowledged.
    pub fn poll_stream_acked(&mut self) -> Option<(StreamId, u64)> {
        self.sources.streams.poll_acked()
    }

    /// Returns what went wrong in the TLS failure that closed this connection, if one did here; if
    /// TLS raised an alert, the CONNECTION_CLOSE carried it as CRYPTO_ERROR (RFC 9001).
    pub fn local_tls_error(&self) -> Option<&TlsFailure> {
        self.local_tls_error.as_deref()
    }

    /// Returns what the TLS handshake negotiated once it is complete, if it ran on rustls.
    #[cfg(feature = "rustls")]
    pub fn tls_info(&self) -> Option<TlsInfo> {
        self.handshake.tls_info
    }

    /// Returns the peer's limit on streams this endpoint opens in direction `dir`, as a count: 0
    /// before its transport parameters arrive, or the remembered limit while sending 0-RTT.
    pub fn peer_max_streams(&self, dir: Dir) -> u64 {
        self.sources.streams.streams.local_limit(dir).0
    }

    /// Returns this endpoint's limit on streams the peer opens in direction `dir`, as a count: the
    /// highest it has sent, in its transport parameters or a MAX_STREAMS frame. A peer stream at
    /// or past it is a STREAM_LIMIT_ERROR.
    pub fn local_max_streams(&self, dir: Dir) -> u64 {
        self.sources.streams.streams.sent_max_streams(dir)
    }

    /// Takes the next fact for the endpoint's routing table, if any.
    pub fn poll_endpoint_event(&mut self) -> Option<EndpointEvent> {
        // The tokens follow every change of path or peer ID, wherever it happened.
        if self.state != State::Drained {
            #[cfg(debug_assertions)]
            self.assert_tokens_reported();
            if self.peer_changes.take(PeerChanges::IDS) {
                let tokens = self.peer_tokens();
                if tokens != self.reported_tokens {
                    self.reported_tokens = tokens;
                    let [current, alternate] = tokens;
                    self.endpoint_events
                        .push_back(EndpointEvent::PeerResetTokens { current, alternate });
                }
            }
        }
        let event = self.endpoint_events.pop_front();
        // Endpoint events are rare, so a drained queue is freed rather than kept.
        if event.is_none() && self.endpoint_events.capacity() > 0 {
            self.endpoint_events = VecDeque::new();
        }
        event
    }

    /// Closes the connection with an application CONNECTION_CLOSE and enters the closing period
    /// of three PTOs, or the draining period if the peer's CONNECTION_CLOSE arrives (RFC 9000).
    pub fn close(&mut self, now: Instant, code: AppCode, reason: Bytes) {
        let frame = CloseFrame::Application {
            code: code.0,
            reason: reason.clone(),
        };
        self.enter_closing(
            now,
            frame,
            CloseReason::Application { code, reason },
            Initiator::Local,
        );
    }

    /// Closes the connection with a transport CONNECTION_CLOSE carrying `code`, such as NO_ERROR
    /// for a graceful shutdown, and enters the closing period.
    pub fn close_transport(&mut self, now: Instant, code: TransportErrorCode, reason: Bytes) {
        let frame = CloseFrame::Transport {
            code,
            frame_type: VarInt::ZERO,
            reason: reason.clone(),
        };
        let close = CloseReason::Transport {
            code,
            frame_type: None,
            reason,
        };
        self.enter_closing(now, frame, close, Initiator::Local);
    }

    /// Stops accepting new streams (MAX_STREAMS is frozen) and lets open streams finish; the
    /// application decides whether to send its own GOAWAY.
    pub fn shutdown(&mut self, _now: Instant) {
        self.shutdown = true;
        self.sources.streams.streams.shutdown();
    }

    /// Returns whether a stream is open: one this end opened, or one the peer opened explicitly
    /// or implicitly, until its `Closed` edge is delivered.
    pub fn has_open_streams(&self) -> bool {
        self.sources.streams.streams.has_open()
    }

    /// Ends the connection at once without sending anything: `Closed` and then `Drained` follow.
    pub fn abort(&mut self) {
        match self.state {
            State::Drained => return,
            State::Open => self.push_event(ConnEvent::Closed {
                reason: CloseReason::Silent,
                initiator: Initiator::Local,
            }),
            State::Closing { .. } | State::Draining { .. } => {}
        }
        self.drained();
    }

    /// Returns this endpoint's role.
    pub fn side(&self) -> Side {
        self.side
    }

    /// Returns the negotiated QUIC version.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Returns the peer's address on the current path.
    pub fn remote_address(&self) -> SocketAddr {
        self.remote
    }

    /// Returns when the connection was created: the time of the call that started a client, or of
    /// the Initial a server accepted.
    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    /// Returns the negotiated ALPN protocol, once the handshake has agreed on one.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.tls.alpn()
    }

    /// Returns the connection ID this endpoint chose for itself in its first Initial, which
    /// mvfst reports as a server's connection ID.
    pub fn local_cid(&self) -> &ConnectionId {
        &self.local_cid
    }

    /// Returns the certificate chain the peer presented, end-entity certificate first, once TLS has
    /// verified it, and through the rest of the connection; on a resumed connection, the chain is
    /// the one verified when the session was first established. A client has the server's chain. A
    /// server has the client's when it is configured to request client certificates
    /// (`mvfstr_tls::server_config_with_client_auth`) and the client presented one; a client that
    /// did not present one leaves it `None`. A connection whose handshake runs on a
    /// [`TlsHost`](mvfstr_tls::TlsHost) returns `None`.
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.tls.peer_certificates()
    }

    /// Returns the build horizon H_conn: how far ahead of now the connection builds paced runs,
    /// fixed at creation. A driver can choose its pacing wakes by it.
    pub fn build_horizon(&self) -> Duration {
        self.horizon
    }

    /// Caps the pacing rate at `cap` bytes per second at once, or lifts the cap with `None`. A
    /// connection configured without pacing refuses it with [`PacingUnavailable`].
    pub fn set_pacing_cap(&mut self, cap: Option<NonZeroU64>) -> Result<(), PacingUnavailable> {
        if !self.config.pacing() {
            return Err(PacingUnavailable);
        }
        self.pacer.set_cap(cap);
        Ok(())
    }

    /// Sets a burst program on the pacing rate, starting with a full balance, or clears it with
    /// `None`. A connection configured without pacing refuses it with [`PacingUnavailable`].
    pub fn set_burst_program(
        &mut self,
        program: Option<BurstProgram>,
    ) -> Result<(), PacingUnavailable> {
        if !self.config.pacing() {
            return Err(PacingUnavailable);
        }
        self.pacer.set_program(program);
        Ok(())
    }

    /// Sets the throttling signal's token bucket, which limits the bytes the connection may
    /// write, or turns it off with `None`.
    pub fn set_throttle_bucket(&mut self, bucket: Option<ThrottleBucket>) {
        match (&mut self.throttle, bucket) {
            (Some(state), Some(bucket)) => **state = send::Throttle::new(bucket),
            (state, bucket) => {
                *state = bucket.map(|bucket| Box::new(send::Throttle::new(bucket)));
            }
        }
        self.cc.set_bandwidth_cap(bucket.map(|bucket| bucket.rate));
    }

    /// Sets the pacer's minimum and maximum bursts in datagrams, or refuses them with
    /// [`ConfigError::OutOfRange`] as [`TransportConfig`] does, changing nothing.
    pub fn set_pacing_bursts(&mut self, min: u16, max: u16) -> Result<(), ConfigError> {
        self.pacer.set_bursts(min, max)
    }

    /// Returns the newest RTT sample on the current path (RFC 9002), not adjusted for the peer's
    /// ACK delay; zero before the first sample.
    pub fn latest_rtt(&self) -> Duration {
        self.recovery.rtt().latest()
    }

    /// Returns how many more streams in direction `dir` [`open_stream`](Self::open_stream) would
    /// open now: the peer's stream limit less the streams already opened, or 0 once the connection
    /// is closing or [`shutdown`](Self::shutdown) was called.
    pub fn openable_streams(&self, dir: Dir) -> u64 {
        if self.state != State::Open {
            return 0;
        }
        self.sources.streams.streams.openable_local(dir)
    }

    /// Returns the transport parameters extension the peer sent, unknown and reserved parameters
    /// included, or `None` until those parameters have been checked and applied.
    pub fn peer_transport_params(&self) -> Option<RawTransportParams<'_>> {
        let peer = self.handshake.peer_params.as_ref()?;
        Some(RawTransportParams::new(&peer.raw))
    }

    /// Returns the peer's max_datagram_frame_size (RFC 9221), or 0 before its transport parameters
    /// arrive. 0, the default when the peer leaves it out, means that the peer does not take
    /// DATAGRAM frames.
    pub fn peer_max_datagram_frame_size(&self) -> u64 {
        self.handshake
            .peer_params
            .as_ref()
            // The value was checked on receipt.
            .map_or(0, |peer| {
                params::max_datagram_frame_size(&peer.decoded).unwrap_or(0)
            })
    }

    /// Returns whether the peer advertised reset_stream_at, so that
    /// [`StreamMut::reset_at`](crate::StreamMut::reset_at) may send RESET_STREAM_AT; false before
    /// its transport parameters arrive.
    pub fn peer_reset_stream_at(&self) -> bool {
        self.handshake
            .peer_params
            .as_ref()
            .is_some_and(|peer| params::reset_stream_at(&peer.decoded))
    }

    /// Returns whether the peer sent scone_supported (draft-ietf-scone-protocol), with any value,
    /// to tell that it takes SCONE packets; false until the peer's transport parameters arrive.
    pub fn peer_scone_supported(&self) -> bool {
        self.handshake
            .peer_params
            .as_ref()
            .is_some_and(|peer| params::scone_supported(&peer.decoded))
    }

    /// Returns the longest datagram [`send_datagram`](Self::send_datagram) takes now, or 0 while
    /// the peer does not take DATAGRAM frames with data (see [`DatagramError::Unsupported`]).
    pub fn max_datagram_size(&self) -> usize {
        let peer = self.peer_max_datagram_frame_size();
        if peer == 0 {
            return 0;
        }
        let room = usize::from(self.mtu).saturating_sub(self.one_rtt_overhead());
        datagram::max_data(room.min(usize::try_from(peer).unwrap_or(usize::MAX)))
    }

    /// Returns the size of the datagrams the connection builds now: the config's initial size and,
    /// under [`DatagramSize::PeerMaximum`](crate::DatagramSize::PeerMaximum), the size the peer's
    /// max_udp_payload_size gives once its transport parameters are applied. This is mvfst's
    /// udpSendPacketLen.
    pub fn udp_send_packet_len(&self) -> u16 {
        self.mtu
    }

    /// Returns the bytes of datagrams worth producing now: what the congestion window has left
    /// after the queued DATAGRAM frames, or 0 while the connection is not open or the peer does
    /// not take DATAGRAM frames with data.
    pub fn datagram_allowance(&self) -> usize {
        if self.state != State::Open || self.max_datagram_size() == 0 {
            return 0;
        }
        let room = self
            .cc
            .cwnd()
            .saturating_sub(self.recovery.bytes_in_flight());
        usize::try_from(room)
            .unwrap_or(usize::MAX)
            .saturating_sub(self.sources.streams.datagrams.bytes())
    }

    /// Returns the bytes of a 1-RTT packet on the current path besides its frames, at the largest
    /// packet number.
    fn one_rtt_overhead(&self) -> usize {
        self.packet_room(Space::Data, crate::PathId(0), 1) - 1
    }

    /// Queues a datagram whose data is `parts` in order, to be sent at `order` in the wire order
    /// and dropped unsent once `expiry` passes.
    pub fn send_datagram(
        &mut self,
        parts: &[Bytes],
        order: SendOrder,
        expiry: Option<Instant>,
    ) -> Result<(), DatagramError> {
        if self.state != State::Open {
            return Err(DatagramError::Closed);
        }
        if expiry.is_some_and(|expiry| expiry <= self.now) {
            return Err(DatagramError::Expired);
        }
        if parts.len() > datagram::MAX_PARTS {
            return Err(DatagramError::TooManyParts);
        }
        let max = self.max_datagram_size();
        if max == 0 {
            return Err(DatagramError::Unsupported);
        }
        let len: usize = parts.iter().map(Bytes::len).sum();
        if len > max {
            return Err(DatagramError::TooLarge);
        }
        self.sources
            .streams
            .datagrams
            .push(parts, len, order, expiry);
        Ok(())
    }

    /// Takes the oldest received datagram not yet read, if any.
    pub fn read_datagram(&mut self) -> Option<Bytes> {
        self.datagrams_received.pop()
    }

    /// Returns the connection's datagram counters.
    pub fn datagram_stats(&self) -> DatagramStats {
        let mut stats = DatagramStats::default();
        self.sources.streams.datagrams.add_stats(&mut stats);
        self.datagrams_received.add_stats(&mut stats);
        stats
    }

    /// Returns the congestion controller's bandwidth estimate in bytes per second, if it keeps one:
    /// only BBR3 does, and its estimate is 0 before its first rate sample.
    pub fn bandwidth(&self) -> Option<u64> {
        self.cc.bandwidth()
    }

    /// Returns the connection IDs mvfst's transport reports for the connection. An end's own ID
    /// is the one its peer's newest packet on the current path was sent to, and the peer's is the
    /// one this end sends to on the current path, which changes as mvfst's does when the
    /// connection moves to a path with its own peer ID; none while that path has no usable one.
    pub fn conn_ids(&self) -> ConnIds {
        let peer = self.dcid_of(crate::PathId(0));
        let (client, server) = match self.side {
            Side::Client => (Some(self.rx_dcid), peer),
            Side::Server => (peer, Some(self.rx_dcid)),
        };
        ConnIds {
            client,
            server,
            client_chosen_dest: Some(self.original_dcid),
        }
    }

    /// Returns counters and current values for logs and benchmarks.
    pub fn stats(&self) -> ConnStats {
        let counts = self.stats;
        let rtt = self.recovery.rtt();
        ConnStats {
            sent_packets: counts.sent_packets,
            sent_bytes: counts.sent_bytes,
            lost_packets: counts.lost_packets,
            tx_dropped_packets: counts.tx_dropped_packets,
            retransmitted_packets: counts.retransmitted_packets,
            retransmitted_bytes: self.sources.retransmitted_bytes(),
            bytes_acked: counts.bytes_acked,
            recv_packets: counts.recv_packets,
            recv_bytes: counts.recv_bytes,
            cwnd: self.cc.cwnd(),
            bandwidth: self.cc.bandwidth(),
            bytes_in_flight: self.recovery.bytes_in_flight(),
            smoothed_rtt: rtt.smoothed(),
            latest_rtt: rtt.latest(),
            rtt_var: rtt.var(),
            min_rtt: rtt.min(),
            min_rtt_no_ack_delay: counts.min_rtt_no_ack_delay,
            latest_ack_delay: counts.latest_ack_delay,
            tx_inconsistent: counts.tx_inconsistent,
            acks_received: counts.acks_received,
            handshake_sent_bytes: counts.handshake_sent_bytes,
            pto_count: self.recovery.pto_count(),
            total_ptos: self.recovery.total_ptos(),
            pto_probe_packets: self.recovery.pto_probe_packets(),
            pto_period: self.recovery.unbacked_pto_period(Space::Data),
            lost_by_time: counts.lost_by_time,
            lost_by_reorder: counts.lost_by_reorder,
        }
    }

    /// Returns the number of packets sent, the `sent_packets` of [`stats`](Self::stats), without
    /// building the other stats.
    pub fn sent_packets(&self) -> u64 {
        self.stats.sent_packets
    }

    /// Returns the bytes received in UDP payloads, the `recv_bytes` of [`stats`](Self::stats),
    /// without building the other stats.
    pub fn recv_bytes(&self) -> u64 {
        self.stats.recv_bytes
    }

    /// Returns the bytes in flight, the `bytes_in_flight` of [`stats`](Self::stats), without
    /// building the other stats.
    pub fn bytes_in_flight(&self) -> u64 {
        self.recovery.bytes_in_flight()
    }

    /// Returns the smoothed RTT, the `smoothed_rtt` of [`stats`](Self::stats), without building
    /// the other stats.
    pub fn smoothed_rtt(&self) -> Duration {
        self.recovery.rtt().smoothed()
    }

    /// Returns whether the connection has counted anything since its counters were last taken.
    pub fn has_counts(&mut self) -> bool {
        self.gather_counters();
        self.counters != ConnCounters::default()
    }

    /// Sets the instrumentation mask at `now`, the caller's current time, whose bits
    /// [`tap::mask`](crate::tap::mask) lists: the records the connection writes into the
    /// [`TapBuf`] its caller passes to an entry point. The mask is 0 by default, and with mask 0
    /// the connection writes nothing. The application-limited time the records carry counts only
    /// while the mask is not 0: a change from 0 starts it from the connection's reason and a change
    /// to 0 ends it, both at `now`, or at the connection's latest time if `now` is earlier. Bit 11
    /// turned on after an ACK frame newly acknowledged an ack-eliciting packet is a late start,
    /// which [`ConnCounters::tap_late_starts`] counts.
    pub fn set_tap_mask(&mut self, mask: u16, now: Instant) {
        let now = now.max(self.now);
        let sends = self.tap.set_mask(mask, now, self.app_limited);
        #[cfg(feature = "ack-samples")]
        self.follow_sample_bit(now);
        if sends {
            // The pacer stamps every run, ACK-only ones included, so it keeps the last send time
            // once the rings have pruned that packet; a move to a new address restarts the pacer,
            // and the rings then give it.
            let last = Space::ALL
                .into_iter()
                .filter_map(|space| self.recovery.space(space).last_sent())
                .chain(self.pacer.last_release())
                .max();
            self.tap.note_sent(last);
        }
    }

    /// Returns the instrumentation mask.
    pub fn tap_mask(&self) -> u16 {
        self.tap.mask()
    }

    /// Returns what a start record written at `now` takes from the connection, with the write
    /// count and congestion state under the TxSummary or DETAIL bit.
    fn tap_cx(&self, now: Instant) -> Cx {
        let cc = if self.tap.mask() & (mask::TX_SUMMARY | mask::DETAIL) == 0 {
            CcFacts::default()
        } else {
            let cwnd = self.cc.cwnd();
            CcFacts {
                write_count: self.tap.write_count(),
                cwnd,
                writable: cwnd.saturating_sub(self.recovery.bytes_in_flight()),
            }
        };
        Cx {
            now,
            tx_seq: self.tx_seq,
            reason: self.app_limited,
            cc,
        }
    }

    /// Returns the connection's totals that a TxSummary takes its attempt's share of.
    fn written(&self) -> Written {
        Written {
            packets: self.stats.sent_packets,
            ack_eliciting: self.tap.ack_eliciting(),
        }
    }

    /// Returns the events counted since the last call, and starts counting from zero again.
    pub fn take_counters(&mut self) -> ConnCounters {
        self.gather_counters();
        std::mem::take(&mut self.counters)
    }

    /// Moves what the packet number spaces, the CRYPTO sources and the streams counted into the
    /// connection's counters.
    fn gather_counters(&mut self) {
        for ack in &mut self.sources.ack {
            add(&mut self.counters.out_of_order, ack.take_out_of_order());
        }
        for crypto in &mut self.sources.crypto {
            add(
                &mut self.counters.retransmissions,
                crypto.take_retransmissions(),
            );
        }
        self.counters
            .add_streams(std::mem::take(&mut self.sources.streams.streams.counters));
        let dgram = self.datagram_stats();
        let dropped = (dgram.send_dropped as u32, dgram.recv_dropped as u32);
        add(
            &mut self.counters.datagram_send_dropped,
            dropped.0.wrapping_sub(self.dgram_dropped_seen.0),
        );
        add(
            &mut self.counters.datagram_recv_dropped,
            dropped.1.wrapping_sub(self.dgram_dropped_seen.1),
        );
        self.dgram_dropped_seen = dropped;
        add(&mut self.counters.tap_overflows, self.tap.take_overflows());
    }

    /// Starts congestion control and pacing again from the config, as on a new path or after a
    /// Retry, keeping what callers set on the old ones: the pacing cap, the burst program, the
    /// burst sizes and the throttle bucket's bound on the controller. The caller then marks the
    /// new window not application-limited, after it reads the state the instrumentation records.
    fn restart_congestion(&mut self) {
        let (cc, pacer) = congestion_state(
            &self.config,
            self.mtu,
            self.horizon,
            &self.recovery,
            &mut self.rng,
        );
        self.cc = cc;
        let old = std::mem::replace(&mut self.pacer, pacer);
        self.pacer.keep_settings(old);
        let cap = self.throttle.as_deref().map(send::Throttle::rate);
        self.cc.set_bandwidth_cap(cap);
    }

    /// Paces at the congestion controller's rate for the current window and RTT. An unpaced
    /// connection's pacer only stamps releases, which do not depend on the rate.
    fn refresh_pacing_rate(&mut self) {
        if !self.config.pacing() {
            return;
        }
        let rate = self.cc.pacing_rate(self.recovery.rtt().smoothed());
        self.pacer.set_rate(rate);
    }

    /// Returns the pool of the buffers for the packets it keeps until their keys arrive.
    #[cfg(test)]
    pub(crate) fn datagram_pool(&self) -> &DatagramPool {
        self.buffered.pool()
    }

    /// Returns the peer's connection ID in use on the current path, for a test where it has one.
    #[cfg(test)]
    fn remote_cid(&self) -> ConnectionId {
        self.dcid_of(crate::PathId(0))
            .expect("a test of a current path with a peer ID")
    }

    /// Returns the packet number of this connection's next 1-RTT packet. Behind
    /// [`crate::testing::next_one_rtt_pn`].
    pub(crate) fn next_one_rtt_pn(&self) -> u64 {
        self.recovery.space(Space::Data).next_pn()
    }

    /// Returns a 1-RTT packet that this connection could send `ahead` packet numbers past its
    /// next one on its first path, holding `frames` as they are and sealed with its write keys.
    /// Behind [`crate::testing::forge_one_rtt`].
    pub(crate) fn forge_one_rtt(&self, ahead: u64, frames: &[u8]) -> Vec<u8> {
        let pn = self.next_one_rtt_pn() + ahead;
        let header = mvfstr_wire::HeaderSpec::OneRtt {
            dcid: self
                .dcid_of(crate::PathId(0))
                .expect("a peer connection ID"),
            spin: false,
            key_phase: false,
        };
        let mut buf = vec![0; 1500];
        let tag_len = mvfstr_crypto::TAG_LEN;
        let mut w = mvfstr_wire::PacketWriter::new(&mut buf, header, pn, 4, tag_len)
            .expect("room for a short header");
        w.put_ack_eliciting_bytes(frames)
            .expect("room for the frames");
        let layout = w.finish();
        let job = crate::SealJob {
            slot: crate::SlotId(0),
            keys: &self.spaces[Space::Data.index()]
                .keys
                .as_ref()
                .expect("1-RTT keys")
                .local,
            pn,
            hdr_len: u16::try_from(layout.hdr_len).expect("a short header"),
            len: u16::try_from(layout.len).expect("a packet within 1500 bytes"),
        };
        crate::InlineSealer
            .seal(job, &mut buf)
            .expect("a sealed packet");
        buf.truncate(layout.len);
        buf
    }

    /// Returns whether `space` has its write key.
    fn has_keys(&self, space: Space) -> bool {
        self.spaces[space.index()].keys.is_some()
    }

    /// Returns, for each space, whether this endpoint holds its keys.
    fn keyed_spaces(&self) -> [bool; 3] {
        Space::ALL.map(|space| self.has_keys(space))
    }

    /// Returns whether a server is at its anti-amplification limit, so that it cannot send a
    /// probe and must not arm the PTO (RFC 9002). A probe carrying an Initial fills a datagram up
    /// to the send size within the credit, and needs at least 1,200 bytes; a Handshake probe needs
    /// only a short packet.
    fn amplification_blocked(&self) -> bool {
        if self.path.validated {
            return false;
        }
        let probe = if self
            .recovery
            .space(Space::Initial)
            .ack_eliciting_in_flight()
            > 0
        {
            usize::from(MIN_DATAGRAM)
        } else {
            self.min_packet_len(Space::Handshake)
        };
        self.path.credit() < probe as u64
    }

    /// Returns the PTO without backoff, the base of the closing, draining and idle periods:
    /// RFC 9002's for the Application Data space, or mvfst's under its rules.
    fn pto_interval(&self) -> Duration {
        self.recovery.unbacked_pto_period(Space::Data)
    }

    /// Returns the peer's max_ack_delay, 25 ms until its transport parameters arrive (RFC 9000).
    fn peer_max_ack_delay(&self) -> Duration {
        self.handshake
            .peer_params
            .as_ref()
            .map_or(Duration::from_millis(25), |p| {
                Duration::from_millis(p.decoded.max_ack_delay.into_inner())
            })
    }

    /// Returns the effective idle timeout: the smaller of both endpoints' non-zero values, and,
    /// under RFC 9002's rules, at least three PTOs (RFC 9000).
    fn idle_timeout(&self) -> Option<Duration> {
        let peer = self
            .peer_params_in_force()
            .map(|p| p.max_idle_timeout.into_inner())
            .filter(|&millis| millis > 0)
            .map(Duration::from_millis);
        let timeout = match (self.config.idle_timeout(), peer) {
            (Some(local), Some(peer)) => local.min(peer),
            (local, peer) => local.or(peer)?,
        };
        match self.config.loss_recovery_rules() {
            LossRecoveryRules::Rfc9002 => Some(timeout.max(3 * self.pto_interval())),
            LossRecoveryRules::Mvfst => Some(timeout),
        }
    }

    fn idle_deadline(&self) -> Option<Instant> {
        self.idle_timeout().map(|timeout| self.idle.base + timeout)
    }

    /// Returns the peer's transport parameters, or a 0-RTT client's view of the remembered ones
    /// until those arrive.
    fn peer_params_in_force(&self) -> Option<&TransportParameters> {
        self.handshake
            .peer_params
            .as_ref()
            .map(|p| &p.decoded)
            .or_else(|| self.early.as_ref().and_then(|early| early.params.as_ref()))
    }

    /// Returns the keepalive interval, once the handshake is complete. The negotiated one is 85%
    /// of the smaller non-zero max_idle_timeout of the two sides, in whole milliseconds as mvfst
    /// computes it, without the three-PTO floor of the idle timeout.
    fn keepalive_interval(&self) -> Option<Duration> {
        if !self.handshake.complete {
            return None;
        }
        match self.config.keep_alive()? {
            KeepAlive::Interval(interval) => Some(interval),
            KeepAlive::NegotiatedIdle => {
                let local = self
                    .config
                    .idle_timeout()
                    .map(|t| u64::try_from(t.as_millis()).unwrap_or(u64::MAX));
                let peer = self
                    .handshake
                    .peer_params
                    .as_ref()
                    .map(|p| p.decoded.max_idle_timeout.into_inner())
                    .filter(|&millis| millis > 0);
                let idle = match (local, peer) {
                    (Some(local), Some(peer)) => local.min(peer),
                    (local, peer) => local.or(peer)?,
                };
                // idle * 15 / 100, split so that the products do not overflow.
                let reduction = idle / 100 * 15 + idle % 100 * 15 / 100;
                Some(Duration::from_millis(idle - reduction))
            }
        }
    }

    /// Returns when the keepalive sends a PING: an interval after the last ack-eliciting packet.
    fn keepalive_deadline(&self) -> Option<Instant> {
        if self.state != State::Open {
            return None;
        }
        self.keepalive_interval()
            .map(|interval| self.keepalive_base + interval)
    }

    /// For a client on rustls resuming a session that allows early data, takes the 0-RTT keys and
    /// the remembered parameters from rustls.
    #[cfg(feature = "rustls")]
    fn start_rustls_early_data(&mut self) {
        let Some(tls) = self.tls.rustls() else {
            return;
        };
        let Some(keys) = tls
            .zero_rtt_keys()
            .and_then(|keys| PacketKeys::from_rustls(keys).ok())
        else {
            return;
        };
        let Some(remembered) = tls
            .quic_transport_parameters()
            .and_then(|raw| TransportParameters::decode(raw, &[]).ok())
        else {
            return;
        };
        self.start_early_data(keys, &remembered);
    }

    /// For an External client whose host delivered 0-RTT keys, takes the remembered parameters the
    /// host delivered with them.
    fn start_external_early_data(&mut self, keys: PacketKeys) {
        let Some(remembered) = self
            .tls
            .resumed_transport_params()
            .and_then(|raw| TransportParameters::decode(raw, &[]).ok())
        else {
            return;
        };
        self.start_early_data(keys, &remembered);
    }

    /// For a client resuming a session that allows early data, installs the 0-RTT write keys and
    /// the remembered parameters as 0-RTT uses them (RFC 9000 and RFC 9001). The client does not
    /// send 0-RTT when either cannot be used.
    fn start_early_data(&mut self, keys: PacketKeys, remembered: &TransportParameters) {
        if self.state != State::Open {
            return;
        }
        let view = params::zero_rtt_view(remembered);
        if self.apply_peer_payload_size(&view).is_err() {
            return;
        }
        if self.sources.streams.on_peer_params(&view).is_err() {
            return;
        }
        self.early = Some(Box::new(EarlyState {
            keys: Some(keys),
            params: Some(view),
            discard_at: None,
        }));
        self.push_event(ConnEvent::EarlyDataWritable);
    }

    /// Returns the keys that seal 0-RTT packets while a client sends them, before its 1-RTT keys.
    fn zero_rtt_write_keys(&self) -> Option<&PacketKeys> {
        if self.side != Side::Client || self.has_keys(Space::Data) {
            return None;
        }
        self.early.as_ref()?.keys.as_ref()
    }

    /// Returns a resuming client's 0-RTT write keys, for a test that seals 0-RTT packets itself.
    #[cfg(test)]
    pub(crate) fn early_write_keys(&self) -> Option<&PacketKeys> {
        self.zero_rtt_write_keys()
    }

    /// Returns whether this endpoint can seal a packet in `space`: with its keys, or with 0-RTT
    /// keys in the application data space.
    fn can_seal(&self, space: Space) -> bool {
        self.has_keys(space) || (space == Space::Data && self.zero_rtt_write_keys().is_some())
    }

    /// Queues a connection event unless an equal one is queued, so the queue stays bounded.
    fn push_event(&mut self, event: ConnEvent) {
        if !self.events.contains(&event) {
            self.events.push_back(event);
        }
    }

    /// Closes the connection on a protocol violation or TLS failure.
    fn close_on_error(&mut self, now: Instant, error: ConnError) {
        let initiator = if error.code == TransportErrorCode::INTERNAL_ERROR {
            Initiator::Internal
        } else {
            Initiator::Local
        };
        let reason = Bytes::from_static(error.reason.as_bytes());
        let frame = CloseFrame::Transport {
            code: error.code,
            frame_type: error.frame_type.unwrap_or(VarInt::ZERO),
            reason: reason.clone(),
        };
        let close = CloseReason::Transport {
            code: error.code,
            frame_type: error.frame_type,
            reason,
        };
        self.enter_closing(now, frame, close, initiator);
    }

    /// Enters the closing state and queues `frame` in every space the peer may have keys for
    /// (RFC 9000).
    fn enter_closing(
        &mut self,
        now: Instant,
        frame: CloseFrame,
        reason: CloseReason,
        initiator: Initiator,
    ) {
        if self.state != State::Open {
            return;
        }
        // A current path that waits for a peer connection ID lacks one for the CLOSE's header,
        // so the connection drains without sending it.
        if self.dcid_of(crate::PathId(0)).is_none() {
            self.enter_draining(now, reason, initiator);
            return;
        }
        self.sources.close.start(frame, self.keyed_spaces());
        self.state = State::Closing {
            deadline: now + 3 * self.pto_interval(),
            received: 0,
            next_reply: 1,
        };
        self.push_event(ConnEvent::Closed { reason, initiator });
    }

    /// Enters the draining state, for three PTOs or until the closing deadline if already closing,
    /// after the peer's CONNECTION_CLOSE, a stateless reset or a close that cannot be sent. A
    /// draining connection does not send (RFC 9000).
    fn enter_draining(&mut self, now: Instant, reason: CloseReason, initiator: Initiator) {
        let deadline = match self.state {
            State::Open => {
                self.push_event(ConnEvent::Closed { reason, initiator });
                now + 3 * self.pto_interval()
            }
            State::Closing { deadline, .. } => deadline,
            State::Draining { .. } | State::Drained => return,
        };
        self.sources.close = Default::default();
        self.state = State::Draining { deadline };
    }

    /// Counts a packet received while closing and queues the CLOSE again after 1, 2, 4, ... such
    /// packets, so a peer that keeps sending cannot make this endpoint amplify (RFC 9000).
    fn on_packet_while_closing(&mut self) {
        let State::Closing {
            received,
            next_reply,
            ..
        } = &mut self.state
        else {
            return;
        };
        *received += 1;
        if *received >= *next_reply {
            *next_reply = next_reply.saturating_mul(2);
            let spaces = self.keyed_spaces();
            self.sources.close.owe_again(spaces);
        }
    }

    /// Ends the connection and reports `Drained` to the application and the endpoint.
    fn drained(&mut self) {
        self.state = State::Drained;
        self.sources.streams.streams.close_counts();
        self.sources.close = Default::default();
        self.push_event(ConnEvent::Drained);
        self.endpoint_events.push_back(EndpointEvent::Drained);
    }

    /// Issues local connection IDs until the peer holds as many as its
    /// active_connection_id_limit allows, at most [`MAX_LOCAL_CIDS`] (RFC 9000). A
    /// zero-length ID cannot be replaced. When every draw for the next sequence number is an ID
    /// issued or retired, it reports [`EndpointEvent::CidExhausted`] and stops; the next call
    /// draws again.
    fn issue_cids(&mut self) {
        let Some(peer) = &self.handshake.peer_params else {
            return;
        };
        if self.local_cid.is_empty() {
            return;
        }
        let limit = peer
            .decoded
            .active_connection_id_limit
            .into_inner()
            .min(MAX_LOCAL_CIDS);
        while self.sources.cids.local.active() < limit {
            let Some(drawn) = self
                .sources
                .cids
                .local
                .issue_new(&self.cid_gen, &mut self.rng)
            else {
                // An exhausted connection was counted when it became so.
                if !self.sources.cids.local.exhausted() {
                    self.endpoint_events.push_back(EndpointEvent::CidExhausted);
                }
                break;
            };
            self.endpoint_events.push_back(new_local_cid(drawn));
        }
    }

    /// Makes the connection IDs this connection issues from now on carry the low 24 bits of
    /// `host_id`, under [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2). The IDs it issued
    /// before keep routing to it. The endpoint's own change is
    /// [`Endpoint::set_host_id`](crate::Endpoint::set_host_id).
    pub fn set_host_id(&mut self, host_id: u32) {
        self.cid_gen.set_host_id(host_id);
    }

    /// Returns the host ID that the connection IDs this connection draws carry, for
    /// [`testing::host_id`](crate::testing::host_id).
    pub(crate) fn host_id(&self) -> Option<u32> {
        self.cid_gen.v2().map(|fields| fields.host_id)
    }

    /// Returns the peer's connection IDs this connection may send with, by sequence number, for
    /// [`testing::peer_cids`](crate::testing::peer_cids).
    pub(crate) fn peer_cids(&self) -> Vec<(u64, ConnectionId)> {
        let ids = self.sources.cids.peer.ids();
        ids.into_iter().map(|(seq, cid, _)| (seq, cid)).collect()
    }

    /// Gives sequence number `seq`, a local connection ID issued and not yet sent in
    /// NEW_CONNECTION_ID, a new ID in place of the one the endpoint refused to route
    /// ([`Endpoint::handle_event`](crate::Endpoint::handle_event)). It keeps the sequence number,
    /// as RFC 9000 numbers each ID once, and its [`EndpointEvent::NewLocalCid`] is the next
    /// endpoint event. Call it before the next transmit attempt, so that the refused ID is never
    /// sent.
    pub fn replace_pending_cid(&mut self, seq: u64) -> Result<(), CidNotPending> {
        let replaced = self
            .sources
            .cids
            .local
            .replace(seq, &self.cid_gen, &mut self.rng)
            .ok_or(CidNotPending)?;
        if let Replaced::Drawn(drawn) = replaced {
            self.endpoint_events.push_front(new_local_cid(drawn));
            return Ok(());
        }
        self.endpoint_events.retain(|event| {
            !matches!(event, EndpointEvent::NewLocalCid { seq: later, .. } if *later >= seq)
        });
        // An exhausted connection was counted when it became so.
        if replaced == Replaced::OutOfDraws {
            self.endpoint_events.push_front(EndpointEvent::CidExhausted);
        }
        Ok(())
    }

    /// Initiates a key update: the next 1-RTT keys become current in both directions, and the
    /// current read keys stay for delayed packets (RFC 9001).
    fn initiate_key_update(&mut self) {
        let (Some(phases), Some(keys)) = (
            &mut self.key_phases,
            &mut self.spaces[Space::Data.index()].keys,
        ) else {
            return;
        };
        phases.advance(keys, None);
        bump(&mut self.counters.key_updates_initiated);
    }

    /// Initiates a key update when the policy and RFC 9001 allow, after packets were sealed with
    /// the current keys; closes the connection when the keys near their confidentiality limit and
    /// cannot be updated.
    fn maybe_update_keys(&mut self, now: Instant) {
        if self.state != State::Open {
            return;
        }
        let Some(phases) = &self.key_phases else {
            return;
        };
        let at_limit = phases.confidentiality_limit / 5 * 4;
        let reason = if self.version == Version::MVFST {
            if phases.sealed < at_limit {
                return;
            }
            "an MVFST connection does not initiate key updates"
        } else {
            let interval = match self.config.key_update() {
                KeyUpdatePolicy::FirstThenEvery { first, .. } if phases.generation == 0 => {
                    first.min(at_limit)
                }
                KeyUpdatePolicy::Every(packets)
                | KeyUpdatePolicy::FirstThenEvery { every: packets, .. } => packets.min(at_limit),
                KeyUpdatePolicy::AtLimit => at_limit,
            };
            if phases.sealed < interval {
                return;
            }
            if self.handshake.confirmed && phases.may_initiate(now, 3 * self.pto_interval()) {
                self.initiate_key_update();
                return;
            }
            if phases.sealed < phases.confidentiality_limit / 10 * 9 {
                return;
            }
            "no key update is allowed before the confidentiality limit"
        };
        self.close_on_error(
            now,
            ConnError::new(TransportErrorCode::AEAD_LIMIT_REACHED, reason),
        );
    }

    /// Checks that the tokens last reported are the peer's tokens now, unless a change is pending,
    /// which is what lets [`poll_endpoint_event`](Self::poll_endpoint_event) skip the lookups.
    /// Tests do not count these lookups.
    #[cfg(debug_assertions)]
    fn assert_tokens_reported(&self) {
        if self.peer_changes.contains(PeerChanges::IDS) {
            return;
        }
        #[cfg(test)]
        let counts = (
            self.peer_token_computations.get(),
            crate::cid::lookups::read(),
        );
        let tokens = self.peer_tokens();
        #[cfg(test)]
        {
            self.peer_token_computations.set(counts.0);
            crate::cid::lookups::restore(counts.1);
        }
        debug_assert_eq!(
            tokens, self.reported_tokens,
            "the peer reset tokens changed without a change of peer ID or path being marked"
        );
    }

    /// Returns the stateless reset tokens of the peer IDs in use, each with the address it is used
    /// at: the current path's and the alternate path's (RFC 9000).
    fn peer_tokens(&self) -> [Option<(SocketAddr, ResetToken)>; 2] {
        #[cfg(test)]
        self.peer_token_computations
            .set(self.peer_token_computations.get() + 1);
        let ids = &self.sources.cids.peer;
        let current = ids.token_of(CURRENT).map(|token| (self.remote, token));
        let alternate = self
            .alt
            .and_then(|alt| ids.token_of(ALTERNATE).map(|token| (alt.remote, token)));
        [current, alternate]
    }

    /// Discards the keys and all state of `space` (RFC 9001, RFC 9002). With a bit of the
    /// recovery mask set, writes a Dropped group into `tap`.
    fn discard_space(&mut self, space: Space, now: Instant, tap: Option<&mut TapBuf>) {
        let state = &mut self.spaces[space.index()];
        if state.discarded {
            return;
        }
        state.discarded = true;
        if let Some(buf) = self.tap.recovery(tap) {
            let bytes = self.recovery.space(space).ack_eliciting_bytes_in_flight();
            let cx = self.tap_cx(now);
            self.tap.dropped(buf, cx, space, bytes);
        }
        let state = &mut self.spaces[space.index()];
        state.keys = None;
        state.crypto_recv = RecvBuffer::new();
        let out_of_order = self.sources.ack[space.index()].take_out_of_order();
        add(&mut self.counters.out_of_order, out_of_order);
        self.sources.discard(space, MAX_ACK_RANGES);
        self.recovery.discard_space(space, now);
        self.buffered.discard(space);
    }
}

/// Returns the loss detection settings of a connection with `config`.
pub(crate) fn recovery_config(config: &TransportConfig) -> RecoveryConfig {
    RecoveryConfig {
        initial_rtt: config.initial_rtt(),
        rate_samples: crate::cc::takes_rate_samples(config.congestion_control()),
        time_threshold: config.time_threshold(),
        adaptive_time_threshold: config.adaptive_time_threshold(),
        packet_threshold: config.packet_threshold(),
        adaptive_packet_threshold: config.adaptive_packet_threshold(),
        rules: config.loss_recovery_rules(),
        ..RecoveryConfig::default()
    }
}

/// Returns the state a path starts with: `config`'s congestion controller for datagrams of
/// `max_datagram_size` bytes on a connection with build horizon `horizon`, and a pacer with
/// `config`'s bursts at its rate for `recovery`'s smoothed RTT. A controller that takes rate
/// samples starts from `recovery`'s counts, and BBR3 draws its seed from `rng`; NewReno and CUBIC
/// leave `rng` untouched.
fn congestion_state(
    config: &TransportConfig,
    max_datagram_size: u16,
    horizon: Duration,
    recovery: &LossRecovery,
    rng: &mut ConnRng,
) -> (Cc, Pacer) {
    let windows = CcConfig {
        initial_window_packets: config.initial_window(),
        min_window_packets: config.min_window(),
        max_window_packets: config.max_window(),
        bbr3: config.bbr3(),
        ..CcConfig::default()
    };
    let kind = config.congestion_control();
    let mut seed = [0; 8];
    if kind == CongestionControl::Bbr3 {
        rng.fill(&mut seed);
    }
    let rtt = recovery.rtt();
    let start = CcStart {
        seed: u64::from_le_bytes(seed),
        srtt: rtt.first_sample_time().map(|_| rtt.smoothed()),
        total_sent: recovery.total_sent(),
        pacing_granularity: config.pacing_granularity(),
        horizon,
    };
    let cc = Cc::start(kind, &windows, max_datagram_size, &start)
        .expect("should accept a validated config's windows and datagrams of at least 1,200 bytes");
    let bursts = Bursts {
        granularity: config.pacing_granularity(),
        min: config.pacing_min_burst(),
        max: config.pacing_max_burst(),
        credit: config.pacing_burst_credit(),
    };
    let pacer = Pacer::new(max_datagram_size, bursts, cc.pacing_rate(rtt.smoothed()));
    (cc, pacer)
}

/// Reports to `cc` the losses loss detection declared at `now`.
fn on_losses(cc: &mut Cc, now: Instant, loss: &LossSummary) {
    if let Some(sent) = loss.largest_lost_sent {
        cc.on_congestion_event(now, sent, CongestionSignal::Loss);
    }
    if loss.persistent_congestion {
        cc.on_persistent_congestion();
    }
}

/// Gives a controller that takes rate samples one ACK frame, with its `ack` part, or one loss
/// timeout, without, as of `now`: `loss` is what loss detection declared and `spurious` the
/// in-flight packets acknowledged after being declared lost. As in mvfst, only an event that
/// newly acknowledged an on-path in-flight packet, declared an in-flight packet lost or
/// acknowledged a spurious loss reaches it. Marks the connection app-limited when the controller
/// returns true.
fn on_ack_or_loss(
    cc: &mut Cc,
    recovery: &mut LossRecovery,
    now: Instant,
    ack: Option<AckPart>,
    loss: &LossSummary,
    spurious: u32,
) {
    if ack.and_then(|a| a.largest_acked_sent).is_none() && loss.newly_lost == 0 && spurious == 0 {
        return;
    }
    let event = AckOrLoss {
        now,
        ack,
        delivered: recovery.delivered(),
        total_sent: recovery.total_sent(),
        bytes_in_flight: recovery.bytes_in_flight(),
        lost: recovery.lost_samples(),
        largest_lost_sent: loss.largest_lost_sent,
        persistent_congestion: loss.persistent_congestion,
        spurious,
        newly_lost: loss.newly_lost,
        declared_lost: recovery.declared_lost(),
    };
    if cc.on_ack_or_loss(&event) {
        recovery.mark_app_limited();
    }
}

/// Returns the earlier of `a` and `b`, or the one given.
fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Returns the space of an encryption level.
fn level_space(level: Level) -> Space {
    match level {
        Level::Initial => Space::Initial,
        Level::Handshake => Space::Handshake,
        Level::OneRtt => Space::Data,
    }
}

/// Encodes transport parameters a validated config produced.
fn encode(params: &TransportParameters) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    params
        .encode(&mut out)
        .expect("should encode the parameters of a validated transport config");
    out
}

impl<P: Prioritizer> fmt::Debug for Connection<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("side", &self.side)
            .field("version", &self.version)
            .field("remote", &self.remote)
            .field("state", &self.state)
            .field("shutdown", &self.shutdown)
            .finish_non_exhaustive()
    }
}

/// Streams whose readiness changed, from [`Connection::readiness`].
pub struct Readiness<'a, P: Prioritizer = MvfstOrder> {
    conn: &'a mut Connection<P>,
}

impl<P: Prioritizer> Iterator for Readiness<'_, P> {
    type Item = (StreamId, StreamReady);

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(edge) = self.conn.sources.streams.next_edge() {
            return Some(edge);
        }
        // A sender that got a `Writable` edge but did not stage bytes no longer holds its room, so
        // the refused senders after it may be woken now.
        if !self.conn.sources.streams.take_rewake() {
            return None;
        }
        self.conn.wake_writable();
        self.conn.sources.streams.next_edge()
    }
}

impl<P: Prioritizer> fmt::Debug for Readiness<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Readiness").finish_non_exhaustive()
    }
}

/// Streams ready to be polled for data with their allowances, from
/// [`Connection::pull_ready`].
pub struct PullReady<'a, P: Prioritizer = MvfstOrder> {
    conn: &'a mut Connection<P>,
    /// The index of the next collected stream.
    index: usize,
}

impl<P: Prioritizer> Iterator for PullReady<'_, P> {
    type Item = (StreamId, usize);

    fn next(&mut self) -> Option<Self::Item> {
        let (id, allowance) = self.conn.sources.streams.pulled(self.index)?;
        self.index += 1;
        Some((id, usize::try_from(allowance).unwrap_or(usize::MAX)))
    }
}

impl<P: Prioritizer> fmt::Debug for PullReady<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullReady").finish_non_exhaustive()
    }
}

/// What the TLS handshake of a connection negotiated.
#[cfg(feature = "rustls")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsInfo {
    /// The key exchange group; `None` on a resumption without a key exchange.
    pub group: Option<rustls::NamedGroup>,
    /// Whether the handshake resumed a session.
    pub resumed: bool,
    /// The cipher suite.
    pub suite: Option<rustls::CipherSuite>,
}

#[cfg(feature = "rustls")]
impl TlsInfo {
    /// Returns what a rustls connection negotiated.
    fn of(tls: &rustls::quic::Connection) -> TlsInfo {
        TlsInfo {
            group: tls
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            resumed: tls.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
            suite: tls.negotiated_cipher_suite().map(|suite| suite.suite()),
        }
    }
}

/// Connection counters and current values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnStats {
    /// Packets sent.
    pub sent_packets: u64,
    /// Bytes sent in UDP payloads.
    pub sent_bytes: u64,
    /// Packets declared lost, in flight or not, which feeds mvfst's `totalPacketsMarkedLost`;
    /// unlike mvfst's, the count includes packets that carried only ACK frames, which mvfst does
    /// not track and so never declares lost. Packets in datagrams the backend dropped count in
    /// `tx_dropped_packets` instead.
    pub lost_packets: u64,
    /// Packets in datagrams the backend reported it dropped; they are lost at once.
    pub tx_dropped_packets: u64,
    /// In-flight packets loss detection declared lost, mvfst's `rtxCount`.
    pub retransmitted_packets: u64,
    /// STREAM and CRYPTO bytes written again outside probe packets, mvfst's
    /// `totalBytesRetransmitted`. Unlike `retransmitted_packets`, the count takes bytes whatever
    /// made them pending again: a declared loss, a Retry, a datagram the backend dropped, or a PTO
    /// that queued more than its probe packets carried.
    pub retransmitted_bytes: u64,
    /// Bytes of in-flight packets newly acknowledged, on any path, mvfst's `totalBytesAcked`.
    pub bytes_acked: u64,
    /// Packets received and processed.
    pub recv_packets: u64,
    /// Bytes received in UDP payloads.
    pub recv_bytes: u64,
    /// The congestion window in bytes.
    pub cwnd: u64,
    /// The congestion controller's delivery rate estimate in bytes per second, as mvfst's
    /// `getBandwidth`: BBR3's, and none from NewReno and CUBIC.
    pub bandwidth: Option<u64>,
    /// Bytes in flight.
    pub bytes_in_flight: u64,
    /// The smoothed RTT.
    pub smoothed_rtt: Duration,
    /// The latest RTT sample.
    pub latest_rtt: Duration,
    /// The RTT variation (RFC 9002).
    pub rtt_var: Duration,
    /// The minimum RTT (RFC 9002), zero before the first sample.
    pub min_rtt: Duration,
    /// The smallest RTT sample less the ACK Delay of its ACK frame, among samples no smaller than
    /// that delay, mvfst's `maybeMrttNoAckDelay`.
    pub min_rtt_no_ack_delay: Option<Duration>,
    /// The ACK Delay of the ACK frame that gave the latest RTT sample, as the frame carried it,
    /// mvfst's `maybeLrttAckDelay`; zero before the first sample.
    pub latest_ack_delay: Duration,
    /// Candidates that did not fit an empty packet and were skipped; expected to stay zero.
    pub tx_inconsistent: u64,
    /// ACK frames received, in every packet number space.
    pub acks_received: u64,
    /// Bytes sent in Initial and Handshake packets before the connection closed, mvfst's
    /// `numHandshakeBytesSent`.
    pub handshake_sent_bytes: u64,
    /// Probe timeouts since an acknowledgment or a discarded space last reset the backoff, mvfst's
    /// `ptoCount`.
    pub pto_count: u32,
    /// Probe timeouts over the connection's life, mvfst's `totalPTOCount`.
    pub total_ptos: u64,
    /// Ack-eliciting packets sent while their space had probes due, mvfst's
    /// `timeoutBasedRtxCount`, which counts each probe packet written.
    pub pto_probe_packets: u64,
    /// The PTO without backoff: RFC 9002's for the Application Data space, or mvfst's under its
    /// rules, the value mvfst reports.
    pub pto_period: Duration,
    /// In-flight packets loss detection declared lost past the time threshold, over the
    /// connection's life, mvfst's `totalPacketsMarkedLostByTimeout`.
    pub lost_by_time: u64,
    /// In-flight packets loss detection declared lost past the packet threshold, over the
    /// connection's life, mvfst's `totalPacketsMarkedLostByReorderingThreshold`; a packet past both
    /// thresholds counts here and in `lost_by_time`.
    pub lost_by_reorder: u64,
}

/// Why [`Connection::replace_pending_cid`] replaced nothing: its sequence number names no local
/// connection ID that is issued and not yet sent in NEW_CONNECTION_ID. The connection is
/// unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CidNotPending;

impl fmt::Display for CidNotPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no issued connection ID waits to be sent under this sequence number")
    }
}

impl std::error::Error for CidNotPending {}

/// Returns the endpoint event that routes `drawn`.
fn new_local_cid(drawn: DrawnCid) -> EndpointEvent {
    EndpointEvent::NewLocalCid {
        seq: drawn.seq,
        cid: drawn.cid,
        reset_token: drawn.token,
        draws: drawn.draws,
    }
}

/// The connection IDs mvfst's transport reports: `getClientConnectionId`,
/// `getServerConnectionId` and `getClientChosenDestConnectionId`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnIds {
    /// The client's ID.
    pub client: Option<ConnectionId>,
    /// The server's ID.
    pub server: Option<ConnectionId>,
    /// The Destination Connection ID of the client's first Initial packet.
    pub client_chosen_dest: Option<ConnectionId>,
}

/// The [`ConnStats`] fields a connection counts itself, each as the field of its name; the others
/// are read when [`Connection::stats`] is called.
#[derive(Clone, Copy, Debug, Default)]
struct StatsCounts {
    sent_packets: u64,
    sent_bytes: u64,
    lost_packets: u64,
    tx_dropped_packets: u64,
    retransmitted_packets: u64,
    bytes_acked: u64,
    recv_packets: u64,
    recv_bytes: u64,
    min_rtt_no_ack_delay: Option<Duration>,
    latest_ack_delay: Duration,
    tx_inconsistent: u64,
    acks_received: u64,
    handshake_sent_bytes: u64,
    lost_by_time: u64,
    lost_by_reorder: u64,
}

impl StatsCounts {
    /// Counts the losses of one loss detection pass.
    fn count_losses(&mut self, loss: &LossSummary) {
        self.lost_packets += u64::from(loss.lost_packets);
        self.retransmitted_packets += u64::from(loss.newly_lost);
        self.lost_by_time += u64::from(loss.lost_by_time);
        self.lost_by_reorder += u64::from(loss.lost_by_reorder);
    }

    /// Records an RTT sample `latest` from an ACK frame whose ACK Delay field reads `ack_delay`.
    fn on_rtt_sample(&mut self, latest: Duration, ack_delay: Duration) {
        self.latest_ack_delay = ack_delay;
        if let Some(adjusted) = latest.checked_sub(ack_delay) {
            self.min_rtt_no_ack_delay = Some(
                self.min_rtt_no_ack_delay
                    .map_or(adjusted, |min| min.min(adjusted)),
            );
        }
    }
}

/// The kinds of timer due at a time, from [`Connection::due_timers`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DueTimers {
    /// The loss detection timer: a loss time or a probe timeout.
    pub loss: bool,
    /// The ACK timer of a packet number space.
    pub ack: bool,
    /// Another transport timer: the idle timeout, the keepalive, path validation, the discard of
    /// old or early keys, or the end of the closing or draining period.
    pub other: bool,
    /// The kind of the earliest timer due, a tie going to the loss detection timer and then to
    /// an ACK timer; `None` when none is due.
    pub earliest: Option<TimerKind>,
}

impl DueTimers {
    /// Returns whether any timer is due.
    pub fn any(&self) -> bool {
        self.loss || self.ack || self.other
    }

    /// Returns the timers due at `now` of the loss detection timer at `loss`, the earliest ACK
    /// timer at `ack` and the earliest other timer at `other`.
    fn at(
        now: Instant,
        loss: Option<Instant>,
        ack: Option<Instant>,
        other: Option<Instant>,
    ) -> Self {
        let mut timers = Self::default();
        let mut first = None;
        for (kind, at) in [
            (TimerKind::Loss, loss),
            (TimerKind::Ack, ack),
            (TimerKind::Other, other),
        ] {
            let Some(at) = at.filter(|&at| at <= now) else {
                continue;
            };
            match kind {
                TimerKind::Loss => timers.loss = true,
                TimerKind::Ack => timers.ack = true,
                TimerKind::Other => timers.other = true,
            }
            if first.is_none_or(|first| at < first) {
                first = Some(at);
                timers.earliest = Some(kind);
            }
        }
        timers
    }
}

/// A kind of transport timer, as [`DueTimers::earliest`] names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerKind {
    /// The loss detection timer.
    Loss,
    /// The ACK timer of a packet number space.
    Ack,
    /// Any other transport timer.
    Other,
}

/// The events a connection counted since its last [`Connection::take_counters`], for the QUIC
/// stats of mvfst: a field that feeds an mvfst stat names it. The fields described as not counted
/// stay zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnCounters {
    /// Packets whose number was already received (`duplicate_packet_received`); each is also
    /// dropped as [`PacketDrop::DuplicatePacket`].
    pub duplicates: u32,
    /// Packets received with a number other than one past the largest received in their space
    /// (`out_of_order_packet_received`).
    pub out_of_order: u32,
    /// Packets processed after a TLS host's step opened them, outside any receive batch's
    /// [`RecvSummary`] (`packet_processed`).
    pub replayed_packets: u32,
    /// Packets discarded outside any receive batch's [`RecvSummary`], when a TLS host's step
    /// replayed them, by reason, at [`PacketDrop::index`] (`packet_drop_reason_*`).
    pub drops: [u16; PacketDrop::COUNT],
    /// In-flight packets declared lost (`packet_loss`); packets in datagrams the backend
    /// dropped do not count.
    pub lost: u32,
    /// Of those, the packets past the time threshold (`packet_loss_by_timeout`).
    pub lost_by_time: u32,
    /// Of those, the packets past the packet threshold (`packet_loss_by_reordering_threshold`);
    /// a packet past both thresholds counts in both.
    pub lost_by_reorder: u32,
    /// Packets declared lost and acknowledged later (`packet_spurious_loss`).
    pub spurious_losses: u32,
    /// Losses that established persistent congestion (`persistent_congestion`).
    pub persistent_congestion: u32,
    /// Probe timeouts (`pto`).
    pub ptos: u32,
    /// STREAM and CRYPTO frames that carried bytes or a FIN declared lost
    /// (`packet_retransmission`). A frame in a probe packet does not count. mvfst does count a
    /// probe's frame whose bytes loss detection declared lost.
    pub retransmissions: u32,
    /// MAX_DATA frames written (`conn_flow_control_update`).
    pub conn_flow_updates: u32,
    /// MAX_STREAM_DATA frames written (`stream_flow_control_update`).
    pub stream_flow_updates: u32,
    /// Times the sender was blocked at a new connection limit (`conn_flow_control_blocked`).
    pub conn_flow_blocked: u32,
    /// Times a stream's sender was blocked at a new stream limit
    /// (`stream_flow_control_blocked`).
    pub stream_flow_blocked: u32,
    /// Streams created, local or peer (`streams_opened`, and `streams_open` with
    /// [`streams_closed`](Self::streams_closed)).
    pub streams_opened: u32,
    /// Streams removed once closed, and the streams left when the connection ends or a 0-RTT
    /// rejection discards them, so that every stream opened is counted closed once (`streams_open`
    /// with [`streams_opened`](Self::streams_opened)).
    pub streams_closed: u32,
    /// Peer bidirectional streams opened up to the limit the peer was given
    /// (`peer_max_bidi_streams_limit_saturated`).
    pub bidi_limit_saturated: u32,
    /// Peer unidirectional streams opened up to the limit the peer was given
    /// (`peer_max_uni_streams_limit_saturated`).
    pub uni_limit_saturated: u32,
    /// Key updates this endpoint started (`key_update_attempt_initiated`).
    pub key_updates_initiated: u32,
    /// Packets that opened with the next phase's keys, the peer's key updates
    /// (`key_update_attempt_received`).
    pub key_updates_received: u32,
    /// First packets opened in a new key phase (`key_update_attempt_succeeded`).
    pub key_updates_succeeded: u32,
    /// SCONE packets (draft-ietf-scone-protocol) a server sent ahead of its 1-RTT packets,
    /// counted once the datagram carrying each is sealed (`scone_packet_sent`).
    pub scone_packets_sent: u32,
    /// Peer addresses given a path, the first one included (`path_added`).
    pub paths_added: u32,
    /// Paths validated for the first time (`path_validation_success`).
    pub path_validations_succeeded: u32,
    /// Validations of paths not yet validated that timed out (`path_validation_failure`).
    pub path_validations_failed: u32,
    /// Moves of the current path to the address of the peer's newest packet, counted at the move
    /// as mvfst does, before the new path is validated (`connection_migration`).
    pub migrations: u32,
    /// Early data a server accepted, on either TLS backend (`zero_rtt_accepted`).
    pub zero_rtt_accepted: u32,
    /// Early data a server rejected because its TLS host refused the resumed session's app token
    /// (`zero_rtt_rejected`), as mvfst counts only its app-token check's refusals. Other refusals,
    /// and every rustls refusal, are not counted.
    pub zero_rtt_rejected: u32,
    /// 0-RTT packets a server kept until it decided on early data
    /// (`packet_drop_reason_PARSE_ERROR_PACKET_BUFFERED`, as mvfst counts each 0-RTT packet it
    /// buffers); [`RecvSummary::buffered`] counts the other packets kept for their keys.
    pub buffered_zero_rtt: u32,
    /// NEW_TOKEN tokens a server issued, one per connection once its handshake is done, when its
    /// endpoint has a token secret (`new_token_issued`). A frame sent again is not counted again.
    pub new_tokens_issued: u32,
    /// Receive timestamps of ACK_RECEIVE_TIMESTAMPS frames that named outstanding packets, mapped
    /// in 1-RTT packets with timestamps requested, as mvfst passes them
    /// (`ack_receive_timestamps_received_legacy`).
    pub ack_timestamps_legacy: u32,
    /// Those of ACK_EXTENDED frames (`ack_receive_timestamps_received_ack_extended`).
    pub ack_timestamps_extended: u32,
    /// Those of both draft-02 forms (`ack_receive_timestamps_received_draft`).
    pub ack_timestamps_draft: u32,
    /// Instrumentation records skipped because they would have passed the cap of the buffer
    /// passed to the connection (see [`tap`](crate::tap)): one per skipped write (a start or
    /// write-start record skipped with its group counts once).
    pub tap_overflows: u32,
    /// Times bit 11 of the instrumentation mask turned on after an ACK frame had newly
    /// acknowledged an ack-eliciting packet, so that its AckSample records start without the
    /// adjusted ACK time of the frames before: late starts. Builds without the `ack-samples`
    /// feature count none.
    pub tap_late_starts: u32,
    /// The largest step-log high water an AckSample derivation reached since the last take, else
    /// 0. A derivation's high water is the most steps its log has held since bit 11 of the
    /// instrumentation mask turned on, and counts here when it rises. The log holds a step per
    /// change of the stamps of the packets in flight. Builds without the `ack-samples` feature
    /// count none.
    pub tap_step_log_high_water: u32,
    /// RESET_STREAM and RESET_STREAM_AT frames this endpoint chose to send, by the code each
    /// carries: the application's resets, and those that answer the peer's STOP_SENDING without
    /// waiting for the application (`stream_reset_reason_*`, as mvfst counts its `resetStream`
    /// calls).
    pub local_resets: ResetCodes,
    /// Datagrams dropped unsent from a full send queue, or unsendable at their transmit
    /// attempt (`datagram_write_dropped`).
    pub datagram_send_dropped: u32,
    /// Received datagrams dropped unread from a full receive queue (`datagram_read_dropped`).
    pub datagram_recv_dropped: u32,
    /// Full scans of every space and source for the start of a datagram.
    pub full_scans: u32,
    /// Datagrams sent with only an ACK frame, besides PADDING, whose ACK was due at once: an
    /// Initial or Handshake packet, a CE mark, or a packet out of order or after a gap.
    pub ack_only_immediate: u32,
    /// Those whose ACK was due because enough ack-eliciting packets had arrived.
    pub ack_only_threshold: u32,
    /// Those whose ACK was due because its ACK timer had passed.
    pub ack_only_timer: u32,
    /// Those whose ACK was due for another reason, as an ACK sent again because the packet
    /// carrying it was dropped before it left.
    pub ack_only_other: u32,
    /// Probe packets that carried only a PING, because no packet in flight had frames left to
    /// send.
    pub ping_only_probes: u32,
    /// Received 1-RTT packets whose frames were only ACK and PADDING.
    pub ack_only_received: u32,
}

/// Counts by application error code: up to [`CAPACITY`](Self::CAPACITY) codes in the order they
/// first came, and one count of the events whose codes came after them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetCodes {
    codes: [AppCode; Self::CAPACITY],
    counts: [u32; Self::CAPACITY],
    len: u8,
    overflow: u32,
}

impl ResetCodes {
    /// The most codes counted apart.
    pub const CAPACITY: usize = 4;

    /// Returns each code counted apart with its count, in the order the codes first came.
    pub fn iter(&self) -> impl Iterator<Item = (AppCode, u32)> + '_ {
        let len = usize::from(self.len);
        self.codes[..len]
            .iter()
            .copied()
            .zip(self.counts[..len].iter().copied())
    }

    /// Returns the count of the events whose codes came after [`CAPACITY`](Self::CAPACITY)
    /// others.
    pub fn overflow(&self) -> u32 {
        self.overflow
    }

    /// Counts one event with `code`.
    fn add(&mut self, code: AppCode) {
        let len = usize::from(self.len);
        if let Some(index) = self.codes[..len].iter().position(|&c| c == code) {
            bump(&mut self.counts[index]);
        } else if len < Self::CAPACITY {
            self.codes[len] = code;
            self.counts[len] = 1;
            self.len += 1;
        } else {
            bump(&mut self.overflow);
        }
    }
}

impl Default for ResetCodes {
    fn default() -> Self {
        Self {
            codes: [AppCode(VarInt::ZERO); Self::CAPACITY],
            counts: [0; Self::CAPACITY],
            len: 0,
            overflow: 0,
        }
    }
}

impl ConnCounters {
    /// Returns the packets discarded for `reason` outside any receive batch's summary.
    pub fn dropped_for(&self, reason: PacketDrop) -> u16 {
        self.drops[reason.index()]
    }

    /// Adds `n` receive timestamps of an ACK of `form` to the count of its frame type.
    fn add_ack_timestamps(&mut self, form: AckForm, n: u32) {
        let count = match form {
            AckForm::Plain => return,
            AckForm::ReceiveTimestamps => &mut self.ack_timestamps_legacy,
            AckForm::Extended { .. } => &mut self.ack_timestamps_extended,
            AckForm::Draft02 | AckForm::Draft02Ecn => &mut self.ack_timestamps_draft,
        };
        add(count, n);
    }

    /// Counts the losses in `loss` and the `spurious` ones an acknowledgment revealed.
    #[inline]
    fn count_losses(&mut self, loss: &LossSummary, spurious: u32) {
        if loss.newly_lost != 0 || spurious != 0 {
            self.add_losses(loss, spurious);
        }
    }

    #[cold]
    fn add_losses(&mut self, loss: &LossSummary, spurious: u32) {
        add(&mut self.lost, loss.newly_lost);
        add(&mut self.lost_by_time, loss.lost_by_time);
        add(&mut self.lost_by_reorder, loss.lost_by_reorder);
        add(&mut self.spurious_losses, spurious);
        add(
            &mut self.persistent_congestion,
            u32::from(loss.persistent_congestion),
        );
    }

    /// Counts what replaying buffered packets outside a receive batch did.
    fn count_replay(&mut self, summary: &RecvSummary) {
        add(&mut self.replayed_packets, summary.packets);
        for (count, &dropped) in self.drops.iter_mut().zip(&summary.drops) {
            *count = count.saturating_add(dropped);
        }
    }

    /// Adds the stream events in `streams`.
    fn add_streams(&mut self, streams: StreamCounters) {
        add(&mut self.streams_opened, streams.opened);
        add(&mut self.streams_closed, streams.closed);
        add(&mut self.bidi_limit_saturated, streams.saturated[0]);
        add(&mut self.uni_limit_saturated, streams.saturated[1]);
        add(&mut self.retransmissions, streams.retransmissions);
        add(&mut self.conn_flow_updates, streams.conn_flow_updates);
        add(&mut self.stream_flow_updates, streams.stream_flow_updates);
        add(&mut self.conn_flow_blocked, streams.conn_flow_blocked);
        add(&mut self.stream_flow_blocked, streams.stream_flow_blocked);
    }
}

/// Adds one to `counter`, which stays at its maximum once there.
pub(crate) fn bump(counter: &mut u32) {
    add(counter, 1);
}

/// Adds `n` to `counter`, which stays at its maximum once there.
pub(crate) fn add(counter: &mut u32, n: u32) {
    *counter = counter.saturating_add(n);
}
