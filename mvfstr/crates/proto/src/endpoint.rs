/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The endpoint: connection ID routing, connection creation and stateless replies.
//!
//! An [`Endpoint`] maps destination connection IDs to [`ConnKey`]s, recognizes Initials that
//! start new connections, creates connections, and produces stateless replies (Version
//! Negotiation, stateless reset, refusals, and the Retry its driver asks for when a limit on new
//! connections fires). It does not own the connections: the driver keeps
//! them in a slab indexed by [`ConnKey`], and connections report routing changes as
//! [`EndpointEvent`]s instead of calling the endpoint.
//!
//! With several workers on one address, every issued connection ID names its worker, and a
//! short-header packet for an unknown ID of another worker routes to that worker as
//! [`Route::OtherWorker`] rather than getting a reset, since that worker may still serve the
//! connection and a reset would end it. The driver does not forward datagrams between workers, so
//! it drops them. With the driver's steering, the kernel delivers each packet to the worker its ID
//! names, and the driver hands a new connection's first Initial, whose ID the client picked, to the
//! worker it chooses. A server endpoint keeps 0-RTT datagrams for connection IDs it does not know
//! yet, which the driver offers it once it has decided that a datagram is this worker's, and feeds
//! them to the connection an Initial for the ID creates.
//!
//! Under [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2), a miss of a short header, or of a long
//! header other than Initial and 0-RTT, is classified by the ID's fields as an mvfst server
//! classifies it: an ID mvfst does not parse is dropped, one of another worker routes to that
//! worker, and one of another host, of this worker in the other process, or of this worker and
//! process gets a stateless reset. Long headers never get a reset. A client's Initial or 0-RTT
//! packet for a version 2 ID of this host and another worker routes to that worker.
//!
//! An endpoint linked by a [`CidChain`] to the other endpoints of a server rebound in process asks
//! the chain before it resets or drops a miss, and before it accepts an Initial, and routes the
//! datagram to the member that holds the ID as [`Route::Predecessor`]. It does not ask about an ID
//! it cannot parse, nor about one that names another worker, whose own chain is asked there. Once
//! linked, it reads a version 2 ID's worker before its host for the rest of its life, as mvfst
//! hops each ID it issued to the worker the ID names before it checks the host.

use std::collections::HashMap;
use std::collections::HashSet;
use std::fmt;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_crypto::InlineSealer;
use mvfstr_crypto::RETRY_TAG_LEN;
use mvfstr_crypto::SealJob;
use mvfstr_crypto::Sealer;
use mvfstr_crypto::SlotId;
use mvfstr_crypto::TAG_LEN;
use mvfstr_crypto::TOKEN_SALT_LEN;
use mvfstr_tls::TlsError;
use mvfstr_tls::TlsFailure;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Frame;
use mvfstr_wire::Header;
use mvfstr_wire::HeaderError;
use mvfstr_wire::HeaderSpec;
use mvfstr_wire::PacketType;
use mvfstr_wire::PacketWriter;
use mvfstr_wire::ResetToken;
use mvfstr_wire::SconeHeader;
use mvfstr_wire::Side;
use mvfstr_wire::TransportErrorCode;
use mvfstr_wire::VarInt;
use mvfstr_wire::Version;
use mvfstr_wire::encode_retry;
use mvfstr_wire::encode_version_negotiation;
use rustls_pki_types::ServerName;
use rustls_pki_types::UnixTime;

use crate::ClientConfig;
use crate::ConnOptions;
use crate::Connection;
use crate::EndpointConfig;
use crate::EndpointEvent;
use crate::MvfstCid;
use crate::MvfstOrder;
use crate::MvfstV2Fields;
use crate::PacketDrop;
use crate::Prioritizer;
use crate::RecvSummary;
use crate::RxDatagram;
use crate::RxMeta;
use crate::ServerConfig;
use crate::cid::CidGenerator;
use crate::cid::MAX_HOST_ID;
use crate::cid::parse_v2;
use crate::connection::ConnSetup;
use crate::connection::DatagramPool;
use crate::connection::MIN_DATAGRAM;
use crate::connection::bump;
use crate::streams::recv_buf::PagePool;

/// The driver's slab key of a connection: its slot index and the slot's generation, so a stale
/// key never reaches a newer connection in the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnKey {
    /// The slot index.
    pub index: u32,
    /// The slot's generation when the connection was created.
    pub generation: u32,
}

/// A source of random bytes, supplied by the caller. Production drivers use a CSPRNG; tests use
/// a seeded generator.
pub trait Random {
    /// Fills `dest` with random bytes.
    fn fill(&mut self, dest: &mut [u8]);
}

/// The inputs of operations that create state: the time and a random source.
#[derive(Debug)]
pub struct Inputs<'a, R: Random> {
    /// The current monotonic time.
    pub now: Instant,
    /// The current Unix time, which rustls reads for certificate validity.
    pub unix_now: UnixTime,
    /// The random source; it seeds the new connection's own generator.
    pub rng: &'a mut R,
}

/// Where a received datagram goes, from [`Endpoint::route`].
#[derive(Debug)]
pub enum Route {
    /// To the existing connection with this key.
    Existing(ConnKey),
    /// It is an Initial for an unknown connection ID: the driver applies admission and calls
    /// [`Endpoint::accept`] or [`Endpoint::refuse`].
    Accept(Incoming),
    /// Answer statelessly and drop it.
    Stateless(StatelessReply),
    /// Drop it.
    Drop(RxDropReason),
    /// To the worker with this index on the same address, which the destination connection ID
    /// names.
    OtherWorker(u16),
    /// To the member of the endpoint's [`CidChain`] that routes the destination connection ID.
    Predecessor(MemberId),
}

/// Why [`Endpoint::route`] dropped a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxDropReason {
    /// The datagram is not a well-formed QUIC packet.
    Malformed,
    /// A packet for an unknown connection that gets neither a stateless reset nor a reason of its
    /// own: a long header, or a short header too short to open.
    UnknownConnection,
    /// An Initial in a datagram smaller than 1200 bytes, which RFC 9000 requires a server to drop.
    ShortInitial,
    /// A long-header packet of a version we do not accept, too small for Version Negotiation, or,
    /// on a server, a Version Negotiation packet for an unknown connection, as mvfst drops one.
    UnsupportedVersion,
    /// A new connection, but the endpoint does not have a server config.
    NotListening,
    /// A stateless reply was due, but the rate limit refused it.
    RateLimited,
    /// A datagram for an unknown connection from a source port on the endpoint's
    /// [`SrcPortBlocklist`].
    InvalidSrcPort,
    /// Under [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2), a packet for an unknown connection
    /// ID that mvfst does not parse as a server ID: one with the version bits `00`, or too short
    /// for its version.
    UnknownCidVersion,
    /// Under [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2), a packet for an unknown connection
    /// ID of another host: a version 1 or 3 ID, or a version 2 ID whose host is neither the
    /// endpoint's current one nor its previous one.
    WrongHost,
    /// Under [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2), a packet for an unknown connection
    /// ID of this host and worker that names the other process, which the endpoint cannot forward
    /// to.
    CannotForward,
    /// Under [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2), a long-header packet other than an
    /// Initial or 0-RTT whose Destination Connection ID is shorter than 4 bytes, which no server
    /// ID is.
    InvalidPacketCid,
    /// A short-header packet for an unknown connection ID of this worker and process, too small
    /// for a stateless reset or with a zero-length connection ID.
    NotFound,
    /// A client Initial that the new connection gate decided to drop, as [`GateDecision::Drop`]
    /// describes.
    GateDropped,
}

/// The source ports a server does not accept connections from or move connections to: every port
/// below a bound, and of the others those of a sorted list, or those a [`SrcPortQuery`] blocks. The
/// endpoint checks the list before it routes a datagram for an unknown connection, and a server
/// connection checks it when its peer's address changes, so a connection accepted before an update
/// keeps its port. mvfst servers block such ports, typically those of well-known services, so that
/// a spoofed source address cannot aim their replies at a service.
#[derive(Clone, Debug, Default)]
pub struct SrcPortBlocklist {
    below: u16,
    above: Above,
}

/// What decides about the ports at or above a [`SrcPortBlocklist`]'s bound.
#[derive(Clone, Debug)]
enum Above {
    /// The ports of a sorted list are blocked.
    Listed(Box<[u16]>),
    /// A query is asked.
    Asked(Arc<dyn SrcPortQuery>),
}

impl Default for Above {
    fn default() -> Self {
        Self::Listed(Box::default())
    }
}

/// What a [`SrcPortBlocklist`] made by [`SrcPortBlocklist::asking`] asks about a port at or above
/// its bound.
pub trait SrcPortQuery: Send + Sync + fmt::Debug {
    /// Returns whether `port` is blocked.
    fn blocks(&self, port: u16) -> bool;
}

impl SrcPortBlocklist {
    /// Returns a list that blocks every port below `below` and each port in `select`.
    pub fn new(below: u16, select: impl IntoIterator<Item = u16>) -> Self {
        let mut select: Vec<u16> = select.into_iter().filter(|&port| port >= below).collect();
        select.sort_unstable();
        select.dedup();
        Self {
            below,
            above: Above::Listed(select.into()),
        }
    }

    /// Returns a list that blocks every port below `below` and asks `query` about the others.
    pub fn asking(below: u16, query: Arc<dyn SrcPortQuery>) -> Self {
        Self {
            below,
            above: Above::Asked(query),
        }
    }

    /// Returns whether `port` is blocked.
    pub fn blocks(&self, port: u16) -> bool {
        port < self.below
            || match &self.above {
                Above::Listed(select) => select.binary_search(&port).is_ok(),
                Above::Asked(query) => query.blocks(port),
            }
    }
}

/// The versions whose client Initials [`EndpointCounters::initials`] counts apart, in its
/// order: those mvfst's QUIC stats name (`received_client_initial_<VERSION>`).
pub const INITIAL_VERSIONS: [Version; 13] = [
    Version::NEGOTIATION,
    Version::MVFST,
    Version::V1,
    Version::QUIC_V1_ALIAS,
    Version::QUIC_V1_ALIAS2,
    Version(0xface_b00e),
    Version(0xface_b011),
    Version(0xface_b013),
    Version(0xface_b014),
    Version(0xface_b015),
    Version::MVFST_ALIAS,
    Version(0xface_feed),
    MVFST_INVALID,
];

/// What an endpoint counted since its last [`Endpoint::take_counters`], for the QUIC stats of
/// mvfst: a field that feeds an mvfst stat names it. The path that routes a short header to a known
/// connection does not count anything. The fields described as not counted stay zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EndpointCounters {
    /// Client Initials a server endpoint received, by the version at the same index of
    /// [`INITIAL_VERSIONS`] (`received_client_initial_<VERSION>`). As mvfst does, each datagram
    /// whose first packet is a long header with the Initial type bits of version 1 counts, in any
    /// version, before any check drops it but the source port blocklist, which mvfst also applies
    /// first.
    pub initials: [u32; INITIAL_VERSIONS.len()],
    /// Client Initials of a version not in [`INITIAL_VERSIONS`] and not reserved for
    /// negotiation (`received_client_initial_unknown`).
    pub initials_unknown: u32,
    /// Client Initials of a version of the form 0x?a?a?a?a, which RFC 9000 reserves to exercise
    /// negotiation; mvfst counts them only in the total (`received_client_initial`).
    pub initials_reserved: u32,
    /// Datagrams dropped as [`RxDropReason::Malformed`].
    pub malformed: u32,
    /// Datagrams dropped as [`RxDropReason::UnknownConnection`].
    pub unknown_connection: u32,
    /// Datagrams dropped as [`RxDropReason::ShortInitial`].
    pub short_initial: u32,
    /// Datagrams dropped as [`RxDropReason::UnsupportedVersion`].
    pub unsupported_version: u32,
    /// Datagrams dropped as [`RxDropReason::NotListening`].
    pub not_listening: u32,
    /// Datagrams routed to another worker as [`Route::OtherWorker`].
    pub other_worker: u32,
    /// Short headers for an unknown connection ID of this worker and process that no linked
    /// predecessor routes, each counted as it is classified, whether or not its stateless reset
    /// is built (`CONNECTION_NOT_FOUND`).
    pub not_found: u32,
    /// Version Negotiation packets built, whatever asked for them.
    pub version_negotiations: u32,
    /// Stateless resets built (`stateless_reset`).
    pub stateless_resets: u32,
    /// Initial CONNECTION_CLOSE refusals built.
    pub refusals: u32,
    /// Answers to the health check token built.
    pub health_checks: u32,
    /// Stateless replies the rate limit refused: those `route` drops as
    /// [`RxDropReason::RateLimited`], which are not counted elsewhere, and those
    /// [`refuse`](Endpoint::refuse), [`refuse_by_negotiation`](Endpoint::refuse_by_negotiation)
    /// and [`shed_by_negotiation`](Endpoint::shed_by_negotiation) do not build.
    pub replies_rate_limited: u32,
    /// Client Initials the new connection gate turned away (`new_connection_attempts_rejected`).
    pub gate_refusals: u32,
    /// Packets processed in the datagram that [`accept`](Endpoint::accept) hands its new
    /// connection and in the 0-RTT datagrams it kept for the connection's ID, which a
    /// [`RecvSummary`] does not report (`packet_processed`).
    pub accept_packets: u32,
    /// Packets discarded in those datagrams, by reason, at
    /// [`PacketDrop::index`](crate::PacketDrop::index), also when the accept fails
    /// (`packet_drop_reason_*`).
    pub accept_drops: [u32; PacketDrop::COUNT],
    /// Packets buffered in those datagrams until they can be opened
    /// (`packet_drop_reason_PARSE_ERROR_PACKET_BUFFERED`), but 0-RTT packets, which the
    /// connection's [`ConnCounters::buffered_zero_rtt`](crate::ConnCounters::buffered_zero_rtt)
    /// counts.
    pub accept_buffered: u32,
    /// Those datagrams that ended in the SCONE flow indicator after a packet
    /// (`scone_flow_indicator_received`).
    pub accept_scone_flow_indicators: u32,
    /// Route misses for another host, [`RxDropReason::WrongHost`], each counted as it is
    /// classified, whether or not its stateless reset is built (`ROUTING_ERROR_WRONG_HOST`).
    pub wrong_host: u32,
    /// Route misses for a connection ID that mvfst does not parse,
    /// [`RxDropReason::UnknownCidVersion`] (`UNKNOWN_CID_VERSION`).
    pub unknown_cid_version: u32,
    /// Route misses for this worker in the other process, [`RxDropReason::CannotForward`], each
    /// counted as it is classified, whether or not its stateless reset is built
    /// (`CANNOT_FORWARD_DATA`).
    pub cannot_forward: u32,
    /// Datagrams dropped as [`RxDropReason::InvalidPacketCid`] (`INVALID_PACKET_CID`).
    pub invalid_packet_cid: u32,
    /// Initials that a limit on new connections answered with a Retry ([`Endpoint::retry`],
    /// `conns_rate_limited`).
    pub conns_rate_limited: u32,
    /// Valid NEW_TOKEN tokens that [`Endpoint::check_token`] found (`new_token_received`).
    pub new_tokens_received: u32,
    /// Tokens that [`Endpoint::check_token`] found valid as neither a retry token nor a NEW_TOKEN
    /// token (`token_decrypt_failure`).
    pub token_decrypt_failures: u32,
    /// Initials dropped for such a token sent to a connection ID of this host
    /// ([`Endpoint::drops_invalid_retry`], `INVALID_RETRY_TOKEN`).
    pub invalid_retry_tokens: u32,
    /// 0-RTT datagrams a server endpoint kept for a connection ID it did not know yet, but not
    /// those it dropped past the ID's limit ([`Endpoint::buffer_early`], `zero_rtt_buffered`).
    pub zero_rtt_buffered: u32,
    /// Connection IDs whose kept 0-RTT datagrams the endpoint dropped to make room for a newer
    /// ID, each once however many datagrams it held (`zero_rtt_buffered_pruned`).
    pub zero_rtt_buffered_pruned: u32,
    /// Packets routed to the linked worker (`packet_routed_to_linked_worker`). Not counted here:
    /// the driver counts each datagram it hands to the member a [`Route::Predecessor`] names, as
    /// only it knows whether the member took it.
    pub routed_to_linked_worker: u32,
    /// Connection IDs that a connection issued and the endpoint refused to route, because another
    /// connection or another member of its chain routes them (`quic_mvfstr_cid_collisions`).
    pub cid_collisions: u32,
    /// Sequence numbers of local connection IDs that were not issued, and Retries that were not
    /// sent, because no fresh ID was found (`quic_mvfstr_cid_exhausted`).
    pub cid_exhausted: u32,
    /// The connection IDs routed to the endpoint's connections, by how many IDs were drawn for
    /// each, at index draws less one: the handshake's and those sent in NEW_CONNECTION_ID
    /// (`encoded_times_for_connection_id_creation`, one sample each).
    pub cid_draws: [u32; CID_ATTEMPTS],
}

impl EndpointCounters {
    /// Returns the client Initials of `version` counted apart, or `None` for a version not in
    /// [`INITIAL_VERSIONS`].
    pub fn initials_of(&self, version: Version) -> Option<u32> {
        let index = INITIAL_VERSIONS.iter().position(|&v| v == version)?;
        Some(self.initials[index])
    }

    /// Counts `datagram` if it is a client Initial as mvfst reads one: a long header with version
    /// 1's Initial type bits, whose version and connection IDs of 20 bytes or less are all there.
    /// The fixed bit and the rest of the packet are not read.
    fn count_initial(&mut self, datagram: &[u8]) {
        let Some(version) = client_initial_version(datagram) else {
            return;
        };
        let counter = match INITIAL_VERSIONS.iter().position(|&v| v == version) {
            Some(index) => &mut self.initials[index],
            None if version.0 & 0x0f0f_0f0f == 0x0a0a_0a0a => &mut self.initials_reserved,
            None => &mut self.initials_unknown,
        };
        bump(counter);
    }

    /// Counts a connection ID routed after `draws` draws.
    fn count_draws(&mut self, draws: u8) {
        let index = usize::from(draws).clamp(1, CID_ATTEMPTS) - 1;
        bump(&mut self.cid_draws[index]);
    }

    /// Counts what [`Endpoint::route`] decided for a datagram.
    fn count_route(&mut self, route: &Route) {
        let counter = match route {
            Route::Existing(_) | Route::Accept(_) | Route::Predecessor(_) => return,
            Route::OtherWorker(_) => &mut self.other_worker,
            Route::Stateless(reply) => return self.count_reply(reply.kind),
            Route::Drop(reason) => match reason {
                RxDropReason::Malformed => &mut self.malformed,
                RxDropReason::UnknownConnection => &mut self.unknown_connection,
                RxDropReason::ShortInitial => &mut self.short_initial,
                RxDropReason::UnsupportedVersion => &mut self.unsupported_version,
                RxDropReason::NotListening => &mut self.not_listening,
                RxDropReason::RateLimited => &mut self.replies_rate_limited,
                // SrcPortDrops counts the first; a gate counts the Initials it drops.
                RxDropReason::InvalidSrcPort | RxDropReason::GateDropped => return,
                // The route miss counts these as it classifies the connection ID.
                RxDropReason::UnknownCidVersion
                | RxDropReason::WrongHost
                | RxDropReason::CannotForward
                | RxDropReason::InvalidPacketCid
                | RxDropReason::NotFound => return,
            },
        };
        bump(counter);
    }

    /// Counts a route miss under what its connection ID was classified as.
    fn count_miss(&mut self, reason: RxDropReason) {
        let counter = match reason {
            RxDropReason::UnknownCidVersion => &mut self.unknown_cid_version,
            RxDropReason::WrongHost => &mut self.wrong_host,
            RxDropReason::CannotForward => &mut self.cannot_forward,
            RxDropReason::InvalidPacketCid => &mut self.invalid_packet_cid,
            RxDropReason::NotFound => &mut self.not_found,
            _ => return,
        };
        bump(counter);
    }

    /// Counts a stateless reply built.
    fn count_reply(&mut self, kind: StatelessKind) {
        let counter = match kind {
            StatelessKind::VersionNegotiation => &mut self.version_negotiations,
            StatelessKind::Reset => &mut self.stateless_resets,
            StatelessKind::Refusal => &mut self.refusals,
            StatelessKind::HealthCheck => &mut self.health_checks,
            StatelessKind::Retry => &mut self.conns_rate_limited,
        };
        bump(counter);
    }

    /// Counts `reply` if it was built, and returns it.
    fn built(&mut self, reply: Option<StatelessReply>) -> Option<StatelessReply> {
        if let Some(reply) = &reply {
            self.count_reply(reply.kind);
        }
        reply
    }

    /// Counts what processing the datagram of an accepted Initial did.
    fn count_accept(&mut self, summary: &RecvSummary) {
        self.accept_packets = self.accept_packets.saturating_add(summary.packets);
        self.accept_buffered = self.accept_buffered.saturating_add(summary.buffered);
        self.accept_scone_flow_indicators = self
            .accept_scone_flow_indicators
            .saturating_add(summary.scone_flow_indicators);
        for (count, &dropped) in self.accept_drops.iter_mut().zip(&summary.drops) {
            *count = count.saturating_add(u32::from(dropped));
        }
    }
}

/// Returns the version of `datagram` if it is a client Initial as mvfst reads one; see
/// [`EndpointCounters::count_initial`].
fn client_initial_version(datagram: &[u8]) -> Option<Version> {
    let (&first, rest) = datagram.split_first()?;
    if first & 0xb0 != 0x80 {
        return None;
    }
    let (&version, rest) = rest.split_first_chunk::<4>()?;
    skip_cid(skip_cid(rest)?)?;
    Some(Version(u32::from_be_bytes(version)))
}

/// Returns what follows the length-prefixed connection ID at the start of `data`, or `None` if it
/// is longer than 20 bytes or cut short.
fn skip_cid(data: &[u8]) -> Option<&[u8]> {
    let (&len, rest) = data.split_first()?;
    if usize::from(len) > ConnectionId::MAX_LEN {
        return None;
    }
    rest.get(usize::from(len)..)
}

/// The source port blocklist an endpoint has in force and the count of datagrams dropped under it.
/// Each server connection the endpoint accepts shares it and checks it when its peer's address
/// changes, so a list posted after the accept applies to that connection too.
#[derive(Debug, Default)]
pub(crate) struct SrcPortState {
    list: Mutex<Option<Arc<SrcPortBlocklist>>>,
    drops: AtomicU64,
}

impl SrcPortState {
    /// Returns whether the list in force blocks `port`, and counts the datagram from it as
    /// dropped if so.
    pub(crate) fn refuses(&self, port: u16) -> bool {
        let blocked = self
            .list
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|list| list.blocks(port));
        if blocked {
            self.count_drop();
        }
        blocked
    }

    fn set(&self, blocklist: Option<Arc<SrcPortBlocklist>>) {
        *self.list.lock().unwrap_or_else(PoisonError::into_inner) = blocklist;
    }

    fn count_drop(&self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
    }
}

/// Decides whether a server turns new connections away, as the `rejectNewConnections` callback of
/// an mvfst server does. See [`Endpoint::set_new_connection_gate`].
pub trait NewConnectionGate: Send {
    /// Returns whether to refuse a new connection from `client`.
    fn rejects(&self, client: SocketAddr) -> bool;

    /// Decides about a new connection from `client`. By default it rejects a client that
    /// [`rejects`](Self::rejects) refuses and admits the rest; a gate that drops some Initials
    /// without an answer overrides it.
    fn decide(&self, client: SocketAddr) -> GateDecision {
        if self.rejects(client) {
            GateDecision::Reject
        } else {
            GateDecision::Admit
        }
    }
}

/// What a [`NewConnectionGate`] decides about a new connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDecision {
    /// The connection attempt goes on.
    Admit,
    /// The server answers the client's Initial with Version Negotiation that lists only
    /// [`MVFST_INVALID`].
    Reject,
    /// The server drops the client's Initial without an answer, as an mvfst server does when its
    /// callback throws. The endpoint does not count the drop.
    Drop,
}

/// Says whether a connection ID routes elsewhere than this endpoint, such as on a predecessor
/// linked by socket takeover. See [`Endpoint::set_cid_chain`].
pub trait CidChain {
    /// Returns the member that routes `cid` to a connection the endpoint does not hold, if any.
    fn routes(&self, cid: &ConnectionId) -> Option<MemberId>;
}

/// A member of a [`CidChain`], by the number the chain gave it, which the chain gives no other
/// member while it lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemberId(u32);

impl MemberId {
    /// Returns the member numbered `n`.
    pub const fn new(n: u32) -> Self {
        Self(n)
    }

    /// Returns the member's number.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A handle, from [`Endpoint::src_port_drops`], to the count of datagrams an endpoint dropped for
/// their source port: those dropped as [`RxDropReason::InvalidSrcPort`], and those that would have
/// moved one of its server connections to a blocked port. [`get`](Self::get) reads the live count,
/// also while the endpoint is in use.
#[derive(Clone, Debug)]
pub struct SrcPortDrops(Arc<SrcPortState>);

impl SrcPortDrops {
    /// Returns the count.
    pub fn get(&self) -> u64 {
        self.0.drops.load(Ordering::Relaxed)
    }
}

/// An Initial that may start a connection, from [`Route::Accept`]. It holds what
/// [`Endpoint::accept`] needs, including a copy of the datagram.
pub struct Incoming {
    meta: RxMeta,
    version: Version,
    /// The Initial's Destination Connection ID, chosen by the client.
    dcid: ConnectionId,
    /// The Initial's Source Connection ID: the client's connection ID.
    scid: ConnectionId,
    datagram: Vec<u8>,
    /// Where the Initial's token sits in `datagram`.
    token: Range<usize>,
    /// Whether [`Endpoint::check_token`] found a valid NEW_TOKEN token, which validates the
    /// client's address.
    address_validated: bool,
    /// The Unix time of the token check, from which the connection dates the token it issues.
    unix_now: Option<Duration>,
    /// The Destination Connection ID of the client's first Initial, from a valid retry token.
    retry_original: Option<ConnectionId>,
}

impl Incoming {
    /// Returns the client's address.
    pub fn remote_address(&self) -> SocketAddr {
        self.meta.src
    }

    /// Returns the local address the Initial was sent to, when the socket reports it.
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.meta.dst_ip
    }

    /// Returns the version the client offered.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Returns the IPv4 TTL or IPv6 hop limit of the client's first datagram, when the socket
    /// reports it.
    pub fn ttl(&self) -> Option<u8> {
        self.meta.ttl
    }

    /// Returns the client's first datagram and what the socket reported with it.
    pub fn datagram(&self) -> (&RxMeta, &[u8]) {
        (&self.meta, &self.datagram)
    }

    /// Returns the Initial's token, empty if it has none.
    pub fn token(&self) -> &[u8] {
        &self.datagram[self.token.clone()]
    }
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("remote", &self.meta.src)
            .field("version", &self.version)
            .field("len", &self.datagram.len())
            .finish_non_exhaustive()
    }
}

/// What a stateless reply is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatelessKind {
    /// A Version Negotiation packet (RFC 9000).
    VersionNegotiation,
    /// A stateless reset (RFC 9000).
    Reset,
    /// An Initial carrying CONNECTION_CLOSE, refusing a connection.
    Refusal,
    /// "OK", the answer to the endpoint's health check token.
    HealthCheck,
    /// A Retry, answering an Initial that a limit on new connections stopped (RFC 9000).
    Retry,
}

/// What [`Endpoint::check_token`] found in an Initial's token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenCheck {
    /// The endpoint has no token secret, so it did not look.
    NoSecret,
    /// The Initial carries no token.
    NoToken,
    /// A valid NEW_TOKEN token, which validates the client's address.
    NewToken,
    /// A valid retry token.
    Retry,
    /// A token valid as neither kind.
    Invalid,
}

/// A datagram to send without a connection.
#[derive(Clone)]
pub struct StatelessReply {
    dst: SocketAddr,
    src_ip: Option<IpAddr>,
    kind: StatelessKind,
    datagram: Bytes,
}

impl StatelessReply {
    /// Returns the address to send it to.
    pub fn dst(&self) -> SocketAddr {
        self.dst
    }

    /// Returns the local address to send it from: the address the trigger was sent to.
    pub fn src_ip(&self) -> Option<IpAddr> {
        self.src_ip
    }

    /// Returns what kind of reply it is.
    pub fn kind(&self) -> StatelessKind {
        self.kind
    }

    /// Returns the UDP payload.
    pub fn datagram(&self) -> &[u8] {
        &self.datagram
    }
}

impl fmt::Debug for StatelessReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatelessReply")
            .field("dst", &self.dst)
            .field("kind", &self.kind)
            .field("len", &self.datagram.len())
            .finish_non_exhaustive()
    }
}

/// A new local connection ID that [`Endpoint::handle_event`] refused to route, because another
/// connection or another member of its chain already routes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CidTaken {
    /// The ID's sequence number, which its replacement keeps.
    pub seq: u64,
    /// The IDs drawn for the sequence number so far, the refused one included.
    pub draws: u8,
}

/// Why [`Endpoint::accept`] failed. The Initial is dropped.
#[derive(Debug)]
pub enum AcceptError {
    /// TLS refused to create the server session.
    Tls(TlsFailure),
    /// A connection ID of the Initial is already routed to another connection.
    CidInUse(ConnectionId),
    /// The endpoint did not find an unused connection ID of the configured length: with
    /// zero-length IDs it already has a connection, or the random source keeps repeating itself.
    NoConnectionId,
    /// The Initial's datagram did not hold a packet that opens with the Initial keys derived from
    /// its Destination Connection ID.
    Undecryptable,
}

impl fmt::Display for AcceptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(f, "TLS session creation failed: {error}"),
            Self::CidInUse(cid) => write!(f, "connection ID {cid} is already in use"),
            Self::NoConnectionId => f.write_str("no unused connection ID"),
            Self::Undecryptable => f.write_str("the Initial does not decrypt"),
        }
    }
}

impl std::error::Error for AcceptError {}

/// Why [`Endpoint::connect`] failed. The endpoint did not create a connection.
#[derive(Debug)]
pub enum ConnectError {
    /// TLS refused to create the client session.
    Tls(TlsFailure),
    /// The remote address is unspecified or has port 0.
    InvalidRemoteAddress(SocketAddr),
    /// The endpoint did not find an unused connection ID of the configured length: with
    /// zero-length IDs it already has a connection, or the random source keeps repeating itself.
    NoConnectionId,
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(f, "TLS session creation failed: {error}"),
            Self::InvalidRemoteAddress(remote) => write!(f, "invalid remote address {remote}"),
            Self::NoConnectionId => f.write_str("no unused connection ID"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// Connection ID routing and connection creation for one set of sockets. `P` is the
/// [`Prioritizer`] of the connections it creates.
pub struct Endpoint<P: Prioritizer = MvfstOrder> {
    config: Arc<EndpointConfig>,
    server: Option<Arc<ServerConfig>>,
    /// The connection IDs routed to each connection: its own and, for a server, the client's
    /// first Destination Connection ID, which the client's Initials carry until it receives the
    /// server's.
    routes: HashMap<ConnectionId, ConnKey, RouteHasher>,
    /// The IDs routed to each connection, removed together when it drains.
    by_key: HashMap<ConnKey, Vec<ConnectionId>>,
    /// The stateless reset tokens of the peer connection IDs each connection sends with, keyed
    /// by the address it sends to under each and the token, so that a reset reaches its
    /// connection.
    peer_tokens: HashMap<(SocketAddr, ResetToken), ConnKey>,
    /// The entries of `peer_tokens` for each connection: its current path's and its alternate
    /// path's.
    token_of: HashMap<ConnKey, [Option<(SocketAddr, ResetToken)>; 2]>,
    cids: CidGenerator,
    limiter: ReplyLimiter,
    /// The longest the backend holds a datagram until its release; zero without release
    /// support.
    release_horizon: Duration,
    /// The source port blocklist in force, which `route` checks once both lookups miss.
    src_ports: Option<Arc<SrcPortBlocklist>>,
    /// The same list and the drop count, shared with the server connections, which check the list
    /// when their peer moves.
    shared_src_ports: Arc<SrcPortState>,
    /// What decides whether to turn a new connection away, asked about each client Initial that
    /// would start a connection.
    gate: Option<Box<dyn NewConnectionGate>>,
    /// The connection attempts the gate let in that wait for a later accept, by client address
    /// and first Destination Connection ID ([`hold_admitted`](Self::hold_admitted)).
    held: HashSet<(SocketAddr, ConnectionId)>,
    /// What else routes connection IDs, asked about each new local ID and each miss it would
    /// otherwise reset, drop or accept.
    chain: Option<Box<dyn CidChain>>,
    /// Whether the endpoint has ever had a chain: from then on, a route miss reads a version 2
    /// ID's worker before its host.
    linked: bool,
    /// Whether the endpoint has stopped answering the health check token.
    health_checks_off: bool,
    /// How many host IDs the endpoint truncated to 24 bits.
    host_id_truncations: u64,
    /// The host ID before the last change, 24 bits, whose version 2 IDs a route miss reads as
    /// this host's.
    prev_host_id: u32,
    /// What the endpoint counted since the last `take_counters`.
    counters: EndpointCounters,
    /// The calls that counted a datagram's client Initial or route outcome, so that tests can
    /// check that the 1-RTT hit path does not make any.
    #[cfg(test)]
    counting_calls: u32,
    /// 0-RTT datagrams for connection IDs it does not know yet.
    early: EarlyDatagrams,
    /// What its connections recycle their buffers through, and what the 0-RTT datagrams it keeps
    /// in `early` take their buffers from.
    pools: EndpointPools,
    _plug: PhantomData<fn() -> P>,
}

/// What a connection ID that routes to no connection says, from [`Endpoint::classify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Miss {
    /// It names another worker on the address, by its index.
    OtherWorker(u16),
    /// It names no worker that holds it, for this reason.
    Unrouted(RxDropReason),
}

/// What an endpoint and its connections recycle their buffers through: spare buffers for the
/// packets the connections keep until their keys arrive and for the 0-RTT datagrams the endpoint
/// keeps for connection IDs it does not know yet, and free pages for the data the connections
/// receive. A clone is a handle on the same pools. Endpoints given clones with
/// [`Endpoint::set_pools`] share them, and the pools' caps then bound those endpoints together
/// rather than each: at most 1,024 spare buffers of up to 1,500 bytes, 64 spare packet queues and
/// 64 free pages of 16 KiB.
#[derive(Clone, Debug, Default)]
pub struct EndpointPools {
    datagrams: DatagramPool,
    pages: PagePool,
}

impl EndpointPools {
    /// Creates empty pools.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether `a` and `b` are handles on the same pools.
    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.datagrams.same(&b.datagrams) && a.pages.same(&b.pages)
    }
}

/// The most connection IDs whose 0-RTT datagrams a server endpoint keeps, as mvfst does.
const EARLY_IDS: usize = 20;
/// The most 0-RTT datagrams it keeps for each, as mvfst does.
const EARLY_PER_ID: usize = 20;

/// 0-RTT datagrams for connection IDs a server does not know yet, kept until an Initial creates
/// their connection. A new ID past [`EARLY_IDS`] evicts the ID whose first datagram came first,
/// whatever came for it since, as mvfst's cache does.
#[derive(Debug, Default)]
struct EarlyDatagrams {
    /// A slot for each ID, at most [`EARLY_IDS`]. A slot whose ID was replayed is free and keeps
    /// its storage for the next ID.
    slots: Vec<EarlySlot>,
    /// The IDs taken so far, which orders the slots by their first datagram.
    taken: u64,
}

/// What [`EarlyDatagrams::keep`] did with a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kept {
    /// It kept the datagram.
    Kept,
    /// It kept the datagram for a new ID, which evicted the ID whose first datagram came first.
    Evicted,
    /// It dropped the datagram, as its ID holds [`EARLY_PER_ID`] datagrams.
    Full,
}

/// The 0-RTT datagrams kept for one connection ID.
#[derive(Debug)]
struct EarlySlot {
    /// The ID, or `None` for a free slot.
    dcid: Option<ConnectionId>,
    /// The ID's place in the order of first datagrams.
    first: u64,
    /// Its datagrams, oldest first, each with its metadata and a buffer from the pool.
    datagrams: Vec<(RxMeta, Vec<u8>)>,
}

impl EarlyDatagrams {
    /// Keeps a copy of `datagram`, for `dcid`, in a buffer from `pool`, unless `dcid` holds
    /// [`EARLY_PER_ID`] datagrams. The buffers of an ID it evicts go back to `pool`.
    fn keep(
        &mut self,
        dcid: ConnectionId,
        meta: &RxMeta,
        datagram: &[u8],
        pool: &DatagramPool,
    ) -> Kept {
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.dcid == Some(dcid)) {
            if slot.datagrams.len() >= EARLY_PER_ID {
                return Kept::Full;
            }
            slot.datagrams.push((*meta, pool.copy(datagram)));
            return Kept::Kept;
        }
        let first = self.taken;
        self.taken += 1;
        let (slot, evicted) = self.free_slot(pool);
        slot.dcid = Some(dcid);
        slot.first = first;
        slot.datagrams.push((*meta, pool.copy(datagram)));
        if evicted { Kept::Evicted } else { Kept::Kept }
    }

    /// Returns a free slot, evicting the oldest ID when every slot holds one, and whether it did.
    fn free_slot(&mut self, pool: &DatagramPool) -> (&mut EarlySlot, bool) {
        if let Some(index) = self.slots.iter().position(|slot| slot.dcid.is_none()) {
            return (&mut self.slots[index], false);
        }
        if self.slots.len() < EARLY_IDS {
            self.slots.push(EarlySlot {
                dcid: None,
                first: 0,
                datagrams: Vec::with_capacity(EARLY_PER_ID),
            });
            let slot = self
                .slots
                .last_mut()
                .expect("should hold the slot just pushed");
            return (slot, false);
        }
        let oldest = self
            .slots
            .iter_mut()
            .min_by_key(|slot| slot.first)
            .expect("should hold EARLY_IDS slots");
        pool.recycle_all(oldest.datagrams.drain(..).map(|(_, data)| data));
        (oldest, true)
    }

    /// Returns whether it keeps datagrams for `dcid`.
    fn holds(&self, dcid: &ConnectionId) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.dcid.as_ref() == Some(dcid))
    }

    /// Takes the slot of `dcid`, which is then free, if it holds one.
    fn take(&mut self, dcid: &ConnectionId) -> Option<&mut EarlySlot> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.dcid.as_ref() == Some(dcid))?;
        slot.dcid = None;
        Some(slot)
    }
}

/// A token bucket for stateless replies: RFC 9000 lets a server limit the Version Negotiation
/// packets it sends, and stateless resets and refusals share the budget, which the endpoint's
/// config sets.
#[derive(Clone, Copy, Debug)]
struct ReplyLimiter {
    tokens: u32,
    last: Option<Instant>,
    /// The replies that may go out at once.
    burst: u32,
    /// How often one more may go out; the config refuses zero.
    refill: Duration,
}

impl ReplyLimiter {
    fn new(config: &EndpointConfig) -> Self {
        let (burst, refill) = config.reply_budget();
        Self {
            tokens: 0,
            last: None,
            burst,
            refill,
        }
    }

    /// Takes a token, refilled at one per refill period.
    fn allow(&mut self, now: Instant) -> bool {
        let refill = self.last.map_or(self.burst, |last| {
            let elapsed = now.saturating_duration_since(last).as_nanos();
            u32::try_from(elapsed / self.refill.as_nanos()).unwrap_or(u32::MAX)
        });
        if refill > 0 {
            self.tokens = self.tokens.saturating_add(refill).min(self.burst);
            self.last = Some(now);
        }
        let Some(left) = self.tokens.checked_sub(1) else {
            return false;
        };
        self.tokens = left;
        true
    }
}

/// The version that mvfst lists alone in Version Negotiation to refuse a connection; endpoints do
/// not support it.
pub const MVFST_INVALID: Version = Version(0xface_b00f);

/// The datagram a server answers its health check token with.
pub(crate) const HEALTH_CHECK_ANSWER: &[u8] = b"OK";

/// The hasher of the route map; tests count the IDs it hashes.
#[cfg(not(all(test, feature = "rustls")))]
type RouteHasher = std::collections::hash_map::RandomState;
#[cfg(all(test, feature = "rustls"))]
type RouteHasher = tests::CountingHasher;

/// How many random connection IDs to draw for one sequence number before giving up: for the
/// handshake's ID, and for each ID a connection issues, over its replacements. Zero-length IDs, a
/// broken random source or a crowded version 2 layout get there.
pub const CID_ATTEMPTS: usize = 16;

/// The shortest stateless reset (RFC 9000): five bytes that look like a short header, then the
/// token.
pub(crate) const MIN_RESET: usize = 21;
/// The longest stateless reset sent: one byte shorter than a trigger of up to 44 bytes. RFC 9000
/// recommends that for triggers of up to 43 bytes.
const MAX_RESET: usize = 43;

impl Endpoint {
    /// Creates an endpoint whose connections use the default prioritizer. With a server config it
    /// accepts connections; without one it only opens them.
    pub fn new(config: Arc<EndpointConfig>, server: Option<Arc<ServerConfig>>) -> Self {
        Self::with_prioritizer(config, server)
    }
}

impl<P: Prioritizer> Endpoint<P> {
    /// Creates an endpoint whose connections order their streams and split their staging budgets
    /// with the prioritizer `P`, as [`new`](Endpoint::new) does with the default.
    pub fn with_prioritizer(
        config: Arc<EndpointConfig>,
        server: Option<Arc<ServerConfig>>,
    ) -> Self {
        Self {
            cids: CidGenerator::new(&config),
            limiter: ReplyLimiter::new(&config),
            host_id_truncations: u64::from(config.cid_layout().has_wide_host_id()),
            prev_host_id: config.cid_layout().prev_host_id(),
            config,
            server,
            routes: HashMap::default(),
            by_key: HashMap::new(),
            peer_tokens: HashMap::new(),
            token_of: HashMap::new(),
            release_horizon: Duration::ZERO,
            src_ports: None,
            shared_src_ports: Arc::default(),
            gate: None,
            held: HashSet::new(),
            chain: None,
            linked: false,
            health_checks_off: false,
            counters: EndpointCounters::default(),
            #[cfg(test)]
            counting_calls: 0,
            early: EarlyDatagrams::default(),
            pools: EndpointPools::new(),
            _plug: PhantomData,
        }
    }

    /// Decides where a received datagram goes, by the destination connection ID of its first
    /// packet. A server routes a datagram led by a SCONE packet (draft-ietf-scone-protocol) by
    /// the version 1 long header type bits of its first byte, without reading its rate signal,
    /// and never negotiates a version for it. The only answer one gets is the new connection
    /// gate's: as for a client Initial that would start a connection, a SCONE packet with an
    /// Initial's type bits from a client the gate rejects is answered with Version Negotiation
    /// that lists only [`MVFST_INVALID`].
    pub fn route(&mut self, now: Instant, meta: &RxMeta, datagram: &[u8]) -> Route {
        let header = Header::parse(datagram, self.config.local_cid_len());
        // A short header has no version. A long header for a known connection may be a client
        // Initial to count, so only a 1-RTT packet for one routes here.
        if let Ok(Header::Protected(h)) = &header
            && h.version().is_none()
            && let Some(key) = self.routed(h.dcid())
        {
            return Route::Existing(key);
        }
        self.route_rest(now, meta, datagram, header, true)
    }

    /// Routes a datagram that another member of the endpoint's [`CidChain`] handed over, as one
    /// whose destination connection ID this endpoint routes: to that connection, or, once no
    /// connection here has the ID, nowhere, counted as an unknown connection. It never answers
    /// such a datagram, and never routes it along the chain again.
    pub fn route_chained(&mut self, datagram: &[u8]) -> Option<ConnKey> {
        let header = Header::parse(datagram, self.config.local_cid_len());
        let key = header.ok().and_then(|header| self.routed(header.dcid()));
        if key.is_none() {
            bump(&mut self.counters.unknown_connection);
        }
        key
    }

    /// Routes a datagram a second time, such as an Initial forwarded from another worker, without
    /// counting it as a client Initial again. An Initial kept for a later turn whose attempt
    /// [`hold_admitted`](Self::hold_admitted) holds goes through [`route_kept`](Self::route_kept)
    /// instead, which ends the hold.
    pub fn route_again(&mut self, now: Instant, meta: &RxMeta, datagram: &[u8]) -> Route {
        let header = Header::parse(datagram, self.config.local_cid_len());
        if let Ok(Header::Protected(h)) = &header
            && h.version().is_none()
            && let Some(key) = self.routed(h.dcid())
        {
            return Route::Existing(key);
        }
        self.route_rest(now, meta, datagram, header, false)
    }

    /// Holds the connection attempt of `incoming`, which the new connection gate let in, while
    /// the caller keeps its Initial for a later turn, until [`route_kept`](Self::route_kept)
    /// routes that Initial again. Meanwhile the gate is not asked about an Initial from the same
    /// client address to the same Destination Connection ID, such as the rest of its ClientHello,
    /// which mvfst routes to the transport that the first Initial made. Without a gate it holds
    /// nothing.
    pub fn hold_admitted(&mut self, incoming: &Incoming) {
        if self.gate.is_some() {
            self.held.insert((incoming.meta.src, incoming.dcid));
        }
    }

    /// Routes an Initial kept for a later turn again, as [`route_again`](Self::route_again)
    /// does, and ends the hold that [`hold_admitted`](Self::hold_admitted) put on its connection
    /// attempt: the gate is not asked about the attempt again until then. A caller that holds
    /// attempts routes each Initial it keeps this way, so that no hold outlasts the Initials kept.
    pub fn route_kept(&mut self, now: Instant, meta: &RxMeta, datagram: &[u8]) -> Route {
        let route = self.route_again(now, meta, datagram);
        if !self.held.is_empty()
            && let Ok(header) = Header::parse(datagram, self.config.local_cid_len())
            && let Ok(dcid) = ConnectionId::new(header.dcid())
        {
            self.held.remove(&(meta.src, dcid));
        }
        route
    }

    /// Keeps a 0-RTT datagram for a connection ID the server does not know yet, which
    /// [`route`](Self::route) dropped as [`RxDropReason::UnknownConnection`], until an Initial for
    /// that ID creates its connection: [`accept`](Self::accept) then feeds it the ID's datagrams.
    /// The driver offers a datagram only once it has decided that it is this worker's. A server
    /// endpoint takes 0-RTT long headers of the versions it serves, and, as mvfst does, a SCONE
    /// packet with version 1's 0-RTT type bits; a client endpoint takes nothing. As mvfst does,
    /// it keeps up to 20 datagrams for each of up to 20 IDs, in buffers from its pool, drops a
    /// datagram past its ID's 20, and makes room for a new ID by evicting the ID whose first
    /// datagram came first. Returns whether it took the datagram, kept or dropped past the limit.
    pub fn buffer_early(&mut self, meta: &RxMeta, datagram: &[u8]) -> bool {
        let Some(server) = &self.server else {
            return false;
        };
        let dcid = match Header::parse(datagram, self.config.local_cid_len()) {
            Ok(Header::Protected(h))
                if h.ty() == PacketType::ZeroRtt
                    && h.version().is_some_and(|v| server.versions().contains(&v)) =>
            {
                h.dcid()
            }
            Ok(Header::Scone(h)) if datagram[0] & 0x30 == 0x10 => h.dcid(),
            _ => return false,
        };
        let Ok(dcid) = ConnectionId::new(dcid) else {
            return false;
        };
        let kept = self.early.keep(dcid, meta, datagram, &self.pools.datagrams);
        // mvfst drops a datagram past its ID's limit without a count.
        if kept == Kept::Full {
            return true;
        }
        if kept == Kept::Evicted {
            bump(&mut self.counters.zero_rtt_buffered_pruned);
        }
        bump(&mut self.counters.zero_rtt_buffered);
        true
    }

    /// Returns whether the endpoint keeps 0-RTT datagrams for the connection ID that `incoming`'s
    /// Initial carries, which [`accept`](Self::accept) would replay into its connection. A driver
    /// that spreads new connections over workers keeps such an Initial with them. It compares at
    /// most 20 IDs.
    pub fn holds_early(&self, incoming: &Incoming) -> bool {
        self.early.holds(&incoming.dcid)
    }

    /// Routes what [`route`](Self::route) leaves: long headers, datagrams that do not parse, and
    /// short headers for an unknown connection ID. Kept cold and out of line, so that the 1-RTT
    /// hit path does not spill or reload anything for it. Counts the outcome, and a client Initial
    /// if `count_initials` holds.
    #[cold]
    #[inline(never)]
    fn route_rest(
        &mut self,
        now: Instant,
        meta: &RxMeta,
        datagram: &[u8],
        header: Result<Header<'_>, HeaderError>,
        count_initials: bool,
    ) -> Route {
        let route = self.route_miss(now, meta, datagram, header, count_initials);
        self.count_route(&route);
        route
    }

    /// Decides for [`route_rest`](Self::route_rest).
    #[inline]
    fn route_miss(
        &mut self,
        now: Instant,
        meta: &RxMeta,
        datagram: &[u8],
        header: Result<Header<'_>, HeaderError>,
        count_initials: bool,
    ) -> Route {
        if let Ok(header) = &header
            && header.version().is_some()
            && let Some(key) = self.routed(header.dcid())
        {
            // mvfst drops a datagram from a blocked port before it counts it. A known connection
            // still takes it, as it checks the list only when its peer moves.
            if count_initials && !self.blocks_src_port(meta.src.port()) {
                self.count_initial(datagram);
            }
            if let Header::Scone(h) = header
                && let Some(drop) = self.scone_hit(datagram, *h)
            {
                return Route::Drop(drop);
            }
            return Route::Existing(key);
        }
        // A stateless reset need not parse with our ID length; the connection confirms it.
        if let Some((_, tail)) = datagram.split_last_chunk::<{ ResetToken::LEN }>()
            && datagram.len() >= MIN_RESET
            && let Some(&key) = self.peer_tokens.get(&(meta.src, ResetToken(*tail)))
        {
            return Route::Existing(key);
        }
        // The check runs only on a miss. A known connection checks the list only when its peer
        // moves, and drops what would move it to a blocked port.
        if self.refuses_src_port(meta.src.port()) {
            return Route::Drop(RxDropReason::InvalidSrcPort);
        }
        if count_initials {
            self.count_initial(datagram);
        }
        let Ok(header) = header else {
            return match self.health_check(meta, datagram) {
                Route::Drop(RxDropReason::Malformed) => self.unparsed(datagram),
                route => route,
            };
        };
        match header {
            Header::Protected(h) if h.ty() == PacketType::Initial => {
                let Some(server) = &self.server else {
                    return Route::Drop(RxDropReason::NotListening);
                };
                let version = h.version().unwrap_or(Version::NEGOTIATION);
                if !server.versions().contains(&version) {
                    return self.negotiate(now, meta, datagram.len(), h.dcid(), h.scid());
                }
                // A server drops an Initial in a datagram under 1,200 bytes, as RFC 9000 requires.
                if datagram.len() < usize::from(MIN_DATAGRAM) {
                    return Route::Drop(RxDropReason::ShortInitial);
                }
                // RFC 9000 requires 8 bytes or more in a client's first Destination Connection ID.
                let (Ok(dcid), Ok(scid)) =
                    (ConnectionId::new(h.dcid()), ConnectionId::new(h.scid()))
                else {
                    return Route::Drop(RxDropReason::Malformed);
                };
                if dcid.len() < 8 {
                    return Route::Drop(RxDropReason::Malformed);
                }
                if let Some(worker) = self.client_chosen_worker(&dcid) {
                    return Route::OtherWorker(worker);
                }
                if let Some(member) = self.chain_owner(h.dcid()) {
                    return Route::Predecessor(member);
                }
                if let Some(answer) = self.ask_gate(meta, h.dcid(), h.scid()) {
                    return answer;
                }
                // Only the token's place is recorded here: the driver checks it once, at its accept
                // point, where it has the Unix time.
                let token = h.token();
                let start = token.as_ptr().addr() - datagram.as_ptr().addr();
                Route::Accept(Incoming {
                    meta: *meta,
                    version,
                    dcid,
                    scid,
                    datagram: datagram.to_vec(),
                    token: start..start + token.len(),
                    address_validated: false,
                    unix_now: None,
                    retry_original: None,
                })
            }
            Header::UnsupportedVersion(h) => {
                self.negotiate(now, meta, datagram.len(), h.dcid(), h.scid())
            }
            Header::Scone(h) if self.server.is_some() => self.scone_miss(meta, datagram, h),
            Header::Scone(_) => Route::Drop(RxDropReason::UnsupportedVersion),
            Header::Protected(h) if h.ty() == PacketType::OneRtt => {
                self.short_miss(now, meta, datagram, h.dcid())
            }
            Header::Protected(h) if h.ty() == PacketType::ZeroRtt => {
                self.client_chosen_miss(h.dcid())
            }
            // As mvfst does, a server drops it before it reads the connection ID.
            Header::VersionNegotiation(_) if self.server.is_some() => {
                Route::Drop(RxDropReason::UnsupportedVersion)
            }
            // The arms above take Initial, 0-RTT and 1-RTT, so this is a Handshake packet, a Retry
            // or Version Negotiation.
            Header::Protected(_) | Header::Retry(_) | Header::VersionNegotiation(_) => {
                self.long_miss(header.dcid())
            }
        }
    }

    /// Routes a short header whose connection ID `dcid` routes to no connection, by what
    /// [`classify`](Self::classify) reads in the ID.
    fn short_miss(&mut self, now: Instant, meta: &RxMeta, datagram: &[u8], dcid: &[u8]) -> Route {
        let reason = match self.classify(dcid) {
            Miss::OtherWorker(worker) => return Route::OtherWorker(worker),
            Miss::Unrouted(reason) => reason,
        };
        if reason != RxDropReason::UnknownCidVersion
            && let Some(member) = self.chain_owner(dcid)
        {
            return Route::Predecessor(member);
        }
        self.counters.count_miss(reason);
        if reason == RxDropReason::UnknownCidVersion {
            Route::Drop(reason)
        } else {
            self.reset(now, meta, datagram, dcid, reason)
        }
    }

    /// Returns why a server drops a datagram led by a SCONE packet (draft-ietf-scone-protocol) for
    /// one of its connections, as mvfst's server does: a Source Connection ID over 20 bytes fails
    /// the long header parse, and version 1's Initial type bits make it a client Initial, which
    /// is dropped in a datagram under 1,200 bytes. A client endpoint leaves both to the connection.
    fn scone_hit(&self, datagram: &[u8], h: SconeHeader<'_>) -> Option<RxDropReason> {
        self.server.as_ref()?;
        if h.scid().len() > ConnectionId::MAX_LEN {
            return Some(RxDropReason::Malformed);
        }
        (datagram[0] & 0x30 == 0 && datagram.len() < usize::from(MIN_DATAGRAM))
            .then_some(RxDropReason::ShortInitial)
    }

    /// Routes, on a server, a SCONE packet (draft-ietf-scone-protocol) that leads `datagram` and
    /// whose connection ID routes to no connection. No version is negotiated for it. Only the new
    /// connection gate answers one, if it has an Initial's type bits and comes from a client the
    /// gate rejects, as for a client Initial that would start a connection. As mvfst's server
    /// does, it fails the long header parse with a connection ID over 20 bytes, and otherwise
    /// routes as a version 1 packet with its type bits would, except that one with an Initial's
    /// bits starts no connection, whatever follows it.
    fn scone_miss(&mut self, meta: &RxMeta, datagram: &[u8], h: SconeHeader<'_>) -> Route {
        if h.dcid().len() > ConnectionId::MAX_LEN || h.scid().len() > ConnectionId::MAX_LEN {
            return Route::Drop(RxDropReason::Malformed);
        }
        // Version 1's type bits: Initial, 0-RTT, then Handshake and Retry.
        match datagram[0] & 0x30 {
            0x00 => {
                if datagram.len() < usize::from(MIN_DATAGRAM) {
                    return Route::Drop(RxDropReason::ShortInitial);
                }
                let route = self.client_chosen_miss(h.dcid());
                // The gate is asked only where a version 1 Initial would start a connection: with
                // a Destination Connection ID of 8 bytes or more that routes nowhere else.
                if matches!(route, Route::Drop(_)) && h.dcid().len() >= 8 {
                    return self.ask_gate(meta, h.dcid(), h.scid()).unwrap_or(route);
                }
                route
            }
            0x10 => self.client_chosen_miss(h.dcid()),
            _ => self.long_miss(h.dcid()),
        }
    }

    /// Routes a long header whose connection ID `dcid`, one a client chose, routes to no
    /// connection: to the other worker or the member of the chain that it names, or nowhere.
    fn client_chosen_miss(&self, dcid: &[u8]) -> Route {
        if let Some(worker) = self.client_chosen_worker(dcid) {
            return Route::OtherWorker(worker);
        }
        match self.chain_owner(dcid) {
            Some(member) => Route::Predecessor(member),
            None => Route::Drop(RxDropReason::UnknownConnection),
        }
    }

    /// Routes a Handshake or Retry packet, or a Version Negotiation packet that reaches an endpoint
    /// that does not serve, whose connection ID `dcid` routes to no connection. Under
    /// [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2), by what [`classify`](Self::classify)
    /// reads in the ID; but it never gets a reset, as its sender may not hold a reset token yet.
    fn long_miss(&mut self, dcid: &[u8]) -> Route {
        let miss = if self.cids.v2().is_none() {
            Miss::Unrouted(RxDropReason::NotFound)
        } else if dcid.len() < 4 {
            // No mvfst server ID is shorter than 4 bytes.
            Miss::Unrouted(RxDropReason::InvalidPacketCid)
        } else {
            self.classify(dcid)
        };
        let reason = match miss {
            Miss::OtherWorker(worker) => return Route::OtherWorker(worker),
            Miss::Unrouted(reason) => reason,
        };
        if !matches!(
            reason,
            RxDropReason::UnknownCidVersion | RxDropReason::InvalidPacketCid
        ) && let Some(member) = self.chain_owner(dcid)
        {
            return Route::Predecessor(member);
        }
        if reason == RxDropReason::NotFound {
            return Route::Drop(RxDropReason::UnknownConnection);
        }
        self.counters.count_miss(reason);
        Route::Drop(reason)
    }

    /// Returns the other worker that `dcid`, a connection ID a client chose, names under
    /// [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2): as mvfst reads it, a version 2 ID of this
    /// host, current or previous, and another worker.
    fn client_chosen_worker(&self, dcid: &[u8]) -> Option<u16> {
        let own = self.cids.v2()?;
        let Some(MvfstCid::V2(fields)) = parse_v2(dcid) else {
            return None;
        };
        let (index, count) = self.config.worker();
        let worker = u16::from(fields.worker) % count;
        (self.is_this_host(own, fields.host_id) && worker != index).then_some(worker)
    }

    /// Returns whether `host_id`, read in a version 2 ID, is the current host ID, as in `own`, or
    /// the previous one.
    fn is_this_host(&self, own: MvfstV2Fields, host_id: u32) -> bool {
        host_id == own.host_id || host_id == self.prev_host_id
    }

    /// Reads a connection ID that routes to no connection as mvfst reads it on a server: under
    /// the byte-0 layout, the worker in its first byte, and under [`CidLayout::MvfstV2`](
    /// crate::CidLayout::MvfstV2) its fields, parsed once.
    fn classify(&self, dcid: &[u8]) -> Miss {
        let (index, count) = self.config.worker();
        let Some(own) = self.cids.v2() else {
            return match self.cids.worker_of(dcid) {
                Some(worker) if worker != index => Miss::OtherWorker(worker),
                _ => Miss::Unrouted(RxDropReason::NotFound),
            };
        };
        match parse_v2(dcid) {
            // mvfst parses a version 2 ID from 6 bytes and a version 3 ID from 7.
            None | Some(MvfstCid::V0) => Miss::Unrouted(RxDropReason::UnknownCidVersion),
            Some(MvfstCid::V3) if dcid.len() < 7 => Miss::Unrouted(RxDropReason::UnknownCidVersion),
            Some(MvfstCid::V1 | MvfstCid::V3) => Miss::Unrouted(RxDropReason::WrongHost),
            // Once linked, the worker comes first, as mvfst hops every ID it issued to the worker
            // that it names before any host check: that worker's chain may hold the ID.
            Some(MvfstCid::V2(fields))
                if !self.is_this_host(own, fields.host_id)
                    && !(self.linked && u16::from(fields.worker) % count != index) =>
            {
                Miss::Unrouted(RxDropReason::WrongHost)
            }
            Some(MvfstCid::V2(fields)) if u16::from(fields.worker) % count != index => {
                Miss::OtherWorker(u16::from(fields.worker) % count)
            }
            Some(MvfstCid::V2(fields)) if fields.process != own.process => {
                Miss::Unrouted(RxDropReason::CannotForward)
            }
            Some(MvfstCid::V2(_)) => Miss::Unrouted(RxDropReason::NotFound),
        }
    }

    /// Counts `datagram` if it is a client Initial and this endpoint serves.
    fn count_initial(&mut self, datagram: &[u8]) {
        #[cfg(test)]
        {
            self.counting_calls += 1;
        }
        if self.server.is_some() {
            self.counters.count_initial(datagram);
        }
    }

    /// Counts what [`route`](Self::route) decided for a datagram.
    fn count_route(&mut self, route: &Route) {
        #[cfg(test)]
        {
            self.counting_calls += 1;
        }
        self.counters.count_route(route);
    }

    /// Returns the connection that `dcid` routes to, if any.
    #[inline]
    fn routed(&self, dcid: &[u8]) -> Option<ConnKey> {
        let dcid = ConnectionId::new(dcid).ok()?;
        self.routes.get(&dcid).copied()
    }

    /// Answers the health check token, a datagram that is not a QUIC packet, with "OK" until
    /// [`stop_health_checks`](Self::stop_health_checks), and drops anything else that does not
    /// parse. The answer is no longer than the token, so it does not need a rate limit.
    fn health_check(&self, meta: &RxMeta, datagram: &[u8]) -> Route {
        if self.server.is_none()
            || self.health_checks_off
            || self.config.health_check_token() != Some(datagram)
        {
            return Route::Drop(RxDropReason::Malformed);
        }
        Route::Stateless(StatelessReply {
            dst: meta.src,
            src_ip: meta.dst_ip,
            kind: StatelessKind::HealthCheck,
            datagram: Bytes::from_static(HEALTH_CHECK_ANSWER),
        })
    }

    /// Names the drop of a datagram that does not parse and is not the health check token. mvfst
    /// routes a short header by its connection ID once it holds the whole ID, so one too short to
    /// open, or with the fixed bit clear, is for an unknown connection or another worker's when no
    /// connection has that ID; it gets no reset. Anything else is malformed.
    fn unparsed(&self, datagram: &[u8]) -> Route {
        let cid_len = self.config.local_cid_len();
        let Some(dcid) = datagram
            .get(1..=cid_len)
            .filter(|_| datagram[0] & 0x80 == 0)
        else {
            return Route::Drop(RxDropReason::Malformed);
        };
        if let Some(worker) = self
            .cids
            .worker_of(dcid)
            .filter(|&worker| worker != self.config.worker().0)
        {
            Route::OtherWorker(worker)
        } else if self.routed(dcid).is_some() {
            Route::Drop(RxDropReason::Malformed)
        } else {
            Route::Drop(RxDropReason::UnknownConnection)
        }
    }

    /// Asks the new connection gate about a client Initial that would start a connection, and
    /// answers one from a client it rejects with Version Negotiation that lists only
    /// [`MVFST_INVALID`]. As mvfst servers do, it answers every one, without the stateless reply
    /// rate limit: the answer is smaller than the Initial, so it cannot amplify, and a client left
    /// unanswered would keep trying. Returns `None` to let the Initial through, which it does
    /// unasked for an Initial of an attempt the gate already let in
    /// ([`hold_admitted`](Self::hold_admitted)).
    fn ask_gate(&mut self, meta: &RxMeta, dcid: &[u8], scid: &[u8]) -> Option<Route> {
        let gate = self.gate.as_ref()?;
        if self.is_held(meta.src, dcid) {
            return None;
        }
        match gate.decide(meta.src) {
            GateDecision::Admit => None,
            GateDecision::Drop => Some(Route::Drop(RxDropReason::GateDropped)),
            GateDecision::Reject => {
                bump(&mut self.counters.gate_refusals);
                Some(
                    match version_negotiation(meta, dcid, scid, &[MVFST_INVALID]) {
                        Some(reply) => Route::Stateless(reply),
                        None => Route::Drop(RxDropReason::Malformed),
                    },
                )
            }
        }
    }

    /// Returns whether [`hold_admitted`](Self::hold_admitted) holds the attempt of `client` to
    /// `dcid`.
    fn is_held(&self, client: SocketAddr, dcid: &[u8]) -> bool {
        !self.held.is_empty()
            && ConnectionId::new(dcid).is_ok_and(|dcid| self.held.contains(&(client, dcid)))
    }

    /// Answers a long-header packet of a version this server does not accept with Version
    /// Negotiation (RFC 9000). Only a datagram large enough for an Initial is answered, so the
    /// reply never amplifies.
    fn negotiate(
        &mut self,
        now: Instant,
        meta: &RxMeta,
        len: usize,
        dcid: &[u8],
        scid: &[u8],
    ) -> Route {
        let Some(server) = &self.server else {
            return Route::Drop(RxDropReason::UnsupportedVersion);
        };
        if len < usize::from(MIN_DATAGRAM) {
            return Route::Drop(RxDropReason::UnsupportedVersion);
        }
        if !self.limiter.allow(now) {
            return Route::Drop(RxDropReason::RateLimited);
        }
        let versions = server.versions();
        match version_negotiation(meta, dcid, scid, versions) {
            Some(reply) => Route::Stateless(reply),
            None => Route::Drop(RxDropReason::Malformed),
        }
    }

    /// Answers a short-header packet for an unknown connection ID with a stateless reset: a short
    /// header of unpredictable bits ending in the ID's token, shorter than the trigger so that two
    /// endpoints that lost state cannot reset each other forever. Without one, drops it for
    /// `reason`, the miss's, which is counted already.
    fn reset(
        &mut self,
        now: Instant,
        meta: &RxMeta,
        datagram: &[u8],
        dcid: &[u8],
        reason: RxDropReason,
    ) -> Route {
        let len = datagram.len().saturating_sub(1).min(MAX_RESET);
        let Ok(dcid) = ConnectionId::new(dcid) else {
            return Route::Drop(RxDropReason::Malformed);
        };
        // With zero-length IDs every connection would share one token.
        if dcid.is_empty() || len < MIN_RESET {
            return Route::Drop(reason);
        }
        if !self.limiter.allow(now) {
            return Route::Drop(RxDropReason::RateLimited);
        }
        let mut out = vec![0; len];
        let (fill, token) = out.split_at_mut(len - ResetToken::LEN);
        self.cids.reset_fill(datagram, fill);
        fill[0] = (fill[0] & 0x3f) | 0x40;
        token.copy_from_slice(&self.cids.reset_token(&dcid).0);
        Route::Stateless(StatelessReply {
            dst: meta.src,
            src_ip: meta.dst_ip,
            kind: StatelessKind::Reset,
            datagram: Bytes::from(out),
        })
    }

    /// Sets the longest the endpoint's backend holds a datagram until its release. Connections
    /// accepted afterwards build up to the smaller of it and [`EndpointConfig::build_horizon`]
    /// ahead; zero, the default, is for a backend without release support. Set it once, before
    /// any connection.
    pub fn set_release_horizon(&mut self, horizon: Duration) {
        self.release_horizon = horizon;
    }

    /// Replaces the source ports the endpoint refuses; with `None`, the default, it does not refuse
    /// any. A datagram from a blocked port for an unknown connection is dropped, so it does not
    /// start a connection or get a reply. A server connection, whenever accepted, checks the list
    /// in force when its peer's address changes and drops datagrams that would move it to a blocked
    /// port; those from its current address are not checked.
    pub fn set_src_port_blocklist(&mut self, blocklist: Option<Arc<SrcPortBlocklist>>) {
        self.shared_src_ports.set(blocklist.clone());
        self.src_ports = blocklist;
    }

    /// Replaces what decides whether the server turns a new connection away; `None`, the default,
    /// turns none away. As with mvfst servers, it is asked only about a client Initial that would
    /// start a connection: one of a version the server takes, in a datagram of 1,200 bytes or
    /// more, with a Destination Connection ID of 8 to 20 bytes, that routes to no connection,
    /// other worker or chain member, and not of an attempt it let in that waits for a later
    /// accept ([`hold_admitted`](Self::hold_admitted)). So the rest of a ClientHello reaches its
    /// connection, and a version the server does not take gets the usual Version Negotiation.
    /// It is asked in the same way about a SCONE packet with an Initial's type bits, as
    /// [`route`](Self::route) describes. An Initial the gate rejects is answered with Version
    /// Negotiation that lists only [`MVFST_INVALID`].
    pub fn set_new_connection_gate(&mut self, gate: Option<Box<dyn NewConnectionGate>>) {
        self.gate = gate;
    }

    /// Stops answering the health check token, which is then dropped as any other datagram that
    /// does not parse is, so that a server that is going away goes quiet to its load balancers.
    pub fn stop_health_checks(&mut self) {
        self.health_checks_off = true;
    }

    /// Replaces what says whether a connection ID routes elsewhere; `None`, the default, says none
    /// does. The endpoint routes no new local ID it claims, neither a handshake's nor one a
    /// connection issues, and routes a miss whose ID it claims to the member that holds it, as the
    /// module documentation describes.
    pub fn set_cid_chain(&mut self, chain: Option<Box<dyn CidChain>>) {
        self.linked |= chain.is_some();
        self.chain = chain;
    }

    /// Makes the connections the endpoint creates afterwards, and the 0-RTT datagrams it keeps,
    /// take and recycle their buffers through `pools`, which other endpoints may share, instead
    /// of the pools the endpoint made for itself. The pools lock to take and give back a buffer,
    /// so endpoints that share them should run on one thread to keep the locks uncontended. Set
    /// them once, before any connection.
    pub fn set_pools(&mut self, pools: EndpointPools) {
        self.pools = pools;
    }

    /// Returns the pools the endpoint's connections and the 0-RTT datagrams it keeps recycle their
    /// buffers through.
    pub fn pools(&self) -> &EndpointPools {
        &self.pools
    }

    /// Returns a handle whose [`SrcPortDrops::get`] reads the count of datagrams dropped for their
    /// source port.
    pub fn src_port_drops(&self) -> SrcPortDrops {
        SrcPortDrops(Arc::clone(&self.shared_src_ports))
    }

    /// Returns what the endpoint counted since the last call, and starts counting from zero
    /// again.
    pub fn take_counters(&mut self) -> EndpointCounters {
        std::mem::take(&mut self.counters)
    }

    /// Returns how many host IDs the endpoint truncated to the 24 bits that a version 2 connection
    /// ID carries: the `host_id` of its [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2) and
    /// each one [`set_host_id`](Self::set_host_id) changed to, when wider.
    pub fn host_id_truncations(&self) -> u64 {
        self.host_id_truncations
    }

    /// Changes the host ID that the connection IDs the endpoint issues carry, under
    /// [`CidLayout::MvfstV2`](crate::CidLayout::MvfstV2), as mvfst does. The host ID it replaces
    /// becomes the previous one, whose IDs a route miss reads as this host's, and the one before
    /// that is no longer this host's. IDs carry the low 24 bits of `host_id`; a wider one is
    /// counted in [`host_id_truncations`](Self::host_id_truncations).
    ///
    /// New connections draw IDs of the new host. A live connection draws them only after its own
    /// [`Connection::set_host_id`](crate::Connection::set_host_id), and the IDs it issued keep
    /// routing to it. Returns whether the IDs the endpoint issues changed: under the byte-0
    /// layout, or when the low 24 bits equal the current host ID, nothing changes.
    pub fn set_host_id(&mut self, host_id: u32) -> bool {
        let Some(prev) = self.cids.set_host_id(host_id) else {
            return false;
        };
        self.prev_host_id = prev;
        self.host_id_truncations += u64::from(host_id > MAX_HOST_ID);
        true
    }

    /// Checks a connection attempt that [`route`](Self::route) returned before the latest
    /// [`set_src_port_blocklist`](Self::set_src_port_blocklist) against the list in force:
    /// returns it unless its source port is blocked, in which case it is dropped and counted as
    /// [`RxDropReason::InvalidSrcPort`].
    pub fn recheck_src_port(&self, incoming: Incoming) -> Option<Incoming> {
        (!self.refuses_src_port(incoming.meta.src.port())).then_some(incoming)
    }

    /// Returns the member of the endpoint's [`CidChain`], if it has one, that now routes the
    /// connection ID the client chose for a connection attempt that [`route`](Self::route)
    /// returned earlier: that member took the client's Initial sent again since.
    pub fn recheck_chain(&self, incoming: &Incoming) -> Option<MemberId> {
        self.chain.as_ref()?.routes(&incoming.dcid)
    }

    /// Returns whether the list in force blocks `port`, and counts the datagram from it as
    /// dropped if so.
    fn refuses_src_port(&self, port: u16) -> bool {
        let blocked = self.blocks_src_port(port);
        if blocked {
            self.shared_src_ports.count_drop();
        }
        blocked
    }

    /// Returns whether the list in force blocks `port`.
    fn blocks_src_port(&self, port: u16) -> bool {
        self.src_ports
            .as_ref()
            .is_some_and(|ports| ports.blocks(port))
    }

    /// Opens the token of `incoming`, if the endpoint has a token secret, as a retry token bound to
    /// the Initial's Destination Connection ID and the client's IP and as a NEW_TOKEN token bound
    /// to the IP, at the Unix time `unix_now` returns, as mvfst's server does before it decides on
    /// a new connection. Counts a valid NEW_TOKEN token as received, and a token valid as neither
    /// kind as a decrypt failure. A valid NEW_TOKEN token validates the address of the connection
    /// that [`accept`](Self::accept) creates for `incoming`. Call it at most once per Initial.
    pub fn check_token(
        &mut self,
        incoming: &mut Incoming,
        unix_now: impl FnOnce() -> Duration,
    ) -> TokenCheck {
        let Some(tokens) = self.config.token_cipher() else {
            return TokenCheck::NoSecret;
        };
        if incoming.token.is_empty() {
            return TokenCheck::NoToken;
        }
        let unix_now = unix_now();
        incoming.unix_now = Some(unix_now);
        let (token, client) = (incoming.token(), incoming.meta.src.ip());
        // mvfst opens it as a retry token first, and as a NEW_TOKEN token whatever that gave.
        let retry = tokens.open_retry_token(token, &incoming.dcid, client, unix_now);
        let retry_valid = retry.is_some();
        let new_token = tokens.opens_new_token(token, client, unix_now);
        incoming.retry_original = retry;
        if new_token {
            bump(&mut self.counters.new_tokens_received);
            incoming.address_validated = true;
            return TokenCheck::NewToken;
        }
        if retry_valid {
            return TokenCheck::Retry;
        }
        bump(&mut self.counters.token_decrypt_failures);
        TokenCheck::Invalid
    }

    /// Answers `incoming` with a Retry, as mvfst's server does when a limit on new connections
    /// stops an Initial without a valid retry token: from a fresh connection ID of this worker,
    /// with a retry token bound to that ID and the client's IP at the Unix time `unix_now`, which
    /// carries the Initial's Destination Connection ID, and tagged with the key of the Initial's
    /// version. Counted as rate limited, and not subject to the stateless reply rate limit, as
    /// mvfst sends every Retry. Returns `None` when it cannot build one: without a token secret,
    /// or when no fresh connection ID is found, which counts as an ID not found, and then the
    /// caller goes on with the Initial as if no limit had fired.
    pub fn retry<R: Random>(
        &mut self,
        rng: &mut R,
        unix_now: Duration,
        incoming: &Incoming,
    ) -> Option<StatelessReply> {
        let tokens = self.config.token_cipher()?;
        let Some((scid, _)) = self.fresh_cid(rng, Some(incoming.dcid)) else {
            bump(&mut self.counters.cid_exhausted);
            return None;
        };
        let mut salt = [0; TOKEN_SALT_LEN];
        rng.fill(&mut salt);
        let mut token = Vec::new();
        tokens.seal_retry_token(
            &salt,
            &incoming.dcid,
            &scid,
            incoming.meta.src.ip(),
            unix_now,
            &mut token,
        );
        let mut out = vec![0; 7 + incoming.scid.len() + scid.len() + token.len() + RETRY_TAG_LEN];
        // mvfst writes the four unused bits as 0.
        let len =
            encode_retry(&mut out, 0, incoming.version, &incoming.scid, &scid, &token).ok()?;
        let tag = mvfstr_crypto::retry_integrity_tag(incoming.version, &incoming.dcid, &out[..len]);
        out[len..len + RETRY_TAG_LEN].copy_from_slice(&tag);
        out.truncate(len + RETRY_TAG_LEN);
        self.counters.count_reply(StatelessKind::Retry);
        Some(StatelessReply {
            dst: incoming.meta.src,
            src_ip: incoming.meta.dst_ip,
            kind: StatelessKind::Retry,
            datagram: Bytes::from(out),
        })
    }

    /// Returns whether to drop `incoming`, whose token [`check_token`](Self::check_token) found
    /// valid as neither kind, as mvfst drops one as `INVALID_RETRY_TOKEN`: on a version whose
    /// transport parameters carry the connection IDs clients check, sent to a version 2 connection
    /// ID of this host, which only a Retry of this host could have given the client. Counts the
    /// drop.
    pub fn drops_invalid_retry(&mut self, incoming: &Incoming) -> bool {
        // mvfst's hasConnIdTransportParams.
        let carries_ids = matches!(
            incoming.version,
            Version::V1 | Version::QUIC_V1_ALIAS | Version::QUIC_V1_ALIAS2
        );
        let ours = carries_ids
            && matches!(
                (parse_v2(&incoming.dcid), self.cids.v2()),
                (Some(MvfstCid::V2(fields)), Some(own)) if fields.host_id == own.host_id
            );
        if ours {
            bump(&mut self.counters.invalid_retry_tokens);
        }
        ours
    }

    /// Creates and routes the server connection for an Initial, to be stored by the driver under
    /// `key`, and feeds it the 0-RTT datagrams kept for the Initial's Destination Connection ID
    /// ([`buffer_early`](Self::buffer_early)). Fails with [`AcceptError::Undecryptable`] unless a
    /// packet of its datagram decrypts, which leaves the kept datagrams where they are.
    pub fn accept<R: Random>(
        &mut self,
        cx: &mut Inputs<'_, R>,
        key: ConnKey,
        incoming: Incoming,
        config: &Arc<ServerConfig>,
        options: ConnOptions,
    ) -> Result<Connection<P>, AcceptError> {
        if self.routes.contains_key(&incoming.dcid) {
            return Err(AcceptError::CidInUse(incoming.dcid));
        }
        let Some((local_cid, draws)) = self.fresh_cid(cx.rng, Some(incoming.dcid)) else {
            bump(&mut self.counters.cid_exhausted);
            return Err(AcceptError::NoConnectionId);
        };
        let mut rng_seed = [0; 32];
        cx.rng.fill(&mut rng_seed);
        #[cfg(feature = "rustls")]
        let (without_alpn, alpn) = config.tls_without_alpn(incoming.version);
        #[cfg(not(feature = "rustls"))]
        let alpn = config.alpn();
        let transport = options
            .transport
            .unwrap_or_else(|| config.transport().clone());
        let tls = config.tls_for(&transport);
        let setup = ConnSetup {
            now: cx.now,
            version: incoming.version,
            transport,
            alpn,
            remote: incoming.meta.src,
            local_ip: incoming.meta.dst_ip,
            local_cid,
            remote_cid: incoming.scid,
            original_dcid: incoming.dcid,
            cids: self.cids.clone(),
            rng_seed,
            horizon: self.config.build_horizon().min(self.release_horizon),
            src_ports: Some(Arc::clone(&self.shared_src_ports)),
            pool: self.pools.datagrams.clone(),
            pages: self.pools.pages.clone(),
            address_validated: incoming.address_validated,
            retry_original: incoming.retry_original,
            tokens: self.config.token_cipher().map(|cipher| {
                let unix_now = incoming
                    .unix_now
                    .unwrap_or_else(|| Duration::from_secs(cx.unix_now.as_secs()));
                (Arc::clone(cipher), unix_now)
            }),
        };
        #[cfg(feature = "rustls")]
        let conn = Connection::server(setup, tls, without_alpn.cloned());
        #[cfg(not(feature = "rustls"))]
        let conn = Connection::server(setup, tls);
        let mut conn = conn.map_err(|e| AcceptError::Tls(tls_failure(e)))?;
        let meta = incoming.meta;
        let mut datagram = incoming.datagram;
        // No mask can be set before the connection exists, so the first datagram writes no record.
        let summary = conn.recv_batch(
            cx.now,
            &mut [RxDatagram {
                meta: &meta,
                data: &mut datagram,
            }],
            None,
        );
        self.counters.count_accept(&summary);
        // Anyone can forge the datagram, so the endpoint keeps state only once a packet opens.
        if summary.packets == 0 {
            return Err(AcceptError::Undecryptable);
        }
        // Before the routes, so that a panic while a kept datagram is read, which the driver
        // contains to this attempt, leaves no route to a connection the endpoint never returned.
        self.replay_early(cx.now, &incoming.dcid, &mut conn);
        let chosen_routed = self.insert_route(incoming.dcid, key);
        let own_routed = self.insert_route(local_cid, key);
        debug_assert!(
            chosen_routed && own_routed,
            "both IDs were checked unrouted"
        );
        self.counters.count_draws(draws);
        Ok(conn)
    }

    /// Feeds `conn`, just created for the client's first Destination Connection ID `dcid`, the
    /// 0-RTT datagrams kept for that ID, oldest first, each with its own metadata, so that one
    /// from another address than the Initial's is dropped as a peer address change. The buffers
    /// go back to the pool.
    fn replay_early(&mut self, now: Instant, dcid: &ConnectionId, conn: &mut Connection<P>) {
        let Some(slot) = self.early.take(dcid) else {
            return;
        };
        for (meta, mut data) in slot.datagrams.drain(..) {
            let summary = conn.recv_batch(
                now,
                &mut [RxDatagram {
                    meta: &meta,
                    data: &mut data,
                }],
                None,
            );
            self.counters.count_accept(&summary);
            self.pools.datagrams.recycle(data);
        }
    }

    /// Creates a client connection to `remote`, to be stored by the driver under `key`.
    /// `server_name` is sent as SNI and checked against the server's certificate.
    pub fn connect<R: Random>(
        &mut self,
        cx: &mut Inputs<'_, R>,
        key: ConnKey,
        remote: SocketAddr,
        server_name: ServerName<'static>,
        config: &Arc<ClientConfig>,
        options: ConnOptions,
    ) -> Result<Connection<P>, ConnectError> {
        if remote.ip().is_unspecified() || remote.port() == 0 {
            return Err(ConnectError::InvalidRemoteAddress(remote));
        }
        let Some((local_cid, draws)) = self.fresh_cid(cx.rng, None) else {
            bump(&mut self.counters.cid_exhausted);
            return Err(ConnectError::NoConnectionId);
        };
        // At least 8 unpredictable bytes, as RFC 9000 requires.
        let mut dcid = [0; 8];
        cx.rng.fill(&mut dcid);
        let dcid = ConnectionId::new(&dcid).expect("should hold 8 bytes");
        let mut rng_seed = [0; 32];
        cx.rng.fill(&mut rng_seed);
        let setup = ConnSetup {
            now: cx.now,
            version: config.versions().first().copied().unwrap_or(Version::V1),
            transport: options
                .transport
                .unwrap_or_else(|| config.transport().clone()),
            alpn: config.alpn(),
            remote,
            local_ip: None,
            local_cid,
            remote_cid: dcid,
            original_dcid: dcid,
            cids: self.cids.clone(),
            rng_seed,
            // The client's socket is not the endpoint's, so its release support is unknown.
            horizon: Duration::ZERO,
            src_ports: None,
            pool: self.pools.datagrams.clone(),
            pages: self.pools.pages.clone(),
            address_validated: false,
            retry_original: None,
            tokens: None,
        };
        let conn = Connection::client(setup, config.tls(), server_name)
            .map_err(|e| ConnectError::Tls(tls_failure(e)))?;
        let routed = self.insert_route(local_cid, key);
        debug_assert!(routed, "fresh_cid checked the ID unrouted");
        self.counters.count_draws(draws);
        Ok(conn)
    }

    /// Refuses an Initial with an Initial CONNECTION_CLOSE carrying `code`, normally
    /// CONNECTION_REFUSED, subject to the stateless reply rate limit.
    pub fn refuse(
        &mut self,
        now: Instant,
        incoming: Incoming,
        code: TransportErrorCode,
    ) -> Option<StatelessReply> {
        if !self.limiter.allow(now) {
            bump(&mut self.counters.replies_rate_limited);
            return None;
        }
        let keys =
            mvfstr_crypto::initial_keys(incoming.version, &incoming.dcid, Side::Server).ok()?;
        // Far smaller than the 1,200-byte Initial it answers, so it cannot amplify.
        let mut out = vec![0; 128];
        let header = HeaderSpec::Initial {
            version: incoming.version,
            dcid: incoming.scid,
            scid: incoming.dcid,
            token: &[],
        };
        let mut w = PacketWriter::new(&mut out, header, 0, 1, TAG_LEN).ok()?;
        w.frame(&Frame::ConnectionClose {
            error_code: code,
            frame_type: VarInt::ZERO,
            reason: &[],
        })
        .ok()?;
        let layout = w.finish();
        let job = SealJob {
            slot: SlotId(0),
            keys: &keys.local,
            pn: 0,
            hdr_len: u16::try_from(layout.hdr_len).ok()?,
            len: u16::try_from(layout.len).ok()?,
        };
        InlineSealer.seal(job, &mut out).ok()?;
        out.truncate(layout.len);
        self.counters.count_reply(StatelessKind::Refusal);
        Some(StatelessReply {
            dst: incoming.meta.src,
            src_ip: incoming.meta.dst_ip,
            kind: StatelessKind::Refusal,
            datagram: Bytes::from(out),
        })
    }

    /// Refuses an Initial as mvfst servers refuse new connections when told to: with Version
    /// Negotiation that lists only [`MVFST_INVALID`], so the client finds no version in common and
    /// gives up. Subject to the stateless reply rate limit.
    pub fn refuse_by_negotiation(
        &mut self,
        now: Instant,
        incoming: Incoming,
    ) -> Option<StatelessReply> {
        if !self.limiter.allow(now) {
            bump(&mut self.counters.replies_rate_limited);
            return None;
        }
        let reply = version_negotiation(
            &incoming.meta,
            &incoming.dcid,
            &incoming.scid,
            &[MVFST_INVALID],
        );
        self.counters.built(reply)
    }

    /// Turns an Initial away as mvfst servers answer a connection they cannot make: with Version
    /// Negotiation that lists the versions this server takes. A client that offered one of them
    /// discards it (RFC 9000) and keeps trying. Subject to the stateless reply rate limit.
    pub fn shed_by_negotiation(
        &mut self,
        now: Instant,
        incoming: Incoming,
    ) -> Option<StatelessReply> {
        if !self.limiter.allow(now) {
            bump(&mut self.counters.replies_rate_limited);
            return None;
        }
        let server = self.server.as_ref()?;
        let reply = version_negotiation(
            &incoming.meta,
            &incoming.dcid,
            &incoming.scid,
            server.versions(),
        );
        self.counters.built(reply)
    }

    /// Applies a routing change reported by the connection stored under `key`. Returns the
    /// sequence number of a new local connection ID it refused to route, which the connection
    /// must replace with [`Connection::replace_pending_cid`] before it next transmits.
    pub fn handle_event(&mut self, key: ConnKey, event: EndpointEvent) -> Option<CidTaken> {
        match event {
            EndpointEvent::NewLocalCid {
                seq, cid, draws, ..
            } => {
                if self.chain_routes(&cid) || !self.insert_route(cid, key) {
                    bump(&mut self.counters.cid_collisions);
                    return Some(CidTaken { seq, draws });
                }
                self.counters.count_draws(draws);
            }
            EndpointEvent::RetiredLocalCid { cid } => {
                if self.routes.get(&cid) == Some(&key) {
                    self.routes.remove(&cid);
                }
                if let Some(cids) = self.by_key.get_mut(&key) {
                    cids.retain(|other| *other != cid);
                }
            }
            EndpointEvent::PeerResetTokens { current, alternate } => {
                self.forget_peer_tokens(key);
                let entries = [current, alternate];
                for entry in entries.into_iter().flatten() {
                    self.peer_tokens.insert(entry, key);
                }
                self.token_of.insert(key, entries);
            }
            EndpointEvent::CidExhausted => bump(&mut self.counters.cid_exhausted),
            EndpointEvent::Drained => {
                self.forget_peer_tokens(key);
                for cid in self.by_key.remove(&key).unwrap_or_default() {
                    if self.routes.get(&cid) == Some(&key) {
                        self.routes.remove(&cid);
                    }
                }
            }
        }
        None
    }

    fn forget_peer_tokens(&mut self, key: ConnKey) {
        for entry in self.token_of.remove(&key).into_iter().flatten().flatten() {
            if self.peer_tokens.get(&entry) == Some(&key) {
                self.peer_tokens.remove(&entry);
            }
        }
    }

    /// Routes `cid` to `key` unless it already routes elsewhere here; returns whether it now routes
    /// to `key`.
    fn insert_route(&mut self, cid: ConnectionId, key: ConnKey) -> bool {
        let routed = *self.routes.entry(cid).or_insert(key) == key;
        if routed {
            self.by_key.entry(key).or_default().push(cid);
        }
        routed
    }

    /// Returns a random connection ID of the configured length, naming this worker, that is not
    /// routed yet and is not `taken`, with the IDs drawn, or `None` if the attempts do not find
    /// one. This endpoint does not route zero-length IDs by address, so with them it holds one
    /// connection.
    fn fresh_cid<R: Random>(
        &self,
        rng: &mut R,
        taken: Option<ConnectionId>,
    ) -> Option<(ConnectionId, u8)> {
        let mut draws = 0;
        (0..CID_ATTEMPTS).find_map(|_| {
            let cid = self.cids.generate(rng);
            draws += 1;
            let free =
                !self.routes.contains_key(&cid) && Some(cid) != taken && !self.chain_routes(&cid);
            free.then_some((cid, draws))
        })
    }

    /// Returns whether the chain, if there is one, routes `cid`.
    fn chain_routes(&self, cid: &ConnectionId) -> bool {
        self.chain
            .as_ref()
            .is_some_and(|chain| chain.routes(cid).is_some())
    }

    /// Returns the member of the chain, if there is one, that routes `dcid`.
    fn chain_owner(&self, dcid: &[u8]) -> Option<MemberId> {
        let chain = self.chain.as_ref()?;
        chain.routes(&ConnectionId::new(dcid).ok()?)
    }

    /// Returns whether `cid` routes to one of the endpoint's connections.
    pub fn holds(&self, cid: &ConnectionId) -> bool {
        self.routes.contains_key(cid)
    }

    /// Returns the connection IDs routed to the connection stored under `key`: those it issued and
    /// has not retired, and for a server connection the Destination Connection ID of its client's
    /// first Initial, which stays routed until the connection drains.
    pub fn routed_cids(&self, key: ConnKey) -> &[ConnectionId] {
        self.by_key.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Returns the number of connection IDs routed, for tests.
    #[cfg(test)]
    pub(crate) fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Returns every connection ID routed and its connection's key, for tests.
    #[cfg(test)]
    pub(crate) fn route_table(&self) -> Vec<(ConnectionId, ConnKey)> {
        self.routes.iter().map(|(cid, key)| (*cid, *key)).collect()
    }

    /// Returns the connection IDs the endpoint holds for `key`, for tests.
    #[cfg(test)]
    pub(crate) fn routed_by(&self, key: ConnKey) -> &[ConnectionId] {
        self.by_key.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Returns the free pages of its connections, for tests.
    #[cfg(test)]
    pub(crate) fn pages(&self) -> &PagePool {
        &self.pools.pages
    }

    /// Returns the 0-RTT datagrams it keeps for the connection ID `dcid`, for tests.
    #[cfg(test)]
    pub(crate) fn early_datagrams_of(&self, dcid: &[u8]) -> usize {
        self.early
            .slots
            .iter()
            .find(|slot| slot.dcid.as_ref().is_some_and(|id| &id[..] == dcid))
            .map_or(0, |slot| slot.datagrams.len())
    }

    /// Returns the 0-RTT datagrams it keeps for connection IDs it does not know, for tests.
    #[cfg(test)]
    pub(crate) fn early_datagrams(&self) -> usize {
        self.early
            .slots
            .iter()
            .filter(|slot| slot.dcid.is_some())
            .map(|slot| slot.datagrams.len())
            .sum()
    }
}

/// Returns a Version Negotiation packet listing `versions` that answers a long header with
/// connection IDs `dcid` and `scid`, or `None` if an ID is too long to encode.
fn version_negotiation(
    meta: &RxMeta,
    dcid: &[u8],
    scid: &[u8],
    versions: &[Version],
) -> Option<StatelessReply> {
    let mut out = vec![0; 7 + dcid.len() + scid.len() + 4 * versions.len()];
    // The reply swaps the packet's connection IDs, as RFC 9000 requires; its unused bits are
    // arbitrary.
    let written = encode_version_negotiation(&mut out, 0x2a, scid, dcid, versions).ok()?;
    out.truncate(written);
    Some(StatelessReply {
        dst: meta.src,
        src_ip: meta.dst_ip,
        kind: StatelessKind::VersionNegotiation,
        datagram: Bytes::from(out),
    })
}

/// Returns what went wrong in a failure to create a TLS session.
fn tls_failure(error: TlsError) -> TlsFailure {
    match error {
        TlsError::Config(error)
        | TlsError::Alert { error, .. }
        | TlsError::Failed(error)
        | TlsError::ProtocolViolation(error) => error,
        TlsError::UnsupportedVersion(_)
        | TlsError::WrongLevel { .. }
        | TlsError::LeftUnread { .. }
        | TlsError::BufferExceeded { .. }
        | TlsError::PostHandshakeAuth
        | TlsError::HostAlert(_)
        | TlsError::HostProtocolViolation
        | TlsError::NotPending
        | TlsError::InvalidStep
        | TlsError::UnsupportedKeys(_) => TlsFailure::General(error.to_string()),
    }
}

impl<P: Prioritizer> fmt::Debug for Endpoint<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint").finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "rustls"))]
mod tests {
    use std::net::Ipv4Addr;

    use mvfstr_wire::SCONE_NO_ADVICE;
    use mvfstr_wire::VarInt;

    use super::*;
    use crate::CidLayout;
    use crate::CloseReason;
    use crate::ConnEvent;
    use crate::Ecn;
    use crate::FairShare;
    use crate::Initiator;
    use crate::RxTime;
    use crate::TxLimits;
    use crate::config::DEFAULT_REPLY_BURST;
    use crate::recovery::test_epoch;
    use crate::streams::prioritizer::MirroredUrgency;
    use crate::streams::recv_buf::PAGE_SIZE;
    use crate::testing::Pair;
    use crate::testing::TestRng;
    use crate::testing::VecSink;
    use crate::testing::fixtures::Setup;
    use crate::testing::fixtures::unix_now;

    const KEY: ConnKey = ConnKey {
        index: 1,
        generation: 1,
    };

    fn client_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 50_000)
    }

    fn server_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 4433)
    }

    fn meta(now: Instant) -> RxMeta {
        RxMeta {
            src: client_addr(),
            dst_ip: Some(server_addr().ip()),
            ecn: Ecn::NotEct,
            ttl: None,
            stride: 0,
            rx_time: RxTime::at(now),
        }
    }

    fn server(setup: &Setup) -> Endpoint {
        let config = setup.pair();
        Endpoint::new(config.endpoint, Some(config.server))
    }

    /// Returns a client connection for `setup` and its first datagram.
    fn client(setup: &Setup, now: Instant) -> (Connection, Vec<u8>) {
        client_seeded(setup, now, 1)
    }

    /// Returns a client connection for `setup` whose connection IDs come from `seed`, and its
    /// first datagram.
    fn client_seeded(setup: &Setup, now: Instant, seed: u64) -> (Connection, Vec<u8>) {
        let config = setup.pair();
        let mut endpoint = Endpoint::new(config.endpoint.clone(), None);
        let mut rng = TestRng::new(seed);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let mut conn = endpoint
            .connect(
                &mut cx,
                KEY,
                server_addr(),
                ServerName::try_from("localhost").unwrap(),
                &config.client,
                ConnOptions::default(),
            )
            .unwrap();
        let datagram = next_datagram(&mut conn, now);
        (conn, datagram)
    }

    /// Returns the next datagram `conn` sends at `now`.
    fn next_datagram(conn: &mut Connection, now: Instant) -> Vec<u8> {
        let mut sink = VecSink::new(1500);
        let limits = TxLimits {
            now,
            max_segments: 1,
            max_datagram: 1500,
            max_bytes: u32::MAX,
            epoch: None,
        };
        conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        sink.take().remove(0).data
    }

    /// Returns a version 1 Initial of `len` bytes with a Destination Connection ID of `dcid_len`
    /// bytes; its payload is not encrypted, and routing does not read it.
    fn initial(len: usize, dcid_len: u8) -> Vec<u8> {
        let mut out = vec![0xc0, 0, 0, 0, 1, dcid_len];
        out.extend(std::iter::repeat_n(1, usize::from(dcid_len)));
        out.extend_from_slice(&[8, 2, 2, 2, 2, 2, 2, 2, 2, 0]);
        let rest = u16::try_from(len - out.len() - 2).unwrap();
        out.extend_from_slice(&(0x4000 | rest).to_be_bytes());
        out.resize(len, 0);
        out
    }

    /// Returns a long-header packet of an unknown version, `len` bytes long.
    fn unknown_version(len: usize) -> Vec<u8> {
        let mut out = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8];
        out.extend_from_slice(&[1; 8]);
        out.push(8);
        out.extend_from_slice(&[2; 8]);
        out.resize(len, 0);
        out
    }

    /// Returns a SCONE packet (draft-ietf-scone-protocol) with rate signal `rate` and 8-byte
    /// connection IDs, padded to `len` bytes.
    fn scone_packet(rate: u8, len: usize) -> Vec<u8> {
        scone_padded(rate, &[1; 8], &[2; 8], len)
    }

    /// Returns a SCONE packet with rate signal `rate` from `scid` to `dcid`, connection IDs that
    /// may be longer than any QUIC version allows.
    fn scone_for(rate: u8, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
        let version = 0x6f7d_c0fd_u32 | u32::from(rate & 1) << 31;
        let mut out = vec![0xc0 | (rate >> 1 & 0x3f)];
        out.extend_from_slice(&version.to_be_bytes());
        out.push(u8::try_from(dcid.len()).unwrap());
        out.extend_from_slice(dcid);
        out.push(u8::try_from(scid.len()).unwrap());
        out.extend_from_slice(scid);
        out
    }

    /// Returns [`scone_for`]'s packet followed by zeros up to `len` bytes, if it is shorter.
    fn scone_padded(rate: u8, dcid: &[u8], scid: &[u8], len: usize) -> Vec<u8> {
        let mut out = scone_for(rate, dcid, scid);
        out.resize(out.len().max(len), 0);
        out
    }

    fn incoming(route: Route) -> Incoming {
        match route {
            Route::Accept(incoming) => incoming,
            other => panic!("expected Accept, got {other:?}"),
        }
    }

    #[test]
    fn endpoints_create_their_connections_with_their_prioritizer() {
        type Plug = MirroredUrgency<FairShare>;
        let now = test_epoch();
        let setup = Setup::default();
        let config = setup.pair();
        let mut client = Endpoint::<Plug>::with_prioritizer(config.endpoint.clone(), None);
        let mut server =
            Endpoint::<Plug>::with_prioritizer(config.endpoint, Some(config.server.clone()));
        let mut rng = TestRng::new(1);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let mut conn: Connection<Plug> = client
            .connect(
                &mut cx,
                KEY,
                server_addr(),
                ServerName::try_from("localhost").unwrap(),
                &config.client,
                ConnOptions::default(),
            )
            .unwrap();
        let mut sink = VecSink::new(1500);
        let limits = TxLimits {
            now,
            max_segments: 1,
            max_datagram: 1500,
            max_bytes: u32::MAX,
            epoch: None,
        };
        conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        let datagram = sink.take().remove(0).data;
        let incoming = incoming(server.route(now, &meta(now), &datagram));
        let accepted: Connection<Plug> = server
            .accept(
                &mut cx,
                KEY,
                incoming,
                &config.server,
                ConnOptions::default(),
            )
            .unwrap();
        assert_eq!((conn.side(), accepted.side()), (Side::Client, Side::Server));
    }

    #[test]
    fn endpoint_pools_are_the_same_as_their_clones_and_no_others() {
        let pools = EndpointPools::new();
        assert!(
            EndpointPools::ptr_eq(&pools, &pools.clone()),
            "a clone is a handle on the same pools"
        );
        assert!(
            !EndpointPools::ptr_eq(&pools, &EndpointPools::new()),
            "new pools are other pools"
        );
    }

    /// Returns a pair from the default setup whose server endpoint recycles through `pools`, if
    /// given, once both sides are confirmed and have gone quiet.
    fn quiet_pair(pools: Option<&EndpointPools>) -> Pair {
        let epoch = test_epoch();
        let mut pair = Pair::new(epoch, unix_now(), Setup::default().pair());
        if let Some(pools) = pools {
            pair.server.endpoint.set_pools(pools.clone());
        }
        assert!(pair.handshake(epoch + Duration::from_secs(5)));
        let quiet = pair.now + Duration::from_millis(200);
        pair.run(quiet);
        pair
    }

    #[test]
    fn endpoints_given_the_same_pools_recycle_each_others_buffers() {
        let shared = EndpointPools::new();
        let pages = |pool: &PagePool| (pool.pages_allocated(), pool.memory());
        // A server's handshake allocates one CRYPTO page, which it gives back once confirmed.
        let first = quiet_pair(Some(&shared));
        assert_eq!(
            pages(&shared.pages),
            (1, PAGE_SIZE),
            "the first server's CRYPTO page went back to the shared pages"
        );
        let second = quiet_pair(Some(&shared));
        assert_eq!(
            pages(&shared.pages),
            (1, PAGE_SIZE),
            "the second server took the page the first gave back, and gave it back in turn"
        );
        for (which, pair) in [("first", &first), ("second", &second)] {
            assert!(
                pair.server.conn().datagram_pool().same(&shared.datagrams),
                "the {which} server's connection keeps packets in the shared datagram pool"
            );
        }

        let own = quiet_pair(None);
        assert_eq!(
            pages(own.server.endpoint.pages()),
            (1, PAGE_SIZE),
            "a server given no pools allocated its page in its own"
        );
        assert_eq!(
            pages(&shared.pages),
            (1, PAGE_SIZE),
            "and left the shared pages alone"
        );
        assert!(
            !own.server.conn().datagram_pool().same(&shared.datagrams),
            "a server given no pools keeps packets in a datagram pool of its own"
        );
    }

    #[test]
    fn an_initial_for_an_unknown_connection_id_is_offered_for_acceptance() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        assert_eq!(incoming.version(), Version::V1);
        assert_eq!(incoming.remote_address(), client_addr());
        assert_eq!(incoming.local_ip(), Some(server_addr().ip()));
        let config = setup.pair().server;
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let conn = endpoint
            .accept(&mut cx, KEY, incoming, &config, ConnOptions::default())
            .unwrap();
        assert_eq!(conn.side(), Side::Server);
        // The client's chosen ID and the server's own both route to the connection.
        assert_eq!(endpoint.route_count(), 2);
        assert!(matches!(
            endpoint.route(now, &meta(now), &datagram),
            Route::Existing(KEY)
        ));
        endpoint.handle_event(KEY, EndpointEvent::Drained);
        assert_eq!(endpoint.route_count(), 0);
        assert!(matches!(
            endpoint.route(now, &meta(now), &datagram),
            Route::Accept(_)
        ));
    }

    #[test]
    fn the_ids_routed_to_a_connection_follow_what_it_issues_and_retires() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        let chosen = incoming.dcid;
        let config = setup.pair().server;
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let conn = endpoint
            .accept(&mut cx, KEY, incoming, &config, ConnOptions::default())
            .unwrap();
        let own = conn.conn_ids().server.unwrap();
        assert_eq!(endpoint.routed_cids(KEY), [chosen, own]);
        let issued = ConnectionId::new(&[9; 8]).unwrap();
        endpoint.handle_event(
            KEY,
            EndpointEvent::NewLocalCid {
                seq: 1,
                cid: issued,
                reset_token: ResetToken([0; ResetToken::LEN]),
                draws: 1,
            },
        );
        endpoint.handle_event(KEY, EndpointEvent::RetiredLocalCid { cid: own });
        assert_eq!(endpoint.routed_cids(KEY), [chosen, issued]);
        let other = ConnKey {
            index: 2,
            generation: 1,
        };
        assert!(endpoint.routed_cids(other).is_empty());
        endpoint.handle_event(KEY, EndpointEvent::Drained);
        assert!(endpoint.routed_cids(KEY).is_empty());
    }

    #[test]
    fn an_initial_for_a_routed_connection_id_is_not_accepted_twice() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let first = incoming(endpoint.route(now, &meta(now), &datagram));
        let second = incoming(endpoint.route(now, &meta(now), &datagram));
        let config = setup.pair().server;
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        endpoint
            .accept(&mut cx, KEY, first, &config, ConnOptions::default())
            .unwrap();
        let other = ConnKey {
            index: 2,
            generation: 1,
        };
        let error = endpoint
            .accept(&mut cx, other, second, &config, ConnOptions::default())
            .unwrap_err();
        assert!(matches!(error, AcceptError::CidInUse(_)));
    }

    /// A chain that routes one connection ID.
    struct Claims(ConnectionId);

    impl CidChain for Claims {
        fn routes(&self, cid: &ConnectionId) -> Option<MemberId> {
            (*cid == self.0).then_some(MemberId::new(7))
        }
    }

    #[test]
    fn a_handshake_id_the_chain_routes_is_not_drawn() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        let mut rng = TestRng::new(2);
        let claimed = endpoint.cids.generate(&mut rng.clone());
        endpoint.set_cid_chain(Some(Box::new(Claims(claimed))));
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let config = setup.pair().server;
        endpoint
            .accept(&mut cx, KEY, incoming, &config, ConnOptions::default())
            .unwrap();
        let routes = endpoint.route_table();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|(cid, _)| *cid != claimed), "{routes:?}");
        assert_eq!(endpoint.take_counters().cid_draws[1], 1, "drawn twice");
    }

    thread_local! {
        static ROUTE_HASHES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// The standard hasher, counting in [`ROUTE_HASHES`] each key it hashes.
    #[derive(Clone, Default)]
    pub(super) struct CountingHasher(std::collections::hash_map::RandomState);

    impl std::hash::BuildHasher for CountingHasher {
        type Hasher = std::collections::hash_map::DefaultHasher;

        fn build_hasher(&self) -> Self::Hasher {
            ROUTE_HASHES.with(|hashes| hashes.set(hashes.get() + 1));
            self.0.build_hasher()
        }
    }

    #[test]
    fn a_new_id_without_a_chain_costs_one_route_lookup() {
        let mut endpoint = server(&Setup::default());
        // Room enough that no insert rehashes.
        endpoint.routes.reserve(8);
        let event = |byte| EndpointEvent::NewLocalCid {
            seq: 1,
            cid: ConnectionId::new(&[byte; 8]).unwrap(),
            reset_token: ResetToken([byte; 16]),
            draws: 1,
        };
        // A lookup in an empty map hashes nothing, so one ID routes first.
        assert_eq!(endpoint.handle_event(KEY, event(2)), None);
        let hashes = || ROUTE_HASHES.with(std::cell::Cell::get);
        let before = hashes();
        assert_eq!(endpoint.handle_event(KEY, event(3)), None);
        assert_eq!(hashes() - before, 1);
    }

    #[test]
    fn an_initial_that_does_not_decrypt_leaves_nothing_behind() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        // Its payload is not encrypted, so its packet does not open.
        let incoming = incoming(endpoint.route(now, &meta(now), &initial(1200, 8)));
        let config = setup.pair().server;
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let error = endpoint
            .accept(&mut cx, KEY, incoming, &config, ConnOptions::default())
            .unwrap_err();
        assert!(matches!(error, AcceptError::Undecryptable), "{error:?}");
        assert_eq!(endpoint.route_count(), 0);
    }

    #[test]
    fn zero_length_connection_ids_leave_room_for_one_connection() {
        let now = test_epoch();
        let setup = Setup::default();
        let config = setup.pair();
        let zero = EndpointConfig::builder([7; 32])
            .local_cid_len(0)
            .build()
            .unwrap();
        let other = ConnKey {
            index: 2,
            generation: 1,
        };
        let mut rng = TestRng::new(3);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let mut endpoint = Endpoint::new(zero.clone(), None);
        let connect = |endpoint: &mut Endpoint, cx: &mut Inputs<'_, TestRng>, key| {
            endpoint.connect(
                cx,
                key,
                server_addr(),
                ServerName::try_from("localhost").unwrap(),
                &config.client,
                ConnOptions::default(),
            )
        };
        connect(&mut endpoint, &mut cx, KEY).unwrap();
        // The empty ID already routes to the first connection.
        let error = connect(&mut endpoint, &mut cx, other).unwrap_err();
        assert!(matches!(error, ConnectError::NoConnectionId), "{error:?}");
        assert_eq!(endpoint.route_count(), 1);
        let counters = endpoint.take_counters();
        assert_eq!(counters.cid_draws[0], 1, "the first connection's ID");
        assert_eq!(counters.cid_exhausted, 1, "the second's, not found");
        endpoint.handle_event(KEY, EndpointEvent::Drained);
        connect(&mut endpoint, &mut cx, other).unwrap();

        let mut endpoint = Endpoint::new(zero, Some(config.server.clone()));
        let (_, first) = client_seeded(&setup, now, 1);
        let (_, second) = client_seeded(&setup, now, 2);
        let first = incoming(endpoint.route(now, &meta(now), &first));
        endpoint
            .accept(&mut cx, KEY, first, &config.server, ConnOptions::default())
            .unwrap();
        let second = incoming(endpoint.route(now, &meta(now), &second));
        let error = endpoint
            .accept(
                &mut cx,
                other,
                second,
                &config.server,
                ConnOptions::default(),
            )
            .unwrap_err();
        assert!(matches!(error, AcceptError::NoConnectionId), "{error:?}");
        assert_eq!(endpoint.route_count(), 2);
        let counters = endpoint.take_counters();
        assert_eq!(counters.cid_draws[0], 1, "the first connection's ID");
        assert_eq!(counters.cid_exhausted, 1, "the second's, not found");
    }

    fn connect_to_server(endpoint: &mut Endpoint, setup: &Setup, now: Instant, index: u32) {
        let mut rng = TestRng::new(u64::from(index));
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let key = ConnKey {
            index,
            generation: 1,
        };
        endpoint
            .connect(
                &mut cx,
                key,
                server_addr(),
                ServerName::try_from("localhost").unwrap(),
                &setup.pair().client,
                ConnOptions::default(),
            )
            .unwrap();
    }

    fn worker(index: u16, count: u16) -> Endpoint {
        worker_with(index, count, CidLayout::Random)
    }

    /// Returns a short-header packet of `len` bytes for the 8-byte connection ID `dcid`.
    fn short_header(dcid: [u8; 8], len: usize) -> Vec<u8> {
        let mut out = vec![0x41];
        out.extend_from_slice(&dcid);
        out.resize(len, 0x5a);
        out
    }

    #[test]
    fn issued_connection_ids_name_the_worker() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = worker(2, 4);
        for index in 0..20 {
            connect_to_server(&mut endpoint, &setup, now, index);
        }
        assert_eq!(endpoint.route_count(), 20);
        for cid in endpoint.routes.keys() {
            assert_eq!(cid[0] % 4, 2, "{cid}");
        }
    }

    #[test]
    fn short_headers_for_other_workers_route_to_them() {
        let now = test_epoch();
        let mut endpoint = worker(2, 4);
        for first in [0, 1, 3, 4, 7, 255] {
            let packet = short_header([first, 1, 2, 3, 4, 5, 6, 7], 100);
            let route = endpoint.route(now, &meta(now), &packet);
            assert!(
                matches!(route, Route::OtherWorker(worker) if worker == u16::from(first) % 4),
                "{first}: {route:?}"
            );
        }
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                other_worker: 6,
                ..EndpointCounters::default()
            }
        );
    }

    fn v2_layout(host_id: u32, process: bool) -> CidLayout {
        CidLayout::MvfstV2 {
            host_id,
            prev_host_id: 0,
            process,
        }
    }

    /// Returns a server endpoint that is worker `index` of `count` and issues IDs in `layout`.
    fn worker_with(index: u16, count: u16, layout: CidLayout) -> Endpoint {
        let config = EndpointConfig::builder([7; 32])
            .worker(index, count)
            .cid_layout(layout)
            .build()
            .unwrap();
        Endpoint::new(config, Some(Setup::default().pair().server))
    }

    #[test]
    fn the_first_server_initial_names_the_issuing_worker_and_process_in_its_source_id() {
        // The client addresses its Handshake packets to this source ID, so load balancers and
        // in-host steering route them by it.
        let now = test_epoch();
        let setup = Setup::default();
        for (index, count, process) in [(3, 8, true), (0, 1, false), (255, 256, false)] {
            let mut endpoint = worker_with(index, count, v2_layout(0xab_cdef, process));
            let (_, datagram) = client(&setup, now);
            let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
            let mut rng = TestRng::new(2);
            let mut cx = Inputs {
                now,
                unix_now: unix_now(),
                rng: &mut rng,
            };
            let config = setup.pair().server;
            let mut conn = endpoint
                .accept(&mut cx, KEY, incoming, &config, ConnOptions::default())
                .unwrap();
            let mut sink = VecSink::new(1500);
            let limits = TxLimits {
                now,
                max_segments: 1,
                max_datagram: 1500,
                max_bytes: u32::MAX,
                epoch: None,
            };
            conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
            let first = sink.take().remove(0).data;
            let Ok(Header::Protected(header)) = Header::parse(&first, 8) else {
                panic!("a long header");
            };
            assert_eq!(header.ty(), PacketType::Initial);
            assert_eq!(
                parse_v2(header.scid()),
                Some(MvfstCid::V2(MvfstV2Fields {
                    host_id: 0xab_cdef,
                    worker: u8::try_from(index).unwrap(),
                    process,
                })),
                "worker {index} of {count}"
            );
        }
    }

    #[test]
    fn under_the_version_2_layout_a_miss_reads_the_worker_in_byte_4_and_a_hit_reads_nothing() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = worker_with(2, 4, v2_layout(0x12_3456, false));
        for index in 0..4 {
            connect_to_server(&mut endpoint, &setup, now, index);
        }
        let routed: Vec<ConnectionId> = endpoint.routes.keys().copied().collect();
        let parses = || crate::cid::V2_PARSES.with(std::cell::Cell::get);
        let before = parses();
        for cid in &routed {
            let packet = short_header(cid[..].try_into().unwrap(), 100);
            assert!(
                matches!(endpoint.route(now, &meta(now), &packet), Route::Existing(_)),
                "{cid}"
            );
        }
        assert_eq!(parses(), before, "a routed ID is not read");
        // Byte 0 is congruent to this worker, so only byte 4 names another one.
        for worker in [1, 3, 5, 255] {
            let packet = short_header([0x82, 0x12, 0x34, 0x56, worker, 0, 1, 2], 100);
            let route = endpoint.route(now, &meta(now), &packet);
            assert!(
                matches!(route, Route::OtherWorker(named) if named == u16::from(worker) % 4),
                "worker byte {worker}: {route:?}"
            );
        }
        // Byte 0 is not, and byte 4 names this worker modulo the count.
        for worker in [2, 6] {
            let packet = short_header([0x81, 0x12, 0x34, 0x56, worker, 0, 1, 2], 100);
            let reset = reply(endpoint.route(now, &meta(now), &packet));
            assert_eq!(reset.kind(), StatelessKind::Reset, "worker byte {worker}");
        }
        assert_eq!(parses(), before + 6, "each miss reads its ID once");
    }

    #[test]
    fn host_ids_wider_than_24_bits_are_truncated_and_counted() {
        let now = test_epoch();
        let mut endpoint = worker_with(0, 1, v2_layout(0x1234_5678, false));
        assert_eq!(endpoint.host_id_truncations(), 1);
        connect_to_server(&mut endpoint, &Setup::default(), now, 1);
        let cid = *endpoint.routes.keys().next().unwrap();
        assert!(
            matches!(
                parse_v2(&cid),
                Some(MvfstCid::V2(MvfstV2Fields {
                    host_id: 0x34_5678,
                    ..
                }))
            ),
            "{cid}"
        );
        // IDs do not carry the previous host ID, so a wide one is not truncated.
        let with_prev = |host_id, prev_host_id| CidLayout::MvfstV2 {
            host_id,
            prev_host_id,
            process: true,
        };
        for (layout, truncations) in [
            (v2_layout(0xff_ffff, false), 0),
            (with_prev(1 << 24, u32::MAX), 1),
            (with_prev(1, u32::MAX), 0),
            (CidLayout::Random, 0),
        ] {
            let endpoint = worker_with(0, 1, layout);
            assert_eq!(endpoint.host_id_truncations(), truncations, "{layout:?}");
        }
    }

    fn reply(route: Route) -> StatelessReply {
        match route {
            Route::Stateless(reply) => reply,
            other => panic!("expected a stateless reply, got {other:?}"),
        }
    }

    /// The host ID of [`v2_worker`].
    const HOST: u32 = 0x12_3456;
    /// The previous host ID of [`v2_worker`].
    const PREV_HOST: u32 = 0x65_4321;

    /// Returns worker 0 of 2 under the version 2 layout of [`HOST`], previous host [`PREV_HOST`]
    /// and process 0.
    fn v2_worker() -> Endpoint {
        worker_with(
            0,
            2,
            CidLayout::MvfstV2 {
                host_id: HOST,
                prev_host_id: PREV_HOST,
                process: false,
            },
        )
    }

    /// Returns the version 2 connection ID of `host_id`, `worker` and `process`.
    fn v2_cid(host_id: u32, worker: u8, process: bool) -> [u8; 8] {
        let fields = MvfstV2Fields {
            host_id,
            worker,
            process,
        };
        fields.encode([0x15, 0, 0, 0, 0, 0x2a, 3, 4])[..]
            .try_into()
            .unwrap()
    }

    #[test]
    fn a_short_header_for_a_version_1_or_3_id_gets_a_reset_counted_as_wrong_host() {
        let now = test_epoch();
        for first in [0x45, 0xc5] {
            let mut endpoint = v2_worker();
            let packet = short_header([first, 0x12, 0x34, 0x56, 0, 0, 1, 2], 100);
            let reset = reply(endpoint.route(now, &meta(now), &packet));
            assert_eq!(reset.kind(), StatelessKind::Reset, "{first:#x}");
            assert_eq!(
                endpoint.take_counters(),
                EndpointCounters {
                    wrong_host: 1,
                    stateless_resets: 1,
                    ..EndpointCounters::default()
                },
                "{first:#x}"
            );
        }
    }

    #[test]
    fn a_short_header_for_a_version_2_id_of_another_host_gets_a_reset_counted_as_wrong_host() {
        let now = test_epoch();
        // The host is read before the worker, so one naming another worker gets a reset too.
        for worker in [0, 1] {
            let mut endpoint = v2_worker();
            let packet = short_header(v2_cid(0x77_7777, worker, false), 100);
            let reset = reply(endpoint.route(now, &meta(now), &packet));
            assert_eq!(reset.kind(), StatelessKind::Reset, "worker {worker}");
            assert_eq!(
                endpoint.take_counters(),
                EndpointCounters {
                    wrong_host: 1,
                    stateless_resets: 1,
                    ..EndpointCounters::default()
                },
                "worker {worker}"
            );
        }
    }

    #[test]
    fn a_short_header_of_this_worker_for_this_or_the_previous_host_counts_as_not_found() {
        let now = test_epoch();
        let unchanged = CidLayout::MvfstV2 {
            host_id: HOST,
            prev_host_id: 0,
            process: false,
        };
        // As in mvfst, a host ID that never changed leaves 0 as the previous one.
        for (mut endpoint, host_id) in [
            (v2_worker(), HOST),
            (v2_worker(), PREV_HOST),
            (worker_with(0, 2, unchanged), 0),
        ] {
            let packet = short_header(v2_cid(host_id, 2, false), 100);
            let reset = reply(endpoint.route(now, &meta(now), &packet));
            assert_eq!(reset.kind(), StatelessKind::Reset, "{host_id:#x}");
            assert_eq!(
                endpoint.take_counters(),
                EndpointCounters {
                    not_found: 1,
                    stateless_resets: 1,
                    ..EndpointCounters::default()
                },
                "{host_id:#x}"
            );
        }
    }

    #[test]
    fn a_short_header_of_this_worker_in_the_other_process_gets_a_reset_counted_as_cannot_forward() {
        let now = test_epoch();
        for host_id in [HOST, PREV_HOST] {
            let mut endpoint = v2_worker();
            let packet = short_header(v2_cid(host_id, 0, true), 100);
            let reset = reply(endpoint.route(now, &meta(now), &packet));
            assert_eq!(reset.kind(), StatelessKind::Reset, "{host_id:#x}");
            assert_eq!(
                endpoint.take_counters(),
                EndpointCounters {
                    cannot_forward: 1,
                    stateless_resets: 1,
                    ..EndpointCounters::default()
                },
                "{host_id:#x}"
            );
        }
    }

    #[test]
    fn a_short_header_of_this_worker_and_process_that_no_chain_routes_gets_a_reset() {
        let now = test_epoch();
        let cid = v2_cid(HOST, 0, false);
        let other = ConnectionId::new(&v2_cid(HOST, 0, true)).unwrap();
        for chain in [None, Some(Claims(other))] {
            let mut endpoint = v2_worker();
            let linked = chain.is_some();
            endpoint.set_cid_chain(chain.map(|chain| Box::new(chain) as Box<dyn CidChain>));
            let reset = reply(endpoint.route(now, &meta(now), &short_header(cid, 100)));
            assert_eq!(reset.kind(), StatelessKind::Reset, "linked {linked}");
            assert_eq!(endpoint.take_counters().not_found, 1, "linked {linked}");
        }
    }

    #[test]
    fn a_short_header_of_this_worker_and_process_that_the_chain_routes_goes_to_the_predecessor() {
        let now = test_epoch();
        let cid = v2_cid(HOST, 0, false);
        let mut endpoint = v2_worker();
        let claimed = ConnectionId::new(&cid).unwrap();
        endpoint.set_cid_chain(Some(Box::new(Claims(claimed))));
        let route = endpoint.route(now, &meta(now), &short_header(cid, 100));
        assert!(
            matches!(route, Route::Predecessor(member) if member.get() == 7),
            "{route:?}"
        );
        assert_eq!(endpoint.take_counters(), EndpointCounters::default());
    }

    /// A host ID of the host ID change tests.
    const HOST_A: u32 = 0x0a_0a0a;
    /// The host ID that [`HOST_A`] changes to.
    const HOST_B: u32 = 0x0b_0b0b;

    /// Returns the host ID of `cid`, if it is a version 2 ID.
    fn host_of(cid: &[u8]) -> Option<u32> {
        match parse_v2(cid) {
            Some(MvfstCid::V2(fields)) => Some(fields.host_id),
            _ => None,
        }
    }

    /// Returns a pair whose server endpoint, worker 0 of 1 in process 0, issues version 2 IDs of
    /// `host_id`, and whose client endpoint issues random IDs. The client's connection is started.
    fn v2_pair(host_id: u32) -> Pair {
        let mut config = Setup::default().pair();
        config.client_endpoint = Some(config.endpoint.clone());
        config.endpoint = EndpointConfig::builder([7; 32])
            .cid_layout(v2_layout(host_id, false))
            .build()
            .unwrap();
        Pair::new(test_epoch(), unix_now(), config)
    }

    /// Runs `pair` past its handshake until it has exchanged its connection IDs.
    fn settle(pair: &mut Pair) {
        assert!(pair.handshake(pair.now + Duration::from_secs(5)));
        pair.run(pair.now + Duration::from_millis(500));
    }

    /// Returns the server's connection IDs that `pair`'s client holds: the handshake's and those
    /// it sent in NEW_CONNECTION_ID frames.
    fn server_ids(pair: &Pair) -> Vec<ConnectionId> {
        let ids: Vec<ConnectionId> = crate::testing::peer_cids(pair.client.conn())
            .into_iter()
            .map(|(_, cid)| cid)
            .collect();
        assert!(ids.len() > 1, "some sent in NEW_CONNECTION_ID: {ids:?}");
        ids
    }

    #[test]
    fn after_a_host_id_change_a_new_connections_ids_carry_the_new_host() {
        let mut pair = v2_pair(HOST_A);
        let changed = pair.server.endpoint.set_host_id(HOST_B);
        settle(&mut pair);
        let handshake = *pair.server.conn().local_cid();
        assert_eq!(
            host_of(&handshake),
            Some(HOST_B),
            "the handshake's {handshake}"
        );
        for cid in server_ids(&pair) {
            assert_eq!(host_of(&cid), Some(HOST_B), "{cid}");
        }
        assert!(changed);
    }

    /// The host ID that [`HOST_B`] changes to.
    const HOST_C: u32 = 0x0c_0c0c;

    /// Routes a short header for `cid`, of this worker and process, that misses `endpoint`, and
    /// returns what it counted.
    fn miss_counters(endpoint: &mut Endpoint, now: Instant, cid: [u8; 8]) -> EndpointCounters {
        endpoint.take_counters();
        let reset = reply(endpoint.route(now, &meta(now), &short_header(cid, 100)));
        assert_eq!(reset.kind(), StatelessKind::Reset);
        endpoint.take_counters()
    }

    /// Returns what a short header that misses counts when its ID names this host and worker.
    fn this_host() -> EndpointCounters {
        EndpointCounters {
            not_found: 1,
            stateless_resets: 1,
            ..EndpointCounters::default()
        }
    }

    #[test]
    fn after_a_host_id_change_the_previous_hosts_ids_still_route() {
        let mut pair = v2_pair(HOST_A);
        settle(&mut pair);
        let issued = server_ids(&pair);
        pair.server.endpoint.set_host_id(HOST_B);
        let now = pair.now;
        for cid in issued {
            let packet = short_header(cid[..].try_into().unwrap(), 100);
            let route = pair.server.endpoint.route(now, &meta(now), &packet);
            assert!(
                matches!(route, Route::Existing(key) if key == pair.server.key),
                "{cid}: {route:?}"
            );
        }
        // A miss that names the previous host is this host's.
        let counters = miss_counters(&mut pair.server.endpoint, now, v2_cid(HOST_A, 0, false));
        assert_eq!(counters, this_host());
    }

    #[test]
    fn after_two_host_id_changes_a_miss_naming_the_first_host_gets_a_reset_counted_as_wrong_host() {
        let now = test_epoch();
        let mut endpoint = worker_with(0, 1, v2_layout(HOST_A, false));
        endpoint.set_host_id(HOST_B);
        endpoint.set_host_id(HOST_C);
        assert_eq!(
            miss_counters(&mut endpoint, now, v2_cid(HOST_A, 0, false)),
            EndpointCounters {
                wrong_host: 1,
                stateless_resets: 1,
                ..EndpointCounters::default()
            }
        );
    }

    #[test]
    fn setting_the_host_id_the_endpoint_has_changes_nothing() {
        let now = test_epoch();
        let layout = CidLayout::MvfstV2 {
            host_id: HOST_A,
            prev_host_id: HOST_B,
            process: false,
        };
        let mut endpoint = worker_with(0, 1, layout);
        let changed = endpoint.set_host_id(HOST_A);
        // The previous host is still this host's.
        assert_eq!(
            miss_counters(&mut endpoint, now, v2_cid(HOST_B, 0, false)),
            this_host()
        );
        assert!(!changed);
    }

    #[test]
    fn a_host_id_change_wider_than_24_bits_is_truncated_and_counted() {
        let now = test_epoch();
        let mut endpoint = worker_with(0, 1, v2_layout(HOST_A, false));
        endpoint.set_host_id(0x0100_0002);
        connect_to_server(&mut endpoint, &Setup::default(), now, 1);
        let cid = *endpoint.routes.keys().next().unwrap();
        assert_eq!(host_of(&cid), Some(2), "{cid}");
        assert_eq!(endpoint.host_id_truncations(), 1);
    }

    #[test]
    fn under_the_byte_0_layout_a_host_id_change_changes_nothing() {
        let mut endpoint = worker_with(0, 2, CidLayout::Random);
        assert!(!endpoint.set_host_id(0x0100_0002));
        assert_eq!(endpoint.host_id_truncations(), 0);
    }

    /// Returns a version 1 long-header packet whose first byte is `first`, for the Destination
    /// Connection ID `dcid`; its payload is not encrypted, and routing does not read it.
    fn long_header(first: u8, dcid: &[u8]) -> Vec<u8> {
        let mut out = vec![first, 0, 0, 0, 1, u8::try_from(dcid.len()).unwrap()];
        out.extend_from_slice(dcid);
        out.extend_from_slice(&[8, 2, 2, 2, 2, 2, 2, 2, 2]);
        out.extend_from_slice(&(0x4000_u16 | 40).to_be_bytes());
        out.resize(out.len() + 40, 0x33);
        out
    }

    #[test]
    fn a_long_header_that_misses_is_classified_but_never_gets_a_reset() {
        const HANDSHAKE: u8 = 0xe0;
        const RETRY: u8 = 0xf0;
        let now = test_epoch();
        let none = EndpointCounters::default();
        let [_, h1, h2, h3] = HOST.to_be_bytes();
        let unknown_cid_version = EndpointCounters {
            unknown_cid_version: 1,
            ..none
        };
        let wrong_host = EndpointCounters {
            wrong_host: 1,
            ..none
        };
        let unknown_connection = EndpointCounters {
            unknown_connection: 1,
            ..none
        };
        let cases: [(&str, u8, Vec<u8>, &str, EndpointCounters); 12] = [
            (
                "version bits 0",
                HANDSHAKE,
                vec![0x05, h1, h2, h3, 0, 0, 1, 2],
                "Drop(UnknownCidVersion)",
                unknown_cid_version,
            ),
            (
                "version 1",
                HANDSHAKE,
                vec![0x45, h1, h2, h3, 0, 0, 1, 2],
                "Drop(WrongHost)",
                wrong_host,
            ),
            (
                "version 3",
                HANDSHAKE,
                vec![0xc5, h1, h2, h3, 0, 0, 1, 2],
                "Drop(WrongHost)",
                wrong_host,
            ),
            (
                "a version 1 Retry",
                RETRY,
                vec![0x45, h1, h2, h3, 0, 0, 1, 2],
                "Drop(WrongHost)",
                wrong_host,
            ),
            (
                "another host",
                HANDSHAKE,
                v2_cid(0x77_7777, 0, false).to_vec(),
                "Drop(WrongHost)",
                wrong_host,
            ),
            (
                "another worker",
                HANDSHAKE,
                v2_cid(HOST, 3, false).to_vec(),
                "OtherWorker(1)",
                EndpointCounters {
                    other_worker: 1,
                    ..none
                },
            ),
            (
                "the other process",
                HANDSHAKE,
                v2_cid(PREV_HOST, 0, true).to_vec(),
                "Drop(CannotForward)",
                EndpointCounters {
                    cannot_forward: 1,
                    ..none
                },
            ),
            (
                "this worker and process",
                HANDSHAKE,
                v2_cid(HOST, 0, false).to_vec(),
                "Drop(UnknownConnection)",
                unknown_connection,
            ),
            (
                "the previous host",
                HANDSHAKE,
                v2_cid(PREV_HOST, 2, false).to_vec(),
                "Drop(UnknownConnection)",
                unknown_connection,
            ),
            // mvfst parses a version 2 ID from 6 bytes and a version 3 ID from 7.
            (
                "a 5-byte version 2 ID",
                HANDSHAKE,
                vec![0x85, h1, h2, h3, 0],
                "Drop(UnknownCidVersion)",
                unknown_cid_version,
            ),
            (
                "a 6-byte version 3 ID",
                HANDSHAKE,
                vec![0xc5, h1, h2, h3, 0, 0],
                "Drop(UnknownCidVersion)",
                unknown_cid_version,
            ),
            (
                "a 7-byte version 3 ID",
                HANDSHAKE,
                vec![0xc5, h1, h2, h3, 0, 0, 1],
                "Drop(WrongHost)",
                wrong_host,
            ),
        ];
        for (case, first, dcid, route, counters) in cases {
            let mut endpoint = v2_worker();
            let got = endpoint.route(now, &meta(now), &long_header(first, &dcid));
            assert_eq!(format!("{got:?}"), route, "{case}");
            assert_eq!(endpoint.take_counters(), counters, "{case}");
        }
        let mut endpoint = v2_worker();
        let cid = v2_cid(HOST, 0, false);
        endpoint.set_cid_chain(Some(Box::new(Claims(ConnectionId::new(&cid).unwrap()))));
        let got = endpoint.route(now, &meta(now), &long_header(HANDSHAKE, &cid));
        assert!(
            matches!(got, Route::Predecessor(member) if member.get() == 7),
            "{got:?}"
        );
    }

    #[test]
    fn a_chain_is_asked_before_every_miss_but_one_whose_id_does_not_parse_or_names_another_worker()
    {
        const HANDSHAKE: u8 = 0xe0;
        const ZERO_RTT: u8 = 0xd0;
        const CHAINED: &str = "Predecessor(MemberId(7))";
        let now = test_epoch();
        let [_, h1, h2, h3] = HOST.to_be_bytes();
        let short = |dcid: &[u8]| {
            let mut out = vec![0x41];
            out.extend_from_slice(dcid);
            out.resize(100, 0x5a);
            out
        };
        let other_process = v2_cid(PREV_HOST, 0, true);
        let other_host = v2_cid(0x77_7777, 0, false);
        let other_worker = v2_cid(HOST, 1, false);
        let unknown_version = [0x05, h1, h2, h3, 0, 0, 1, 2];
        let cases: [(&str, Endpoint, &[u8], Vec<u8>, &str); 11] = [
            (
                "a short header of the other process",
                v2_worker(),
                &other_process,
                short(&other_process),
                CHAINED,
            ),
            (
                "a short header of another host",
                v2_worker(),
                &other_host,
                short(&other_host),
                CHAINED,
            ),
            (
                "a Handshake of the other process",
                v2_worker(),
                &other_process,
                long_header(HANDSHAKE, &other_process),
                CHAINED,
            ),
            (
                "a Handshake of another host",
                v2_worker(),
                &other_host,
                long_header(HANDSHAKE, &other_host),
                CHAINED,
            ),
            (
                "a 0-RTT packet",
                v2_worker(),
                &unknown_version,
                long_header(ZERO_RTT, &unknown_version),
                CHAINED,
            ),
            (
                "a Handshake under the byte-0 layout",
                worker(0, 2),
                &[2, 1, 2, 3, 4, 5, 6, 7],
                long_header(HANDSHAKE, &[2, 1, 2, 3, 4, 5, 6, 7]),
                CHAINED,
            ),
            (
                "a short header of an unknown ID version",
                v2_worker(),
                &unknown_version,
                short(&unknown_version),
                "Drop(UnknownCidVersion)",
            ),
            (
                "a Handshake of an unknown ID version",
                v2_worker(),
                &unknown_version,
                long_header(HANDSHAKE, &unknown_version),
                "Drop(UnknownCidVersion)",
            ),
            (
                "a Handshake for an ID under 4 bytes",
                v2_worker(),
                &[0x85, 0x12, 0x34],
                long_header(HANDSHAKE, &[0x85, 0x12, 0x34]),
                "Drop(InvalidPacketCid)",
            ),
            (
                "a short header of another worker",
                v2_worker(),
                &other_worker,
                short(&other_worker),
                "OtherWorker(1)",
            ),
            (
                "a Handshake of another worker",
                v2_worker(),
                &other_worker,
                long_header(HANDSHAKE, &other_worker),
                "OtherWorker(1)",
            ),
        ];
        for (case, mut endpoint, dcid, datagram, route) in cases {
            let claimed = ConnectionId::new(dcid).unwrap();
            endpoint.set_cid_chain(Some(Box::new(Claims(claimed))));
            let got = endpoint.route(now, &meta(now), &datagram);
            assert_eq!(format!("{got:?}"), route, "{case}");
        }
    }

    #[test]
    fn a_handshake_for_a_connection_id_under_4_bytes_is_dropped_as_an_invalid_packet_id() {
        let now = test_epoch();
        for dcid in [&[][..], &[0x85, 0x12, 0x34]] {
            let mut endpoint = v2_worker();
            let got = endpoint.route(now, &meta(now), &long_header(0xe0, dcid));
            assert!(
                matches!(got, Route::Drop(RxDropReason::InvalidPacketCid)),
                "{dcid:?}: {got:?}"
            );
            assert_eq!(
                endpoint.take_counters(),
                EndpointCounters {
                    invalid_packet_cid: 1,
                    ..EndpointCounters::default()
                },
                "{dcid:?}"
            );
        }
    }

    /// Returns a Version Negotiation packet for the Destination Connection ID `dcid`, listing
    /// version 1.
    fn version_negotiation_for(dcid: &[u8]) -> Vec<u8> {
        let mut out = vec![0xaa, 0, 0, 0, 0, u8::try_from(dcid.len()).unwrap()];
        out.extend_from_slice(dcid);
        out.extend_from_slice(&[8, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 1]);
        out
    }

    #[test]
    fn a_version_negotiation_packet_that_misses_a_server_is_dropped_as_an_unsupported_version() {
        let now = test_epoch();
        let [_, h1, h2, h3] = HOST.to_be_bytes();
        let dcids: [(&str, Vec<u8>); 6] = [
            ("a 3-byte ID", vec![0x85, h1, h2]),
            ("version bits 0", vec![0x05, h1, h2, h3, 0, 0, 1, 2]),
            ("another host", v2_cid(0x77_7777, 0, false).to_vec()),
            ("another worker", v2_cid(HOST, 3, false).to_vec()),
            ("the other process", v2_cid(HOST, 0, true).to_vec()),
            ("this worker and process", v2_cid(HOST, 0, false).to_vec()),
        ];
        let unsupported = EndpointCounters {
            unsupported_version: 1,
            ..EndpointCounters::default()
        };
        // As mvfst drops one, before it reads the connection ID, under either layout.
        for (case, dcid) in dcids {
            let packet = version_negotiation_for(&dcid);
            assert!(
                matches!(Header::parse(&packet, 8), Ok(Header::VersionNegotiation(_))),
                "{case}"
            );
            for mut endpoint in [v2_worker(), worker(0, 2)] {
                let got = endpoint.route(now, &meta(now), &packet);
                assert!(
                    matches!(got, Route::Drop(RxDropReason::UnsupportedVersion)),
                    "{case}: {got:?}"
                );
                assert_eq!(endpoint.take_counters(), unsupported, "{case}");
            }
        }
        // An endpoint that does not serve drops one as a packet for an unknown connection.
        let config = EndpointConfig::builder([7; 32]).build().unwrap();
        let mut client = Endpoint::new(config, None);
        let got = client.route(now, &meta(now), &version_negotiation_for(&[1, 2, 3]));
        assert!(
            matches!(got, Route::Drop(RxDropReason::UnknownConnection)),
            "{got:?}"
        );
    }

    #[test]
    fn an_initial_or_0rtt_packet_for_this_host_and_another_worker_routes_to_that_worker() {
        let now = test_epoch();
        let initial_for = |cid: [u8; 8]| {
            let mut packet = initial(1200, 8);
            packet[6..14].copy_from_slice(&cid);
            packet
        };
        let zero_rtt_for = |cid: [u8; 8]| long_header(0xd0, &cid);
        let other_host = 0x77_7777;
        let cases = [
            (
                "an Initial",
                initial_for(v2_cid(HOST, 1, false)),
                "OtherWorker(1)",
            ),
            (
                "an Initial of the previous host",
                initial_for(v2_cid(PREV_HOST, 3, true)),
                "OtherWorker(1)",
            ),
            (
                "an Initial of another host",
                initial_for(v2_cid(other_host, 1, false)),
                "Accept",
            ),
            (
                "an Initial of this worker",
                initial_for(v2_cid(HOST, 2, false)),
                "Accept",
            ),
            (
                "a 0-RTT packet",
                zero_rtt_for(v2_cid(HOST, 1, false)),
                "OtherWorker(1)",
            ),
            (
                "a 0-RTT packet of another host",
                zero_rtt_for(v2_cid(other_host, 1, false)),
                "Drop(UnknownConnection)",
            ),
            (
                "a 0-RTT packet of this worker",
                zero_rtt_for(v2_cid(HOST, 0, false)),
                "Drop(UnknownConnection)",
            ),
        ];
        for (case, packet, expected) in cases {
            let mut endpoint = v2_worker();
            let got = match endpoint.route(now, &meta(now), &packet) {
                Route::Accept(_) => "Accept".to_owned(),
                route => format!("{route:?}"),
            };
            assert_eq!(got, expected, "{case}");
        }
    }

    #[test]
    fn a_short_header_naming_another_worker_routes_to_it_modulo_the_worker_count() {
        let now = test_epoch();
        let mut endpoint = v2_worker();
        // As one too short to open; both name the worker in byte 4.
        for len in [100, 28] {
            for (byte, worker) in [(1, 1), (3, 1)] {
                let packet = short_header(v2_cid(HOST, byte, false), len);
                let route = endpoint.route(now, &meta(now), &packet);
                assert!(
                    matches!(route, Route::OtherWorker(named) if named == worker),
                    "{len} bytes, worker byte {byte}: {route:?}"
                );
            }
        }
        // A worker byte of 2 names this worker, worker 0 of 2.
        let packet = short_header(v2_cid(HOST, 2, false), 100);
        let reset = reply(endpoint.route(now, &meta(now), &packet));
        assert_eq!(reset.kind(), StatelessKind::Reset);
    }

    #[test]
    fn a_short_header_for_an_id_with_version_bits_0_is_dropped_without_a_reset() {
        let now = test_epoch();
        let mut endpoint = v2_worker();
        let packet = short_header([0x05, 0x12, 0x34, 0x56, 0, 0, 1, 2], 100);
        let route = endpoint.route(now, &meta(now), &packet);
        assert!(
            matches!(route, Route::Drop(RxDropReason::UnknownCidVersion)),
            "{route:?}"
        );
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                unknown_cid_version: 1,
                ..EndpointCounters::default()
            }
        );
    }

    #[test]
    fn unknown_short_headers_get_a_smaller_stateless_reset() {
        let now = test_epoch();
        let mut endpoint = worker(2, 4);
        let generator = CidGenerator::new(&endpoint.config);
        let dcid = [6, 1, 2, 3, 4, 5, 6, 7];
        let token = generator.reset_token(&ConnectionId::new(&dcid).unwrap());
        // The reset is one byte shorter than a short trigger and 43 bytes at most.
        for (len, expected) in [(29, 28), (44, 43), (1200, 43)] {
            let reset = reply(endpoint.route(now, &meta(now), &short_header(dcid, len)));
            assert_eq!(reset.kind(), StatelessKind::Reset);
            assert_eq!(reset.dst(), client_addr());
            assert_eq!(reset.src_ip(), Some(server_addr().ip()));
            let datagram = reset.datagram();
            assert_eq!(datagram.len(), expected, "{len}");
            assert_eq!(
                datagram[0] & 0xc0,
                0x40,
                "a short header with the fixed bit"
            );
            assert_eq!(&datagram[expected - 16..], &token.0);
        }
        let mut other = short_header(dcid, 100);
        other[50] ^= 1;
        let first = reply(endpoint.route(now, &meta(now), &short_header(dcid, 100)));
        let second = reply(endpoint.route(now, &meta(now), &other));
        assert_ne!(
            first.datagram()[1..27],
            second.datagram()[1..27],
            "the bytes before the token are unpredictable"
        );
    }

    #[test]
    fn a_short_header_too_short_to_open_for_an_unknown_connection_id_is_an_unknown_connection() {
        let now = test_epoch();
        let mut endpoint = worker(2, 4);
        // mvfst routes a short header by its connection ID once it holds the whole ID; one too
        // short for a header protection sample gets no reset.
        for len in [9, 28] {
            let route = endpoint.route(now, &meta(now), &short_header([6; 8], len));
            assert!(
                matches!(route, Route::Drop(RxDropReason::UnknownConnection)),
                "{len}: {route:?}"
            );
        }
        let route = endpoint.route(now, &meta(now), &short_header([7; 8], 28));
        assert!(matches!(route, Route::OtherWorker(3)), "{route:?}");
        let route = endpoint.route(now, &meta(now), &short_header([6; 8], 8));
        assert!(
            matches!(route, Route::Drop(RxDropReason::Malformed)),
            "without the whole connection ID: {route:?}"
        );
        let counters = endpoint.take_counters();
        assert_eq!((counters.unknown_connection, counters.malformed), (2, 1));
    }

    #[test]
    fn stateless_resets_need_a_connection_id_and_share_the_rate_limit() {
        let now = test_epoch();
        let setup = Setup::default();
        let zero = EndpointConfig::builder([7; 32])
            .local_cid_len(0)
            .build()
            .unwrap();
        let mut endpoint = Endpoint::new(zero, Some(setup.pair().server));
        assert!(matches!(
            endpoint.route(now, &meta(now), &[0x41; 100]),
            Route::Drop(RxDropReason::NotFound)
        ));

        let mut endpoint = server(&setup);
        let trigger = short_header([1; 8], 100);
        for _ in 0..DEFAULT_REPLY_BURST {
            reply(endpoint.route(now, &meta(now), &trigger));
        }
        assert!(matches!(
            endpoint.route(now, &meta(now), &trigger),
            Route::Drop(RxDropReason::RateLimited)
        ));
        assert!(matches!(
            endpoint.route(now, &meta(now), &unknown_version(1200)),
            Route::Drop(RxDropReason::RateLimited)
        ));
        let later = now + std::time::Duration::from_millis(1);
        reply(endpoint.route(later, &meta(later), &trigger));
    }

    #[test]
    fn the_reply_budget_comes_from_the_config() {
        let now = test_epoch();
        let config = EndpointConfig::builder([7; 32])
            .reply_budget(2, Duration::from_millis(10))
            .build()
            .unwrap();
        let mut endpoint = Endpoint::new(config, Some(Setup::default().pair().server));
        let trigger = short_header([1; 8], 100);
        let limited = |endpoint: &mut Endpoint, now| {
            matches!(
                endpoint.route(now, &meta(now), &trigger),
                Route::Drop(RxDropReason::RateLimited)
            )
        };
        for _ in 0..2 {
            assert_eq!(
                reply(endpoint.route(now, &meta(now), &trigger)).kind(),
                StatelessKind::Reset
            );
        }
        assert!(limited(&mut endpoint, now), "two at once");
        let counters = endpoint.take_counters();
        assert_eq!(
            (counters.stateless_resets, counters.replies_rate_limited),
            (2, 1)
        );
        let early = now + Duration::from_millis(9);
        assert!(limited(&mut endpoint, early), "before the refill");
        let later = now + Duration::from_millis(10);
        reply(endpoint.route(later, &meta(later), &trigger));
        assert!(limited(&mut endpoint, later), "one more per refill");
    }

    #[test]
    fn datagrams_ending_in_a_peer_reset_token_route_to_its_connection() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        let token = ResetToken([9; 16]);
        let event = |token: Option<ResetToken>| EndpointEvent::PeerResetTokens {
            current: token.map(|token| (client_addr(), token)),
            alternate: None,
        };
        endpoint.handle_event(KEY, event(Some(token)));
        let mut reset = vec![0x47; 5];
        reset.extend_from_slice(&token.0);
        let routed = |endpoint: &mut Endpoint, meta: &RxMeta| {
            matches!(endpoint.route(now, meta, &reset), Route::Existing(KEY))
        };
        assert!(routed(&mut endpoint, &meta(now)));
        let stranger = RxMeta {
            src: SocketAddr::new(client_addr().ip(), 50_001),
            ..meta(now)
        };
        assert!(
            !routed(&mut endpoint, &stranger),
            "only the address the connection sends to"
        );
        endpoint.handle_event(KEY, event(None));
        assert!(!routed(&mut endpoint, &meta(now)));
        endpoint.handle_event(KEY, event(Some(ResetToken([8; 16]))));
        endpoint.handle_event(KEY, event(Some(token)));
        assert!(routed(&mut endpoint, &meta(now)));
        endpoint.handle_event(KEY, EndpointEvent::Drained);
        assert!(!routed(&mut endpoint, &meta(now)));
    }

    #[test]
    fn datagrams_ending_in_the_alternate_paths_token_route_from_its_address() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        let alternate = SocketAddr::new(client_addr().ip(), 50_001);
        let (current_token, alternate_token) = (ResetToken([9; 16]), ResetToken([8; 16]));
        let reset = |token: ResetToken| {
            let mut reset = vec![0x47; 5];
            reset.extend_from_slice(&token.0);
            reset
        };
        let routed = |endpoint: &mut Endpoint, src, token| {
            let meta = RxMeta { src, ..meta(now) };
            matches!(
                endpoint.route(now, &meta, &reset(token)),
                Route::Existing(KEY)
            )
        };
        endpoint.handle_event(
            KEY,
            EndpointEvent::PeerResetTokens {
                current: Some((client_addr(), current_token)),
                alternate: Some((alternate, alternate_token)),
            },
        );
        assert!(routed(&mut endpoint, client_addr(), current_token));
        assert!(
            routed(&mut endpoint, alternate, alternate_token),
            "every token in use counts from its own address, as RFC 9000 requires"
        );
        assert!(!routed(&mut endpoint, alternate, current_token));
        endpoint.handle_event(
            KEY,
            EndpointEvent::PeerResetTokens {
                current: Some((client_addr(), current_token)),
                alternate: None,
            },
        );
        assert!(
            !routed(&mut endpoint, alternate, alternate_token),
            "the alternate path is gone"
        );
        assert!(routed(&mut endpoint, client_addr(), current_token));
    }

    /// A random source that gives the same bytes every time.
    struct Stuck;

    impl Random for Stuck {
        fn fill(&mut self, dest: &mut [u8]) {
            dest.fill(3);
        }
    }

    #[test]
    fn a_random_source_that_repeats_itself_gets_no_routed_id() {
        let now = test_epoch();
        let config = Setup::default().pair();
        let mut endpoint = Endpoint::new(config.endpoint.clone(), None);
        let mut rng = Stuck;
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let other = ConnKey {
            index: 2,
            generation: 1,
        };
        for (key, ok) in [(KEY, true), (other, false)] {
            let result = endpoint.connect(
                &mut cx,
                key,
                server_addr(),
                ServerName::try_from("localhost").unwrap(),
                &config.client,
                ConnOptions::default(),
            );
            assert_eq!(result.is_ok(), ok, "{result:?}");
            if let Err(error) = result {
                assert!(matches!(error, ConnectError::NoConnectionId), "{error:?}");
            }
        }
        assert_eq!(endpoint.route_count(), 1);
    }

    #[test]
    fn initials_below_1200_bytes_or_with_short_connection_ids_are_dropped() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        assert!(matches!(
            endpoint.route(now, &meta(now), &initial(1200, 8)),
            Route::Accept(_)
        ));
        assert!(matches!(
            endpoint.route(now, &meta(now), &initial(1199, 8)),
            Route::Drop(RxDropReason::ShortInitial)
        ));
        assert!(matches!(
            endpoint.route(now, &meta(now), &initial(1200, 7)),
            Route::Drop(RxDropReason::Malformed)
        ));
    }

    #[test]
    fn unknown_versions_get_version_negotiation_only_at_1200_bytes() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        let Route::Stateless(reply) = endpoint.route(now, &meta(now), &unknown_version(1200))
        else {
            panic!("no Version Negotiation");
        };
        assert_eq!(reply.kind(), StatelessKind::VersionNegotiation);
        assert_eq!(reply.dst(), client_addr());
        assert_eq!(reply.src_ip(), Some(server_addr().ip()));
        let Ok(Header::VersionNegotiation(vn)) = Header::parse(reply.datagram(), 8) else {
            panic!("not a Version Negotiation packet");
        };
        // The connection IDs are swapped, as RFC 9000 requires.
        assert_eq!(vn.dcid(), [2; 8]);
        assert_eq!(vn.scid(), [1; 8]);
        assert_eq!(vn.versions().collect::<Vec<_>>(), [Version::V1]);
        assert!(matches!(
            endpoint.route(now, &meta(now), &unknown_version(1199)),
            Route::Drop(RxDropReason::UnsupportedVersion)
        ));
    }

    #[test]
    fn a_scone_packet_for_an_unknown_connection_gets_no_version_negotiation_at_any_size() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        for len in [1200, 100] {
            let got = endpoint.route(now, &meta(now), &scone_packet(SCONE_NO_ADVICE, len));
            assert!(
                matches!(got, Route::Drop(RxDropReason::UnknownConnection)),
                "{len} bytes: {got:?}"
            );
        }
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                unknown_connection: 2,
                ..EndpointCounters::default()
            }
        );
    }

    #[test]
    fn a_scone_packet_with_initial_type_bits_for_an_unknown_connection_is_dropped_under_1200_bytes()
    {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        // Rate 0x10 leaves the type bits that are an Initial's in version 1.
        let got = endpoint.route(now, &meta(now), &scone_packet(0x10, 1199));
        assert!(
            matches!(got, Route::Drop(RxDropReason::ShortInitial)),
            "{got:?}"
        );
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                initials_unknown: 1,
                short_initial: 1,
                ..EndpointCounters::default()
            }
        );
    }

    /// Returns a server endpoint with a connection accepted under [`KEY`] and the connection ID
    /// that the server chose for it, with its counters taken.
    fn serving_one(setup: &Setup, now: Instant) -> (Endpoint, ConnectionId) {
        let mut endpoint = server(setup);
        let (_, initial) = client(setup, now);
        let incoming = offer(&mut endpoint, now, &initial);
        let conn = accept_as_key(&mut endpoint, setup, now, incoming).unwrap();
        endpoint.take_counters();
        (endpoint, conn.conn_ids().server.unwrap())
    }

    #[test]
    fn a_scone_packet_with_initial_type_bits_for_a_connection_is_dropped_under_1200_bytes() {
        let now = test_epoch();
        let (mut endpoint, own) = serving_one(&Setup::default(), now);
        let got = endpoint.route(now, &meta(now), &scone_padded(0x10, &own, &[2; 8], 100));
        assert!(
            matches!(got, Route::Drop(RxDropReason::ShortInitial)),
            "{got:?}"
        );
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                initials_unknown: 1,
                short_initial: 1,
                ..EndpointCounters::default()
            },
            "a client Initial of an unknown version, dropped for its size"
        );
        let got = endpoint.route(now, &meta(now), &scone_padded(0x10, &own, &[2; 8], 1200));
        assert!(matches!(got, Route::Existing(KEY)), "{got:?}");
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                initials_unknown: 1,
                ..EndpointCounters::default()
            }
        );
    }

    #[test]
    fn a_scone_packet_for_a_connection_routes_to_it_with_the_packet_behind_it() {
        let now = test_epoch();
        let (mut endpoint, own) = serving_one(&Setup::default(), now);
        let one_rtt = short_header(own[..].try_into().unwrap(), 60);
        // Source connection IDs up to 20 bytes long route.
        for scid_len in [8, 20] {
            let datagram = [
                scone_for(SCONE_NO_ADVICE, &own, &vec![2; scid_len]),
                one_rtt.clone(),
            ]
            .concat();
            let got = endpoint.route(now, &meta(now), &datagram);
            assert!(matches!(got, Route::Existing(KEY)), "{scid_len}: {got:?}");
        }
        assert_eq!(endpoint.take_counters(), EndpointCounters::default());
    }

    #[test]
    fn a_scone_packet_with_a_source_id_over_20_bytes_drops_its_datagram_for_a_connection() {
        let now = test_epoch();
        let (mut endpoint, own) = serving_one(&Setup::default(), now);
        let one_rtt = short_header(own[..].try_into().unwrap(), 60);
        let datagram = [scone_for(SCONE_NO_ADVICE, &own, &[2; 21]), one_rtt].concat();
        let got = endpoint.route(now, &meta(now), &datagram);
        assert!(
            matches!(got, Route::Drop(RxDropReason::Malformed)),
            "{got:?}"
        );
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                malformed: 1,
                ..EndpointCounters::default()
            }
        );
    }

    #[test]
    fn a_scone_packet_with_a_connection_id_over_20_bytes_that_misses_is_malformed() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        let mut routes = 0;
        for rate in [0x10, 0x30, 0x40, SCONE_NO_ADVICE] {
            for (dcid_len, scid_len) in [(21, 8), (8, 21), (255, 255)] {
                for len in [1200, 100] {
                    let datagram = scone_padded(rate, &vec![1; dcid_len], &vec![2; scid_len], len);
                    let got = endpoint.route(now, &meta(now), &datagram);
                    assert!(
                        matches!(got, Route::Drop(RxDropReason::Malformed)),
                        "rate {rate:#x}, IDs of {dcid_len} and {scid_len} bytes, {len}: {got:?}"
                    );
                    routes += 1;
                }
            }
        }
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                malformed: routes,
                ..EndpointCounters::default()
            }
        );
    }

    /// Returns the Destination and Source Connection IDs of `initial`, a client's first Initial.
    fn initial_cids(initial: &[u8]) -> (&[u8], &[u8]) {
        let dcid_len = usize::from(initial[5]);
        let scid_len = usize::from(initial[6 + dcid_len]);
        let dcid = &initial[6..6 + dcid_len];
        (dcid, &initial[7 + dcid_len..7 + dcid_len + scid_len])
    }

    #[test]
    fn a_scone_packet_ahead_of_an_initial_for_an_unknown_connection_starts_no_connection() {
        let now = test_epoch();
        let setup = Setup::default();
        let (_, initial) = client(&setup, now);
        assert!(initial.len() >= 1200);
        let (dcid, scid) = initial_cids(&initial);
        // Rate 0x10 has an Initial's type bits, and the rate of no advice a Retry's.
        for (rate, initials_unknown) in [(0x10, 1), (SCONE_NO_ADVICE, 0)] {
            let mut endpoint = server(&setup);
            let datagram = [scone_for(rate, dcid, scid), initial.clone()].concat();
            let got = endpoint.route(now, &meta(now), &datagram);
            assert!(
                matches!(got, Route::Drop(RxDropReason::UnknownConnection)),
                "{rate:#x}: {got:?}"
            );
            assert!(
                !endpoint.buffer_early(&meta(now), &datagram),
                "{rate:#x}: not kept as 0-RTT"
            );
            assert_eq!(
                endpoint.take_counters(),
                EndpointCounters {
                    initials_unknown,
                    unknown_connection: 1,
                    ..EndpointCounters::default()
                },
                "{rate:#x}"
            );
            assert_eq!(endpoint.early_datagrams(), 0, "{rate:#x}");
            let got = endpoint.route(now, &meta(now), &initial);
            assert!(
                matches!(got, Route::Accept(_)),
                "{rate:#x}: the Initial alone still starts its connection: {got:?}"
            );
        }
    }

    #[test]
    fn a_scone_packet_with_0rtt_type_bits_is_kept_as_0rtt_and_skipped_by_the_new_connection() {
        let now = test_epoch();
        let setup = Setup::default();
        let (_, initial) = client(&setup, now);
        let (dcid, scid) = initial_cids(&initial);
        // Both rates have the type bits that are 0-RTT's in version 1, in each SCONE version.
        for rate in [0x30, 0x31] {
            let mut endpoint = server(&setup);
            let kept = [scone_for(rate, dcid, scid), zero_rtt_like(&initial)].concat();
            let got = endpoint.route(now, &meta(now), &kept);
            assert!(
                matches!(got, Route::Drop(RxDropReason::UnknownConnection)),
                "{rate:#x}: {got:?}"
            );
            assert!(endpoint.buffer_early(&meta(now), &kept), "{rate:#x}");
            assert_eq!(
                endpoint.take_counters(),
                EndpointCounters {
                    unknown_connection: 1,
                    zero_rtt_buffered: 1,
                    ..EndpointCounters::default()
                },
                "{rate:#x}"
            );
            let incoming = incoming(endpoint.route(now, &meta(now), &initial));
            assert!(endpoint.holds_early(&incoming), "{rate:#x}");
            let counters = accept_early(&mut endpoint, &setup, now, incoming, 1);
            // The server takes no early data, so the 0-RTT packet behind the SCONE packet does
            // not open, and the SCONE packet is not counted.
            assert_eq!(
                counters.accept_drops[PacketDrop::DecryptionError0Rtt.index()],
                1,
                "{rate:#x}"
            );
            assert_eq!(counters.accept_drops.iter().sum::<u32>(), 1, "{rate:#x}");
            assert_eq!(endpoint.early_datagrams(), 0, "{rate:#x}");
        }
    }

    #[test]
    fn under_the_version_2_layout_a_scone_packet_that_misses_is_classified_as_a_handshake_packet() {
        let now = test_epoch();
        let none = EndpointCounters::default();
        let [_, h1, h2, h3] = HOST.to_be_bytes();
        let cases: [(&str, Vec<u8>, &str, EndpointCounters); 4] = [
            (
                "another worker",
                v2_cid(HOST, 3, false).to_vec(),
                "OtherWorker(1)",
                EndpointCounters {
                    other_worker: 1,
                    ..none
                },
            ),
            (
                "a 3-byte ID",
                vec![0x85, h1, h2],
                "Drop(InvalidPacketCid)",
                EndpointCounters {
                    invalid_packet_cid: 1,
                    ..none
                },
            ),
            (
                "version bits 0",
                vec![0x05, h1, h2, h3, 0, 0, 1, 2],
                "Drop(UnknownCidVersion)",
                EndpointCounters {
                    unknown_cid_version: 1,
                    ..none
                },
            ),
            (
                "this worker and process",
                v2_cid(HOST, 0, false).to_vec(),
                "Drop(UnknownConnection)",
                EndpointCounters {
                    unknown_connection: 1,
                    ..none
                },
            ),
        ];
        // Rate 0x40 has the type bits that are a Handshake's in version 1, and 0x7f a Retry's.
        for rate in [0x40, SCONE_NO_ADVICE] {
            for (case, dcid, route, counters) in &cases {
                for len in [1200, 100] {
                    let mut endpoint = v2_worker();
                    let datagram = scone_padded(rate, dcid, &[2; 8], len);
                    let got = endpoint.route(now, &meta(now), &datagram);
                    assert_eq!(format!("{got:?}"), *route, "{rate:#x}, {case}, {len}");
                    assert_eq!(
                        endpoint.take_counters(),
                        *counters,
                        "{rate:#x}, {case}, {len}"
                    );
                }
            }
        }
        let mut endpoint = v2_worker();
        let cid = v2_cid(HOST, 0, false);
        endpoint.set_cid_chain(Some(Box::new(Claims(ConnectionId::new(&cid).unwrap()))));
        let got = endpoint.route(
            now,
            &meta(now),
            &scone_padded(SCONE_NO_ADVICE, &cid, &[2; 8], 1200),
        );
        assert!(
            matches!(got, Route::Predecessor(member) if member.get() == 7),
            "{got:?}"
        );
    }

    #[test]
    fn a_scone_packet_with_initial_or_0rtt_type_bits_that_misses_is_steered_as_a_0rtt_packet() {
        let now = test_epoch();
        let other_host = 0x77_7777;
        let cases = [
            ("another worker", v2_cid(HOST, 1, false), "OtherWorker(1)"),
            (
                "another worker of the previous host",
                v2_cid(PREV_HOST, 3, true),
                "OtherWorker(1)",
            ),
            (
                "another host",
                v2_cid(other_host, 1, false),
                "Drop(UnknownConnection)",
            ),
            (
                "this worker",
                v2_cid(HOST, 0, false),
                "Drop(UnknownConnection)",
            ),
        ];
        for rate in [0x10, 0x30] {
            for (case, cid, expected) in cases {
                let mut endpoint = v2_worker();
                let datagram = scone_padded(rate, &cid, &[2; 8], 1200);
                let got = endpoint.route(now, &meta(now), &datagram);
                assert_eq!(format!("{got:?}"), expected, "{rate:#x}, {case}");
            }
            let mut endpoint = server(&Setup::default());
            let cid = [9; 8];
            endpoint.set_cid_chain(Some(Box::new(Claims(ConnectionId::new(&cid).unwrap()))));
            let got = endpoint.route(now, &meta(now), &scone_padded(rate, &cid, &[2; 8], 1200));
            assert!(
                matches!(got, Route::Predecessor(member) if member.get() == 7),
                "{rate:#x}: {got:?}"
            );
        }
    }

    #[test]
    fn an_endpoint_that_does_not_serve_drops_a_scone_packet_that_misses_as_an_unsupported_version()
    {
        let now = test_epoch();
        let config = Setup::default().pair();
        let mut endpoint = Endpoint::new(config.endpoint, None);
        for rate in [0x10, 0x30, 0x40, SCONE_NO_ADVICE] {
            let got = endpoint.route(now, &meta(now), &scone_packet(rate, 1200));
            assert!(
                matches!(got, Route::Drop(RxDropReason::UnsupportedVersion)),
                "{rate:#x}: {got:?}"
            );
        }
    }

    #[test]
    fn mvfsts_experimental_versions_get_version_negotiation_listing_every_accepted_version() {
        let now = test_epoch();
        let accepted = [
            Version::V1,
            Version::MVFST,
            Version::QUIC_V1_ALIAS,
            Version::QUIC_V1_ALIAS2,
            Version::MVFST_ALIAS,
        ];
        let mut endpoint = server(&Setup {
            server_versions: accepted.to_vec(),
            ..Setup::default()
        });
        // mvfst's MVFST_EXPERIMENTAL to MVFST_EXPERIMENTAL5.
        for version in [
            0xface_b00e_u32,
            0xface_b011,
            0xface_b013,
            0xface_b014,
            0xface_b015,
        ] {
            let mut datagram = initial(1200, 8);
            datagram[1..5].copy_from_slice(&version.to_be_bytes());
            let Route::Stateless(reply) = endpoint.route(now, &meta(now), &datagram) else {
                panic!("no Version Negotiation for {version:#x}");
            };
            assert_eq!(reply.kind(), StatelessKind::VersionNegotiation);
            let Ok(Header::VersionNegotiation(vn)) = Header::parse(reply.datagram(), 8) else {
                panic!("not a Version Negotiation packet");
            };
            assert_eq!(vn.dcid(), [2; 8]);
            assert_eq!(vn.scid(), [1; 8]);
            assert_eq!(vn.versions().collect::<Vec<_>>(), accepted, "{version:#x}");
        }
    }

    #[test]
    fn version_negotiation_is_rate_limited() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        let datagram = unknown_version(1200);
        for _ in 0..64 {
            assert!(matches!(
                endpoint.route(now, &meta(now), &datagram),
                Route::Stateless(_)
            ));
        }
        assert!(matches!(
            endpoint.route(now, &meta(now), &datagram),
            Route::Drop(RxDropReason::RateLimited)
        ));
        let later = now + std::time::Duration::from_millis(5);
        assert!(matches!(
            endpoint.route(later, &meta(later), &datagram),
            Route::Stateless(_)
        ));
    }

    #[test]
    fn mvfst_initials_are_accepted_only_when_configured() {
        let now = test_epoch();
        let mvfst = Setup {
            client_versions: vec![Version::MVFST],
            ..Setup::default()
        };
        let (_, datagram) = client(&mvfst, now);
        let mut v1_only = server(&Setup::default());
        let Route::Stateless(reply) = v1_only.route(now, &meta(now), &datagram) else {
            panic!("no Version Negotiation");
        };
        assert_eq!(reply.kind(), StatelessKind::VersionNegotiation);
        let both = Setup {
            server_versions: vec![Version::V1, Version::MVFST],
            ..Setup::default()
        };
        let incoming = incoming(server(&both).route(now, &meta(now), &datagram));
        assert_eq!(incoming.version(), Version::MVFST);
    }

    #[test]
    fn a_client_endpoint_accepts_nothing_and_negotiates_nothing() {
        let now = test_epoch();
        let config = Setup::default().pair();
        let mut endpoint = Endpoint::new(config.endpoint, None);
        assert!(matches!(
            endpoint.route(now, &meta(now), &initial(1200, 8)),
            Route::Drop(RxDropReason::NotListening)
        ));
        assert!(matches!(
            endpoint.route(now, &meta(now), &unknown_version(1200)),
            Route::Drop(RxDropReason::UnsupportedVersion)
        ));
    }

    #[test]
    fn a_refusal_is_an_initial_connection_close_the_client_accepts() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (mut conn, datagram) = client(&setup, now);
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        let reply = endpoint
            .refuse(now, incoming, TransportErrorCode::CONNECTION_REFUSED)
            .unwrap();
        assert_eq!(reply.kind(), StatelessKind::Refusal);
        assert_eq!(reply.dst(), client_addr());
        assert!(reply.datagram().len() < 1200);
        let mut data = reply.datagram().to_vec();
        let server_meta = RxMeta {
            src: server_addr(),
            dst_ip: None,
            ..meta(now)
        };
        conn.recv_batch(
            now,
            &mut [RxDatagram {
                meta: &server_meta,
                data: &mut data,
            }],
            None,
        );
        let event = conn.poll_event();
        assert_eq!(
            event,
            Some(ConnEvent::Closed {
                reason: CloseReason::Transport {
                    code: TransportErrorCode::CONNECTION_REFUSED,
                    frame_type: Some(VarInt::ZERO),
                    reason: Bytes::new(),
                },
                initiator: Initiator::Peer,
            })
        );
    }

    #[test]
    fn a_blocklist_blocks_the_ports_below_its_bound_and_those_it_selects() {
        // A typical setting: every port below 1,024, and 1,024 itself selected.
        let production = SrcPortBlocklist::new(1024, [1024]);
        for port in [0, 53, 1023, 1024] {
            assert!(production.blocks(port), "{port}");
        }
        for port in [1025, 4433, 50_000, u16::MAX] {
            assert!(!production.blocks(port), "{port}");
        }
        let unsorted = SrcPortBlocklist::new(0, [8080, 443, 8080, 53]);
        for port in [53, 443, 8080] {
            assert!(unsorted.blocks(port), "{port}");
        }
        for port in [0, 54, 444, 8079, 8081] {
            assert!(!unsorted.blocks(port), "{port}");
        }
        assert!(!SrcPortBlocklist::default().blocks(0), "blocks nothing");
    }

    /// A query that blocks the ports of its list and counts what it is asked.
    #[derive(Debug, Default)]
    struct CountingQuery {
        blocked: Vec<u16>,
        asked: AtomicU64,
    }

    impl CountingQuery {
        fn asked(&self) -> u64 {
            self.asked.load(Ordering::Relaxed)
        }
    }

    impl SrcPortQuery for CountingQuery {
        fn blocks(&self, port: u16) -> bool {
            self.asked.fetch_add(1, Ordering::Relaxed);
            self.blocked.contains(&port)
        }
    }

    #[test]
    fn an_asked_list_asks_only_about_ports_at_or_above_its_bound_and_blocks_what_the_query_blocks()
    {
        let query = Arc::new(CountingQuery {
            blocked: vec![4000],
            ..CountingQuery::default()
        });
        let list = SrcPortBlocklist::asking(1024, query.clone());
        assert!(list.blocks(80));
        assert_eq!(query.asked(), 0, "a port below the bound");
        assert!(list.blocks(4000));
        assert_eq!(query.asked(), 1);
        assert!(!list.blocks(4001));
        assert_eq!(query.asked(), 2);
    }

    /// Returns the metadata of a datagram from `port` of the client's IP.
    fn from_port(now: Instant, port: u16) -> RxMeta {
        RxMeta {
            src: SocketAddr::new(client_addr().ip(), port),
            ..meta(now)
        }
    }

    #[test]
    fn an_initial_from_a_blocklisted_source_port_starts_no_connection() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        endpoint.set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::new(1024, [1024]))));
        for port in [53, 1024] {
            let route = endpoint.route(now, &from_port(now, port), &datagram);
            assert!(
                matches!(route, Route::Drop(RxDropReason::InvalidSrcPort)),
                "{port}: {route:?}"
            );
        }
        incoming(endpoint.route(now, &from_port(now, 1025), &datagram));
    }

    /// Returns a server endpoint whose health check token is `token`; proxygen's is "health".
    fn health_checked(token: &[u8]) -> Endpoint {
        let config = EndpointConfig::builder([7; 32])
            .health_check_token(Bytes::copy_from_slice(token))
            .build()
            .unwrap();
        Endpoint::new(config, Some(Setup::default().pair().server))
    }

    #[test]
    fn the_health_check_token_is_answered_with_ok() {
        let now = test_epoch();
        let mut endpoint = health_checked(b"health");
        let answer = reply(endpoint.route(now, &meta(now), b"health"));
        assert_eq!(answer.kind(), StatelessKind::HealthCheck);
        assert_eq!(answer.dst(), client_addr());
        assert_eq!(answer.src_ip(), Some(server_addr().ip()));
        assert_eq!(answer.datagram(), b"OK", "the two bytes mvfst sends");

        for other in [&b"healt"[..], b"healthy", b"HEALTH"] {
            let route = endpoint.route(now, &meta(now), other);
            assert!(
                matches!(route, Route::Drop(RxDropReason::Malformed)),
                "{other:?}: {route:?}"
            );
        }
        let mut unchecked = server(&Setup::default());
        assert!(matches!(
            unchecked.route(now, &meta(now), b"health"),
            Route::Drop(RxDropReason::Malformed)
        ));
        // Only a datagram that does not parse is a health check: a token that parses as a short
        // header for an unknown connection gets the stateless reset any such packet gets.
        let parses = short_header([1; 8], 100);
        let answer = reply(health_checked(&parses).route(now, &meta(now), &parses));
        assert_eq!(answer.kind(), StatelessKind::Reset);
        endpoint.set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::new(1024, []))));
        let route = endpoint.route(now, &from_port(now, 80), b"health");
        assert!(
            matches!(route, Route::Drop(RxDropReason::InvalidSrcPort)),
            "{route:?}"
        );
    }

    #[test]
    fn the_blocklist_does_not_touch_datagrams_of_known_connections() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let config = setup.pair().server;
        endpoint
            .accept(&mut cx, KEY, incoming, &config, ConnOptions::default())
            .unwrap();
        let blocklist = SrcPortBlocklist::new(0, [client_addr().port()]);
        endpoint.set_src_port_blocklist(Some(Arc::new(blocklist)));
        assert!(matches!(
            endpoint.route(now, &meta(now), &datagram),
            Route::Existing(KEY)
        ));
        assert_eq!(endpoint.src_port_drops().get(), 0);
    }

    #[test]
    fn datagrams_dropped_for_their_source_port_are_counted() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        endpoint.set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::new(1024, []))));
        for trigger in [initial(1200, 8), unknown_version(1200), b"junk".to_vec()] {
            endpoint.route(now, &from_port(now, 1023), &trigger);
            endpoint.route(now, &from_port(now, 1024), &trigger);
        }
        assert_eq!(
            endpoint.src_port_drops().get(),
            3,
            "one of each from port 1023"
        );
    }

    #[test]
    fn once_health_checks_stop_the_token_is_dropped_as_malformed() {
        let now = test_epoch();
        let mut endpoint = health_checked(b"health");
        endpoint.stop_health_checks();
        let route = endpoint.route(now, &meta(now), b"health");
        assert!(
            matches!(route, Route::Drop(RxDropReason::Malformed)),
            "{route:?}"
        );
    }

    #[test]
    fn a_client_endpoint_does_not_answer_the_health_check_token() {
        let now = test_epoch();
        let config = EndpointConfig::builder([7; 32])
            .health_check_token(&b"health"[..])
            .build()
            .unwrap();
        let route = Endpoint::new(config, None).route(now, &meta(now), b"health");
        assert!(
            matches!(route, Route::Drop(RxDropReason::Malformed)),
            "{route:?}"
        );
    }

    #[test]
    fn a_blocklisted_source_port_gets_no_stateless_reply() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        endpoint.set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::new(1024, [1024]))));
        let triggers = [
            ("Version Negotiation", unknown_version(1200)),
            ("stateless reset", short_header([1; 8], 100)),
        ];
        for (kind, trigger) in &triggers {
            let route = endpoint.route(now, &from_port(now, 1024), trigger);
            assert!(
                matches!(route, Route::Drop(RxDropReason::InvalidSrcPort)),
                "{kind}: {route:?}"
            );
            reply(endpoint.route(now, &from_port(now, 1025), trigger));
        }
    }

    #[test]
    fn a_refusal_by_negotiation_lists_only_the_invalid_version_and_turns_the_client_away() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (mut conn, datagram) = client(&setup, now);
        let Ok(Header::Protected(initial)) = Header::parse(&datagram, 8) else {
            panic!("not an Initial");
        };
        let (client_dcid, client_scid) = (initial.dcid().to_vec(), initial.scid().to_vec());
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        let reply = endpoint
            .refuse_by_negotiation(now, incoming)
            .expect("a refusal");
        assert_eq!(reply.kind(), StatelessKind::VersionNegotiation);
        assert_eq!(reply.dst(), client_addr());
        assert_eq!(reply.src_ip(), Some(server_addr().ip()));
        let Ok(Header::VersionNegotiation(vn)) = Header::parse(reply.datagram(), 8) else {
            panic!("not a Version Negotiation packet");
        };
        // The connection IDs are swapped, as RFC 9000 requires.
        assert_eq!(vn.dcid(), &client_scid[..]);
        assert_eq!(vn.scid(), &client_dcid[..]);
        assert_eq!(vn.versions().collect::<Vec<_>>(), [MVFST_INVALID]);

        let mut data = reply.datagram().to_vec();
        let server_meta = RxMeta {
            src: server_addr(),
            dst_ip: None,
            ..meta(now)
        };
        conn.recv_batch(
            now,
            &mut [RxDatagram {
                meta: &server_meta,
                data: &mut data,
            }],
            None,
        );
        assert_eq!(
            conn.poll_event(),
            Some(ConnEvent::Closed {
                reason: CloseReason::NoCommonVersion,
                initiator: Initiator::Peer,
            })
        );
    }

    #[test]
    fn a_shed_by_negotiation_lists_the_servers_versions_which_the_client_discards() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (mut conn, datagram) = client(&setup, now);
        let Ok(Header::Protected(initial)) = Header::parse(&datagram, 8) else {
            panic!("not an Initial");
        };
        let (client_dcid, client_scid) = (initial.dcid().to_vec(), initial.scid().to_vec());
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        let reply = endpoint
            .shed_by_negotiation(now, incoming)
            .expect("an answer");
        assert_eq!(reply.kind(), StatelessKind::VersionNegotiation);
        assert_eq!(reply.dst(), client_addr());
        assert_eq!(reply.src_ip(), Some(server_addr().ip()));
        let Ok(Header::VersionNegotiation(vn)) = Header::parse(reply.datagram(), 8) else {
            panic!("not a Version Negotiation packet");
        };
        assert_eq!(vn.dcid(), &client_scid[..]);
        assert_eq!(vn.scid(), &client_dcid[..]);
        assert_eq!(
            vn.versions().collect::<Vec<_>>(),
            setup.pair().server.versions()
        );

        let mut data = reply.datagram().to_vec();
        let server_meta = RxMeta {
            src: server_addr(),
            dst_ip: None,
            ..meta(now)
        };
        conn.recv_batch(
            now,
            &mut [RxDatagram {
                meta: &server_meta,
                data: &mut data,
            }],
            None,
        );
        assert_eq!(
            conn.poll_event(),
            None,
            "the client's version is listed, so it keeps its attempt"
        );
    }

    #[test]
    fn refusals_by_negotiation_share_the_stateless_reply_rate_limit() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        let trigger = initial(1200, 8);
        let refuse = |endpoint: &mut Endpoint, at: Instant| {
            let incoming = incoming(endpoint.route(at, &meta(at), &trigger));
            endpoint.refuse_by_negotiation(at, incoming)
        };
        for _ in 0..DEFAULT_REPLY_BURST {
            assert!(refuse(&mut endpoint, now).is_some());
        }
        assert!(refuse(&mut endpoint, now).is_none(), "the burst is spent");
        assert!(matches!(
            endpoint.route(now, &meta(now), &unknown_version(1200)),
            Route::Drop(RxDropReason::RateLimited)
        ));
        let later = now + Duration::from_millis(1);
        assert!(refuse(&mut endpoint, later).is_some(), "a token refilled");
    }

    #[test]
    fn sheds_by_negotiation_share_the_stateless_reply_rate_limit() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        let trigger = initial(1200, 8);
        let shed = |endpoint: &mut Endpoint, at: Instant| {
            let incoming = incoming(endpoint.route(at, &meta(at), &trigger));
            endpoint.shed_by_negotiation(at, incoming)
        };
        for _ in 0..DEFAULT_REPLY_BURST {
            assert!(shed(&mut endpoint, now).is_some());
        }
        assert!(shed(&mut endpoint, now).is_none(), "the burst is spent");
        assert!(matches!(
            endpoint.route(now, &meta(now), &unknown_version(1200)),
            Route::Drop(RxDropReason::RateLimited)
        ));
        let later = now + Duration::from_millis(1);
        assert!(shed(&mut endpoint, later).is_some(), "a token refilled");
    }

    /// A new connection gate that refuses every client or none, and notes whom it is asked about.
    struct Gate {
        refuse: bool,
        asked: Arc<Mutex<Vec<SocketAddr>>>,
    }

    impl NewConnectionGate for Gate {
        fn rejects(&self, client: SocketAddr) -> bool {
            self.asked.lock().unwrap().push(client);
            self.refuse
        }
    }

    /// Returns a server endpoint whose gate refuses every client if `refuse` holds, and the
    /// clients the gate is asked about.
    fn gated(setup: &Setup, refuse: bool) -> (Endpoint, Arc<Mutex<Vec<SocketAddr>>>) {
        with_gate(server(setup), refuse)
    }

    /// Returns `endpoint` with a gate that refuses every client if `refuse` holds, and the clients
    /// the gate is asked about.
    fn with_gate(mut endpoint: Endpoint, refuse: bool) -> (Endpoint, Arc<Mutex<Vec<SocketAddr>>>) {
        let asked = Arc::default();
        endpoint.set_new_connection_gate(Some(Box::new(Gate {
            refuse,
            asked: Arc::clone(&asked),
        })));
        (endpoint, asked)
    }

    #[test]
    fn a_client_the_gate_refuses_hears_negotiation_listing_only_the_invalid_version() {
        let now = test_epoch();
        let setup = Setup::default();
        let (mut endpoint, asked) = gated(&setup, true);
        let (mut conn, datagram) = client(&setup, now);
        let Ok(Header::Protected(initial)) = Header::parse(&datagram, 8) else {
            panic!("not an Initial");
        };
        let (client_dcid, client_scid) = (initial.dcid().to_vec(), initial.scid().to_vec());
        let refusal = reply(endpoint.route(now, &meta(now), &datagram));
        assert_eq!(*asked.lock().unwrap(), [client_addr()]);
        assert_eq!(refusal.kind(), StatelessKind::VersionNegotiation);
        assert_eq!(refusal.dst(), client_addr());
        assert_eq!(refusal.src_ip(), Some(server_addr().ip()));
        let Ok(Header::VersionNegotiation(vn)) = Header::parse(refusal.datagram(), 8) else {
            panic!("not a Version Negotiation packet");
        };
        assert_eq!(vn.dcid(), &client_scid[..]);
        assert_eq!(vn.scid(), &client_dcid[..]);
        assert_eq!(vn.versions().collect::<Vec<_>>(), [MVFST_INVALID]);

        let mut data = refusal.datagram().to_vec();
        let server_meta = RxMeta {
            src: server_addr(),
            dst_ip: None,
            ..meta(now)
        };
        conn.recv_batch(
            now,
            &mut [RxDatagram {
                meta: &server_meta,
                data: &mut data,
            }],
            None,
        );
        assert_eq!(
            conn.poll_event(),
            Some(ConnEvent::Closed {
                reason: CloseReason::NoCommonVersion,
                initiator: Initiator::Peer,
            })
        );
    }

    #[test]
    fn an_initial_from_a_client_the_gate_lets_in_is_offered_for_acceptance() {
        let now = test_epoch();
        let setup = Setup::default();
        let (mut endpoint, asked) = gated(&setup, false);
        let (_, datagram) = client(&setup, now);
        incoming(endpoint.route(now, &meta(now), &datagram));
        assert_eq!(
            *asked.lock().unwrap(),
            [client_addr()],
            "the gate was asked"
        );
    }

    #[test]
    fn a_held_attempt_and_the_rest_of_its_client_hello_go_on_unasked_once_the_gate_rejects() {
        let now = test_epoch();
        let (mut endpoint, admitted) = gated(&Setup::default(), false);
        let first = initial(1200, 8);
        let kept = incoming(endpoint.route(now, &meta(now), &first));
        endpoint.hold_admitted(&kept);
        assert_eq!(*admitted.lock().unwrap(), [client_addr()]);
        let asked = Arc::default();
        endpoint.set_new_connection_gate(Some(Box::new(Gate {
            refuse: true,
            asked: Arc::clone(&asked),
        })));
        // The rest of its ClientHello: another Initial from the same address to the same ID.
        incoming(endpoint.route(now, &meta(now), &initial(1252, 8)));
        let scone = scone_padded(0x10, &[1; 8], &[2; 8], 1200);
        let route = endpoint.route(now, &meta(now), &scone);
        assert!(
            matches!(route, Route::Drop(RxDropReason::UnknownConnection)),
            "{route:?}"
        );
        assert!(asked.lock().unwrap().is_empty());
        // The same ID from another address starts another attempt, which the gate is asked about.
        let elsewhere = RxMeta {
            src: SocketAddr::new(client_addr().ip(), 50_001),
            ..meta(now)
        };
        let refusal = reply(endpoint.route(now, &elsewhere, &first));
        assert_eq!(negotiated(&refusal), [MVFST_INVALID]);
        assert_eq!(*asked.lock().unwrap(), [elsewhere.src]);
        // The kept Initial is routed again unasked, which ends the hold.
        incoming(endpoint.route_kept(now, &meta(now), &first));
        assert_eq!(asked.lock().unwrap().len(), 1);
        let refusal = reply(endpoint.route(now, &meta(now), &first));
        assert_eq!(negotiated(&refusal), [MVFST_INVALID]);
        assert_eq!(*asked.lock().unwrap(), [elsewhere.src, client_addr()]);
    }

    /// A new connection gate that drops every Initial it is asked about, as an mvfst server does
    /// when its callback throws.
    struct DropsAll;

    impl NewConnectionGate for DropsAll {
        fn rejects(&self, _client: SocketAddr) -> bool {
            true
        }

        fn decide(&self, _client: SocketAddr) -> GateDecision {
            GateDecision::Drop
        }
    }

    #[test]
    fn an_initial_the_gate_drops_gets_no_answer_and_counts_no_refusal() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        endpoint.set_new_connection_gate(Some(Box::new(DropsAll)));
        let (_, datagram) = client(&setup, now);
        let route = endpoint.route(now, &meta(now), &datagram);
        assert!(
            matches!(route, Route::Drop(RxDropReason::GateDropped)),
            "{route:?}"
        );
        let counters = endpoint.take_counters();
        assert_eq!(
            (counters.gate_refusals, counters.version_negotiations),
            (0, 0)
        );
    }

    #[test]
    fn an_initial_too_short_to_start_a_connection_is_dropped_before_the_gate_is_asked() {
        let now = test_epoch();
        let (mut endpoint, asked) = gated(&Setup::default(), true);
        let route = endpoint.route(now, &meta(now), &initial(1199, 8));
        assert!(
            matches!(route, Route::Drop(RxDropReason::ShortInitial)),
            "{route:?}"
        );
        assert!(asked.lock().unwrap().is_empty());
    }

    #[test]
    fn an_initial_whose_destination_connection_id_is_not_8_to_20_bytes_is_dropped_unasked() {
        let now = test_epoch();
        let (mut endpoint, asked) = gated(&Setup::default(), true);
        for len in [0, 7, 21] {
            let route = endpoint.route(now, &meta(now), &initial(1200, len));
            assert!(
                matches!(route, Route::Drop(RxDropReason::Malformed)),
                "{len}: {route:?}"
            );
        }
        assert!(asked.lock().unwrap().is_empty());
    }

    #[test]
    fn an_initial_for_another_worker_or_a_chain_member_goes_there_unasked() {
        let now = test_epoch();
        let mut for_worker_1 = initial(1200, 8);
        for_worker_1[6..14].copy_from_slice(&v2_cid(HOST, 1, false));
        let (mut endpoint, asked) = with_gate(v2_worker(), true);
        let route = endpoint.route(now, &meta(now), &for_worker_1);
        assert!(matches!(route, Route::OtherWorker(1)), "{route:?}");
        assert!(asked.lock().unwrap().is_empty());

        let (mut endpoint, asked) = gated(&Setup::default(), true);
        endpoint.set_cid_chain(Some(Box::new(Claims(ConnectionId::new(&[1; 8]).unwrap()))));
        let route = endpoint.route(now, &meta(now), &initial(1200, 8));
        assert!(
            matches!(route, Route::Predecessor(member) if member.get() == 7),
            "{route:?}"
        );
        assert!(asked.lock().unwrap().is_empty());
    }

    /// Returns the versions the Version Negotiation packet `reply` carries lists.
    fn negotiated(reply: &StatelessReply) -> Vec<Version> {
        let Ok(Header::VersionNegotiation(vn)) = Header::parse(reply.datagram(), 8) else {
            panic!("not a Version Negotiation packet: {reply:?}");
        };
        vn.versions().collect()
    }

    #[test]
    fn a_client_offering_a_version_the_server_leaves_out_hears_its_versions_while_the_gate_rejects()
    {
        let now = test_epoch();
        let setup = Setup::default();
        let versions = setup.pair().server.versions().to_vec();
        let (mut endpoint, asked) = gated(&setup, true);
        let unknown = reply(endpoint.route(now, &meta(now), &unknown_version(1200)));
        assert_eq!(negotiated(&unknown), versions);
        let mvfst = Setup {
            client_versions: vec![Version::MVFST],
            ..Setup::default()
        };
        let (_, datagram) = client(&mvfst, now);
        let left_out = reply(endpoint.route(now, &meta(now), &datagram));
        assert_eq!(negotiated(&left_out), versions);
        assert!(asked.lock().unwrap().is_empty());
        assert_eq!(endpoint.take_counters().gate_refusals, 0);
    }

    #[test]
    fn an_unknown_versions_long_header_without_initial_type_bits_is_negotiated_unasked() {
        let now = test_epoch();
        let setup = Setup::default();
        let (mut endpoint, asked) = gated(&setup, true);
        let mut not_initial = unknown_version(1200);
        // The type bits that are Handshake's in version 1.
        not_initial[0] |= 0x20;
        let answer = reply(endpoint.route(now, &meta(now), &not_initial));
        assert_eq!(negotiated(&answer), setup.pair().server.versions());
        assert!(asked.lock().unwrap().is_empty());
    }

    #[test]
    fn the_gate_is_asked_about_a_scone_packet_with_initial_type_bits_only() {
        let now = test_epoch();
        let setup = Setup::default();
        let (mut endpoint, asked) = gated(&setup, true);
        // Rate 0x10 leaves the type bits that are an Initial's in version 1.
        let refusal = reply(endpoint.route(now, &meta(now), &scone_packet(0x10, 1200)));
        assert_eq!(negotiated(&refusal), [MVFST_INVALID]);
        assert_eq!(*asked.lock().unwrap(), [client_addr()]);
        // Rate 0x7f sets them to a Retry's, so the packet misses as a Handshake packet does.
        let got = endpoint.route(now, &meta(now), &scone_packet(0x7f, 1200));
        assert!(
            matches!(got, Route::Drop(RxDropReason::UnknownConnection)),
            "{got:?}"
        );
        assert_eq!(asked.lock().unwrap().len(), 1);
        // A gate that lets the client in leaves the packet to miss as a 0-RTT packet does.
        let (mut endpoint, asked) = gated(&setup, false);
        let got = endpoint.route(now, &meta(now), &scone_packet(0x10, 1200));
        assert!(
            matches!(got, Route::Drop(RxDropReason::UnknownConnection)),
            "{got:?}"
        );
        assert_eq!(*asked.lock().unwrap(), [client_addr()]);
    }

    #[test]
    fn a_scone_packet_with_initial_type_bits_is_dropped_or_steered_unasked_as_an_initial_would_be()
    {
        let now = test_epoch();
        let (mut endpoint, asked) = gated(&Setup::default(), true);
        let got = endpoint.route(now, &meta(now), &scone_packet(0x10, 1199));
        assert!(
            matches!(got, Route::Drop(RxDropReason::ShortInitial)),
            "{got:?}"
        );
        // A Destination Connection ID under 8 bytes starts no connection either.
        let got = endpoint.route(now, &meta(now), &scone_padded(0x10, &[1; 7], &[2; 8], 1200));
        assert!(
            matches!(got, Route::Drop(RxDropReason::UnknownConnection)),
            "{got:?}"
        );
        endpoint.set_cid_chain(Some(Box::new(Claims(ConnectionId::new(&[1; 8]).unwrap()))));
        let got = endpoint.route(now, &meta(now), &scone_packet(0x10, 1200));
        assert!(
            matches!(got, Route::Predecessor(member) if member.get() == 7),
            "{got:?}"
        );
        assert!(asked.lock().unwrap().is_empty());

        let (mut endpoint, asked) = with_gate(v2_worker(), true);
        let datagram = scone_padded(0x10, &v2_cid(HOST, 1, false), &[2; 8], 1200);
        let got = endpoint.route(now, &meta(now), &datagram);
        assert!(matches!(got, Route::OtherWorker(1)), "{got:?}");
        assert!(asked.lock().unwrap().is_empty());
    }

    #[test]
    fn refusals_by_the_gate_are_not_rate_limited() {
        let now = test_epoch();
        let (mut endpoint, asked) = gated(&Setup::default(), true);
        let trigger = initial(1200, 8);
        let refusals = 2 * DEFAULT_REPLY_BURST;
        for _ in 0..refusals {
            let refusal = reply(endpoint.route(now, &meta(now), &trigger));
            assert_eq!(negotiated(&refusal), [MVFST_INVALID]);
        }
        assert_eq!(
            asked.lock().unwrap().len(),
            usize::try_from(refusals).unwrap()
        );
        // Nor do they spend the budget of the replies that are limited.
        let reset = reply(endpoint.route(now, &meta(now), &short_header([1; 8], 100)));
        assert_eq!(reset.kind(), StatelessKind::Reset);
    }

    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn the_rest_of_a_client_hello_reaches_its_connection_once_the_gate_turns_clients_away() {
        let now = test_epoch();
        // A post-quantum ClientHello takes two Initials.
        let setup = Setup {
            pq: true,
            ..Setup::default()
        };
        let (mut endpoint, admitted) = gated(&setup, false);
        let (mut conn, first) = client(&setup, now);
        let second = next_datagram(&mut conn, now);
        let Ok(Header::Protected(rest)) = Header::parse(&second, 8) else {
            panic!("not a long header");
        };
        assert_eq!(rest.ty(), PacketType::Initial);
        let incoming = incoming(endpoint.route(now, &meta(now), &first));
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        endpoint
            .accept(
                &mut cx,
                KEY,
                incoming,
                &setup.pair().server,
                ConnOptions::default(),
            )
            .unwrap();
        assert_eq!(admitted.lock().unwrap().len(), 1);
        let asked = Arc::default();
        endpoint.set_new_connection_gate(Some(Box::new(Gate {
            refuse: true,
            asked: Arc::clone(&asked),
        })));
        let route = endpoint.route(now, &meta(now), &second);
        assert!(matches!(route, Route::Existing(KEY)), "{route:?}");
        assert!(asked.lock().unwrap().is_empty());
        assert_eq!(endpoint.take_counters().gate_refusals, 0);
    }

    #[test]
    fn the_gate_is_not_asked_about_one_rtt_packets_or_blocked_ports() {
        let now = test_epoch();
        let setup = Setup::default();
        let (mut endpoint, admitted) = gated(&setup, false);
        let (_, datagram) = client(&setup, now);
        let Ok(Header::Protected(first)) = Header::parse(&datagram, 8) else {
            panic!("not an Initial");
        };
        let one_rtt = short_header(first.dcid().try_into().unwrap(), 100);
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let config = setup.pair().server;
        endpoint
            .accept(&mut cx, KEY, incoming, &config, ConnOptions::default())
            .unwrap();
        assert_eq!(admitted.lock().unwrap().len(), 1);
        let asked = Arc::default();
        endpoint.set_new_connection_gate(Some(Box::new(Gate {
            refuse: true,
            asked: Arc::clone(&asked),
        })));
        assert!(matches!(
            endpoint.route(now, &meta(now), &one_rtt),
            Route::Existing(KEY)
        ));
        endpoint.set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::new(1024, []))));
        assert!(matches!(
            endpoint.route(now, &from_port(now, 80), &initial(1200, 8)),
            Route::Drop(RxDropReason::InvalidSrcPort)
        ));
        assert!(asked.lock().unwrap().is_empty());
    }

    /// mvfst keys this route by the client's address too, so it would ask its gate.
    #[test]
    fn an_initial_from_another_address_to_a_handshakes_first_id_reaches_it_unasked() {
        let now = test_epoch();
        let setup = Setup::default();
        let (mut endpoint, _) = gated(&setup, false);
        let (_, datagram) = client(&setup, now);
        let incoming = incoming(endpoint.route(now, &meta(now), &datagram));
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        endpoint
            .accept(
                &mut cx,
                KEY,
                incoming,
                &setup.pair().server,
                ConnOptions::default(),
            )
            .unwrap();
        let asked = Arc::default();
        endpoint.set_new_connection_gate(Some(Box::new(Gate {
            refuse: true,
            asked: Arc::clone(&asked),
        })));
        let elsewhere = RxMeta {
            src: SocketAddr::new(client_addr().ip(), 50_001),
            ..meta(now)
        };
        let route = endpoint.route(now, &elsewhere, &datagram);
        assert!(matches!(route, Route::Existing(KEY)), "{route:?}");
        assert!(asked.lock().unwrap().is_empty());
    }

    #[test]
    fn connect_refuses_an_unspecified_remote_address() {
        let now = test_epoch();
        let config = Setup::default().pair();
        let mut endpoint = Endpoint::new(config.endpoint.clone(), None);
        let mut rng = TestRng::new(1);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        for remote in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4433),
            SocketAddr::new(server_addr().ip(), 0),
        ] {
            let error = endpoint
                .connect(
                    &mut cx,
                    KEY,
                    remote,
                    ServerName::try_from("localhost").unwrap(),
                    &config.client,
                    ConnOptions::default(),
                )
                .unwrap_err();
            assert!(matches!(error, ConnectError::InvalidRemoteAddress(r) if r == remote));
        }
        assert_eq!(endpoint.route_count(), 0);
    }

    /// Returns what `endpoint` counts while it routes `datagram` from the client.
    fn counted(endpoint: &mut Endpoint, now: Instant, datagram: &[u8]) -> EndpointCounters {
        endpoint.take_counters();
        endpoint.route(now, &meta(now), datagram);
        endpoint.take_counters()
    }

    /// Returns counters that hold one client Initial of `version`, one of [`INITIAL_VERSIONS`].
    fn one_initial(version: Version) -> EndpointCounters {
        let mut counters = EndpointCounters::default();
        let index = INITIAL_VERSIONS
            .iter()
            .position(|&v| v == version)
            .expect("should be a version counted apart");
        counters.initials[index] = 1;
        counters
    }

    /// Returns `datagram`, a long header, with its version replaced by `version`.
    fn of_version(mut datagram: Vec<u8>, version: Version) -> Vec<u8> {
        datagram[1..5].copy_from_slice(&version.0.to_be_bytes());
        datagram
    }

    /// Routes `datagram`, which `endpoint` offers for acceptance, and forgets what that counted.
    fn offer(endpoint: &mut Endpoint, now: Instant, datagram: &[u8]) -> Incoming {
        let incoming = incoming(endpoint.route(now, &meta(now), datagram));
        endpoint.take_counters();
        incoming
    }

    /// Accepts `incoming` as a connection under [`KEY`].
    fn accept_as_key(
        endpoint: &mut Endpoint,
        setup: &Setup,
        now: Instant,
        incoming: Incoming,
    ) -> Result<Connection, AcceptError> {
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        endpoint.accept(
            &mut cx,
            KEY,
            incoming,
            &setup.pair().server,
            ConnOptions::default(),
        )
    }

    #[test]
    fn an_initial_for_an_existing_connection_counts_in_the_v1_bucket() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = offer(&mut endpoint, now, &datagram);
        accept_as_key(&mut endpoint, &setup, now, incoming).unwrap();
        assert_eq!(
            counted(&mut endpoint, now, &datagram),
            one_initial(Version::V1)
        );
    }

    #[test]
    fn an_initial_for_an_existing_connection_from_a_blocked_port_is_not_counted() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = offer(&mut endpoint, now, &datagram);
        accept_as_key(&mut endpoint, &setup, now, incoming).unwrap();
        let port = meta(now).src.port();
        endpoint.set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::new(0, [port]))));
        endpoint.take_counters();
        assert!(matches!(
            endpoint.route(now, &meta(now), &datagram),
            Route::Existing(KEY)
        ));
        assert_eq!(endpoint.take_counters(), EndpointCounters::default());
    }

    #[test]
    fn a_1rtt_packet_for_a_known_connection_is_not_counted() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = offer(&mut endpoint, now, &datagram);
        assert_ne!(endpoint.counting_calls, 0, "the Initial is counted");
        let dcid: [u8; 8] = incoming.dcid[..].try_into().unwrap();
        accept_as_key(&mut endpoint, &setup, now, incoming).unwrap();
        endpoint.take_counters();
        endpoint.counting_calls = 0;
        let packet = short_header(dcid, 100);
        assert!(matches!(
            endpoint.route(now, &meta(now), &packet),
            Route::Existing(KEY)
        ));
        assert_eq!(endpoint.take_counters(), EndpointCounters::default());
        assert_eq!(
            endpoint.counting_calls, 0,
            "the hit path does not make a counting call"
        );
    }

    #[test]
    fn a_known_connections_short_header_datagrams_ask_the_list_nothing() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let offered = offer(&mut endpoint, now, &datagram);
        let dcid: [u8; 8] = offered.dcid[..].try_into().unwrap();
        accept_as_key(&mut endpoint, &setup, now, offered).unwrap();
        let query = Arc::new(CountingQuery::default());
        endpoint.set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::asking(0, query.clone()))));
        let packet = short_header(dcid, 100);
        for _ in 0..3 {
            assert!(matches!(
                endpoint.route(now, &meta(now), &packet),
                Route::Existing(KEY)
            ));
        }
        assert_eq!(query.asked(), 0, "the hit path asks nothing");
        incoming(endpoint.route(now, &from_port(now, 40_000), &initial(1200, 8)));
        assert_eq!(
            query.asked(),
            1,
            "an Initial for an unknown connection from a new port"
        );
    }

    #[test]
    fn a_version_negotiation_reply_counts_once() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        let expected = EndpointCounters {
            version_negotiations: 1,
            initials_reserved: 1,
            ..EndpointCounters::default()
        };
        assert_eq!(
            counted(&mut endpoint, now, &unknown_version(1200)),
            expected
        );
    }

    #[test]
    fn a_reset_the_limiter_refuses_counts_the_rate_limit_besides_the_miss() {
        let now = test_epoch();
        let mut endpoint = worker(2, 4);
        let trigger = short_header([6, 1, 2, 3, 4, 5, 6, 7], 100);
        for _ in 0..DEFAULT_REPLY_BURST {
            reply(endpoint.route(now, &meta(now), &trigger));
        }
        let expected = EndpointCounters {
            not_found: 1,
            replies_rate_limited: 1,
            ..EndpointCounters::default()
        };
        assert_eq!(counted(&mut endpoint, now, &trigger), expected);
    }

    #[test]
    fn a_classified_miss_counts_once_whatever_becomes_of_its_reset() {
        let now = test_epoch();
        let none = EndpointCounters::default();
        let cases = [
            (
                "wrong host",
                v2_worker(),
                short_header(v2_cid(0x77_7777, 0, false), 100),
                EndpointCounters {
                    wrong_host: 1,
                    ..none
                },
            ),
            (
                "not found",
                v2_worker(),
                short_header(v2_cid(HOST, 0, false), 100),
                EndpointCounters {
                    not_found: 1,
                    ..none
                },
            ),
            (
                "not found under the byte-0 layout",
                worker(2, 4),
                short_header([6, 1, 2, 3, 4, 5, 6, 7], 100),
                EndpointCounters {
                    not_found: 1,
                    ..none
                },
            ),
        ];
        for (case, mut endpoint, trigger, reason) in cases {
            let built = EndpointCounters {
                stateless_resets: 1,
                ..reason
            };
            assert_eq!(counted(&mut endpoint, now, &trigger), built, "{case}");
            for _ in 1..DEFAULT_REPLY_BURST {
                reply(endpoint.route(now, &meta(now), &trigger));
            }
            let refused = EndpointCounters {
                replies_rate_limited: 1,
                ..reason
            };
            assert_eq!(counted(&mut endpoint, now, &trigger), refused, "{case}");
        }
        // With zero-length IDs, a trigger of 21 bytes parses, and is too short for a reset.
        let zero = EndpointConfig::builder([7; 32])
            .local_cid_len(0)
            .build()
            .unwrap();
        let mut endpoint = Endpoint::new(zero, Some(Setup::default().pair().server));
        let route = endpoint.route(now, &meta(now), &[0x41; 21]);
        assert!(
            matches!(route, Route::Drop(RxDropReason::NotFound)),
            "{route:?}"
        );
        let not_found = EndpointCounters {
            not_found: 1,
            ..none
        };
        assert_eq!(endpoint.take_counters(), not_found);
    }

    #[test]
    fn take_counters_returns_the_counts_and_starts_again_from_zero() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        endpoint.route(now, &meta(now), b"junk");
        assert_eq!(endpoint.take_counters().malformed, 1);
        assert_eq!(endpoint.take_counters(), EndpointCounters::default());
    }

    #[test]
    fn each_route_drop_counts_under_its_reason() {
        let now = test_epoch();
        let none = EndpointCounters::default();
        let mut client_endpoint = Endpoint::new(Setup::default().pair().endpoint, None);
        // A Handshake packet lacks the token length that follows an Initial's connection IDs.
        let mut handshake_packet = initial(1200, 8);
        handshake_packet[0] = 0xe0;
        handshake_packet.remove(23);
        let cases = [
            (
                "malformed",
                server(&Setup::default()),
                b"junk".to_vec(),
                EndpointCounters {
                    malformed: 1,
                    ..none
                },
            ),
            (
                "a Handshake packet for an unknown connection",
                server(&Setup::default()),
                handshake_packet,
                EndpointCounters {
                    unknown_connection: 1,
                    ..none
                },
            ),
            (
                "short Initial",
                server(&Setup::default()),
                initial(1199, 8),
                EndpointCounters {
                    short_initial: 1,
                    ..one_initial(Version::V1)
                },
            ),
            (
                "unsupported version",
                server(&Setup::default()),
                unknown_version(1199),
                EndpointCounters {
                    unsupported_version: 1,
                    initials_reserved: 1,
                    ..none
                },
            ),
            (
                "other worker",
                worker(2, 4),
                short_header([1, 1, 2, 3, 4, 5, 6, 7], 100),
                EndpointCounters {
                    other_worker: 1,
                    ..none
                },
            ),
        ];
        for (case, mut endpoint, datagram, expected) in cases {
            assert_eq!(counted(&mut endpoint, now, &datagram), expected, "{case}");
        }
        let not_listening = EndpointCounters {
            not_listening: 1,
            ..none
        };
        assert_eq!(
            counted(&mut client_endpoint, now, &initial(1200, 8)),
            not_listening,
            "a client endpoint does not count the Initial"
        );
    }

    #[test]
    fn each_stateless_reply_counts_under_its_kind() {
        let now = test_epoch();
        let none = EndpointCounters::default();
        let reset = short_header([6, 1, 2, 3, 4, 5, 6, 7], 100);
        assert_eq!(
            counted(&mut worker(2, 4), now, &reset),
            EndpointCounters {
                not_found: 1,
                stateless_resets: 1,
                ..none
            }
        );
        assert_eq!(
            counted(&mut health_checked(b"health"), now, b"health"),
            EndpointCounters {
                health_checks: 1,
                ..none
            }
        );
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = offer(&mut endpoint, now, &datagram);
        endpoint
            .refuse(now, incoming, TransportErrorCode::CONNECTION_REFUSED)
            .unwrap();
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                refusals: 1,
                ..none
            }
        );
        let refused = offer(&mut endpoint, now, &datagram);
        let shed = offer(&mut endpoint, now, &datagram);
        endpoint.refuse_by_negotiation(now, refused).unwrap();
        endpoint.shed_by_negotiation(now, shed).unwrap();
        assert_eq!(
            endpoint.take_counters(),
            EndpointCounters {
                version_negotiations: 2,
                ..none
            }
        );
    }

    #[test]
    fn refusals_the_limiter_refuses_count_as_rate_limited() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incomings: [Incoming; 3] =
            std::array::from_fn(|_| offer(&mut endpoint, now, &datagram));
        for _ in 0..DEFAULT_REPLY_BURST {
            reply(endpoint.route(now, &meta(now), &unknown_version(1200)));
        }
        endpoint.take_counters();
        let [first, second, third] = incomings;
        assert!(
            endpoint
                .refuse(now, first, TransportErrorCode::CONNECTION_REFUSED)
                .is_none()
        );
        assert!(endpoint.refuse_by_negotiation(now, second).is_none());
        assert!(endpoint.shed_by_negotiation(now, third).is_none());
        let expected = EndpointCounters {
            replies_rate_limited: 3,
            ..EndpointCounters::default()
        };
        assert_eq!(endpoint.take_counters(), expected);
    }

    #[test]
    fn a_client_the_gate_refuses_counts_a_rejected_attempt_and_a_negotiation() {
        let now = test_epoch();
        let setup = Setup::default();
        let (mut endpoint, _) = gated(&setup, true);
        let (_, datagram) = client(&setup, now);
        let expected = EndpointCounters {
            gate_refusals: 1,
            version_negotiations: 1,
            ..one_initial(Version::V1)
        };
        assert_eq!(counted(&mut endpoint, now, &datagram), expected);
    }

    #[test]
    fn client_initials_count_by_version_before_any_check() {
        let now = test_epoch();
        let mut endpoint = server(&Setup::default());
        for version in INITIAL_VERSIONS {
            let counters = counted(&mut endpoint, now, &of_version(initial(1200, 8), version));
            assert_eq!(
                counters.initials,
                one_initial(version).initials,
                "{version:?}"
            );
            assert_eq!(counters.initials_of(version), Some(1), "{version:?}");
            assert_eq!(
                (counters.initials_unknown, counters.initials_reserved),
                (0, 0),
                "{version:?}"
            );
        }
        let unknown = counted(
            &mut endpoint,
            now,
            &of_version(initial(1200, 8), Version(0x1234_5678)),
        );
        assert_eq!(
            (unknown.initials_unknown, unknown.initials_reserved),
            (1, 0)
        );
        assert_eq!(unknown.initials_of(Version(0x1234_5678)), None);
        for reserved in [0x0a0a_0a0a, 0xfafa_fafa, 0x1a2a_3a4a] {
            let counters = counted(
                &mut endpoint,
                now,
                &of_version(initial(1200, 8), Version(reserved)),
            );
            let counted_as = (counters.initials_unknown, counters.initials_reserved);
            assert_eq!(counted_as, (0, 1), "{reserved:#x}");
        }
        // mvfst reads only the form bit, the type bits and the invariant fields, so an Initial
        // without the fixed bit or with too short a Destination Connection ID counts too.
        let mut no_fixed_bit = initial(1200, 8);
        no_fixed_bit[0] = 0x80;
        for counts in [no_fixed_bit, initial(1200, 4)] {
            let counters = counted(&mut endpoint, now, &counts);
            assert_eq!(counters.initials, one_initial(Version::V1).initials);
        }
        let mut handshake = initial(1200, 8);
        handshake[0] = 0xe0;
        let mut zero_rtt = initial(1200, 8);
        zero_rtt[0] = 0xd0;
        let mut long_dcid = initial(1200, 8);
        long_dcid[5] = 21;
        let truncated = initial(1200, 8)[..14].to_vec();
        for (case, datagram) in [
            ("Handshake", handshake),
            ("0-RTT", zero_rtt),
            ("a 21-byte ID", long_dcid),
            ("without a Source Connection ID", truncated),
        ] {
            let counters = counted(&mut endpoint, now, &datagram);
            assert_eq!(counters.initials, [0; INITIAL_VERSIONS.len()], "{case}");
            assert_eq!(
                (counters.initials_unknown, counters.initials_reserved),
                (0, 0),
                "{case}"
            );
        }
    }

    #[test]
    fn initials_from_a_blocked_port_or_to_a_client_are_not_counted() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        endpoint.set_src_port_blocklist(Some(Arc::new(SrcPortBlocklist::new(1024, []))));
        endpoint.route(now, &from_port(now, 80), &initial(1200, 8));
        assert_eq!(endpoint.take_counters(), EndpointCounters::default());

        let mut client_endpoint = Endpoint::new(setup.pair().endpoint, None);
        connect_to_server(&mut client_endpoint, &setup, now, 1);
        let cid = *client_endpoint.routes.keys().next().unwrap();
        let mut datagram = initial(1200, u8::try_from(cid.len()).unwrap());
        datagram[6..6 + cid.len()].copy_from_slice(&cid);
        assert!(matches!(
            client_endpoint.route(now, &meta(now), &datagram),
            Route::Existing(_)
        ));
        let mut handshake_id = EndpointCounters::default();
        handshake_id.cid_draws[0] = 1;
        assert_eq!(client_endpoint.take_counters(), handshake_id);
    }

    #[test]
    fn routing_an_initial_again_counts_its_outcome_but_not_the_initial() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = offer(&mut endpoint, now, &datagram);
        accept_as_key(&mut endpoint, &setup, now, incoming).unwrap();
        endpoint.take_counters();
        assert!(matches!(
            endpoint.route_again(now, &meta(now), &datagram),
            Route::Existing(KEY)
        ));
        assert_eq!(endpoint.take_counters(), EndpointCounters::default());

        let (mut gated, _) = gated(&setup, true);
        reply(gated.route_again(now, &meta(now), &datagram));
        let refused = EndpointCounters {
            gate_refusals: 1,
            version_negotiations: 1,
            ..EndpointCounters::default()
        };
        assert_eq!(gated.take_counters(), refused);
    }

    #[test]
    fn accept_counts_the_packets_and_drops_of_its_datagram() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, datagram) = client(&setup, now);
        let incoming = offer(&mut endpoint, now, &datagram);
        accept_as_key(&mut endpoint, &setup, now, incoming).unwrap();
        let mut accepted = EndpointCounters {
            accept_packets: 1,
            ..EndpointCounters::default()
        };
        accepted.cid_draws[0] = 1;
        assert_eq!(endpoint.take_counters(), accepted);

        let forged = offer(&mut endpoint, now, &initial(1200, 8));
        let error = accept_as_key(&mut endpoint, &setup, now, forged).unwrap_err();
        assert!(matches!(error, AcceptError::Undecryptable), "{error:?}");
        let mut accept_drops = [0; PacketDrop::COUNT];
        accept_drops[PacketDrop::DecryptionErrorInitial.index()] = 1;
        let undecryptable = EndpointCounters {
            accept_drops,
            ..EndpointCounters::default()
        };
        assert_eq!(endpoint.take_counters(), undecryptable);
    }

    #[test]
    fn accept_counts_the_scone_flow_indicator_after_the_first_initial_apart_from_drops() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, mut datagram) = client(&setup, now);
        // The two bytes a SCONE client appends to the datagrams of its first flight.
        datagram.extend_from_slice(&[0xc8, 0x13]);
        let incoming = offer(&mut endpoint, now, &datagram);
        accept_as_key(&mut endpoint, &setup, now, incoming).unwrap();
        let mut accepted = EndpointCounters {
            accept_packets: 1,
            accept_scone_flow_indicators: 1,
            ..EndpointCounters::default()
        };
        accepted.cid_draws[0] = 1;
        assert_eq!(endpoint.take_counters(), accepted);
    }

    #[test]
    fn accept_counts_the_packets_its_datagram_buffered() {
        let mut counters = EndpointCounters::default();
        let summary = RecvSummary {
            packets: 1,
            buffered: 2,
            ..RecvSummary::default()
        };
        counters.count_accept(&summary);
        counters.count_accept(&summary);
        assert_eq!((counters.accept_packets, counters.accept_buffered), (2, 4));
    }

    #[test]
    fn the_accept_counts_stay_at_their_maximum() {
        let full = EndpointCounters {
            accept_packets: u32::MAX,
            accept_drops: [u32::MAX; PacketDrop::COUNT],
            accept_buffered: u32::MAX,
            accept_scone_flow_indicators: u32::MAX,
            ..EndpointCounters::default()
        };
        let mut counters = full;
        let mut summary = RecvSummary {
            packets: 1,
            buffered: 1,
            ..RecvSummary::default()
        };
        summary.count_drop(PacketDrop::DecryptionErrorInitial);
        counters.count_accept(&summary);
        assert_eq!(counters, full);
    }

    /// Returns a 0-RTT packet with the connection IDs of `initial`, a client's first Initial. Its
    /// payload is not encrypted: the buffer reads only the header, and a server without early data
    /// drops it as [`PacketDrop::DecryptionError0Rtt`].
    fn zero_rtt_like(initial: &[u8]) -> Vec<u8> {
        let dcid_len = usize::from(initial[5]);
        let scid_len = usize::from(initial[6 + dcid_len]);
        // The long header form, the fixed bit and the 0-RTT type, then the Initial's version and
        // connection IDs, a Length of 40 and the rest of the packet.
        let mut datagram = vec![0xd0];
        datagram.extend_from_slice(&initial[1..7 + dcid_len + scid_len]);
        datagram.extend_from_slice(&[0x40, 40]);
        datagram.resize(datagram.len() + 40, 0x33);
        datagram
    }

    /// Returns the first datagrams of `count` clients, each with its own connection IDs.
    fn first_datagrams(setup: &Setup, now: Instant, count: u64) -> Vec<Vec<u8>> {
        (0..count)
            .map(|seed| client_seeded(setup, now, 100 + seed).1)
            .collect()
    }

    /// Accepts `incoming` as connection `index`, and returns the endpoint's counters.
    fn accept_early(
        endpoint: &mut Endpoint,
        setup: &Setup,
        now: Instant,
        incoming: Incoming,
        index: u32,
    ) -> EndpointCounters {
        let mut rng = TestRng::new(u64::from(index));
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let key = ConnKey {
            index,
            generation: 1,
        };
        endpoint
            .accept(
                &mut cx,
                key,
                incoming,
                &setup.pair().server,
                ConnOptions::default(),
            )
            .unwrap();
        endpoint.take_counters()
    }

    #[test]
    fn a_21st_connection_id_evicts_the_one_buffered_first() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let initials = first_datagrams(&setup, now, 21);
        let early: Vec<Vec<u8>> = initials
            .iter()
            .map(|initial| zero_rtt_like(initial))
            .collect();
        for datagram in &early[..20] {
            assert!(endpoint.buffer_early(&meta(now), datagram));
        }
        // A second datagram for the first ID does not save it: the ID buffered first goes first.
        assert!(endpoint.buffer_early(&meta(now), &early[0]));
        assert!(endpoint.buffer_early(&meta(now), &early[20]));
        let counters = endpoint.take_counters();
        assert_eq!(
            (
                counters.zero_rtt_buffered,
                counters.zero_rtt_buffered_pruned
            ),
            (22, 1),
            "one ID pruned, with its two datagrams"
        );
        assert_eq!(endpoint.early_datagrams(), 20);
        assert_eq!(
            endpoint.pools.datagrams.spare_buffers(),
            1,
            "the first ID's two buffers went back to the pool, and the 21st ID's datagram took one"
        );
        let last = incoming(endpoint.route(now, &meta(now), &initials[20]));
        let counters = accept_early(&mut endpoint, &setup, now, last, 1);
        assert_eq!(
            counters.accept_drops[PacketDrop::DecryptionError0Rtt.index()],
            1,
            "the 21st ID's datagram is replayed"
        );
        let first = incoming(endpoint.route(now, &meta(now), &initials[0]));
        let counters = accept_early(&mut endpoint, &setup, now, first, 2);
        assert_eq!(
            counters.accept_drops[PacketDrop::DecryptionError0Rtt.index()],
            0,
            "the first ID has nothing to replay"
        );
        assert_eq!(endpoint.early_datagrams(), 19);
    }

    #[test]
    fn an_initial_finds_its_ids_0rtt_held_until_the_endpoint_evicts_the_id() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let initials = first_datagrams(&setup, now, 21);
        let holds = |endpoint: &mut Endpoint, initial: &[u8]| {
            let incoming = incoming(endpoint.route(now, &meta(now), initial));
            endpoint.holds_early(&incoming)
        };
        assert!(!holds(&mut endpoint, &initials[0]), "nothing is kept");
        assert!(endpoint.buffer_early(&meta(now), &zero_rtt_like(&initials[0])));
        assert!(holds(&mut endpoint, &initials[0]), "its 0-RTT is kept");
        assert!(!holds(&mut endpoint, &initials[1]), "another ID's Initial");
        for initial in &initials[1..] {
            assert!(endpoint.buffer_early(&meta(now), &zero_rtt_like(initial)));
        }
        assert!(
            !holds(&mut endpoint, &initials[0]),
            "the 21st ID evicted the first"
        );
        assert!(holds(&mut endpoint, &initials[20]));
    }

    #[test]
    fn an_endpoint_keeps_at_most_20_datagrams_for_each_of_20_connection_ids() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let initials = first_datagrams(&setup, now, 25);
        for initial in &initials {
            let datagram = zero_rtt_like(initial);
            for _ in 0..25 {
                assert!(endpoint.buffer_early(&meta(now), &datagram));
            }
        }
        assert_eq!(endpoint.early_datagrams(), 400);
        let held: Vec<usize> = initials
            .iter()
            .map(|initial| endpoint.early_datagrams_of(&initial[6..6 + usize::from(initial[5])]))
            .collect();
        let mut expected = vec![0; 5];
        expected.resize(25, 20);
        assert_eq!(held, expected, "20 for each of the 20 newest IDs");
        let counters = endpoint.take_counters();
        assert_eq!(
            (
                counters.zero_rtt_buffered,
                counters.zero_rtt_buffered_pruned
            ),
            (500, 5),
            "the datagrams past an ID's 20 are dropped without a count"
        );
    }

    #[test]
    fn only_a_server_endpoint_takes_0rtt_packets_and_only_of_its_versions() {
        let now = test_epoch();
        let setup = Setup::default();
        let early = zero_rtt_like(&client(&setup, now).1);
        let mut handshake = early.clone();
        // The long header form, the fixed bit and the Handshake type.
        handshake[0] = 0xe0;
        let mvfst = Setup {
            client_versions: vec![Version::MVFST],
            ..Setup::default()
        };
        let other_version = zero_rtt_like(&client(&mvfst, now).1);
        let mut endpoint = server(&setup);
        assert!(
            !endpoint.buffer_early(&meta(now), &handshake),
            "a Handshake packet"
        );
        assert!(
            !endpoint.buffer_early(&meta(now), &other_version),
            "a version the server does not take"
        );
        let mut client_endpoint = Endpoint::new(setup.pair().endpoint, None);
        assert!(
            !client_endpoint.buffer_early(&meta(now), &early),
            "a client endpoint"
        );
        assert_eq!(
            (
                endpoint.early_datagrams(),
                client_endpoint.early_datagrams()
            ),
            (0, 0)
        );
        assert!(endpoint.buffer_early(&meta(now), &early), "a 0-RTT packet");
    }

    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn a_panic_while_a_kept_datagram_is_fed_to_a_new_connection_leaves_no_route_to_it() {
        use std::panic::AssertUnwindSafe;
        use std::panic::catch_unwind;

        use rustls::server::ClientHello;
        use rustls::server::ResolvesServerCert;
        use rustls::sign::CertifiedKey;

        /// A certificate resolver that panics, as an application's may.
        #[derive(Debug)]
        struct PanickingResolver;

        impl ResolvesServerCert for PanickingResolver {
            fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
                panic!("an application bug in a certificate resolver");
            }
        }

        let now = test_epoch();
        // A post-quantum ClientHello takes two Initials. The rest of it comes behind a kept
        // 0-RTT packet, so the server calls its certificate resolver as it reads the kept datagram.
        let setup = Setup {
            pq: true,
            ..Setup::default()
        };
        let (rustls_server, rustls_client) = setup.rustls();
        let mut tls = rustls::ServerConfig::clone(&rustls_server);
        tls.cert_resolver = Arc::new(PanickingResolver);
        let config = setup.pair_with(Arc::new(tls).into(), rustls_client.into());
        let mut endpoint = Endpoint::new(config.endpoint, Some(config.server.clone()));
        let (mut conn, first) = client(&setup, now);
        let second = next_datagram(&mut conn, now);
        let kept = [zero_rtt_like(&first), second.clone()].concat();
        let incoming = incoming(endpoint.route(now, &meta(now), &first));
        assert!(endpoint.buffer_early(&meta(now), &kept));
        let mut rng = TestRng::new(2);
        let mut cx = Inputs {
            now,
            unix_now: unix_now(),
            rng: &mut rng,
        };
        let accepted = catch_unwind(AssertUnwindSafe(|| {
            endpoint.accept(
                &mut cx,
                KEY,
                incoming,
                &config.server,
                ConnOptions::default(),
            )
        }));
        assert!(accepted.is_err(), "the resolver panics");
        // The driver frees the attempt's key, so the client's next Initial starts a new attempt.
        assert_eq!(endpoint.route_count(), 0);
        let route = endpoint.route(now, &meta(now), &second);
        assert!(
            matches!(route, Route::Accept(_)),
            "the second Initial goes to a new attempt: {route:?}"
        );
    }

    #[test]
    fn an_initial_that_does_not_open_leaves_the_datagrams_kept_for_its_id() {
        let now = test_epoch();
        let setup = Setup::default();
        let mut endpoint = server(&setup);
        let (_, initial) = client(&setup, now);
        let dcid = &initial[6..6 + usize::from(initial[5])];
        // Past the header and the header protection sample, so only the packet's AEAD fails.
        let mut forged = initial.clone();
        forged[100] ^= 0xff;
        assert!(endpoint.buffer_early(&meta(now), &zero_rtt_like(&initial)));
        // Anyone can forge an Initial for an ID whose 0-RTT came first, so one that does not open
        // takes nothing.
        let incoming = offer(&mut endpoint, now, &forged);
        let error = accept_as_key(&mut endpoint, &setup, now, incoming).unwrap_err();
        assert!(matches!(error, AcceptError::Undecryptable), "{error:?}");
        assert_eq!(
            endpoint.early_datagrams_of(dcid),
            1,
            "the datagram stays kept"
        );
        let incoming = offer(&mut endpoint, now, &initial);
        accept_as_key(&mut endpoint, &setup, now, incoming).unwrap();
        let counters = endpoint.take_counters();
        assert_eq!(
            counters.accept_drops[PacketDrop::DecryptionError0Rtt.index()],
            1,
            "the client's own Initial is fed the kept datagram"
        );
        assert_eq!(endpoint.early_datagrams(), 0);
    }
}
