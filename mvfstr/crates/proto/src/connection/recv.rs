/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Packet processing, from received datagrams to the ACK decision made once per batch.
//!
//! A datagram's coalesced packets have their header protection removed, are decrypted, have their
//! packet numbers decoded and duplicates dropped, and have their frames dispatched with per-space
//! legality. A packet whose keys have not arrived is buffered until they do. The TLS glue is here
//! too: CRYPTO in and out, key installation and discard.

use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_crypto::PacketKey;
use mvfstr_crypto::TOKEN_SALT_LEN;
use mvfstr_crypto::unprotect_header;
use mvfstr_tls::KeyChange;
use mvfstr_tls::TlsError;
use mvfstr_tls::app_token;
use mvfstr_tls::app_token::TicketInputs;
use mvfstr_wire::AckForm;
use mvfstr_wire::AckFrame;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::FrameError;
use mvfstr_wire::FrameKind;
use mvfstr_wire::Frames;
use mvfstr_wire::Header;
use mvfstr_wire::PacketType;
use mvfstr_wire::ResetToken;
use mvfstr_wire::RetryHeader;
use mvfstr_wire::SconeHeader;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::TimestampRules;
use mvfstr_wire::TransportErrorCode;
use mvfstr_wire::TransportParameters;
use mvfstr_wire::VarInt;
use mvfstr_wire::Version;
use mvfstr_wire::VersionNegotiation;
use mvfstr_wire::decode_packet_number;

use super::ConnError;
use super::Connection;
use super::MAX_CRYPTO_BUFFER;
use super::MIN_DATAGRAM;
use super::PeerChanges;
use super::PeerParams;
use super::RetryState;
use super::State;
use super::bump;
use super::key_update::KeyPhases;
use super::key_update::ReadKey;
use super::level_space;
use super::on_ack_or_loss;
use super::on_losses;
use super::params;
use super::recovery_config;
use crate::AlpnPolicy;
use crate::CloseReason;
use crate::ConnEvent;
use crate::Initiator;
use crate::PacketDrop;
use crate::Prioritizer;
use crate::Random;
use crate::RecvSummary;
use crate::RxDatagram;
use crate::RxMeta;
use crate::RxTime;
#[cfg(feature = "rustls")]
use crate::TlsInfo;
use crate::cc::AckEvent;
use crate::cc::AckPart;
use crate::endpoint::MIN_RESET;
use crate::recovery::LossRecovery;
use crate::recovery::Space;
use crate::recovery::sent::PacketEvent;
use crate::recovery::sent::SentFlags;
use crate::sources::AckRun;
use crate::sources::AckedRun;
use crate::sources::LossCause;
use crate::sources::StagedRun;
use crate::streams::conn::StreamState;
use crate::streams::recv_buf::RecvError;
use crate::tap::AckFacts;
use crate::tap::AckTap;
use crate::tap::AckWriter;
use crate::tap::Cx;
use crate::tap::Join;
use crate::tap::Joined;
use crate::tap::NoJoin;
use crate::tap::NoTap;
use crate::tap::RecvTsStage;
#[cfg(feature = "ack-samples")]
use crate::tap::SampleTap;
use crate::tap::TapBuf;
use crate::tap::encoding;
use crate::tap::mask;
use crate::token::NEW_TOKEN_LEN;

/// The TLS no_application_protocol alert (RFC 9001).
const NO_APPLICATION_PROTOCOL: u8 = 120;
/// The Key Phase bit of a short header's first byte (RFC 9000).
const KEY_PHASE_BIT: u8 = 0x04;
/// The most per-packet amplification grants one datagram earns: mvfst's server processes at most
/// five packets of a datagram (kMaxNumCoalescedPackets).
const DATAGRAM_GRANTS: u64 = 5;

/// Why a packet did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unopened {
    /// The keys are missing, or header protection could not be removed.
    Header,
    /// The AEAD rejected it: it failed authentication.
    Aead,
}

/// What the frames of one packet were, for the ACK decision and path handling.
#[derive(Clone, Copy, Debug)]
struct Received {
    ack_eliciting: bool,
    /// Only probing frames: PADDING, PATH_CHALLENGE, PATH_RESPONSE and NEW_CONNECTION_ID.
    probing: bool,
    /// The data of the packet's last PATH_CHALLENGE.
    challenge: Option<[u8; 8]>,
}

/// The header fields of one packet, copied out of the datagram so it can be decrypted in place.
#[derive(Clone, Copy, Debug)]
struct PacketInfo {
    ty: PacketType,
    long: bool,
    dcid: ConnectionId,
    scid: ConnectionId,
    pn_offset: usize,
    len: usize,
    version_ok: bool,
    /// Whether an Initial header carries a token.
    token: bool,
}

impl<P: Prioritizer> Connection<P> {
    /// Processes one receive batch and the buffered packets that it makes processable, then
    /// publishes the STREAM bytes that they carried.
    pub(super) fn receive(
        &mut self,
        now: Instant,
        datagrams: &mut [RxDatagram<'_>],
        mut tap: Option<&mut TapBuf>,
    ) -> RecvSummary {
        let mut summary = RecvSummary::default();
        for datagram in datagrams.iter_mut() {
            let len = datagram.data.len() as u64;
            if datagram.meta.src == self.remote {
                self.path.received += len;
            } else {
                self.credit_received(datagram.meta.src, len);
            }
            self.stats.recv_bytes += len;
            // As RFC 9000 requires, a client takes packets only from the server's address, and a
            // peer does not migrate before the handshake is confirmed. A server also refuses a move
            // to a source port the endpoint blocks.
            if self.state == State::Drained {
                summary.count_drop(self.closed_drop());
                continue;
            }
            if datagram.meta.src != self.remote {
                if self.side == Side::Client || !self.handshake.confirmed {
                    summary.count_drop(PacketDrop::PeerAddressChange);
                    continue;
                }
                if self
                    .src_ports
                    .as_ref()
                    .is_some_and(|ports| ports.refuses(datagram.meta.src.port()))
                {
                    summary.count_drop(PacketDrop::InvalidSrcPort);
                    continue;
                }
            }
            self.recv_datagram(
                now,
                datagram.meta,
                datagram.data,
                &mut summary,
                tap.as_deref_mut(),
            );
        }
        self.replay_buffered(now, &mut summary, tap);
        self.sources.streams.flush_received();
        summary.tls_due = self.tls_due();
        self.decide_acks(now);
        summary
    }

    /// Opens the buffered packets whose keys a TLS host's step installed, as a batch of their own,
    /// and publishes their STREAM bytes.
    pub(super) fn replay_after_tls(&mut self, now: Instant, tap: Option<&mut TapBuf>) {
        let mut summary = RecvSummary::default();
        self.replay_buffered(now, &mut summary, tap);
        self.sources.streams.flush_received();
        self.counters.count_replay(&summary);
        if summary.packets > 0 {
            self.decide_acks(now);
        }
    }

    /// Makes the ACK decision, once per batch, after every packet in it (RFC 9000).
    fn decide_acks(&mut self, now: Instant) {
        let policy = self.config.ack_policy();
        // The timer fires up to one granularity late, which the advertised max_ack_delay,
        // rounded up to whole milliseconds, absorbs.
        let longest = policy.max_ack_delay.saturating_sub(super::GRANULARITY);
        let delay = if policy.rtt_timer {
            (self.recovery.rtt().smoothed() / 4)
                .max(super::GRANULARITY)
                .min(longest)
        } else {
            longest
        };
        for (space, ack) in self.sources.ack.iter_mut().enumerate() {
            if !self.spaces[space].discarded {
                ack.decide(now, &policy, delay);
            }
        }
    }

    /// Processes the packets of one datagram, in order.
    fn recv_datagram(
        &mut self,
        now: Instant,
        meta: &RxMeta,
        data: &mut [u8],
        summary: &mut RecvSummary,
        mut tap: Option<&mut TapBuf>,
    ) {
        // A Retry is the whole datagram (RFC 9000). A client can follow only one, and only before
        // it processes a packet from the server, so only then is the header read for one.
        let retry_followable =
            self.side == Side::Client && self.stats.recv_packets == 0 && self.retry.is_none();
        #[cfg(test)]
        if retry_followable {
            self.retry_probes += 1;
        }
        if retry_followable
            && let Ok(Header::Retry(retry)) = Header::parse(data, self.local_cid.len())
        {
            if !self.recv_retry(now, &retry, &data[..retry.packet_len()], tap) {
                summary.count_drop(PacketDrop::UnexpectedRetry);
            }
            return;
        }
        // Version Negotiation can matter only to a client that has not processed a packet; for
        // anyone else the datagram goes on, and may be a stateless reset.
        if self.side == Side::Client
            && self.stats.recv_packets == 0
            && let Ok(Header::VersionNegotiation(vn)) = Header::parse(data, self.local_cid.len())
        {
            if !self.recv_version_negotiation(&vn) {
                summary.count_drop(PacketDrop::InvalidPacketVn);
            }
            return;
        }
        let datagram_len = data.len();
        // Copied before decryption in place overwrites it.
        let trailer = data
            .last_chunk::<{ ResetToken::LEN }>()
            .filter(|_| datagram_len >= MIN_RESET)
            .map(|tail| ResetToken(*tail));
        let processed = summary.packets;
        let granted = self.path.granted;
        let mut offset = 0;
        let mut first_dcid = None;
        while offset < data.len() {
            let Some(info) = self.parse(&data[offset..]) else {
                match self.unparsed(&data[offset..], offset > 0, summary) {
                    Some(skip) => {
                        offset += skip;
                        continue;
                    }
                    None => break,
                }
            };
            let packet = &mut data[offset..offset + info.len];
            offset += info.len;
            // Later packets for another connection ID are ignored (RFC 9000).
            if *first_dcid.get_or_insert(info.dcid) != info.dcid {
                summary.count_drop(PacketDrop::ParseErrorDcid);
                continue;
            }
            self.recv_packet(
                now,
                meta,
                datagram_len,
                packet,
                info,
                summary,
                tap.as_deref_mut(),
            );
        }
        if !self.path.validated {
            let most = granted.saturating_add(DATAGRAM_GRANTS * u64::from(self.path.grant));
            self.path.granted = self.path.granted.min(most);
        }
        // A datagram whose packets could not be processed may be a stateless reset (RFC 9000) if
        // it ends in the token of a peer ID this connection sends with and comes from the address
        // it sends to under that ID.
        if summary.packets == processed
            && let Some(trailer) = trailer
            && self.peer_tokens().contains(&Some((meta.src, trailer)))
        {
            self.enter_draining(now, CloseReason::Silent, Initiator::StatelessReset);
        }
    }

    /// Handles a Version Negotiation packet. A client abandons the attempt when the packet answers
    /// its first Initial and does not list any version it offered; it discards one that lists the
    /// version in use, comes after any other packet was processed, or does not echo its connection
    /// IDs. A server ignores it. Returns whether the connection was abandoned.
    fn recv_version_negotiation(&mut self, vn: &VersionNegotiation<'_>) -> bool {
        let answers_first_initial = self.side == Side::Client
            && self.state == State::Open
            && self.stats.recv_packets == 0
            && self.retry.is_none()
            && vn.dcid() == &self.local_cid[..]
            && vn.scid() == &self.original_dcid[..];
        if !answers_first_initial || vn.versions().any(|version| version == self.version) {
            return false;
        }
        self.push_event(ConnEvent::Closed {
            reason: CloseReason::NoCommonVersion,
            initiator: Initiator::Peer,
        });
        self.drained();
        true
    }

    /// Follows the first Retry that answers a client's first Initial (RFC 9000): one before any
    /// packet from the server, with a valid integrity tag (RFC 9001), a new Source Connection ID
    /// and a token. The Initial goes again, to that ID, under keys derived from it and with the
    /// token; 0-RTT data goes again too. What was sent before leaves loss recovery without
    /// counting as lost, and congestion control starts over. Returns whether the Retry was
    /// followed; any other is discarded.
    fn recv_retry(
        &mut self,
        now: Instant,
        retry: &RetryHeader<'_>,
        packet: &[u8],
        tap: Option<&mut TapBuf>,
    ) -> bool {
        let Ok(scid) = ConnectionId::new(retry.scid()) else {
            return false;
        };
        let follows = self.state == State::Open
            && self.retry.is_none()
            && self.stats.recv_packets == 0
            && self.peer_initial_scid.is_none()
            && retry.version() == self.version
            && retry.dcid() == &self.local_cid[..]
            && scid != self.original_dcid
            && !retry.token().is_empty()
            && mvfstr_crypto::verify_retry_integrity(self.version, &self.original_dcid, packet);
        if !follows {
            return false;
        }
        let Ok(keys) = mvfstr_crypto::initial_keys(self.version, &scid, Side::Client) else {
            return false;
        };
        let Self {
            recovery, sources, ..
        } = self;
        for space in [Space::Initial, Space::Data] {
            for packet in recovery.space(space).outstanding() {
                sources.on_packet_event(
                    Some(space),
                    PacketEvent::Lost(packet),
                    LossCause::Detected,
                    None::<&mut AckedRun>,
                );
            }
        }
        let next_pn = Space::ALL.map(|space| self.recovery.space(space).next_pn());
        self.recovery =
            LossRecovery::new(recovery_config(&self.config), Side::Client, now, next_pn)
                .expect("should accept the loss settings of a validated transport config");
        self.restart_congestion();
        let cx = self.tap_cx(now);
        self.app_limited = 0;
        if let Some(buf) = self.tap.app(tap) {
            self.tap.restart(buf, cx, 0);
        }
        self.spaces[Space::Initial.index()].keys = Some(keys);
        self.sources.cids.peer.set_handshake_cid(scid);
        self.peer_changes.mark(PeerChanges::IDS);
        self.retry = Some(Box::new(RetryState {
            token: Bytes::copy_from_slice(retry.token()),
            scid,
        }));
        true
    }

    /// Reads the header of the packet at the front of `data`, or `None` for a malformed header
    /// or a packet type that does not carry frames.
    fn parse(&self, data: &[u8]) -> Option<PacketInfo> {
        let Ok(Header::Protected(header)) = Header::parse(data, self.local_cid.len()) else {
            // A Retry or Version Negotiation that can still matter is read before the packets.
            return None;
        };
        let long = header.version().is_some();
        Some(PacketInfo {
            ty: header.ty(),
            long,
            dcid: ConnectionId::new(header.dcid()).ok()?,
            scid: ConnectionId::new(header.scid()).ok()?,
            pn_offset: header.pn_offset(),
            len: header.packet_len(),
            version_ok: header.version().is_none_or(|v| v == self.version),
            token: !header.token().is_empty(),
        })
    }

    /// Handles the packet at the front of `data` that [`parse`](Self::parse) refused, reading the
    /// header again; `coalesced` is whether a packet came before it in the datagram. Returns the
    /// length of a SCONE packet to skip, or `None` if the datagram ends there; a malformed or
    /// unexpected header ends it, counted as dropped. As mvfst counts them, a server counts a
    /// datagram that ends in exactly the SCONE flow indicator after a packet in
    /// [`RecvSummary::scone_flow_indicators`], not as a drop, and any other long header after the
    /// first packet that does not parse is [`UnexpectedNothing`](PacketDrop::UnexpectedNothing),
    /// unless it starts a SCONE packet.
    #[cold]
    fn unparsed(&self, data: &[u8], coalesced: bool, summary: &mut RecvSummary) -> Option<usize> {
        let long = data.first().is_some_and(|first| first & 0x80 != 0);
        let drop = match Header::parse(data, self.local_cid.len()) {
            Ok(Header::Scone(h)) => return self.skip_scone(h, summary),
            Ok(Header::Retry(_)) => PacketDrop::UnexpectedRetry,
            Ok(Header::VersionNegotiation(_)) => PacketDrop::InvalidPacketVn,
            Ok(Header::UnsupportedVersion(_)) => PacketDrop::InvalidPacketVersion,
            // A SCONE packet cut short counts once, as a long header that does not parse.
            Err(_) if is_scone_start(data) => PacketDrop::ParseErrorLongHeader,
            // A SCONE client ends each datagram of its first flight with the flow indicator
            // (draft-ietf-scone-protocol Section 6.1); mvfst's server counts it apart from drops
            // when it is all that follows a packet.
            Err(_) if coalesced && self.side == Side::Server && data == SCONE_FLOW_INDICATOR => {
                summary.count_flow_indicator();
                return None;
            }
            Err(_) if long && coalesced => PacketDrop::UnexpectedNothing,
            // A header that does not parse, or a connection ID longer than any.
            Ok(Header::Protected(_)) | Err(_) if long => PacketDrop::ParseErrorLongHeader,
            Ok(Header::Protected(_)) | Err(_) => PacketDrop::ParseErrorShortHeader,
        };
        summary.count_drop(drop);
        None
    }

    /// Handles a SCONE packet (draft-ietf-scone-protocol) in a datagram. As mvfst does, an open
    /// connection skips it, without reading its rate signal or checking its connection IDs
    /// against its own, and counts it as neither processed nor dropped, unless a connection ID
    /// is over 20 bytes long: then it counts as a long header that does not parse. Returns its
    /// length while the connection is open. A closing connection ends the datagram there without
    /// a count or its CONNECTION_CLOSE again, and a draining one ends it counted as dropped.
    fn skip_scone(&self, h: SconeHeader<'_>, summary: &mut RecvSummary) -> Option<usize> {
        match self.state {
            State::Open => {
                if h.dcid().len() > ConnectionId::MAX_LEN || h.scid().len() > ConnectionId::MAX_LEN
                {
                    summary.count_drop(PacketDrop::ParseErrorLongHeader);
                }
                Some(h.packet_len())
            }
            State::Closing { .. } => None,
            State::Draining { .. } | State::Drained => {
                summary.count_drop(self.closed_drop());
                None
            }
        }
    }

    /// Processes one packet, or buffers it until its keys arrive.
    #[expect(
        clippy::too_many_arguments,
        reason = "two call sites, the packet's inputs and the batch's outputs"
    )]
    fn recv_packet(
        &mut self,
        now: Instant,
        meta: &RxMeta,
        datagram_len: usize,
        packet: &mut [u8],
        info: PacketInfo,
        summary: &mut RecvSummary,
        mut tap: Option<&mut TapBuf>,
    ) {
        let space = match info.ty {
            PacketType::Initial => Space::Initial,
            PacketType::Handshake => Space::Handshake,
            PacketType::OneRtt => Space::Data,
            // A server reads 0-RTT only with the keys of early data it accepted.
            PacketType::ZeroRtt if self.zero_rtt_read_keys().is_some() => Space::Data,
            PacketType::ZeroRtt => {
                self.recv_unkeyed_zero_rtt(meta, datagram_len, packet, &info, summary);
                return;
            }
        };
        let zero_rtt = info.ty == PacketType::ZeroRtt;
        if let Some(reason) = self.stale(space, datagram_len, &info) {
            summary.count_drop(reason);
            return;
        }
        // Past the integrity limit, packets are not opened and do not prompt the CLOSE again as
        // in other closing periods; only stateless resets may answer (RFC 9001).
        if self.integrity_exceeded {
            summary.count_drop(PacketDrop::IntegrityLimit);
            return;
        }
        if !zero_rtt && !self.can_open(space) {
            let limit = self.config.buffered_packets();
            if self.buffered.push(space, meta, datagram_len, packet, limit) {
                summary.buffered += 1;
            } else {
                summary.count_drop(PacketDrop::MaxBuffered);
            }
            return;
        }
        let (pn, first, read, payload) = match self.decrypt(space, packet, &info) {
            Ok(opened) => opened,
            Err(unopened) => {
                summary.count_drop(match space {
                    _ if zero_rtt => PacketDrop::DecryptionError0Rtt,
                    Space::Initial => PacketDrop::DecryptionErrorInitial,
                    Space::Handshake => PacketDrop::DecryptionErrorHandshake,
                    Space::Data => PacketDrop::DecryptionError,
                });
                if unopened == Unopened::Aead {
                    self.on_auth_failure(now);
                }
                return;
            }
        };
        if self.sources.ack[space.index()].received().is_duplicate(pn) {
            summary.count_drop(PacketDrop::DuplicatePacket);
            bump(&mut self.counters.duplicates);
            return;
        }
        summary.packets += 1;
        self.stats.recv_packets += 1;
        if !self.path.validated && meta.src == self.remote {
            self.path.granted = self.path.granted.saturating_add(u64::from(self.path.grant));
        }
        // The reserved bits, readable once protection is removed, must be zero (RFC 9000).
        let reserved = if info.long { 0x0c } else { 0x18 };
        if first & reserved != 0 {
            self.close_on_error(
                now,
                ConnError::new(TransportErrorCode::PROTOCOL_VIOLATION, "reserved bits set"),
            );
            return;
        }
        if space == Space::Data && !zero_rtt {
            // A 1-RTT packet ends the client's 0-RTT, though a server still reads 0-RTT packets
            // reordered behind it for a while (RFC 9001).
            if self
                .early
                .as_ref()
                .is_some_and(|early| early.discard_at.is_none())
            {
                self.start_zero_rtt_discard(now);
            }
            if let Err(error) = self.on_one_rtt_opened(now, read, pn) {
                self.close_on_error(now, error);
                return;
            }
        }
        if self.peer_initial_scid.is_none() && space == Space::Initial {
            // The client sends to the connection ID the server chose (RFC 9000).
            self.peer_initial_scid = Some(info.scid);
            self.sources.cids.peer.set_handshake_cid(info.scid);
            self.peer_changes.mark(PeerChanges::IDS);
        }
        if matches!(self.state, State::Closing { .. }) {
            self.recv_while_closing(now, payload);
            return;
        }
        match self.recv_frames(now, meta.rx_time, space, &info, payload, tap.as_deref_mut()) {
            Err(error) => self.close_on_error(now, error),
            Ok(received) if self.state == State::Open => {
                self.sources.ack[space.index()].on_packet(
                    pn,
                    received.ack_eliciting,
                    meta.ecn,
                    meta.rx_time,
                );
                if space == Space::Data && !zero_rtt {
                    // Only the highest-numbered non-probing packet moves the connection, as
                    // RFC 9000 requires.
                    let newest = !received.probing
                        && self.largest_non_probing.is_none_or(|largest| pn > largest);
                    if newest {
                        self.largest_non_probing = Some(pn);
                    }
                    self.on_path_packet(
                        now,
                        meta.src,
                        info.dcid,
                        newest,
                        received.challenge,
                        datagram_len,
                    );
                    self.check_retire_bound(now);
                }
                self.idle.base = now;
                self.idle.sent_since_receive = false;
                // A Handshake packet proves that the client received the server's Initial, which
                // validates the address and ends the Initial space (RFC 9000, RFC 9001).
                if self.side == Side::Server && space == Space::Handshake {
                    self.path.validated = true;
                    self.discard_space(Space::Initial, now, tap.as_deref_mut());
                }
            }
            Ok(_) => {}
        }
        // The Handshake keys go once the handshake is confirmed (RFC 9001), but only after the
        // packet that confirmed it: its later frames may repeat Handshake CRYPTO data, and new
        // Handshake data in them must still close the connection, as RFC 9001 requires.
        if self.handshake.confirmed {
            self.discard_space(Space::Handshake, now, tap);
        }
    }

    /// Returns why a packet in `space`, in a datagram of `datagram_len` bytes, is stale and
    /// dropped before it is opened, if it is.
    fn stale(&self, space: Space, datagram_len: usize, info: &PacketInfo) -> Option<PacketDrop> {
        if !info.version_ok {
            return Some(PacketDrop::InvalidPacketVersion);
        }
        if self.spaces[space.index()].discarded {
            return Some(PacketDrop::CipherUnavailable);
        }
        if matches!(self.state, State::Draining { .. } | State::Drained) {
            return Some(self.closed_drop());
        }
        // A server discards an Initial in a datagram below 1,200 bytes (RFC 9000).
        if self.side == Side::Server
            && space == Space::Initial
            && datagram_len < usize::from(MIN_DATAGRAM)
        {
            return Some(PacketDrop::InvalidPacketSize);
        }
        // Once the peer's first Initial set its connection ID, long-header packets from another
        // one are not this peer's (RFC 9000).
        if info.long && self.peer_initial_scid.is_some_and(|scid| scid != info.scid) {
            return Some(PacketDrop::InvalidPacketCid);
        }
        // A server's Initial must not carry a token (RFC 9000).
        if self.side == Side::Client && info.token {
            return Some(PacketDrop::ProtocolViolation);
        }
        None
    }

    /// Returns the reason for a packet dropped because the connection closed, on its side.
    fn closed_drop(&self) -> PacketDrop {
        match self.side {
            Side::Server => PacketDrop::ServerStateClosed,
            Side::Client => PacketDrop::ClientStateClosed,
        }
    }

    /// Returns whether a packet in `space` can be opened now. Each side opens 1-RTT packets only
    /// once its handshake completes, though it may hold the keys earlier (RFC 9001).
    fn can_open(&self, space: Space) -> bool {
        self.has_keys(space) && (space != Space::Data || self.handshake.complete)
    }

    /// Removes header protection and decrypts in place; returns the packet number, the
    /// unprotected first byte, the read keys used and the plaintext payload.
    fn decrypt<'p>(
        &self,
        space: Space,
        packet: &'p mut [u8],
        info: &PacketInfo,
    ) -> Result<(u64, u8, ReadKey, &'p [u8]), Unopened> {
        if info.ty == PacketType::ZeroRtt {
            let keys = self.zero_rtt_read_keys().ok_or(Unopened::Header)?;
            return self.open_with(space, keys, packet, info);
        }
        let keys = self.spaces[space.index()]
            .keys
            .as_ref()
            .ok_or(Unopened::Header)?;
        let pn_len = unprotect_header(keys.remote.header(), packet, info.pn_offset)
            .map_err(|_| Unopened::Header)?;
        let truncated = packet[info.pn_offset..info.pn_offset + pn_len]
            .iter()
            .fold(0u32, |acc, &byte| acc << 8 | u32::from(byte));
        let largest = self.sources.ack[space.index()].received().largest_number();
        let pn = decode_packet_number(largest, truncated, pn_len);
        let hdr_len = info.pn_offset + pn_len;
        let first = packet[0];
        let (read, remote) = match &self.key_phases {
            Some(phases) if space == Space::Data => {
                let read = phases.read_key(first & KEY_PHASE_BIT != 0, pn);
                (
                    read,
                    phases.remote(read, &keys.remote).ok_or(Unopened::Aead)?,
                )
            }
            _ => (ReadKey::Current, &keys.remote),
        };
        let (header, payload) = packet.split_at_mut(hdr_len);
        let plaintext = remote
            .packet()
            .decrypt_in_place(pn, header, payload)
            .map_err(|_| Unopened::Aead)?;
        Ok((pn, first, read, plaintext))
    }

    /// Opens a 0-RTT packet with a server's 0-RTT `keys`.
    fn open_with<'p>(
        &self,
        space: Space,
        keys: &mvfstr_crypto::PacketKeys,
        packet: &'p mut [u8],
        info: &PacketInfo,
    ) -> Result<(u64, u8, ReadKey, &'p [u8]), Unopened> {
        let pn_len = unprotect_header(keys.header(), packet, info.pn_offset)
            .map_err(|_| Unopened::Header)?;
        let truncated = packet[info.pn_offset..info.pn_offset + pn_len]
            .iter()
            .fold(0u32, |acc, &byte| acc << 8 | u32::from(byte));
        let largest = self.sources.ack[space.index()].received().largest_number();
        let pn = decode_packet_number(largest, truncated, pn_len);
        let first = packet[0];
        let (header, payload) = packet.split_at_mut(info.pn_offset + pn_len);
        let plaintext = keys
            .packet()
            .decrypt_in_place(pn, header, payload)
            .map_err(|_| Unopened::Aead)?;
        Ok((pn, first, ReadKey::Current, plaintext))
    }

    /// Returns a server's 0-RTT read keys while it takes 0-RTT packets: from the end of the TLS
    /// output that accepted early data.
    fn zero_rtt_read_keys(&self) -> Option<&mvfstr_crypto::PacketKeys> {
        if self.side != Side::Server || !self.early_data_decided() {
            return None;
        }
        self.early.as_ref()?.keys.as_ref()
    }

    /// Returns whether a server has decided on early data: TLS reports 0-RTT keys, if it accepts,
    /// with or before the Handshake keys.
    fn early_data_decided(&self) -> bool {
        let handshake = &self.spaces[Space::Handshake.index()];
        handshake.keys.is_some() || handshake.discarded
    }

    /// Handles a 0-RTT packet without keys. A server whose TLS may still accept early data keeps
    /// it with the packets waiting for keys, to replay once it has decided; every other such
    /// packet is dropped.
    #[cold]
    fn recv_unkeyed_zero_rtt(
        &mut self,
        meta: &RxMeta,
        datagram_len: usize,
        packet: &[u8],
        info: &PacketInfo,
        summary: &mut RecvSummary,
    ) {
        let pending = self.side == Side::Server
            && !self.early_data_decided()
            && self.tls.may_accept_early_data();
        if !pending {
            summary.count_drop(PacketDrop::DecryptionError0Rtt);
            return;
        }
        if let Some(reason) = self.stale(Space::Data, datagram_len, info) {
            summary.count_drop(reason);
            return;
        }
        if self.integrity_exceeded {
            summary.count_drop(PacketDrop::IntegrityLimit);
            return;
        }
        let limit = self.config.buffered_packets();
        if self
            .buffered
            .push(Space::Data, meta, datagram_len, packet, limit)
        {
            bump(&mut self.counters.buffered_zero_rtt);
        } else {
            summary.count_drop(PacketDrop::MaxBuffered);
        }
    }

    /// Sets when a server drops its 0-RTT keys, at its first opened 1-RTT packet: three PTOs
    /// later, so that 0-RTT packets reordered behind it are still read (RFC 9001).
    #[cold]
    fn start_zero_rtt_discard(&mut self, now: Instant) {
        let at = now + 3 * self.pto_interval();
        if let Some(early) = &mut self.early
            && self.side == Side::Server
        {
            early.discard_at = Some(at);
        }
    }

    /// Counts a packet that failed authentication; past the integrity limit, the connection
    /// closes, as RFC 9001 requires.
    fn on_auth_failure(&mut self, now: Instant) {
        self.auth_failures += 1;
        if self.auth_failures > self.integrity_limit {
            self.integrity_exceeded = true;
            self.close_on_error(
                now,
                ConnError::new(
                    TransportErrorCode::AEAD_LIMIT_REACHED,
                    "more packets failed authentication than the integrity limit allows",
                ),
            );
        }
    }

    /// Handles a 1-RTT packet opened with `read` keys: the peer's key update is followed, and the
    /// previous keys are kept for three PTOs after the first packet under the current ones
    /// (RFC 9001).
    fn on_one_rtt_opened(&mut self, now: Instant, read: ReadKey, pn: u64) -> Result<(), ConnError> {
        let discard_at = if self
            .key_phases
            .as_ref()
            .is_some_and(|phases| phases.sets_discard_time(read))
        {
            #[cfg(test)]
            {
                self.key_discard_times += 1;
            }
            // The first packet in the phase of this endpoint's key update; the peer's is counted
            // once its packet passes the checks below.
            if matches!(read, ReadKey::Current) {
                bump(&mut self.counters.key_updates_succeeded);
            }
            Some(now + 3 * self.pto_interval())
        } else {
            None
        };
        let (Some(phases), Some(keys)) = (
            &mut self.key_phases,
            &mut self.spaces[Space::Data.index()].keys,
        ) else {
            return Ok(());
        };
        match read {
            ReadKey::Previous => {}
            ReadKey::Current => phases.on_received(pn, discard_at),
            ReadKey::Next => {
                // Packets with higher numbers never use older keys (RFC 9001).
                if phases.largest_recv().is_some_and(|largest| pn < largest) {
                    return Err(ConnError::new(
                        TransportErrorCode::KEY_UPDATE_ERROR,
                        "a newer key phase below the largest packet number",
                    ));
                }
                phases.advance(keys, discard_at);
                phases.on_received(pn, discard_at);
                bump(&mut self.counters.key_updates_received);
                bump(&mut self.counters.key_updates_succeeded);
            }
        }
        Ok(())
    }

    /// Dispatches the frames of a decrypted packet that arrived at `rx_time`.
    fn recv_frames(
        &mut self,
        now: Instant,
        rx_time: RxTime,
        space: Space,
        info: &PacketInfo,
        payload: &[u8],
        mut tap: Option<&mut TapBuf>,
    ) -> Result<Received, ConnError> {
        let ty = info.ty;
        let mut received = Received {
            ack_eliciting: false,
            probing: true,
            challenge: None,
        };
        let mut empty = true;
        let mut acks = false;
        let mut frames = Frames::new(payload);
        loop {
            let start = frames.offset();
            let Some(frame) = frames.next() else {
                break;
            };
            let frame = frame.map_err(|e| ConnError {
                code: e.code(),
                frame_type: Some(e.frame_type()),
                reason: e.reason(),
            })?;
            empty = false;
            let kind = frame.kind();
            if !kind.allowed_in(ty) {
                return Err(not_allowed(kind, &payload[start..]));
            }
            received.ack_eliciting |= kind.is_ack_eliciting();
            received.probing &= kind.is_probing();
            match frame {
                Frame::Padding { .. } => {}
                // mvfst tells the application of every PING it reads, in any space
                // (ServerStateMachine.cpp's notifyPingReceived).
                Frame::Ping => self.push_event(ConnEvent::PingReceived),
                Frame::Ack(ack) => {
                    acks = true;
                    self.recv_ack(ack_time(rx_time, now), space, &ack, tap.as_deref_mut())?;
                }
                Frame::Crypto { offset, data } => self.recv_crypto(space, offset, data)?,
                Frame::HandshakeDone => self.recv_handshake_done()?,
                Frame::NewToken { token } => self.recv_new_token(token)?,
                Frame::ConnectionClose {
                    error_code,
                    frame_type,
                    reason,
                } => {
                    let reason = CloseReason::Transport {
                        code: error_code,
                        frame_type: Some(frame_type),
                        reason: Bytes::copy_from_slice(reason),
                    };
                    self.enter_draining(now, reason, Initiator::Peer);
                    return Ok(received);
                }
                Frame::ApplicationClose { error_code, reason } => {
                    let reason = CloseReason::Application {
                        code: crate::AppCode(error_code),
                        reason: Bytes::copy_from_slice(reason),
                    };
                    self.enter_draining(now, reason, Initiator::Peer);
                    return Ok(received);
                }
                Frame::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } => {
                    let srtt = self.recovery.rtt().smoothed();
                    self.sources
                        .streams
                        .on_stream_frame(id, offset.into_inner(), data, fin, now, srtt)
                        .map_err(|e| ConnError {
                            frame_type: Some(frame_type(kind)),
                            ..e
                        })?;
                }
                Frame::MaxStreamData { id, max } => self
                    .sources
                    .streams
                    .on_max_stream_data(id, max.into_inner())
                    .map_err(|e| ConnError {
                        frame_type: Some(frame_type(kind)),
                        ..e
                    })?,
                Frame::StreamDataBlocked { id, .. } => self
                    .sources
                    .streams
                    .on_stream_data_blocked(id)
                    .map_err(|e| ConnError {
                        frame_type: Some(frame_type(kind)),
                        ..e
                    })?,
                Frame::MaxData(max) => self.sources.streams.on_max_data(max.into_inner()),
                Frame::DataBlocked(_) => self.sources.streams.on_data_blocked(),
                Frame::ResetStream {
                    id,
                    error_code,
                    final_size,
                } => {
                    let srtt = self.recovery.rtt().smoothed();
                    self.sources
                        .streams
                        .on_reset_stream(
                            id,
                            crate::AppCode(error_code),
                            final_size.into_inner(),
                            now,
                            srtt,
                        )
                        .map_err(|e| ConnError {
                            frame_type: Some(frame_type(kind)),
                            ..e
                        })?;
                }
                Frame::StopSending { id, error_code } => self.recv_stop_sending(id, error_code)?,
                Frame::MaxStreams { dir, max } => {
                    let available = self
                        .sources
                        .streams
                        .on_max_streams(dir, max.into_inner())
                        .map_err(|e| ConnError {
                            frame_type: Some(frame_type(kind)),
                            ..e
                        })?;
                    if available {
                        self.push_event(ConnEvent::StreamsAvailable { dir });
                    }
                }
                Frame::NewConnectionId {
                    seq,
                    retire_prior_to,
                    cid,
                    reset_token,
                } => {
                    // The frame may retire IDs and give a path another one even when it then fails.
                    self.peer_changes.mark(PeerChanges::IDS_AND_RETIRED);
                    self.sources
                        .cids
                        .peer
                        .on_new(
                            seq.into_inner(),
                            retire_prior_to.into_inner(),
                            cid,
                            reset_token,
                        )
                        .map_err(|e| ConnError {
                            frame_type: Some(frame_type(kind)),
                            ..e
                        })?;
                }
                Frame::RetireConnectionId { .. } if ty == PacketType::ZeroRtt => {
                    // RFC 9000 leaves the frame in 0-RTT to the server, which refuses it as it
                    // refuses the other frames a client cannot send there.
                    return Err(ConnError {
                        code: TransportErrorCode::PROTOCOL_VIOLATION,
                        frame_type: Some(frame_type(kind)),
                        reason: "frame not allowed in this packet type",
                    });
                }
                Frame::RetireConnectionId { seq } => {
                    let local = &mut self.sources.cids.local;
                    let exhausted = local.exhausted();
                    let retired =
                        local
                            .retire(seq.into_inner(), &info.dcid)
                            .map_err(|e| ConnError {
                                frame_type: Some(frame_type(kind)),
                                ..e
                            })?;
                    if let Some(cid) = retired {
                        self.endpoint_events
                            .push_back(crate::EndpointEvent::RetiredLocalCid { cid });
                        if !exhausted && self.sources.cids.local.exhausted() {
                            self.endpoint_events
                                .push_back(crate::EndpointEvent::CidExhausted);
                        }
                        self.issue_cids();
                    }
                }
                Frame::PathChallenge(data) => received.challenge = Some(data),
                Frame::PathResponse(data) => self.on_path_response(now, data, tap.as_deref_mut()),
                Frame::StreamsBlocked { .. } => {}
                Frame::ResetStreamAt {
                    id,
                    error_code,
                    final_size,
                    reliable_size,
                } => {
                    // An endpoint takes RESET_STREAM_AT only once it advertised reset_stream_at.
                    if !self.config.reset_stream_at() {
                        return Err(ConnError {
                            code: TransportErrorCode::PROTOCOL_VIOLATION,
                            frame_type: Some(frame_type(kind)),
                            reason: "RESET_STREAM_AT without reset_stream_at",
                        });
                    }
                    let srtt = self.recovery.rtt().smoothed();
                    self.sources
                        .streams
                        .on_reset_stream_at(
                            id,
                            crate::AppCode(error_code),
                            final_size.into_inner(),
                            reliable_size.into_inner(),
                            now,
                            srtt,
                        )
                        .map_err(|e| ConnError {
                            frame_type: Some(frame_type(kind)),
                            ..e
                        })?;
                }
                Frame::Datagram { data, with_length } => {
                    // RFC 9221: a DATAGRAM frame must fit the max_datagram_frame_size advertised,
                    // and an endpoint that did not advertise one refuses every DATAGRAM frame.
                    // The frame is measured as received, since its Length field may take more
                    // bytes than its value needs.
                    if (frames.offset() - start) as u64 > self.config.max_datagram_frame_size() {
                        return Err(ConnError {
                            code: TransportErrorCode::PROTOCOL_VIOLATION,
                            frame_type: Some(VarInt::from_u32(if with_length {
                                0x31
                            } else {
                                0x30
                            })),
                            reason: "DATAGRAM frame above max_datagram_frame_size",
                        });
                    }
                    self.datagrams_received.push(data);
                    self.push_event(ConnEvent::DatagramsReadable);
                }
            }
        }
        // A packet must hold at least one frame (RFC 9000).
        if empty {
            return Err(ConnError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "packet without frames",
            ));
        }
        // ACK, PADDING and CONNECTION_CLOSE are the frames that are not ack-eliciting, and a
        // CONNECTION_CLOSE returns above.
        if acks && !received.ack_eliciting && ty == PacketType::OneRtt {
            bump(&mut self.counters.ack_only_received);
        }
        Ok(received)
    }

    /// Handles a packet received while closing: it only prompts the CLOSE again, unless it
    /// carries the peer's CONNECTION_CLOSE, which starts draining.
    fn recv_while_closing(&mut self, now: Instant, payload: &[u8]) {
        for frame in Frames::new(payload).map_while(Result::ok) {
            let reason = match frame {
                Frame::ConnectionClose {
                    error_code,
                    frame_type,
                    reason,
                } => CloseReason::Transport {
                    code: error_code,
                    frame_type: Some(frame_type),
                    reason: Bytes::copy_from_slice(reason),
                },
                Frame::ApplicationClose { error_code, reason } => CloseReason::Application {
                    code: crate::AppCode(error_code),
                    reason: Bytes::copy_from_slice(reason),
                },
                _ => continue,
            };
            self.enter_draining(now, reason, Initiator::Peer);
            return;
        }
        self.on_packet_while_closing();
    }

    /// Processes an ACK frame that arrived at `ack_time`: newly acknowledged and lost packets go
    /// back to the sources that sent their frames. Loss detection runs as of that time too; a
    /// loss that falls due before the batch is processed sets a loss time `next_deadline`
    /// already reports. With an ACK bit or a stream bit of the mask set, the frame writes its
    /// groups into `tap`; a frame that fails leaves none. It stays out of line, so that the loop over a
    /// packet's frames does not carry its state.
    #[inline(never)]
    fn recv_ack(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        tap: Option<&mut TapBuf>,
    ) -> Result<(), ConnError> {
        if ack.form() != AckForm::Plain {
            return self.recv_ack_form(ack_time, space, ack, tap);
        }
        self.apply_ack(ack_time, space, ack, tap)
    }

    /// Processes an ACK frame of one of mvfst's forms: checks it as [`check_ack_form`] says,
    /// applies its ranges as a plain ACK's, and then counts its receive timestamps. With the
    /// RecvTs bit set, it goes on as [`recv_ack_stamped`] says.
    ///
    /// [`check_ack_form`]: Self::check_ack_form
    /// [`recv_ack_stamped`]: Self::recv_ack_stamped
    #[inline(never)]
    fn recv_ack_form(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        tap: Option<&mut TapBuf>,
    ) -> Result<(), ConnError> {
        if self.tap.mask() & mask::RECV_TS != 0
            && let Some(buf) = tap
        {
            return self.recv_ack_stamped(ack_time, space, ack, buf);
        }
        let timestamps = self.check_ack_form(space, ack, |_, _| {})?;
        self.apply_ack(ack_time, space, ack, tap)?;
        if timestamps > 0 {
            self.counters.add_ack_timestamps(ack.form(), timestamps);
        }
        Ok(())
    }

    /// Processes an ACK frame of one of mvfst's forms as [`recv_ack_form`](Self::recv_ack_form)
    /// does with the RecvTs bit set: when the connection maps the frame's receive timestamps, the
    /// tracked packets it newly acknowledges with one write a RecvTs group into `buf`, after its
    /// AckFrame and AckSample groups and before its stream groups.
    #[inline(never)]
    fn recv_ack_stamped(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        buf: &mut TapBuf,
    ) -> Result<(), ConnError> {
        let form = ack.form();
        let mut stage = buf.take_recv_ts(ack.largest().into_inner(), recv_ts_encoding(form));
        let result = match self.check_ack_form(space, ack, |pn, ts| stage.decoded(pn, ts)) {
            Err(error) => Err(error),
            Ok(0) => self
                .apply_ack(ack_time, space, ack, Some(&mut *buf))
                .map(|()| 0),
            Ok(timestamps) => {
                stage.sort();
                self.apply_ack_stamped(ack_time, space, ack, buf, &mut stage)
                    .map(|()| timestamps)
            }
        };
        buf.put_recv_ts(stage);
        let timestamps = result?;
        if timestamps > 0 {
            self.counters.add_ack_timestamps(form, timestamps);
        }
        Ok(())
    }

    /// Applies the ranges of an ACK frame of one of mvfst's forms as
    /// [`apply_ack`](Self::apply_ack) does, joining the tracked packets it newly acknowledges with
    /// the receive timestamps `stage` holds and writing their RecvTs group into `buf`.
    fn apply_ack_stamped(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        buf: &mut TapBuf,
        stage: &mut RecvTsStage,
    ) -> Result<(), ConnError> {
        if self.tap.writes_ack_groups() {
            return self.recv_ack_tapped(ack_time, space, ack, buf, stage);
        }
        let cx = self.tap_cx(self.now);
        let run = AckedRun::default();
        self.process_ack(
            ack_time,
            space,
            ack,
            &mut Joined::new(&mut NoTap, stage),
            run,
        )?;
        stage.write(&mut self.tap, buf, cx, space.index() as u8);
        Ok(())
    }

    /// Applies the ranges of an ACK frame of any form, as [`recv_ack`](Self::recv_ack) says.
    #[inline]
    fn apply_ack(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        tap: Option<&mut TapBuf>,
    ) -> Result<(), ConnError> {
        let Some(buf) = self.tap.acks_or_streams(tap) else {
            return self
                .process_ack(ack_time, space, ack, &mut NoTap, AckedRun::default())
                .map(drop);
        };
        self.recv_ack_tapped(ack_time, space, ack, buf, &mut NoJoin)
    }

    /// Processes an ACK frame as [`recv_ack`](Self::recv_ack) does with an ACK bit or a stream
    /// bit of the mask set, handing the tracked packets it newly acknowledges to `join`: an ACK bit
    /// writes the frame's AckFrame group into `buf`, then `join` writes its group, and the stream
    /// bits write its StreamProgress and StreamAck groups.
    #[inline(never)]
    fn recv_ack_tapped<J: Join>(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        buf: &mut TapBuf,
        join: &mut J,
    ) -> Result<(), ConnError> {
        let bits = self.tap.mask();
        #[cfg(feature = "ack-samples")]
        if bits & (mask::ACK | mask::STREAM_PROGRESS | mask::VERBOSE) == 0 {
            let cx = self.tap_cx(self.now);
            let run = AckedRun::default();
            return self.recv_ack_sampled(ack_time, space, ack, buf, cx, run, join);
        }
        let mut stage = buf.take_stage(bits);
        let cx = self.tap_cx(self.now);
        let run = StagedRun::new(&mut stage);
        let result = if bits & mask::ACK == 0 {
            self.recv_ack_untapped(ack_time, space, ack, buf, cx, run, join)
        } else {
            let largest_pn = ack.largest().into_inner();
            let mut writer = AckTap::begin(&mut self.tap, buf, cx, space.index() as u8, largest_pn);
            let mut joined = Joined::new(&mut writer, join);
            match self.process_ack(ack_time, space, ack, &mut joined, run) {
                Err(error) => {
                    writer.abandon(&mut self.tap);
                    Err(error)
                }
                Ok((delay, rtt_sample)) => {
                    let cwnd = self.cc.cwnd();
                    let count = |c: VarInt| u32::try_from(c.into_inner()).unwrap_or(u32::MAX);
                    let facts = AckFacts {
                        ack_time,
                        delay,
                        rtt_sample,
                        tx_seq: self.tx_seq,
                        oldest_tx_seq: self.oldest_tx_seq(),
                        cwnd,
                        writable: cwnd.saturating_sub(self.recovery.bytes_in_flight()),
                        bandwidth: self.cc.bandwidth(),
                        ecn: ack
                            .ecn()
                            .map(|e| [count(e.ect0), count(e.ect1), count(e.ce)]),
                    };
                    let newly = writer.commit(&mut self.tap, &facts);
                    #[cfg(feature = "ack-samples")]
                    if bits & mask::ACK_SAMPLE != 0 {
                        self.ack_sample(buf, cx, space, largest_pn, ack_time, delay, &newly);
                    }
                    #[cfg(not(feature = "ack-samples"))]
                    let _ = newly;
                    join.write(&mut self.tap, buf, cx, space.index() as u8);
                    Ok(())
                }
            }
        };
        if result.is_ok() && stage.mask != 0 {
            self.tap
                .ack_streams(buf, cx, space.index() as u8, ack_time, &stage);
        }
        buf.put_stage(stage);
        result
    }

    /// Processes an ACK frame as [`recv_ack`](Self::recv_ack) does without an ACK bit, handing
    /// the STREAM bytes it acknowledges to `run` and the tracked packets it newly acknowledges to
    /// `join`: with the AckSample bit set, the frame writes its AckSample group into `buf`, then
    /// `join` writes its group.
    #[expect(
        clippy::too_many_arguments,
        reason = "the ACK path's inputs, its tap buffer and context, and both consumers"
    )]
    fn recv_ack_untapped<R: AckRun, J: Join>(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        buf: &mut TapBuf,
        cx: Cx,
        run: R,
        join: &mut J,
    ) -> Result<(), ConnError> {
        #[cfg(feature = "ack-samples")]
        if self.tap.mask() & mask::ACK_SAMPLE != 0 {
            return self.recv_ack_sampled(ack_time, space, ack, buf, cx, run, join);
        }
        self.process_ack(
            ack_time,
            space,
            ack,
            &mut Joined::new(&mut NoTap, join),
            run,
        )?;
        join.write(&mut self.tap, buf, cx, space.index() as u8);
        Ok(())
    }

    /// Processes an ACK frame as [`recv_ack`](Self::recv_ack) does with the AckSample bit set and
    /// no ACK bit, handing the STREAM bytes it acknowledges to `run` and the tracked packets it
    /// newly acknowledges to `join`: the frame writes its AckSample group into `buf`, then `join`
    /// writes its group.
    #[cfg(feature = "ack-samples")]
    #[expect(
        clippy::too_many_arguments,
        reason = "the ACK path's inputs, its tap buffer and context, and both consumers"
    )]
    fn recv_ack_sampled<R: AckRun, J: Join>(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        buf: &mut TapBuf,
        cx: Cx,
        run: R,
        join: &mut J,
    ) -> Result<(), ConnError> {
        let mut writer = SampleTap::default();
        let mut joined = Joined::new(&mut writer, join);
        let (delay, _) = self.process_ack(ack_time, space, ack, &mut joined, run)?;
        self.tap.add_acked(writer.newly.bytes);
        let largest_pn = ack.largest().into_inner();
        self.ack_sample(buf, cx, space, largest_pn, ack_time, delay, &writer.newly);
        join.write(&mut self.tap, buf, cx, space.index() as u8);
        Ok(())
    }

    /// Returns the smallest tx_seq of the front records of the sent rings, or the connection's
    /// tx_seq when they are empty: no later ACK frame newly acknowledges a packet sent in an earlier
    /// datagram.
    pub(super) fn oldest_tx_seq(&self) -> u64 {
        Space::ALL
            .into_iter()
            .filter_map(|space| self.recovery.space(space).front_tx_seq())
            .min()
            .unwrap_or(self.tx_seq)
    }

    /// Processes an ACK frame as [`recv_ack`](Self::recv_ack) describes, handing every packet
    /// event to `writer` too and the STREAM bytes it acknowledges to `run`. Returns the decoded
    /// ACK Delay and the frame's RTT sample.
    fn process_ack<W: AckWriter, R: AckRun>(
        &mut self,
        ack_time: Instant,
        space: Space,
        ack: &AckFrame<'_>,
        writer: &mut W,
        mut run: R,
    ) -> Result<(Duration, Option<Duration>), ConnError> {
        self.stats.acks_received += 1;
        let exponent = u32::from(self.peer_ack_delay_exponent);
        let micros = ack
            .delay()
            .into_inner()
            .checked_shl(exponent)
            .filter(|scaled| scaled >> exponent == ack.delay().into_inner())
            .unwrap_or(u64::MAX);
        let delay = Duration::from_micros(micros);
        let Self {
            recovery,
            sources,
            stats,
            counters,
            cc,
            app_limited,
            ..
        } = self;
        // Packets sent at or before this offset belong to the recovery period.
        let recovery_cutoff = cc
            .recovery_cutoff()
            .and_then(|cutoff| recovery.space(space).offset_of(cutoff));
        let mut acked_in_recovery = 0;
        let mut acked_bytes = 0;
        let outcome = recovery.on_ack_received(space, ack.ranges(), delay, ack_time, |event| {
            if let PacketEvent::Acked(packet) = &event
                && packet.flags.contains(SentFlags::IN_FLIGHT)
            {
                acked_bytes += u64::from(packet.size);
                if packet.on_path
                    && recovery_cutoff.is_some_and(|cutoff| packet.sent_offset() <= cutoff)
                {
                    acked_in_recovery += u64::from(packet.size);
                }
            }
            writer.on_event(&event);
            sources.on_packet_event(Some(space), event, LossCause::Detected, Some(&mut run));
        });
        stats.bytes_acked += acked_bytes;
        run.settle(&mut sources.streams);
        let outcome = outcome.map_err(|e| ConnError {
            code: e.code(),
            frame_type: Some(ack_close_type(ack)),
            reason: "ACK of a packet never sent",
        })?;
        stats.count_losses(&outcome.loss);
        if let Some(sample) = outcome.ack.rtt_sample {
            stats.on_rtt_sample(sample, delay);
        }
        counters.count_losses(&outcome.loss, outcome.ack.spurious);
        on_losses(cc, ack_time, &outcome.loss);
        if let Some((_, sent)) = outcome.ack.largest_newly_acked {
            cc.on_ack(&AckEvent {
                now: ack_time,
                acked_bytes: outcome.ack.acked_bytes,
                acked_in_recovery,
                largest_acked_sent: sent,
                rtt: recovery.rtt().smoothed(),
                rtt_sample: outcome.ack.rtt_sample,
                app_limited: *app_limited != 0,
            });
        }
        if let Some(start) = outcome.spurious_congestion {
            cc.on_spurious_loss(start);
        }
        if recovery.takes_rate_samples() {
            let part = AckPart {
                acked_bytes: outcome.ack.acked_bytes,
                largest_acked_sent: outcome.largest_in_flight_sent,
                rtt_sample: outcome.ack.rtt_sample,
                rate: outcome.rate,
            };
            on_ack_or_loss(
                cc,
                recovery,
                ack_time,
                Some(part),
                &outcome.loss,
                outcome.ack.spurious,
            );
        }
        if space == Space::Data
            && let (Some(phases), Some(largest)) = (
                &mut self.key_phases,
                self.recovery.space(Space::Data).largest_acked(),
            )
        {
            phases.on_acked(largest, ack_time);
        }
        if self.sources.ping.take_acked() {
            self.push_event(ConnEvent::PingAcked);
        }
        #[cfg(feature = "ack-samples")]
        {
            self.eliciting_acked |= outcome.ack.eliciting_acked;
        }
        Ok((delay, outcome.ack.rtt_sample))
    }

    /// Checks an ACK of one of mvfst's forms against what this connection's config advertised, as
    /// mvfst checks it and in its order, and returns how many of its receive timestamps name
    /// packets that were outstanding, handing each to `decoded` as its packet number and timestamp
    /// in µs. Those are mapped only in the application data space and with timestamps requested,
    /// as mvfst maps them (`AckHandlers.cpp`).
    fn check_ack_form(
        &self,
        space: Space,
        ack: &AckFrame<'_>,
        mut decoded: impl FnMut(u64, u64),
    ) -> Result<u32, ConnError> {
        let form = ack.form();
        let config = self.config.receive_timestamps();
        let refuse = |code, reason| ConnError {
            code,
            frame_type: Some(ack.frame_type()),
            reason,
        };
        let malformed = |e: FrameError| ConnError {
            code: e.code(),
            frame_type: Some(e.frame_type()),
            reason: e.reason(),
        };
        let draft02 = matches!(form, AckForm::Draft02 | AckForm::Draft02Ecn);
        // mvfst's decoder refuses these two before it reads anything (`Decode.cpp`).
        if draft02 && space != Space::Data {
            return Err(refuse(
                TransportErrorCode::FRAME_ENCODING_ERROR,
                "draft-02 receive timestamps outside 1-RTT",
            ));
        }
        if let AckForm::Extended { features } = form
            && features & !config.extended_ack_features != 0
        {
            return Err(refuse(
                TransportErrorCode::FRAME_ENCODING_ERROR,
                "extended ACK feature not advertised",
            ));
        }
        // mvfst's server checks these after decoding (`ServerStateMachine.cpp`).
        let advertised = match form {
            AckForm::Plain => true,
            AckForm::ReceiveTimestamps => config.legacy && config.request.is_some(),
            AckForm::Extended { .. } => config.extended_ack_features != 0,
            AckForm::Draft02 | AckForm::Draft02Ecn => {
                config.ietf && config.request.is_some_and(|request| request.max > 0)
            }
        };
        let (exponent, max) = match config.request {
            Some(request) => (request.exponent, request.max),
            None if draft02 => (0, MAX_UNREQUESTED_TIMESTAMPS),
            None => (DEFAULT_LEGACY_EXPONENT, MAX_UNREQUESTED_TIMESTAMPS),
        };
        let mapped = advertised
            && space == Space::Data
            && config.request.is_some()
            && ack.timestamps().is_some();
        if !mapped {
            ack.check_timestamps(exponent, max).map_err(malformed)?;
            return match advertised {
                true => Ok(0),
                false => Err(refuse(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "ACK form not advertised",
                )),
            };
        }
        // The walk that maps the timestamps makes the decoder's checks too.
        let rules = TimestampRules {
            exponent,
            max,
            first_outstanding: self
                .recovery
                .space(Space::Data)
                .outstanding()
                .next()
                .map(|packet| packet.pn),
        };
        // The walk ends at its first error. Its fold runs the whole walk as one loop.
        let mut error = None;
        let count = ack
            .receive_timestamps(rules)
            .fold(0u32, |count, pair| match pair {
                Ok((pn, ts)) => {
                    decoded(pn, ts);
                    count.saturating_add(1)
                }
                Err(e) => {
                    error = Some(e);
                    count
                }
            });
        match error {
            Some(e) => Err(malformed(e)),
            None => Ok(count),
        }
    }

    /// Takes CRYPTO bytes at `space`'s level (RFC 9001).
    fn recv_crypto(&mut self, space: Space, offset: VarInt, data: &[u8]) -> Result<(), ConnError> {
        let read_space = level_space(self.tls.read_level());
        let buf = &mut self.spaces[space.index()].crypto_recv;
        let end = offset.into_inner() + data.len() as u64;
        if space < read_space {
            // At a level TLS has finished reading, the peer may only repeat bytes it already sent.
            if end > buf.highest() {
                return Err(ConnError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "new CRYPTO data at a finished level",
                ));
            }
            return Ok(());
        }
        if end > buf.read_offset() + MAX_CRYPTO_BUFFER {
            return Err(ConnError::new(
                TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                "too much CRYPTO data out of order",
            ));
        }
        let pool = self.sources.streams.pool();
        buf.insert(offset.into_inner(), data, false, pool)
            .map_err(|e| match e {
                RecvError::TooManyRanges => ConnError::new(
                    TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                    "CRYPTO data too fragmented",
                ),
                RecvError::FinalSize | RecvError::OffsetOverflow => {
                    ConnError::new(e.code(), "CRYPTO data beyond the largest offset")
                }
            })?;
        if space == read_space {
            self.feed_tls()?;
        }
        Ok(())
    }

    /// Feeds TLS the in-order CRYPTO bytes of the level it reads, drains its output, and
    /// repeats at each new read level, where bytes may already be buffered.
    pub(super) fn feed_tls(&mut self) -> Result<(), ConnError> {
        loop {
            let level = self.tls.read_level();
            let space = level_space(level).index();
            while let Some(front) = self.spaces[space].crypto_recv.readable().front() {
                let len = front.len();
                if let Err(e) = self.tls.read_crypto(level, front) {
                    let error = ConnError {
                        code: e.transport_error_code(),
                        frame_type: Some(frame_type(FrameKind::Crypto)),
                        reason: "TLS handshake failed",
                    };
                    if let TlsError::Alert { error, .. }
                    | TlsError::Failed(error)
                    | TlsError::ProtocolViolation(error) = e
                    {
                        self.local_tls_error = Some(Box::new(error));
                    }
                    return Err(error);
                }
                self.spaces[space]
                    .crypto_recv
                    .consume(len, self.sources.streams.pool())
                    .expect("should consume bytes that are readable");
            }
            self.drain_tls()?;
            if self.tls.read_level() == level {
                return Ok(());
            }
            // When TLS moves to a new level, data of the old level must not be left (RFC 9001).
            let old = &self.spaces[space].crypto_recv;
            if old.highest() > old.read_offset() {
                return Err(ConnError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "unread CRYPTO data at a finished level",
                ));
            }
        }
    }

    /// Takes TLS's output: CRYPTO bytes to send at each level and new keys; then the peer's
    /// transport parameters and handshake completion, once TLS has them.
    pub(super) fn drain_tls(&mut self) -> Result<(), ConnError> {
        // Set once a server's TLS installs its Handshake keys, by which it has decided on early
        // data.
        let mut decided = false;
        loop {
            self.tls_out.clear();
            let output = self.tls.write_crypto(&mut self.tls_out).map_err(|error| {
                if matches!(error, TlsError::UnsupportedKeys(_)) {
                    ConnError::new(error.transport_error_code(), "unusable TLS keys")
                } else {
                    tls_failure(&error)
                }
            })?;
            let Some(output) = output else {
                break;
            };
            let space = level_space(output.level);
            if output.len > 0 && !self.spaces[space.index()].discarded {
                let bytes = Bytes::copy_from_slice(&self.tls_out[..output.len]);
                self.sources.crypto[space.index()]
                    .push(bytes)
                    .map_err(|_| {
                        ConnError::new(TransportErrorCode::INTERNAL_ERROR, "CRYPTO stream full")
                    })?;
            }
            match output.keys {
                Some(KeyChange::Handshake(keys)) => {
                    self.integrity_limit = self.integrity_limit.min(keys.remote.integrity_limit());
                    self.spaces[Space::Handshake.index()].keys = Some(keys);
                    self.recovery.set_handshake_keys();
                    self.replay_due = true;
                    decided = self.side == Side::Server;
                }
                Some(KeyChange::OneRtt { keys, update }) => {
                    self.integrity_limit = self.integrity_limit.min(keys.remote.integrity_limit());
                    self.key_phases = Some(KeyPhases::new(update, &keys));
                    self.spaces[Space::Data.index()].keys = Some(keys);
                    self.replay_due = true;
                    self.write_keys_held =
                        self.side == Side::Server && self.config.hold_at_write_keys();
                    self.push_event(ConnEvent::WriteKeysReady);
                }
                Some(KeyChange::ZeroRtt(keys)) => self.install_zero_rtt_keys(keys),
                None => {}
            }
        }
        if decided {
            self.settle_server_early_data();
        }
        if self.handshake.peer_params.is_none()
            && let Some(raw) = self.tls.peer_transport_params()
        {
            let raw = raw.into();
            self.apply_peer_params(raw)?;
        }
        if !self.handshake.complete && self.tls.is_handshake_complete() {
            self.complete_handshake()?;
        }
        // After the handshake, TLS writes only rare session tickets, so the buffer is not kept.
        if self.handshake.complete {
            self.tls_out = Vec::new();
        }
        Ok(())
    }

    /// Checks and applies the peer's transport parameters, the extension `raw`.
    fn apply_peer_params(&mut self, raw: Box<[u8]>) -> Result<(), ConnError> {
        let ids = params::PeerIds {
            side: self.side,
            version: self.version,
            initial_scid: self.peer_initial_scid.unwrap_or(ConnectionId::EMPTY),
            original_dcid: self.original_dcid,
            retry_scid: self.retry.as_ref().map(|retry| retry.scid),
        };
        let peer = params::peer_params(&raw, ids)?;
        self.scone.armed = self.side == Side::Server
            && self.config.scone_send_interval().is_some()
            && params::scone_supported(&peer);
        if self.side == Side::Client {
            let preferred = peer
                .preferred_address
                .as_ref()
                .map(|address| (address.connection_id, address.stateless_reset_token));
            self.sources
                .cids
                .peer
                .on_server_params(peer.stateless_reset_token, preferred);
            self.peer_changes.mark(PeerChanges::IDS);
        }
        self.recovery
            .set_peer_max_ack_delay(std::time::Duration::from_millis(
                peer.max_ack_delay.into_inner(),
            ));
        // The decoder accepts only exponents up to 20.
        self.peer_ack_delay_exponent =
            u8::try_from(peer.ack_delay_exponent.into_inner()).unwrap_or(20);
        self.apply_peer_payload_size(&peer)?;
        let early = self
            .early
            .take_if(|early| early.params.is_some())
            .and_then(|early| early.params);
        let available = match early {
            Some(early) => self.settle_early_data(&early, &peer)?,
            None => self.sources.streams.on_peer_params(&peer),
        }
        .map_err(|code| ConnError::new(code, "stream limit above 2^60"))?;
        for (dir, available) in [Dir::Bi, Dir::Uni].into_iter().zip(available) {
            if available {
                self.push_event(ConnEvent::StreamsAvailable { dir });
            }
        }
        self.handshake.peer_params = Some(PeerParams { decoded: peer, raw });
        Ok(())
    }

    /// Sizes datagrams, the congestion controller and the pacer for the peer's transport
    /// parameters `peer`, if the datagram size policy follows the peer.
    pub(super) fn apply_peer_payload_size(
        &mut self,
        peer: &TransportParameters,
    ) -> Result<(), ConnError> {
        let peer_max = peer.max_udp_payload_size.into_inner();
        let Some(mtu) = self.config.datagram_size().with_peer(peer_max) else {
            return Ok(());
        };
        self.mtu = mtu;
        self.cc
            .set_max_datagram_size(self.mtu)
            .map_err(|_| ConnError::new(TransportErrorCode::INTERNAL_ERROR, "datagram size"))?;
        self.pacer.set_max_datagram_size(self.mtu);
        Ok(())
    }

    /// Settles the 0-RTT of a client that sent it under `early`, the remembered parameters, once
    /// the server's parameters arrive with the client's 1-RTT keys (RFC 9001). If the server
    /// accepted, its limits replace the remembered ones, which they may not lower (RFC 9000). If
    /// it rejected, the 0-RTT packets leave loss recovery uncounted and every stream opened goes,
    /// silently, so numbering starts over under the new limits, as ngtcp2 does. Returns, by
    /// direction, whether `StreamsAvailable` is due.
    fn settle_early_data(
        &mut self,
        early: &TransportParameters,
        peer: &TransportParameters,
    ) -> Result<Result<[bool; 2], TransportErrorCode>, ConnError> {
        let accepted = self.tls.is_early_data_accepted();
        let available = if accepted {
            if params::early_limits_shrank(early, peer) {
                return Err(ConnError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "0-RTT accepted under lower limits",
                ));
            }
            self.sources.streams.raise_peer_params(peer)
        } else {
            self.recovery.forget_space(Space::Data);
            let pool = self.sources.streams.pool().clone();
            let retransmitted_bytes = self.sources.streams.retransmitted_bytes;
            let early = &mut self.sources.streams.streams;
            early.close_counts();
            self.counters
                .add_streams(std::mem::take(&mut early.counters));
            self.sources.streams = StreamState::new(Side::Client, &self.config, pool);
            // A count for the connection's life, which the early data's retransmissions are in.
            self.sources.streams.retransmitted_bytes = retransmitted_bytes;
            self.sources.streams.on_peer_params(peer)
        };
        self.push_event(ConnEvent::EarlyData { accepted });
        Ok(available)
    }

    /// Installs a server's 0-RTT read keys, which TLS reports before its Handshake keys if it
    /// accepts early data, or an External client's 0-RTT write keys. A client on rustls takes its
    /// own when it is created.
    #[cold]
    fn install_zero_rtt_keys(&mut self, keys: mvfstr_crypto::PacketKeys) {
        if self.side == Side::Client {
            self.start_external_early_data(keys);
        } else if !self.early_data_decided() && self.early.is_none() {
            self.early = Some(Box::new(super::EarlyState {
                keys: Some(keys),
                params: None,
                discard_at: None,
            }));
        }
    }

    /// Settles a server's early data once its TLS has decided, after the decision's output is
    /// drained. If it accepted, the acceptance is counted and its event queued, after
    /// `WriteKeysReady` and before the replay of the 0-RTT packets kept for the decision. If a TLS
    /// host refused the resumed session's app token, the refusal is counted.
    #[cold]
    fn settle_server_early_data(&mut self) {
        if self.zero_rtt_read_keys().is_some() {
            bump(&mut self.counters.zero_rtt_accepted);
            self.push_event(ConnEvent::EarlyData { accepted: true });
        } else if self
            .tls
            .app_token_verdict()
            .is_some_and(|verdict| !verdict.accepts_early_data())
        {
            bump(&mut self.counters.zero_rtt_rejected);
        }
    }

    /// Completes the handshake, and for a server also confirms it (RFC 9001).
    fn complete_handshake(&mut self) -> Result<(), ConnError> {
        if self.alpn_policy == AlpnPolicy::Required && self.tls.alpn().is_none() {
            return Err(ConnError::new(
                TransportErrorCode::crypto(NO_APPLICATION_PROTOCOL),
                "no application protocol",
            ));
        }
        if self.handshake.peer_params.is_none() {
            return Err(ConnError::new(
                TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                "no transport parameters",
            ));
        }
        self.handshake.complete = true;
        #[cfg(feature = "rustls")]
        {
            self.handshake.tls_info = self.tls.rustls().map(TlsInfo::of);
        }
        self.push_event(ConnEvent::Connected);
        self.issue_cids();
        if self.side == Side::Server {
            self.sources.crypto[Space::Data.index()].send_handshake_done();
            self.issue_new_token();
            // A TLS host writes the session ticket that rustls sends by itself, with the app
            // token mvfst writes; the TLS session frees its copy of the server's transport
            // parameters at `finish`.
            let token = self.ticket_app_token().unwrap_or_default();
            self.tls.request_ticket(token);
            self.confirm();
            // Every CRYPTO byte TLS wrote is drained by now, so a rustls server's tickets go out.
            // A client keeps its TLS state to read tickets, which a server may send at any time
            // (RFC 8446).
            self.tls.finish();
        }
        self.replay_due = true;
        Ok(())
    }

    /// Queues a NEW_TOKEN frame whose token binds the peer's IP and the current Unix time, if the
    /// endpoint has a token secret, as mvfst's server sends one once its handshake is done.
    #[cold]
    fn issue_new_token(&mut self) {
        let Some(issue) = self.token_issue.take() else {
            return;
        };
        let issued = Duration::from_millis(issue.unix_created_ms)
            + self.now.saturating_duration_since(self.created_at);
        let mut salt = [0; TOKEN_SALT_LEN];
        self.rng.fill(&mut salt);
        let mut token = Vec::with_capacity(NEW_TOKEN_LEN);
        issue
            .cipher
            .seal_new_token(&salt, self.remote.ip(), issued, &mut token);
        self.sources.new_token.send(token.into_boxed_slice());
        bump(&mut self.counters.new_tokens_issued);
    }

    /// Returns the app token of a server's session ticket, as mvfst's server writes it once its
    /// handshake is done, for an External session; `None` on rustls, which writes its own
    /// tickets. A resumed connection's ticket starts from the source addresses its token check
    /// left.
    #[cold]
    fn ticket_app_token(&self) -> Option<Vec<u8>> {
        let server_params = self.tls.local_transport_params()?;
        let sources = self
            .tls
            .app_token_verdict()
            .map_or(&[][..], |verdict| &verdict.source_addresses[..]);
        let rtt = self.recovery.rtt();
        // mvfst's smoothed RTT is zero until the first sample.
        let srtt = match rtt.first_sample_time() {
            Some(_) => rtt.smoothed(),
            None => Duration::ZERO,
        };
        app_token::server_app_token(&TicketInputs {
            server_params,
            version: self.version,
            sources,
            peer: self.remote.ip(),
            bdp: self.cc.bdp(),
            udp_send_packet_len: u64::from(self.udp_send_packet_len()),
            init_cwnd_packets: u64::from(self.config.initial_window()),
            srtt,
        })
    }

    /// Handles HANDSHAKE_DONE, which confirms a client's handshake and which a client must not
    /// send (RFC 9000).
    fn recv_handshake_done(&mut self) -> Result<(), ConnError> {
        if self.side == Side::Server {
            return Err(ConnError {
                code: TransportErrorCode::PROTOCOL_VIOLATION,
                frame_type: Some(frame_type(FrameKind::HandshakeDone)),
                reason: "HANDSHAKE_DONE from a client",
            });
        }
        self.confirm();
        Ok(())
    }

    /// Handles NEW_TOKEN, which only a server may send (RFC 9000). A client does not keep the
    /// token, because mvfstr does not support address validation tokens for later connections.
    fn recv_new_token(&mut self, token: &[u8]) -> Result<(), ConnError> {
        if self.side == Side::Server {
            return Err(ConnError {
                code: TransportErrorCode::PROTOCOL_VIOLATION,
                frame_type: Some(frame_type(FrameKind::NewToken)),
                reason: "NEW_TOKEN from a client",
            });
        }
        #[cfg(test)]
        self.new_tokens.push(token.to_vec());
        #[cfg(not(test))]
        let _ = token;
        Ok(())
    }

    /// Handles STOP_SENDING for stream `id`. Kept out of the frame loop in
    /// [`recv_frames`](Self::recv_frames), which runs for every packet, as the frame is rare.
    #[inline(never)]
    fn recv_stop_sending(&mut self, id: StreamId, error_code: VarInt) -> Result<(), ConnError> {
        let code = crate::AppCode(error_code);
        let reset = self
            .sources
            .streams
            .on_stop_sending(id, code)
            .map_err(|e| ConnError {
                frame_type: Some(frame_type(FrameKind::StopSending)),
                ..e
            })?;
        // mvfst counts the reset its application sends in answer.
        if let Some(sent) = reset {
            self.counters.local_resets.add(sent);
        }
        Ok(())
    }

    /// Confirms the handshake, after which ACK delays count; `recv_packet`, or `tls_deliver` for a
    /// TLS host's step, discards the Handshake space once the packet or step being processed is
    /// done (RFC 9001).
    fn confirm(&mut self) {
        if self.handshake.confirmed {
            return;
        }
        self.handshake.confirmed = true;
        self.recovery.set_handshake_confirmed();
        self.push_event(ConnEvent::Confirmed);
    }

    /// Processes buffered packets whose keys have arrived, repeating while more become processable.
    fn replay_buffered(
        &mut self,
        now: Instant,
        summary: &mut RecvSummary,
        mut tap: Option<&mut TapBuf>,
    ) {
        while self.replay_due {
            self.replay_due = false;
            let mut queue = self.buffered.take();
            while let Some(mut packet) = queue.pop_front() {
                if self.state != State::Drained
                    && let Some(info) = self.parse(&packet.data)
                {
                    // Counted as buffered when it arrived.
                    let len = info.len.min(packet.data.len());
                    self.recv_packet(
                        now,
                        &packet.meta,
                        packet.datagram_len,
                        &mut packet.data[..len],
                        info,
                        summary,
                        tap.as_deref_mut(),
                    );
                }
                self.buffered.recycle(packet.data);
            }
            self.buffered.recycle_queue(queue);
        }
    }
}

/// Returns when an ACK frame that arrived at `rx_time` and is processed at `now` ends its RTT
/// sample: when it arrived, not when its batch is processed (RFC 9002). Out of line, because
/// inlined into the frame loop the time is built ahead of the loop for every packet.
#[inline(never)]
fn ack_time(rx_time: RxTime, now: Instant) -> Instant {
    rx_time.instant().min(now)
}

/// The two bytes a SCONE client appends to each datagram it sends before it hears from the server
/// (draft-ietf-scone-protocol Section 6.1).
const SCONE_FLOW_INDICATOR: [u8; 2] = [0xc8, 0x13];

/// Returns whether `data` starts with a long header of a SCONE version.
fn is_scone_start(data: &[u8]) -> bool {
    let Some((&first, rest)) = data.split_first() else {
        return false;
    };
    first & 0x80 != 0
        && rest
            .first_chunk::<4>()
            .is_some_and(|version| Version(u32::from_be_bytes(*version)).is_scone())
}

/// Returns the connection error for a TLS failure outside any frame, such as a TLS host's alert.
pub(super) fn tls_failure(error: &TlsError) -> ConnError {
    ConnError::new(error.transport_error_code(), "TLS handshake failed")
}

/// The exponent a peer scales legacy receive timestamp deltas by when none were requested
/// (`kDefaultReceiveTimestampsExponent`).
const DEFAULT_LEGACY_EXPONENT: u64 = 3;

/// The most draft-02 receive timestamps an ACK holds when none were requested
/// (`kMaxReceiveTimestampsHardLimit`).
const MAX_UNREQUESTED_TIMESTAMPS: u64 = 256;

/// Returns the PROTOCOL_VIOLATION for a frame of `kind`, whose bytes start `bytes`, in a packet
/// type that does not allow it. An ACK is decoded again for its type, which keeps the receive path
/// from taking the frame's address.
#[cold]
fn not_allowed(kind: FrameKind, bytes: &[u8]) -> ConnError {
    let frame_type = match Frames::new(bytes).next() {
        Some(Ok(Frame::Ack(ack))) => ack_close_type(&ack),
        _ => frame_type(kind),
    };
    ConnError {
        code: TransportErrorCode::PROTOCOL_VIOLATION,
        frame_type: Some(frame_type),
        reason: "frame not allowed in this packet type",
    }
}

/// Returns the [`encoding`] of the receive timestamps of an ACK of `form`, one of mvfst's forms.
fn recv_ts_encoding(form: AckForm) -> u8 {
    match form {
        AckForm::Plain | AckForm::ReceiveTimestamps => encoding::LEGACY,
        AckForm::Extended { .. } => encoding::EXTENDED,
        AckForm::Draft02 | AckForm::Draft02Ecn => encoding::DRAFT_02,
    }
}

/// Returns the frame type a CONNECTION_CLOSE names for `ack`: 0x02, as for any ACK frame, but the
/// frame's own type for one of mvfst's forms.
fn ack_close_type(ack: &AckFrame<'_>) -> VarInt {
    match ack.form() {
        AckForm::Plain => frame_type(FrameKind::Ack),
        _ => ack.frame_type(),
    }
}

/// Returns the frame type of `kind` for the Frame Type field of a CONNECTION_CLOSE: the lowest
/// type value of its kind, such as 0x02 for any ACK frame and 0x08 for any STREAM frame.
pub(super) fn frame_type(kind: FrameKind) -> VarInt {
    VarInt::from_u32(match kind {
        FrameKind::Padding => 0x00,
        FrameKind::Ping => 0x01,
        FrameKind::Ack => 0x02,
        FrameKind::ResetStream => 0x04,
        FrameKind::StopSending => 0x05,
        FrameKind::Crypto => 0x06,
        FrameKind::NewToken => 0x07,
        FrameKind::Stream => 0x08,
        FrameKind::MaxData => 0x10,
        FrameKind::MaxStreamData => 0x11,
        FrameKind::MaxStreams => 0x12,
        FrameKind::DataBlocked => 0x14,
        FrameKind::StreamDataBlocked => 0x15,
        FrameKind::StreamsBlocked => 0x16,
        FrameKind::NewConnectionId => 0x18,
        FrameKind::RetireConnectionId => 0x19,
        FrameKind::PathChallenge => 0x1a,
        FrameKind::PathResponse => 0x1b,
        FrameKind::ConnectionClose => 0x1c,
        FrameKind::ApplicationClose => 0x1d,
        FrameKind::HandshakeDone => 0x1e,
        FrameKind::ResetStreamAt => 0x24,
        FrameKind::Datagram => 0x30,
    })
}
