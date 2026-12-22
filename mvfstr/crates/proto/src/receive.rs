/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The input of [`Connection::recv_batch`](crate::Connection::recv_batch): received datagrams and
//! their metadata.
//!
//! A receive backend fills buffers with datagrams and describes each buffer with an [`RxMeta`];
//! a buffer holds one datagram or a GRO run of datagrams of `stride` bytes (the last may be
//! shorter). The driver splits buffers into datagrams, routes each through
//! [`Endpoint::route`](crate::Endpoint::route), and passes every datagram for one connection in
//! one [`recv_batch`](crate::Connection::recv_batch) call. Packets are decrypted in place in the
//! backend's buffer, so datagrams are lent mutably; payload that must outlive the call is copied.

use std::net::IpAddr;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::Instant;

/// Nanoseconds in a second.
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// The ECN codepoint of a received datagram (RFC 3168).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Ecn {
    /// Not ECN-capable transport.
    #[default]
    NotEct,
    /// ECT(1).
    Ect1,
    /// ECT(0).
    Ect0,
    /// Congestion experienced.
    Ce,
}

/// The metadata of one receive buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxMeta {
    /// The sender's address.
    pub src: SocketAddr,
    /// The local address the datagrams were sent to, when the socket reports it.
    pub dst_ip: Option<IpAddr>,
    /// The ECN codepoint.
    pub ecn: Ecn,
    /// The IPv4 TTL or IPv6 hop limit, when the socket reports it.
    pub ttl: Option<u8>,
    /// The size of each datagram in a GRO run; equal to the buffer length without GRO.
    pub stride: u16,
    /// When the datagrams arrived: the kernel's stamp, or the clock read after the receive call.
    pub rx_time: RxTime,
}

/// When a buffer's datagrams arrived, kept as the receive loop has it: the clock reading after
/// the receive call, and how many nanoseconds before it the kernel stamped them. The time itself
/// is built by [`instant`](Self::instant), only where it is read.
///
/// Two receive times are equal when they are the same instant.
#[derive(Clone, Copy, Debug)]
pub struct RxTime {
    /// The clock reading after the receive call.
    at: Instant,
    /// How many nanoseconds before `at` the datagrams arrived.
    back: u64,
}

impl RxTime {
    /// Returns the receive time `at`: the clock reading after a receive call on a socket without
    /// receive stamps, or a time of the caller's choosing.
    #[inline]
    pub fn at(at: Instant) -> Self {
        Self { at, back: 0 }
    }

    /// Returns the receive time `nanos` nanoseconds before `at`.
    #[inline]
    pub fn before(at: Instant, nanos: u64) -> Self {
        Self { at, back: nanos }
    }

    /// Moves the clock reading to `at`, keeping how far before it the datagrams arrived. A time
    /// made by [`at`](Self::at) becomes `RxTime::at(at)`, without its zero delay stored again.
    #[inline]
    pub fn set_at(&mut self, at: Instant) {
        self.at = at;
    }

    /// Returns the receive time. On Linux an `Instant` counts seconds in an `i64`, so no `u64` of
    /// nanoseconds takes it out of range; `at` stands in if one did.
    #[inline]
    pub fn instant(self) -> Instant {
        #[cfg(test)]
        count_time_taken();
        // Under a second, the common case, the delay is its nanoseconds alone.
        let back = if self.back < NANOS_PER_SEC {
            Duration::new(0, self.back as u32)
        } else {
            Duration::from_nanos(self.back)
        };
        self.at.checked_sub(back).unwrap_or(self.at)
    }
}

impl PartialEq for RxTime {
    fn eq(&self, other: &Self) -> bool {
        self.instant() == other.instant()
    }
}

impl Eq for RxTime {}

#[cfg(test)]
thread_local! {
    /// The receive times taken from an [`RxMeta`] on this thread, for tests that count them.
    static TIMES_TAKEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts a receive time taken from an [`RxMeta`].
#[cfg(test)]
pub(crate) fn count_time_taken() {
    TIMES_TAKEN.with(|taken| taken.set(taken.get() + 1));
}

/// Returns how many receive times were taken from an [`RxMeta`] on this thread.
#[cfg(test)]
pub(crate) fn times_taken() -> u64 {
    TIMES_TAKEN.with(std::cell::Cell::get)
}

/// One received datagram for [`Connection::recv_batch`](crate::Connection::recv_batch).
#[derive(Debug)]
pub struct RxDatagram<'a> {
    /// The metadata of the buffer the datagram came from.
    pub meta: &'a RxMeta,
    /// The datagram's bytes, which processing decrypts in place.
    pub data: &'a mut [u8],
}

/// What one [`recv_batch`](crate::Connection::recv_batch) call did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecvSummary {
    /// Packets decrypted and processed.
    pub packets: u32,
    /// Packets buffered until their keys arrive, but 0-RTT packets, which
    /// [`ConnCounters::buffered_zero_rtt`](crate::ConnCounters::buffered_zero_rtt) counts.
    pub buffered: u32,
    /// Whether the connection may have work for its TLS host: an input from
    /// [`tls_input`](crate::Connection::tls_input), or a cancel from
    /// [`take_tls_cancel`](crate::Connection::take_tls_cancel).
    pub tls_due: bool,
    /// The packets or datagrams discarded, by reason, at [`PacketDrop::index`].
    pub drops: [u16; PacketDrop::COUNT],
    /// Datagrams of a server that ended in exactly the SCONE flow indicator after a packet
    /// (draft-ietf-scone-protocol Section 6.1), which mvfst counts apart from drops
    /// (`scone_flow_indicator_received`).
    pub scone_flow_indicators: u32,
}

impl RecvSummary {
    /// Returns the packets or datagrams discarded: undecryptable, duplicate, malformed or for a
    /// discarded space.
    pub fn dropped(&self) -> u32 {
        self.drops.iter().map(|&count| u32::from(count)).sum()
    }

    /// Returns the packets or datagrams discarded for `reason`.
    pub fn dropped_for(&self, reason: PacketDrop) -> u16 {
        self.drops[reason.index()]
    }

    /// Counts a packet or datagram discarded for `reason`.
    pub(crate) fn count_drop(&mut self, reason: PacketDrop) {
        let count = &mut self.drops[reason.index()];
        *count = count.saturating_add(1);
    }

    /// Counts a datagram that ended in the SCONE flow indicator.
    pub(crate) fn count_flow_indicator(&mut self) {
        self.scone_flow_indicators = self.scone_flow_indicators.saturating_add(1);
    }
}

/// Declares an enum of fieldless variants with its `COUNT` and `ALL`, both taken from the one list
/// of variants, so that a variant added to the enum is counted and listed too.
macro_rules! listed_enum {
    (
        $(#[$attr:meta])*
        pub enum $name:ident {
            $($(#[$doc:meta])* $variant:ident,)*
        }
    ) => {
        $(#[$attr])*
        pub enum $name {
            $($(#[$doc])* $variant,)*
        }

        impl $name {
            /// The number of variants.
            pub const COUNT: usize = [$($name::$variant,)*].len();

            /// Every variant, in declaration order.
            pub const ALL: [$name; $name::COUNT] = [$($name::$variant,)*];
        }
    };
}

listed_enum! {
    /// Why a connection discarded a packet or a datagram. Each reason is named after the mvfst
    /// `PacketDropReason` it counts as, apart from [`IntegrityLimit`](Self::IntegrityLimit), which
    /// mvfst does not have. [`COUNT`](Self::COUNT) and [`ALL`](Self::ALL), every reason at its
    /// [`index`](Self::index), follow the list.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum PacketDrop {
        /// A server connection had closed: it was draining or drained.
        ServerStateClosed,
        /// A client connection had closed: it was draining or drained.
        ClientStateClosed,
        /// It came from an address the peer may not move to: any but the server's, for a client,
        /// and any but the client's before the handshake is confirmed, for a server.
        PeerAddressChange,
        /// It would have moved a server connection to a source port the endpoint blocks.
        /// [`SrcPortDrops`](crate::SrcPortDrops) counts it too.
        InvalidSrcPort,
        /// A Retry that the connection does not follow.
        UnexpectedRetry,
        /// A Version Negotiation packet that the connection ignores.
        InvalidPacketVn,
        /// A short header that does not parse; the rest of the datagram goes with it.
        ParseErrorShortHeader,
        /// A long header at the front of a datagram that does not parse, or a SCONE packet
        /// anywhere in one that is cut short or has a connection ID over 20 bytes. The rest of the
        /// datagram goes with it, except after a SCONE packet that an open connection skips.
        ParseErrorLongHeader,
        /// A long header of a version other than the connection's.
        InvalidPacketVersion,
        /// A later packet of a datagram, for a Destination Connection ID other than the first
        /// one's.
        ParseErrorDcid,
        /// A 0-RTT packet that a server cannot open: one without keys, because the server rejected
        /// early data, cannot accept it or has dropped its 0-RTT keys, or one that fails
        /// authentication.
        DecryptionError0Rtt,
        /// For a packet number space whose keys are discarded.
        CipherUnavailable,
        /// An Initial in a datagram below 1,200 bytes, which a server discards.
        InvalidPacketSize,
        /// A long header from a Source Connection ID other than the one the peer's first Initial
        /// set.
        InvalidPacketCid,
        /// A server's Initial that carries a token, which a client discards.
        ProtocolViolation,
        /// Any packet once more failed authentication than the integrity limit allows. mvfst does
        /// not have this reason.
        IntegrityLimit,
        /// A packet waiting for its keys, with the buffer for such packets full.
        MaxBuffered,
        /// An Initial that fails header protection or authentication.
        DecryptionErrorInitial,
        /// A Handshake packet that fails header protection or authentication.
        DecryptionErrorHandshake,
        /// A 1-RTT packet that fails header protection or authentication.
        DecryptionError,
        /// A packet whose number was already received.
        DuplicatePacket,
        /// A long header after the first packet of a datagram that does not parse, other than the
        /// SCONE flow indicator that ends a client's datagram at a server, which
        /// [`RecvSummary::scone_flow_indicators`] counts; the rest of the datagram goes with it.
        UnexpectedNothing,
    }
}

impl PacketDrop {
    /// Returns the reason's index in a per-reason array.
    pub const fn index(self) -> usize {
        self as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_drop_reason_is_listed_once_at_its_index() {
        for (i, reason) in PacketDrop::ALL.into_iter().enumerate() {
            assert_eq!(reason.index(), i, "{reason:?}");
        }
    }

    #[test]
    fn dropped_is_the_sum_of_the_drops_by_reason() {
        let mut summary = RecvSummary::default();
        summary.count_drop(PacketDrop::DuplicatePacket);
        summary.count_drop(PacketDrop::DuplicatePacket);
        summary.count_drop(PacketDrop::CipherUnavailable);
        assert_eq!(summary.dropped(), 3);
        assert_eq!(summary.dropped_for(PacketDrop::DuplicatePacket), 2);
    }

    #[test]
    fn moving_a_receive_times_clock_reading_keeps_its_delay() {
        let at = crate::recovery::test_epoch();
        let later = at + Duration::from_millis(5);
        let mut stamped = RxTime::before(at, 1_500);
        stamped.set_at(later);
        let mut unstamped = RxTime::at(at);
        unstamped.set_at(later);
        assert_eq!(
            (stamped.instant(), unstamped.instant()),
            (later - Duration::from_nanos(1_500), later)
        );
    }

    #[test]
    fn a_drop_count_stays_at_its_maximum() {
        let mut summary = RecvSummary::default();
        summary.drops[PacketDrop::DuplicatePacket.index()] = u16::MAX;
        summary.count_drop(PacketDrop::DuplicatePacket);
        assert_eq!(summary.dropped_for(PacketDrop::DuplicatePacket), u16::MAX);
    }
}
