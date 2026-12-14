/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Instrumentation record tests over the pair harness of [`crate::testing`]: the groups a
//! connection writes into its buffer under its mask, read back with the public reader.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::ops::Range;
use std::ops::RangeInclusive;
use std::panic::AssertUnwindSafe;
use std::panic::catch_unwind;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::AckForm;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Dir;
use mvfstr_wire::EcnCounts;
use mvfstr_wire::Frame;
use mvfstr_wire::Header;
use mvfstr_wire::PacketType;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;

use super::Connection;
use super::client_tests::retry_packet;
use super::manage_tests::challenge_to;
use super::manage_tests::stranger;
use super::receive_timestamp_tests::TimestampRange;
use super::receive_timestamp_tests::everything;
use super::receive_timestamp_tests::frame;
use super::receive_timestamp_tests::frame_of;
use super::receive_timestamp_tests::handshake_in_flight;
use super::receive_timestamp_tests::held_finished;
use super::stream_tap_tests::app_limited_of_sent;
use super::stream_tap_tests::sent_details;
use super::stream_tests::App;
use super::stream_tests::ORDER;
use super::stream_tests::config;
use super::stream_tests::pattern;
#[cfg(feature = "ack-samples")]
use super::tests::Accepted;
use super::tests::Forge;
#[cfg(feature = "ack-samples")]
use super::tests::accepted;
use super::tests::client_addr;
#[cfg(feature = "ack-samples")]
use super::tests::deliver;
use super::tests::every_other_packet;
use super::tests::handshake;
#[cfg(feature = "ack-samples")]
use super::tests::limits;
use super::tests::local_close;
use super::tests::server_addr;
use super::tests::start;
use crate::AckPolicy;
use crate::ConnCounters;
use crate::ConnEvent;
use crate::Ecn;
use crate::InlineSealer;
use crate::ReceiveTimestamps;
use crate::RecvSummary;
use crate::RxDatagram;
use crate::RxMeta;
use crate::RxTime;
use crate::SegmentSink;
use crate::SlotId;
use crate::TransportConfig;
use crate::TxClass;
use crate::TxMeta;
use crate::recovery::Space;
use crate::recovery::sent::SentFlags;
use crate::streams::send_buf::SendBuffer;
use crate::tap::AckFrame;
use crate::tap::AckFrameDetail;
#[cfg(feature = "ack-samples")]
use crate::tap::AckSample;
use crate::tap::AppLimited;
use crate::tap::Dropped;
use crate::tap::GroupHeader;
use crate::tap::LossEvent;
use crate::tap::NO_SPACE;
use crate::tap::Outcome;
use crate::tap::OutcomeDetail;
use crate::tap::RecvTsEntry;
use crate::tap::RecvTsHeader;
use crate::tap::Sent;
use crate::tap::SentDetail;
use crate::tap::StreamAck;
use crate::tap::StreamProgress;
use crate::tap::StreamTx;
use crate::tap::TapBuf;
use crate::tap::TapRecord;
use crate::tap::TxSummary;
use crate::tap::WRITES_ACK_SAMPLES;
#[cfg(feature = "ack-samples")]
use crate::tap::ack_sample;
use crate::tap::cause;
use crate::tap::encoding;
use crate::tap::flags;
use crate::tap::kind;
use crate::tap::mask;
use crate::tap::outcome;
use crate::tap::progress;
use crate::tap::reason;
use crate::tap::recv_ts;
use crate::tap::stream;
use crate::testing::Loss;
use crate::testing::Pair;
use crate::testing::PairConfig;
use crate::testing::Peer;
use crate::testing::Probed;
use crate::testing::SentDatagram;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;
use crate::transmit::DropReason;
use crate::transmit::TxReport;
use crate::transmit::TxSeqRange;

pub(super) const MS: Duration = Duration::from_millis(1);

/// A group read back from a buffer: its header and its records.
#[derive(Clone, Debug)]
pub(super) struct Group {
    pub(super) header: GroupHeader,
    pub(super) payload: Vec<u8>,
}

impl Group {
    pub(super) fn lead<R: TapRecord>(&self) -> R {
        assert!(
            self.payload.len() >= R::SIZE,
            "a group too short for {}",
            R::NAME
        );
        R::decode(&self.payload)
    }

    /// Returns the group's Outcomes, past their DETAIL extensions if the group carries them.
    fn outcomes(&self) -> Vec<Outcome> {
        let detail = self.header.flags & flags::DETAIL != 0;
        let lead = match self.header.kind {
            kind::ACK_FRAME if detail => AckFrame::SIZE + AckFrameDetail::SIZE,
            kind::ACK_FRAME => AckFrame::SIZE,
            kind::LOSS_EVENT => LossEvent::SIZE,
            other => panic!("kind {other} carries no Outcomes"),
        };
        let stride = Outcome::SIZE + if detail { OutcomeDetail::SIZE } else { 0 };
        let chunks = self.payload[lead..].chunks_exact(stride);
        assert!(chunks.remainder().is_empty(), "{:?}", self.header);
        chunks.map(Outcome::decode).collect()
    }
}

/// Returns the records of type `R` that fill `bytes`.
#[allow(
    clippy::chunks_exact_to_as_chunks,
    reason = "R::SIZE is a generic constant, which as_chunks cannot take"
)]
pub(super) fn decode_all<R: TapRecord>(bytes: &[u8]) -> Vec<R> {
    bytes.chunks_exact(R::SIZE).map(R::decode).collect()
}

/// Returns every group in `tap`, in order.
pub(super) fn groups(tap: &TapBuf) -> Vec<Group> {
    tap.groups()
        .map(|group| Group {
            header: group.header,
            payload: group.payload.to_vec(),
        })
        .collect()
}

/// Returns the groups of `kind` in `tap`.
pub(super) fn of_kind(tap: &TapBuf, kind: u8) -> Vec<Group> {
    groups(tap)
        .into_iter()
        .filter(|group| group.header.kind == kind)
        .collect()
}

/// Returns `t` as a record time of `tap`: signed microseconds from its epoch.
pub(super) fn record_time(tap: &TapBuf, t: Instant) -> i32 {
    let epoch = tap.epoch().expect("a buffer with records has an epoch");
    let micros = if t >= epoch {
        i128::try_from((t - epoch).as_micros()).unwrap()
    } else {
        -i128::try_from((epoch - t).as_micros()).unwrap()
    };
    i32::try_from(micros).unwrap()
}

/// Returns the connection of `peer` and its buffer, tagged with its key.
pub(super) fn split(peer: &mut Peer) -> (&mut Connection, &mut TapBuf) {
    peer.tap.set_conn(peer.key.index, peer.key.generation);
    (
        peer.conn.as_mut().expect("the peer has a connection"),
        &mut peer.tap,
    )
}

/// Returns the smallest tx_seq of the front records of `conn`'s sent rings, or its tx_seq when
/// every ring is empty.
fn oldest_tx_seq(conn: &Connection) -> u64 {
    Space::ALL
        .into_iter()
        .filter_map(|space| conn.recovery.space(space).front_tx_seq())
        .min()
        .unwrap_or(conn.tx_seq)
}

/// A pair whose handshake and its acknowledgments are over, with the server's mask set. The pair
/// does not run again: the tests run the server's transmit attempts by hand and hand it ACK frames
/// in client packets that the client never sent.
pub(super) struct Scene {
    pub(super) pair: Pair,
    pub(super) stream: StreamId,
    /// The packet number of the next forged client packet.
    client_pn: u64,
}

impl Scene {
    pub(super) fn new(mask: u16) -> Self {
        Self::with(&Setup::default(), mask)
    }

    pub(super) fn with(setup: &Setup, mask: u16) -> Self {
        let (_, mut pair) = handshake(setup.pair());
        pair.run(pair.now + Duration::from_secs(1));
        // The run ends at its last event; a step at its limit gives the connections the current
        // time, at which the mask is set.
        pair.step();
        assert_eq!(
            (pair.to_server.next_arrival(), pair.to_client.next_arrival()),
            (None, None),
            "a datagram is still in flight"
        );
        let client_pn = pair.client.conn().recovery.space(Space::Data).next_pn();
        let server = pair.server.conn_mut();
        server.set_tap_mask(mask, pair.now);
        let stream = server.open_stream(Dir::Uni, ORDER).unwrap();
        Self {
            pair,
            stream,
            client_pn,
        }
    }

    pub(super) fn server(&self) -> &Connection {
        self.pair.server.conn()
    }

    pub(super) fn tap(&self) -> &TapBuf {
        &self.pair.server.tap
    }

    pub(super) fn advance(&mut self, by: Duration) {
        self.pair.now += by;
    }

    /// Has the server write `len` bytes on its stream and make one attempt at the current time.
    /// Returns the 1-RTT packet numbers it sent.
    pub(super) fn send(&mut self, len: usize) -> RangeInclusive<u64> {
        let now = self.pair.now;
        let limits = self.pair.limits();
        let (conn, tap) = split(&mut self.pair.server);
        let first = conn.recovery.space(Space::Data).next_pn();
        let mut data = Bytes::from(vec![7; len]);
        conn.stream(self.stream).unwrap().send(&mut data).unwrap();
        let mut sink = VecSink::new(1500);
        let outcome = conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(tap));
        assert!(outcome.datagrams > 0, "nothing sent at {now:?}");
        first..=conn.recovery.space(Space::Data).next_pn() - 1
    }

    /// Has the server make one attempt at the current time without new data. Returns the 1-RTT
    /// packet numbers it sent.
    pub(super) fn flush(&mut self) -> Vec<u64> {
        let first = self.server().recovery.space(Space::Data).next_pn();
        self.attempt();
        (first..self.server().recovery.space(Space::Data).next_pn()).collect()
    }

    /// Has the server make one attempt at the current time, and returns its datagrams.
    pub(super) fn attempt(&mut self) -> Vec<SentDatagram> {
        let limits = self.pair.limits();
        let (conn, tap) = split(&mut self.pair.server);
        let mut sink = VecSink::new(1500);
        conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(tap));
        sink.take()
    }

    /// Moves to the server's loss deadline and runs its loss timer there, with its buffer.
    pub(super) fn fire_loss(&mut self) {
        let at = self
            .server()
            .loss_deadline()
            .expect("a loss timer is armed");
        self.pair.now = self.pair.now.max(at);
        let now = self.pair.now;
        let (conn, tap) = split(&mut self.pair.server);
        conn.on_loss_deadline(now, Some(tap));
    }

    /// Returns the flags of the server's 1-RTT packet `pn`.
    fn flags(&self, pn: u64) -> SentFlags {
        self.server()
            .recovery
            .space(Space::Data)
            .get(pn)
            .unwrap()
            .flags
    }

    /// Hands the server, at the current time, a client packet holding one ACK frame of `ranges`,
    /// largest first, with ACK Delay `delay` in the peer's units.
    pub(super) fn ack(&mut self, ranges: &[RangeInclusive<u64>], delay: u64) -> RecvSummary {
        self.ack_ecn(ranges, delay, None)
    }

    /// Hands the server, as [`ack`](Self::ack) does, an ACK frame that is an ACK_ECN frame with
    /// `ecn`'s counts if `ecn` is set.
    pub(super) fn ack_ecn(
        &mut self,
        ranges: &[RangeInclusive<u64>],
        delay: u64,
        ecn: Option<EcnCounts>,
    ) -> RecvSummary {
        let pn = self.client_pn;
        let client = self.pair.client.conn();
        let mut forge = Forge::of(client, Space::Data, pn, &[]);
        forge.ack = Some(ranges[0].clone());
        forge.older = &ranges[1..];
        forge.ack_delay = VarInt::from_u64(delay).unwrap();
        forge.ecn = ecn;
        self.receive(&forge)
    }

    /// Hands the server, at the current time, a client packet holding a PING.
    fn ping(&mut self) -> RecvSummary {
        let pn = self.client_pn;
        let client = self.pair.client.conn();
        self.receive(&Forge::of(client, Space::Data, pn, &[Frame::Ping]))
    }

    /// Hands the server, at the current time, the client packet `forge`.
    fn receive(&mut self, forge: &Forge<'_>) -> RecvSummary {
        self.receive_from(client_addr(), forge)
    }

    /// Hands the server, at the current time, the client packet `forge`, from `src`.
    fn receive_from(&mut self, src: SocketAddr, forge: &Forge<'_>) -> RecvSummary {
        let now = self.pair.now;
        self.client_pn += 1;
        let mut data = forge.seal(self.pair.client.conn());
        let meta = RxMeta {
            src,
            dst_ip: None,
            ecn: Ecn::NotEct,
            ttl: None,
            stride: 0,
            rx_time: RxTime::at(now),
        };
        let (conn, tap) = split(&mut self.pair.server);
        conn.recv_batch(
            now,
            &mut [RxDatagram {
                meta: &meta,
                data: &mut data,
            }],
            Some(tap),
        )
    }
}

#[test]
fn an_acked_range_gives_one_ack_frame_and_ascending_outcomes() {
    let mut scene = Scene::new(mask::RECOVERY);
    let mut pns = Vec::new();
    for _ in 0..5 {
        pns.extend(scene.send(100));
        scene.advance(MS);
    }
    assert_eq!(pns.len(), 5, "one packet per attempt");
    let (first, largest) = (pns[0], pns[4]);
    let sent = |scene: &Scene, pn| {
        let packet = scene.server().recovery.space(Space::Data).get(pn).unwrap();
        (packet.time_sent(), packet.tx_seq, packet.size)
    };
    let (largest_sent, largest_tx, _) = sent(&scene, largest);
    let sizes: Vec<u16> = pns.iter().map(|&pn| sent(&scene, pn).2).collect();
    scene.advance(20 * MS);
    let tx_seq = scene.server().tx_seq;
    let bytes_before = scene.server().stats().bytes_acked;
    let exponent = scene.server().peer_ack_delay_exponent;
    scene.ack(&[first..=largest], 100);

    let acks = of_kind(scene.tap(), kind::ACK_FRAME);
    assert_eq!(
        acks.len(),
        1,
        "one AckFrame group: {:?}",
        groups(scene.tap())
    );
    let group = &acks[0];
    let key = scene.pair.server.key;
    assert_eq!(
        (
            group.header.slot,
            group.header.generation,
            group.header.space
        ),
        (key.index, key.generation, Space::Data.index() as u8),
        "the group carries the connection's key and the space"
    );
    assert_eq!(
        group.header.flags & (flags::NONE_NEWLY_ACKED | flags::NO_RTT_SAMPLE),
        0,
        "a newly acked largest packet gives the newly acked fields and an RTT sample"
    );
    let frame: AckFrame = group.lead();
    let tap = scene.tap();
    let now = scene.pair.now;
    assert_eq!(
        frame,
        AckFrame {
            largest_pn: largest,
            newly_acked_tx_seq: largest_tx,
            tx_seq,
            bytes_acked: scene.server().stats().bytes_acked - bytes_before,
            oldest_tx_seq: oldest_tx_seq(scene.server()),
            t_recv: record_time(tap, now),
            ack_delay_us: 100 << exponent,
            newly_acked_time_sent: record_time(tap, largest_sent),
            rtt_sample_us: u32::try_from((now - largest_sent).as_micros()).unwrap(),
        }
    );
    assert_eq!(
        frame.bytes_acked,
        sizes.iter().map(|&size| u64::from(size)).sum::<u64>(),
        "the five packets' bytes"
    );
    let outcomes: Vec<(u64, u16, u8)> = group
        .outcomes()
        .iter()
        .map(|o| (largest - o.pn_delta as u64, o.size, o.kind))
        .collect();
    let expected: Vec<(u64, u16, u8)> = pns
        .iter()
        .zip(&sizes)
        .map(|(&pn, &size)| (pn, size, outcome::ACKED))
        .collect();
    assert_eq!(outcomes, expected, "five acked Outcomes, ascending");

    // Once every record is acknowledged and old enough to be pruned, the bound is the tx_seq at
    // processing.
    scene.advance(Duration::from_secs(5));
    scene.ack(&[first..=largest], 0);
    let last = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
    let frame: AckFrame = last.lead();
    assert_eq!(
        Space::ALL.map(|space| scene.server().recovery.space(space).front_tx_seq()),
        [None; 3],
        "every ring pruned"
    );
    assert_eq!(frame.oldest_tx_seq, scene.server().tx_seq);
    assert_eq!(frame.oldest_tx_seq, frame.tx_seq);
}

#[test]
fn the_oldest_tx_seq_is_the_smallest_front_over_the_spaces() {
    let (_, mut pair) = start(Setup::default().pair());
    pair.client
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, pair.now);
    let limit = pair.now + Duration::from_secs(1);
    assert!(
        pair.run_until(limit, |pair| {
            pair.client
                .conn()
                .recovery
                .space(Space::Handshake)
                .ack_eliciting_in_flight()
                > 0
        }),
        "the client never sent its Finished"
    );
    // Before the server answers, the client sends 1-RTT data in two datagrams of its own.
    let (client, _) = split(&mut pair.client);
    let id = client.open_stream(Dir::Uni, ORDER).unwrap();
    for _ in 0..2 {
        pair.now += MS;
        let limits = pair.limits();
        let (client, tap) = split(&mut pair.client);
        let mut data = Bytes::from_static(b"one-rtt data");
        client.stream(id).unwrap().send(&mut data).unwrap();
        client.poll_transmit(
            &limits,
            &mut VecSink::new(1500),
            &mut InlineSealer,
            Some(tap),
        );
    }
    // Long after, the server acknowledges every 1-RTT packet of the client's but the last, so
    // the 1-RTT ring keeps only that one, while the Finished is still outstanding.
    pair.now += Duration::from_secs(5);
    let now = pair.now;
    let server = pair.server.conn();
    let client = pair.client.conn();
    let last = client.recovery.space(Space::Data).next_pn() - 1;
    let mut forge = Forge::of(
        server,
        Space::Data,
        server.recovery.space(Space::Data).next_pn(),
        &[],
    );
    forge.ack = Some(0..=last - 1);
    let mut data = forge.seal(server);
    let meta = RxMeta {
        src: super::tests::server_addr(),
        dst_ip: None,
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    };
    let (client, tap) = split(&mut pair.client);
    client.recv_batch(
        now,
        &mut [RxDatagram {
            meta: &meta,
            data: &mut data,
        }],
        Some(tap),
    );
    let fronts = [Space::Handshake, Space::Data]
        .map(|space| pair.client.conn().recovery.space(space).front_tx_seq());
    let [Some(handshake_front), Some(data_front)] = fronts else {
        panic!("Handshake and 1-RTT packets outstanding: {fronts:?}");
    };
    assert!(
        handshake_front < data_front,
        "the 1-RTT ring kept only a later datagram's packet: {fronts:?}"
    );
    let acks = of_kind(&pair.client.tap, kind::ACK_FRAME);
    let group = acks
        .iter()
        .find(|group| group.header.space == Space::Data.index() as u8)
        .expect("an AckFrame group of the 1-RTT ACK");
    let frame: AckFrame = group.lead();
    assert_eq!(
        frame.oldest_tx_seq, handshake_front,
        "the smaller of the two spaces' fronts"
    );
}

/// Returns the packet numbers and kinds of `group`'s Outcomes, decoded from their deltas below
/// its reference packet number `reference`.
fn decoded(group: &Group, reference: u64) -> Vec<(u64, u8)> {
    group
        .outcomes()
        .iter()
        .map(|o| {
            let pn = i128::from(reference) - i128::from(o.pn_delta);
            (u64::try_from(pn).unwrap(), o.kind)
        })
        .collect()
}

/// Has the scene's server send `n` packets, one per attempt, 1 ms apart, and returns them.
fn send_packets(scene: &mut Scene, n: usize) -> Vec<u64> {
    let mut pns = Vec::new();
    for _ in 0..n {
        pns.extend(scene.send(100));
        scene.advance(MS);
    }
    assert_eq!(pns.len(), n, "one packet per attempt");
    pns
}

#[test]
fn outcomes_come_in_the_order_ack_processing_reports_them() {
    // Two ranges: the larger range first, each ascending.
    let mut scene = Scene::new(mask::RECOVERY);
    let p = send_packets(&mut scene, 5);
    scene.advance(5 * MS);
    scene.ack(&[p[3]..=p[4], p[0]..=p[1]], 0);
    let group = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
    let frame: AckFrame = group.lead();
    assert_eq!(frame.largest_pn, p[4]);
    assert_eq!(
        decoded(&group, frame.largest_pn),
        [p[3], p[4], p[0], p[1]].map(|pn| (pn, outcome::ACKED)),
    );

    // One range over a hole and packets above the previous largest: the new packets first,
    // ascending, then the hole.
    let mut scene = Scene::new(mask::RECOVERY);
    let q = send_packets(&mut scene, 4);
    scene.advance(5 * MS);
    scene.ack(&[q[1]..=q[1]], 0);
    scene.ack(&[q[0]..=q[3]], 0);
    let group = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
    let frame: AckFrame = group.lead();
    assert_eq!(
        decoded(&group, frame.largest_pn),
        [q[2], q[3], q[0]].map(|pn| (pn, outcome::ACKED)),
        "the new packets, then the hole"
    );
}

#[test]
fn threshold_loss_gives_a_lost_outcome_and_a_late_ack_one_acked_after_loss() {
    let mut scene = Scene::new(mask::RECOVERY);
    let p = send_packets(&mut scene, 5);
    scene.advance(5 * MS);
    scene.ack(&[p[1]..=p[4]], 0);
    let group = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
    assert_eq!(
        decoded(&group, p[4]),
        [
            (p[1], outcome::ACKED),
            (p[2], outcome::ACKED),
            (p[3], outcome::ACKED),
            (p[4], outcome::ACKED),
            (p[0], outcome::LOST),
        ],
        "the frame that passes the packet threshold declares the first packet lost"
    );
    assert_eq!(group.outcomes()[4].flags, 0, "lost, not dropped");
    scene.advance(MS);
    scene.ack(&[p[0]..=p[4]], 0);
    let group = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
    assert_eq!(
        decoded(&group, p[4]),
        [(p[0], outcome::ACKED_AFTER_LOSS)],
        "a late ACK of the lost packet"
    );
}

/// Has the scene's server, whose ACK policy acknowledges every other ack-eliciting packet, answer
/// two client PINGs with one ACK-only packet, and returns it.
pub(super) fn send_ack_only(scene: &mut Scene) -> u64 {
    scene.ping();
    scene.ping();
    let sent = scene.flush();
    assert_eq!(sent.len(), 1, "one ACK-only packet");
    assert_eq!(
        scene.flags(sent[0]),
        SentFlags::empty(),
        "not ack-eliciting"
    );
    sent[0]
}

/// What the server's 1-RTT packet `pn` became: its tx_seq, send time and size.
fn sent_record(scene: &Scene, pn: u64) -> (u64, Instant, u16) {
    let packet = scene.server().recovery.space(Space::Data).get(pn).unwrap();
    (packet.tx_seq, packet.time_sent(), packet.size)
}

/// The ACK side of the untracked-packets case.
struct Untracked {
    scene: Scene,
    /// The server's ACK-only packets: one acknowledged with a data packet, one acknowledged on its
    /// own, one declared lost.
    ack_only: [u64; 3],
    /// The server's data packets, with their tx_seq, send time and size.
    data: Vec<(u64, (u64, Instant, u16))>,
    /// The packets the last frame declared lost.
    lossy_lost: u64,
}

/// Runs the ACK side of the untracked-packets case with the server's mask at `mask`: the server
/// sends ACK-only packets among its data, and the client acknowledges or loses them.
fn untracked_acks(mask: u16) -> Untracked {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .ack_policy(every_other_packet())
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let mut scene = Scene::with(&setup, mask);
    let mut data = Vec::new();
    let a0 = send_ack_only(&mut scene);
    let d0 = send_packets(&mut scene, 1)[0];
    data.push((d0, sent_record(&scene, d0)));
    let a1 = send_ack_only(&mut scene);
    scene.advance(MS);
    // The largest packet acknowledged is ACK-only; the other is a data packet.
    scene.ack(&[d0..=a1], 0);
    scene.advance(MS);
    // A frame of only an ACK-only packet.
    scene.ack(&[a0..=a0], 0);
    // An ACK-only packet declared lost by the packet threshold.
    let a2 = send_ack_only(&mut scene);
    let d = send_packets(&mut scene, 4);
    data.extend(d.iter().map(|&pn| (pn, sent_record(&scene, pn))));
    scene.advance(MS);
    let lost = scene.server().stats().lost_packets;
    scene.ack(&[d[0]..=d[3]], 0);
    let lossy_lost = scene.server().stats().lost_packets - lost;
    Untracked {
        scene,
        ack_only: [a0, a1, a2],
        data,
        lossy_lost,
    }
}

/// Returns the AckSample records of `tap`, each with its group's header, checking that each group
/// holds one record.
#[cfg(feature = "ack-samples")]
fn ack_samples(tap: &TapBuf) -> Vec<(GroupHeader, AckSample)> {
    of_kind(tap, kind::ACK_SAMPLE)
        .into_iter()
        .map(|group| {
            assert_eq!(group.payload.len(), AckSample::SIZE, "{:?}", group.header);
            (group.header, group.lead())
        })
        .collect()
}

/// Returns `t` as a nanosecond time of `tap`, an AckSample's or a RecvTsEntry's: signed
/// nanoseconds from its epoch.
fn sample_time(tap: &TapBuf, t: Instant) -> i64 {
    let epoch = tap.epoch().expect("a buffer with records has an epoch");
    let nanos = if t >= epoch {
        i128::try_from((t - epoch).as_nanos()).unwrap()
    } else {
        -i128::try_from((epoch - t).as_nanos()).unwrap()
    };
    i64::try_from(nanos).unwrap()
}

#[cfg(feature = "ack-samples")]
#[test]
fn an_ack_frame_under_the_sample_bit_writes_an_ack_sample_of_its_facts() {
    let mut scene = Scene::new(mask::ACK_SAMPLE);
    let p = send_packets(&mut scene, 3);
    let records: Vec<_> = p.iter().map(|&pn| sent_record(&scene, pn)).collect();
    let bytes: u64 = records.iter().map(|&(_, _, size)| u64::from(size)).sum();
    scene.advance(2 * MS);
    scene.pair.server.tap.clear();
    // An ACK Delay of 100 in the peer's units, 2^3 µs.
    scene.ack(&[p[0]..=p[2]], 100);
    let tap = scene.tap();
    assert_eq!(groups(tap).len(), 1, "the AckSample group alone");
    let [(header, record)] = ack_samples(tap)[..] else {
        panic!("one AckSample");
    };
    assert_eq!(header.space, Space::Data.index() as u8);
    assert_eq!(header.flags & flags::DETAIL, 0);
    assert_ne!(record.flags & ack_sample::L_NEWLY_ACKED, 0, "{record:?}");
    let expected = AckSample {
        largest_pn: p[2],
        bytes_acked: bytes,
        t_recv_ns: sample_time(tap, scene.pair.now),
        l_sent_ns: sample_time(tap, records[2].1),
        al_us: record.al_us,
        ack_delay_us: 800,
        frame_bytes: u32::try_from(bytes).unwrap(),
        frame_count: 3,
        flags: record.flags,
        reserved: [0; 5],
    };
    assert_eq!(record, expected);
}

#[cfg(feature = "ack-samples")]
#[test]
fn a_frame_writes_an_ack_sample_if_it_newly_acknowledges_a_tracked_packet() {
    let Untracked {
        scene,
        ack_only: [_, a1, _],
        data,
        ..
    } = untracked_acks(mask::ACK_SAMPLE);
    let samples: Vec<AckSample> = ack_samples(scene.tap())
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    let (d0, (_, _, d0_size)) = data[0];
    let d3 = data[4].0;
    // The frame whose largest packet is ACK-only newly acknowledges one data packet, and the
    // frame of an ACK-only packet alone writes none.
    assert_eq!(
        samples
            .iter()
            .map(|r| (r.largest_pn, r.frame_count, r.flags))
            .collect::<Vec<_>>(),
        [(a1, 1, 0), (d3, 4, samples[1].flags)]
    );
    assert_eq!(samples[0].frame_bytes, u32::from(d0_size));
    assert_eq!((samples[0].l_sent_ns, samples[0].al_us), (0, 0));
    assert_ne!(samples[1].flags & ack_sample::L_NEWLY_ACKED, 0);
    assert!(d0 < a1);
}

#[cfg(feature = "ack-samples")]
#[test]
fn after_a_late_start_a_packet_sent_after_the_set_carries_last_acked_state() {
    // The scene sets the mask after the handshake's acknowledgments: a late start. A frame that
    // arrives after the packet was sent passes the gate, as the frame before the set that the
    // packet's state holds arrived before the send.
    let mut scene = Scene::new(mask::ACK_SAMPLE);
    let counters = scene.pair.server.conn_mut().take_counters();
    assert_eq!(counters.tap_late_starts, 1);
    let p = send_packets(&mut scene, 1);
    scene.ack(&[p[0]..=p[0]], 0);
    let [(_, record)] = ack_samples(scene.tap())[..] else {
        panic!("one AckSample");
    };
    assert_eq!(
        record.flags,
        ack_sample::L_NEWLY_ACKED | ack_sample::LAST_ACKED | ack_sample::GATE_PASS
    );
}

#[cfg(feature = "ack-samples")]
#[test]
fn a_frame_of_untracked_packets_alone_before_the_set_makes_no_late_start() {
    // The client's padded ACK-only Initial is in flight but not ack-eliciting. A frame that newly
    // acknowledges it alone gives mvfst no last-acked state, so a set after it is not late.
    let Accepted {
        now,
        mut client,
        server,
    } = accepted(&Setup::default());
    let ping = Forge::of(&server, Space::Initial, 0, &[Frame::Ping]);
    deliver(&mut client, now, server_addr(), ping.seal(&server));
    let mut sink = VecSink::new(1500);
    client.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
    assert!(padded_initial_in_flight(&client));
    let padded = client.recovery.space(Space::Initial).next_pn() - 1;
    let mut ack = Forge::of(&server, Space::Initial, 1, &[]);
    ack.ack = Some(padded..=padded);
    deliver(&mut client, now, server_addr(), ack.seal(&server));
    assert!(
        client.stats.bytes_acked > 0,
        "the padded packet newly acknowledged"
    );
    client.set_tap_mask(mask::ACK_SAMPLE, now);
    assert_eq!(client.take_counters().tap_late_starts, 0);
}

#[cfg(feature = "ack-samples")]
#[test]
fn an_ack_delay_past_the_rtt_leaves_the_gate_unresolved_or_fails_it() {
    // After a late start, a frame whose ACK Delay takes its adjusted time before its largest
    // packet's send time leaves the gate unresolved. A packet sent after that frame holds its
    // adjusted time, and a later frame with an earlier adjusted time fails the gate.
    let mut scene = Scene::new(mask::ACK_SAMPLE);
    let p = send_packets(&mut scene, 2);
    // 8 ms of ACK Delay, 2 ms after the first packet.
    scene.ack(&[p[0]..=p[0]], 1_000);
    let q = send_packets(&mut scene, 1);
    // 12 ms, 1 ms later.
    scene.ack(&[q[0]..=q[0]], 1_500);
    scene.ack(&[p[1]..=p[1]], 0);
    let flags: Vec<u8> = ack_samples(scene.tap())
        .iter()
        .map(|(_, r)| r.flags)
        .collect();
    let state = ack_sample::L_NEWLY_ACKED | ack_sample::LAST_ACKED;
    assert_eq!(
        flags,
        [
            state | ack_sample::GATE_UNRESOLVED,
            state,
            state | ack_sample::GATE_PASS
        ]
    );
}

#[cfg(feature = "ack-samples")]
#[test]
fn an_ack_delay_over_1000_s_counts_as_0() {
    // mvfst's decoder takes an ACK Delay above 1000 s as 0, so the frame's adjusted time is its
    // receive time, and its record carries 0. An ACK Delay of 1000 s stays.
    let mut scene = Scene::new(mask::ACK_SAMPLE);
    // In the peer's units of 8 µs: 0, then 1000 s and 8 µs, then 1000 s.
    for delay in [0, 125_000_001, 125_000_000] {
        let p = scene.send(100);
        scene.advance(MS);
        scene.ack(&[p], delay);
    }
    let samples: Vec<(u32, u8)> = ack_samples(scene.tap())
        .iter()
        .map(|(_, r)| (r.ack_delay_us, r.flags))
        .collect();
    let state = ack_sample::L_NEWLY_ACKED | ack_sample::LAST_ACKED;
    assert_eq!(
        samples,
        [
            (0, state | ack_sample::GATE_PASS),
            (0, state | ack_sample::GATE_PASS),
            (1_000_000_000, state)
        ]
    );
}

/// Runs, on a scene under `mask`, 5 ms of idle time from the set, a write, an ACK frame of it 1 ms
/// later, 7 ms more and another write and ACK frame. Returns each AckSample's application-limited
/// time and the server's buffer.
#[cfg(feature = "ack-samples")]
fn sampled_app_limited_times(mask: u16) -> (Vec<u64>, TapBuf) {
    let mut scene = Scene::new(mask);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    for idle in [5 * MS, 7 * MS] {
        scene.advance(idle);
        let p = scene.send(100);
        scene.advance(MS);
        scene.ack(&[p], 0);
    }
    let times = ack_samples(scene.tap())
        .iter()
        .map(|(_, r)| r.al_us)
        .collect();
    let tap = std::mem::take(&mut scene.pair.server.tap);
    (times, tap)
}

#[cfg(feature = "ack-samples")]
#[test]
fn an_ack_sample_carries_the_app_limited_time_of_its_largest_packet() {
    // The tracker runs under bit 11 alone, and a sample's time is that of the DETAIL extension
    // of its largest packet's Sent record.
    let (times, _) = sampled_app_limited_times(mask::ACK_SAMPLE);
    // The second write follows 1 + 7 ms of idle time after the first.
    assert_eq!(times, [5_000, 13_000]);
    let (with_detail, tap) =
        sampled_app_limited_times(mask::ACK_SAMPLE | mask::SENT | mask::DETAIL);
    assert_eq!(with_detail, times);
    let details = sent_details(&tap);
    for (_, record) in ack_samples(&tap) {
        let (_, detail) = details
            .iter()
            .find(|(sent, _)| sent.pn == record.largest_pn)
            .expect("the largest packet's Sent record");
        assert_eq!(record.al_us, detail.total_app_limited_us);
    }
}

#[cfg(feature = "ack-samples")]
#[test]
fn a_packet_sent_before_the_set_has_an_unknown_app_limited_time() {
    let mut scene = Scene::new(0);
    let p = scene.send(100);
    scene.advance(MS);
    let now = scene.pair.now;
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::ACK_SAMPLE, now);
    scene.ack(&[p], 0);
    let [(_, record)] = ack_samples(scene.tap())[..] else {
        panic!("one AckSample");
    };
    assert_eq!(
        (record.flags, record.al_us),
        (ack_sample::L_NEWLY_ACKED | ack_sample::AL_UNKNOWN, 0)
    );
}

#[cfg(feature = "ack-samples")]
#[test]
fn bit_11_set_after_application_limited_time_starts_from_its_total() {
    // DETAIL counts 5 ms of idle time before a write that fills the window, so the connection is
    // not application-limited when bit 11 turns on. A packet sent before any write from idle
    // carries the total from before the set, as the DETAIL extension of its Sent record does.
    let mut scene = Scene::new(mask::SENT | mask::DETAIL);
    scene.advance(5 * MS);
    let first = *fill_window(&mut scene).start();
    let now = scene.pair.now;
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::SENT | mask::DETAIL | mask::ACK_SAMPLE, now);
    scene.advance(MS);
    scene.ack(&[first..=first], 0);
    scene.pair.server.tap.clear();
    let p = scene.send(100);
    scene.advance(MS);
    scene.ack(&[p], 0);
    let [(_, record)] = ack_samples(scene.tap())[..] else {
        panic!("one AckSample");
    };
    let details = sent_details(scene.tap());
    let (_, detail) = details
        .iter()
        .find(|(sent, _)| sent.pn == record.largest_pn)
        .expect("the largest packet's Sent record");
    assert_eq!(record.flags & ack_sample::AL_UNKNOWN, 0);
    assert_eq!((record.al_us, detail.total_app_limited_us), (5_000, 5_000));
}

#[cfg(feature = "ack-samples")]
#[test]
fn a_mask_set_at_the_start_has_no_late_start() {
    // The client's first datagram acknowledges the server's Initial and Handshake packets in two
    // frames, whose largest packets were sealed before any frame, so they have no last-acked
    // state; the packet sealed after them has, and arrives after their adjusted times.
    let (epoch, mut pair) = start(Setup::default().pair());
    pair.server.tap_mask = mask::ACK_SAMPLE;
    assert!(pair.handshake(epoch + Duration::from_secs(10)));
    pair.run(pair.now + Duration::from_secs(1));
    assert_eq!(pair.server.conn_mut().take_counters().tap_late_starts, 0);
    let flags: Vec<u8> = ack_samples(&pair.server.tap)
        .iter()
        .map(|(_, r)| r.flags)
        .collect();
    let state = ack_sample::LAST_ACKED | ack_sample::GATE_PASS;
    assert_eq!(
        flags,
        [
            ack_sample::L_NEWLY_ACKED,
            ack_sample::L_NEWLY_ACKED,
            ack_sample::L_NEWLY_ACKED | state
        ]
    );
}

/// Runs, on a scene under `mask`, a write and an ACK frame of it.
#[cfg(feature = "ack-samples")]
fn sampled_write(mask: u16) -> Scene {
    let mut scene = Scene::new(mask);
    let p = scene.send(100);
    scene.advance(MS);
    scene.ack(&[p], 0);
    scene
}

/// Takes the server's counters and returns its step log's high water.
#[cfg(feature = "ack-samples")]
fn take_high_water(scene: &mut Scene) -> u32 {
    let counters = scene.pair.server.conn_mut().take_counters();
    counters.tap_step_log_high_water
}

#[cfg(feature = "ack-samples")]
#[test]
fn without_the_sample_bit_there_is_no_ack_sample_or_step_log() {
    for mask in [0, FULL_MASK] {
        let mut scene = sampled_write(mask);
        assert!(ack_samples(scene.tap()).is_empty(), "{mask:#x}");
        assert!(scene.server().sample.is_none(), "{mask:#x}");
        assert_eq!(take_high_water(&mut scene), 0, "{mask:#x}");
    }
    // Bit 11 turned off with an ACK bit left on: the derivation goes, and the next frame writes
    // no AckSample.
    let mut scene = sampled_write(mask::ACK_SAMPLE | mask::ACK_FRAME);
    assert!(scene.server().sample.is_some());
    let now = scene.pair.now;
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::ACK_FRAME, now);
    assert!(scene.server().sample.is_none());
    take_high_water(&mut scene);
    scene.pair.server.tap.clear();
    let p = scene.send(100);
    scene.advance(MS);
    scene.ack(&[p], 0);
    assert_eq!(of_kind(scene.tap(), kind::ACK_FRAME).len(), 1);
    assert!(ack_samples(scene.tap()).is_empty());
    assert_eq!(take_high_water(&mut scene), 0);
}

#[cfg(feature = "ack-samples")]
#[test]
fn the_step_logs_high_water_is_counted_when_it_rises() {
    // The set's step, then the frame's after the write's datagram.
    let mut scene = sampled_write(mask::ACK_SAMPLE);
    assert_eq!(take_high_water(&mut scene), 2);
    // The frame pruned the set's step, so another write and its frame do not raise it.
    scene.advance(MS);
    let p = scene.send(100);
    scene.advance(MS);
    scene.ack(&[p], 0);
    assert_eq!(take_high_water(&mut scene), 0);
}

#[cfg(feature = "ack-samples")]
#[test]
fn the_step_logs_high_water_counts_the_sets_step_and_a_writes() {
    let mut scene = Scene::new(mask::ACK_SAMPLE);
    assert_eq!(take_high_water(&mut scene), 1, "the set's step");
    // A write at once leaves the total at the set's and logs nothing; one after 5 ms of idle
    // time logs its total after the first write's datagram.
    scene.send(100);
    assert_eq!(take_high_water(&mut scene), 0);
    scene.advance(5 * MS);
    scene.send(100);
    assert_eq!(take_high_water(&mut scene), 2);
}

#[cfg(feature = "ack-samples")]
#[test]
fn an_ack_sample_follows_its_frames_ack_frame_and_precedes_its_stream_groups() {
    let cases: [(u16, &[u8]); 3] = [
        (mask::ACK_FRAME, &[kind::ACK_FRAME, kind::ACK_SAMPLE]),
        (
            STREAMS,
            &[kind::ACK_SAMPLE, kind::STREAM_PROGRESS, kind::STREAM_ACK],
        ),
        (
            FULL_MASK,
            &[
                kind::ACK_FRAME,
                kind::ACK_SAMPLE,
                kind::STREAM_PROGRESS,
                kind::STREAM_ACK,
            ],
        ),
    ];
    let alone = sampled_write(mask::ACK_SAMPLE);
    let [(_, expected)] = ack_samples(alone.tap())[..] else {
        panic!("one AckSample");
    };
    for (others, kinds) in cases {
        let mut scene = Scene::new(mask::ACK_SAMPLE | others);
        let p = scene.send(100);
        scene.advance(MS);
        scene.pair.server.tap.clear();
        scene.ack(&[p], 0);
        let written: Vec<u8> = groups(scene.tap()).iter().map(|g| g.header.kind).collect();
        assert_eq!(written, kinds, "{others:#x}");
        let [(_, record)] = ack_samples(scene.tap())[..] else {
            panic!("one AckSample");
        };
        let facts = |r: &AckSample| {
            (
                r.largest_pn,
                r.bytes_acked,
                r.al_us,
                r.ack_delay_us,
                r.frame_bytes,
                r.frame_count,
                r.flags,
            )
        };
        assert_eq!(facts(&record), facts(&expected), "{others:#x}");
    }
}

#[cfg(feature = "ack-samples")]
#[test]
fn bit_11_and_the_ack_bits_count_one_byte_total() {
    // A frame under bit 11 alone, one with an ACK bit, then one with the stream bits: each
    // AckSample carries the running total, and the AckFrame of its frame the same.
    let mut scene = Scene::new(mask::ACK_SAMPLE);
    let mut total = 0;
    let mut expected = Vec::new();
    let mut written = Vec::new();
    for others in [0, mask::ACK_FRAME, STREAMS] {
        let now = scene.pair.now;
        scene
            .pair
            .server
            .conn_mut()
            .set_tap_mask(mask::ACK_SAMPLE | others, now);
        let p = scene.send(100);
        total += u64::from(sent_record(&scene, *p.start()).2);
        scene.advance(MS);
        scene.pair.server.tap.clear();
        scene.ack(&[p], 0);
        let [(_, record)] = ack_samples(scene.tap())[..] else {
            panic!("one AckSample");
        };
        let frames: Vec<u64> = of_kind(scene.tap(), kind::ACK_FRAME)
            .iter()
            .map(|g| g.lead::<AckFrame>().bytes_acked)
            .collect();
        let ack_frames = if others == mask::ACK_FRAME {
            vec![total]
        } else {
            vec![]
        };
        expected.push((total, ack_frames));
        written.push((record.bytes_acked, frames));
    }
    assert_eq!(written, expected);
}

#[test]
fn untracked_packets_write_nothing_on_the_ack_side() {
    let Untracked {
        scene,
        ack_only: [a0, a1, a2],
        data,
        lossy_lost,
    } = untracked_acks(mask::RECOVERY);
    let acks = of_kind(scene.tap(), kind::ACK_FRAME);
    let pns = |group: &Group| -> Vec<u64> {
        let frame: AckFrame = group.lead();
        decoded(group, frame.largest_pn)
            .into_iter()
            .map(|(pn, _)| pn)
            .collect()
    };
    let [mixed, only_untracked, lossy] = &acks[..] else {
        panic!("three AckFrame groups: {acks:?}");
    };
    let (d0, (d0_tx, d0_time, d0_size)) = data[0];
    let frame: AckFrame = mixed.lead();
    assert_eq!(
        (
            frame.largest_pn,
            frame.newly_acked_tx_seq,
            frame.newly_acked_time_sent,
            frame.rtt_sample_us
        ),
        (a1, d0_tx, record_time(scene.tap(), d0_time), 0),
        "the data packet's send time and tx_seq, without an RTT sample"
    );
    assert_eq!(
        mixed.header.flags & (flags::NO_RTT_SAMPLE | flags::NONE_NEWLY_ACKED),
        flags::NO_RTT_SAMPLE,
        "an ACK-only largest packet gives no sample"
    );
    assert_eq!(pns(mixed), [d0], "no Outcome for the ACK-only packet");
    assert_eq!(
        frame.bytes_acked,
        u64::from(d0_size),
        "only the data packet's bytes"
    );
    let bytes_after_mixed = frame.bytes_acked;

    let frame: AckFrame = only_untracked.lead();
    assert_eq!(
        only_untracked.header.flags & (flags::NO_RTT_SAMPLE | flags::NONE_NEWLY_ACKED),
        flags::NO_RTT_SAMPLE | flags::NONE_NEWLY_ACKED,
        "a frame of only {a0}, ACK-only, newly acknowledges none"
    );
    assert_eq!(
        (
            frame.newly_acked_tx_seq,
            frame.newly_acked_time_sent,
            frame.bytes_acked
        ),
        (0, 0, bytes_after_mixed),
    );
    assert_eq!(pns(only_untracked), Vec::<u64>::new());

    let frame: AckFrame = lossy.lead();
    let later: Vec<u64> = data[1..].iter().map(|&(pn, _)| pn).collect();
    assert_eq!(
        lossy_lost, 1,
        "the frame declared {a2}, the one packet below it not yet acknowledged, lost"
    );
    assert_eq!(pns(lossy), later, "no Lost Outcome for {a2}");
    assert_eq!(
        frame.bytes_acked - bytes_after_mixed,
        data[1..]
            .iter()
            .map(|&(_, (_, _, size))| u64::from(size))
            .sum::<u64>(),
    );

    // The connection sees the same events without the mask.
    let plain = untracked_acks(0);
    assert!(plain.scene.tap().is_empty());
    assert_eq!(plain.scene.server().stats(), scene.server().stats());
    assert_eq!(plain.scene.server().cc.cwnd(), scene.server().cc.cwnd());
}

#[test]
fn an_ack_of_an_unsent_packet_leaves_the_buffer_as_it_was() {
    // After a group: the frame's partial group is dropped.
    let mut scene = Scene::new(mask::RECOVERY);
    let p = send_packets(&mut scene, 2);
    scene.ack(&[p[0]..=p[0]], 0);
    let before = (scene.tap().records().to_vec(), scene.tap().epoch());
    assert_eq!(of_kind(scene.tap(), kind::ACK_FRAME).len(), 1);
    let unsent = scene.server().recovery.space(Space::Data).next_pn();
    scene.ack(&[p[1]..=unsent], 0);
    assert!(
        scene.server().stats().acks_received > 0
            && local_close(scene.pair.server.conn_mut()).is_some(),
        "the ACK of an unsent packet closes the connection"
    );
    assert_eq!(
        (scene.tap().records().to_vec(), scene.tap().epoch()),
        before
    );

    // In an empty buffer: no group and no epoch.
    let mut scene = Scene::new(mask::RECOVERY);
    let p = send_packets(&mut scene, 2);
    scene.pair.server.tap.clear();
    let unsent = scene.server().recovery.space(Space::Data).next_pn();
    scene.ack(&[p[0]..=unsent], 0);
    assert!(local_close(scene.pair.server.conn_mut()).is_some());
    assert!(scene.tap().is_empty());
    assert_eq!(
        scene.tap().epoch(),
        None,
        "a buffer without records has no epoch"
    );
}

#[test]
fn timeout_loss_gives_a_loss_event_and_lost_outcomes() {
    let mut scene = Scene::new(mask::RECOVERY);
    // Two packets sent together, which pass the time threshold together, then a third.
    let mut p: Vec<u64> = scene.send(100).chain(scene.send(100)).collect();
    scene.advance(MS);
    p.extend(scene.send(100));
    scene.advance(5 * MS);
    scene.ack(&[p[2]..=p[2]], 0);
    assert_eq!(of_kind(scene.tap(), kind::LOSS_EVENT).len(), 0);
    scene.fire_loss();
    let losses = of_kind(scene.tap(), kind::LOSS_EVENT);
    assert_eq!(losses.len(), 1, "{:?}", groups(scene.tap()));
    let group = &losses[0];
    assert_eq!(
        (group.header.space, group.header.flags),
        (Space::Data.index() as u8, 0)
    );
    let event: LossEvent = group.lead();
    assert_eq!(
        (event.ref_pn, event.time, event.cause),
        (
            p[0],
            record_time(scene.tap(), scene.pair.now),
            cause::TIMEOUT
        )
    );
    assert_eq!(
        decoded(group, event.ref_pn),
        [(p[0], outcome::LOST), (p[1], outcome::LOST)]
    );

    // A timeout that only makes a probe due writes nothing.
    send_packets(&mut scene, 1);
    let count = groups(scene.tap()).len();
    scene.fire_loss();
    assert!(scene.server().recovery.probes_due(Space::Data) > 0, "a PTO");
    assert_eq!(groups(scene.tap()).len(), count);

    // Nor does one that loses only an ACK-only packet.
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .ack_policy(every_other_packet())
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let mut scene = Scene::with(&setup, mask::RECOVERY);
    send_ack_only(&mut scene);
    let d = send_packets(&mut scene, 1);
    scene.ack(&[d[0]..=d[0]], 0);
    let count = groups(scene.tap()).len();
    scene.fire_loss();
    assert_eq!(
        scene.server().recovery.space(Space::Data).loss_time(),
        None,
        "the ACK-only packet is lost"
    );
    assert_eq!(groups(scene.tap()).len(), count);
}

/// Returns the spaces whose keys `peer`'s connection has discarded.
fn discarded(peer: &Peer) -> Vec<Space> {
    peer.conn.as_ref().map_or_else(Vec::new, |conn| {
        Space::ALL
            .into_iter()
            .filter(|space| conn.spaces[space.index()].discarded)
            .collect()
    })
}

#[test]
fn discarded_keys_give_dropped() {
    let (_, mut pair) = start(Setup::default().pair());
    pair.client
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, pair.now);
    let limit = pair.now + Duration::from_secs(2);
    assert!(pair.run_until(limit, |pair| pair.server.conn.is_some()));
    pair.server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, pair.now);
    // When each side discarded each space.
    let mut when: Vec<(bool, Space, Instant)> = Vec::new();
    loop {
        let count = |pair: &Pair| discarded(&pair.client).len() + discarded(&pair.server).len();
        let before = count(&pair);
        if !pair.run_until(limit, |pair| count(pair) > before) {
            break;
        }
        for (server, peer) in [(false, &pair.client), (true, &pair.server)] {
            for space in discarded(peer) {
                if !when.iter().any(|&(s, sp, _)| s == server && sp == space) {
                    when.push((server, space, pair.now));
                }
            }
        }
    }
    when.sort_by_key(|&(server, space, _)| (server, space));
    assert_eq!(
        when.iter()
            .map(|&(server, space, _)| (server, space))
            .collect::<Vec<_>>(),
        [
            (false, Space::Initial),
            (false, Space::Handshake),
            (true, Space::Initial),
            (true, Space::Handshake),
        ]
    );
    for (server, space, at) in when {
        let peer = if server { &pair.server } else { &pair.client };
        let dropped = of_kind(&peer.tap, kind::DROPPED);
        let mine: Vec<&Group> = dropped
            .iter()
            .filter(|group| group.header.space == space.index() as u8)
            .collect();
        assert_eq!(mine.len(), 1, "server {server}, {space:?}: {dropped:?}");
        let record: Dropped = mine[0].lead();
        assert_eq!(
            record.time,
            record_time(&peer.tap, at),
            "server {server}, {space:?}"
        );
        assert_eq!(mine[0].header.flags, 0);
    }

    // The bytes are those of the ack-eliciting packets that leave flight.
    let (_, mut pair) = start(Setup::default().pair());
    pair.client
        .conn_mut()
        .set_tap_mask(mask::APP_LIMITED, pair.now);
    pair.step();
    let now = pair.now;
    let (client, tap) = split(&mut pair.client);
    let bytes = client
        .recovery
        .space(Space::Initial)
        .ack_eliciting_bytes_in_flight();
    assert!(bytes >= 1200, "the ClientHello is in flight");
    client.discard_space(Space::Initial, now, Some(&mut *tap));
    client.discard_space(Space::Initial, now, Some(&mut *tap));
    let dropped = of_kind(tap, kind::DROPPED);
    assert_eq!(dropped.len(), 1, "a space is discarded once");
    let record: Dropped = dropped[0].lead();
    assert_eq!(
        (
            dropped[0].header.space,
            record.time,
            u64::from(record.bytes)
        ),
        (Space::Initial.index() as u8, record_time(tap, now), bytes)
    );

    // Without a recovery bit, nothing.
    let (_, mut pair) = start(Setup::default().pair());
    pair.client.conn_mut().set_tap_mask(mask::SENT, pair.now);
    pair.step();
    let now = pair.now;
    let (client, tap) = split(&mut pair.client);
    client.discard_space(Space::Initial, now, Some(&mut *tap));
    assert!(of_kind(tap, kind::DROPPED).is_empty());
}

#[test]
fn the_first_group_after_the_mask_turns_on_follows_an_app_limited_record() {
    // An idle connection: the server's last attempt ran out of data with window to spare.
    let mut scene = Scene::new(0);
    let p = send_packets(&mut scene, 2);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, scene.pair.now);
    let tx_seq = scene.server().tx_seq;
    scene.ack(&[p[0]..=p[1]], 0);
    let all = groups(scene.tap());
    let [start, ack] = &all[..] else {
        panic!("a start record, then the AckFrame group: {all:?}");
    };
    assert_eq!(
        (start.header.kind, start.header.space, start.header.flags),
        (kind::APP_LIMITED, NO_SPACE, flags::GAP),
        "the mask turned on, so the first group carries the gap flag"
    );
    let record: AppLimited = start.lead();
    assert_eq!(
        (record.reason, record.tx_seq, record.time),
        (
            reason::IDLE,
            tx_seq,
            record_time(scene.tap(), scene.pair.now)
        )
    );
    assert_eq!(
        (ack.header.kind, ack.header.flags & flags::GAP),
        (kind::ACK_FRAME, 0)
    );
    // No change of reason, no further AppLimited record.
    scene.advance(MS);
    scene.ack(&[p[0]..=p[1]], 0);
    assert_eq!(of_kind(scene.tap(), kind::APP_LIMITED).len(), 1);

    // A connection the window limits writes reason 0.
    let mut scene = Scene::new(0);
    scene.send(1 << 20);
    assert_eq!(scene.server().app_limited, 0, "the window stopped it");
    let first = scene.server().recovery.space(Space::Data).next_pn() - 1;
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, scene.pair.now);
    scene.ack(&[first..=first], 0);
    let all = groups(scene.tap());
    assert_eq!(all[0].header.kind, kind::APP_LIMITED, "{all:?}");
    let record: AppLimited = all[0].lead();
    assert_eq!(record.reason, 0);

    // Without bit 3, no AppLimited record, but the gap flag still marks the first group.
    let mut scene = Scene::new(0);
    let p = send_packets(&mut scene, 1);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::ACK_FRAME, scene.pair.now);
    scene.ack(&[p[0]..=p[0]], 0);
    let all = groups(scene.tap());
    assert_eq!(
        all.iter()
            .map(|g| (g.header.kind, g.header.flags & flags::GAP))
            .collect::<Vec<_>>(),
        [(kind::ACK_FRAME, flags::GAP)]
    );

    // After an overflow, the first group that fits follows an AppLimited record with the reason
    // the records had reached, idle here, and the gap flag.
    let mut scene = Scene::new(0);
    let p = send_packets(&mut scene, 4);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, scene.pair.now);
    scene.pair.server.tap = TapBuf::new(128);
    scene.ack(&[p[0]..=p[0]], 0);
    assert_eq!(
        scene.tap().len(),
        112,
        "a start record and an AckFrame group"
    );
    scene.ack(&[p[1]..=p[1]], 0);
    assert_eq!(overflows(&mut scene), 1);
    scene.pair.server.tap.clear();
    scene.advance(MS);
    let tx_seq = scene.server().tx_seq;
    scene.ack(&[p[2]..=p[2]], 0);
    let all = groups(scene.tap());
    assert_eq!(
        all.iter()
            .map(|g| (g.header.kind, g.header.flags & flags::GAP))
            .collect::<Vec<_>>(),
        [(kind::APP_LIMITED, flags::GAP), (kind::ACK_FRAME, 0)]
    );
    assert_eq!(
        app_limited(scene.tap()),
        [(
            reason::IDLE,
            tx_seq,
            record_time(scene.tap(), scene.pair.now)
        )]
    );
    scene.advance(MS);
    scene.ack(&[p[3]..=p[3]], 0);
    assert_eq!(of_kind(scene.tap(), kind::APP_LIMITED).len(), 1);
}

#[test]
fn the_start_record_after_an_overflow_carries_the_reason_the_records_reached() {
    // A write fills the window, so the last reason written is 0. The ACK that frees the window
    // leaves nothing to send: the attempt it triggers turns the connection's reason idle, but it
    // sends nothing, so mvfst makes no write and its tracker stays not limited.
    let mut scene = Scene::new(mask::RECOVERY);
    scene.advance(MS);
    let p: Vec<u64> = fill_window(&mut scene).collect();
    assert!(p.len() >= 4, "{p:?}");
    scene.advance(MS);
    scene.ack(&[p[0]..=p[1]], 0);
    assert!(scene.flush().is_empty());
    assert_eq!(scene.server().app_limited, reason::IDLE);
    // The next ACK's group overflows.
    scene.pair.server.tap = TapBuf::new(16);
    scene.advance(MS);
    scene.ack(&[p[2]..=p[2]], 0);
    assert_eq!(overflows(&mut scene), 1);
    // The first group after the gap follows a start record with the reason the records reached.
    scene.pair.server.tap = TapBuf::default();
    scene.advance(MS);
    let tx_seq = scene.server().tx_seq;
    scene.ack(&[p[3]..=p[3]], 0);
    let all = groups(scene.tap());
    assert_eq!(
        all.iter()
            .map(|g| (g.header.kind, g.header.flags & flags::GAP))
            .collect::<Vec<_>>(),
        [(kind::APP_LIMITED, flags::GAP), (kind::ACK_FRAME, 0)]
    );
    let now = record_time(scene.tap(), scene.pair.now);
    assert_eq!(
        app_limited(scene.tap()),
        [(0, tx_seq, now)],
        "not limited, as mvfst's tracker is"
    );
    // So the next write is not a write from idle: no write-start record, and an idle record at
    // its end.
    scene.advance(MS);
    scene.send(100);
    let now = record_time(scene.tap(), scene.pair.now);
    assert_eq!(
        app_limited(scene.tap())[1..],
        [(reason::IDLE, scene.server().tx_seq, now)]
    );
}

/// Returns the reason, tx_seq and time of each AppLimited record in `tap`.
fn app_limited(tap: &TapBuf) -> Vec<(u8, u64, i32)> {
    of_kind(tap, kind::APP_LIMITED)
        .iter()
        .map(|group| {
            let record: AppLimited = group.lead();
            (record.reason, record.tx_seq, record.time)
        })
        .collect()
}

#[test]
fn app_limited_records_come_on_a_change_of_reason_with_the_tx_seq() {
    // The window stops the server's first attempt.
    let mut scene = Scene::new(0);
    let first = scene.server().recovery.space(Space::Data).next_pn();
    scene.send(30_000);
    assert_eq!(scene.server().app_limited, 0);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, scene.pair.now);
    let at_mask = scene.server().tx_seq;
    let t_mask = scene.pair.now + MS;
    // ACKs open the window until an attempt runs out of data with window to spare.
    let mut ends_idle = None;
    for _ in 0..10 {
        scene.advance(MS);
        let last = scene.server().recovery.space(Space::Data).next_pn() - 1;
        scene.ack(&[first..=last], 0);
        if !scene.flush().is_empty() && scene.server().app_limited == reason::IDLE {
            ends_idle = Some((scene.server().tx_seq, scene.pair.now));
            break;
        }
    }
    let (idle_tx, t_idle) = ends_idle.expect("the server ran out of data");
    let tap = scene.tap();
    assert_eq!(
        app_limited(tap),
        [
            (0, at_mask, record_time(tap, t_mask)),
            (reason::IDLE, idle_tx, record_time(tap, t_idle)),
        ],
        "the start record, then the change to idle"
    );
    // Attempts that send nothing write nothing.
    scene.advance(MS);
    assert!(scene.flush().is_empty());
    assert!(scene.flush().is_empty());
    assert_eq!(app_limited(scene.tap()).len(), 2);
    // A small write from idle: reason 0 at its first datagram, then idle again at its end.
    scene.advance(MS);
    let before = scene.server().tx_seq;
    scene.send(100);
    let after = scene.server().tx_seq;
    let now = record_time(scene.tap(), scene.pair.now);
    assert_eq!(
        app_limited(scene.tap())[2..],
        [(0, before, now), (reason::IDLE, after, now)]
    );

    // Connection flow control sets bit 1.
    let setup = Setup {
        client_transport: TransportConfig::builder().max_data(5_000).build().unwrap(),
        ..Setup::default()
    };
    let mut scene = Scene::with(&setup, mask::RECOVERY);
    scene.send(10_000);
    assert_eq!(scene.server().app_limited, reason::CONN_FLOW_CONTROL);
    let end = scene.server().tx_seq;
    let now = record_time(scene.tap(), scene.pair.now);
    assert_eq!(
        app_limited(scene.tap()).last(),
        Some(&(reason::CONN_FLOW_CONTROL, end, now))
    );

    // A move to a new address resets the reason to 0.
    let mut scene = Scene::new(mask::RECOVERY);
    let client = scene.pair.client.conn();
    let moved = Forge::of(
        client,
        Space::Data,
        scene.client_pn,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    scene.receive_from(stranger(), &moved);
    let sent = scene.attempt();
    let challenge = challenge_to(scene.server(), &sent, stranger()).expect("a challenge");
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene.advance(MS);
    let client = scene.pair.client.conn();
    let frames = [Frame::PathResponse(challenge), Frame::Padding { len: 1200 }];
    let response = Forge::of(client, Space::Data, scene.client_pn, &frames);
    scene.receive_from(stranger(), &response);
    assert_eq!(scene.server().app_limited, 0, "the migration reset");
    let tx_seq = scene.server().tx_seq;
    let now = record_time(scene.tap(), scene.pair.now);
    assert_eq!(app_limited(scene.tap()).last(), Some(&(0, tx_seq, now)));

    // A Retry that a client follows resets its reason to 0 too.
    let (epoch, mut pair) = start(Setup::default().pair());
    let limits = pair.limits();
    let (client, tap) = split(&mut pair.client);
    client.set_tap_mask(mask::RECOVERY, pair.now);
    let mut sink = VecSink::new(1500);
    client.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(&mut *tap));
    assert_eq!(client.app_limited, reason::IDLE);
    let now = epoch + 20 * MS;
    let scid = ConnectionId::new(&[0xab; 8]).unwrap();
    let mut retry = retry_packet(client, scid, b"retry token", client.original_dcid);
    let meta = RxMeta {
        src: server_addr(),
        dst_ip: None,
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    };
    let datagram = RxDatagram {
        meta: &meta,
        data: &mut retry,
    };
    let summary = client.recv_batch(now, &mut [datagram], Some(&mut *tap));
    assert_eq!(summary.dropped(), 0);
    assert_eq!(client.app_limited, 0, "the Retry reset");
    let tx_seq = client.tx_seq;
    let now = record_time(tap, now);
    assert_eq!(app_limited(tap).last(), Some(&(0, tx_seq, now)));
}

#[test]
fn a_migration_leaves_the_app_limited_time_running() {
    // mvfst's tracker moves only on its writes: the reset of the reason when the peer's move to a
    // new address is validated does not end the time, which runs from the write that ended idle
    // to the next.
    let mut scene = Scene::new(mask::SENT | mask::DETAIL);
    scene.send(100);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene.advance(2 * MS);
    let client = scene.pair.client.conn();
    let moved = Forge::of(
        client,
        Space::Data,
        scene.client_pn,
        &[Frame::Ping, Frame::Padding { len: 1200 }],
    );
    scene.receive_from(stranger(), &moved);
    let sent = scene.attempt();
    let challenge = challenge_to(scene.server(), &sent, stranger()).expect("a challenge");
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene.advance(3 * MS);
    let client = scene.pair.client.conn();
    let frames = [Frame::PathResponse(challenge), Frame::Padding { len: 1200 }];
    let response = Forge::of(client, Space::Data, scene.client_pn, &frames);
    scene.receive_from(stranger(), &response);
    assert_eq!(scene.server().app_limited, 0, "the migration reset");
    scene.advance(4 * MS);
    scene.pair.server.tap.clear();
    scene.send(100);
    let times = app_limited_of_sent(&scene);
    assert!(!times.is_empty());
    assert!(times.iter().all(|&t| t == 9_000), "{times:?}");
}

#[test]
fn a_retry_restarts_the_app_limited_time() {
    // On a Retry, mvfst's client builds a new connection state, whose tracker starts from 0,
    // application-limited from the Retry. The client's first Initial ended idle 20 ms before.
    let (epoch, mut pair) = start(Setup::default().pair());
    let limits = pair.limits();
    let (client, tap) = split(&mut pair.client);
    client.set_tap_mask(mask::SENT | mask::DETAIL, epoch);
    let mut sink = VecSink::new(1500);
    client.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(&mut *tap));
    assert_eq!(client.app_limited, reason::IDLE);
    let now = epoch + 20 * MS;
    let scid = ConnectionId::new(&[0xab; 8]).unwrap();
    let mut retry = retry_packet(client, scid, b"retry token", client.original_dcid);
    let meta = RxMeta {
        src: server_addr(),
        dst_ip: None,
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    };
    let datagram = RxDatagram {
        meta: &meta,
        data: &mut retry,
    };
    let summary = client.recv_batch(now, &mut [datagram], Some(&mut *tap));
    assert_eq!(summary.dropped(), 0);
    tap.clear();
    // 5 ms later the client sends its Initial again.
    pair.now = now + 5 * MS;
    let limits = pair.limits();
    let (client, tap) = split(&mut pair.client);
    let mut sink = VecSink::new(1500);
    client.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(&mut *tap));
    let times: Vec<u64> = sent_details(tap)
        .iter()
        .map(|(_, detail)| detail.total_app_limited_us)
        .collect();
    assert!(!times.is_empty(), "the Initial again");
    assert!(times.iter().all(|&t| t == 5_000), "{times:?}");
}

/// Has the scene's server send one write whose last datagram leaves less than a datagram of
/// congestion window and no data behind, and returns its 1-RTT packet numbers.
pub(super) fn fill_window(scene: &mut Scene) -> RangeInclusive<u64> {
    let server = scene.server();
    let left = server.cc.cwnd() - server.recovery.bytes_in_flight();
    let sent = scene.send(left as usize - usize::from(scene.server().mtu) / 2);
    let server = scene.server();
    let left = server
        .cc
        .cwnd()
        .saturating_sub(server.recovery.bytes_in_flight());
    assert!(left < u64::from(server.mtu), "{left} B of window left");
    assert!(!server.sources.streams.has_pull_ready(), "data left behind");
    assert_eq!(server.app_limited, 0);
    sent
}

#[test]
fn a_write_from_idle_starts_with_an_app_limited_record_with_the_idle_bit_clear() {
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .ack_policy(every_other_packet())
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let mut scene = Scene::with(&setup, mask::RECOVERY);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    let mut expected = Vec::new();
    // Two writes in separate turns, each ending idle.
    for _ in 0..2 {
        scene.advance(MS);
        let first = scene.server().tx_seq;
        scene.send(100);
        let now = record_time(scene.tap(), scene.pair.now);
        expected.extend([(0, first, now), (reason::IDLE, scene.server().tx_seq, now)]);
    }
    // An attempt with nothing to send.
    scene.advance(MS);
    assert!(scene.flush().is_empty());
    // An ACK-only write.
    scene.advance(MS);
    let first = scene.server().tx_seq;
    send_ack_only(&mut scene);
    let now = record_time(scene.tap(), scene.pair.now);
    expected.extend([(0, first, now), (reason::IDLE, scene.server().tx_seq, now)]);
    let records = app_limited(scene.tap());
    assert_eq!(records[0].0, reason::IDLE, "the start record");
    assert_eq!(records[1..], expected);

    // An attempt that sends nothing writes no record when its end turns the connection idle.
    let mut scene = Scene::new(mask::RECOVERY);
    scene.advance(MS);
    let filled = fill_window(&mut scene);
    let count = app_limited(scene.tap()).len();
    scene.advance(MS);
    scene.ack(&[*filled.start()..=*filled.end()], 0);
    assert!(scene.flush().is_empty());
    assert_eq!(scene.server().app_limited, reason::IDLE);
    assert_eq!(app_limited(scene.tap()).len(), count);
    // The write after it follows a last-written reason of 0: no write-start record.
    scene.advance(MS);
    scene.send(100);
    let now = record_time(scene.tap(), scene.pair.now);
    assert_eq!(
        app_limited(scene.tap())[count..],
        [(reason::IDLE, scene.server().tx_seq, now)]
    );
}

/// Returns the Sent records of each Sent group in `tap`.
fn sent_groups(tap: &TapBuf) -> Vec<Vec<Sent>> {
    of_kind(tap, kind::SENT)
        .iter()
        .map(|group| {
            assert_eq!(group.header.space, NO_SPACE);
            decode_all(&group.payload)
        })
        .collect()
}

/// Returns what `conn`'s sent ring holds for the packet a Sent record names, as a Sent record.
fn sent_pkt(conn: &Connection, tap: &TapBuf, record: &Sent) -> Sent {
    let space = Space::ALL[usize::from(record.space)];
    let packet = conn
        .recovery
        .space(space)
        .get(record.pn)
        .expect("a held packet");
    Sent {
        pn: record.pn,
        tx_seq: packet.tx_seq,
        time_sent: record_time(tap, packet.time_sent()),
        size: packet.size,
        space: record.space,
        flags: packet.flags.bits(),
    }
}

#[test]
fn sealed_packets_give_sent_records() {
    // Without the send bit, none.
    let mut scene = Scene::new(mask::RECOVERY);
    scene.send(5_000);
    assert!(of_kind(scene.tap(), kind::SENT).is_empty());

    // With it, one per packet, one group per attempt.
    let mut scene = Scene::new(mask::SENT);
    let first = scene.send(5_000);
    scene.advance(MS);
    let second = scene.send(100);
    let sent = sent_groups(scene.tap());
    assert_eq!(sent.len(), 2, "a group per attempt");
    for (records, pns) in sent.iter().zip([first, second]) {
        assert_eq!(
            records.iter().map(|r| r.pn).collect::<Vec<_>>(),
            pns.collect::<Vec<_>>()
        );
        for record in records {
            assert_eq!(*record, sent_pkt(scene.server(), scene.tap(), record));
            assert_eq!(record.space, Space::Data.index() as u8);
        }
    }

    // A datagram coalescing Initial and Handshake packets: the server's probe after its first
    // flight is lost.
    let (_, mut pair) = start(Setup::default().pair());
    pair.to_client.set_loss(Loss::Drop((0..8).collect()));
    let limit = pair.now + Duration::from_secs(5);
    assert!(pair.run_until(limit, |pair| pair.server.conn.is_some()));
    pair.server.conn_mut().set_tap_mask(mask::SENT, pair.now);
    assert!(pair.run_until(limit, |pair| !pair.server.tap.is_empty()));
    let records: Vec<Sent> = sent_groups(&pair.server.tap).concat();
    let tx_seq = records[0].tx_seq;
    let datagram: Vec<(u64, u8)> = records
        .iter()
        .filter(|record| record.tx_seq == tx_seq)
        .map(|record| (record.tx_seq, record.space))
        .collect();
    assert_eq!(
        datagram,
        [
            (tx_seq, Space::Initial.index() as u8),
            (tx_seq, Space::Handshake.index() as u8)
        ]
    );
    for record in &records {
        assert_eq!(
            *record,
            sent_pkt(pair.server.conn(), &pair.server.tap, record)
        );
    }
}

#[test]
fn sent_records_survive_a_group_started_mid_attempt() {
    // The server's last data goes out in an attempt that ends idle.
    let mut scene = Scene::new(mask::RECOVERY | mask::SENT);
    let pns = scene.send(3_000);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    let all = groups(scene.tap());
    assert_eq!(
        all.iter()
            .map(|group| group.header.kind)
            .collect::<Vec<_>>(),
        [
            kind::APP_LIMITED,
            kind::APP_LIMITED,
            kind::SENT,
            kind::APP_LIMITED
        ]
    );
    let sent = sent_groups(scene.tap());
    assert_eq!(
        sent[0].iter().map(|r| r.pn).collect::<Vec<_>>(),
        pns.collect::<Vec<_>>()
    );

    // The client's first Handshake packet goes out with 1-RTT data that takes more datagrams, so
    // the Initial discard comes in the middle of the attempt.
    let setup = Setup {
        early_data: true,
        ..Setup::default()
    };
    let config = setup.pair();
    let (_, mut pair) = handshake(config.clone());
    pair.run(pair.now + Duration::from_millis(200));
    let (_, mut pair) = start(config);
    let client = pair.client.conn_mut();
    client.set_tap_mask(mask::RECOVERY | mask::SENT, pair.now);
    let id = client.open_stream(Dir::Bi, ORDER).unwrap();
    let mut data = Bytes::from(vec![7; 60_000]);
    client.stream(id).unwrap().send(&mut data).unwrap();
    let limit = pair.now + Duration::from_secs(2);
    assert!(pair.run_until(limit, |pair| {
        discarded(&pair.client).contains(&Space::Initial)
    }));
    let tap = &pair.client.tap;
    let all = groups(tap);
    let at = all
        .iter()
        .position(|group| {
            group.header.kind == kind::DROPPED && group.header.space == Space::Initial.index() as u8
        })
        .expect("the Initial discard");
    assert_eq!(
        (all[at - 1].header.kind, all[at + 1].header.kind),
        (kind::SENT, kind::SENT),
        "a Sent group on each side"
    );
    let records = |group: &Group| -> Vec<Sent> { decode_all(&group.payload) };
    let (before, after) = (records(&all[at - 1]), records(&all[at + 1]));
    let tx_seq = before.last().unwrap().tx_seq;
    assert!(
        before.iter().any(|record| (record.tx_seq, record.space)
            == (tx_seq, Space::Handshake.index() as u8)),
        "the Handshake packet: {before:?}"
    );
    let txs: Vec<u64> = after.iter().map(|record| record.tx_seq).collect();
    assert_eq!(
        txs,
        (tx_seq + 1..tx_seq + 1 + txs.len() as u64).collect::<Vec<_>>()
    );
    for record in before.iter().chain(&after) {
        assert_eq!(*record, sent_pkt(pair.client.conn(), tap, record));
    }
}

/// Reports to `conn`'s connection at `now` that its datagrams `tx` did not leave.
fn drop_datagrams(peer: &mut Peer, now: Instant, tx: std::ops::Range<u64>) {
    let (conn, tap) = split(peer);
    let tx = TxSeqRange {
        start: tx.start,
        end: tx.end,
    };
    let report = TxReport::Dropped {
        tx,
        reason: DropReason::LocalQueue,
    };
    conn.on_tx_report(now, report, Some(tap));
}

/// Returns the packet numbers, kinds and flags of `group`'s Outcomes, decoded from their deltas
/// below its reference packet number `reference`.
fn decoded_flags(group: &Group, reference: u64) -> Vec<(u64, u8, u8)> {
    decoded(group, reference)
        .into_iter()
        .zip(group.outcomes())
        .map(|((pn, kind), o)| (pn, kind, o.flags))
        .collect()
}

#[test]
fn a_dropped_datagram_gives_lost_outcomes_with_the_dropped_flag() {
    let mut scene = Scene::new(mask::RECOVERY);
    let tx = scene.server().tx_seq;
    let pns: Vec<u64> = scene.send(3_000).collect();
    assert!(pns.len() > 1);
    scene.advance(MS);
    let now = scene.pair.now;
    let end = scene.server().tx_seq;
    drop_datagrams(&mut scene.pair.server, now, tx..end);
    let losses = of_kind(scene.tap(), kind::LOSS_EVENT);
    assert_eq!(losses.len(), 1, "{:?}", groups(scene.tap()));
    let event: LossEvent = losses[0].lead();
    assert_eq!(
        (losses[0].header.space, event.time, event.cause),
        (
            Space::Data.index() as u8,
            record_time(scene.tap(), now),
            cause::DROPPED
        )
    );
    let mut lost: Vec<(u64, u8, u8)> = decoded_flags(&losses[0], event.ref_pn);
    lost.sort_unstable();
    let expected: Vec<(u64, u8, u8)> = pns
        .iter()
        .map(|&pn| (pn, outcome::LOST, outcome::DROPPED))
        .collect();
    assert_eq!(lost, expected);
    // A later ACK of one of them.
    scene.advance(MS);
    scene.ack(&[pns[0]..=pns[0]], 0);
    let frames = of_kind(scene.tap(), kind::ACK_FRAME);
    let frame: AckFrame = frames[0].lead();
    assert_eq!(
        decoded_flags(&frames[0], frame.largest_pn),
        [(pns[0], outcome::ACKED_AFTER_LOSS, outcome::DROPPED)]
    );

    // A drop across spaces: a LossEvent group per space, in the order of the spaces.
    let (_, mut pair) = start(Setup::default().pair());
    let limit = pair.now + Duration::from_secs(2);
    assert!(pair.run_until(limit, |pair| pair.server.conn.is_some()));
    pair.server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, pair.now);
    let server = pair.server.conn();
    let tracked = |space: Space| -> Vec<u64> {
        let sent = server.recovery.space(space);
        (0..sent.next_pn())
            .filter(|&pn| {
                sent.get(pn)
                    .is_some_and(|packet| packet.flags.contains(SentFlags::ACK_ELICITING))
            })
            .collect()
    };
    let expected = [tracked(Space::Initial), tracked(Space::Handshake)];
    assert!(expected.iter().all(|pns| !pns.is_empty()), "{expected:?}");
    let end = server.tx_seq;
    let now = pair.now;
    drop_datagrams(&mut pair.server, now, 0..end);
    let losses = of_kind(&pair.server.tap, kind::LOSS_EVENT);
    assert_eq!(
        losses
            .iter()
            .map(|group| group.header.space)
            .collect::<Vec<_>>(),
        [Space::Initial.index() as u8, Space::Handshake.index() as u8]
    );
    for (group, pns) in losses.iter().zip(expected) {
        let event: LossEvent = group.lead();
        assert_eq!(event.cause, cause::DROPPED);
        let mut lost = decoded_flags(group, event.ref_pn);
        lost.sort_unstable();
        let pns: Vec<(u64, u8, u8)> = pns
            .iter()
            .map(|&pn| (pn, outcome::LOST, outcome::DROPPED))
            .collect();
        assert_eq!(lost, pns);
    }
}

#[test]
fn a_threshold_loss_and_its_late_ack_give_outcomes_without_the_dropped_flag() {
    let mut scene = Scene::new(mask::RECOVERY);
    let p = send_packets(&mut scene, 5);
    scene.advance(5 * MS);
    scene.ack(&[p[1]..=p[4]], 0);
    scene.advance(MS);
    scene.ack(&[p[0]..=p[4]], 0);
    let frames = of_kind(scene.tap(), kind::ACK_FRAME);
    let [first, late] = frames.as_slice() else {
        panic!("two ACK frames: {frames:?}");
    };
    assert_eq!(
        decoded_flags(first, p[4]),
        [
            (p[1], outcome::ACKED, 0),
            (p[2], outcome::ACKED, 0),
            (p[3], outcome::ACKED, 0),
            (p[4], outcome::ACKED, 0),
            (p[0], outcome::LOST, 0),
        ]
    );
    assert_eq!(
        decoded_flags(late, p[4]),
        [(p[0], outcome::ACKED_AFTER_LOSS, 0)],
        "a late ACK of a declared loss is not a dropped datagram's"
    );
}

/// Runs `f` on `scene` with `buf` as its server's buffer.
fn sharing<T>(scene: &mut Scene, buf: &mut TapBuf, f: impl FnOnce(&mut Scene) -> T) -> T {
    std::mem::swap(&mut scene.pair.server.tap, buf);
    let out = f(scene);
    std::mem::swap(&mut scene.pair.server.tap, buf);
    out
}

/// Returns the overflows the scene's server counted since the last call.
fn overflows(scene: &mut Scene) -> u32 {
    scene.pair.server.conn_mut().take_counters().tap_overflows
}

#[test]
fn a_group_past_the_cap_is_skipped_and_counted_and_the_next_one_carries_the_gap_flag() {
    const ACKS: u16 = mask::ACK_FRAME | mask::OUTCOME | mask::LOSS_EVENT;
    // An AckFrame group of one Outcome is 80 B.
    let mut shared = TapBuf::new(256);
    let (mut a, mut b) = (Scene::new(ACKS), Scene::new(ACKS));
    let p = send_packets(&mut a, 32);
    let q = send_packets(&mut b, 2);
    sharing(&mut a, &mut shared, |a| a.ack(&[p[0]..=p[0]], 0));
    sharing(&mut b, &mut shared, |b| b.ack(&[q[0]..=q[0]], 0));
    sharing(&mut a, &mut shared, |a| a.ack(&[p[1]..=p[1]], 0));
    let before = shared.records().to_vec();
    assert_eq!(before.len(), 240);
    // The group that does not fit.
    sharing(&mut a, &mut shared, |a| a.ack(&[p[2]..=p[2]], 0));
    assert_eq!((overflows(&mut a), overflows(&mut b)), (1, 0));
    assert_eq!(shared.records(), before, "the group is not visible");
    // An AckFrame whose Outcomes pass the cap leaves no bytes and counts once.
    shared.clear();
    sharing(&mut a, &mut shared, |a| a.ack(&[p[3]..=p[29]], 0));
    assert_eq!(overflows(&mut a), 1);
    assert!(shared.is_empty());
    assert_eq!(shared.epoch(), None);
    // The next group of the connection that overflowed carries the gap flag, the one after it
    // does not, and the other connection's has none.
    sharing(&mut a, &mut shared, |a| a.ack(&[p[30]..=p[30]], 0));
    sharing(&mut a, &mut shared, |a| a.ack(&[p[31]..=p[31]], 0));
    sharing(&mut b, &mut shared, |b| b.ack(&[q[1]..=q[1]], 0));
    let all = groups(&shared);
    assert_eq!(
        all.iter()
            .map(|g| (g.header.kind, g.header.flags & flags::GAP))
            .collect::<Vec<_>>(),
        [
            (kind::ACK_FRAME, flags::GAP),
            (kind::ACK_FRAME, 0),
            (kind::ACK_FRAME, 0)
        ]
    );
    assert_eq!(shared.high_water(), 240);
    assert!(shared.capacity() <= shared.cap());
}

/// A backend whose first slot request panics, partway through a transmit attempt.
struct PanickingSink;

impl SegmentSink for PanickingSink {
    fn next_segment(&mut self, _max_len: u16, _class: TxClass) -> Option<(SlotId, &mut [u8])> {
        panic!("a backend bug inside the transmit attempt");
    }

    fn end_segment(&mut self, _len: u16) {}

    fn end_run(&mut self, _meta: TxMeta) {}
}

#[test]
fn a_transmit_attempt_cut_short_by_a_panic_leaves_another_connection_its_own_start_record() {
    let mut shared = TapBuf::default();
    // Connection a, with bit 3 set, starts an attempt that panics before it ends, as a panic the
    // driver contains would.
    let mut a = Scene::new(mask::RECOVERY);
    send_packets(&mut a, 3);
    let mut data = Bytes::from(vec![7; 100]);
    let stream = a.stream;
    let server = a.pair.server.conn_mut();
    server.stream(stream).unwrap().send(&mut data).unwrap();
    let limits = a.pair.limits();
    let panicked = sharing(&mut a, &mut shared, |a| {
        let (conn, tap) = split(&mut a.pair.server);
        catch_unwind(AssertUnwindSafe(|| {
            conn.poll_transmit(&limits, &mut PanickingSink, &mut InlineSealer, Some(tap))
        }))
        .is_err()
    });
    assert!(panicked);
    // Connection b turns bit 3 on later and first writes on an ACK: its start record carries its
    // own time and tx_seq.
    let mut b = Scene::new(0);
    let q = send_packets(&mut b, 1);
    b.pair
        .server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, b.pair.now);
    b.advance(50 * MS);
    let tx_seq = b.server().tx_seq;
    assert_ne!(tx_seq, a.server().tx_seq);
    sharing(&mut b, &mut shared, |b| b.ack(&[q[0]..=q[0]], 0));
    assert_eq!(
        groups(&shared)
            .iter()
            .map(|g| g.header.kind)
            .collect::<Vec<_>>(),
        [kind::APP_LIMITED, kind::ACK_FRAME]
    );
    assert_eq!(
        app_limited(&shared),
        [(reason::IDLE, tx_seq, record_time(&shared, b.pair.now))]
    );
}

#[test]
fn mask_0_writes_nothing_and_allocates_nothing() {
    // The harness passes each side's buffer to every entry point.
    let (_, mut pair) = start(Setup::default().pair());
    pair.to_client.set_loss(Loss::Seeded {
        seed: 7,
        per_mille: 100,
    });
    pair.to_server.set_loss(Loss::Seeded {
        seed: 8,
        per_mille: 100,
    });
    let limit = pair.now + Duration::from_secs(10);
    assert!(pair.handshake(limit));
    let server = pair.server.conn_mut();
    let id = server.open_stream(Dir::Uni, ORDER).unwrap();
    let mut data = Bytes::from(vec![7; 200_000]);
    server.stream(id).unwrap().send(&mut data).unwrap();
    server.stream(id).unwrap().finish().unwrap();
    pair.run(pair.now + Duration::from_secs(10));
    let mut counters = pair.server.conn_mut().take_counters();
    let stats = pair.server.conn().stats();
    assert!(stats.lost_packets > 0, "losses");
    counters.ptos += pair.client.conn_mut().take_counters().ptos;
    assert!(counters.ptos > 0, "timeouts");
    assert!(discarded(&pair.server).contains(&Space::Handshake));
    for peer in [&pair.client, &pair.server] {
        assert!(peer.tap.is_empty());
        assert_eq!((peer.tap.capacity(), peer.tap.epoch()), (0, None));
    }
    assert_eq!(counters.tap_overflows, 0);
}

#[test]
fn untracked_packets_write_nothing_on_the_send_side() {
    // No Sent record for an ACK-only packet.
    let Untracked {
        mut scene,
        ack_only,
        data,
        ..
    } = untracked_acks(mask::RECOVERY | mask::SENT);
    let sent: Vec<u64> = sent_groups(scene.tap())
        .concat()
        .iter()
        .map(|r| r.pn)
        .collect();
    assert_eq!(
        sent,
        data.iter().map(|&(pn, _)| pn).collect::<Vec<_>>(),
        "not {ack_only:?}"
    );
    let plain = untracked_acks(0);
    assert_eq!(plain.scene.server().stats(), scene.server().stats());
    assert_eq!(plain.scene.server().cc.cwnd(), scene.server().cc.cwnd());

    // Nor a LossEvent group for one in a dropped datagram.
    let tx = scene.server().tx_seq;
    scene.advance(MS);
    send_ack_only(&mut scene);
    let count = groups(scene.tap()).len();
    let now = scene.pair.now;
    drop_datagrams(&mut scene.pair.server, now, tx..tx + 1);
    assert_eq!(scene.server().stats().tx_dropped_packets, 1);
    assert!(of_kind(scene.tap(), kind::LOSS_EVENT).is_empty());
    assert_eq!(groups(scene.tap()).len(), count);
}

/// Returns whether `conn` has a padded packet in flight in the Initial space that is not
/// ack-eliciting.
#[cfg(feature = "aws-lc-rs")]
pub(super) fn padded_initial_in_flight(conn: &Connection) -> bool {
    let sent = conn.recovery.space(Space::Initial);
    (0..sent.next_pn())
        .filter_map(|pn| sent.get(pn))
        .any(|packet| {
            packet.flags.contains(SentFlags::IN_FLIGHT)
                && !packet.flags.contains(SentFlags::ACK_ELICITING)
        })
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn a_padded_ack_only_initial_adds_nothing_to_its_dropped_record() {
    // A ServerHello that takes two Initial packets, the second lost with the Handshake flight:
    // the client acknowledges the first in a padded ACK-only Initial packet.
    let setup = Setup {
        pq: true,
        ..Setup::default()
    };
    let mut config = setup.pair();
    config.to_client.loss = Loss::Drop((1..20).collect());
    let (epoch, mut pair) = start(config);
    pair.client
        .conn_mut()
        .set_tap_mask(mask::RECOVERY, pair.now);
    assert!(pair.run_until(epoch + Duration::from_secs(1), |pair| {
        padded_initial_in_flight(pair.client.conn())
    }));
    let now = pair.now;
    let (client, tap) = split(&mut pair.client);
    let initial = client.recovery.space(Space::Initial);
    let bytes = initial.ack_eliciting_bytes_in_flight();
    assert!(initial.bytes_in_flight() > bytes);
    client.discard_space(Space::Initial, now, Some(&mut *tap));
    let dropped = of_kind(tap, kind::DROPPED);
    let record: Dropped = dropped[0].lead();
    assert_eq!(u64::from(record.bytes), bytes);
}

// The reconciliation suite: scripted scenarios on the pair, both connections writing the recovery
// records and the Sent records from their first packet into buffers drained after every step,
// again with every record bit but bit 11, and with every record bit. Each step's groups are
// checked against the records before them, and the totals the records give against the
// connection's own.

/// The mask of the suite's connections.
const SUITE_MASK: u16 = mask::RECOVERY | mask::SENT;

/// The bits of the stream records the suite reconciles.
const STREAMS: u16 = mask::STREAM_PROGRESS | mask::VERBOSE;

/// [`SUITE_MASK`] with every other record bit: the stream records, the TxSummary records and the
/// DETAIL extensions.
const FULL_MASK: u16 = SUITE_MASK | STREAMS | mask::RECV_TS | mask::TX_SUMMARY | mask::DETAIL;

/// The masks each scenario runs with.
const MASKS: [u16; 3] = [SUITE_MASK, FULL_MASK, FULL_MASK | mask::ACK_SAMPLE];

/// Byte ranges of one stream, merged, in ascending order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Ranges(Vec<Range<u64>>);

impl Ranges {
    /// Returns the parts of `range` the set does not hold, in ascending order.
    fn missing(&self, range: Range<u64>) -> Vec<Range<u64>> {
        let mut parts = Vec::new();
        let mut from = range.start;
        for held in &self.0 {
            if held.start >= range.end {
                break;
            }
            if held.start > from {
                parts.push(from..held.start);
            }
            from = from.max(held.end);
        }
        if from < range.end {
            parts.push(from..range.end);
        }
        parts
    }

    /// Adds `range`, merged with the ranges it overlaps or touches.
    fn add(&mut self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let mut merged = range;
        self.0.retain(|held| {
            if held.end < merged.start || held.start > merged.end {
                return true;
            }
            merged = merged.start.min(held.start)..merged.end.max(held.end);
            false
        });
        let at = self.0.partition_point(|held| held.start < merged.start);
        self.0.insert(at, merged);
    }

    /// Returns the bytes `buf` holds acknowledged.
    fn delivered(buf: &SendBuffer) -> Self {
        let mut ranges = Self::default();
        for range in buf.delivered() {
            ranges.add(range);
        }
        ranges
    }
}

/// Returns the offset after the packet of `space` in `datagram`, whose coalesced packets have
/// long headers but for a last 1-RTT packet.
fn packet_end(datagram: &[u8], space: Space) -> usize {
    let mut end = 0;
    while end < datagram.len() {
        let Ok(Header::Protected(header)) = Header::parse(&datagram[end..], 8) else {
            panic!("an unparsable packet at {end}");
        };
        end += header.packet_len();
        let of = match header.ty() {
            PacketType::Initial => Space::Initial,
            PacketType::Handshake => Space::Handshake,
            PacketType::ZeroRtt | PacketType::OneRtt => Space::Data,
        };
        if of == space {
            return end;
        }
    }
    panic!("no {space:?} packet in the datagram")
}

/// Returns the connection's application-limited reason, which the pair reads after each attempt.
fn limited(conn: &Connection) -> u8 {
    conn.app_limited
}

/// Returns the space with index `index`.
fn space_of(index: u8) -> Space {
    Space::ALL[usize::from(index)]
}

/// Returns the record time `micros` of a buffer whose epoch was `epoch` as an instant.
fn at(epoch: Instant, micros: i32) -> Instant {
    let offset = Duration::from_micros(u64::from(micros.unsigned_abs()));
    if micros >= 0 {
        epoch + offset
    } else {
        epoch - offset
    }
}

/// Returns the instant of an AckSample time of a buffer with epoch `epoch`, `nanos` signed
/// nanoseconds from it.
#[cfg(feature = "ack-samples")]
fn at_ns(epoch: Instant, nanos: i64) -> Instant {
    let offset = Duration::from_nanos(nanos.unsigned_abs());
    if nanos >= 0 {
        epoch + offset
    } else {
        epoch - offset
    }
}

/// What a connection has done, as the suite reads it from the connection: the totals its records
/// reconcile with.
#[derive(Clone, Debug, Default)]
struct Totals {
    /// The bytes of the ack-eliciting packets the sent rings marked acknowledged.
    acked: u64,
    /// `stats().bytes_acked`, less the in-flight packets without an ack-eliciting frame that the
    /// rings marked acknowledged.
    stats_acked: u64,
    /// The ack-eliciting packets the rings declared lost.
    lost: u64,
    /// The spaces' `ack_eliciting_bytes_in_flight`.
    in_flight: u64,
    /// Each space's next packet number.
    next_pn: [u64; 3],
    /// `stats().sent_packets`.
    packets: u64,
    /// `stats().sent_bytes`.
    bytes: u64,
    /// The ack-eliciting packets sent while bit 8 or 9 was set.
    ack_eliciting: u64,
    /// The write count, from bit 8 or 9.
    write_count: u64,
    /// Each of the suite's streams that still has its send buffer, by ID: the bytes acknowledged
    /// and `retx_acked`.
    streams: BTreeMap<u64, (Ranges, u64)>,
}

/// Returns what `conn` has done, with the send state of `streams`.
fn totals(conn: &Connection, streams: impl Iterator<Item = StreamId>) -> Totals {
    let rings = Space::ALL.map(|space| conn.recovery.space(space));
    let marked = rings.map(|ring| ring.marked());
    let padded: u64 = marked.iter().map(|m| m.acked_bytes[0]).sum();
    Totals {
        acked: marked.iter().map(|m| m.acked_bytes[1]).sum(),
        stats_acked: conn.stats().bytes_acked - padded,
        lost: marked.iter().map(|m| m.lost).sum(),
        in_flight: rings
            .iter()
            .map(|ring| ring.ack_eliciting_bytes_in_flight())
            .sum(),
        next_pn: rings.map(|ring| ring.next_pn()),
        packets: conn.stats.sent_packets,
        bytes: conn.stats.sent_bytes,
        ack_eliciting: conn.tap.ack_eliciting(),
        write_count: conn.tap.write_count(),
        streams: streams
            .filter_map(|id| {
                let buf = conn.stream_send_buf(id)?;
                Some((id.into_inner(), (Ranges::delivered(buf), buf.retx_acked())))
            })
            .collect(),
    }
}

/// mvfst's rule for the application-limited time, over the connection's reason read after each
/// attempt: not limited from each attempt that sends a datagram, and limited again from then if
/// it ends idle; an attempt that sends nothing moves neither.
#[derive(Debug, Default)]
struct Model {
    since: Option<Instant>,
    total: Duration,
    /// The attempts taken so far.
    read: usize,
}

impl Model {
    fn advance(&mut self, probed: &[Probed]) {
        for attempt in &probed[self.read..] {
            if attempt.datagrams == 0 {
                continue;
            }
            if let Some(since) = self.since.take() {
                self.total += attempt.now - since;
            }
            if attempt.after & reason::IDLE != 0 {
                self.since = Some(attempt.now);
            }
        }
        self.read = probed.len();
    }

    fn idle_until(&self, t: Instant) -> Duration {
        self.total + self.since.map_or(Duration::ZERO, |since| t - since)
    }
}

/// One ack-eliciting packet as the records tell it.
#[derive(Clone, Copy, Debug)]
struct Life {
    size: u16,
    tx_seq: u64,
    /// Its send time, while its connection still holds the packet when its Sent record is read.
    #[cfg(feature = "ack-samples")]
    time_sent: Option<Instant>,
    /// The application-limited time of its DETAIL extension, under bit 9.
    #[cfg(feature = "ack-samples")]
    app_limited_us: Option<u64>,
    /// The kind of its acked or lost Outcome, once one came.
    terminal: Option<u8>,
    /// Whether an acked-after-loss Outcome came.
    late: bool,
}

/// One of the suite's streams, as its connection's records tell it.
#[derive(Debug)]
struct StreamBook {
    id: StreamId,
    /// The union of its StreamAck intervals, from the last gap's snapshot on.
    delivered: Ranges,
    /// Its last StreamProgress record since the last gap.
    progress: Option<StreamProgress>,
    /// Its `retx_acked` by the last StreamProgress record, or the last gap's snapshot.
    retx_acked: u64,
    /// Its final size, from the StreamTx record of a frame with the FIN.
    final_size: Option<u64>,
    /// Whether its last StreamProgress record says the FIN is acknowledged; `None` from a gap
    /// until the next record.
    fin_acked: Option<bool>,
    /// Its StreamAck records with the FIN.
    fins: usize,
}

impl StreamBook {
    fn new(id: StreamId) -> Self {
        Self {
            id,
            delivered: Ranges::default(),
            progress: None,
            retx_acked: 0,
            final_size: None,
            fin_acked: Some(false),
            fins: 0,
        }
    }
}

/// An ACK frame's Outcomes and the stream records that followed its AckFrame group.
#[derive(Debug)]
struct FrameBook {
    space: u8,
    #[cfg(feature = "ack-samples")]
    record: AckFrame,
    /// Whether its AckSample group came.
    sampled: bool,
    outcomes: Vec<(u64, Outcome)>,
    progress: Vec<StreamProgress>,
    acks: Vec<StreamAck>,
}

/// What the StreamTx records of an ACK frame's packets say it delivered, by mvfst's two passes:
/// the packets acknowledged after loss first, then those newly acknowledged in ascending packet
/// number, each frame delivering the bytes no record or earlier frame delivered.
#[derive(Debug, Default)]
struct Oracle {
    /// The bytes first delivered, by stream.
    fresh: BTreeMap<u64, Ranges>,
    /// The bytes first delivered by a frame with the retransmission bit in a packet newly
    /// acknowledged, by stream.
    retx: BTreeMap<u64, u64>,
    /// The streams with a frame of bytes in a packet newly acknowledged.
    newly: BTreeSet<u64>,
    /// Whether a packet acknowledged after loss first delivered bytes that a frame with the
    /// retransmission bit in a later packet, newly acknowledged, also carried.
    same_frame: bool,
}

/// What one connection's records say, read from each drain of its buffer.
#[derive(Debug, Default)]
struct Ledger {
    /// The mask its connection writes.
    mask: u16,
    /// The packets with a Sent record, by space index and packet number.
    sent: BTreeMap<(u8, u64), Life>,
    /// The spaces whose Dropped record came.
    dropped: [bool; 3],
    /// The groups read.
    groups: usize,
    /// The groups after the first that carried the gap flag.
    gaps: usize,
    /// Whether an overflow skipped groups that no group with the gap flag has followed yet.
    pending_gap: bool,
    /// What the connection had done before the step of the last gap; zero before any gap.
    base: Totals,
    /// The model's application-limited time at the last gap.
    model_base: Duration,
    /// The last AckFrame's `bytes_acked`, and whether a gap came after it.
    bytes_acked: (u64, bool),
    /// Since the last gap: Sent sizes, less acked and lost Outcomes' sizes and Dropped bytes.
    in_flight: i128,
    /// Since the last gap: Lost Outcomes without the dropped flag.
    lost: u64,
    /// The largest `oldest_tx_seq` of the frames read.
    oldest: u64,
    /// The time and reason of the last AppLimited record.
    reason: Option<(Instant, u8)>,
    /// Since the last gap: the time between AppLimited records spent with the idle bit set.
    idle: Duration,
    /// The AppLimited records read.
    app_limited: usize,
    /// Each AckFrame's space, arrival, newly acknowledged bytes, `newly_acked_tx_seq`, and the
    /// smallest tx_seq of the packets it newly acknowledged.
    frames: Vec<(u8, Instant, u64, u64, Option<u64>)>,
    /// Each Outcome's kind and flags.
    outcomes: Vec<(u8, u8)>,
    /// The suite's streams of the connection, by ID.
    streams: BTreeMap<u64, StreamBook>,
    /// The StreamTx records of each 1-RTT packet, by packet number.
    tx: BTreeMap<u64, Vec<StreamTx>>,
    /// The last ACK frame, while its stream groups may follow.
    frame: Option<FrameBook>,
    /// Since the last gap: the Sent records.
    sent_count: u64,
    /// The Sent records since the last TxSummary.
    unsummarized: u64,
    /// Since the last gap: the sums of TxSummary's `packets`, `bytes` and `ack_eliciting`.
    summed: [u64; 3],
    /// The last TxSummary's write count since the last gap.
    write_count: Option<u64>,
    /// The TxSummary records with no ack-eliciting packet.
    ack_only_summaries: usize,
    /// The bytes of the datagrams the peer sent before each: prefix sums of their lengths.
    sent_prefix: Vec<u64>,
    /// The StreamAck records of 65,535 B that the next record of the run continued.
    long_runs: usize,
    /// The ACK frames whose oracle found [`Oracle::same_frame`].
    same_frame: usize,
    /// What its AckSample records say.
    #[cfg(feature = "ack-samples")]
    samples: SampleBook,
}

/// What one connection's AckSample records say.
#[cfg(feature = "ack-samples")]
#[derive(Debug, Default)]
struct SampleBook {
    /// The `tx_seq` of the first frame with an AckSample group.
    first: Option<u64>,
    /// Each frame with an AckSample group: its `tx_seq` and its adjusted ACK time.
    frames: Vec<(u64, Instant)>,
    /// The records checked whose L had no last-acked state, passed the gate, and failed it.
    gates: [usize; 3],
    /// The derivation rebuilt from the records alone, from the connection's start.
    rebuilt: Option<mvfstr_send_stamps::Derivation>,
    /// The instant the rebuilt derivation's times count from.
    origin: Option<Instant>,
}

impl Ledger {
    /// Reads the groups `peer`'s connection wrote in the step at `now` and empties its buffer.
    /// `before` is what the connection had done before the step, and `model` holds the rule's
    /// time through the step.
    fn drain(&mut self, peer: &mut Peer, before: &Totals, model: &Model, now: Instant) {
        if self.sent_prefix.is_empty() {
            self.sent_prefix.push(0);
        }
        for (_, datagram) in &peer.sent[self.sent_prefix.len() - 1..] {
            let last = self.sent_prefix[self.sent_prefix.len() - 1];
            self.sent_prefix.push(last + datagram.data.len() as u64);
        }
        let Some(epoch) = peer.tap.epoch() else {
            return;
        };
        let read = groups(&peer.tap);
        peer.tap.clear();
        let peer = &*peer;
        let conn = peer.conn();
        for group in read {
            let header = group.header;
            if !matches!(
                header.kind,
                kind::ACK_SAMPLE | kind::STREAM_PROGRESS | kind::STREAM_ACK | kind::RECV_TS
            ) {
                self.close_frame();
            }
            if header.flags & flags::GAP != 0 && self.groups > 0 {
                self.gap(before, model.idle_until(now));
            }
            self.groups += 1;
            let space = header.space;
            if matches!(
                header.kind,
                kind::SENT | kind::ACK_FRAME | kind::LOSS_EVENT | kind::APP_LIMITED
            ) {
                assert_eq!(
                    header.flags & flags::DETAIL != 0,
                    self.mask & mask::DETAIL != 0,
                    "{header:?}"
                );
            }
            match header.kind {
                kind::SENT if header.flags & flags::DETAIL != 0 => {
                    let (chunks, rest) = group
                        .payload
                        .as_chunks::<{ Sent::SIZE + SentDetail::SIZE }>();
                    assert!(rest.is_empty(), "{header:?}");
                    for chunk in chunks {
                        let record = Sent::decode(chunk);
                        self.sent_record(conn, &record);
                        self.sent_detail(peer, &record, &SentDetail::decode(&chunk[Sent::SIZE..]));
                    }
                }
                kind::SENT => {
                    for record in decode_all::<Sent>(&group.payload) {
                        self.sent_record(conn, &record);
                    }
                }
                kind::ACK_FRAME => self.ack_frame(&group, epoch),
                kind::LOSS_EVENT => {
                    let event: LossEvent = group.lead();
                    for (pn, o) in outcomes_of(&group, event.ref_pn) {
                        self.outcome(space, pn, &o);
                    }
                }
                kind::APP_LIMITED => {
                    let record: AppLimited = group.lead();
                    self.app_limited(at(epoch, record.time), record.reason);
                }
                kind::DROPPED => {
                    let record: Dropped = group.lead();
                    let dropped = &mut self.dropped[usize::from(space)];
                    assert!(!*dropped, "two Dropped records of space {space}");
                    *dropped = true;
                    self.in_flight -= i128::from(record.bytes);
                }
                kind::STREAM_PROGRESS => {
                    let frame = self.frame.as_mut().expect("an AckFrame group before");
                    frame
                        .progress
                        .extend(decode_all::<StreamProgress>(&group.payload));
                }
                kind::STREAM_ACK => {
                    let frame = self.frame.as_mut().expect("an AckFrame group before");
                    frame.acks.extend(decode_all::<StreamAck>(&group.payload));
                }
                kind::STREAM_TX => {
                    for record in decode_all::<StreamTx>(&group.payload) {
                        self.stream_tx(record);
                    }
                }
                kind::TX_SUMMARY => self.tx_summary(&group.lead()),
                #[cfg(feature = "ack-samples")]
                kind::ACK_SAMPLE => self.ack_sample(&group, epoch),
                kind::RECV_TS => {}
                other => panic!("a group of kind {other}"),
            }
        }
        self.close_frame();
    }

    /// Restarts the totals at a group with the gap flag: the connection had done `before` and
    /// the model counted `model_idle` when the groups after it began.
    fn gap(&mut self, before: &Totals, model_idle: Duration) {
        assert!(self.pending_gap, "a gap flag without an overflow");
        self.pending_gap = false;
        self.gaps += 1;
        self.base = before.clone();
        self.model_base = model_idle;
        self.bytes_acked.1 = true;
        self.in_flight = 0;
        self.lost = 0;
        self.reason = None;
        self.idle = Duration::ZERO;
        for (id, book) in &mut self.streams {
            let (delivered, retx_acked) = before.streams.get(id).cloned().unwrap_or_default();
            book.delivered = delivered;
            book.progress = None;
            book.retx_acked = retx_acked;
            book.fin_acked = None;
        }
        self.sent_count = 0;
        self.unsummarized = 0;
        self.summed = [0; 3];
        self.write_count = None;
    }

    fn sent_record(&mut self, conn: &Connection, record: &Sent) {
        let space = space_of(record.space);
        assert!(
            !self.dropped[space.index()],
            "a Sent record after its space's Dropped: {record:?}"
        );
        if let Some((_, bits)) = self.reason {
            assert_eq!(
                bits & reason::IDLE,
                0,
                "a write from idle without its write-start record: {record:?}"
            );
        }
        let packet = conn.recovery.space(space).get(record.pn);
        match &packet {
            Some(packet) => {
                assert!(
                    packet.flags.contains(SentFlags::ACK_ELICITING),
                    "a Sent record of an untracked packet: {record:?}"
                );
                assert_eq!((packet.size, packet.tx_seq), (record.size, record.tx_seq));
            }
            None => assert!(conn.spaces[space.index()].discarded, "{record:?}"),
        }
        let life = Life {
            size: record.size,
            tx_seq: record.tx_seq,
            #[cfg(feature = "ack-samples")]
            time_sent: packet.map(|packet| packet.time_sent()),
            #[cfg(feature = "ack-samples")]
            app_limited_us: None,
            terminal: None,
            late: false,
        };
        assert!(
            self.sent.insert((record.space, record.pn), life).is_none(),
            "two Sent records of {record:?}"
        );
        self.in_flight += i128::from(record.size);
        self.sent_count += 1;
        self.unsummarized += 1;
    }

    /// Checks the DETAIL extension of Sent record `record`, just read, against the totals after
    /// its packet: the bytes of the ack-eliciting packets in flight, the bytes of every packet
    /// `peer` sent through this one, the ack-eliciting packets sent, and the application-limited
    /// time the AppLimited records give since the last gap, after the model's at that gap.
    fn sent_detail(&mut self, peer: &Peer, record: &Sent, detail: &SentDetail) {
        assert_eq!(
            i128::from(detail.inflight),
            i128::from(self.base.in_flight) + self.in_flight,
            "bytes in flight after {record:?}"
        );
        assert_eq!(
            u64::from(detail.total_ack_eliciting),
            self.base.ack_eliciting + self.sent_count,
            "ack-eliciting packets sent through {record:?}"
        );
        let tx = usize::try_from(record.tx_seq).unwrap();
        let through = packet_end(&peer.sent[tx].1.data, space_of(record.space));
        assert_eq!(
            detail.total_bytes_sent,
            self.sent_prefix[tx] + through as u64,
            "bytes sent through {record:?}"
        );
        // A write from idle wrote its write-start record before, so the records' time is whole.
        // mvfst's tracker runs on whatever records a gap skipped, so the connection's time
        // continues the model's at the gap.
        let ours = i128::try_from(self.idle.as_micros()).unwrap();
        let theirs = i128::from(detail.total_app_limited_us);
        let offset = i128::try_from(self.model_base.as_micros()).unwrap();
        let slack = 2 * self.app_limited as i128 + 2;
        assert!(
            (theirs - ours - offset).abs() <= slack,
            "application-limited time through {record:?}: {theirs} µs against {ours} + {offset}"
        );
        #[cfg(feature = "ack-samples")]
        {
            let key = (record.space, record.pn);
            self.sent.get_mut(&key).unwrap().app_limited_us = Some(detail.total_app_limited_us);
            if let Some(rebuilt) = &mut self.samples.rebuilt {
                rebuilt.on_write(record.tx_seq, detail.total_app_limited_us, 0);
            }
        }
    }

    /// Reads StreamTx record `record`, of a 1-RTT packet with a Sent record.
    fn stream_tx(&mut self, record: StreamTx) {
        let data = Space::Data.index() as u8;
        assert!(
            self.sent.contains_key(&(data, record.pn)),
            "a StreamTx record of a packet without a Sent record: {record:?}"
        );
        if record.flags & stream::FIN != 0
            && let Some(book) = self.streams.get_mut(&record.id)
        {
            let size = record.offset + u64::from(record.len);
            assert!(
                book.final_size.is_none_or(|known| known == size),
                "a FIN at another final size: {record:?}"
            );
            book.final_size = Some(size);
        }
        self.tx.entry(record.pn).or_default().push(record);
    }

    /// Reads TxSummary record `record`: one write after the last, with an ack-eliciting packet for
    /// each Sent record since the last.
    fn tx_summary(&mut self, record: &TxSummary) {
        let last = self.write_count.unwrap_or(self.base.write_count);
        assert_eq!(record.write_count, last + 1, "{record:?}");
        self.write_count = Some(record.write_count);
        assert_eq!(
            u64::from(record.ack_eliciting),
            self.unsummarized,
            "a TxSummary against the Sent records of its attempt: {record:?}"
        );
        assert!(record.packets >= record.ack_eliciting, "{record:?}");
        self.unsummarized = 0;
        self.ack_only_summaries += usize::from(record.ack_eliciting == 0);
        let sums = [
            u64::from(record.packets),
            u64::from(record.bytes),
            u64::from(record.ack_eliciting),
        ];
        for (sum, add) in self.summed.iter_mut().zip(sums) {
            *sum += add;
        }
    }

    fn ack_frame(&mut self, group: &Group, epoch: Instant) {
        let frame: AckFrame = group.lead();
        let space = group.header.space;
        let outcomes = outcomes_of(group, frame.largest_pn);
        // Loss detection runs after the frame's acknowledgments.
        let first_lost = outcomes
            .iter()
            .position(|(_, o)| o.kind == outcome::LOST)
            .unwrap_or(outcomes.len());
        assert!(
            outcomes[first_lost..]
                .iter()
                .all(|(_, o)| o.kind == outcome::LOST),
            "an acknowledgment after a loss in one frame: {outcomes:?}"
        );
        let mut newly = 0;
        let mut largest = None;
        let mut first_tx_seq = None;
        for (pn, o) in &outcomes {
            if o.kind == outcome::ACKED {
                newly += u64::from(o.size);
                largest = largest.max(Some(*pn));
                if let Some(life) = self.sent.get(&(space, *pn)) {
                    first_tx_seq =
                        Some(first_tx_seq.map_or(life.tx_seq, |t: u64| t.min(life.tx_seq)));
                }
            }
            if o.kind != outcome::LOST
                && let Some(life) = self.sent.get(&(space, *pn))
            {
                assert!(
                    life.tx_seq >= self.oldest,
                    "packet {pn} sent at tx_seq {} below an earlier frame's oldest_tx_seq {}",
                    life.tx_seq,
                    self.oldest
                );
            }
            self.outcome(space, *pn, o);
        }
        let (last, stale) = self.bytes_acked;
        if !stale {
            assert_eq!(
                frame.bytes_acked - last,
                newly,
                "a frame's bytes against its Outcomes"
            );
        }
        self.bytes_acked = (frame.bytes_acked, false);
        let header_flags = group.header.flags;
        match largest {
            Some(pn) => {
                assert_eq!(header_flags & flags::NONE_NEWLY_ACKED, 0);
                if let Some(life) = self.sent.get(&(space, pn)) {
                    assert_eq!(frame.newly_acked_tx_seq, life.tx_seq, "packet {pn}");
                }
            }
            None => {
                assert_ne!(header_flags & flags::NONE_NEWLY_ACKED, 0, "{frame:?}");
                assert_eq!(frame.newly_acked_tx_seq, 0);
            }
        }
        if largest != Some(frame.largest_pn) {
            assert_ne!(header_flags & flags::NO_RTT_SAMPLE, 0, "{frame:?}");
            assert_eq!(frame.rtt_sample_us, 0);
        }
        self.oldest = self.oldest.max(frame.oldest_tx_seq);
        self.frames.push((
            space,
            at(epoch, frame.t_recv),
            newly,
            frame.newly_acked_tx_seq,
            first_tx_seq,
        ));
        self.frame = Some(FrameBook {
            space,
            #[cfg(feature = "ack-samples")]
            record: frame,
            sampled: false,
            outcomes,
            progress: Vec::new(),
            acks: Vec::new(),
        });
    }

    /// Checks the AckSample group `group` against its frame's AckFrame group and Outcomes, and
    /// its last-acked state and application-limited time against the stamps mvfst gives L, the
    /// frame's newly acknowledged Largest Acknowledged, when it is sealed: once a frame has newly
    /// acknowledged a tracked packet, mvfst's lastAckedPacketInfo with the adjusted ACK time of
    /// the last such frame before, and the application-limited time of L's DETAIL extension.
    /// Then rebuilds the record's stamps from the records alone, through the derivation crate.
    /// After a gap, the frames it skipped leave the stamps unchecked.
    #[cfg(feature = "ack-samples")]
    fn ack_sample(&mut self, group: &Group, epoch: Instant) {
        assert_eq!(group.payload.len(), AckSample::SIZE, "{:?}", group.header);
        assert_eq!(group.header.flags & flags::DETAIL, 0, "{:?}", group.header);
        let record: AckSample = group.lead();
        let frame = self.frame.as_mut().expect("an AckFrame group before");
        assert!(
            !frame.sampled,
            "two AckSample groups of one frame: {record:?}"
        );
        frame.sampled = true;
        assert_eq!(group.header.space, frame.space, "{record:?}");
        let ack = frame.record;
        let acked: Vec<(u64, u16)> = frame
            .outcomes
            .iter()
            .filter(|(_, o)| o.kind == outcome::ACKED)
            .map(|&(pn, o)| (pn, o.size))
            .collect();
        let bytes: u64 = acked.iter().map(|&(_, size)| u64::from(size)).sum();
        // mvfst's decoder takes an ACK Delay over 1000 s as 0.
        let delay_us = if ack.ack_delay_us > 1_000_000_000 {
            0
        } else {
            ack.ack_delay_us
        };
        assert_eq!(
            (
                record.largest_pn,
                record.bytes_acked,
                record.ack_delay_us,
                u64::from(record.frame_bytes),
                usize::from(record.frame_count),
                record.t_recv_ns / 1_000,
            ),
            (
                ack.largest_pn,
                ack.bytes_acked,
                delay_us,
                bytes,
                acked.len(),
                i64::from(ack.t_recv),
            ),
            "an AckSample against its frame's AckFrame group and Outcomes: {record:?}"
        );
        let space = frame.space;
        let adjusted = at_ns(epoch, record.t_recv_ns)
            .checked_sub(Duration::from_micros(u64::from(record.ack_delay_us)))
            .unwrap();
        let l_sent = at_ns(epoch, record.l_sent_ns);
        let book = &mut self.samples;
        let first = *book.first.get_or_insert(ack.tx_seq);
        let largest = acked
            .iter()
            .any(|&(pn, _)| pn == ack.largest_pn)
            .then(|| self.sent.get(&(space, ack.largest_pn)).copied());
        if self.gaps == 0 {
            match largest {
                None => assert_eq!(
                    (record.flags, record.al_us, record.l_sent_ns),
                    (0, 0, 0),
                    "{record:?}"
                ),
                Some(life) => {
                    let life = life.expect("a Sent record of every tracked packet");
                    if let Some(time_sent) = life.time_sent {
                        assert_eq!(l_sent, time_sent, "{record:?}");
                    }
                    let state = if life.tx_seq < first {
                        book.gates[0] += 1;
                        0
                    } else {
                        let (_, last) = book
                            .frames
                            .iter()
                            .rev()
                            .find(|&&(tx_seq, _)| tx_seq <= life.tx_seq)
                            .expect("a frame before the first frame's tx_seq");
                        let pass = if adjusted >= *last {
                            book.gates[1] += 1;
                            ack_sample::GATE_PASS
                        } else {
                            book.gates[2] += 1;
                            0
                        };
                        ack_sample::LAST_ACKED | pass
                    };
                    assert_eq!(
                        record.flags,
                        ack_sample::L_NEWLY_ACKED | state,
                        "the stamps of {life:?} for {record:?}"
                    );
                    if let Some(al) = life.app_limited_us {
                        assert_eq!(record.al_us, al, "{record:?}");
                    }
                }
            }
            if let Some(rebuilt) = &mut book.rebuilt {
                let origin = *book.origin.get_or_insert(epoch);
                let ns = |t: Instant| {
                    let nanos = if t >= origin {
                        i128::try_from((t - origin).as_nanos()).unwrap()
                    } else {
                        -i128::try_from((origin - t).as_nanos()).unwrap()
                    };
                    i64::try_from(nanos).unwrap()
                };
                let l = largest.flatten().map(|life| mvfstr_send_stamps::Largest {
                    tx_seq: life.tx_seq,
                    sent_ns: ns(l_sent),
                });
                let stamps = rebuilt.on_frame(l, ns(adjusted), ack.tx_seq, ack.oldest_tx_seq);
                let al_us = stamps.and_then(|s| s.app_limited_us).unwrap_or(0);
                let flags = stamps.map_or(0, super::sample::flags);
                assert_eq!(
                    (record.flags, record.al_us),
                    (flags, al_us),
                    "the rebuilt stamps of {record:?}"
                );
            }
        }
        book.frames.push((ack.tx_seq, adjusted));
    }

    /// Returns what the StreamTx records of `frame`'s packets say it delivered.
    fn oracle(&self, frame: &FrameBook) -> Oracle {
        let mut oracle = Oracle::default();
        let mut late = Vec::new();
        let mut newly = Vec::new();
        for &(pn, o) in &frame.outcomes {
            match o.kind {
                outcome::ACKED_AFTER_LOSS => late.push(pn),
                outcome::ACKED => newly.push(pn),
                _ => {}
            }
        }
        newly.sort_unstable();
        let mut seen: BTreeMap<u64, Ranges> = BTreeMap::new();
        // The bytes each packet acknowledged after loss first delivered, with its number.
        let mut late_fresh: Vec<(u64, Range<u64>, u64)> = Vec::new();
        let passes = late.iter().map(|&pn| (pn, true));
        for (pn, after_loss) in passes.chain(newly.iter().map(|&pn| (pn, false))) {
            for tx in self.tx.get(&pn).into_iter().flatten() {
                let book = self
                    .streams
                    .get(&tx.id)
                    .unwrap_or_else(|| panic!("a StreamTx record of another stream: {tx:?}"));
                let range = tx.offset..tx.offset + u64::from(tx.len);
                let retx = tx.flags & stream::RETX != 0;
                if !after_loss {
                    if tx.len > 0 {
                        oracle.newly.insert(tx.id);
                    }
                    oracle.same_frame |= retx
                        && late_fresh.iter().any(|(id, r, late_pn)| {
                            *id == tx.id
                                && *late_pn < pn
                                && r.start < range.end
                                && range.start < r.end
                        });
                }
                let seen = seen.entry(tx.id).or_insert_with(|| book.delivered.clone());
                for part in seen.missing(range) {
                    seen.add(part.clone());
                    if after_loss {
                        late_fresh.push((tx.id, part.clone(), pn));
                    } else if retx {
                        *oracle.retx.entry(tx.id).or_default() += part.end - part.start;
                    }
                    oracle.fresh.entry(tx.id).or_default().add(part);
                }
            }
        }
        oracle
    }

    /// Checks the stream records of the last ACK frame, if any, against what its Outcomes and the
    /// StreamTx records of their packets say it delivered, then takes them into the streams'.
    fn close_frame(&mut self) {
        let Some(frame) = self.frame.take() else {
            return;
        };
        let newly = frame.outcomes.iter().any(|(_, o)| o.kind == outcome::ACKED);
        assert_eq!(
            frame.sampled,
            cfg!(feature = "ack-samples") && self.mask & mask::ACK_SAMPLE != 0 && newly,
            "an AckSample group, of a frame that newly acknowledged a tracked packet: {frame:?}"
        );
        if self.mask & mask::STREAM_PROGRESS == 0 {
            assert!(frame.progress.is_empty(), "{frame:?}");
        }
        if self.mask & mask::VERBOSE == 0 {
            assert!(frame.acks.is_empty(), "{frame:?}");
        }
        if frame.progress.is_empty() && frame.acks.is_empty() {
            return;
        }
        assert_eq!(usize::from(frame.space), Space::Data.index(), "{frame:?}");
        let data = Space::Data.index() as u8;
        let kinds: BTreeMap<u64, u8> = frame
            .outcomes
            .iter()
            .filter(|(_, o)| o.kind != outcome::LOST)
            .map(|&(pn, o)| (pn, o.kind))
            .collect();
        // After a gap, a packet sent before it has no StreamTx records to compute from.
        let known = self.mask & STREAMS == STREAMS
            && kinds.keys().all(|&pn| self.sent.contains_key(&(data, pn)));
        let oracle = known.then(|| self.oracle(&frame));
        let mut fresh: BTreeMap<u64, Ranges> = BTreeMap::new();
        for (i, ack) in frame.acks.iter().enumerate() {
            let range = ack.offset..ack.offset + u64::from(ack.len);
            assert!(ack.len > 0, "{ack:?}");
            let book = self
                .streams
                .get_mut(&ack.id)
                .unwrap_or_else(|| panic!("a StreamAck record of another stream: {ack:?}"));
            assert_eq!(
                book.delivered.missing(range.clone()),
                vec![range.clone()],
                "a StreamAck record of bytes delivered before: {ack:?}"
            );
            book.delivered.add(range.clone());
            fresh.entry(ack.id).or_default().add(range);
            if known {
                let after_loss = ack.flags & stream::AFTER_LOSS != 0;
                let expected = if after_loss {
                    outcome::ACKED_AFTER_LOSS
                } else {
                    outcome::ACKED
                };
                assert_eq!(kinds.get(&ack.pn), Some(&expected), "{ack:?}");
            }
            if let Some(next) = frame.acks.get(i + 1)
                && ack.len == u16::MAX
                && (next.id, next.pn, next.offset) == (ack.id, ack.pn, ack.offset + 65_535)
            {
                self.long_runs += 1;
            }
        }
        let mut ids = BTreeSet::new();
        for record in &frame.progress {
            assert!(
                ids.insert(record.id),
                "two StreamProgress records of one stream"
            );
            let book = self
                .streams
                .get_mut(&record.id)
                .unwrap_or_else(|| panic!("a StreamProgress record of another stream: {record:?}"));
            if let Some(oracle) = &oracle {
                let retx = oracle.retx.get(&record.id).copied().unwrap_or(0);
                assert_eq!(
                    record.retx_acked - book.retx_acked,
                    retx,
                    "retransmitted bytes acknowledged by the frame, against the oracle: {record:?}"
                );
                assert_eq!(
                    record.flags & progress::NEWLY_ACKED != 0,
                    oracle.newly.contains(&record.id),
                    "{record:?}"
                );
            }
            book.retx_acked = record.retx_acked;
            book.progress = Some(*record);
        }
        if self.mask & STREAMS == STREAMS {
            self.check_fins(&frame, &kinds, known);
        }
        if let Some(oracle) = oracle {
            assert_eq!(
                fresh, oracle.fresh,
                "the frame's StreamAck intervals against the bytes it first delivered"
            );
            for id in oracle.fresh.keys() {
                assert!(ids.contains(id), "no StreamProgress record of stream {id}");
            }
            self.same_frame += usize::from(oracle.same_frame);
        }
    }

    /// Checks the FIN bits of `frame`'s StreamAck records by the rule. A record carries the FIN
    /// only if it ends at its stream's final size, in the ACK frame that newly acknowledges the
    /// FIN, so at most one record of a stream does. When `known`, the frame newly acknowledges the
    /// FIN, and every frame of the stream that ends at the final size in its acknowledged packets
    /// (the keys of `acked`) has bytes and the FIN, the first run with the FIN is also the first
    /// to deliver the last byte, so the record that ends at the final size, if any, carries it.
    fn check_fins(&mut self, frame: &FrameBook, acked: &BTreeMap<u64, u8>, known: bool) {
        for record in &frame.progress {
            let book = self
                .streams
                .get_mut(&record.id)
                .unwrap_or_else(|| panic!("a StreamProgress record of another stream: {record:?}"));
            let acked_now = record.flags & progress::FIN_ACKED != 0;
            let fin_newly = book.fin_acked.map(|before| acked_now && !before);
            let acks = || frame.acks.iter().filter(|ack| ack.id == record.id);
            for ack in acks().filter(|ack| ack.flags & stream::FIN != 0) {
                book.fins += 1;
                assert_eq!(
                    book.fins, 1,
                    "a second StreamAck record with the FIN: {ack:?}"
                );
                assert!(
                    acked_now,
                    "a StreamAck FIN of a FIN not acknowledged: {ack:?}"
                );
                assert_ne!(
                    fin_newly,
                    Some(false),
                    "a StreamAck FIN of a FIN acknowledged before: {ack:?}"
                );
                match book.final_size {
                    Some(size) => assert_eq!(
                        ack.offset + u64::from(ack.len),
                        size,
                        "a StreamAck FIN on a record that ends below the final size: {ack:?}"
                    ),
                    None => assert!(
                        self.gaps > 0,
                        "a StreamAck FIN before its StreamTx: {ack:?}"
                    ),
                }
            }
            if known
                && fin_newly == Some(true)
                && let Some(size) = book.final_size
                && let Some(last) = acks().find(|ack| ack.offset + u64::from(ack.len) == size)
            {
                let whole = acked
                    .keys()
                    .flat_map(|pn| self.tx.get(pn).into_iter().flatten())
                    .filter(|tx| tx.id == record.id && tx.offset + u64::from(tx.len) == size)
                    .all(|tx| tx.len > 0 && tx.flags & stream::FIN != 0);
                if whole {
                    assert_ne!(
                        last.flags & stream::FIN,
                        0,
                        "the record that delivered the FIN's last bytes with it: {last:?}"
                    );
                }
            }
            book.fin_acked = Some(acked_now);
        }
    }

    /// Returns the StreamAck records with the FIN of the suite's streams.
    fn fins(&self) -> usize {
        self.streams.values().map(|book| book.fins).sum()
    }

    fn outcome(&mut self, space: u8, pn: u64, o: &Outcome) {
        assert!(
            !self.dropped[usize::from(space)],
            "an Outcome after its space's Dropped: {pn} {o:?}"
        );
        if o.kind != outcome::ACKED_AFTER_LOSS {
            self.in_flight -= i128::from(o.size);
        }
        if o.kind == outcome::LOST && o.flags & outcome::DROPPED == 0 {
            self.lost += 1;
        }
        self.outcomes.push((o.kind, o.flags));
        let Some(life) = self.sent.get_mut(&(space, pn)) else {
            assert!(
                self.gaps > 0 && pn < self.base.next_pn[usize::from(space)],
                "an Outcome of a packet without a Sent record: space {space}, {pn} {o:?}"
            );
            return;
        };
        assert_eq!(life.size, o.size, "packet {pn}");
        if o.kind == outcome::ACKED_AFTER_LOSS {
            assert!(
                !life.late && (life.terminal == Some(outcome::LOST) || self.gaps > 0),
                "packet {pn} acknowledged after loss as {life:?}"
            );
            life.late = true;
        } else {
            assert_eq!(
                life.terminal, None,
                "a second terminal Outcome of {pn}: {o:?}"
            );
            life.terminal = Some(o.kind);
        }
    }

    fn app_limited(&mut self, t: Instant, bits: u8) {
        if let Some((last, last_bits)) = self.reason
            && last_bits & reason::IDLE != 0
        {
            self.idle += t.saturating_duration_since(last);
        }
        self.reason = Some((t, bits));
        self.app_limited += 1;
    }

    fn idle_until(&self, t: Instant) -> Duration {
        match self.reason {
            Some((last, bits)) if bits & reason::IDLE != 0 => {
                self.idle + t.saturating_duration_since(last)
            }
            _ => self.idle,
        }
    }

    /// Checks the totals the records give against those of `peer`'s connection after the step at
    /// `now`, with `model` through the step.
    fn check(&self, peer: &Peer, model: &Model, now: Instant, scenario: &str) {
        let conn = peer.conn();
        assert_eq!(peer.sent.len() as u64, conn.tx_seq, "{scenario}: datagrams");
        // The suite's connections count from their first packet, under bit 8 or 9.
        let counts = self.mask & (mask::TX_SUMMARY | mask::DETAIL) != 0;
        let writes = peer.probed.iter().filter(|a| a.datagrams > 0).count();
        assert_eq!(
            conn.tap.write_count(),
            if counts { writes as u64 } else { 0 },
            "{scenario}: the write count against the attempts that sent"
        );
        if !counts {
            assert_eq!(
                conn.tap.ack_eliciting(),
                0,
                "{scenario}: the send bit alone counts no ack-eliciting packet"
            );
        }
        if self.pending_gap {
            return;
        }
        let totals = totals(conn, self.streams.values().map(|book| book.id));
        let (bytes_acked, stale) = self.bytes_acked;
        if !stale {
            assert_eq!(bytes_acked, totals.acked, "{scenario}: bytes acknowledged");
            assert_eq!(
                bytes_acked, totals.stats_acked,
                "{scenario}: bytes acknowledged, against the stats"
            );
        }
        assert_eq!(
            self.base.lost + self.lost,
            totals.lost,
            "{scenario}: packets lost"
        );
        assert_eq!(
            i128::from(self.base.in_flight) + self.in_flight,
            i128::from(totals.in_flight),
            "{scenario}: bytes in flight"
        );
        let ours = self.idle_until(now);
        let theirs = model.idle_until(now) - self.model_base;
        // Each record time is whole µs below its instant.
        let slack = Duration::from_micros(2 * self.app_limited as u64 + 2);
        assert!(
            ours.abs_diff(theirs) <= slack,
            "{scenario}: app-limited time {ours:?} against {theirs:?}"
        );
        for space in Space::ALL {
            if conn.spaces[space.index()].discarded {
                continue;
            }
            for packet in conn.recovery.space(space).outstanding() {
                match self.sent.get(&(space.index() as u8, packet.pn)) {
                    Some(life) => assert_eq!(
                        life.terminal, None,
                        "{scenario}: an outstanding packet with an Outcome: {space:?} {}",
                        packet.pn
                    ),
                    None => assert!(
                        self.gaps > 0 && packet.pn < self.base.next_pn[space.index()],
                        "{scenario}: no Sent record of {space:?} {}",
                        packet.pn
                    ),
                }
            }
        }
        if counts {
            assert_eq!(
                self.base.ack_eliciting + self.sent_count,
                totals.ack_eliciting,
                "{scenario}: ack-eliciting packets against the Sent records"
            );
        }
        if self.mask & mask::DETAIL != 0 {
            assert_eq!(
                self.sent_prefix.last().copied().unwrap_or(0),
                totals.bytes,
                "{scenario}: the datagrams' bytes"
            );
        }
        if self.mask & mask::TX_SUMMARY != 0 {
            let base = [self.base.packets, self.base.bytes, self.base.ack_eliciting];
            let summed: Vec<u64> = base.iter().zip(self.summed).map(|(b, s)| b + s).collect();
            assert_eq!(
                summed,
                [totals.packets, totals.bytes, totals.ack_eliciting],
                "{scenario}: the TxSummary records' packets, bytes and ack-eliciting packets"
            );
            assert_eq!(
                self.write_count.unwrap_or(self.base.write_count),
                totals.write_count,
                "{scenario}: the last TxSummary's write count"
            );
            assert_eq!(self.unsummarized, 0, "{scenario}: Sent records after it");
        }
        if self.mask & STREAMS == STREAMS {
            self.check_streams(conn, scenario);
        }
    }

    /// Checks each of the suite's streams of `conn` against its records: the union of its
    /// StreamAck intervals is the bytes it holds acknowledged, and its last StreamProgress record
    /// has its `acked_end` and `retx_acked`; a released stream's says its FIN and every byte is
    /// acknowledged.
    fn check_streams(&self, conn: &Connection, scenario: &str) {
        for (id, book) in &self.streams {
            let Some(buf) = conn.stream_send_buf(book.id) else {
                let Some(record) = book.progress else {
                    assert!(
                        self.gaps > 0,
                        "{scenario}: stream {id} released without a record"
                    );
                    continue;
                };
                assert_ne!(
                    record.flags & progress::FIN_ACKED,
                    0,
                    "{scenario}: {record:?}"
                );
                assert_eq!(record.acked_end, record.sent_end, "{scenario}: {record:?}");
                assert_eq!(
                    book.delivered,
                    Ranges(vec![0..record.acked_end]),
                    "{scenario}: stream {id}'s StreamAck intervals"
                );
                continue;
            };
            assert_eq!(
                book.delivered,
                Ranges::delivered(buf),
                "{scenario}: stream {id}'s StreamAck intervals against its bytes acknowledged"
            );
            if let Some(record) = book.progress {
                assert_eq!(
                    (record.acked_end, record.retx_acked),
                    (buf.acked_end(), buf.retx_acked()),
                    "{scenario}: stream {id}'s last StreamProgress record"
                );
            }
        }
    }
}

/// Returns the packet number of each of `group`'s Outcomes, decoded from their deltas below its
/// reference packet number `reference`, with the Outcome.
fn outcomes_of(group: &Group, reference: u64) -> Vec<(u64, Outcome)> {
    group
        .outcomes()
        .into_iter()
        .map(|o| {
            let pn = i128::from(reference) - i128::from(o.pn_delta);
            (u64::try_from(pn).unwrap(), o)
        })
        .collect()
}

/// One side of the suite: its records, the rule's time, and what its connection had done after
/// the last step.
#[derive(Debug, Default)]
struct Book {
    ledger: Ledger,
    model: Model,
    before: Totals,
}

/// A pair whose connections write the records of a mask from their first packet, with an
/// application on each side, reconciled after every step.
struct Suite {
    name: &'static str,
    pair: Pair,
    apps: [App; 2],
    /// The client's, then the server's.
    books: [Book; 2],
}

impl Suite {
    fn new(name: &'static str, config: PairConfig, mask: u16) -> Self {
        let (_, mut pair) = start(config);
        for peer in [&mut pair.client, &mut pair.server] {
            peer.tap_mask = mask;
            peer.probe = Some(limited);
        }
        pair.client.conn_mut().set_tap_mask(mask, pair.now);
        let mut books: [Book; 2] = Default::default();
        for book in &mut books {
            book.ledger.mask = mask;
            // Each connection's mask is set at its start, at tx_seq 0 with no time counted.
            #[cfg(feature = "ack-samples")]
            if mask & (mask::ACK_SAMPLE | mask::DETAIL) == mask::ACK_SAMPLE | mask::DETAIL {
                book.ledger.samples.rebuilt =
                    Some(mvfstr_send_stamps::Derivation::new(0, 0, false));
            }
        }
        Self {
            name,
            pair,
            apps: Default::default(),
            books,
        }
    }

    /// Runs the pair at the current time, reconciling after each step: a step, the applications'
    /// reads and writes, and a step for what they wrote.
    fn step(&mut self) {
        self.pair.step();
        self.reconcile();
        let [client, server] = &mut self.apps;
        if let Some(conn) = self.pair.client.conn.as_mut() {
            client.poll(conn);
        }
        if let Some(conn) = self.pair.server.conn.as_mut() {
            server.poll(conn);
        }
        self.pair.step();
        self.reconcile();
    }

    fn reconcile(&mut self) {
        let now = self.pair.now;
        let peers = [&mut self.pair.client, &mut self.pair.server];
        for (peer, book) in peers.into_iter().zip(&mut self.books) {
            if peer.conn.is_none() {
                continue;
            }
            book.model.advance(&peer.probed);
            book.ledger.drain(peer, &book.before, &book.model, now);
            book.ledger.check(peer, &book.model, now, self.name);
            let streams = book.ledger.streams.values().map(|book| book.id);
            book.before = totals(peer.conn(), streams);
        }
    }

    /// Steps from event to event until `done` holds or `limit` passes; returns whether `done`
    /// held.
    fn run_until(&mut self, limit: Instant, mut done: impl FnMut(&Pair) -> bool) -> bool {
        loop {
            self.step();
            if done(&self.pair) {
                return true;
            }
            match self.pair.next_event() {
                Some(at) if at <= limit => {
                    assert!(at > self.pair.now, "an event at {at:?} did not move on");
                    self.pair.now = at;
                }
                _ => {
                    self.pair.now = self.pair.now.max(limit);
                    return false;
                }
            }
        }
    }

    /// Runs for `by`.
    fn run(&mut self, by: Duration) {
        let limit = self.pair.now + by;
        self.run_until(limit, |_| false);
    }

    /// Runs until both sides have confirmed the handshake.
    fn handshake(&mut self) {
        let limit = self.pair.now + Duration::from_secs(10);
        assert!(
            self.run_until(limit, |pair| {
                pair.client.has_event(&ConnEvent::Confirmed)
                    && pair.server.has_event(&ConnEvent::Confirmed)
            }),
            "{}: no handshake",
            self.name
        );
    }

    /// Has the server's application write `len` bytes on a new unidirectional stream.
    fn server_writes(&mut self, len: usize) -> StreamId {
        let id = self
            .pair
            .server
            .conn_mut()
            .open_stream(Dir::Uni, ORDER)
            .unwrap();
        self.apps[1].write(id, pattern(len), true);
        let streams = &mut self.books[1].ledger.streams;
        streams.insert(id.into_inner(), StreamBook::new(id));
        id
    }

    /// Has the client's application write `len` bytes on a new unidirectional stream.
    fn client_writes(&mut self, len: usize) -> StreamId {
        let id = self
            .pair
            .client
            .conn_mut()
            .open_stream(Dir::Uni, ORDER)
            .unwrap();
        self.apps[0].write(id, pattern(len), true);
        let streams = &mut self.books[0].ledger.streams;
        streams.insert(id.into_inner(), StreamBook::new(id));
        id
    }

    /// Runs until the client has read the whole of the server's stream `id`, `len` bytes, and the
    /// server has no ack-eliciting packet in flight.
    fn deliver(&mut self, id: StreamId, len: usize) {
        let limit = self.pair.now + Duration::from_secs(30);
        let done = |apps: &[App; 2], pair: &Pair| {
            apps[0].data.get(&id).map_or(0, Vec::len) == len
                && Space::ALL.into_iter().all(|space| {
                    pair.server
                        .conn()
                        .recovery
                        .space(space)
                        .ack_eliciting_in_flight()
                        == 0
                })
        };
        loop {
            self.step();
            if done(&self.apps, &self.pair) {
                return;
            }
            let next = self.pair.next_event().filter(|&at| at <= limit);
            let next = next.unwrap_or_else(|| {
                panic!(
                    "{}: {id} not delivered at {:?}: {} of {len} B read, {:?} {:?}",
                    self.name,
                    self.pair.now,
                    self.apps[0].data.get(&id).map_or(0, Vec::len),
                    self.pair.server.conn().stats(),
                    self.pair.server.outcomes.last(),
                )
            });
            assert!(next > self.pair.now, "an event at {next:?} did not move on");
            self.pair.now = next;
        }
    }

    #[cfg(feature = "aws-lc-rs")]
    fn client(&self) -> &Ledger {
        &self.books[0].ledger
    }

    fn server(&self) -> &Ledger {
        &self.books[1].ledger
    }
}

/// Returns whether the attempts in `probed` include one that sent nothing and turned the reason
/// idle after the last attempt that sent ended with the window full.
fn turned_idle_without_sending(probed: &[Probed]) -> bool {
    let mut full = false;
    for attempt in probed {
        if attempt.datagrams > 0 {
            full = attempt.after == 0;
        } else if full && attempt.after & reason::IDLE != 0 {
            return true;
        }
    }
    false
}

#[test]
fn the_records_reconcile_through_loss_and_reordering() {
    MASKS.into_iter().for_each(loss_and_reordering);
}

fn loss_and_reordering(mask: u16) {
    let mut config = Setup::default().pair();
    // Jitter reorders the server's packets, so that the packet threshold declares some lost
    // before they arrive and are acknowledged, and reorders the client's ACKs.
    config.to_client.jitter = 15 * MS;
    config.to_server.jitter = 15 * MS;
    let mut suite = Suite::new("loss and reorder", config, mask);
    suite.handshake();
    let lost = suite.pair.to_client.sent() + 20;
    suite.pair.to_client.set_loss(Loss::Drop(vec![lost]));
    let id = suite.server_writes(300_000);
    suite.deliver(id, 300_000);
    let outcomes = &suite.server().outcomes;
    assert!(outcomes.contains(&(outcome::LOST, 0)), "a threshold loss");
    assert!(
        outcomes
            .iter()
            .any(|&(kind, _)| kind == outcome::ACKED_AFTER_LOSS),
        "a late ACK of a lost packet"
    );
    assert!(suite.pair.to_server.reordered() > 0, "a reordered ACK");
    #[cfg(feature = "ack-samples")]
    if mask & mask::ACK_SAMPLE != 0 {
        let [_, passed, _] = suite.server().samples.gates;
        assert!(passed > 0, "AckSample records whose L passed the gate");
    }
    if mask & mask::VERBOSE != 0 {
        assert_eq!(
            suite.server().fins(),
            1,
            "the stream's FIN on one StreamAck record"
        );
    }

    // With a wider jitter on the server's packets, an original declared lost can arrive just
    // before its retransmission, and one ACK frame then newly acknowledges the retransmission and
    // acknowledges the original after loss.
    // The server's time threshold stays fixed: raised by the first late originals, it would stop
    // declaring the later ones lost.
    let setup = Setup {
        server_transport: TransportConfig::builder()
            .adaptive_time_threshold(false)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let mut same_frame = 0;
    for seed in 15..18 {
        let mut config = setup.pair();
        config.seed = seed;
        config.to_client.jitter = 30 * MS;
        config.to_server.jitter = 15 * MS;
        let mut suite = Suite::new("loss and wider reorder", config, mask);
        suite.handshake();
        let id = suite.server_writes(300_000);
        suite.deliver(id, 300_000);
        same_frame += suite.server().same_frame;
    }
    if mask & mask::VERBOSE != 0 {
        assert!(
            same_frame > 0,
            "an ACK frame acknowledging a declared-lost original and its retransmission"
        );
    }
}

#[test]
fn the_records_reconcile_through_a_handshake_pto_acknowledged_with_one_rtt_data() {
    MASKS.into_iter().for_each(handshake_pto);
}

fn handshake_pto(mask: u16) {
    // The server's first flight is lost and the 1-RTT data it sends just after is not; its PTO
    // sends the flight again, and the client acknowledges the retransmitted Handshake packet and
    // the earlier 1-RTT packet in one datagram.
    let config = Setup::default().pair();
    let (epoch, mut dry) = start(config.clone());
    assert!(dry.run_until(epoch + Duration::from_secs(1), |pair| {
        !pair.server.sent.is_empty()
    }));
    let flight = dry.server.sent.len();
    let mut config = config;
    config.to_client.loss = Loss::Drop((0..flight).collect());
    let mut suite = Suite::new("handshake PTO", config, mask);
    let limit = suite.pair.now + Duration::from_secs(1);
    assert!(suite.run_until(limit, |pair| pair.server.conn.is_some()));
    suite.server_writes(3_000);
    suite.step();
    suite.handshake();
    suite.run(Duration::from_secs(1));
    let index = |space: Space| space.index() as u8;
    let frames = &suite.server().frames;
    let coalesced = frames.iter().any(|&(space, t, _, retransmission, _)| {
        space == index(Space::Handshake)
            && frames.iter().any(|&(other, u, _, _, first)| {
                other == index(Space::Data) && u == t && first.is_some_and(|tx| tx < retransmission)
            })
    });
    assert!(
        coalesced,
        "a datagram whose Handshake ACK acknowledges the PTO retransmission and whose 1-RTT ACK an \
         earlier packet: {frames:?}"
    );
}

#[test]
fn the_records_reconcile_through_app_limited_transitions() {
    MASKS.into_iter().for_each(app_limited_transitions);
}

fn app_limited_transitions(mask: u16) {
    let mut suite = Suite::new("app-limited transitions", Setup::default().pair(), mask);
    suite.handshake();
    suite.run(100 * MS);
    for _ in 0..2 {
        let id = suite.server_writes(100);
        suite.deliver(id, 100);
        suite.run(50 * MS);
    }
    // A write whose last datagram fills the window; the ACK that frees it leaves nothing to send.
    let server = suite.pair.server.conn();
    let left = server.cc.cwnd() - server.recovery.bytes_in_flight();
    let len = left as usize - usize::from(server.mtu) / 2;
    let id = suite.server_writes(len);
    suite.step();
    let server = suite.pair.server.conn();
    let left = server
        .cc
        .cwnd()
        .saturating_sub(server.recovery.bytes_in_flight());
    assert!(left < u64::from(server.mtu), "{left} B of window left");
    assert!(!server.sources.streams.has_pull_ready(), "data left behind");
    suite.deliver(id, len);
    suite.run(50 * MS);
    // A bulk write, which ends on congestion.
    let id = suite.server_writes(200_000);
    suite.deliver(id, 200_000);
    suite.run(50 * MS);
    let id = suite.server_writes(100);
    suite.deliver(id, 100);
    suite.run(50 * MS);
    assert!(
        turned_idle_without_sending(&suite.pair.server.probed),
        "an attempt that sent nothing turned the reason idle"
    );
}

#[test]
fn the_records_reconcile_through_ack_only_packets() {
    MASKS.into_iter().for_each(ack_only_packets);
}

fn ack_only_packets(mask: u16) {
    let mut config = Setup::default().pair();
    // The upload arrives a packet at a time, so that the server acknowledges it often.
    config.to_server.rate = Some(2_000_000);
    let mut suite = Suite::new("ACK-only packets", config, mask);
    suite.handshake();
    // The server acknowledges the client's upload in ACK-only packets, one of them lost; a
    // server write then has the client acknowledge the rest.
    let lost = suite.pair.to_client.sent() + 3;
    suite.pair.to_client.set_loss(Loss::Drop(vec![lost]));
    suite.client_writes(60_000);
    suite.run(200 * MS);
    let id = suite.server_writes(100);
    suite.deliver(id, 100);
    suite.run(200 * MS);
    assert_eq!(suite.pair.to_client.lost(), 1);
    let tracked: std::collections::BTreeSet<u64> = suite
        .server()
        .sent
        .values()
        .map(|life| life.tx_seq)
        .collect();
    let datagrams = suite.pair.server.sent.len();
    assert!(
        datagrams > tracked.len() + 3,
        "ACK-only datagrams: {datagrams} sent, {} with a Sent record",
        tracked.len()
    );
    if mask & mask::TX_SUMMARY != 0 {
        assert!(suite.server().ack_only_summaries > 0, "an ACK-only write");
    }
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn the_records_reconcile_through_a_padded_ack_only_initial() {
    MASKS.into_iter().for_each(padded_ack_only_initial);
}

#[cfg(feature = "aws-lc-rs")]
fn padded_ack_only_initial(mask: u16) {
    // A ServerHello that takes two Initial packets, the second lost with the Handshake flight:
    // the client acknowledges the first in a padded ACK-only Initial packet, which the server
    // acknowledges.
    let setup = Setup {
        pq: true,
        ..Setup::default()
    };
    let mut config = setup.pair();
    config.to_client.loss = Loss::Drop((1..4).collect());
    let mut suite = Suite::new("a padded ACK-only Initial acknowledged", config, mask);
    suite.handshake();
    suite.run(Duration::from_secs(1));
    let initial = suite.pair.client.conn().recovery.space(Space::Initial);
    assert!(
        initial.marked().acked_bytes[0] > 0,
        "the padded packet acknowledged"
    );

    // One still in flight when the client's Initial keys go.
    let mut config = setup.pair();
    config.to_client.loss = Loss::Drop((1..20).collect());
    let mut suite = Suite::new("a padded ACK-only Initial dropped", config, mask);
    let limit = suite.pair.now + Duration::from_secs(1);
    assert!(suite.run_until(limit, |pair| padded_initial_in_flight(pair.client.conn())));
    let now = suite.pair.now;
    let (client, tap) = split(&mut suite.pair.client);
    client.discard_space(Space::Initial, now, Some(tap));
    suite.reconcile();
    assert!(suite.client().dropped[Space::Initial.index()]);
}

#[test]
fn the_records_reconcile_through_an_ack_frame_past_65535_bytes() {
    MASKS.into_iter().for_each(ack_frame_past_65535_bytes);
}

fn ack_frame_past_65535_bytes(mask: u16) {
    let wide = config(|c| c.max_data(1 << 40).max_stream_data_uni(1 << 30));
    let setup = Setup {
        client_transport: wide,
        ..Setup::default()
    };
    let mut suite = Suite::new("one frame past 65,535 B", setup.pair(), mask);
    suite.handshake();
    // The client acknowledges each flight, which arrives at once, in one ACK frame; once the
    // window is wide, a flight is more than 65,535 B of the stream.
    let len = 2 << 20;
    let id = suite.server_writes(len);
    suite.deliver(id, len);
    let largest = suite.server().frames.iter().map(|frame| frame.2).max();
    assert!(largest > Some(65_535), "{largest:?}");
    if mask & mask::VERBOSE != 0 {
        assert!(suite.server().long_runs > 0, "a run past 65,535 B");
    }
}

#[test]
fn the_records_reconcile_after_an_overflow() {
    MASKS.into_iter().for_each(overflow);
}

fn overflow(mask: u16) {
    let mut suite = Suite::new("overflow", Setup::default().pair(), mask);
    suite.handshake();
    let len = 100_000;
    let id = suite.server_writes(len);
    // The step that sends the first of it writes into a buffer too small for any group.
    let server = suite.pair.server.conn_mut();
    suite.apps[1].poll(server);
    let normal = std::mem::replace(&mut suite.pair.server.tap, TapBuf::new(16));
    suite.pair.step();
    let small = std::mem::replace(&mut suite.pair.server.tap, normal);
    assert!(small.is_empty());
    assert!(suite.pair.server.conn_mut().take_counters().tap_overflows > 0);
    suite.books[1].ledger.pending_gap = true;
    suite.reconcile();
    suite.deliver(id, len);
    assert_eq!(suite.server().gaps, 1);

    // A write fills the window, and the ACK that frees it leaves nothing to send, so the attempt
    // it triggers turns the reason idle without a write. The client acknowledges each packet as
    // it arrives, one at a time, and the group of the next ACK overflows.
    let every_packet = AckPolicy {
        before_init: 1,
        after_init: 1,
        rtt_timer: false,
        ..AckPolicy::default()
    };
    let setup = Setup {
        client_transport: TransportConfig::builder()
            .ack_policy(every_packet)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    let mut config = setup.pair();
    config.to_client.rate = Some(2_000_000);
    let mut suite = Suite::new("overflow after an attempt that sent nothing", config, mask);
    suite.handshake();
    suite.run(100 * MS);
    let server = suite.pair.server.conn();
    let left = server.cc.cwnd() - server.recovery.bytes_in_flight();
    let len = left as usize - usize::from(server.mtu) / 2;
    let from = suite.pair.server.probed.len();
    let id = suite.server_writes(len);
    let limit = suite.pair.now + Duration::from_secs(1);
    assert!(
        suite.run_until(limit, |pair| turned_idle_without_sending(
            &pair.server.probed[from..]
        )),
        "an attempt that sent nothing turned the reason idle"
    );
    loop {
        let next = suite.pair.next_event().expect("an ACK to come");
        suite.pair.now = next;
        let normal = std::mem::replace(&mut suite.pair.server.tap, TapBuf::new(16));
        suite.pair.step();
        let small = std::mem::replace(&mut suite.pair.server.tap, normal);
        assert!(small.is_empty());
        if suite.pair.server.conn_mut().take_counters().tap_overflows > 0 {
            break;
        }
        suite.reconcile();
    }
    suite.books[1].ledger.pending_gap = true;
    suite.reconcile();
    // The later ACKs and the next write reconcile, the time between them included.
    suite.deliver(id, len);
    suite.run(50 * MS);
    let id = suite.server_writes(100);
    suite.deliver(id, 100);
    assert_eq!(suite.server().gaps, 1);
}

#[test]
fn the_records_reconcile_through_a_fin_acknowledged_alone() {
    MASKS.into_iter().for_each(fin_acknowledged_alone);
}

fn fin_acknowledged_alone(mask: u16) {
    let mut suite = Suite::new("a FIN acknowledged alone", Setup::default().pair(), mask);
    suite.handshake();
    // The stream's bytes are delivered and acknowledged before the application ends it, so its
    // FIN goes alone, in a zero-length frame, and its packet is acknowledged alone.
    let len = 3_000;
    let id = suite
        .pair
        .server
        .conn_mut()
        .open_stream(Dir::Uni, ORDER)
        .unwrap();
    suite.apps[1].write(id, pattern(len), false);
    let streams = &mut suite.books[1].ledger.streams;
    streams.insert(id.into_inner(), StreamBook::new(id));
    suite.deliver(id, len);
    suite.apps[1].write(id, Bytes::new(), true);
    suite.deliver(id, len);
    if mask & mask::VERBOSE != 0 {
        let fin = suite
            .server()
            .tx
            .values()
            .flatten()
            .rev()
            .find(|tx| tx.id == id.into_inner())
            .copied();
        let fin = fin.expect("StreamTx records of the stream");
        assert_eq!(
            (fin.offset, fin.len, fin.flags),
            (len as u64, 0, stream::FIN)
        );
        assert_eq!(suite.server().tx[&fin.pn], [fin], "the FIN alone");
    }
    if mask & mask::STREAM_PROGRESS != 0 {
        let record = suite.server().streams[&id.into_inner()].progress;
        let record = record.expect("a StreamProgress record of the stream");
        assert_eq!(
            (record.acked_end, record.flags),
            (len as u64, progress::FIN_ACKED)
        );
    }
}

/// The setup of the receive timestamp cases: a server that advertises every receive timestamp
/// setting and acknowledges every other ack-eliciting packet.
fn stamping(timestamps: ReceiveTimestamps) -> Setup {
    Setup {
        server_transport: TransportConfig::builder()
            .receive_timestamps(timestamps)
            .ack_policy(every_other_packet())
            .build()
            .unwrap(),
        ..Setup::default()
    }
}

/// Hands the server, at the current time, a client packet holding `frame` as it is, and checks
/// that the server took it without closing.
fn receive_raw(scene: &mut Scene, frame: &[u8]) {
    let pn = scene.client_pn;
    let client = scene.pair.client.conn();
    let mut forge = Forge::of(client, Space::Data, pn, &[]);
    forge.raw = frame;
    assert_eq!(scene.receive(&forge).packets, 1);
    assert_eq!(local_close(scene.pair.server.conn_mut()), None);
}

/// Returns the RecvTs groups of `tap`, each as its header and its entries' packet numbers,
/// receive times, send times and sizes, checking that each group holds its header's count.
fn recv_ts_groups(tap: &TapBuf) -> Vec<(RecvTsHeader, Vec<(u64, u64, i64, u16)>)> {
    of_kind(tap, kind::RECV_TS)
        .into_iter()
        .map(|group| {
            let header: RecvTsHeader = group.lead();
            let entries = decode_all::<RecvTsEntry>(&group.payload[RecvTsHeader::SIZE..]);
            assert_eq!(
                entries.len(),
                usize::from(header.count),
                "{:?}",
                group.header
            );
            let entries = entries
                .iter()
                .map(|entry| {
                    let pn = header.largest_pn - u64::from(entry.pn_delta);
                    (pn, entry.recv_time_us, entry.send_time_ns, entry.size)
                })
                .collect();
            (header, entries)
        })
        .collect()
}

/// Returns the [`encoding`] of the timestamps of `form`, and its count among the connection's
/// counters.
fn encoding_and_count(form: AckForm, counters: &ConnCounters) -> (u8, u32) {
    match form {
        AckForm::ReceiveTimestamps => (encoding::LEGACY, counters.ack_timestamps_legacy),
        AckForm::Extended { .. } => (encoding::EXTENDED, counters.ack_timestamps_extended),
        _ => (encoding::DRAFT_02, counters.ack_timestamps_draft),
    }
}

/// What the server of a receive timestamp case recorded of the frame [`stamped_frame`] hands it,
/// with what its packets were.
struct StampedCase {
    scene: Scene,
    /// The server's packets: five data packets, an ACK-only packet and two data packets.
    pns: [u64; 8],
    /// The send time and size of each data packet the frame newly acknowledged.
    sent: BTreeMap<u64, (Instant, u16)>,
    /// The connection's counters after the frame.
    counters: ConnCounters,
}

/// Runs the receive timestamp case of `form` with the server's mask at `mask`. The server sends
/// five data packets d0 to d4, an ACK-only packet a and two data packets e0 and e1; a first frame
/// acknowledges d1 and d3's datagram does not leave. The buffer is then emptied, and the frame
/// under test, a frame of `form`, acknowledges a to e1 and d1 to d3 and carries timestamps for e1,
/// e0 and a in one range and d3, d2 and d1 in another.
fn stamped_frame(form: AckForm, mask: u16) -> StampedCase {
    let mut scene = Scene::with(&stamping(everything()), mask);
    let d = send_packets(&mut scene, 5);
    let a = send_ack_only(&mut scene);
    scene.advance(MS);
    let e = send_packets(&mut scene, 2);
    let pns = [d[0], d[1], d[2], d[3], d[4], a, e[0], e[1]];
    assert!(pns.windows(2).all(|w| w[1] == w[0] + 1), "{pns:?}");
    scene.ack(&[d[1]..=d[1]], 0);
    let (tx, ..) = sent_record(&scene, d[3]);
    let now = scene.pair.now;
    drop_datagrams(&mut scene.pair.server, now, tx..tx + 1);
    let sent = [e[0], e[1], d[2]]
        .into_iter()
        .map(|pn| {
            let (_, time, size) = sent_record(&scene, pn);
            (pn, (time, size))
        })
        .collect();
    scene.pair.server.tap.clear();
    scene.pair.server.conn_mut().take_counters();
    scene.advance(MS);
    let (top, bottom): (&[u64], &[u64]) = (&[10_000, 300, 200], &[1_000, 100, 50]);
    let draft02 = matches!(form, AckForm::Draft02 | AckForm::Draft02Ecn);
    // A legacy range starts below the one before it; a draft-02 range below Largest Acknowledged.
    let below = if draft02 { e[1] - d[3] } else { 0 };
    let ranges: [TimestampRange<'_>; 2] = [(0, top), (below, bottom)];
    receive_raw(
        &mut scene,
        &frame_of(form, &[a..=e[1], d[1]..=d[3]], &ranges),
    );
    let counters = scene.pair.server.conn_mut().take_counters();
    StampedCase {
        scene,
        pns,
        sent,
        counters,
    }
}

/// The forms whose receive timestamps a server that advertises everything maps.
const STAMPED_FORMS: [AckForm; 4] = [
    AckForm::ReceiveTimestamps,
    AckForm::Extended { features: 3 },
    AckForm::Draft02,
    AckForm::Draft02Ecn,
];

/// The mask of the receive timestamp cases, with the RecvTs bit clear: the recovery records, the
/// StreamProgress records and the AckSample records.
const STAMPED_MASK: u16 = mask::RECOVERY | mask::STREAM_PROGRESS | mask::ACK_SAMPLE;

#[test]
fn a_recv_ts_group_holds_the_tracked_packets_its_frame_newly_acknowledged_with_a_timestamp() {
    for form in STAMPED_FORMS {
        let case = stamped_frame(form, STAMPED_MASK | mask::RECV_TS);
        let [_, _, d2, _, _, _, e0, e1] = case.pns;
        let tap = case.scene.tap();
        let (encoding, count) = encoding_and_count(form, &case.counters);
        assert_eq!(
            count, 6,
            "{form:?}: every timestamp names an outstanding packet"
        );
        let groups = recv_ts_groups(tap);
        assert_eq!(groups.len(), 1, "{form:?}: {:?}", self::groups(tap));
        let (header, entries) = &groups[0];
        assert_eq!(
            (header.largest_pn, header.encoding, header.flags),
            (e1, encoding, recv_ts::L_NEWLY_ACKED),
            "{form:?}"
        );
        // Neither the ACK-only packet, nor d3 acknowledged after its loss, nor d1 acknowledged
        // before, though each has a timestamp.
        let stamp = |pn: u64, recv_time_us: u64| {
            let (time, size) = case.sent[&pn];
            (pn, recv_time_us, sample_time(tap, time), size)
        };
        assert_eq!(
            *entries,
            [stamp(e0, 9_700), stamp(e1, 10_000), stamp(d2, 8_400)],
            "{form:?}"
        );
        // In the order of the frame's acknowledged Outcomes.
        let frame_group = of_kind(tap, kind::ACK_FRAME).pop().unwrap();
        let acked: Vec<u64> = decoded(&frame_group, e1)
            .into_iter()
            .filter(|&(_, kind)| kind == outcome::ACKED)
            .map(|(pn, _)| pn)
            .collect();
        assert_eq!(
            acked,
            entries.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            "{form:?}"
        );
        let mut kinds = vec![kind::ACK_FRAME];
        if WRITES_ACK_SAMPLES {
            kinds.push(kind::ACK_SAMPLE);
        }
        kinds.extend([kind::RECV_TS, kind::STREAM_PROGRESS]);
        assert_eq!(
            self::groups(tap)
                .iter()
                .map(|group| group.header.kind)
                .collect::<Vec<_>>(),
            kinds,
            "{form:?}: the frame's groups in their order"
        );
        assert_eq!(
            groups_space(tap, kind::RECV_TS),
            [Space::Data.index() as u8]
        );
    }
}

/// Returns the spaces of the groups of `kind` in `tap`.
fn groups_space(tap: &TapBuf, kind: u8) -> Vec<u8> {
    of_kind(tap, kind)
        .iter()
        .map(|group| group.header.space)
        .collect()
}

#[test]
fn without_the_recv_ts_bit_a_frame_writes_what_it_wrote_before() {
    for form in STAMPED_FORMS {
        let set = stamped_frame(form, STAMPED_MASK | mask::RECV_TS);
        let clear = stamped_frame(form, STAMPED_MASK);
        assert!(
            of_kind(clear.scene.tap(), kind::RECV_TS).is_empty(),
            "{form:?}"
        );
        let others = |tap: &TapBuf| -> Vec<(GroupHeader, Vec<u8>)> {
            groups(tap)
                .into_iter()
                .filter(|group| group.header.kind != kind::RECV_TS)
                .map(|group| (group.header, group.payload))
                .collect()
        };
        assert_eq!(
            others(clear.scene.tap()),
            others(set.scene.tap()),
            "{form:?}"
        );
        assert_eq!(
            encoding_and_count(form, &clear.counters).1,
            6,
            "{form:?}: the timestamps are counted as before"
        );
    }
}

#[test]
fn a_frame_whose_timestamps_are_not_mapped_writes_no_recv_ts_group() {
    // The extended ACK's features are advertised, but no timestamps are requested.
    let unrequested = ReceiveTimestamps {
        legacy: false,
        ietf: false,
        request: None,
        extended_ack_features: 3,
    };
    let mask = mask::RECOVERY | mask::RECV_TS;
    let mut scene = Scene::with(&stamping(unrequested), mask);
    let p = send_packets(&mut scene, 3);
    scene.advance(MS);
    let form = AckForm::Extended { features: 3 };
    receive_raw(
        &mut scene,
        &frame(form, &(p[0]..=p[2]), &[(0, &[1_000, 10, 10])]),
    );
    assert_eq!(of_kind(scene.tap(), kind::ACK_FRAME).len(), 1);
    assert!(of_kind(scene.tap(), kind::RECV_TS).is_empty());
    assert_eq!(
        scene
            .pair
            .server
            .conn_mut()
            .take_counters()
            .ack_timestamps_extended,
        0
    );

    // Timestamps in a Handshake packet are not mapped either.
    for form in [
        AckForm::ReceiveTimestamps,
        AckForm::Extended { features: 3 },
    ] {
        let mut pair = held_finished(everything());
        let now = pair.now;
        pair.server.conn_mut().set_tap_mask(mask, now);
        let acked = handshake_in_flight(&pair);
        let bytes = frame(form, &acked, &[(0, &[1_000, 10, 10])]);
        let client = pair.client.conn();
        let pn = client.recovery.space(Space::Handshake).next_pn() + 10;
        let mut forge = Forge::of(client, Space::Handshake, pn, &[]);
        forge.raw = &bytes;
        let mut data = forge.seal(client);
        let meta = RxMeta {
            src: client_addr(),
            dst_ip: None,
            ecn: Ecn::NotEct,
            ttl: None,
            stride: 0,
            rx_time: RxTime::at(now),
        };
        let (server, tap) = split(&mut pair.server);
        let datagram = RxDatagram {
            meta: &meta,
            data: &mut data,
        };
        assert_eq!(
            server.recv_batch(now, &mut [datagram], Some(tap)).packets,
            1
        );
        assert_eq!(local_close(pair.server.conn_mut()), None, "{form:?}");
        let tap = &pair.server.tap;
        assert_eq!(
            groups_space(tap, kind::ACK_FRAME),
            [Space::Handshake.index() as u8],
            "{form:?}"
        );
        assert!(of_kind(tap, kind::RECV_TS).is_empty(), "{form:?}");
    }
}

/// Checks that the frame [`stamped_frame`] hands the server wrote one RecvTs group, holding the
/// tracked packets it newly acknowledged with their timestamps, and that the frame's groups are
/// `kinds`, in that order.
fn assert_recv_ts_group(case: &StampedCase, form: AckForm, kinds: &[u8]) {
    let [_, _, d2, _, _, _, e0, e1] = case.pns;
    let tap = case.scene.tap();
    let (encoding, _) = encoding_and_count(form, &case.counters);
    let groups = recv_ts_groups(tap);
    assert_eq!(groups.len(), 1, "{form:?}: {:?}", self::groups(tap));
    let (header, entries) = &groups[0];
    assert_eq!(
        (header.largest_pn, header.encoding, header.flags),
        (e1, encoding, recv_ts::L_NEWLY_ACKED),
        "{form:?}"
    );
    let stamp = |pn: u64, recv_time_us: u64| {
        let (time, size) = case.sent[&pn];
        (pn, recv_time_us, sample_time(tap, time), size)
    };
    assert_eq!(
        *entries,
        [stamp(e0, 9_700), stamp(e1, 10_000), stamp(d2, 8_400)],
        "{form:?}"
    );
    assert_eq!(
        self::groups(tap)
            .iter()
            .map(|group| group.header.kind)
            .collect::<Vec<_>>(),
        kinds,
        "{form:?}: the frame's groups in their order"
    );
}

#[test]
fn a_stream_progress_only_mask_writes_the_recv_ts_group_in_its_place() {
    // Without an ACK bit or the AckSample bit, the group comes from the untapped ACK path.
    for form in STAMPED_FORMS {
        let case = stamped_frame(form, mask::STREAM_PROGRESS | mask::RECV_TS);
        assert_recv_ts_group(&case, form, &[kind::RECV_TS, kind::STREAM_PROGRESS]);
    }
}

#[cfg(feature = "ack-samples")]
#[test]
fn an_ack_sample_only_mask_writes_the_recv_ts_group_after_the_ack_sample_group() {
    // With the AckSample bit alone, the group comes from the sampled ACK path.
    for form in STAMPED_FORMS {
        let case = stamped_frame(form, mask::ACK_SAMPLE | mask::RECV_TS);
        assert_recv_ts_group(&case, form, &[kind::ACK_SAMPLE, kind::RECV_TS]);
    }
}

/// Runs a case with the server's mask at `mask`: the server sends three data packets, a first
/// frame acknowledges the last two, so that the first stays outstanding, not lost, and the
/// connection maps timestamps, and the buffer is then emptied. The frame under test, a frame of
/// `form`, acknowledges the same two again, with a timestamp for each if `stamped`. Returns the
/// scene and the timestamps the connection counted.
fn reacknowledged(form: AckForm, mask: u16, stamped: bool) -> (Scene, u32) {
    let mut scene = Scene::with(&stamping(everything()), mask);
    let p = send_packets(&mut scene, 3);
    scene.ack(&[p[1]..=p[2]], 0);
    scene.pair.server.tap.clear();
    scene.pair.server.conn_mut().take_counters();
    scene.advance(MS);
    let deltas: &[u64] = &[1_000, 10];
    let ranges: &[TimestampRange<'_>] = if stamped { &[(0, deltas)] } else { &[] };
    receive_raw(&mut scene, &frame(form, &(p[1]..=p[2]), ranges));
    let counters = scene.pair.server.conn_mut().take_counters();
    (scene, encoding_and_count(form, &counters).1)
}

#[test]
fn a_frame_whose_timestamps_name_no_newly_acknowledged_tracked_packet_writes_no_recv_ts_group() {
    let masks = [
        STAMPED_MASK | mask::RECV_TS,
        mask::STREAM_PROGRESS | mask::RECV_TS,
        mask::ACK_SAMPLE | mask::RECV_TS,
    ];
    for mask in masks {
        for form in STAMPED_FORMS {
            let (stamped, count) = reacknowledged(form, mask, true);
            assert_eq!(
                count, 2,
                "{form:?} {mask:#x}: the frame's timestamps are mapped"
            );
            assert!(
                of_kind(stamped.tap(), kind::RECV_TS).is_empty(),
                "{form:?} {mask:#x}"
            );
            // The other groups are those of the same frame without timestamps.
            let (plain, _) = reacknowledged(form, mask, false);
            assert_eq!(
                groups(stamped.tap())
                    .into_iter()
                    .map(|group| (group.header, group.payload))
                    .collect::<Vec<_>>(),
                groups(plain.tap())
                    .into_iter()
                    .map(|group| (group.header, group.payload))
                    .collect::<Vec<_>>(),
                "{form:?} {mask:#x}"
            );
        }
    }
}

#[test]
fn a_recv_ts_group_past_the_cap_is_skipped_whole_and_counted_and_the_next_one_carries_the_gap_flag()
{
    let mut scene = Scene::with(&stamping(everything()), mask::RECV_TS);
    let p = send_packets(&mut scene, 5);
    scene.advance(MS);
    let form = AckForm::ReceiveTimestamps;
    // The connection's first group carries the gap flag of the mask's change from 0.
    receive_raw(&mut scene, &frame(form, &(p[0]..=p[0]), &[(0, &[500])]));
    assert_eq!(recv_ts_groups(scene.tap()).len(), 1);
    // A group of three entries takes 104 B, and one of one entry 56 B.
    let mut small = TapBuf::new(100);
    let three = frame(form, &(p[1]..=p[3]), &[(0, &[1_000, 10, 10])]);
    sharing(&mut scene, &mut small, |scene| receive_raw(scene, &three));
    assert_eq!(overflows(&mut scene), 1);
    assert!(small.is_empty());
    assert_eq!(small.epoch(), None);
    let one = frame(form, &(p[4]..=p[4]), &[(0, &[2_000])]);
    sharing(&mut scene, &mut small, |scene| receive_raw(scene, &one));
    assert_eq!(overflows(&mut scene), 0);
    assert_eq!(
        groups(&small)
            .iter()
            .map(|group| (group.header.kind, group.header.flags & flags::GAP))
            .collect::<Vec<_>>(),
        [(kind::RECV_TS, flags::GAP)]
    );
    let entries: Vec<u64> = recv_ts_groups(&small)[0].1.iter().map(|e| e.0).collect();
    assert_eq!(entries, [p[4]]);
}
