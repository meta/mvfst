/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Instrumentation record tests over the pair harness of [`crate::testing`]: the groups a
//! connection writes into its buffer under its mask, read back with the public reader.

use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::panic::AssertUnwindSafe;
use std::panic::catch_unwind;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;

use super::Connection;
use super::client_tests::retry_packet;
use super::manage_tests::challenge_to;
use super::manage_tests::stranger;
use super::stream_tests::ORDER;
use super::tests::Forge;
use super::tests::client_addr;
use super::tests::every_other_packet;
use super::tests::handshake;
use super::tests::local_close;
use super::tests::server_addr;
use super::tests::start;
use crate::Ecn;
use crate::InlineSealer;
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
use crate::tap::AckFrame;
use crate::tap::AppLimited;
use crate::tap::Dropped;
use crate::tap::GroupHeader;
use crate::tap::LossEvent;
use crate::tap::NO_SPACE;
use crate::tap::Outcome;
use crate::tap::TapBuf;
use crate::tap::TapRecord;
use crate::tap::cause;
use crate::tap::flags;
use crate::tap::kind;
use crate::tap::mask;
use crate::tap::outcome;
use crate::tap::reason;
use crate::testing::Loss;
use crate::testing::Pair;
use crate::testing::Peer;
use crate::testing::SentDatagram;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;

const MS: Duration = Duration::from_millis(1);

/// A group read back from a buffer: its header and its records.
#[derive(Clone, Debug)]
struct Group {
    header: GroupHeader,
    payload: Vec<u8>,
}

impl Group {
    fn lead<R: TapRecord>(&self) -> R {
        assert!(
            self.payload.len() >= R::SIZE,
            "a group too short for {}",
            R::NAME
        );
        R::decode(&self.payload)
    }

    fn outcomes(&self) -> Vec<Outcome> {
        let lead = match self.header.kind {
            kind::ACK_FRAME => AckFrame::SIZE,
            kind::LOSS_EVENT => LossEvent::SIZE,
            other => panic!("kind {other} carries no Outcomes"),
        };
        decode_all(&self.payload[lead..])
    }
}

#[allow(
    clippy::chunks_exact_to_as_chunks,
    reason = "R::SIZE is a generic constant, which as_chunks cannot take"
)]
/// Returns the records of type `R` that fill `bytes`.
fn decode_all<R: TapRecord>(bytes: &[u8]) -> Vec<R> {
    bytes.chunks_exact(R::SIZE).map(R::decode).collect()
}

/// Returns every group in `tap`, in order.
fn groups(tap: &TapBuf) -> Vec<Group> {
    tap.groups()
        .map(|group| Group {
            header: group.header,
            payload: group.payload.to_vec(),
        })
        .collect()
}

/// Returns the groups of `kind` in `tap`.
fn of_kind(tap: &TapBuf, kind: u8) -> Vec<Group> {
    groups(tap)
        .into_iter()
        .filter(|group| group.header.kind == kind)
        .collect()
}

/// Returns `t` as a record time of `tap`: signed microseconds from its epoch.
fn record_time(tap: &TapBuf, t: Instant) -> i32 {
    let epoch = tap.epoch().expect("a buffer with records has an epoch");
    let micros = if t >= epoch {
        i128::try_from((t - epoch).as_micros()).unwrap()
    } else {
        -i128::try_from((epoch - t).as_micros()).unwrap()
    };
    i32::try_from(micros).unwrap()
}

/// Returns the connection of `peer` and its buffer, tagged with its key.
fn split(peer: &mut Peer) -> (&mut Connection, &mut TapBuf) {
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
struct Scene {
    pair: Pair,
    stream: StreamId,
    /// The packet number of the next forged client packet.
    client_pn: u64,
}

impl Scene {
    fn new(mask: u16) -> Self {
        Self::with(&Setup::default(), mask)
    }

    fn with(setup: &Setup, mask: u16) -> Self {
        let (_, mut pair) = handshake(setup.pair());
        pair.run(pair.now + Duration::from_secs(1));
        assert_eq!(
            (pair.to_server.next_arrival(), pair.to_client.next_arrival()),
            (None, None),
            "a datagram is still in flight"
        );
        let client_pn = pair.client.conn().recovery.space(Space::Data).next_pn();
        let server = pair.server.conn_mut();
        server.set_tap_mask(mask);
        let stream = server.open_stream(Dir::Uni, ORDER).unwrap();
        Self {
            pair,
            stream,
            client_pn,
        }
    }

    fn server(&self) -> &Connection {
        self.pair.server.conn()
    }

    fn tap(&self) -> &TapBuf {
        &self.pair.server.tap
    }

    fn advance(&mut self, by: Duration) {
        self.pair.now += by;
    }

    /// Has the server write `len` bytes on its stream and make one attempt at the current time.
    /// Returns the 1-RTT packet numbers it sent.
    fn send(&mut self, len: usize) -> RangeInclusive<u64> {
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
    fn flush(&mut self) -> Vec<u64> {
        let first = self.server().recovery.space(Space::Data).next_pn();
        self.attempt();
        (first..self.server().recovery.space(Space::Data).next_pn()).collect()
    }

    /// Has the server make one attempt at the current time, and returns its datagrams.
    fn attempt(&mut self) -> Vec<SentDatagram> {
        let limits = self.pair.limits();
        let (conn, tap) = split(&mut self.pair.server);
        let mut sink = VecSink::new(1500);
        conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(tap));
        sink.take()
    }

    /// Moves to the server's loss deadline and runs its loss timer there, with its buffer.
    fn fire_loss(&mut self) {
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
    fn ack(&mut self, ranges: &[RangeInclusive<u64>], delay: u64) -> RecvSummary {
        let pn = self.client_pn;
        let client = self.pair.client.conn();
        let mut forge = Forge::of(client, Space::Data, pn, &[]);
        forge.ack = Some(ranges[0].clone());
        forge.older = &ranges[1..];
        forge.ack_delay = VarInt::from_u64(delay).unwrap();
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
    let mut scene = Scene::new(mask::BASE);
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
    pair.client.conn_mut().set_tap_mask(mask::BASE);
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
    let mut scene = Scene::new(mask::BASE);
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
    let mut scene = Scene::new(mask::BASE);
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
    let mut scene = Scene::new(mask::BASE);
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
fn send_ack_only(scene: &mut Scene) -> u64 {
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

#[test]
fn untracked_packets_write_nothing_on_the_ack_side() {
    let Untracked {
        scene,
        ack_only: [a0, a1, a2],
        data,
        lossy_lost,
    } = untracked_acks(mask::BASE);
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
    let mut scene = Scene::new(mask::BASE);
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
    let mut scene = Scene::new(mask::BASE);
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
    let mut scene = Scene::new(mask::BASE);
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
    let mut scene = Scene::with(&setup, mask::BASE);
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
    pair.client.conn_mut().set_tap_mask(mask::BASE);
    let limit = pair.now + Duration::from_secs(2);
    assert!(pair.run_until(limit, |pair| pair.server.conn.is_some()));
    pair.server.conn_mut().set_tap_mask(mask::BASE);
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
    pair.client.conn_mut().set_tap_mask(mask::APP_LIMITED);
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

    // Without a base bit, nothing.
    let (_, mut pair) = start(Setup::default().pair());
    pair.client.conn_mut().set_tap_mask(mask::SENT);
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
    scene.pair.server.conn_mut().set_tap_mask(mask::BASE);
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
    scene.pair.server.conn_mut().set_tap_mask(mask::BASE);
    scene.ack(&[first..=first], 0);
    let all = groups(scene.tap());
    assert_eq!(all[0].header.kind, kind::APP_LIMITED, "{all:?}");
    let record: AppLimited = all[0].lead();
    assert_eq!(record.reason, 0);

    // Without bit 3, no AppLimited record, but the gap flag still marks the first group.
    let mut scene = Scene::new(0);
    let p = send_packets(&mut scene, 1);
    scene.pair.server.conn_mut().set_tap_mask(mask::ACK_FRAME);
    scene.ack(&[p[0]..=p[0]], 0);
    let all = groups(scene.tap());
    assert_eq!(
        all.iter()
            .map(|g| (g.header.kind, g.header.flags & flags::GAP))
            .collect::<Vec<_>>(),
        [(kind::ACK_FRAME, flags::GAP)]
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
    scene.pair.server.conn_mut().set_tap_mask(mask::BASE);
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
    let mut scene = Scene::with(&setup, mask::BASE);
    scene.send(10_000);
    assert_eq!(scene.server().app_limited, reason::CONN_FLOW_CONTROL);
    let end = scene.server().tx_seq;
    let now = record_time(scene.tap(), scene.pair.now);
    assert_eq!(
        app_limited(scene.tap()).last(),
        Some(&(reason::CONN_FLOW_CONTROL, end, now))
    );

    // A move to a new address resets the reason to 0.
    let mut scene = Scene::new(mask::BASE);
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
    client.set_tap_mask(mask::BASE);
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

/// Has the scene's server send one write whose last datagram leaves less than a datagram of
/// congestion window and no data behind, and returns its 1-RTT packet numbers.
fn fill_window(scene: &mut Scene) -> RangeInclusive<u64> {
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
    let mut scene = Scene::with(&setup, mask::BASE);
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
    let mut scene = Scene::new(mask::BASE);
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

/// Runs `f` on `scene` with `buf` as its server's buffer.
fn sharing<T>(scene: &mut Scene, buf: &mut TapBuf, f: impl FnOnce(&mut Scene) -> T) -> T {
    std::mem::swap(&mut scene.pair.server.tap, buf);
    let out = f(scene);
    std::mem::swap(&mut scene.pair.server.tap, buf);
    out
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
    let mut a = Scene::new(mask::BASE);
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
    b.pair.server.conn_mut().set_tap_mask(mask::BASE);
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

/// Returns whether `conn` has a padded packet in flight in the Initial space that is not
#[cfg(feature = "aws-lc-rs")]
/// ack-eliciting.
fn padded_initial_in_flight(conn: &Connection) -> bool {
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
    pair.client.conn_mut().set_tap_mask(mask::BASE);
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
