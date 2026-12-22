/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! ACK cadence tests over the pair harness of [`crate::testing`]: how many ack-eliciting packets
//! make an ACK due, and when the ACK timer fires.

use std::ops::RangeInclusive;
use std::time::Duration;
use std::time::Instant;

use mvfstr_wire::Frame;
use mvfstr_wire::Frames;
use mvfstr_wire::VarInt;

use super::tests::Forge;
use super::tests::client_addr;
use super::tests::deliver;
use super::tests::handshake;
use super::tests::limits;
use super::tests::open_own_one_rtt;
use crate::AckPolicy;
use crate::DropReason;
use crate::Ecn;
use crate::InlineSealer;
use crate::RxDatagram;
use crate::RxMeta;
use crate::RxTime;
use crate::TransportConfig;
use crate::TxReport;
use crate::TxSeqRange;
use crate::receive::times_taken;
use crate::recovery::Space;
use crate::testing::Pair;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;

const MS: Duration = Duration::from_millis(1);
const US: Duration = Duration::from_micros(1);

/// A server connection whose handshake and its acknowledgments are over, the time it is at, and
/// the next packet number of its peer. The pair does not run again: the tests hand the server
/// 1-RTT packets that the client never sent.
struct Receiver {
    pair: Pair,
    now: Instant,
    next_pn: u64,
}

impl Receiver {
    /// Returns the server of a pair whose server acknowledges by `policy`, over links that take
    /// `one_way` each way.
    fn new(policy: AckPolicy, one_way: Duration) -> Self {
        let setup = Setup {
            server_transport: TransportConfig::builder()
                .ack_policy(policy)
                .build()
                .expect("a transport config"),
            ..Setup::default()
        };
        let mut config = setup.pair();
        config.to_server.delay = one_way;
        config.to_client.delay = one_way;
        let (_, mut pair) = handshake(config);
        let settled = pair.now + Duration::from_secs(1);
        pair.run(settled);
        assert_eq!(
            (pair.to_server.next_arrival(), pair.to_client.next_arrival()),
            (None, None),
            "a datagram is still in flight"
        );
        let ack = &pair.server.conn().sources.ack[Space::Data.index()];
        assert_eq!(ack.deadline(), None, "an ACK still waits");
        let (largest, _) = ack
            .received()
            .largest()
            .expect("1-RTT packets from the client");
        Self {
            now: pair.now,
            next_pn: largest + 1,
            pair,
        }
    }

    /// Hands the server one PING packet numbered each of `pns`, in order and with nothing
    /// missing, in one receive batch at the current time.
    fn receive(&mut self, pns: RangeInclusive<u64>) {
        self.receive_arrived(pns, self.now);
    }

    /// Hands the server the packets [`receive`](Self::receive) does, which arrived at `arrived`,
    /// in one receive batch at the current time.
    fn receive_arrived(&mut self, pns: RangeInclusive<u64>, arrived: Instant) {
        assert_eq!(
            *pns.start(),
            self.next_pn,
            "a packet number skipped or repeated"
        );
        self.next_pn = pns.end() + 1;
        let client = self.pair.client.conn();
        let mut packets: Vec<Vec<u8>> = pns
            .map(|pn| Forge::of(client, Space::Data, pn, &[Frame::Ping]).seal(client))
            .collect();
        let meta = RxMeta {
            src: client_addr(),
            dst_ip: None,
            ecn: Ecn::NotEct,
            ttl: None,
            stride: 0,
            rx_time: RxTime::at(arrived),
        };
        let mut batch: Vec<RxDatagram<'_>> = packets
            .iter_mut()
            .map(|data| RxDatagram {
                meta: &meta,
                data: data.as_mut_slice(),
            })
            .collect();
        let summary = self
            .pair
            .server
            .conn_mut()
            .recv_batch(self.now, &mut batch, None);
        assert_eq!(summary.packets as usize, batch.len(), "{summary:?}");
    }

    /// Returns when the server's delayed ACK of 1-RTT packets becomes due, if one waits.
    fn ack_deadline(&self) -> Option<Instant> {
        self.pair.server.conn().sources.ack[Space::Data.index()].deadline()
    }

    /// Returns whether the server sends an ACK at the current time. It sends nothing else, so
    /// that is one datagram holding one ACK frame of every packet received.
    fn acks_now(&mut self) -> bool {
        let now = self.now;
        let conn = self.pair.server.conn_mut();
        let mut sink = VecSink::new(1500);
        conn.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
        let sent = sink.take();
        let Some(datagram) = sent.first() else {
            return false;
        };
        assert_eq!(sent.len(), 1, "more than one datagram");
        let largest: Vec<VarInt> = open_own_one_rtt(conn, &datagram.data)
            .iter()
            .flat_map(|plaintext| {
                Frames::new(plaintext)
                    .filter_map(|frame| match frame.expect("a frame") {
                        Frame::Ack(ack) => Some(ack.largest()),
                        Frame::Padding { .. } => None,
                        other => panic!("a frame other than an ACK: {other:?}"),
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(largest, [VarInt::from_u64(self.next_pn - 1).unwrap()]);
        true
    }

    /// Returns the ACK Delay field of each ACK frame the server sends at the current time.
    fn ack_delays(&mut self) -> Vec<VarInt> {
        let now = self.now;
        let conn = self.pair.server.conn_mut();
        let mut sink = VecSink::new(1500);
        conn.poll_transmit(&limits(now), &mut sink, &mut InlineSealer, None);
        sink.take()
            .iter()
            .flat_map(|datagram| open_own_one_rtt(conn, &datagram.data))
            .flat_map(|plaintext| {
                Frames::new(&plaintext)
                    .filter_map(|frame| match frame.expect("a frame") {
                        Frame::Ack(ack) => Some(ack.delay()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Makes the server acknowledge every packet received: at once if an ACK is due, else when
    /// its ACK timer fires.
    fn acknowledge(&mut self) {
        if let Some(at) = self.ack_deadline() {
            self.now = at;
            self.pair.server.conn_mut().on_deadline(at, None);
        }
        assert!(self.acks_now(), "the server did not acknowledge");
    }
}

#[test]
fn ten_ack_eliciting_packets_make_an_ack_due_on_both_sides_of_the_init_threshold_by_default() {
    let mut rx = Receiver::new(AckPolicy::default(), 10 * MS);
    assert!(
        rx.next_pn <= 90,
        "the handshake took {} packet numbers",
        rx.next_pn
    );
    rx.receive(rx.next_pn..=90);
    rx.acknowledge();
    // Nine waiting packets leave the ACK to the timer, and the tenth, the init threshold of 100,
    // sends it.
    rx.receive(91..=99);
    assert!(!rx.acks_now(), "nine packets up to 99");
    rx.receive(100..=100);
    assert!(rx.acks_now(), "ten packets up to 100");
    // Above the init threshold, the threshold is ten as well.
    rx.receive(101..=109);
    assert!(!rx.acks_now(), "nine packets up to 109");
    rx.receive(110..=110);
    assert!(rx.acks_now(), "ten packets up to 110");
    // The threshold is checked once per receive batch, so one ACK answers 25 packets.
    rx.receive(111..=135);
    assert!(rx.acks_now(), "a batch of 25 packets");
    assert!(!rx.acks_now());
}

#[test]
fn the_configured_threshold_switches_once_the_largest_packet_number_passes_the_init_threshold() {
    let policy = AckPolicy {
        init_threshold: 40,
        before_init: 2,
        after_init: 5,
        ..AckPolicy::default()
    };
    let mut rx = Receiver::new(policy, 10 * MS);
    assert!(
        rx.next_pn <= 38,
        "the handshake took {} packet numbers",
        rx.next_pn
    );
    rx.receive(rx.next_pn..=38);
    rx.acknowledge();
    rx.receive(39..=39);
    assert!(!rx.acks_now(), "one packet up to 39");
    rx.receive(40..=40);
    assert!(rx.acks_now(), "two packets up to the init threshold");
    rx.receive(41..=44);
    assert!(!rx.acks_now(), "four packets above the init threshold");
    rx.receive(45..=45);
    assert!(rx.acks_now(), "five packets above the init threshold");
}

#[test]
fn the_ack_timer_is_a_quarter_of_the_smoothed_rtt_at_least_1_ms_and_below_max_ack_delay() {
    let short = AckPolicy {
        max_ack_delay: 4 * MS,
        ..AckPolicy::default()
    };
    let fixed = AckPolicy {
        rtt_timer: false,
        ..AckPolicy::default()
    };
    // The policy, the one-way delay of the links, the smoothed RTT they make and the ACK timer.
    // The timer fires up to one granularity late, so it stays that much below max_ack_delay.
    let cases = [
        // A quarter of 1 ms is below the 1 ms timer granularity.
        (AckPolicy::default(), 500 * US, MS, MS),
        (AckPolicy::default(), 10 * MS, 20 * MS, 5 * MS),
        // A quarter of 120 ms is past the default max_ack_delay of 25 ms.
        (AckPolicy::default(), 60 * MS, 120 * MS, 24 * MS),
        (short, 10 * MS, 20 * MS, 3 * MS),
        // Without the RTT timer, the timer runs to just below max_ack_delay whatever the RTT.
        (fixed, 500 * US, MS, 24 * MS),
        (fixed, 10 * MS, 20 * MS, 24 * MS),
    ];
    for (policy, one_way, srtt, timer) in cases {
        let mut rx = Receiver::new(policy, one_way);
        let smoothed = rx.pair.server.conn().recovery.rtt().smoothed();
        assert_eq!(smoothed, srtt, "links of {one_way:?} each way");
        let first = rx.now;
        rx.receive(rx.next_pn..=rx.next_pn);
        assert_eq!(
            rx.ack_deadline(),
            Some(first + timer),
            "{policy:?}, smoothed RTT {srtt:?}"
        );
    }
}

#[test]
fn a_max_ack_delay_below_two_granularities_makes_an_ack_due_at_once() {
    // The timer fires up to one granularity late, so it has no time left to wait, whatever the
    // RTT, and its 1 ms floor would take it past max_ack_delay.
    for max_ack_delay in [Duration::ZERO, MS] {
        for rtt_timer in [true, false] {
            let policy = AckPolicy {
                max_ack_delay,
                rtt_timer,
                ..AckPolicy::default()
            };
            let mut rx = Receiver::new(policy, 10 * MS);
            rx.receive(rx.next_pn..=rx.next_pn);
            assert!(rx.acks_now(), "{policy:?}");
        }
    }
}

#[test]
fn only_the_ack_decision_may_take_a_receive_time_from_packets_without_ack_frames() {
    let mut rx = Receiver::new(AckPolicy::default(), 10 * MS);
    // 32 PINGs, in order, in one batch.
    let before = times_taken();
    rx.receive(rx.next_pn..=rx.next_pn + 31);
    let batch = times_taken() - before;
    // The ACK frame the server writes for them.
    let before = times_taken();
    assert!(rx.acks_now());
    let written = times_taken() - before;
    // A packet from the client that carries only an ACK frame, of a PING the server sent.
    let server = rx.pair.server.conn_mut();
    server.ping();
    let mut sink = VecSink::new(1500);
    server.poll_transmit(&limits(rx.now), &mut sink, &mut InlineSealer, None);
    assert_eq!(sink.take().len(), 1, "the server's PING");
    let pinged = server.recovery.space(Space::Data).next_pn() - 1;
    rx.now += 20 * MS;
    let client = rx.pair.client.conn();
    let mut forge = Forge::of(client, Space::Data, rx.next_pn, &[]);
    forge.ack = Some(pinged..=pinged);
    let ack = forge.seal(client);
    rx.next_pn += 1;
    let before = times_taken();
    let summary = deliver(rx.pair.server.conn_mut(), rx.now, client_addr(), ack);
    let acked = times_taken() - before;
    assert_eq!(summary.packets, 1);
    assert!(
        batch <= 1 && acked == 1 && written <= 2,
        "receive times taken: {batch} for 32 packets without ACK frames (at most 1), {acked} for \
         a packet carrying an ACK frame (exactly 1), {written} for an ACK frame written (at most \
         2)"
    );
}

#[test]
fn the_ack_delay_of_an_ack_frame_runs_from_the_arrival_of_the_largest_packet() {
    let mut rx = Receiver::new(AckPolicy::default(), 10 * MS);
    // Ten PINGs that arrived 5 ms before their batch is processed make an ACK due.
    let arrived = rx.now;
    rx.now += 5 * MS;
    rx.receive_arrived(rx.next_pn..=rx.next_pn + 9, arrived);
    // In units of 2^3 µs, the default ack_delay_exponent.
    assert_eq!(rx.ack_delays(), [VarInt::from_u64(5000 >> 3).unwrap()]);
}

#[test]
fn a_delayed_ack_falls_due_the_ack_timer_after_the_first_ack_eliciting_packet_arrived() {
    // Links of 10 ms each way make a smoothed RTT of 20 ms and an ACK timer of 5 ms.
    let mut rx = Receiver::new(AckPolicy::default(), 10 * MS);
    let arrived = rx.now;
    rx.now += 2 * MS;
    rx.receive_arrived(rx.next_pn..=rx.next_pn, arrived);
    assert_eq!(rx.ack_deadline(), Some(arrived + 5 * MS));
}

/// Returns the server's datagrams of only an ACK frame since the last call, by what made the ACK
/// due: at once, the threshold, the timer, and another reason.
fn ack_only_by_trigger(rx: &mut Receiver) -> [u32; 4] {
    let counters = rx.pair.server.conn_mut().take_counters();
    [
        counters.ack_only_immediate,
        counters.ack_only_threshold,
        counters.ack_only_timer,
        counters.ack_only_other,
    ]
}

#[test]
fn an_ack_sent_alone_for_a_packet_after_a_gap_counts_as_due_at_once() {
    let mut rx = Receiver::new(AckPolicy::default(), 10 * MS);
    rx.receive(rx.next_pn..=rx.next_pn);
    rx.acknowledge();
    ack_only_by_trigger(&mut rx);
    // One packet number is never received.
    rx.next_pn += 1;
    rx.receive(rx.next_pn..=rx.next_pn);
    assert!(
        rx.acks_now(),
        "a packet after a gap is acknowledged at once"
    );
    assert_eq!(ack_only_by_trigger(&mut rx), [1, 0, 0, 0]);
}

#[test]
fn an_ack_sent_alone_for_ten_ack_eliciting_packets_counts_as_due_at_the_threshold() {
    let mut rx = Receiver::new(AckPolicy::default(), 10 * MS);
    rx.receive(rx.next_pn..=rx.next_pn);
    rx.acknowledge();
    ack_only_by_trigger(&mut rx);
    rx.receive(rx.next_pn..=rx.next_pn + 9);
    assert!(rx.acks_now(), "ten packets make an ACK due");
    assert_eq!(ack_only_by_trigger(&mut rx), [0, 1, 0, 0]);
}

#[test]
fn an_ack_sent_alone_at_its_ack_timer_counts_as_due_at_the_timer() {
    let mut rx = Receiver::new(AckPolicy::default(), 10 * MS);
    ack_only_by_trigger(&mut rx);
    rx.receive(rx.next_pn..=rx.next_pn);
    assert!(!rx.acks_now(), "one packet leaves the ACK to the timer");
    rx.acknowledge();
    assert_eq!(ack_only_by_trigger(&mut rx), [0, 0, 1, 0]);
}

#[test]
fn an_ack_sent_again_after_its_datagram_was_dropped_counts_as_due_for_another_reason() {
    let mut rx = Receiver::new(AckPolicy::default(), 10 * MS);
    rx.receive(rx.next_pn..=rx.next_pn);
    rx.acknowledge();
    ack_only_by_trigger(&mut rx);
    rx.next_pn += 1;
    rx.receive(rx.next_pn..=rx.next_pn);
    let tx = rx.pair.server.conn().tx_seq;
    assert!(
        rx.acks_now(),
        "a packet after a gap is acknowledged at once"
    );
    assert_eq!(ack_only_by_trigger(&mut rx), [1, 0, 0, 0]);
    // The backend reports that the datagram never left, so the ACK goes again.
    let now = rx.now;
    rx.pair.server.conn_mut().on_tx_report(
        now,
        TxReport::Dropped {
            tx: TxSeqRange {
                start: tx,
                end: tx + 1,
            },
            reason: DropReason::LocalQueue,
        },
        None,
    );
    assert!(rx.acks_now(), "the dropped ACK is sent again");
    assert_eq!(ack_only_by_trigger(&mut rx), [0, 0, 0, 1]);
}
