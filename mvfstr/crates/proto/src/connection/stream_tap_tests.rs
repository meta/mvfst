/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Stream tap tests over the scenes of [`super::tap_tests`]: the StreamProgress, StreamTx and
//! StreamAck records a connection writes for its STREAM frames, and its TxSummary and DETAIL
//! records.

use std::ops::RangeInclusive;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use mvfstr_wire::Dir;
use mvfstr_wire::EcnCounts;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;

use super::Connection;
use super::stream_tests::ORDER;
use super::tap_tests::Group;
use super::tap_tests::MS;
use super::tap_tests::Scene;
use super::tap_tests::decode_all;
use super::tap_tests::fill_window;
use super::tap_tests::groups;
use super::tap_tests::of_kind;
#[cfg(feature = "aws-lc-rs")]
use super::tap_tests::padded_initial_in_flight;
use super::tap_tests::record_time;
use super::tap_tests::send_ack_only;
use super::tap_tests::split;
use super::tests::LIMIT;
use super::tests::every_other_packet;
use super::tests::open_own;
use super::tests::start;
use crate::CongestionControl;
use crate::InlineSealer;
use crate::TransportConfig;
use crate::TxOutcome;
use crate::recovery::Space;
use crate::recovery::sent::SentFlags;
use crate::recovery::sent::SentFrame;
use crate::tap::AckFrame;
use crate::tap::AckFrameDetail;
use crate::tap::AppLimited;
use crate::tap::AppLimitedDetail;
use crate::tap::GroupHeader;
use crate::tap::LossEvent;
use crate::tap::Outcome;
use crate::tap::OutcomeDetail;
use crate::tap::Sent;
use crate::tap::SentDetail;
use crate::tap::StreamAck;
use crate::tap::StreamProgress;
use crate::tap::StreamTx;
use crate::tap::TapBuf;
use crate::tap::TapRecord;
use crate::tap::TxSummary;
use crate::tap::flags;
use crate::tap::kind;
use crate::tap::mask;
use crate::tap::outcome;
use crate::tap::progress;
use crate::tap::reason;
use crate::tap::stream;
#[cfg(feature = "aws-lc-rs")]
use crate::testing::Loss;
use crate::testing::SentDatagram;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;

/// The recovery, send and StreamProgress bits.
const PROGRESS: u16 = mask::RECOVERY | mask::SENT | mask::STREAM_PROGRESS;

/// [`PROGRESS`] and VERBOSE.
const VERBOSE: u16 = PROGRESS | mask::VERBOSE;

/// Returns the records of each group of `R`'s kind in `tap`.
fn records_of<R: TapRecord>(tap: &TapBuf) -> Vec<Vec<R>> {
    of_kind(tap, R::KIND)
        .iter()
        .map(|group| decode_all(&group.payload))
        .collect()
}

/// Returns the intervals of `acks` as `(offset, len, pn, flags)`.
fn intervals(acks: &[StreamAck]) -> Vec<(u64, u16, u64, u8)> {
    acks.iter()
        .map(|a| (a.offset, a.len, a.pn, a.flags))
        .collect()
}

/// Returns the records of each StreamProgress group in `tap`.
fn progress_groups(tap: &TapBuf) -> Vec<Vec<StreamProgress>> {
    of_kind(tap, kind::STREAM_PROGRESS)
        .iter()
        .map(|group| decode_all(&group.payload))
        .collect()
}

/// Returns the StreamProgress record of stream `id` as `scene`'s server reports the stream now,
/// for a frame that arrived at record time `t_recv`, with `flags`.
fn reported(scene: &Scene, id: StreamId, t_recv: i32, flags: u8) -> StreamProgress {
    let buf = scene.server().stream_send_buf(id).expect("a send half");
    StreamProgress {
        id: id.into_inner(),
        acked_end: buf.acked_end(),
        sent_end: buf.sent_end(),
        retx_acked: buf.retx_acked(),
        t_recv,
        flags,
        reserved: [0; 3],
    }
}

/// Has `scene`'s server write `len` bytes on stream `id`, then the FIN if `fin`, and make one
/// attempt at the current time. Returns the 1-RTT packet numbers it sent.
fn send_on(scene: &mut Scene, id: StreamId, len: usize, fin: bool) -> RangeInclusive<u64> {
    let limits = scene.pair.limits();
    let (conn, tap) = split(&mut scene.pair.server);
    let first = conn.recovery.space(Space::Data).next_pn();
    let mut stream = conn.stream(id).unwrap();
    stream.send(&mut Bytes::from(vec![7; len])).unwrap();
    if fin {
        stream.finish().unwrap();
    }
    let mut sink = VecSink::new(1500);
    let outcome = conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(tap));
    assert!(outcome.datagrams > 0, "nothing sent");
    first..=conn.recovery.space(Space::Data).next_pn() - 1
}

#[test]
fn an_ack_frame_gives_one_progress_record_per_stream() {
    let mut scene = Scene::new(PROGRESS);
    let id = scene.stream;
    let first = scene.send(100);
    scene.advance(MS);
    let second = scene.send(100);
    scene.advance(MS);
    let now = scene.pair.now;
    scene.ack(&[*first.start()..=*second.end()], 0);
    let t_recv = record_time(scene.tap(), now);
    let records = progress_groups(scene.tap());
    assert_eq!(
        records,
        [vec![reported(&scene, id, t_recv, progress::NEWLY_ACKED)]],
        "two frames of one stream in one ACK frame"
    );
    assert_eq!(records[0][0].acked_end, 200);

    let other = scene
        .pair
        .server
        .conn_mut()
        .open_stream(Dir::Uni, ORDER)
        .unwrap();
    let first = send_on(&mut scene, other, 100, false);
    scene.advance(MS);
    let second = scene.send(100);
    scene.advance(MS);
    let now = scene.pair.now;
    scene.ack(&[*first.start()..=*second.end()], 0);
    let t_recv = record_time(scene.tap(), now);
    let records = progress_groups(scene.tap());
    assert_eq!(records.len(), 2, "the next frame gives new records");
    assert_eq!(
        records[1],
        [
            reported(&scene, other, t_recv, progress::NEWLY_ACKED),
            reported(&scene, id, t_recv, progress::NEWLY_ACKED),
        ],
        "two streams in one group"
    );
}

#[test]
fn a_stream_finished_in_the_frame_gets_its_final_record() {
    let mut scene = Scene::new(PROGRESS);
    let id = scene.stream;
    let first = scene.send(100);
    scene.advance(MS);
    let last = send_on(&mut scene, id, 100, true);
    scene.advance(MS);
    let now = scene.pair.now;
    scene.ack(&[*first.start()..=*last.end()], 0);
    assert!(
        scene
            .server()
            .stream_send_buf(id)
            .is_some_and(|buf| buf.is_acked()),
        "every byte and the FIN acknowledged"
    );
    let t_recv = record_time(scene.tap(), now);
    let record = StreamProgress {
        id: id.into_inner(),
        acked_end: 200,
        sent_end: 200,
        retx_acked: 0,
        t_recv,
        flags: progress::FIN_ACKED | progress::NEWLY_ACKED,
        reserved: [0; 3],
    };
    assert_eq!(progress_groups(scene.tap()), [vec![record]]);
    // The stream is released once the application takes its edges, after the frame.
    let _ = scene.pair.server.conn_mut().readiness().count();
    assert!(scene.server().stream_send_buf(id).is_none(), "released");
    assert_eq!(progress_groups(scene.tap()), [vec![record]]);
}

#[test]
fn without_its_bit_no_progress_record_is_written() {
    let mut scene = Scene::new(mask::RECOVERY | mask::SENT);
    let pns = scene.send(100);
    scene.advance(MS);
    scene.ack(&[pns], 0);
    assert_eq!(of_kind(scene.tap(), kind::ACK_FRAME).len(), 1);
    assert!(progress_groups(scene.tap()).is_empty());
}

/// Has `scene`'s server write `len` bytes on stream `id`, then the FIN if `fin`, making attempts at
/// the current time until all of them are sent. Returns the 1-RTT packet numbers it sent.
fn send_all(scene: &mut Scene, id: StreamId, len: usize, fin: bool) -> RangeInclusive<u64> {
    let limits = scene.pair.limits();
    let (conn, tap) = split(&mut scene.pair.server);
    let first = conn.recovery.space(Space::Data).next_pn();
    let mut data = Bytes::from(vec![7; len]);
    let mut finished = false;
    loop {
        let mut stream = conn.stream(id).unwrap();
        if !data.is_empty() {
            stream.send(&mut data).unwrap();
        }
        if data.is_empty() && fin && !finished {
            stream.finish().unwrap();
            finished = true;
        }
        let mut sink = VecSink::new(1500);
        let outcome = conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(&mut *tap));
        if outcome.datagrams == 0 {
            assert!(data.is_empty(), "the window stopped the sends");
            break;
        }
    }
    first..=conn.recovery.space(Space::Data).next_pn() - 1
}

#[test]
fn with_verbose_off_no_tx_or_ack_record_is_written() {
    let mut scene = Scene::new(PROGRESS);
    let pns = scene.send(100);
    scene.advance(MS);
    scene.ack(&[pns], 0);
    assert_eq!(progress_groups(scene.tap()).len(), 1);
    assert!(of_kind(scene.tap(), kind::STREAM_TX).is_empty());
    assert!(of_kind(scene.tap(), kind::STREAM_ACK).is_empty());
}

#[test]
fn verbose_writes_each_stream_frame_sent_and_each_interval_newly_delivered() {
    let mut scene = Scene::new(VERBOSE);
    let id = scene.stream;
    let pns = scene.send(3_000);
    assert!(pns.end() > pns.start(), "several packets in one attempt");
    // One StreamTx per STREAM frame of each sealed packet, as its sent record holds it.
    let sent = scene.server().recovery.space(Space::Data);
    let mut expected = Vec::new();
    for pn in pns.clone() {
        let packet = sent.get(pn).expect("a packet in flight");
        let time = record_time(scene.tap(), packet.time_sent());
        for frame in packet.frames() {
            if let SentFrame::Stream {
                id,
                offset,
                len,
                fin,
                retx,
            } = *frame
            {
                let flags = (u8::from(fin) * stream::FIN) | (u8::from(retx) * stream::RETX);
                expected.push(StreamTx {
                    id: id.into_inner(),
                    offset,
                    pn,
                    len,
                    flags,
                    reserved: 0,
                    time,
                });
            }
        }
    }
    assert_eq!(records_of::<StreamTx>(scene.tap()), [expected]);
    // The attempt's StreamTx group follows its Sent group and comes before the AppLimited record
    // of its end: it is whole although both were written while it was staged.
    let kinds: Vec<u8> = groups(scene.tap()).iter().map(|g| g.header.kind).collect();
    let tx = kinds.iter().position(|&k| k == kind::STREAM_TX).unwrap();
    assert_eq!(
        kinds[tx - 1..],
        [kind::SENT, kind::STREAM_TX, kind::APP_LIMITED],
        "{kinds:?}"
    );

    // The frames of the acknowledged packets coalesce in one run, newly delivered.
    scene.advance(MS);
    let count = groups(scene.tap()).len();
    scene.ack(std::slice::from_ref(&pns), 0);
    let kinds: Vec<u8> = groups(scene.tap())[count..]
        .iter()
        .map(|g| g.header.kind)
        .collect();
    assert_eq!(
        kinds,
        [kind::ACK_FRAME, kind::STREAM_PROGRESS, kind::STREAM_ACK],
        "the order of one ACK frame's groups"
    );
    let acks = records_of::<StreamAck>(scene.tap());
    assert_eq!(intervals(&acks[0]), [(0, 3_000, *pns.start(), 0)]);
    assert_eq!(acks[0][0].id, id.into_inner());

    // A packet acknowledged after loss: its records carry the flag.
    let sent: Vec<u64> = (0..5)
        .map(|_| {
            scene.advance(MS);
            *scene.send(100).start()
        })
        .collect();
    scene.advance(MS);
    scene.ack(&[sent[1]..=sent[4]], 0);
    assert_eq!(
        intervals(&records_of::<StreamAck>(scene.tap())[1]),
        [(3_100, 400, sent[1], 0)]
    );
    scene.advance(MS);
    scene.ack(&[sent[0]..=sent[0]], 0);
    assert_eq!(
        intervals(&records_of::<StreamAck>(scene.tap())[2]),
        [(3_000, 100, sent[0], stream::AFTER_LOSS)],
        "packet {} was declared lost",
        sent[0]
    );
}

#[test]
fn ack_records_carry_only_bytes_not_delivered_before() {
    // Bytes lost and sent again: the late original delivers them, the retransmission none.
    let mut scene = Scene::new(VERBOSE);
    let sent: Vec<u64> = (0..5)
        .map(|_| {
            scene.advance(MS);
            *scene.send(100).start()
        })
        .collect();
    scene.advance(MS);
    scene.ack(&[sent[1]..=sent[4]], 0);
    let resent = scene.flush();
    assert_eq!(resent.len(), 1, "the lost bytes go again");
    scene.advance(MS);
    scene.ack(&[sent[0]..=sent[0]], 0);
    scene.advance(MS);
    scene.ack(&[resent[0]..=resent[0]], 0);
    let acks = records_of::<StreamAck>(scene.tap());
    assert_eq!(
        acks.iter()
            .map(|group| intervals(group))
            .collect::<Vec<_>>(),
        [
            vec![(100, 400, sent[1], 0)],
            vec![(0, 100, sent[0], stream::AFTER_LOSS)],
        ],
        "the retransmission's frame delivers nothing"
    );
}

#[test]
fn ack_records_after_the_mask_turns_on_skip_bytes_acknowledged_before() {
    // The mask turned on after bytes were acknowledged above the in-order end: the late original
    // of 100..400, sent again with 0..100 in one frame.
    let mut scene = Scene::new(PROGRESS);
    let sent: Vec<u64> = [100, 300, 100, 100, 100, 100]
        .into_iter()
        .map(|len| {
            scene.advance(MS);
            *scene.send(len).start()
        })
        .collect();
    scene.advance(MS);
    scene.ack(&[sent[2]..=sent[5]], 0);
    let resent = scene.flush();
    assert_eq!(resent.len(), 1, "the lost bytes go again in one packet");
    scene.advance(MS);
    scene.ack(&[sent[1]..=sent[1]], 0);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(VERBOSE, scene.pair.now);
    scene.advance(MS);
    scene.ack(&[resent[0]..=resent[0]], 0);
    assert_eq!(
        records_of::<StreamAck>(scene.tap())
            .iter()
            .map(|group| intervals(group))
            .collect::<Vec<_>>(),
        [vec![(0, 100, resent[0], stream::RETX)]],
        "only the bytes below the island"
    );
}

/// A server that sends with a window of 256 datagrams to a client that takes 1 MiB per stream.
fn wide_setup() -> Setup {
    Setup {
        server_transport: TransportConfig::builder()
            .initial_window(256)
            .build()
            .unwrap(),
        client_transport: TransportConfig::builder()
            .max_data(1 << 22)
            .max_stream_data_uni(1 << 20)
            .build()
            .unwrap(),
        ..Setup::default()
    }
}

#[test]
fn an_interval_past_65535_bytes_is_written_in_chunks() {
    for fin in [false, true] {
        let mut scene = Scene::with(&wide_setup(), VERBOSE);
        let id = scene.stream;
        let pns = send_all(&mut scene, id, 200_000, fin);
        scene.advance(MS);
        scene.ack(std::slice::from_ref(&pns), 0);
        let acks = records_of::<StreamAck>(scene.tap());
        let first = *pns.start();
        let fin_flag = u8::from(fin) * stream::FIN;
        assert_eq!(
            intervals(&acks[0]),
            [
                (0, 65_535, first, 0),
                (65_535, 65_535, first, 0),
                (131_070, 65_535, first, 0),
                (196_605, 3_395, first, fin_flag),
            ],
            "with the FIN {fin}"
        );
    }
}

/// Has `scene`'s server send `lens.len()` packets of those lengths of its stream, one per attempt
/// a millisecond apart, and returns their packet numbers.
fn sends(scene: &mut Scene, lens: &[usize]) -> Vec<u64> {
    lens.iter()
        .map(|&len| {
            scene.advance(MS);
            *scene.send(len).start()
        })
        .collect()
}

/// Returns whether the server's 1-RTT packet `pn` carried a STREAM frame with the retransmission
/// bit.
fn carries_retx(scene: &Scene, pn: u64) -> bool {
    let sent = scene.server().recovery.space(Space::Data);
    sent.get(pn)
        .expect("a packet in the record")
        .frames()
        .any(|frame| matches!(frame, SentFrame::Stream { retx: true, .. }))
}

#[test]
fn a_retransmission_acknowledged_after_its_loss_counts_as_no_newly_acknowledged_frame() {
    let mut scene = Scene::new(PROGRESS);
    let id = scene.stream;
    // Bytes 0..100 are lost, sent again with the bit, and that copy is declared lost too.
    let sent = sends(&mut scene, &[100, 100, 100, 100, 100]);
    scene.advance(MS);
    scene.ack(&[sent[1]..=sent[4]], 0);
    let resent = scene.flush();
    assert_eq!(resent.len(), 1);
    assert!(carries_retx(&scene, resent[0]));
    let more = sends(&mut scene, &[100, 100, 100, 100]);
    scene.advance(MS);
    scene.ack(&[more[0]..=more[3]], 0);
    assert_eq!(
        scene.server().stream_send_buf(id).unwrap().acked_end(),
        0,
        "nothing delivered 0..100 yet"
    );

    // The retransmission is acknowledged after its loss.
    scene.advance(MS);
    let now = scene.pair.now;
    scene.ack(&[resent[0]..=resent[0]], 0);
    let buf = scene.server().stream_send_buf(id).unwrap();
    assert_eq!((buf.acked_end(), buf.retx_acked()), (900, 0));
    let t_recv = record_time(scene.tap(), now);
    let records = progress_groups(scene.tap());
    assert_eq!(
        records.last().unwrap(),
        &[reported(&scene, id, t_recv, 0)],
        "acknowledged after loss only"
    );

    // A later frame that newly acknowledges a frame of the stream.
    let pns = scene.send(100);
    scene.advance(MS);
    scene.ack(&[pns], 0);
    let records = progress_groups(scene.tap());
    assert_eq!(records.last().unwrap()[0].flags, progress::NEWLY_ACKED);
}

#[test]
fn one_ack_frame_acknowledging_an_original_and_its_retransmission_credits_none() {
    // Bytes 0..100 go in the first packet; an ACK of the next four declares it lost, and they go
    // again with the bit in the sixth. One frame then acknowledges all six, in one range or in two
    // with the sixth's first: the walk reaches the sixth before the first either way.
    for split_ranges in [false, true] {
        let mut scene = Scene::new(VERBOSE);
        let id = scene.stream;
        let sent = sends(&mut scene, &[100, 100, 100, 100, 100]);
        scene.advance(MS);
        scene.ack(&[sent[1]..=sent[4]], 0);
        let resent = scene.flush();
        assert_eq!(resent.len(), 1);
        assert!(carries_retx(&scene, resent[0]));
        scene.advance(MS);
        let ranges = if split_ranges {
            vec![resent[0]..=resent[0], sent[0]..=sent[0]]
        } else {
            vec![sent[0]..=resent[0]]
        };
        let count = of_kind(scene.tap(), kind::ACK_FRAME).len();
        scene.ack(&ranges, 0);
        let at = format!("split {split_ranges}");

        let buf = scene.server().stream_send_buf(id).unwrap();
        assert_eq!((buf.acked_end(), buf.retx_acked()), (500, 0), "{at}");
        let progress = progress_groups(scene.tap());
        assert_eq!(
            progress.last().unwrap()[0].flags & progress::NEWLY_ACKED,
            progress::NEWLY_ACKED,
            "{at}: the sixth packet was newly acknowledged"
        );
        assert_eq!(
            intervals(records_of::<StreamAck>(scene.tap()).last().unwrap()),
            [(0, 100, sent[0], stream::AFTER_LOSS)],
            "{at}: the first packet's run delivers the bytes"
        );
        let frame = &of_kind(scene.tap(), kind::ACK_FRAME)[count];
        let outcomes: Vec<(u64, u8)> = decode_all::<Outcome>(&frame.payload[AckFrame::SIZE..])
            .iter()
            .map(|o| (resent[0] - o.pn_delta as u64, o.kind))
            .collect();
        assert_eq!(
            outcomes,
            [
                (resent[0], outcome::ACKED),
                (sent[0], outcome::ACKED_AFTER_LOSS),
            ],
            "{at}: the walk's order"
        );
    }
}

/// Returns the STREAM frames of the server's 1-RTT packet `pn` as `(offset, len, fin, retx)`.
fn stream_frame_facts(scene: &Scene, pn: u64) -> Vec<(u64, u16, bool, bool)> {
    let sent = scene.server().recovery.space(Space::Data);
    sent.get(pn)
        .expect("a packet in the record")
        .frames()
        .filter_map(|frame| match *frame {
            SentFrame::Stream {
                offset,
                len,
                fin,
                retx,
                ..
            } => Some((offset, len, fin, retx)),
            _ => None,
        })
        .collect()
}

/// Returns the intervals of stream `id`'s StreamAck records in each StreamAck group of `tap` from
/// group `from` on, leaving out the groups with no record of `id`.
fn stream_acks(tap: &TapBuf, id: StreamId, from: usize) -> Vec<Vec<(u64, u16, u64, u8)>> {
    records_of::<StreamAck>(tap)[from..]
        .iter()
        .map(|group| {
            let of: Vec<StreamAck> = group
                .iter()
                .filter(|ack| ack.id == id.into_inner())
                .copied()
                .collect();
            intervals(&of)
        })
        .filter(|of| !of.is_empty())
        .collect()
}

/// Returns stream `id`'s record in the last StreamProgress group of `tap`.
fn last_progress(tap: &TapBuf, id: StreamId) -> StreamProgress {
    *progress_groups(tap)
        .last()
        .expect("a StreamProgress group")
        .iter()
        .find(|record| record.id == id.into_inner())
        .expect("a record of the stream")
}

/// Has `scene`'s server end stream `id`, whose bytes are all sent, and make one attempt at the
/// current time, which sends the FIN alone. Returns its packet number.
fn send_fin(scene: &mut Scene, id: StreamId) -> u64 {
    let server = scene.pair.server.conn_mut();
    server.stream(id).unwrap().finish().unwrap();
    let sent = scene.flush();
    assert_eq!(sent.len(), 1, "one packet");
    let end = scene.server().stream_send_buf(id).unwrap().sent_end();
    assert_eq!(stream_frame_facts(scene, sent[0]), [(end, 0, true, false)]);
    sent[0]
}

/// Has `scene`'s server send four packets of 100 B on a new stream, a millisecond apart, then
/// acknowledges them in one ACK frame, so that the packet threshold declares the packets in flight
/// before them lost.
fn lose_earlier(scene: &mut Scene) {
    let other = scene
        .pair
        .server
        .conn_mut()
        .open_stream(Dir::Uni, ORDER)
        .unwrap();
    let pns: Vec<u64> = (0..4)
        .map(|_| {
            scene.advance(MS);
            let pns = send_on(scene, other, 100, false);
            assert_eq!(pns.start(), pns.end(), "one packet");
            *pns.start()
        })
        .collect();
    scene.advance(MS);
    scene.ack(&[pns[0]..=pns[3]], 0);
}

/// Has `scene`'s server make one attempt at the current time without new data, building datagrams
/// of at most `max_datagram` bytes. Returns the 1-RTT packet numbers it sent.
fn flush_within(scene: &mut Scene, max_datagram: u16) -> Vec<u64> {
    let first = scene.server().recovery.space(Space::Data).next_pn();
    let mut limits = scene.pair.limits();
    limits.max_datagram = max_datagram;
    let (conn, tap) = split(&mut scene.pair.server);
    let mut sink = VecSink::new(1500);
    conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(tap));
    (first..scene.server().recovery.space(Space::Data).next_pn()).collect()
}

#[test]
fn a_late_original_under_a_retransmission_that_delivered_the_fin_carries_no_fin() {
    // The frame 0..150 with the FIN is lost and goes again in two packets, about 0..100 and
    // 100..150 with the FIN. An ACK of the second delivers 100..150 and the FIN; a later ACK of
    // the original newly delivers only 0..100, which ends below the FIN, acknowledged before.
    let mut scene = Scene::new(VERBOSE);
    let id = scene.stream;
    scene.advance(MS);
    let pns = send_on(&mut scene, id, 150, true);
    assert_eq!(pns.start(), pns.end(), "one packet");
    let original = *pns.start();
    assert_eq!(
        stream_frame_facts(&scene, original),
        [(0, 150, true, false)]
    );
    lose_earlier(&mut scene);
    assert!(
        scene.server().stream_send_buf(id).unwrap().has_lost(),
        "the original was declared lost"
    );
    // Datagrams 55 B smaller than the original's leave the first piece about 100 B.
    let size = scene
        .server()
        .recovery
        .space(Space::Data)
        .get(original)
        .unwrap()
        .size;
    let resent = flush_within(&mut scene, size - 55);
    assert_eq!(resent.len(), 2, "the bytes go again in two packets");
    let first = stream_frame_facts(&scene, resent[0]);
    let &[(0, cut, false, true)] = first.as_slice() else {
        panic!("the first piece: {first:?}");
    };
    assert!((90..110).contains(&cut), "{first:?}");
    let rest = 150 - cut;
    assert_eq!(
        stream_frame_facts(&scene, resent[1]),
        [(u64::from(cut), rest, true, true)]
    );

    let from = records_of::<StreamAck>(scene.tap()).len();
    scene.advance(MS);
    scene.ack(&[resent[1]..=resent[1]], 0);
    scene.advance(MS);
    scene.ack(&[original..=original], 0);
    assert_eq!(
        stream_acks(scene.tap(), id, from),
        [
            vec![(u64::from(cut), rest, resent[1], stream::RETX | stream::FIN)],
            vec![(0, cut, original, stream::AFTER_LOSS)],
        ],
        "the FIN once, on the record that ends at it"
    );
}

#[test]
fn a_fin_newly_acknowledged_by_a_run_whose_new_bytes_end_below_it_is_on_no_ack_record() {
    // 0..100 and 100..200 go in two packets and the FIN alone in a third. All three are lost and
    // go again as 0..200 with the FIN. A late ACK of 100..200 comes first; the retransmission's
    // ACK then acknowledges the FIN, but its new bytes, 0..100, end below it.
    let mut scene = Scene::new(VERBOSE);
    let id = scene.stream;
    let sent = sends(&mut scene, &[100, 100]);
    scene.advance(MS);
    send_fin(&mut scene, id);
    lose_earlier(&mut scene);
    let resent = scene.flush();
    assert_eq!(
        resent.len(),
        1,
        "the lost bytes and FIN go again in one packet"
    );
    let frames = stream_frame_facts(&scene, resent[0]);
    assert_eq!(
        frames
            .last()
            .map(|&(offset, len, fin, _)| (offset + u64::from(len), fin)),
        Some((200, true)),
        "{frames:?}"
    );
    assert_eq!(frames[0].0, 0, "{frames:?}");

    let from = records_of::<StreamAck>(scene.tap()).len();
    scene.advance(MS);
    scene.ack(&[sent[1]..=sent[1]], 0);
    assert_eq!(
        last_progress(scene.tap(), id).flags & progress::FIN_ACKED,
        0,
        "the FIN not acknowledged yet"
    );
    scene.advance(MS);
    scene.ack(&[resent[0]..=resent[0]], 0);
    assert_eq!(
        last_progress(scene.tap(), id).flags & progress::FIN_ACKED,
        progress::FIN_ACKED,
        "the retransmission acknowledged the FIN"
    );
    assert_eq!(
        stream_acks(scene.tap(), id, from),
        [
            vec![(100, 100, sent[1], stream::AFTER_LOSS)],
            vec![(0, 100, resent[0], stream::RETX)],
        ],
        "no record ends at the FIN"
    );
}

#[test]
fn a_fin_acknowledged_before_its_bytes_leaves_their_record_without_it() {
    // 0..100 goes, then the FIN alone; both are lost and go again as 0..100 with the FIN. A late
    // ACK of the FIN alone comes first, then the retransmission's ACK, whose run reaches the FIN
    // but acknowledges it a second time.
    let mut scene = Scene::new(VERBOSE);
    let id = scene.stream;
    let data = sends(&mut scene, &[100])[0];
    assert_eq!(stream_frame_facts(&scene, data), [(0, 100, false, false)]);
    scene.advance(MS);
    let fin = send_fin(&mut scene, id);
    lose_earlier(&mut scene);
    let resent = scene.flush();
    assert_eq!(
        resent.len(),
        1,
        "the lost bytes and FIN go again in one packet"
    );
    assert_eq!(
        stream_frame_facts(&scene, resent[0]),
        [(0, 100, true, true)]
    );

    let from = records_of::<StreamAck>(scene.tap()).len();
    scene.advance(MS);
    scene.ack(&[fin..=fin], 0);
    assert_eq!(
        last_progress(scene.tap(), id).flags & progress::FIN_ACKED,
        progress::FIN_ACKED,
        "the FIN acknowledged alone"
    );
    scene.advance(MS);
    scene.ack(&[resent[0]..=resent[0]], 0);
    assert_eq!(
        stream_acks(scene.tap(), id, from),
        [vec![(0, 100, resent[0], stream::RETX)]],
        "the data record has no FIN"
    );
}

#[test]
fn a_fin_acknowledged_alone_gets_no_ack_record_and_shows_in_progress() {
    let mut scene = Scene::new(VERBOSE);
    let id = scene.stream;
    let data = sends(&mut scene, &[100])[0];
    scene.advance(MS);
    scene.ack(&[data..=data], 0);
    scene.advance(MS);
    let fin = send_fin(&mut scene, id);

    let acks = of_kind(scene.tap(), kind::STREAM_ACK).len();
    let progress = progress_groups(scene.tap()).len();
    scene.advance(MS);
    scene.ack(&[fin..=fin], 0);
    assert_eq!(
        of_kind(scene.tap(), kind::STREAM_ACK).len(),
        acks,
        "no StreamAck record, so no group"
    );
    let groups = progress_groups(scene.tap());
    assert_eq!(
        groups.len(),
        progress + 1,
        "the frame's StreamProgress group"
    );
    let record = last_progress(scene.tap(), id);
    assert_eq!(
        (record.acked_end, record.flags & progress::FIN_ACKED),
        (100, progress::FIN_ACKED),
        "{record:?}"
    );
}

#[test]
fn a_fin_acknowledged_with_the_bytes_that_reach_it_is_on_their_last_record() {
    // One frame with the bytes and the FIN.
    let mut scene = Scene::new(VERBOSE);
    let id = scene.stream;
    scene.advance(MS);
    let pn = *send_on(&mut scene, id, 100, true).start();
    scene.advance(MS);
    scene.ack(&[pn..=pn], 0);
    assert_eq!(
        stream_acks(scene.tap(), id, 0),
        [vec![(0, 100, pn, stream::FIN)]],
        "one frame"
    );

    // The bytes, then the FIN alone, in two packets that one ACK frame acknowledges: one run.
    let mut scene = Scene::new(VERBOSE);
    let id = scene.stream;
    let data = sends(&mut scene, &[100])[0];
    scene.advance(MS);
    let fin = send_fin(&mut scene, id);
    scene.advance(MS);
    scene.ack(&[data..=fin], 0);
    assert_eq!(
        stream_acks(scene.tap(), id, 0),
        [vec![(0, 100, data, stream::FIN)]],
        "the FIN alone after its bytes"
    );

    // A frame with the FIN is lost and goes again: the late original's ACK, or the
    // retransmission's, delivers every byte and the FIN.
    for late in [true, false] {
        let mut scene = Scene::new(VERBOSE);
        let id = scene.stream;
        scene.advance(MS);
        let original = *send_on(&mut scene, id, 100, true).start();
        lose_earlier(&mut scene);
        let resent = scene.flush();
        assert_eq!(
            stream_frame_facts(&scene, resent[0]),
            [(0, 100, true, true)]
        );
        let from = records_of::<StreamAck>(scene.tap()).len();
        scene.advance(MS);
        let (pn, flags) = if late {
            (original, stream::AFTER_LOSS)
        } else {
            (resent[0], stream::RETX)
        };
        scene.ack(&[pn..=pn], 0);
        assert_eq!(
            stream_acks(scene.tap(), id, from),
            [vec![(0, 100, pn, flags | stream::FIN)]],
            "the late original {late}"
        );
    }
}

/// The recovery, send, VERBOSE and TxSummary bits.
const SUMMARY: u16 = mask::RECOVERY | mask::SENT | mask::VERBOSE | mask::TX_SUMMARY;

/// The recovery, send and DETAIL bits.
const DETAIL: u16 = mask::RECOVERY | mask::SENT | mask::DETAIL;

/// A setup whose server acknowledges every other ack-eliciting packet, as [`send_ack_only`]
/// needs.
fn ack_only_setup() -> Setup {
    Setup {
        server_transport: TransportConfig::builder()
            .ack_policy(every_other_packet())
            .build()
            .unwrap(),
        ..Setup::default()
    }
}

/// Has `scene`'s server make one attempt at the current time, after writing `len` bytes on its
/// stream if `len` is not 0, and returns the attempt's outcome.
fn attempt_out(scene: &mut Scene, len: usize) -> TxOutcome {
    let id = scene.stream;
    let limits = scene.pair.limits();
    let (conn, tap) = split(&mut scene.pair.server);
    if len > 0 {
        let mut data = Bytes::from(vec![7; len]);
        conn.stream(id).unwrap().send(&mut data).unwrap();
    }
    let mut sink = VecSink::new(1500);
    conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(tap))
}

/// Has `scene`'s server write `len` bytes on its stream and make one attempt at the current time;
/// returns its datagrams.
fn write_attempt(scene: &mut Scene, len: usize) -> Vec<SentDatagram> {
    let id = scene.stream;
    let mut data = Bytes::from(vec![7; len]);
    let server = scene.pair.server.conn_mut();
    server.stream(id).unwrap().send(&mut data).unwrap();
    scene.attempt()
}

/// Returns how many of the attempts the pair made for `scene`'s server sent a datagram.
fn pair_writes(scene: &Scene) -> u64 {
    let outcomes = &scene.pair.server.outcomes;
    outcomes.iter().filter(|out| out.datagrams > 0).count() as u64
}

/// Returns the congestion window of `scene`'s server and the bytes it leaves now.
fn window(scene: &Scene) -> (u64, u64) {
    let server = scene.server();
    let cwnd = server.cc.cwnd();
    (cwnd, cwnd.saturating_sub(server.recovery.bytes_in_flight()))
}

/// Returns the send time of the last 1-RTT packet of `scene`'s server.
fn last_send(scene: &Scene) -> Instant {
    let ring = scene.server().recovery.space(Space::Data);
    ring.get(ring.next_pn() - 1).unwrap().time_sent()
}

/// Returns the TxSummary that `scene`'s server owes for its attempt at `now`, which sent the
/// 1-RTT packets from `first` on and `bytes` bytes, when the server had sent `packets` packets
/// before it: mvfst's counts, ACK-only packets included.
fn summary_of(
    scene: &Scene,
    now: Instant,
    first: u64,
    packets: u64,
    bytes: u32,
    write_count: u64,
) -> TxSummary {
    let server = scene.server();
    let ring = server.recovery.space(Space::Data);
    let ack_eliciting = (first..ring.next_pn())
        .filter(|&pn| {
            let packet = ring.get(pn).unwrap();
            packet.flags.contains(SentFlags::ACK_ELICITING)
        })
        .count();
    let (cwnd, writable) = window(scene);
    TxSummary {
        write_count,
        cwnd,
        writable,
        bytes,
        time: record_time(scene.tap(), now),
        last_sent: record_time(scene.tap(), last_send(scene)),
        packets: u16::try_from(server.stats().sent_packets - packets).unwrap(),
        ack_eliciting: u16::try_from(ack_eliciting).unwrap(),
    }
}

#[test]
fn each_attempt_that_sends_a_datagram_gives_one_tx_summary() {
    let mut scene = Scene::with(&ack_only_setup(), SUMMARY);
    let summaries = |scene: &Scene| records_of::<TxSummary>(scene.tap()).concat();
    // The count starts when the bit is set: the handshake's writes do not count.
    assert!(pair_writes(&scene) > 0);
    let mut writes = 0;

    // A write of stream data: its summary comes after its Sent and StreamTx groups and before
    // the AppLimited record of its end.
    let now = scene.pair.now;
    let first = scene.server().recovery.space(Space::Data).next_pn();
    let packets = scene.server().stats().sent_packets;
    let out = attempt_out(&mut scene, 3_000);
    assert!(out.datagrams > 1);
    writes += 1;
    assert_eq!(
        summaries(&scene),
        [summary_of(&scene, now, first, packets, out.bytes, writes)]
    );
    let kinds: Vec<u8> = groups(scene.tap()).iter().map(|g| g.header.kind).collect();
    let at = kinds.iter().position(|&k| k == kind::TX_SUMMARY).unwrap();
    assert_eq!(
        kinds[at - 2..at],
        [kind::SENT, kind::STREAM_TX],
        "{kinds:?}"
    );
    assert_eq!(kinds[at + 1..], [kind::APP_LIMITED], "{kinds:?}");

    // An ACK frame that leaves nothing to send, and the attempt it is followed by: no summary,
    // and the count does not move.
    scene.advance(10 * MS);
    let last = scene.server().recovery.space(Space::Data).next_pn() - 1;
    scene.ack(&[first..=last], 0);
    scene.pair.server.tap.clear();
    let out = attempt_out(&mut scene, 0);
    assert_eq!(out.datagrams, 0, "nothing to send");
    assert!(summaries(&scene).is_empty());

    // The next write counts one more.
    scene.advance(MS);
    let now = scene.pair.now;
    let first = last + 1;
    let packets = scene.server().stats().sent_packets;
    let out = attempt_out(&mut scene, 100);
    writes += 1;
    assert_eq!(
        summaries(&scene),
        [summary_of(&scene, now, first, packets, out.bytes, writes)]
    );

    // An attempt that sends only an ACK-only packet: a summary without an ack-eliciting packet,
    // and no Sent record.
    scene.advance(MS);
    scene.pair.server.tap.clear();
    let now = scene.pair.now;
    let packets = scene.server().stats().sent_packets;
    let pn = send_ack_only(&mut scene);
    writes += 1;
    let size = scene
        .server()
        .recovery
        .space(Space::Data)
        .get(pn)
        .unwrap()
        .size;
    let summary = summary_of(&scene, now, pn, packets, u32::from(size), writes);
    assert_eq!((summary.packets, summary.ack_eliciting), (1, 0));
    assert_eq!(summaries(&scene), [summary]);
    assert!(of_kind(scene.tap(), kind::SENT).is_empty());

    // Without the bit, none.
    let mut scene = Scene::with(&ack_only_setup(), SUMMARY & !mask::TX_SUMMARY);
    attempt_out(&mut scene, 3_000);
    scene.advance(MS);
    send_ack_only(&mut scene);
    assert!(summaries(&scene).is_empty());
}

/// Returns the Sent records of `tap` with their DETAIL extensions, checking that each Sent group
/// carries the DETAIL flag.
pub(super) fn sent_details(tap: &TapBuf) -> Vec<(Sent, SentDetail)> {
    let mut details = Vec::new();
    for group in of_kind(tap, kind::SENT) {
        assert_ne!(group.header.flags & flags::DETAIL, 0, "{:?}", group.header);
        for chunk in group
            .payload
            .as_chunks::<{ Sent::SIZE + SentDetail::SIZE }>()
            .0
        {
            details.push((
                Sent::decode(chunk),
                SentDetail::decode(&chunk[Sent::SIZE..]),
            ));
        }
    }
    details
}

/// Returns the application-limited time, in µs, that the AppLimited records of `groups` give at
/// record time `t`, as the reconciliation suite's ledger counts it: the time after each record
/// with the idle bit until the next record, or until `t` after the last.
fn idle_by_records(groups: &[Group], t: i32) -> u64 {
    let mut idle = 0;
    let mut last: Option<(i32, u8)> = None;
    for group in groups.iter().filter(|g| g.header.kind == kind::APP_LIMITED) {
        let record: AppLimited = group.lead();
        if let Some((at, bits)) = last
            && bits & reason::IDLE != 0
        {
            idle += u64::try_from(record.time - at).unwrap();
        }
        last = Some((record.time, record.reason));
    }
    if let Some((at, bits)) = last
        && bits & reason::IDLE != 0
    {
        idle += u64::try_from(t - at).unwrap();
    }
    idle
}

/// Returns the bytes in flight of `conn` over its spaces: those of its ack-eliciting packets, and
/// those of all its packets in flight.
fn flights(conn: &Connection) -> (u64, u64) {
    let rings = Space::ALL.map(|space| conn.recovery.space(space));
    (
        rings
            .iter()
            .map(|r| r.ack_eliciting_bytes_in_flight())
            .sum(),
        rings.iter().map(|r| r.bytes_in_flight()).sum(),
    )
}

/// Returns the ack-eliciting packets the server of a pair of `setup` has sent when a [`Scene`] of
/// that setup starts: the Sent records of a twin pair whose server writes them from its first
/// packet.
fn ack_eliciting_before_scene(setup: &Setup) -> u32 {
    let (epoch, mut pair) = start(setup.pair());
    pair.server.tap_mask = mask::SENT;
    assert!(pair.handshake(epoch + LIMIT));
    pair.run(pair.now + Duration::from_secs(1));
    let records = records_of::<Sent>(&pair.server.tap).concat();
    u32::try_from(records.len()).unwrap()
}

#[test]
fn a_sent_record_carries_the_totals_after_its_packet() {
    let setup = ack_only_setup();
    // The count starts when the bit is set: the packets sent before do not count.
    assert!(ack_eliciting_before_scene(&setup) > 0);
    let mut scene = Scene::with(&setup, DETAIL);
    // An ACK-only packet counts in the bytes sent, though it has no Sent record.
    send_ack_only(&mut scene);
    assert!(sent_details(scene.tap()).is_empty());

    // An idle time, then a write of several packets.
    scene.advance(5 * MS);
    let now = scene.pair.now;
    let (mut inflight, _) = flights(scene.server());
    let mut total = scene.server().stats().sent_bytes;
    let datagrams = write_attempt(&mut scene, 3_000);
    assert!(datagrams.len() > 1);
    let read = groups(scene.tap());
    let at = read
        .iter()
        .position(|g| g.header.kind == kind::SENT)
        .unwrap();
    let idle = idle_by_records(&read[..at], record_time(scene.tap(), now));
    assert_eq!(idle, 5_000, "the idle time before the write");
    let details = sent_details(scene.tap());
    assert_eq!(details.len(), datagrams.len());
    let counts = 1..;
    for (count, ((sent, detail), datagram)) in counts.zip(details.iter().zip(&datagrams)) {
        let packets = open_own(scene.server(), &datagram.data);
        assert_eq!(packets.len(), 1, "one packet per datagram");
        inflight += u64::from(sent.size);
        total += datagram.data.len() as u64;
        let expected = SentDetail {
            inflight,
            total_bytes_sent: total,
            total_ack_eliciting: count,
            body_size: u16::try_from(packets[0].1.len()).unwrap(),
            reserved: 0,
            total_app_limited_us: idle,
        };
        assert_eq!(*detail, expected, "packet {}", sent.pn);
    }
    assert_eq!(inflight, flights(scene.server()).0);
    assert_eq!(total, scene.server().stats().sent_bytes);
}

/// Runs, on a scene of `setup` under `mask`, an ACK-only packet, an idle time, a write that ends
/// idle, another idle time and another write. Returns the scene and each Sent record's
/// application-limited time.
fn app_limited_times(setup: &Setup, mask: u16) -> (Scene, Vec<u64>) {
    let mut scene = Scene::with(setup, mask);
    send_ack_only(&mut scene);
    scene.advance(5 * MS);
    write_attempt(&mut scene, 3_000);
    scene.advance(7 * MS);
    write_attempt(&mut scene, 3_000);
    let times = sent_details(scene.tap())
        .iter()
        .map(|(_, detail)| detail.total_app_limited_us)
        .collect();
    (scene, times)
}

#[test]
fn each_closed_app_limited_period_counts_in_whole_microseconds() {
    let mut scene = Scene::with(&ack_only_setup(), DETAIL);
    send_ack_only(&mut scene);
    // Each idle time ends 600 ns past a whole microsecond.
    let part = Duration::from_nanos(600);
    scene.advance(5 * MS + part);
    write_attempt(&mut scene, 3_000);
    scene.advance(7 * MS + part);
    write_attempt(&mut scene, 3_000);
    let times: Vec<u64> = sent_details(scene.tap())
        .iter()
        .map(|(_, detail)| detail.total_app_limited_us)
        .collect();
    assert_eq!(
        (times.first(), times.last()),
        (Some(&5_000), Some(&12_000)),
        "mvfst truncates each period to whole microseconds before adding it"
    );
}

#[test]
fn the_app_limited_time_counts_from_the_first_bit_set_whatever_the_bit() {
    let setup = ack_only_setup();
    let (_, from_the_start) = app_limited_times(&setup, DETAIL);
    // The tracker runs under bit 4 alone, so the idle time before bit 9 is set counts.
    let mut scene = Scene::with(&setup, mask::SENT);
    send_ack_only(&mut scene);
    scene.advance(5 * MS);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::SENT | mask::DETAIL, scene.pair.now);
    write_attempt(&mut scene, 3_000);
    scene.advance(7 * MS);
    write_attempt(&mut scene, 3_000);
    let times: Vec<u64> = sent_details(scene.tap())
        .iter()
        .map(|(_, detail)| detail.total_app_limited_us)
        .collect();
    assert_eq!(times, from_the_start);
}

#[test]
fn a_sent_records_app_limited_time_does_not_need_the_app_limited_bit() {
    let setup = ack_only_setup();
    let (_, with_records) = app_limited_times(&setup, DETAIL);
    assert_eq!(
        (with_records.first(), with_records.last()),
        (Some(&5_000), Some(&12_000)),
        "the idle time before each write"
    );
    let (scene, without) = app_limited_times(&setup, mask::SENT | mask::DETAIL);
    assert!(of_kind(scene.tap(), kind::APP_LIMITED).is_empty());
    assert_eq!(without, with_records);
}

/// Puts `small` in place of `scene`'s server buffer if `cut`; returns the buffer it replaced.
fn cut_buffer(scene: &mut Scene, cut: bool, small: usize) -> Option<TapBuf> {
    cut.then(|| std::mem::replace(&mut scene.pair.server.tap, TapBuf::new(small)))
}

/// Puts back `normal`, the buffer [`cut_buffer`] replaced if it did, and returns the groups the
/// smaller one kept, checking that it skipped some.
fn restore_buffer(scene: &mut Scene, normal: Option<TapBuf>) -> Vec<Group> {
    let Some(normal) = normal else {
        return Vec::new();
    };
    let small = std::mem::replace(&mut scene.pair.server.tap, normal);
    let counters = scene.pair.server.conn_mut().take_counters();
    assert!(counters.tap_overflows > 0, "no group skipped");
    groups(&small)
}

/// Runs, on a scene under [`DETAIL`], a write that ends idle; 5 ms later a write larger than the
/// congestion window, which ends blocked by it, into a buffer too small for any group if `cut`;
/// and 7 ms later an ACK frame of every packet and the write it lets out. Returns the
/// application-limited time of that write's Sent records.
fn times_after_a_blocked_write(cut: bool) -> Vec<u64> {
    let mut scene = Scene::new(DETAIL);
    let first = *scene.send(100).start();
    scene.advance(5 * MS);
    let normal = cut_buffer(&mut scene, cut, 16);
    let last = *scene.send(30_000).end();
    assert_eq!(scene.server().app_limited, 0, "blocked by the window");
    assert!(restore_buffer(&mut scene, normal).is_empty());
    scene.advance(7 * MS);
    scene.ack(&[first..=last], 0);
    scene.pair.server.tap.clear();
    assert!(!scene.flush().is_empty(), "the rest of the write");
    let details = sent_details(scene.tap());
    details
        .iter()
        .map(|(_, d)| d.total_app_limited_us)
        .collect()
}

#[test]
fn an_overflow_leaves_the_app_limited_time_of_a_write_that_ends_blocked() {
    // mvfst's tracker stops at the write from idle and stays stopped while the window blocks the
    // connection, whatever the records skipped.
    for cut in [false, true] {
        let times = times_after_a_blocked_write(cut);
        assert!(!times.is_empty());
        assert!(times.iter().all(|&t| t == 5_000), "cut {cut}: {times:?}");
    }
}

/// Runs, on a scene under [`DETAIL`], a write that ends idle; 5 ms later another of one packet,
/// whose last group, the AppLimited record of its end, does not fit its buffer if `cut`; and 7 ms
/// later a third. Returns the application-limited time of the third write's Sent records.
fn times_after_an_idle_end(cut: bool) -> Vec<u64> {
    let mut scene = Scene::new(DETAIL);
    scene.send(100);
    scene.advance(5 * MS);
    // Room for the write-start record's group and a Sent group of one packet.
    let room = 2 * GroupHeader::SIZE
        + AppLimited::SIZE
        + AppLimitedDetail::SIZE
        + Sent::SIZE
        + SentDetail::SIZE;
    let normal = cut_buffer(&mut scene, cut, room);
    assert_eq!(scene.send(100).count(), 1);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    let kept = restore_buffer(&mut scene, normal);
    if cut {
        let kinds: Vec<u8> = kept.iter().map(|g| g.header.kind).collect();
        assert_eq!(
            kinds,
            [kind::APP_LIMITED, kind::SENT],
            "only the end skipped"
        );
    }
    scene.advance(7 * MS);
    scene.pair.server.tap.clear();
    scene.send(100);
    let details = sent_details(scene.tap());
    details
        .iter()
        .map(|(_, d)| d.total_app_limited_us)
        .collect()
}

#[test]
fn an_overflow_leaves_the_app_limited_time_of_a_write_that_ends_idle() {
    // mvfst's tracker runs from the end of the second write to the start of the third, whatever
    // the records skipped.
    for cut in [false, true] {
        assert_eq!(times_after_an_idle_end(cut), [12_000], "cut {cut}");
    }
}

/// Returns the application-limited time of the Sent records in `scene`'s server buffer.
pub(super) fn app_limited_of_sent(scene: &Scene) -> Vec<u64> {
    sent_details(scene.tap())
        .iter()
        .map(|(_, d)| d.total_app_limited_us)
        .collect()
}

/// Sets the server's mask at the current time, after an attempt that finds nothing to send.
fn set_mask_now(scene: &mut Scene, mask: u16) {
    assert!(scene.flush().is_empty(), "nothing to send");
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask, scene.pair.now);
}

#[test]
fn a_write_at_mask_0_does_not_count_as_app_limited_time() {
    // Idle when the mask goes to 0, a write while it is 0 that ends blocked by the window, and the
    // mask set again while the window still blocks the connection: only the idle time before the
    // mask went to 0 counts.
    let mut scene = Scene::new(DETAIL);
    let first = *scene.send(100).start();
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene.advance(MS);
    set_mask_now(&mut scene, 0);
    scene.advance(4 * MS);
    let last = *scene.send(30_000).end();
    assert_eq!(scene.server().app_limited, 0, "blocked by the window");
    scene.advance(15 * MS);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(DETAIL, scene.pair.now);
    scene.advance(7 * MS);
    scene.ack(&[first..=last], 0);
    scene.pair.server.tap.clear();
    assert!(!scene.flush().is_empty(), "the rest of the write");
    let times = app_limited_of_sent(&scene);
    assert!(!times.is_empty());
    assert!(times.iter().all(|&t| t == 1_000), "{times:?}");
}

#[test]
fn an_idle_time_at_mask_0_does_not_count() {
    // Idle when the mask goes to 0 and still idle when it is set again: the time while it was 0
    // does not count, and the interval opens again at the set.
    let mut scene = Scene::new(DETAIL);
    scene.send(100);
    scene.advance(MS);
    set_mask_now(&mut scene, 0);
    scene.advance(9 * MS);
    set_mask_now(&mut scene, DETAIL);
    scene.advance(5 * MS);
    scene.pair.server.tap.clear();
    scene.send(100);
    assert_eq!(app_limited_of_sent(&scene), [6_000]);
}

#[test]
fn an_idle_time_that_starts_at_mask_0_does_not_count() {
    // Blocked by the window when the mask goes to 0, idle from a write while it is 0, and still
    // idle when it is set again.
    let mut scene = Scene::new(DETAIL);
    let first = *scene.send(100).start();
    scene.advance(5 * MS);
    let last = *scene.send(30_000).end();
    assert_eq!(scene.server().app_limited, 0, "blocked by the window");
    scene.advance(MS);
    set_mask_now(&mut scene, 0);
    scene.advance(4 * MS);
    scene.ack(&[first..=last], 0);
    assert!(!scene.flush().is_empty(), "the rest of the write");
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene.advance(10 * MS);
    set_mask_now(&mut scene, DETAIL);
    scene.advance(5 * MS);
    scene.pair.server.tap.clear();
    scene.send(100);
    assert_eq!(
        app_limited_of_sent(&scene),
        [10_000],
        "the idle time before the blocked write, and from the set to the write"
    );
}

/// Runs, on a scene under `mask`, an ACK frame 2 ms after the mask is set, whose AckFrame group,
/// the first group after the set, does not fit its buffer, and 3 ms later a write. Returns the
/// application-limited time of the write's Sent records.
fn times_after_a_skipped_first_group(mask: u16) -> Vec<u64> {
    let mut scene = Scene::new(mask);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    let last = scene.server().recovery.space(Space::Data).next_pn() - 1;
    scene.advance(2 * MS);
    let normal = cut_buffer(&mut scene, true, GroupHeader::SIZE);
    scene.ack(&[last..=last], 0);
    assert!(restore_buffer(&mut scene, normal).is_empty());
    scene.advance(3 * MS);
    scene.send(100);
    app_limited_of_sent(&scene)
}

#[test]
fn an_overflow_keeps_the_app_limited_time_whatever_the_app_limited_bit() {
    // The time runs from the set, with bit 3 or without, and the skipped group does not move it.
    let bits = mask::ACK_FRAME | mask::SENT | mask::DETAIL;
    for mask in [bits | mask::APP_LIMITED, bits] {
        assert_eq!(
            times_after_a_skipped_first_group(mask),
            [5_000],
            "mask {mask:#06x}"
        );
    }
}

/// [`DETAIL`] without bit 3: a mask that is not 0 and writes no AppLimited record.
const NO_APP_LIMITED: u16 = DETAIL & !mask::APP_LIMITED;

/// What a test does to the server's mask between an attempt that sends nothing and the next ACK
/// frame.
type Toggle = fn(&mut Connection, Instant);

/// Leaves the mask as it is: the oracle's run.
fn untoggled(_: &mut Connection, _: Instant) {}

/// Turns bit 3 on.
fn bit_3_on(conn: &mut Connection, now: Instant) {
    conn.set_tap_mask(conn.tap_mask() | mask::APP_LIMITED, now);
}

/// Turns bit 3 off, then on again.
fn bit_3_off_and_on(conn: &mut Connection, now: Instant) {
    let bits = conn.tap_mask();
    conn.set_tap_mask(bits & !mask::APP_LIMITED, now);
    conn.set_tap_mask(bits | mask::APP_LIMITED, now);
}

/// Has `scene`'s server write `len` bytes on its stream and make one attempt at the current time
/// into a sink that refuses every slot, as a backend with an EAGAIN backlog does, so that it
/// sends nothing.
fn refused_write(scene: &mut Scene, len: usize) {
    let id = scene.stream;
    let limits = scene.pair.limits();
    let (conn, tap) = split(&mut scene.pair.server);
    let mut data = Bytes::from(vec![7; len]);
    conn.stream(id).unwrap().send(&mut data).unwrap();
    let mut sink = VecSink::new(1500);
    sink.set_refuse(true);
    let out = conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(tap));
    assert_eq!(out.datagrams, 0);
}

/// Runs, on a scene under `mask`, a write that ends idle; 1 ms later a write the socket refuses,
/// an attempt that sends nothing and leaves the connection not application-limited; `toggle`;
/// 2 ms later an ACK frame of the first write, whose groups do not fit the buffer if `cut`; and
/// 4 ms later the attempt that sends the refused bytes. Returns the application-limited time of
/// that attempt's Sent records.
fn times_after_a_refused_write(mask: u16, toggle: Toggle, cut: bool) -> Vec<u64> {
    let mut scene = Scene::new(mask);
    let first = scene.send(100);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene.advance(MS);
    refused_write(&mut scene, 100);
    assert_eq!(
        scene.server().app_limited,
        0,
        "the socket refused the write"
    );
    toggle(scene.pair.server.conn_mut(), scene.pair.now);
    scene.advance(2 * MS);
    scene.pair.server.tap.clear();
    let normal = cut_buffer(&mut scene, cut, GroupHeader::SIZE);
    scene.ack(&[first], 0);
    restore_buffer(&mut scene, normal);
    scene.advance(4 * MS);
    assert!(!scene.flush().is_empty(), "the refused bytes");
    app_limited_of_sent(&scene)
}

/// Runs, on a scene under `mask`, a write that fills the congestion window, leaving the
/// connection not application-limited; 1 ms later an ACK frame that frees the window and an
/// attempt with nothing to send, which sends nothing and leaves the connection idle; `toggle`;
/// 2 ms later another ACK frame, whose groups do not fit the buffer if `cut`; and 3 ms later a
/// write. Returns the application-limited time of that write's Sent records.
fn times_after_an_empty_attempt_that_ends_idle(mask: u16, toggle: Toggle, cut: bool) -> Vec<u64> {
    let mut scene = Scene::new(mask);
    let p: Vec<u64> = fill_window(&mut scene).collect();
    assert!(p.len() >= 3, "{p:?}");
    scene.advance(MS);
    scene.ack(&[p[0]..=p[1]], 0);
    assert!(scene.flush().is_empty());
    assert_eq!(scene.server().app_limited, reason::IDLE);
    toggle(scene.pair.server.conn_mut(), scene.pair.now);
    scene.advance(2 * MS);
    let normal = cut_buffer(&mut scene, cut, GroupHeader::SIZE);
    scene.ack(&[p[2]..=p[2]], 0);
    restore_buffer(&mut scene, normal);
    scene.advance(3 * MS);
    scene.pair.server.tap.clear();
    scene.send(100);
    app_limited_of_sent(&scene)
}

#[test]
fn turning_the_app_limited_bit_on_keeps_the_time_of_an_empty_attempt_that_ends_busy() {
    // mvfst's tracker, idle since the first write, moves only at the next write: the ACK frame
    // between, whose group the bit makes follow a start record with the connection's reason,
    // does not end the time.
    let oracle = times_after_a_refused_write(NO_APP_LIMITED, untoggled, false);
    assert_eq!(oracle, [7_000]);
    let toggled = times_after_a_refused_write(NO_APP_LIMITED, bit_3_on, false);
    assert_eq!(toggled, oracle);
}

#[test]
fn turning_the_app_limited_bit_on_adds_no_time_after_an_empty_attempt_that_ends_idle() {
    // mvfst's tracker, not limited since the write that filled the window, stays so until the
    // next write: the ACK frame between does not start a time.
    let oracle = times_after_an_empty_attempt_that_ends_idle(NO_APP_LIMITED, untoggled, false);
    assert_eq!(oracle, [0]);
    let toggled = times_after_an_empty_attempt_that_ends_idle(NO_APP_LIMITED, bit_3_on, false);
    assert_eq!(toggled, oracle);
}

#[test]
fn turning_the_app_limited_bit_off_and_on_again_keeps_the_app_limited_time() {
    let oracle = times_after_a_refused_write(DETAIL, untoggled, false);
    assert_eq!(oracle, [7_000]);
    let toggled = times_after_a_refused_write(DETAIL, bit_3_off_and_on, false);
    assert_eq!(toggled, oracle, "an empty attempt that ends busy");
    let oracle = times_after_an_empty_attempt_that_ends_idle(DETAIL, untoggled, false);
    assert_eq!(oracle, [0]);
    let toggled = times_after_an_empty_attempt_that_ends_idle(DETAIL, bit_3_off_and_on, false);
    assert_eq!(toggled, oracle, "an empty attempt that ends idle");
}

#[test]
fn an_overflow_while_tracking_keeps_the_app_limited_time() {
    // The ACK frame's groups, with the start record bit 3 owes, are skipped: the tracker moves
    // neither with them nor with the start record the next group follows.
    let cases: [(&str, u16, Toggle); 3] = [
        ("without bit 3", NO_APP_LIMITED, untoggled),
        ("with bit 3", DETAIL, untoggled),
        ("bit 3 turned on", NO_APP_LIMITED, bit_3_on),
    ];
    let oracle = times_after_a_refused_write(NO_APP_LIMITED, untoggled, false);
    for (name, bits, toggle) in cases {
        let times = times_after_a_refused_write(bits, toggle, true);
        assert_eq!(times, oracle, "an empty attempt that ends busy, {name}");
    }
    let oracle = times_after_an_empty_attempt_that_ends_idle(NO_APP_LIMITED, untoggled, false);
    for (name, bits, toggle) in cases {
        let times = times_after_an_empty_attempt_that_ends_idle(bits, toggle, true);
        assert_eq!(times, oracle, "an empty attempt that ends idle, {name}");
    }
}

#[test]
fn turning_the_app_limited_bit_on_starts_the_records_from_the_connections_reason() {
    // GPT1's start record resyncs to the connection's reason, here the refused write's, whatever
    // the tracker follows; bits 8 and 9 are clear.
    let bits = mask::ACK_FRAME | mask::SENT;
    let mut scene = Scene::new(bits);
    let first = scene.send(100);
    scene.advance(MS);
    refused_write(&mut scene, 100);
    assert_eq!(scene.server().app_limited, 0);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(bits | mask::APP_LIMITED, scene.pair.now);
    scene.advance(2 * MS);
    scene.pair.server.tap.clear();
    let tx_seq = scene.server().tx_seq;
    scene.ack(&[first], 0);
    let read = groups(scene.tap());
    let kinds: Vec<(u8, u8)> = read
        .iter()
        .map(|g| (g.header.kind, g.header.flags))
        .collect();
    assert_eq!(kinds, [(kind::APP_LIMITED, 0), (kind::ACK_FRAME, 0)]);
    let start: AppLimited = read[0].lead();
    assert_eq!(
        (start.reason, start.tx_seq, start.time),
        (0, tx_seq, record_time(scene.tap(), scene.pair.now))
    );
}

#[test]
fn the_app_limited_time_counts_from_a_set_from_0() {
    // Idle when the mask is set from 0: the time runs from the set, though the first group comes
    // later.
    for bits in [DETAIL, NO_APP_LIMITED] {
        let mut scene = Scene::new(0);
        let first = scene.send(100);
        assert_eq!(scene.server().app_limited, reason::IDLE);
        scene.advance(MS);
        set_mask_now(&mut scene, bits);
        scene.advance(2 * MS);
        scene.ack(&[first], 0);
        scene.advance(3 * MS);
        scene.pair.server.tap.clear();
        scene.send(100);
        assert_eq!(app_limited_of_sent(&scene), [5_000], "mask {bits:#06x}");
    }
}

#[test]
fn a_set_from_0_starts_the_time_at_the_callers_time() {
    // The connection's latest time is that of the last write, 10 ms before the set; a set mid
    // connection, between entry points, starts the time at the time it is given.
    let mut scene = Scene::new(0);
    scene.send(100);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene.advance(10 * MS);
    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(DETAIL, scene.pair.now);
    scene.advance(5 * MS);
    scene.pair.server.tap.clear();
    scene.send(100);
    assert_eq!(app_limited_of_sent(&scene), [5_000]);
}

#[test]
fn a_set_from_0_at_a_time_before_the_latest_starts_the_time_at_the_latest() {
    // The set is given the time of a write 10 ms before the connection's latest time, that of
    // another write under mask 0: the time starts at the latest time.
    let mut scene = Scene::new(0);
    scene.send(100);
    let stale = scene.pair.now;
    scene.advance(10 * MS);
    scene.send(100);
    assert_eq!(scene.server().app_limited, reason::IDLE);
    scene.pair.server.conn_mut().set_tap_mask(DETAIL, stale);
    scene.advance(5 * MS);
    scene.pair.server.tap.clear();
    scene.send(100);
    assert_eq!(app_limited_of_sent(&scene), [5_000]);
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn a_sent_records_bytes_in_flight_leave_out_packets_that_are_not_ack_eliciting() {
    // A ServerHello that takes two Initial packets, the second lost with the Handshake flight:
    // the client acknowledges the first in a padded ACK-only Initial packet, which stays in
    // flight while its probe timer sends an ack-eliciting packet.
    let setup = Setup {
        pq: true,
        ..Setup::default()
    };
    let mut config = setup.pair();
    config.to_client.loss = Loss::Drop((1..20).collect());
    let (epoch, mut pair) = start(config);
    pair.client
        .conn_mut()
        .set_tap_mask(mask::SENT | mask::DETAIL, pair.now);
    assert!(pair.run_until(epoch + Duration::from_secs(1), |pair| {
        padded_initial_in_flight(pair.client.conn())
    }));
    let at = pair.client.conn().loss_deadline().unwrap();
    pair.now = pair.now.max(at);
    let now = pair.now;
    let limits = pair.limits();
    let (client, tap) = split(&mut pair.client);
    client.on_loss_deadline(now, Some(&mut *tap));
    tap.clear();
    let (mut inflight, _) = flights(client);
    let mut sink = VecSink::new(1500);
    client.poll_transmit(&limits, &mut sink, &mut InlineSealer, Some(&mut *tap));
    let details = sent_details(tap);
    assert!(!details.is_empty(), "a probe");
    for (sent, detail) in &details {
        inflight += u64::from(sent.size);
        assert_eq!(detail.inflight, inflight, "{sent:?}");
    }
    assert!(padded_initial_in_flight(client));
    let (tracked, all) = flights(client);
    assert_eq!(inflight, tracked);
    assert!(all > tracked, "the padded packet is in flight");
}

/// Returns the DETAIL extension of AckFrame group `group`, checking its DETAIL flag.
fn ack_detail(group: &Group) -> AckFrameDetail {
    assert_ne!(group.header.flags & flags::DETAIL, 0, "{:?}", group.header);
    AckFrameDetail::decode(&group.payload[AckFrame::SIZE..])
}

#[test]
fn an_ack_frame_carries_the_controllers_state_after_it_and_its_ecn_counts() {
    let bbr3 = Setup {
        server_transport: TransportConfig::builder()
            .congestion_control(CongestionControl::Bbr3)
            .pacing(true)
            .build()
            .unwrap(),
        ..Setup::default()
    };
    for setup in [Setup::default(), bbr3] {
        let mut scene = Scene::with(&setup, mask::RECOVERY | mask::DETAIL);
        let expected = |scene: &Scene, ecn: [u32; 3]| {
            let (cwnd, writable) = window(scene);
            let bandwidth = scene.server().cc.bandwidth();
            AckFrameDetail {
                cwnd,
                writable,
                bandwidth_bps: bandwidth.map_or(0, |bw| bw * 8),
                ecn_ect0: ecn[0],
                ecn_ect1: ecn[1],
                ecn_ce: ecn[2],
                reserved: 0,
            }
        };
        let has_bandwidth = scene.server().cc.bandwidth().is_some();

        // A plain ACK frame: no ECN counts, and the flag that says so.
        let sent = scene.send(3_000);
        scene.advance(10 * MS);
        scene.ack(std::slice::from_ref(&sent), 0);
        let group = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
        assert_eq!(ack_detail(&group), expected(&scene, [0; 3]));
        assert_ne!(group.header.flags & flags::NO_ECN, 0);
        assert_eq!(group.header.flags & flags::NO_BANDWIDTH == 0, has_bandwidth);
        // The Outcomes follow the extension, and the reader finds them.
        let read = scene.tap().groups().last().unwrap();
        let kinds: Vec<u8> = read.outcomes().map(|o| o.kind).collect();
        assert_eq!(kinds, vec![outcome::ACKED; sent.count()]);

        // An ACK_ECN frame: its counts.
        let sent = scene.send(1_000);
        scene.advance(10 * MS);
        let ecn = EcnCounts {
            ect0: VarInt::from_u32(1),
            ect1: VarInt::from_u32(2),
            ce: VarInt::from_u32(3),
        };
        scene.ack_ecn(&[sent], 0, Some(ecn));
        let group = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
        assert_eq!(ack_detail(&group), expected(&scene, [1, 2, 3]));
        assert_eq!(group.header.flags & flags::NO_ECN, 0);
    }
}

/// Returns each Outcome of `group` with its DETAIL extension, checking the group's DETAIL flag.
fn outcome_details(group: &Group) -> Vec<(Outcome, OutcomeDetail)> {
    assert_ne!(group.header.flags & flags::DETAIL, 0, "{:?}", group.header);
    let lead = match group.header.kind {
        kind::ACK_FRAME => AckFrame::SIZE + AckFrameDetail::SIZE,
        kind::LOSS_EVENT => LossEvent::SIZE,
        other => panic!("kind {other} carries no Outcomes"),
    };
    group.payload[lead..]
        .as_chunks::<{ Outcome::SIZE + OutcomeDetail::SIZE }>()
        .0
        .iter()
        .map(|c| {
            (
                Outcome::decode(c),
                OutcomeDetail::decode(&c[Outcome::SIZE..]),
            )
        })
        .collect()
}

#[test]
fn a_lost_outcome_carries_its_reorder_distance_or_its_timeout_dividend() {
    let mut scene = Scene::new(mask::RECOVERY | mask::DETAIL);
    let none = OutcomeDetail {
        timeout_dividend: 0,
        reorder_distance: 0,
    };
    // The packet threshold: the frame's Largest Acknowledged is four above the first packet,
    // which is far younger than the time threshold.
    let mut p = Vec::new();
    for _ in 0..5 {
        p.extend(scene.send(100));
        scene.advance(MS);
    }
    scene.ack(&[p[1]..=p[4]], 0);
    let group = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
    let reorder = OutcomeDetail {
        timeout_dividend: 0,
        reorder_distance: u32::try_from(p[4] - p[0]).unwrap(),
    };
    let read: Vec<(u8, OutcomeDetail)> = outcome_details(&group)
        .iter()
        .map(|(o, d)| (o.kind, *d))
        .collect();
    assert_eq!(
        read,
        [
            (outcome::ACKED, none),
            (outcome::ACKED, none),
            (outcome::ACKED, none),
            (outcome::ACKED, none),
            (outcome::LOST, reorder),
        ]
    );

    // The time threshold: two packets below the Largest Acknowledged, lost by a loss timer that
    // runs late. Each carries the dividend of the time threshold in force, not its age over the
    // RTT.
    let mut q: Vec<u64> = scene.send(100).chain(scene.send(100)).collect();
    scene.advance(MS);
    q.extend(scene.send(100));
    scene.advance(5 * MS);
    scene.ack(&[q[2]..=q[2]], 0);
    scene.pair.now = scene.server().loss_deadline().unwrap() + 20 * MS;
    scene.fire_loss();
    let by_time = OutcomeDetail {
        timeout_dividend: TransportConfig::default().time_threshold().0,
        reorder_distance: 0,
    };
    let group = of_kind(scene.tap(), kind::LOSS_EVENT).pop().unwrap();
    let read: Vec<(u8, OutcomeDetail)> = outcome_details(&group)
        .iter()
        .map(|(o, d)| (o.kind, *d))
        .collect();
    assert_eq!(read, [(outcome::LOST, by_time), (outcome::LOST, by_time)]);

    // Both thresholds: a packet older than the time threshold, and four below the Largest
    // Acknowledged of a frame whose RTT sample is short.
    let rtt = scene.server().recovery.rtt();
    let age = 3 * rtt.smoothed().max(rtt.latest());
    let old = *scene.send(100).end();
    scene.advance(age);
    let r: Vec<u64> = (0..4).flat_map(|_| scene.send(100)).collect();
    assert_eq!(r, [old + 1, old + 2, old + 3, old + 4]);
    scene.advance(MS);
    scene.ack(&[r[0]..=r[3]], 0);
    let group = of_kind(scene.tap(), kind::ACK_FRAME).pop().unwrap();
    let lost: Vec<OutcomeDetail> = outcome_details(&group)
        .iter()
        .filter(|(o, _)| o.kind == outcome::LOST)
        .map(|(_, d)| *d)
        .collect();
    let both = OutcomeDetail {
        reorder_distance: 4,
        ..by_time
    };
    assert_eq!(lost, [both]);
}

/// Returns the AppLimited records of `tap` with their DETAIL extensions, checking each group's
/// DETAIL flag.
fn app_limited_details(tap: &TapBuf) -> Vec<(AppLimited, AppLimitedDetail)> {
    of_kind(tap, kind::APP_LIMITED)
        .iter()
        .map(|group| {
            assert_ne!(group.header.flags & flags::DETAIL, 0, "{:?}", group.header);
            let detail = AppLimitedDetail::decode(&group.payload[AppLimited::SIZE..]);
            (group.lead(), detail)
        })
        .collect()
}

#[test]
fn an_app_limited_record_carries_the_write_count_the_window_and_the_last_send() {
    let mut scene = Scene::with(&ack_only_setup(), mask::RECOVERY | mask::DETAIL);
    // The count starts when the bit is set.
    let mut writes = 0;
    // A write that ends idle.
    attempt_out(&mut scene, 3_000);
    writes += 1;
    let data_sent = last_send(&scene);
    let (cwnd, writable) = window(&scene);
    let (record, detail) = *app_limited_details(scene.tap()).last().unwrap();
    assert_eq!(record.reason, reason::IDLE);
    assert_eq!(
        detail,
        AppLimitedDetail {
            write_count: writes,
            cwnd,
            writable,
            last_sent: record_time(scene.tap(), data_sent),
            reserved: 0,
        }
    );

    // A write from idle of an ACK-only packet alone: its write-start record has the state at its
    // start, and the record of its end the ACK-only packet's send time.
    scene.advance(10 * MS);
    scene.pair.server.tap.clear();
    send_ack_only(&mut scene);
    writes += 1;
    let (cwnd, writable) = window(&scene);
    let records = app_limited_details(scene.tap());
    let [(start, start_detail), (end, end_detail)] = records[..] else {
        panic!("{records:?}");
    };
    assert_eq!((start.reason, end.reason), (0, reason::IDLE));
    let detail = |last_sent| AppLimitedDetail {
        write_count: writes,
        cwnd,
        writable,
        last_sent: record_time(scene.tap(), last_sent),
        reserved: 0,
    };
    assert_eq!(start_detail, detail(data_sent));
    assert_eq!(end_detail, detail(last_send(&scene)));
}

#[test]
fn a_send_bit_set_after_the_last_packet_was_pruned_still_takes_its_send_time() {
    let mut scene = Scene::new(mask::RECOVERY);
    let pns = scene.send(3_000);
    let last = *pns.end();
    let data_sent = last_send(&scene);
    scene.advance(MS);
    scene.ack(&[pns], 0);
    let ring = scene.server().recovery.space(Space::Data);
    assert!(ring.get(last).is_none(), "acknowledged and pruned");

    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY | mask::DETAIL, scene.pair.now);
    scene.advance(10 * MS);
    scene.pair.server.tap.clear();
    attempt_out(&mut scene, 1_000);
    let records = app_limited_details(scene.tap());
    let (start, detail) = records[0];
    assert_eq!(start.reason, 0, "the write-start record: {records:?}");
    assert_eq!(detail.last_sent, record_time(scene.tap(), data_sent));
}

#[test]
fn a_send_bit_set_after_a_pruned_ack_only_packet_takes_that_packets_send_time() {
    let mut scene = Scene::with(&ack_only_setup(), mask::RECOVERY);
    let pns = scene.send(3_000);
    scene.advance(MS);
    let ack_only = send_ack_only(&mut scene);
    let ack_only_sent = last_send(&scene);
    scene.advance(MS);
    scene.ack(std::slice::from_ref(&pns), 0);
    // The ACK-only packet, not in flight, is forgotten only once it is old, at a later ACK frame.
    scene.advance(Duration::from_secs(1));
    scene.ack(&[pns], 0);
    let ring = scene.server().recovery.space(Space::Data);
    assert!(ring.get(ack_only).is_none(), "the ACK-only packet pruned");
    assert!(
        ring.last_sent() < Some(ack_only_sent),
        "{:?}",
        ring.last_sent()
    );

    scene
        .pair
        .server
        .conn_mut()
        .set_tap_mask(mask::RECOVERY | mask::DETAIL, scene.pair.now);
    scene.advance(10 * MS);
    scene.pair.server.tap.clear();
    attempt_out(&mut scene, 1_000);
    let records = app_limited_details(scene.tap());
    let (start, detail) = records[0];
    assert_eq!(start.reason, 0, "the write-start record: {records:?}");
    assert_eq!(detail.last_sent, record_time(scene.tap(), ack_only_sent));
}

/// Runs, on `scene`, writes, an ACK frame with a loss by the packet threshold, a loss by the
/// loss timer, the retransmission of the lost bytes, an ACK frame of everything and an ACK-only
/// packet.
fn recovery_records_scenario(scene: &mut Scene) {
    let mut p = Vec::new();
    for _ in 0..5 {
        p.extend(scene.send(100));
        scene.advance(MS);
    }
    scene.ack(&[p[1]..=p[4]], 0);
    let mut q: Vec<u64> = scene.send(100).chain(scene.send(100)).collect();
    scene.advance(MS);
    q.extend(scene.send(100));
    scene.advance(5 * MS);
    scene.ack(&[q[2]..=q[2]], 0);
    scene.fire_loss();
    scene.advance(MS);
    assert!(!scene.flush().is_empty(), "the lost bytes again");
    scene.advance(MS);
    let last = scene.server().recovery.space(Space::Data).next_pn() - 1;
    scene.ack(&[p[0]..=last], 0);
    scene.advance(MS);
    send_ack_only(scene);
}

#[test]
fn without_the_detail_bit_the_recovery_and_sent_records_keep_their_sizes_and_contents() {
    let setup = ack_only_setup();
    let mut base = Scene::with(&setup, mask::RECOVERY | mask::SENT);
    recovery_records_scenario(&mut base);
    // Bits 0-7: every bit but TxSummary's and DETAIL's.
    let mut most = Scene::with(&setup, 0x00ff);
    recovery_records_scenario(&mut most);
    let read = |groups: Vec<Group>| -> Vec<(GroupHeader, Vec<u8>)> {
        groups
            .into_iter()
            .filter(|group| group.header.kind <= kind::SENT)
            .map(|group| (group.header, group.payload))
            .collect()
    };
    let theirs = read(groups(base.tap()));
    assert!(theirs.iter().any(|(h, _)| h.kind == kind::LOSS_EVENT));
    assert_eq!(read(groups(most.tap())), theirs);
    assert!(
        groups(most.tap())
            .iter()
            .all(|group| group.header.flags & flags::DETAIL == 0)
    );
    assert!(of_kind(most.tap(), kind::STREAM_PROGRESS).len() > 1);
    assert!(of_kind(most.tap(), kind::TX_SUMMARY).is_empty());
}

/// Returns the STREAM frames of the server's 1-RTT packet `pn`.
fn stream_frames(scene: &Scene, pn: u64) -> Vec<SentFrame> {
    let sent = scene.server().recovery.space(Space::Data);
    sent.get(pn)
        .expect("a packet in the record")
        .frames()
        .filter(|frame| matches!(frame, SentFrame::Stream { .. }))
        .copied()
        .collect()
}

#[test]
fn a_fin_acknowledged_alone_marks_no_newly_acknowledged_frame() {
    // mvfst lists no stream for a zero-length STREAM frame, so the frame that acknowledges only
    // the FIN's packet gives the stream's record without NEWLY_ACKED.
    let mut scene = Scene::new(PROGRESS);
    let id = scene.stream;
    let data = scene.send(100);
    scene.advance(MS);
    scene.ack(&[data], 0);
    let fin = send_on(&mut scene, id, 0, true);
    assert_eq!(fin.start(), fin.end(), "the FIN in one packet");
    assert_eq!(
        stream_frames(&scene, *fin.start()),
        [SentFrame::Stream {
            id,
            offset: 100,
            len: 0,
            fin: true,
            retx: false,
        }]
    );
    scene.advance(MS);
    let now = scene.pair.now;
    scene.ack(&[fin], 0);
    let t_recv = record_time(scene.tap(), now);
    let records = progress_groups(scene.tap());
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[1],
        [StreamProgress {
            id: id.into_inner(),
            acked_end: 100,
            sent_end: 100,
            retx_acked: 0,
            t_recv,
            flags: progress::FIN_ACKED,
            reserved: [0; 3],
        }]
    );
}

#[test]
fn a_fin_acknowledged_with_its_data_keeps_the_newly_acknowledged_frame() {
    // The data's packet and the FIN's, acknowledged by one frame: the data's frame was newly
    // acknowledged, as mvfst lists the stream for it.
    let mut scene = Scene::new(PROGRESS);
    let id = scene.stream;
    let data = scene.send(100);
    scene.advance(MS);
    let fin = send_on(&mut scene, id, 0, true);
    assert_eq!(
        stream_frames(&scene, *fin.end()),
        [SentFrame::Stream {
            id,
            offset: 100,
            len: 0,
            fin: true,
            retx: false,
        }]
    );
    scene.advance(MS);
    let now = scene.pair.now;
    scene.ack(&[*data.start()..=*fin.end()], 0);
    let t_recv = record_time(scene.tap(), now);
    assert_eq!(
        progress_groups(scene.tap()),
        [vec![StreamProgress {
            id: id.into_inner(),
            acked_end: 100,
            sent_end: 100,
            retx_acked: 0,
            t_recv,
            flags: progress::FIN_ACKED | progress::NEWLY_ACKED,
            reserved: [0; 3],
        }]]
    );
}
