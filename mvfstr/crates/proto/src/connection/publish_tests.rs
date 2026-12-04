/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of when a connection publishes the STREAM bytes it receives: once per receive batch, one
//! readable segment per page the batch wrote to, before the batch returns. The packets come from
//! a pair's client, built by hand and handed to the server's connection in batches of the test's
//! choosing; the pair does not run afterwards.

use std::time::Instant;

use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::VarInt;

use super::Connection;
use super::stream_tests::pattern;
use super::tests::Forge;
use super::tests::LIMIT;
use super::tests::client_addr;
use super::tests::handshake;
use super::tests::start;
use crate::AppCode;
use crate::ConnEvent;
use crate::Ecn;
use crate::RecvSummary;
use crate::RxDatagram;
use crate::RxMeta;
use crate::RxTime;
use crate::StreamMut;
use crate::StreamReady;
use crate::recovery::Space;
use crate::streams::recv_buf::PAGE_SIZE;
use crate::streams::state::RecvState;
use crate::testing::Pair;
use crate::testing::TestRng;
use crate::testing::fixtures::Setup;

fn uni(index: u64) -> StreamId {
    StreamId::new(Side::Client, Dir::Uni, index).expect("a valid stream index")
}

fn bidi(index: u64) -> StreamId {
    StreamId::new(Side::Client, Dir::Bi, index).expect("a valid stream index")
}

fn stream_frame(id: StreamId, offset: usize, data: &[u8], fin: bool) -> Frame<'_> {
    Frame::Stream {
        id,
        offset: VarInt::from_u64(offset as u64).expect("a valid offset"),
        data,
        fin,
    }
}

/// Builds the 1-RTT packets that a pair's client could send, numbered past the client's own.
struct ClientPackets {
    pn: u64,
}

impl ClientPackets {
    fn new(pair: &Pair) -> Self {
        Self {
            pn: pair.client.conn().recovery.space(Space::Data).next_pn() + 10,
        }
    }

    fn seal(&mut self, pair: &Pair, frames: &[Frame<'_>]) -> Vec<u8> {
        let client = pair.client.conn();
        let packet = Forge::of(client, Space::Data, self.pn, frames).seal(client);
        self.pn += 1;
        packet
    }
}

/// Hands `conn` `datagrams` from the client's address in one receive batch.
fn deliver_batch(conn: &mut Connection, now: Instant, mut datagrams: Vec<Vec<u8>>) -> RecvSummary {
    let metas: Vec<RxMeta> = datagrams
        .iter()
        .map(|_| RxMeta {
            src: client_addr(),
            dst_ip: None,
            ecn: Ecn::NotEct,
            ttl: None,
            stride: 0,
            rx_time: RxTime::at(now),
        })
        .collect();
    let mut rx: Vec<RxDatagram<'_>> = datagrams
        .iter_mut()
        .zip(&metas)
        .map(|(data, meta)| RxDatagram { meta, data })
        .collect();
    conn.recv_batch(now, &mut rx, None)
}

/// Returns the readable bytes of a stream, flattened.
fn readable(stream: &StreamMut<'_>) -> Vec<u8> {
    stream
        .readable()
        .segments()
        .flat_map(|s| s.to_vec())
        .collect()
}

/// Returns `data` in packets of one in-order STREAM frame of 1,200 bytes each, on stream `id`.
fn in_order_packets(
    packets: &mut ClientPackets,
    pair: &Pair,
    id: StreamId,
    data: &[u8],
) -> Vec<Vec<u8>> {
    data.chunks(1200)
        .enumerate()
        .map(|(k, chunk)| packets.seal(pair, &[stream_frame(id, 1200 * k, chunk, false)]))
        .collect()
}

#[test]
fn a_batch_of_48_in_order_frames_reads_as_one_segment_per_page() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let id = uni(0);
    let data = pattern(48 * 1200);
    let mut packets = ClientPackets::new(&pair);
    let batch = in_order_packets(&mut packets, &pair, id, &data);
    let now = pair.now;
    let summary = deliver_batch(pair.server.conn_mut(), now, batch);
    assert_eq!(summary.packets, 48);
    let server = pair.server.conn_mut();
    let stream = server.stream(id).expect("the client's stream is open");
    let segments = stream.readable().segment_count();
    assert_eq!(
        segments, 4,
        "57,600 bytes from offset 0 span 4 pages, one readable segment each"
    );
    assert_eq!(readable(&stream), data);
    assert_eq!(
        server.readiness().collect::<Vec<_>>(),
        [(id, StreamReady::Opened), (id, StreamReady::Readable)]
    );
}

#[test]
fn a_batch_flushes_only_the_streams_it_wrote_in_order_bytes_to() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let data = pattern(6000);
    let mut packets = ClientPackets::new(&pair);
    // The first batch opens 8 streams with 1,000 in-order bytes each.
    let first: Vec<Vec<u8>> = (0..8)
        .map(|i| packets.seal(&pair, &[stream_frame(uni(i), 0, &data[..1000], false)]))
        .collect();
    let now = pair.now;
    assert_eq!(deliver_batch(pair.server.conn_mut(), now, first).packets, 8);
    let after_first = pair.server.conn().sources.streams.flushed_streams();
    // The second writes 4 in-order frames on each of streams 1 and 5, and holds a frame past a
    // gap on stream 3.
    let mut second = Vec::new();
    for k in 1..5 {
        for i in [1, 5] {
            let frame = stream_frame(uni(i), 1000 * k, &data[1000 * k..1000 * (k + 1)], false);
            second.push(packets.seal(&pair, &[frame]));
        }
    }
    second.push(packets.seal(
        &pair,
        &[stream_frame(uni(3), 3000, &data[3000..4000], false)],
    ));
    assert_eq!(
        deliver_batch(pair.server.conn_mut(), now, second).packets,
        9
    );
    let server = pair.server.conn_mut();
    let flushed = server.sources.streams.flushed_streams() - after_first;
    assert_eq!(
        (after_first, flushed),
        (8, 2),
        "(streams flushed by the first batch, by the second)"
    );
    for (i, len) in [(1, 5000), (3, 1000), (5, 5000), (7, 1000)] {
        let stream = server.stream(uni(i)).expect("the client's stream is open");
        assert_eq!(readable(&stream), data[..len], "stream {i}");
    }
}

#[test]
fn stream_bytes_that_wait_for_the_handshake_are_published_by_the_batch_that_completes_it() {
    let (epoch, mut pair) = start(Setup::default().pair());
    assert!(pair.run_until(epoch + LIMIT, |pair| {
        pair.client.has_event(&ConnEvent::Connected)
    }));
    // The client's Finished is on its way. Take it off the link, so that it reaches the server
    // after 1-RTT packets that wait for the handshake to complete, in one batch.
    let at = pair
        .to_server
        .next_arrival()
        .expect("the client's Finished on the link");
    let finished = pair.to_server.deliver(at);
    let id = uni(0);
    let data = pattern(16 * 1200);
    let mut packets = ClientPackets::new(&pair);
    let mut batch = in_order_packets(&mut packets, &pair, id, &data);
    batch.extend(finished);
    let summary = deliver_batch(pair.server.conn_mut(), at, batch);
    assert!(summary.buffered >= 16, "{summary:?}");
    let server = pair.server.conn_mut();
    assert!(server.handshake.complete);
    let stream = server.stream(id).expect("the client's stream is open");
    let segments = stream.readable().segment_count();
    assert_eq!(
        segments, 2,
        "19,200 bytes from offset 0 span 2 pages, one readable segment each"
    );
    assert_eq!(readable(&stream), data);
}

/// One stream of a seeded run: the bytes the client sends on it, and what became of them.
struct Sent {
    id: StreamId,
    data: Vec<u8>,
    /// Which bytes a frame has carried.
    have: Vec<bool>,
    /// Whether a frame has carried the FIN.
    fin: bool,
    /// The bytes the application consumed.
    read: usize,
    /// Whether the client reset the stream, after which it does not send on it.
    reset: bool,
    /// Whether the stream was reset or stopped, after which it does not deliver bytes.
    discarded: bool,
}

/// A frame of a seeded run's packet.
#[derive(Clone, Copy, Debug)]
enum Planned {
    /// Bytes `start..end` of a stream, with the FIN if `fin`.
    Stream {
        stream: usize,
        start: usize,
        end: usize,
        fin: bool,
    },
    /// RESET_STREAM at the stream's whole length.
    Reset { stream: usize },
}

impl Sent {
    fn new(id: StreamId, len: usize) -> Self {
        Self {
            id,
            data: (0..len).map(|i| (i * 7 % 251) as u8).collect(),
            have: vec![false; len],
            fin: false,
            read: 0,
            reset: false,
            discarded: false,
        }
    }

    /// Returns the offset of the first byte no frame has carried.
    fn prefix(&self) -> usize {
        self.have.iter().position(|h| !h).unwrap_or(self.have.len())
    }

    /// Returns how many bytes frames have carried.
    fn received(&self) -> usize {
        self.have.iter().filter(|h| **h).count()
    }

    /// Returns whether the client still sends on the stream.
    fn sending(&self) -> bool {
        !self.reset && !(self.fin && self.prefix() == self.data.len())
    }

    /// Returns whether nothing is left to send or to read.
    fn settled(&self) -> bool {
        !self.sending() && (self.discarded || self.read == self.data.len())
    }

    /// Returns the bytes the application can read: those after the consumed ones up to the first
    /// gap, unless the stream was discarded.
    fn expected(&self) -> &[u8] {
        if self.discarded {
            &[]
        } else {
            &self.data[self.read..self.prefix()]
        }
    }

    /// Plans a frame of at most `max` bytes for stream `stream`, which this is. Half the frames
    /// continue the bytes sent; the others start from `max` bytes before to 300 past the first
    /// byte not sent, as retransmissions and reordered packets do.
    fn plan(
        &mut self,
        stream: usize,
        max: usize,
        next: &mut impl FnMut(usize) -> usize,
    ) -> Planned {
        let (prefix, len) = (self.prefix(), self.data.len());
        let (start, end) = if prefix == len || next(2) == 0 {
            (prefix, (prefix + 1 + next(max)).min(len))
        } else {
            let first = (prefix + next(max + 300)) as isize - max as isize;
            let start = first.clamp(0, len as isize - 1) as usize;
            let end = (first + 1 + next(max) as isize).clamp(start as isize + 1, len as isize);
            (start, end as usize)
        };
        // The FIN comes with a frame that ends at the final size, or alone at the end.
        let fin = end == len && (prefix == len || next(2) == 0);
        self.have[start..end].iter_mut().for_each(|h| *h = true);
        self.fin |= fin;
        Planned::Stream {
            stream,
            start,
            end,
            fin,
        }
    }
}

/// Returns the frame that `planned` stands for.
fn frame_of(streams: &[Sent], planned: Planned) -> Frame<'_> {
    match planned {
        Planned::Stream {
            stream,
            start,
            end,
            fin,
        } => {
            let sent = &streams[stream];
            stream_frame(sent.id, start, &sent.data[start..end], fin)
        }
        Planned::Reset { stream } => {
            let sent = &streams[stream];
            Frame::ResetStream {
                id: sent.id,
                error_code: VarInt::from_u32(7),
                final_size: VarInt::from_u64(sent.data.len() as u64).expect("a valid size"),
            }
        }
    }
}

/// What the application sees of a stream: its readable bytes, whether the peer finished it, and
/// its receive state.
fn seen(conn: &mut Connection, id: StreamId) -> (Vec<u8>, bool, Option<RecvState>) {
    let state = conn
        .sources
        .streams
        .streams
        .get(id)
        .and_then(|stream| stream.recv_state());
    match conn.stream(id) {
        Ok(stream) => (readable(&stream), stream.peer_finished(), state),
        Err(_) => (Vec::new(), false, state),
    }
}

/// Sends the same seeded random STREAM traffic to the servers of two pairs: on four streams of up
/// to 4 pages, half the frames in order and half overlapping or past a gap, one or two frames per
/// packet, in batches of 1 to 48 packets. One stream is reset after an in-order frame partway
/// through a batch, and the application stops another between batches once a quarter of its bytes
/// have arrived. One server takes each batch in one `recv_batch`; the other takes each packet in a
/// `recv_batch` of its own. After each batch both report the same readiness edges, readable bytes,
/// finished streams and receive states, and the readable bytes are what a byte map of the frames
/// predicts. The application then consumes a random part of each stream on both.
fn check_batches_against_one_packet_batches(seed: u64) {
    let mut rng = TestRng::new(seed);
    let mut next = move |bound: usize| (rng.next_u64() % bound as u64) as usize;
    let (_, mut batched) = handshake(Setup::default().pair());
    let (_, mut single) = handshake(Setup::default().pair());
    let mut to_batched = ClientPackets::new(&batched);
    let mut to_single = ClientPackets::new(&single);
    let mut streams: Vec<Sent> = [uni(0), uni(1), uni(2), bidi(0)]
        .into_iter()
        .map(|id| Sent::new(id, 2 * PAGE_SIZE + next(2 * PAGE_SIZE)))
        .collect();
    let reset = next(streams.len());
    let stop = (reset + 1 + next(streams.len() - 1)) % streams.len();
    let now = batched.now.max(single.now);
    let mut batches = 0;
    while !streams.iter().all(Sent::settled) {
        batches += 1;
        assert!(batches < 1000, "the run does not end");
        let mut plan: Vec<Vec<Planned>> = Vec::new();
        for _ in 0..1 + next(48) {
            let sending: Vec<usize> = (0..streams.len())
                .filter(|&s| streams[s].sending())
                .collect();
            if sending.is_empty() {
                break;
            }
            let s = sending[next(sending.len())];
            let prefix = streams[s].prefix();
            let first = streams[s].plan(s, 1200, &mut next);
            let mut packet = vec![first];
            let in_order = matches!(
                first,
                Planned::Stream { start, end, .. } if start <= prefix && prefix < end
            );
            let sent = &mut streams[s];
            if s == reset && !sent.reset && in_order && sent.received() >= sent.data.len() / 3 {
                packet.push(Planned::Reset { stream: s });
                sent.reset = true;
                sent.discarded = true;
            } else if next(4) == 0 {
                let other = sending[next(sending.len())];
                if streams[other].sending() {
                    packet.push(streams[other].plan(other, 100, &mut next));
                }
            }
            plan.push(packet);
        }
        // Once every byte and FIN has been sent, the application still reads.
        if !plan.is_empty() {
            let frames: Vec<Vec<Frame<'_>>> = plan
                .iter()
                .map(|packet| packet.iter().map(|&p| frame_of(&streams, p)).collect())
                .collect();
            let packets: Vec<Vec<u8>> = frames
                .iter()
                .map(|frames| to_batched.seal(&batched, frames))
                .collect();
            let summary = deliver_batch(batched.server.conn_mut(), now, packets);
            assert_eq!(summary.packets as usize, plan.len(), "batch {batches}");
            for frames in &frames {
                let packet = to_single.seal(&single, frames);
                let summary = deliver_batch(single.server.conn_mut(), now, vec![packet]);
                assert_eq!(summary.packets, 1, "batch {batches}");
            }
        }

        let (a, b) = (batched.server.conn_mut(), single.server.conn_mut());
        for sent in &streams {
            let got = seen(a, sent.id);
            assert_eq!(got, seen(b, sent.id), "batch {batches}, stream {}", sent.id);
            assert_eq!(
                got.0,
                sent.expected(),
                "batch {batches}, stream {}: the readable bytes",
                sent.id
            );
        }
        let edges: Vec<(StreamId, StreamReady)> = a.readiness().collect();
        assert_eq!(
            edges,
            b.readiness().collect::<Vec<_>>(),
            "batch {batches}: the readiness edges"
        );
        let sent = &mut streams[stop];
        if !sent.discarded && sent.received() >= sent.data.len() / 4 {
            let code = AppCode::from_u32(3);
            let got = a.stream(sent.id).and_then(|mut s| s.stop_sending(code));
            assert_eq!(
                got,
                b.stream(sent.id).and_then(|mut s| s.stop_sending(code))
            );
            // A receive half that has every byte refuses the stop and still delivers them.
            sent.discarded = got.is_ok();
        }
        for sent in &mut streams {
            let available = sent.expected().len();
            if available == 0 {
                continue;
            }
            let n = match next(4) {
                0 => available,
                _ => next(available + 1),
            };
            let got = a.stream(sent.id).and_then(|mut s| s.consume(n));
            assert_eq!(got, b.stream(sent.id).and_then(|mut s| s.consume(n)));
            assert!(got.is_ok(), "batch {batches}, stream {}: {got:?}", sent.id);
            sent.read += n;
        }
    }
    assert!(
        streams[reset].reset && streams[stop].discarded,
        "the client reset a stream and the application stopped another"
    );
    let (a, b) = (batched.server.conn_mut(), single.server.conn_mut());
    assert_eq!(
        a.readiness().collect::<Vec<_>>(),
        b.readiness().collect::<Vec<_>>(),
        "the readiness edges after the last read"
    );
}

#[test]
fn seeded_random_batches_read_as_batches_of_one_packet_do() {
    for seed in [
        0x2545_f491_4f6c_dd1d,
        0x9e37_79b9_7f4a_7c15,
        0x0f1e_2d3c_4b5a_6978,
    ] {
        check_batches_against_one_packet_batches(seed);
    }
}
