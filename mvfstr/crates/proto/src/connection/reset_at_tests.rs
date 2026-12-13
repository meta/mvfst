/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! RESET_STREAM_AT, the reliable stream reset extension, over the pair harness of
//! [`crate::testing`].

use bytes::Bytes;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Side;
use mvfstr_wire::StreamId;
use mvfstr_wire::TransportErrorCode;
use mvfstr_wire::VarInt;

use super::stream_tests::App;
use super::stream_tests::ORDER;
use super::stream_tests::RTT;
use super::stream_tests::Sent;
use super::stream_tests::ToServer;
use super::stream_tests::config;
use super::stream_tests::edges;
use super::stream_tests::pattern;
use super::stream_tests::run_apps;
use super::stream_tests::send_state;
use super::stream_tests::sent_frames;
use super::stream_tests::stream_frame;
use super::stream_tests::to_client;
use super::tests::Forge;
use super::tests::client_addr;
use super::tests::deliver;
use super::tests::handshake;
use super::tests::local_close;
use crate::AppCode;
use crate::SendError;
use crate::StreamReady;
use crate::recovery::Space;
use crate::streams::state::SendState;
use crate::testing::Loss;
use crate::testing::fixtures::Setup;

/// RESET_STREAM_AT's frame type.
const RESET_STREAM_AT_TYPE: u32 = 0x24;

/// RESET_STREAM's frame type.
const RESET_STREAM_TYPE: u32 = 0x04;

/// STREAM's frame type, as a CONNECTION_CLOSE reports it.
const STREAM_TYPE: u32 = 0x08;

/// Delivers a 1-RTT packet holding `frames` from the client to the server of a pair handshaken
/// with `setup`, and returns the server's CONNECTION_CLOSE, if it sent one.
fn server_close_on(
    setup: &Setup,
    frames: &[Frame<'_>],
) -> Option<(TransportErrorCode, Option<VarInt>)> {
    let (_, mut pair) = handshake(setup.pair());
    let now = pair.now;
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Data).next_pn() + 10;
    let packet = Forge::of(client, Space::Data, pn, frames).seal(client);
    let server = pair.server.conn_mut();
    let summary = deliver(server, now, client_addr(), packet);
    assert_eq!(summary.packets, 1);
    local_close(server)
}

fn varint(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap()
}

/// Returns a RESET_STREAM_AT for the client's first bidirectional stream.
fn reset_at(code: u64, final_size: u64, reliable_size: u64) -> Frame<'static> {
    reset_at_on(client_bidi(0), code, final_size, reliable_size)
}

/// Returns a RESET_STREAM_AT for stream `id`.
fn reset_at_on(id: StreamId, code: u64, final_size: u64, reliable_size: u64) -> Frame<'static> {
    Frame::ResetStreamAt {
        id,
        error_code: varint(code),
        final_size: varint(final_size),
        reliable_size: varint(reliable_size),
    }
}

/// Returns the client's bidirectional stream `index`.
fn client_bidi(index: u64) -> StreamId {
    StreamId::new(Side::Client, Dir::Bi, index).unwrap()
}

#[test]
fn a_reset_stream_at_to_an_endpoint_that_did_not_advertise_it_is_a_protocol_violation() {
    assert_eq!(
        server_close_on(&Setup::default(), &[reset_at(7, 10, 5)]),
        Some((
            TransportErrorCode::PROTOCOL_VIOLATION,
            Some(VarInt::from_u32(RESET_STREAM_AT_TYPE))
        ))
    );
}

/// Returns a setup whose server alone advertises reset_stream_at.
fn server_takes_reset_stream_at() -> Setup {
    Setup {
        server_transport: config(|c| c.reset_stream_at(true)),
        ..Setup::default()
    }
}

#[test]
fn reset_at_needs_the_peers_reset_stream_at() {
    let (_, mut pair) = handshake(server_takes_reset_stream_at().pair());
    assert!(pair.client.conn().peer_reset_stream_at());
    assert!(!pair.server.conn().peer_reset_stream_at());
    let server = pair.server.conn_mut();
    let a = server.open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = server.stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(100))), Ok(100));
    assert_eq!(
        stream.reset_at(AppCode::from_u32(3), 10),
        Err(SendError::Unsupported)
    );
    assert_eq!(
        stream.send(&mut Bytes::from(pattern(100))),
        Ok(100),
        "the stream is as before"
    );
}

#[test]
fn the_receiver_sees_reset_only_after_consuming_the_bytes_below_the_reliable_size() {
    let (_, mut pair) = handshake(server_takes_reset_stream_at().pair());
    let mut forge = ToServer::new(&pair);
    let a = client_bidi(0);
    forge.send(
        &mut pair,
        &[
            stream_frame(a, 0, 5, false),
            reset_at(7, 20, 10),
            stream_frame(a, 5, 15, false),
        ],
    );
    let server = pair.server.conn_mut();
    assert_eq!(local_close(server), None);
    assert_eq!(
        edges(server),
        [(a, StreamReady::Opened), (a, StreamReady::Readable)],
        "every byte up to the final size arrived, yet the stream neither finished nor reset"
    );
    let mut stream = server.stream(a).unwrap();
    assert_eq!(stream.readable().chain_length(), 20);
    stream.consume(5).unwrap();
    assert_eq!(edges(server), []);
    server.stream(a).unwrap().consume(5).unwrap();
    assert_eq!(
        edges(server),
        [(
            a,
            StreamReady::Reset {
                code: AppCode::from_u32(7),
                final_size: 20
            }
        )]
    );
    assert!(server.stream(a).unwrap().readable().is_empty());
}

#[test]
fn a_reset_stream_at_resets_at_once_when_nothing_below_its_reliable_size_is_left_to_read() {
    let (_, mut pair) = handshake(server_takes_reset_stream_at().pair());
    let mut forge = ToServer::new(&pair);
    let [consumed, stopped, zero] = [0, 1, 2].map(client_bidi);
    forge.send(
        &mut pair,
        &[
            stream_frame(consumed, 0, 10, false),
            stream_frame(stopped, 0, 10, false),
        ],
    );
    let server = pair.server.conn_mut();
    edges(server);
    server.stream(consumed).unwrap().consume(10).unwrap();
    server
        .stream(stopped)
        .unwrap()
        .stop_sending(AppCode::from_u32(1))
        .unwrap();
    forge.send(
        &mut pair,
        &[
            reset_at_on(consumed, 7, 20, 10),
            reset_at_on(stopped, 7, 20, 15),
            reset_at_on(zero, 7, 20, 0),
        ],
    );
    let server = pair.server.conn_mut();
    assert_eq!(local_close(server), None);
    let reset = StreamReady::Reset {
        code: AppCode::from_u32(7),
        final_size: 20,
    };
    assert_eq!(
        edges(server),
        [
            (consumed, reset),
            (stopped, reset),
            (zero, StreamReady::Opened),
            (zero, reset)
        ]
    );
}

#[test]
fn a_reset_that_changes_the_code_of_an_earlier_reset_is_a_stream_state_error() {
    let setup = server_takes_reset_stream_at();
    let reset = |code| Frame::ResetStream {
        id: client_bidi(0),
        error_code: varint(code),
        final_size: varint(20),
    };
    let error = |ty: u32| {
        Some((
            TransportErrorCode::STREAM_STATE_ERROR,
            Some(VarInt::from_u32(ty)),
        ))
    };
    let cases: [(&[Frame<'_>], _); 7] = [
        // While the reliable bytes are read, after the reset, and after a RESET_STREAM.
        (
            &[reset_at(7, 20, 10), reset_at(8, 20, 5)],
            error(RESET_STREAM_AT_TYPE),
        ),
        (&[reset_at(7, 20, 10), reset(8)], error(RESET_STREAM_TYPE)),
        (
            &[reset_at(7, 20, 0), reset_at(8, 20, 0)],
            error(RESET_STREAM_AT_TYPE),
        ),
        (&[reset_at(7, 20, 0), reset(8)], error(RESET_STREAM_TYPE)),
        (&[reset(7), reset_at(8, 20, 0)], error(RESET_STREAM_AT_TYPE)),
        (&[reset(7), reset(8)], error(RESET_STREAM_TYPE)),
        (&[reset_at(7, 20, 10), reset_at(7, 20, 5), reset(7)], None),
    ];
    for (frames, close) in cases {
        assert_eq!(server_close_on(&setup, frames), close, "{frames:?}");
    }
}

/// Returns a setup whose server advertises reset_stream_at and takes a reset after every byte
/// arrived ([`TransportConfig::reset_after_end`](crate::TransportConfig::reset_after_end)).
fn server_takes_resets_after_the_end() -> Setup {
    Setup {
        server_transport: config(|c| c.reset_stream_at(true).reset_after_end(true)),
        ..Setup::default()
    }
}

#[test]
fn a_later_reset_that_changes_the_code_of_a_reset_after_the_end_is_a_stream_state_error() {
    let a = client_bidi(0);
    let reset = |code| Frame::ResetStream {
        id: a,
        error_code: varint(code),
        final_size: varint(20),
    };
    let error = |ty: u32| {
        Some((
            TransportErrorCode::STREAM_STATE_ERROR,
            Some(VarInt::from_u32(ty)),
        ))
    };
    let cases = [
        (reset(8), error(RESET_STREAM_TYPE)),
        (reset_at(8, 20, 5), error(RESET_STREAM_AT_TYPE)),
        (reset(7), None),
        (reset_at(7, 20, 5), None),
    ];
    for (later, close) in &cases {
        let (_, mut pair) = handshake(server_takes_resets_after_the_end().pair());
        let mut forge = ToServer::new(&pair);
        forge.send(&mut pair, &[stream_frame(a, 0, 20, true)]);
        let server = pair.server.conn_mut();
        edges(server);
        server.stream(a).unwrap().consume(20).unwrap();
        // Every byte was read, so the reset leaves the half in Data Read.
        forge.send(&mut pair, &[reset(7)]);
        assert_eq!(
            edges(pair.server.conn_mut()),
            [(
                a,
                StreamReady::Reset {
                    code: AppCode::from_u32(7),
                    final_size: 20
                }
            )]
        );
        forge.send(&mut pair, std::slice::from_ref(later));
        assert_eq!(local_close(pair.server.conn_mut()), *close, "{later:?}");
    }
}

#[test]
fn a_reset_stream_at_after_every_byte_arrived_is_dropped_even_with_resets_after_the_end() {
    let setup = server_takes_resets_after_the_end();
    let (_, mut pair) = handshake(setup.pair());
    let mut forge = ToServer::new(&pair);
    let a = client_bidi(0);
    forge.send(
        &mut pair,
        &[stream_frame(a, 0, 20, true), reset_at(7, 20, 5)],
    );
    let server = pair.server.conn_mut();
    assert_eq!(local_close(server), None);
    assert_eq!(
        edges(server),
        [
            (a, StreamReady::Opened),
            (a, StreamReady::Readable),
            (a, StreamReady::Finished)
        ]
    );
    let mut stream = server.stream(a).unwrap();
    assert_eq!(stream.readable().chain_length(), 20);
    stream.consume(20).unwrap();
    assert_eq!(edges(server), [], "a reset does not follow the bytes");
    assert_eq!(
        server_close_on(&setup, &[stream_frame(a, 0, 20, true), reset_at(7, 21, 5)]),
        Some((
            TransportErrorCode::FINAL_SIZE_ERROR,
            Some(VarInt::from_u32(RESET_STREAM_AT_TYPE))
        ))
    );
}

#[test]
fn a_reset_stream_at_keeps_the_final_size_rules_and_counts_toward_flow_control() {
    let setup = server_takes_reset_stream_at();
    let a = client_bidi(0);
    let reset = |final_size| Frame::ResetStream {
        id: a,
        error_code: varint(7),
        final_size: varint(final_size),
    };
    let error = |ty: u32| {
        Some((
            TransportErrorCode::FINAL_SIZE_ERROR,
            Some(VarInt::from_u32(ty)),
        ))
    };
    let cases: [(&[Frame<'_>], _); 7] = [
        (
            &[stream_frame(a, 0, 20, false), reset_at(7, 10, 5)],
            error(RESET_STREAM_AT_TYPE),
        ),
        (
            &[stream_frame(a, 0, 10, true), reset_at(7, 12, 5)],
            error(RESET_STREAM_AT_TYPE),
        ),
        (
            &[reset_at(7, 10, 5), stream_frame(a, 10, 1, false)],
            error(STREAM_TYPE),
        ),
        (
            &[reset_at(7, 10, 5), reset_at(7, 11, 5)],
            error(RESET_STREAM_AT_TYPE),
        ),
        (&[reset_at(7, 10, 5), reset(11)], error(RESET_STREAM_TYPE)),
        (&[reset_at(7, 10, 5), stream_frame(a, 0, 10, true)], None),
        (&[reset_at(7, 10, 5), reset(10)], None),
    ];
    for (frames, close) in cases {
        assert_eq!(server_close_on(&setup, frames), close, "{frames:?}");
    }
    assert_eq!(
        server_close_on(&setup, &[reset_at(7, 65 * 1024 + 1, 0)]),
        Some((
            TransportErrorCode::FLOW_CONTROL_ERROR,
            Some(VarInt::from_u32(RESET_STREAM_AT_TYPE))
        ))
    );
}

#[test]
fn the_smallest_reliable_size_received_holds() {
    let (_, mut pair) = handshake(server_takes_reset_stream_at().pair());
    let mut forge = ToServer::new(&pair);
    let [higher, lower] = [0, 1].map(client_bidi);
    forge.send(
        &mut pair,
        &[
            stream_frame(higher, 0, 20, false),
            reset_at_on(higher, 7, 20, 15),
            stream_frame(lower, 0, 20, false),
            reset_at_on(lower, 7, 20, 15),
        ],
    );
    let server = pair.server.conn_mut();
    edges(server);
    for id in [higher, lower] {
        server.stream(id).unwrap().consume(8).unwrap();
    }
    // A higher reliable size, which reordering may bring, is ignored. A lower one is below the
    // bytes consumed, so the reset follows at once.
    forge.send(
        &mut pair,
        &[reset_at_on(higher, 7, 20, 18), reset_at_on(lower, 7, 20, 5)],
    );
    let server = pair.server.conn_mut();
    let reset = StreamReady::Reset {
        code: AppCode::from_u32(7),
        final_size: 20,
    };
    assert_eq!(edges(server), [(lower, reset)]);
    server.stream(higher).unwrap().consume(7).unwrap();
    assert_eq!(
        edges(server),
        [(higher, reset)],
        "the reset follows the bytes below the first reliable size"
    );
}

/// Returns a setup whose two sides advertise reset_stream_at.
fn both_take_reset_stream_at() -> Setup {
    Setup::default().transport(config(|c| c.reset_stream_at(true)))
}

#[test]
fn reset_at_delivers_the_bytes_below_the_reliable_size_and_then_the_reset() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let client_from = pair.client.sent.len();
    let code = AppCode::from_u32(9);
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    // The bytes have not gone out yet: the first 4,000 still go, and the rest never does.
    assert_eq!(stream.reset_at(code, 4_000), Ok(()));
    assert_eq!(
        stream.send(&mut Bytes::from_static(b"more")),
        Err(SendError::Ended)
    );
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert!(
        sent_frames(&pair.client, client_from).contains(&Sent::ResetStreamAt {
            id: a,
            code: 9,
            final_size: 4_000,
            reliable_size: 4_000
        })
    );
    assert_eq!(server.data[&a], pattern(4_000));
    let edges = server.edges_of(a);
    assert_eq!(edges.first(), Some(&StreamReady::Opened));
    assert!(!edges.contains(&StreamReady::Finished));
    assert_eq!(
        edges[edges.len() - 2..],
        [
            StreamReady::Reset {
                code,
                final_size: 4_000
            },
            StreamReady::Closed
        ]
    );
    assert_eq!(
        client.edges_of(a),
        [StreamReady::Closed],
        "the send half ends once the frame and the bytes below the reliable size are acknowledged"
    );
}

#[test]
fn reset_stream_at_waits_until_every_byte_below_the_reliable_size_was_sent() {
    let setup = Setup {
        client_transport: config(|c| c.reset_stream_at(true)),
        server_transport: config(|c| c.reset_stream_at(true).max_data(2_000)),
        ..Setup::default()
    };
    let (_, mut pair) = handshake(setup.pair());
    let (mut client, mut server) = (App::default(), App::default());
    let client_from = pair.client.sent.len();
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(3_000))), Ok(3_000));
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 3_000), Ok(()));
    // The server does not read, so the bytes past its connection window wait, and so does the
    // frame, whose final size counts toward that window.
    pair.run(pair.now + 2 * RTT);
    assert_eq!(local_close(pair.server.conn_mut()), None);
    let is_reset_at = |frame: &Sent| matches!(frame, Sent::ResetStreamAt { .. });
    assert!(
        !sent_frames(&pair.client, client_from)
            .iter()
            .any(is_reset_at)
    );
    let until = pair.now + 3 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let sent = sent_frames(&pair.client, client_from);
    let frame = sent.iter().position(is_reset_at).expect("RESET_STREAM_AT");
    let last = sent
        .iter()
        .position(
            |f| matches!(*f, Sent::Stream { offset, len, .. } if offset + len as u64 == 3_000),
        )
        .expect("the last byte below the reliable size");
    assert!(last < frame);
    assert_eq!(
        sent[frame],
        Sent::ResetStreamAt {
            id: a,
            code: 9,
            final_size: 3_000,
            reliable_size: 3_000
        }
    );
    assert_eq!(server.data[&a], pattern(3_000));
    assert_eq!(server.edges_of(a).last(), Some(&StreamReady::Closed));
}

#[test]
fn bytes_below_the_reliable_size_are_retransmitted_and_bytes_past_it_are_not() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let code = AppCode::from_u32(9);
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    // The first datagram carries bytes below the reliable size, the sixth bytes past it.
    let first = pair.client.sent.len();
    pair.to_server.set_loss(Loss::Drop(vec![first, first + 5]));
    pair.step();
    assert!(pair.client.sent.len() > first + 6, "every byte went out");
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.reset_at(code, 4_000), Ok(()));
    let after = pair.client.sent.len();
    let until = pair.now + 6 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let resent: Vec<_> = sent_frames(&pair.client, after)
        .into_iter()
        .filter_map(|frame| match frame {
            Sent::Stream { offset, len, .. } => Some(offset..offset + len as u64),
            _ => None,
        })
        .collect();
    assert_eq!(resent.first().map(|r| r.start), Some(0), "{resent:?}");
    assert!(resent.iter().all(|r| r.end <= 4_000), "{resent:?}");
    assert!(server.data[&a].len() >= 4_000);
    assert!(server.data[&a][..] == pattern(10_000)[..server.data[&a].len()]);
    assert_eq!(
        server.edges_of(a)[server.edges_of(a).len() - 2..],
        [
            StreamReady::Reset {
                code,
                final_size: 10_000
            },
            StreamReady::Closed
        ]
    );
    assert_eq!(client.edges_of(a), [StreamReady::Closed]);
}

#[test]
fn a_lost_reset_stream_at_goes_again_and_the_send_half_ends_once_it_is_acknowledged() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let code = AppCode::from_u32(9);
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(3_000))), Ok(3_000));
    pair.step();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.reset_at(code, 1_000), Ok(()));
    // The next datagram carries the frame.
    let after = pair.client.sent.len();
    pair.to_server.set_loss(Loss::Drop(vec![after]));
    let until = pair.now + 6 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let frame = Sent::ResetStreamAt {
        id: a,
        code: 9,
        final_size: 3_000,
        reliable_size: 1_000,
    };
    let sent = sent_frames(&pair.client, after);
    assert!(
        sent.iter().filter(|&&f| f == frame).count() >= 2,
        "{sent:?}"
    );
    assert_eq!(
        server.edges_of(a).last(),
        Some(&StreamReady::Closed),
        "{:?}",
        server.edges_of(a)
    );
    assert_eq!(client.edges_of(a), [StreamReady::Closed]);
}

#[test]
fn a_fin_acknowledged_after_reset_at_leaves_the_bytes_past_the_reliable_size_dropped() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let code = AppCode::from_u32(9);
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    assert_eq!(stream.finish(), Ok(()));
    // The sixth datagram carries bytes past the reliable size; the last one carries the FIN,
    // whose acknowledgement arrives after the reset.
    let first = pair.client.sent.len();
    pair.to_server.set_loss(Loss::Drop(vec![first + 5]));
    pair.step();
    assert!(pair.client.sent.len() > first + 6, "every byte went out");
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.reset_at(code, 4_000), Ok(()));
    let after = pair.client.sent.len();
    let until = pair.now + 6 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let sent = sent_frames(&pair.client, after);
    assert!(
        sent.iter().all(
            |f| !matches!(*f, Sent::Stream { offset, len, .. } if offset + len as u64 > 4_000)
        ),
        "{sent:?}"
    );
    assert!(sent.contains(&Sent::ResetStreamAt {
        id: a,
        code: 9,
        final_size: 10_000,
        reliable_size: 4_000
    }));
    assert_eq!(
        server.edges_of(a)[server.edges_of(a).len() - 2..],
        [
            StreamReady::Reset {
                code,
                final_size: 10_000
            },
            StreamReady::Closed
        ]
    );
    assert_eq!(client.edges_of(a), [StreamReady::Closed]);
}

#[test]
fn reset_at_refuses_a_reliable_size_past_the_bytes_staged() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(100))), Ok(100));
    assert_eq!(
        stream.reset_at(AppCode::from_u32(3), 101),
        Err(SendError::BeyondStaged)
    );
    assert_eq!(
        stream.send(&mut Bytes::from(pattern(100))),
        Ok(100),
        "the stream is as before"
    );
    assert_eq!(stream.reset_at(AppCode::from_u32(3), 200), Ok(()));
}

#[test]
fn reset_at_with_no_reliable_bytes_is_a_reset_stream_and_needs_no_peer_support() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let client_from = pair.client.sent.len();
    let code = AppCode::from_u32(9);
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(3_000))), Ok(3_000));
    pair.step();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    let final_size = stream.sent_end();
    assert_eq!(stream.reset_at(code, 0), Ok(()));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let sent = sent_frames(&pair.client, client_from);
    assert!(
        sent.contains(&Sent::ResetStream {
            id: a,
            code: 9,
            final_size
        }),
        "{sent:?}"
    );
    assert!(!sent.iter().any(|f| matches!(f, Sent::ResetStreamAt { .. })));
    assert_eq!(
        server.edges_of(a)[server.edges_of(a).len() - 2..],
        [StreamReady::Reset { code, final_size }, StreamReady::Closed]
    );
    assert_eq!(client.edges_of(a), [StreamReady::Closed]);
}

#[test]
fn an_offset_up_to_the_reliable_size_still_gives_progress_once_its_bytes_are_acknowledged() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    assert_eq!(stream.track(4_000), Ok(()));
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(
        client.edges_of(a),
        [StreamReady::Progress, StreamReady::Closed]
    );

    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    assert_eq!(stream.track(3_000), Ok(()));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(
        client.edges_of(a),
        [StreamReady::Progress, StreamReady::Closed]
    );
}

#[test]
fn an_offset_past_the_reliable_size_ends_with_the_reset() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    // An offset tracked before the reset, past its reliable size, is dropped by it.
    assert_eq!(stream.track(6_000), Ok(()));
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    assert_eq!(stream.track(4_001), Err(SendError::Ended));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(client.edges_of(a), [StreamReady::Closed]);
}

#[test]
fn reset_at_drops_an_undelivered_progress_edge_only_past_the_reliable_size() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let code = AppCode::from_u32(9);
    let [past, within] = [(); 2].map(|()| {
        let client = pair.client.conn_mut();
        let id = client.open_stream(Dir::Uni, ORDER).unwrap();
        let mut stream = client.stream(id).unwrap();
        assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
        id
    });
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let before = [past, within].map(|id| {
        assert_eq!(
            pair.client.conn_mut().stream(id).unwrap().acked_end(),
            10_000
        );
        client.edges_of(id).len()
    });
    // Each offset is reached already, so its edge waits for the application when the reset comes.
    for (id, offset) in [(past, 6_000), (within, 3_000)] {
        let mut stream = pair.client.conn_mut().stream(id).unwrap();
        assert_eq!(stream.track(offset), Ok(()));
        assert_eq!(stream.reset_at(code, 4_000), Ok(()));
    }
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(client.edges_of(past)[before[0]..], [StreamReady::Closed]);
    assert_eq!(
        client.edges_of(within)[before[1]..],
        [StreamReady::Progress, StreamReady::Closed]
    );
}

#[test]
fn an_offset_up_to_the_reliable_size_tracked_for_sending_still_gives_sent() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    assert_eq!(stream.track_sent(3_000), Ok(()));
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(client.edges_of(a), [StreamReady::Sent, StreamReady::Closed]);
}

#[test]
fn an_offset_past_the_reliable_size_tracked_for_sending_ends_with_the_reset() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    assert_eq!(stream.track_sent(6_000), Ok(()));
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    pair.step();
    let conn = pair.client.conn_mut();
    assert_eq!(conn.stream(a).unwrap().sent_end(), 4_000);
    assert_eq!(edges(conn), [], "the bytes below 6,000 do not all go");
    let mut stream = conn.stream(a).unwrap();
    assert_eq!(stream.track_sent(6_000), Err(SendError::Ended));
    assert_eq!(stream.track_sent(4_000), Ok(()));
    assert_eq!(edges(conn), [(a, StreamReady::Sent)]);
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(client.edges_of(a), [StreamReady::Closed]);
}

#[test]
fn a_sent_edge_marked_before_reset_at_is_delivered_whatever_its_offset() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    assert_eq!(stream.track_sent(6_000), Ok(()));
    pair.step();
    // The bytes below 6,000 went, so the edge is marked, and the application has not taken it.
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert!(stream.sent_end() >= 6_000);
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(client.edges_of(a), [StreamReady::Sent, StreamReady::Closed]);
}

#[test]
fn a_reset_at_after_the_fin_was_sent_keeps_counting_the_fin() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    assert_eq!(stream.finish(), Ok(()));
    pair.step();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send_state(), Some(SendState::DataSent));
    assert_eq!(stream.sent_end_with_fin(), 10_001);
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    assert_eq!(
        stream.sent_end_with_fin(),
        10_001,
        "the FIN left before the reset"
    );
}

#[test]
fn reset_at_drops_the_armed_credit_value_and_later_arming_fails() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    let limit = stream.credit_limit();
    assert_eq!(stream.notify_credit_above(limit), Ok(()));
    to_client(
        &mut pair,
        &[Frame::MaxStreamData {
            id: a,
            max: varint(limit + 1_000),
        }],
    );
    // The raise marked an edge, which the application has not taken.
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.credit_limit(), limit + 1_000);
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    assert_eq!(stream.notify_credit_above(limit), Err(SendError::Ended));
    assert_eq!(edges(pair.client.conn_mut()), []);
}

#[test]
fn reset_at_disarms_the_credit_value_so_a_later_raise_gives_no_edge() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    let limit = stream.credit_limit();
    assert_eq!(stream.notify_credit_above(limit), Ok(()));
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    to_client(
        &mut pair,
        &[Frame::MaxStreamData {
            id: a,
            max: varint(limit + 1_000),
        }],
    );
    let conn = pair.client.conn_mut();
    assert_eq!(
        conn.stream(a).unwrap().credit_limit(),
        limit + 1_000,
        "the raise arrived"
    );
    let ready = edges(conn);
    assert!(
        ready
            .iter()
            .all(|(_, edge)| *edge != StreamReady::CreditRaised),
        "the reset disarmed the credit value: {ready:?}"
    );
}

#[test]
fn a_reset_after_reset_at_sends_reset_stream_with_the_first_code_and_final_size() {
    let (_, mut pair) = handshake(both_take_reset_stream_at().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let a = pair.client.conn_mut().open_stream(Dir::Uni, ORDER).unwrap();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.send(&mut Bytes::from(pattern(10_000))), Ok(10_000));
    pair.step();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    let final_size = stream.sent_end();
    let code = AppCode::from_u32(9);
    assert_eq!(stream.reset_at(code, 4_000), Ok(()));
    // The RESET_STREAM_AT goes out, and then the application drops the reliable bytes too.
    let after = pair.client.sent.len();
    pair.step();
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.reset(AppCode::from_u32(5)), Ok(()));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let sent = sent_frames(&pair.client, after);
    assert!(
        sent.contains(&Sent::ResetStreamAt {
            id: a,
            code: 9,
            final_size,
            reliable_size: 4_000
        }),
        "{sent:?}"
    );
    assert!(
        sent.contains(&Sent::ResetStream {
            id: a,
            code: 9,
            final_size
        }),
        "{sent:?}"
    );
    assert_eq!(local_close(pair.server.conn_mut()), None);
    assert_eq!(
        server.edges_of(a)[server.edges_of(a).len() - 2..],
        [StreamReady::Reset { code, final_size }, StreamReady::Closed]
    );
    assert_eq!(client.edges_of(a), [StreamReady::Closed]);
}

/// Returns a setup whose two sides advertise reset_stream_at and whose client holds the
/// RESET_STREAM that answers a STOP_SENDING.
fn both_take_reset_stream_at_client_holds() -> Setup {
    Setup {
        client_transport: config(|c| c.reset_stream_at(true).hold_stop_sending_reset(true)),
        server_transport: config(|c| c.reset_stream_at(true)),
        ..Setup::default()
    }
}

#[test]
fn a_stop_sending_after_reset_at_is_answered_at_once_with_reset_stream_and_the_first_code() {
    let (_, mut pair) = handshake(both_take_reset_stream_at_client_holds().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let a = pair.client.conn_mut().open_stream(Dir::Bi, ORDER).unwrap();
    client.write(a, pattern(10_000), false);
    let until = pair.now + RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let mut stream = pair.server.conn_mut().stream(a).unwrap();
    assert_eq!(stream.stop_sending(AppCode::from_u32(6)), Ok(()));
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    let final_size = stream.sent_end();
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 4_000), Ok(()));
    let after = pair.client.sent.len();
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let sent = sent_frames(&pair.client, after);
    assert!(
        sent.contains(&Sent::ResetStream {
            id: a,
            code: 9,
            final_size
        }),
        "{sent:?}"
    );
    assert_eq!(local_close(pair.server.conn_mut()), None);
    let code = AppCode::from_u32(6);
    assert!(client.edges_of(a).contains(&StreamReady::Stopped { code }));
    assert_eq!(
        send_state(&pair.client, a),
        Some(SendState::ResetRecvd {
            code: AppCode::from_u32(9),
            final_size
        })
    );
}

#[test]
fn reset_at_answers_a_held_stop_sending_with_reset_stream_and_its_code() {
    let (_, mut pair) = handshake(both_take_reset_stream_at_client_holds().pair());
    let (mut client, mut server) = (App::default(), App::default());
    let a = pair.client.conn_mut().open_stream(Dir::Bi, ORDER).unwrap();
    client.write(a, pattern(3_000), false);
    let until = pair.now + RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let mut stream = pair.server.conn_mut().stream(a).unwrap();
    assert_eq!(stream.stop_sending(AppCode::from_u32(6)), Ok(()));
    let after = pair.client.sent.len();
    let until = pair.now + RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let code = AppCode::from_u32(6);
    assert!(client.edges_of(a).contains(&StreamReady::Stopped { code }));
    // The peer asked to stop, so the bytes are dropped whatever reliable size the reset names.
    let mut stream = pair.client.conn_mut().stream(a).unwrap();
    assert_eq!(stream.reset_at(AppCode::from_u32(9), 1_000), Ok(()));
    let until = pair.now + 4 * RTT;
    run_apps(&mut pair, until, &mut client, &mut server);
    let sent = sent_frames(&pair.client, after);
    assert!(
        sent.contains(&Sent::ResetStream {
            id: a,
            code: 9,
            final_size: 3_000
        }),
        "{sent:?}"
    );
    assert!(!sent.iter().any(|f| matches!(f, Sent::ResetStreamAt { .. })));
}

#[test]
fn stopping_a_receive_half_with_a_pending_reset_stream_at_delivers_the_reset_at_once() {
    let (_, mut pair) = handshake(server_takes_reset_stream_at().pair());
    let mut forge = ToServer::new(&pair);
    let a = client_bidi(0);
    forge.send(
        &mut pair,
        &[stream_frame(a, 0, 5, false), reset_at(7, 20, 10)],
    );
    let server = pair.server.conn_mut();
    assert_eq!(
        edges(server),
        [(a, StreamReady::Opened), (a, StreamReady::Readable)]
    );
    let mut stream = server.stream(a).unwrap();
    assert_eq!(stream.stop_sending(AppCode::from_u32(6)), Ok(()));
    assert_eq!(
        edges(pair.server.conn_mut()),
        [(
            a,
            StreamReady::Reset {
                code: AppCode::from_u32(7),
                final_size: 20
            }
        )]
    );
}
