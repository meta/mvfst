/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of mvfst's ACK forms that carry receive timestamps or extended ACK features (0xB0,
//! 0xB1, 0x03178307 and 0x03178308): a connection takes the forms its config advertises as ACKs,
//! closes on the rest with the frame's own type, and never writes them.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use mvfstr_wire::AckForm;
use mvfstr_wire::Dir;
use mvfstr_wire::Frame;
use mvfstr_wire::Frames;
use mvfstr_wire::ReceiveTimestampParameters;
use mvfstr_wire::TransportErrorCode;
use mvfstr_wire::VarInt;

use super::Connection;
use super::counter_tests::server_ping;
use super::stream_tests::App;
use super::stream_tests::ORDER;
use super::stream_tests::pattern;
use super::stream_tests::run_apps;
use super::tests::Forge;
use super::tests::LIMIT;
use super::tests::client_addr;
use super::tests::deliver;
use super::tests::handshake;
use super::tests::local_close;
use super::tests::open_own_one_rtt;
use super::tests::start;
use crate::ReceiveTimestamps;
use crate::TimestampRequest;
use crate::TransportConfig;
use crate::recovery::Space;
use crate::testing::Loss;
use crate::testing::Pair;
use crate::testing::fixtures::Setup;
use crate::testing::forge_one_rtt;

const FEE: TransportErrorCode = TransportErrorCode::FRAME_ENCODING_ERROR;
const PV: TransportErrorCode = TransportErrorCode::PROTOCOL_VIOLATION;

/// The code and frame type of a connection's CONNECTION_CLOSE.
type Close = Option<(TransportErrorCode, Option<VarInt>)>;

/// One timestamp range: its Gap (legacy) or Delta Largest Acknowledged (draft-02), then its
/// deltas.
pub(super) type TimestampRange<'a> = (u64, &'a [u64]);

/// Every form that carries more than an ACK's fields, extended ACK with both features.
pub(super) const FORMS: [AckForm; 4] = [
    AckForm::ReceiveTimestamps,
    AckForm::Extended { features: 3 },
    AckForm::Draft02,
    AckForm::Draft02Ecn,
];

/// Every setting on, as production's VIPs have them (both layouts, 30 per ACK at exponent 0),
/// plus both extended ACK features.
pub(super) fn everything() -> ReceiveTimestamps {
    ReceiveTimestamps {
        legacy: true,
        ietf: true,
        request: Some(TimestampRequest {
            max: 30,
            exponent: 0,
        }),
        extended_ack_features: 3,
    }
}

pub(super) fn advertising(timestamps: ReceiveTimestamps) -> Arc<TransportConfig> {
    TransportConfig::builder()
        .receive_timestamps(timestamps)
        .build()
        .expect("a transport config")
}

/// Returns the frame type of `form`, with `ecn` for a plain ACK.
pub(super) fn type_of(form: AckForm, ecn: bool) -> u64 {
    match form {
        AckForm::Plain => 0x02 | u64::from(ecn),
        AckForm::ReceiveTimestamps => 0xb0,
        AckForm::Extended { .. } => 0xb1,
        AckForm::Draft02 => 0x0317_8307,
        AckForm::Draft02Ecn => 0x0317_8308,
    }
}

fn close_type(form: AckForm) -> Option<VarInt> {
    Some(VarInt::from_u64(type_of(form, false)).unwrap())
}

/// Returns whether `form` carries ECN counts.
pub(super) fn has_ecn(form: AckForm) -> bool {
    match form {
        AckForm::Extended { features } => features & AckForm::ECN_COUNTS != 0,
        AckForm::Draft02Ecn => true,
        _ => false,
    }
}

/// Returns the frame of `form` acknowledging `acked`, with an ACK Delay of 0, ECN counts of 1, 2
/// and 3 where the form has them, and `ranges` as its timestamp ranges where it has those. The
/// legacy section's Latest Received Packet Number is `acked`'s end and its time delta 0. The
/// fields are those of mvfst's layouts (`Decode.cpp`'s `decodeAckFrame`,
/// `decodeReceiveTimestampsInAck`, `decodeAckExtendedFrame` and
/// `decodeDraft02ReceiveTimestampsInAck`).
pub(super) fn frame(
    form: AckForm,
    acked: &RangeInclusive<u64>,
    ranges: &[TimestampRange<'_>],
) -> Vec<u8> {
    frame_of(form, std::slice::from_ref(acked), ranges)
}

/// Returns the frame of `form` that [`frame`] returns, acknowledging the ranges `acked`, largest
/// first, which its Gap and ACK Range Length fields encode (RFC 9000, Section 19.3.1).
pub(super) fn frame_of(
    form: AckForm,
    acked: &[RangeInclusive<u64>],
    ranges: &[TimestampRange<'_>],
) -> Vec<u8> {
    let largest = *acked[0].end();
    let mut fields = vec![
        type_of(form, false),
        largest,
        0,
        acked.len() as u64 - 1,
        largest - acked[0].start(),
    ];
    for pair in acked.windows(2) {
        fields.extend([
            pair[0].start() - pair[1].end() - 2,
            pair[1].end() - pair[1].start(),
        ]);
    }
    let section = |fields: &mut Vec<u64>, legacy: bool| {
        if legacy {
            fields.extend([largest, 0]);
        }
        fields.push(ranges.len() as u64);
        for (offset, deltas) in ranges {
            fields.extend([*offset, deltas.len() as u64]);
            fields.extend(*deltas);
        }
    };
    match form {
        AckForm::Plain => {}
        AckForm::ReceiveTimestamps => section(&mut fields, true),
        AckForm::Extended { features } => {
            fields.push(features.into());
            if has_ecn(form) {
                fields.extend([1, 2, 3]);
            }
            if features & AckForm::RECEIVE_TIMESTAMPS != 0 {
                section(&mut fields, true);
            }
        }
        AckForm::Draft02 => section(&mut fields, false),
        AckForm::Draft02Ecn => {
            fields.extend([1, 2, 3]);
            section(&mut fields, false);
        }
    }
    encode(&fields)
}

/// Returns the ACK, or ACK_ECN with the ECN counts of [`frame`] if `ecn`, with the fields of
/// [`frame`]'s ACK.
pub(super) fn plain(acked: &RangeInclusive<u64>, ecn: bool) -> Vec<u8> {
    let largest = *acked.end();
    let mut fields = vec![
        type_of(AckForm::Plain, ecn),
        largest,
        0,
        0,
        largest - acked.start(),
    ];
    if ecn {
        fields.extend([1, 2, 3]);
    }
    encode(&fields)
}

fn encode(fields: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    for &field in fields {
        let value = VarInt::from_u64(field).expect("a field that fits a varint");
        let at = out.len();
        out.resize(at + value.encoded_size(), 0);
        value.encode(&mut out[at..]).expect("room for the field");
    }
    out
}

/// A server past its handshake, whose config advertises `timestamps`, with five PING packets in
/// flight, `sent`.
pub(super) struct Server {
    pub(super) pair: Pair,
    pub(super) sent: RangeInclusive<u64>,
    /// How far past the client's next packet number the next forged packet goes.
    ahead: u64,
}

impl Server {
    pub(super) fn new(timestamps: ReceiveTimestamps) -> Self {
        let setup = Setup {
            server_transport: advertising(timestamps),
            ..Setup::default()
        };
        let (_, mut pair) = handshake(setup.pair());
        let quiet = pair.now + Duration::from_millis(500);
        pair.run(quiet);
        let now = pair.now;
        let first = server_ping(&mut pair, now);
        let last = (1..5).fold(first, |_, _| server_ping(&mut pair, now));
        assert_eq!(last, first + 4);
        Self {
            pair,
            sent: first..=last,
            ahead: 0,
        }
    }

    pub(super) fn server(&mut self) -> &mut Connection {
        self.pair.server.conn_mut()
    }

    /// Hands the server, 1 ms after it sent its PINGs, a 1-RTT packet from the client holding
    /// `frame`, and returns the close the server then reports, if any.
    pub(super) fn receive(&mut self, frame: &[u8]) -> Close {
        let packet = forge_one_rtt(self.pair.client.conn(), self.ahead, frame);
        self.ahead += 1;
        let now = self.pair.now + Duration::from_millis(1);
        let server = self.pair.server.conn_mut();
        assert_eq!(deliver(server, now, client_addr(), packet).packets, 1);
        local_close(server)
    }

    /// Returns the numbers of the server's 1-RTT packets that are outstanding.
    pub(super) fn outstanding(&self) -> Vec<u64> {
        let recovery = &self.pair.server.conn().recovery;
        recovery
            .space(Space::Data)
            .outstanding()
            .map(|packet| packet.pn)
            .collect()
    }
}

/// Three timestamps on the top three packets acknowledged.
const THREE: [TimestampRange<'static>; 1] = [(0, &[1_000, 10, 10])];

#[test]
fn a_form_its_config_did_not_advertise_is_a_protocol_violation_naming_its_type() {
    let request = |max| Some(TimestampRequest { max, exponent: 0 });
    let cases = [
        (
            "legacy off",
            AckForm::ReceiveTimestamps,
            ReceiveTimestamps {
                legacy: false,
                ..everything()
            },
        ),
        (
            "legacy without a request",
            AckForm::ReceiveTimestamps,
            ReceiveTimestamps {
                request: None,
                ..everything()
            },
        ),
        (
            "a mask of 0",
            AckForm::Extended { features: 0 },
            ReceiveTimestamps {
                extended_ack_features: 0,
                ..everything()
            },
        ),
        (
            "IETF off",
            AckForm::Draft02,
            ReceiveTimestamps {
                ietf: false,
                ..everything()
            },
        ),
        (
            "IETF off",
            AckForm::Draft02Ecn,
            ReceiveTimestamps {
                ietf: false,
                ..everything()
            },
        ),
        (
            "IETF without a request",
            AckForm::Draft02,
            ReceiveTimestamps {
                request: None,
                ..everything()
            },
        ),
        (
            "IETF without a request",
            AckForm::Draft02Ecn,
            ReceiveTimestamps {
                request: None,
                ..everything()
            },
        ),
        (
            "a max of 0",
            AckForm::Draft02,
            ReceiveTimestamps {
                request: request(0),
                ..everything()
            },
        ),
        (
            "a max of 0",
            AckForm::Draft02Ecn,
            ReceiveTimestamps {
                request: request(0),
                ..everything()
            },
        ),
    ];
    for (name, form, timestamps) in cases {
        // A timestamp past a max of 0 is a frame encoding error first, as on mvfst.
        let ranges: &[TimestampRange<'_>] = if name == "a max of 0" { &[] } else { &THREE };
        let mut refused = Server::new(timestamps);
        let bytes = frame(form, &refused.sent.clone(), ranges);
        assert_eq!(
            refused.receive(&bytes),
            Some((PV, close_type(form))),
            "{name}: {form:?}"
        );
        let mut advertised = Server::new(everything());
        let bytes = frame(form, &advertised.sent.clone(), ranges);
        assert_eq!(
            advertised.receive(&bytes),
            None,
            "{name}: {form:?}, advertised"
        );
        assert_eq!(
            advertised.outstanding(),
            [],
            "{name}: {form:?} acknowledges as an ACK"
        );
    }
}

#[test]
fn a_config_that_advertises_nothing_refuses_every_form() {
    let features = |features| AckForm::Extended { features };
    let cases = [
        (AckForm::ReceiveTimestamps, PV),
        (features(0), PV),
        // A feature bit outside the mask is a frame encoding error first.
        (features(1), FEE),
        (features(2), FEE),
        (features(3), FEE),
        (AckForm::Draft02, PV),
        (AckForm::Draft02Ecn, PV),
    ];
    for (form, code) in cases {
        let mut server = Server::new(ReceiveTimestamps::default());
        let bytes = frame(form, &server.sent.clone(), &THREE);
        assert_eq!(
            server.receive(&bytes),
            Some((code, close_type(form))),
            "{form:?}"
        );
    }
}

#[test]
fn a_malformed_form_that_was_not_advertised_is_a_frame_encoding_error() {
    // Unrequested legacy deltas scale by 3, and an unrequested draft-02 frame holds at most 256.
    let overflow: &[u64] = &[1 << 60];
    let many = [1; 257];
    let cases: [(AckForm, &[TimestampRange<'_>]); 2] = [
        (AckForm::ReceiveTimestamps, &[(0, overflow)]),
        (AckForm::Draft02, &[(0, &many)]),
    ];
    for (form, ranges) in cases {
        let mut server = Server::new(ReceiveTimestamps::default());
        let bytes = frame(form, &server.sent.clone(), ranges);
        assert_eq!(
            server.receive(&bytes),
            Some((FEE, close_type(form))),
            "{form:?}"
        );
    }
}

#[test]
fn a_malformed_form_that_was_advertised_is_a_frame_encoding_error_naming_its_type() {
    let at = |max, exponent| ReceiveTimestamps {
        request: Some(TimestampRequest { max, exponent }),
        ..everything()
    };
    // Every server here sends the same packet numbers.
    let largest = *Server::new(everything()).sent.end();
    let ones = [1; 5];
    // Deltas from Largest Acknowledged for every packet down to packet 0, and one more.
    let past_0 = [vec![1_000], vec![1; largest as usize + 1]].concat();
    // Each case: its name, config and form, the malformed ranges, and its well-formed twin's.
    let cases: [(
        &str,
        ReceiveTimestamps,
        AckForm,
        &[TimestampRange<'_>],
        &[TimestampRange<'_>],
    ); 7] = [
        (
            "bit 0x02 when the mask is 0x01",
            ReceiveTimestamps {
                extended_ack_features: 1,
                ..everything()
            },
            AckForm::Extended { features: 2 },
            &THREE,
            &[],
        ),
        (
            "a delta that overflows at exponent 20",
            at(30, 20),
            AckForm::ReceiveTimestamps,
            &[(0, &[1 << 43])],
            &[(0, &[(1 << 43) - 1])],
        ),
        (
            "a draft-02 total of 11 when 10 were requested",
            at(10, 0),
            AckForm::Draft02,
            &[(0, &[100, 1, 1, 1, 1]), (0, &[50, 1, 1, 1, 1, 1])],
            &[(0, &[100, 1, 1, 1, 1]), (0, &ones)],
        ),
        (
            "Delta Largest Acknowledged above Largest Acknowledged",
            everything(),
            AckForm::Draft02,
            &[(largest + 1, &[1])],
            &[(largest, &[1])],
        ),
        (
            "a draft-02 range that passes packet 0",
            everything(),
            AckForm::Draft02,
            &[(0, &past_0)],
            &[(0, &past_0[..past_0.len() - 1])],
        ),
        (
            "a delta above the previous timestamp",
            everything(),
            AckForm::Draft02Ecn,
            &[(0, &[5, 6])],
            &[(0, &[6, 5])],
        ),
        (
            "a delta above the previous timestamp in the next range",
            everything(),
            AckForm::Draft02,
            &[(0, &[5]), (3, &[6])],
            &[(0, &[6]), (3, &[5])],
        ),
    ];
    for (name, timestamps, form, bad, good) in cases {
        let mut server = Server::new(timestamps);
        assert_eq!(*server.sent.end(), largest);
        let bytes = frame(form, &server.sent.clone(), bad);
        assert_eq!(
            server.receive(&bytes),
            Some((FEE, close_type(form))),
            "{name}"
        );
        let twin = match form {
            AckForm::Extended { .. } => AckForm::Extended { features: 1 },
            _ => form,
        };
        let mut server = Server::new(timestamps);
        let bytes = frame(twin, &server.sent.clone(), good);
        assert_eq!(server.receive(&bytes), None, "{name}: the twin");
        assert_eq!(server.outstanding(), [], "{name}: the twin acknowledges");
    }
}

#[test]
fn negative_request_values_from_a_vip_are_taken_as_mvfst_takes_them() {
    // mvfst sign-extends a VIP's `i16` values to 64 bits, and narrows the exponent to 8 bits when
    // it scales deltas: -253 scales by 3, so a delta of 2^60 overflows and 2^60 - 1 does not. A
    // max of -1 allows every timestamp, and the draft-02 forms are accepted with it, as on mvfst,
    // though their max parameter is left out.
    let widened = |value: i16| i64::from(value) as u64;
    let timestamps = ReceiveTimestamps {
        request: Some(TimestampRequest {
            max: widened(-1),
            exponent: widened(-253),
        }),
        ..everything()
    };
    for form in FORMS {
        let mut server = Server::new(timestamps);
        let bytes = frame(form, &server.sent.clone(), &[(0, &[1 << 60])]);
        assert_eq!(
            server.receive(&bytes),
            Some((FEE, close_type(form))),
            "{form:?}"
        );
        let mut server = Server::new(timestamps);
        let bytes = frame(form, &server.sent.clone(), &[(0, &[(1 << 60) - 1])]);
        assert_eq!(server.receive(&bytes), None, "{form:?}: the twin");
        assert_eq!(server.outstanding(), [], "{form:?}: the twin acknowledges");
    }
}

/// Returns a pair whose server advertises `timestamps` and whose client's Finished was lost, so
/// the server's Handshake packets are in flight and the client still holds its Handshake keys.
pub(super) fn held_finished(timestamps: ReceiveTimestamps) -> Pair {
    let setup = Setup {
        server_transport: advertising(timestamps),
        ..Setup::default()
    };
    let mut config = setup.pair();
    config.to_server.loss = Loss::Drop(vec![1]);
    let (epoch, mut pair) = start(config);
    assert!(pair.run_until(epoch + LIMIT, |pair| pair.to_server.lost() == 1));
    pair
}

/// Returns the numbers of the server's Handshake packets in flight in `pair`.
pub(super) fn handshake_in_flight(pair: &Pair) -> RangeInclusive<u64> {
    let sent = pair.server.conn().recovery.space(Space::Handshake);
    let pns: Vec<u64> = sent.outstanding().map(|packet| packet.pn).collect();
    pns[0]..=pns[pns.len() - 1]
}

/// Hands the server of `pair` a Handshake packet from the client holding `frame`, and returns
/// the close the server then reports, if any.
pub(super) fn handshake_packet(pair: &mut Pair, frame: &[u8]) -> Close {
    let client = pair.client.conn();
    let pn = client.recovery.space(Space::Handshake).next_pn() + 10;
    let mut forge = Forge::of(client, Space::Handshake, pn, &[]);
    forge.raw = frame;
    let packet = forge.seal(client);
    let now = pair.now;
    let server = pair.server.conn_mut();
    assert_eq!(deliver(server, now, client_addr(), packet).packets, 1);
    local_close(server)
}

#[test]
fn advertised_legacy_and_extended_acks_in_a_handshake_packet_acknowledge_as_acks() {
    for form in [
        AckForm::ReceiveTimestamps,
        AckForm::Extended { features: 3 },
    ] {
        let mut pair = held_finished(everything());
        let acked = handshake_in_flight(&pair);
        assert_eq!(
            handshake_packet(&mut pair, &frame(form, &acked, &THREE)),
            None,
            "{form:?}"
        );
        let sent = pair.server.conn().recovery.space(Space::Handshake);
        assert_eq!(sent.largest_acked(), Some(*acked.end()), "{form:?}");
        assert_eq!(sent.outstanding().count(), 0, "{form:?}");
    }
}

#[test]
fn a_draft_02_ack_in_a_handshake_packet_is_a_frame_encoding_error_naming_its_type() {
    for form in [AckForm::Draft02, AckForm::Draft02Ecn] {
        let mut pair = held_finished(everything());
        let acked = handshake_in_flight(&pair);
        let close = handshake_packet(&mut pair, &frame(form, &acked, &THREE));
        assert_eq!(close, Some((FEE, close_type(form))), "{form:?}");
    }
}

#[test]
fn every_form_in_a_0rtt_packet_is_a_protocol_violation_naming_its_type() {
    let setup = Setup {
        server_transport: advertising(everything()),
        early_data: true,
        ..Setup::default()
    };
    let config = setup.pair();
    for form in FORMS {
        // Each resumption uses up the session ticket of the connection before it.
        let (_, mut ticketed) = handshake(config.clone());
        let quiet = ticketed.now + Duration::from_millis(200);
        ticketed.run(quiet);
        let (epoch, mut pair) = start(config.clone());
        let bytes = frame(form, &(0..=0), &THREE);
        let client = pair.client.conn();
        let pn = client.recovery.space(Space::Data).next_pn() + 10;
        let mut forge = Forge::zero_rtt(client, pn, &[]);
        forge.raw = &bytes;
        let packet = forge.seal(client);
        assert!(pair.run_until(epoch + LIMIT, |pair| {
            pair.server.conn.as_ref().is_some_and(|server| {
                server
                    .early
                    .as_ref()
                    .is_some_and(|early| early.keys.is_some())
            })
        }));
        let now = pair.now;
        let server = pair.server.conn_mut();
        deliver(server, now, client_addr(), packet);
        assert_eq!(
            local_close(server),
            Some((PV, close_type(form))),
            "{form:?}"
        );
    }
}

#[test]
fn a_server_writes_only_plain_acks_to_a_client_that_asks_for_every_form() {
    let transport = advertising(everything());
    let setup = Setup {
        server_transport: transport.clone(),
        client_transport: transport,
        ..Setup::default()
    };
    let (_, mut pair) = handshake(setup.pair());
    let peer = pair.server.conn().handshake.peer_params.as_ref().unwrap();
    let int = |value| Some(VarInt::from_u32(value));
    assert_eq!(
        peer.decoded.receive_timestamps,
        ReceiveTimestampParameters {
            enabled: int(1),
            max_per_ack: int(30),
            exponent: int(0),
            draft02_max_per_ack: int(30),
            draft02_exponent: int(0),
            extended_ack_features: int(3),
        },
        "the client asks for every form"
    );
    let (mut client, mut server) = (App::default(), App::default());
    let id = pair.client.conn_mut().open_stream(Dir::Bi, ORDER).unwrap();
    // The server acknowledges each receive batch of the client's bursts.
    let data = pattern(1_000_000);
    client.write(id, data.clone(), true);
    let until = pair.now + Duration::from_secs(5);
    run_apps(&mut pair, until, &mut client, &mut server);
    assert_eq!(server.data.get(&id), Some(&data));
    let conn = pair.server.conn();
    let mut types = BTreeSet::new();
    let mut acks = 0;
    for (_, datagram) in &pair.server.sent {
        for plaintext in open_own_one_rtt(conn, &datagram.data) {
            for frame in Frames::new(&plaintext) {
                if let Frame::Ack(ack) = frame.unwrap() {
                    types.insert(ack.frame_type().into_inner());
                    acks += 1;
                }
            }
        }
    }
    assert!(acks > 20, "{acks} ACKs");
    assert!(types.is_subset(&BTreeSet::from([0x02, 0x03])), "{types:x?}");
}
