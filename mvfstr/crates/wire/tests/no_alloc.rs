/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Writing and parsing packets does not allocate. A global allocator counts every allocation on
//! each test's thread, and the binary holds only these tests.

use std::alloc::GlobalAlloc;
use std::alloc::Layout;
use std::alloc::System;
use std::cell::Cell;

use bytes::Bytes;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::EcnCounts;
use mvfstr_wire::Frame;
use mvfstr_wire::Frames;
use mvfstr_wire::Header;
use mvfstr_wire::HeaderSpec;
use mvfstr_wire::PacketType;
use mvfstr_wire::PacketWriter;
use mvfstr_wire::Packets;
use mvfstr_wire::SCONE_NO_ADVICE;
use mvfstr_wire::StreamId;
use mvfstr_wire::TimestampRules;
use mvfstr_wire::VarInt;
use mvfstr_wire::Version;
use mvfstr_wire::encode_scone;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract, which `System` shares.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System.alloc` with this `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        // SAFETY: `ptr` came from `System.alloc` with this `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn v(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap()
}

#[test]
fn writing_and_parsing_coalesced_packets_does_not_allocate() {
    let dcid = ConnectionId::new(&[0xd0; 8]).unwrap();
    let scid = ConnectionId::new(&[0x5c; 8]).unwrap();
    let data = Bytes::from(vec![0x33_u8; 4000]);
    let ranges: Vec<_> = (0..50_u64)
        .map(|i| 9000 - i * 10 - 5..=9000 - i * 10)
        .collect();
    let mut slot = vec![0u8; 1500];
    let before = ALLOCATIONS.with(Cell::get);

    let spec = HeaderSpec::Handshake {
        version: Version::V1,
        dcid,
        scid,
    };
    let mut w = PacketWriter::new(&mut slot[..600], spec, 3, 1, 16).unwrap();
    let ecn = EcnCounts {
        ect0: v(1),
        ect1: v(2),
        ce: v(3),
    };
    w.ack(
        ranges[0].clone(),
        ranges[1..].iter().cloned(),
        v(9),
        Some(ecn),
    )
    .unwrap();
    w.frame(&Frame::Crypto {
        offset: v(0),
        data: &data[..300],
    })
    .unwrap();
    let handshake_len = w.finish().len;
    let spec = HeaderSpec::OneRtt {
        dcid,
        spin: false,
        key_phase: false,
    };
    let mut w = PacketWriter::new(&mut slot[handshake_len..], spec, 1000, 2, 16).unwrap();
    w.frame(&Frame::MaxData(v(1 << 20))).unwrap();
    // The type, the stream ID and a 2-byte Length leave the rest of the packet for data.
    let len = w.remaining() - 4;
    w.frame(&Frame::Stream {
        id: StreamId::from(v(4)),
        offset: v(0),
        data: &data[..len],
        fin: false,
    })
    .unwrap();
    assert_eq!(w.remaining(), 0);
    let one_rtt_len = w.finish().len;

    let mut frames = 0;
    for packet in Packets::new(&slot[..handshake_len + one_rtt_len], 8) {
        let (start, Header::Protected(header)) = packet.unwrap() else {
            panic!("expected protected packets");
        };
        // Header protection is not applied, so the first byte still holds the PN length.
        let pn_len = usize::from(slot[start] & 0x03) + 1;
        let payload_start = start + header.pn_offset() + pn_len;
        let payload = &slot[payload_start..start + header.packet_len() - 16];
        for frame in Frames::new(payload) {
            if let Frame::Ack(ack) = frame.unwrap() {
                frames += ack.ranges().count();
            }
            frames += 1;
        }
    }

    assert_eq!(ALLOCATIONS.with(Cell::get) - before, 0);
    assert!(frames > 3);
}

/// mvfst's ACK forms: ACK_RECEIVE_TIMESTAMPS; ACK_EXTENDED with ECN counts and timestamps; and
/// the draft-02 form without and with ECN counts. Each is followed by a PING.
const ACK_FORMS: [&[u8]; 4] = [
    &[
        0x40, 0xb0, 0x20, 0x0a, 0x01, 0x05, 0x00, 0x02, 0x1f, 0x43, 0xe8, 0x02, 0x01, 0x03, 0x41,
        0x2c, 0x14, 0x1e, 0x00, 0x01, 0x07, 0x01,
    ],
    &[
        0x40, 0xb1, 0x20, 0x0a, 0x00, 0x05, 0x03, 0x01, 0x02, 0x03, 0x1f, 0x43, 0xe8, 0x01, 0x01,
        0x02, 0x05, 0x06, 0x01,
    ],
    &[
        0x83, 0x17, 0x83, 0x07, 0x32, 0x04, 0x00, 0x0a, 0x02, 0x00, 0x02, 0x47, 0xd0, 0x0f, 0x07,
        0x00, 0x01,
    ],
    &[
        0x83, 0x17, 0x83, 0x08, 0x32, 0x04, 0x00, 0x0a, 0x05, 0x00, 0x01, 0x01, 0x01, 0x01, 0x40,
        0x64, 0x01,
    ],
];

#[test]
fn decoding_mvfsts_ack_forms_and_walking_their_timestamps_does_not_allocate() {
    let rules = TimestampRules {
        exponent: 3,
        max: 10,
        first_outstanding: Some(0),
    };
    let before = ALLOCATIONS.with(Cell::get);
    let mut seen = 0;
    for payload in ACK_FORMS {
        for frame in Frames::new(payload) {
            let Frame::Ack(ack) = frame.unwrap() else {
                continue;
            };
            seen += ack.ranges().count();
            ack.check_timestamps(rules.exponent, rules.max).unwrap();
            for pair in ack.receive_timestamps(rules) {
                pair.unwrap();
                seen += 1;
            }
            if let Some(section) = ack.timestamps() {
                seen += section.ranges().flat_map(|range| range.deltas()).count();
            }
        }
    }
    assert_eq!(ALLOCATIONS.with(Cell::get) - before, 0);
    assert!(seen > 20, "{seen}");
}

#[test]
fn writing_and_parsing_a_scone_packet_does_not_allocate() {
    let dcid = ConnectionId::new(&[0xd0; 8]).unwrap();
    let scid = ConnectionId::new(&[0x5c; 8]).unwrap();
    let mut slot = [0u8; 1200];
    let before = ALLOCATIONS.with(Cell::get);

    let scone_len = encode_scone(&mut slot, SCONE_NO_ADVICE, &dcid, &scid).unwrap();
    let spec = HeaderSpec::OneRtt {
        dcid,
        spin: false,
        key_phase: false,
    };
    let mut w = PacketWriter::new(&mut slot[scone_len..], spec, 7, 1, 16).unwrap();
    w.frame(&Frame::Ping).unwrap();
    let one_rtt_len = w.finish().len;
    let mut seen = [None; 2];
    for (packet, seen) in Packets::new(&slot[..scone_len + one_rtt_len], 8).zip(&mut seen) {
        *seen = Some(match packet.unwrap() {
            (offset, Header::Scone(header)) => (offset, header.rate(), None),
            (offset, Header::Protected(header)) => (offset, 0, Some(header.ty())),
            (_, other) => panic!("unexpected {other:?}"),
        });
    }

    assert_eq!(ALLOCATIONS.with(Cell::get) - before, 0);
    assert_eq!(
        seen,
        [
            Some((0, 0x7f, None)),
            Some((scone_len, 0, Some(PacketType::OneRtt)))
        ]
    );
}
