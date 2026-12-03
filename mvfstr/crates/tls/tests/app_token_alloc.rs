/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A server writes its app token without growing a buffer. A global allocator counts every
//! allocation and reallocation on each test's thread, and the binary holds only these tests.

use std::alloc::GlobalAlloc;
use std::alloc::Layout;
use std::alloc::System;
use std::cell::Cell;
use std::net::IpAddr;
use std::time::Duration;

use mvfstr_tls::app_token::AppToken;
use mvfstr_tls::app_token::TicketInputs;
use mvfstr_tls::app_token::TicketParams;
use mvfstr_tls::app_token::server_app_token;
use mvfstr_wire::ReceiveTimestampParameters;
use mvfstr_wire::TransportParameters;
use mvfstr_wire::VarInt;
use mvfstr_wire::Version;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static REALLOCATIONS: Cell<usize> = const { Cell::new(0) };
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
        REALLOCATIONS.with(|n| n.set(n.get() + 1));
        // SAFETY: `ptr` came from `System.alloc` with this `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Returns `f`'s result and the allocations and reallocations it made on this thread.
fn counted<T>(f: impl FnOnce() -> T) -> (T, (usize, usize)) {
    let counts = || (ALLOCATIONS.with(Cell::get), REALLOCATIONS.with(Cell::get));
    let before = counts();
    let result = f();
    let after = counts();
    (result, (after.0 - before.0, after.1 - before.1))
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("test addresses parse")
}

/// Encodes the transport parameters a server with `params` advertises.
fn server_params(params: &TicketParams) -> Vec<u8> {
    let varint = |value| VarInt::from_u64(value).expect("test parameters fit a varint");
    let encoded = TransportParameters {
        max_idle_timeout: varint(params.idle_timeout_ms),
        max_udp_payload_size: varint(params.max_udp_payload_size),
        initial_max_data: varint(params.initial_max_data),
        initial_max_stream_data_bidi_local: varint(params.initial_max_stream_data_bidi_local),
        initial_max_stream_data_bidi_remote: varint(params.initial_max_stream_data_bidi_remote),
        initial_max_stream_data_uni: varint(params.initial_max_stream_data_uni),
        initial_max_streams_bidi: varint(params.initial_max_streams_bidi),
        initial_max_streams_uni: varint(params.initial_max_streams_uni),
        receive_timestamps: ReceiveTimestampParameters {
            extended_ack_features: (params.extended_ack_features != 0)
                .then(|| varint(u64::from(params.extended_ack_features))),
            ..ReceiveTimestampParameters::default()
        },
        ..TransportParameters::default()
    };
    let mut out = Vec::new();
    encoded.encode(&mut out).expect("test parameters encode");
    out
}

/// A connection at handshake done, and the token its ticket should carry.
struct Case {
    name: &'static str,
    params: TicketParams,
    version: Version,
    sources: Vec<IpAddr>,
    peer: IpAddr,
    bdp: u64,
    srtt: Duration,
    expected: AppToken,
}

fn cases() -> Vec<Case> {
    let typical = TicketParams {
        idle_timeout_ms: 60_000,
        max_udp_payload_size: 1500,
        initial_max_data: 10 << 20,
        initial_max_stream_data_bidi_local: 1 << 20,
        initial_max_stream_data_bidi_remote: 1 << 20,
        initial_max_stream_data_uni: 1 << 20,
        initial_max_streams_bidi: 100,
        initial_max_streams_uni: 100,
        ..TicketParams::default()
    };
    let max = VarInt::MAX.into_inner();
    let largest = TicketParams {
        idle_timeout_ms: max,
        max_udp_payload_size: max,
        initial_max_data: max,
        initial_max_stream_data_bidi_local: max,
        initial_max_stream_data_bidi_remote: max,
        initial_max_stream_data_uni: max,
        initial_max_streams_bidi: 1 << 60,
        initial_max_streams_uni: 1 << 60,
        extended_ack_features: u8::MAX,
        ..TicketParams::default()
    };
    let alias = Version(0xface_b003);
    let experimental = Version(0xface_b00e);
    let [a, b, c] = [ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3")];
    let v6: Vec<IpAddr> = (1..=4).map(|i| ip(&format!("2001:db8::{i}"))).collect();
    let token = |params, source_addresses, version| AppToken {
        params,
        source_addresses,
        version,
        app_params: Vec::new(),
    };
    vec![
        Case {
            name: "version 1, nothing resumed, no RTT sample",
            params: typical,
            version: Version::V1,
            sources: Vec::new(),
            peer: a,
            bdp: 0,
            srtt: Duration::ZERO,
            expected: token(typical, vec![a], Version::V1),
        },
        Case {
            name: "an alias version with both hints, from a third address",
            params: typical,
            version: alias,
            sources: vec![a, b],
            peer: c,
            bdp: 1 << 20,
            srtt: Duration::from_micros(25_900),
            expected: token(
                TicketParams {
                    cwnd_hint_bytes: Some(1 << 20),
                    rtt_hint_ms: Some(25),
                    ..typical
                },
                vec![a, b, c],
                alias,
            ),
        },
        Case {
            name: "a client back at the oldest of three addresses",
            params: typical,
            version: Version::V1,
            sources: vec![a, b, c],
            peer: a,
            bdp: 0,
            srtt: Duration::from_millis(3),
            expected: token(
                TicketParams {
                    rtt_hint_ms: Some(3),
                    ..typical
                },
                vec![b, c, a],
                Version::V1,
            ),
        },
        Case {
            name: "the longest token: every value at its largest, three IPv6 addresses and a fourth",
            params: largest,
            version: experimental,
            sources: v6[..3].to_vec(),
            peer: v6[3],
            bdp: u64::MAX,
            srtt: Duration::from_secs(u64::MAX),
            expected: token(
                TicketParams {
                    cwnd_hint_bytes: Some(max),
                    rtt_hint_ms: Some(max),
                    ..largest
                },
                v6[1..].to_vec(),
                experimental,
            ),
        },
    ]
}

#[test]
fn server_app_token_writes_the_token_and_its_addresses_without_growing_either() {
    for case in cases() {
        let server_params = server_params(&case.params);
        let mut expected = Vec::new();
        case.expected.encode(&mut expected).expect("tokens encode");
        let inputs = TicketInputs {
            server_params: &server_params,
            version: case.version,
            sources: &case.sources,
            peer: case.peer,
            bdp: case.bdp,
            udp_send_packet_len: 1452,
            init_cwnd_packets: 10,
            srtt: case.srtt,
        };

        let (params, decoding) = counted(|| TicketParams::from_transport_params(&server_params));
        assert_eq!(params, Some(case.params), "{}", case.name);
        let (token, writing) = counted(|| server_app_token(&inputs));
        assert_eq!(token, Some(expected), "{}", case.name);
        // Beyond decoding the server's parameters, which it does first: one allocation for the
        // source addresses and one for the token, and no reallocation.
        let own = (writing.0 - decoding.0, writing.1 - decoding.1);
        assert_eq!(own, (2, 0), "{}: allocations and reallocations", case.name);
    }
}
