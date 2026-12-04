/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A census of what one poll of a server driver allocates on a warmed bulk connection in the lab.
//! A global allocator counts the allocations and reallocations of a thread only while a census on
//! that thread is switched on, and the lab's sockets pause the count while they run, so the census
//! counts the driver, the protocol core, the runtime and the session, and not the lab network.
//! Only the test target that links statically and sets `cfg(counting_allocator)` builds this
//! module.

use std::alloc::GlobalAlloc;
use std::alloc::Layout;
use std::alloc::System;
use std::cell::Cell;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use mvfstr_io::Backend;
use mvfstr_proto::ConnOptions;
use rustls::pki_types::ServerName;

use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::lab::Bulk;
use crate::lab::Costs;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::NetEvent;
use crate::lab::SERVER;
use crate::lab::lab_configs;
use crate::lab::transport;

/// The stream bytes the client receives before the census.
const WARM_UP: u64 = 16 << 20;

/// What each datagram that a flush sends costs on the lab clock. A full congestion window takes
/// half a round trip to send, so the window limits what the server has in flight, and ACKs free
/// space in it before it drains.
const FLUSH: Duration = Duration::from_micros(1);

thread_local! {
    /// Whether this thread's allocations count.
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    /// This thread's allocations and reallocations while they counted.
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

/// Counts one allocation or reallocation if this thread's count is on.
fn counted() {
    if COUNTING.with(Cell::get) {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
    }
}

struct Counting;

#[expect(unsafe_code, reason = "a global allocator implements an unsafe trait")]
// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        counted();
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract, which `System` shares.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System.alloc` with this `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        counted();
        // SAFETY: `ptr` came from `System.alloc` with this `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Runs `f` with this thread's count on; returns what `f` returns and the allocations and
/// reallocations it made outside paused spans.
fn count<R>(f: impl FnOnce() -> R) -> (R, u64) {
    let before = ALLOCATIONS.with(Cell::get);
    COUNTING.set(true);
    let out = f();
    COUNTING.set(false);
    (out, ALLOCATIONS.with(Cell::get) - before)
}

/// Pauses this thread's count until the guard drops.
pub(crate) fn pause() -> Pause {
    Pause(COUNTING.replace(false))
}

/// A paused count, which resumes when this drops if it was on.
#[must_use = "the count resumes as soon as the guard drops"]
pub(crate) struct Pause(bool);

impl Drop for Pause {
    fn drop(&mut self) {
        COUNTING.set(self.0);
    }
}

#[test]
fn the_allocator_counts_only_while_the_count_is_on_and_not_paused() {
    let uncounted = || {
        let before = ALLOCATIONS.with(Cell::get);
        black_box(Vec::<u8>::with_capacity(10));
        ALLOCATIONS.with(Cell::get) - before
    };
    assert_eq!(uncounted(), 0, "an allocation before the count");
    let ((), allocations) = count(|| {
        let mut grown: Vec<u8> = black_box(Vec::with_capacity(10));
        grown.reserve_exact(100);
        {
            let _paused = pause();
            black_box(Vec::<u8>::with_capacity(10));
        }
        black_box(Box::new(1u64));
    });
    assert_eq!(
        allocations, 3,
        "an allocation, a reallocation and an allocation after the pause"
    );
    assert_eq!(uncounted(), 0, "an allocation after the count");
}

/// What the counted server poll did.
struct Poll {
    turns: u64,
    received: usize,
    sent: usize,
    allocations: u64,
}

/// Counts one poll of a server driver on a warmed bulk connection, which receives the client's
/// ACKs and transmits. The server sends on one stream without end, with CUBIC, unpaced, and the
/// client reads all it receives; each datagram that a flush sends costs `flush` on the lab clock.
/// The warm-up runs the lab until the client has received [`WARM_UP`] bytes, by when the
/// congestion window is at its maximum and the connection's rings have grown to hold it. Then the
/// lab runs the client alone until the server is woken, and the census counts that poll, which
/// may run several turns.
fn count_a_warmed_bulk_server_poll(flush: Duration) -> Poll {
    let lab = Lab::new();
    lab.net.set_costs(Costs {
        flush,
        ..Costs::default()
    });
    let (client_config, server_config, endpoint) = lab_configs();
    let net = lab.net.clone();
    let app = LabApp::new(&lab.net, move |_, options| {
        options.transport = Some(transport(false));
        Bulk::new(&net, 1, None).0
    });
    let options = MemOptions {
        net: Some(lab.net.clone()),
        ..MemOptions::default()
    };
    let server: EndpointHandle<LabApp, MemBackend> =
        EndpointDriver::builder(Arc::clone(&endpoint), app)
            .serve(
                MemBackend::bind(SERVER, &options).expect("the lab binds"),
                server_config,
            )
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the server starts");
    let server_task = lab.last_spawned();
    let client: EndpointHandle<LabApp, MemBackend> =
        EndpointDriver::builder(endpoint, LabApp::client(&lab.net))
            .backend_options(MemOptions {
                net: Some(lab.net.clone()),
                ..MemOptions::default()
            })
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
    let (session, probe) = Bulk::new(&lab.net, 0, Some(0));
    client
        .connect(
            SERVER,
            ServerName::try_from("localhost").expect("a name"),
            client_config,
            ConnOptions {
                transport: Some(transport(false)),
            },
            session,
        )
        .expect("the client connects");
    lab.run_until(|| probe.received.get() >= WARM_UP);
    while !lab.queued(server_task) {
        lab.step();
    }

    lab.net.clear_events();
    let turns = server.stats().turns;
    let (polled, allocations) = count(|| lab.poll(server_task));
    assert!(polled, "the server was woken");
    let turns = server.stats().turns - turns;
    let received: usize = lab
        .net
        .events()
        .iter()
        .map(|event| match *event {
            NetEvent::Recv(addr, datagrams) if addr == SERVER => datagrams,
            _ => 0,
        })
        .sum();
    let sent: usize = lab
        .net
        .flushes()
        .iter()
        .filter(|flush| flush.addr == SERVER)
        .map(|flush| flush.datagrams())
        .sum();
    println!(
        "census: one server poll ran {turns} turns, received {received} datagrams, sent {sent} and \
         made {allocations} allocations"
    );
    assert!(turns > 0, "the poll runs a turn");
    assert!(received > 0, "the poll receives the client's ACKs");
    assert!(sent > 0, "the poll transmits");
    Poll {
        turns,
        received,
        sent,
        allocations,
    }
}

/// A poll of bulk send whose pipe stays full: each datagram that a flush sends costs [`FLUSH`].
#[test]
fn census_a_server_poll_of_warmed_bulk_send_allocates_nothing() {
    let poll = count_a_warmed_bulk_server_poll(FLUSH);
    assert_eq!(poll.allocations, 0, "a server poll of bulk send");
}

/// A poll of bulk send in a lab where flushes cost nothing, so that each round's flight leaves
/// at one instant and its ACKs arrive at one instant, and each round empties the Data space. The
/// sent-packet rings keep their capacity across these drains, because each comes less than a loss
/// delay plus a PTO period after the previous one.
#[test]
fn census_a_server_poll_of_bulk_send_whose_flights_drain_allocates_nothing() {
    let poll = count_a_warmed_bulk_server_poll(Duration::ZERO);
    assert_eq!(
        poll.allocations, 0,
        "a server poll of {} turns whose flights drain, which sent {} datagrams after receiving {}",
        poll.turns, poll.sent, poll.received
    );
}
