/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the forwarding between the workers of a forward-only group: server drivers of one
//! group in the lab, each on an address of its own and issuing version 2 connection IDs that name
//! it, and a client driver, all on one lab worker. A datagram that reaches the wrong worker is
//! injected at that worker's address.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use mvfstr_io::Backend;
use mvfstr_proto::CidLayout;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConnKey;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::Ecn;
use mvfstr_proto::Endpoint;
use mvfstr_proto::EndpointConfig;
use mvfstr_proto::InlineSealer;
use mvfstr_proto::Inputs;
use mvfstr_proto::MvfstV2Fields;
use mvfstr_proto::NewConnectionGate;
use mvfstr_proto::PacketDrop;
use mvfstr_proto::Random;
use mvfstr_proto::RxMeta;
use mvfstr_proto::RxTime;
use mvfstr_proto::TxLimits;
use mvfstr_proto::testing::VecSink;
use rustls::pki_types::ServerName;
use rustls::pki_types::UnixTime;

use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::EndpointStats;
use crate::StatsDelta;
use crate::Steering;
use crate::lab::Arrival;
use crate::lab::Bulk;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::Probe;
use crate::lab::lab_configs;
use crate::lab::nth_socket;
use crate::lab::transport;
use crate::tests::zero_rtt_like;
use crate::turn::Limits;
use crate::turn::MIN_INITIAL_DATAGRAM;
use crate::turn::Mark;
use crate::wake::Shared;

type Handle = EndpointHandle<LabApp, MemBackend>;

/// The host ID of the servers' connection IDs.
const HOST_ID: u32 = 0x12_3456;

/// Returns the lab address of worker `index`.
fn addr(index: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 443 + index))
}

/// The workers of one forward-only group and a client driver on one lab worker.
struct Group {
    lab: Lab,
    group: Arc<Steering>,
    /// The drivers of the workers started, by worker index.
    workers: Vec<Option<Handle>>,
    /// Each started worker's task in the lab.
    tasks: Vec<Option<usize>>,
    /// The probes of each worker's server sessions, in accept order.
    sessions: Vec<Rc<RefCell<Vec<Rc<Probe>>>>>,
    client: Handle,
    client_config: Arc<ClientConfig>,
    /// The client driver's endpoint config.
    endpoint: Arc<EndpointConfig>,
}

impl Group {
    /// Starts every worker of a forward-only group of `count`, worker `i` with `limits(i)`.
    fn new(count: u16, limits: impl Fn(u16) -> Limits) -> Self {
        Self::with_workers(count, &(0..count).collect::<Vec<_>>(), limits)
    }

    /// Starts the workers `started` of a forward-only group of `count`, worker `i` with
    /// `limits(i)`; the rest of the group has no driver.
    fn with_workers(count: u16, started: &[u16], limits: impl Fn(u16) -> Limits) -> Self {
        let lab = Lab::new();
        let (client_config, server_config, endpoint) = lab_configs();
        let server_endpoint = endpoint
            .to_builder()
            .cid_layout(CidLayout::MvfstV2 {
                host_id: HOST_ID,
                prev_host_id: 0,
                process: false,
            })
            .build()
            .expect("an endpoint config");
        let options = MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        };
        let group = Steering::forward_only(count);
        let mut workers: Vec<Option<Handle>> = (0..count).map(|_| None).collect();
        let mut tasks = vec![None; usize::from(count)];
        let sessions: Vec<Rc<RefCell<Vec<Rc<Probe>>>>> =
            (0..count).map(|_| Rc::default()).collect();
        for &index in started {
            let net = lab.net.clone();
            let accepted = Rc::clone(&sessions[usize::from(index)]);
            let app = LabApp::new(&lab.net, move |_, options| {
                options.transport = Some(transport(false));
                let (session, probe) = Bulk::new(&net, 0, Some(0));
                accepted.borrow_mut().push(probe);
                session
            });
            let socket = MemBackend::bind(addr(index), &options).expect("the lab binds");
            let worker = EndpointDriver::builder(Arc::clone(&server_endpoint), app)
                .serve(socket, Arc::clone(&server_config))
                .worker(index, count)
                .steering(Arc::clone(&group))
                .limits(limits(index))
                .backend_options(options.clone())
                .host_timers(Lab::timers())
                .spawn(lab.ctx())
                .expect("the worker starts");
            workers[usize::from(index)] = Some(worker);
            tasks[usize::from(index)] = Some(lab.last_spawned());
        }
        let client = EndpointDriver::builder(Arc::clone(&endpoint), LabApp::client(&lab.net))
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        Self {
            lab,
            group,
            workers,
            tasks,
            sessions,
            client,
            client_config,
            endpoint,
        }
    }

    fn worker(&self, index: u16) -> &Handle {
        self.workers[usize::from(index)]
            .as_ref()
            .expect("the worker started")
    }

    fn task(&self, index: u16) -> usize {
        self.tasks[usize::from(index)].expect("the worker started")
    }

    /// Opens a connection to worker `index` and runs until it is established at both ends.
    /// Returns the probes of the client's session, whose streams carry 100 bytes each, and of the
    /// server's.
    fn establish(&self, index: u16) -> (Rc<Probe>, Rc<Probe>) {
        let (session, client) = Bulk::new(&self.lab.net, 0, Some(100));
        self.client
            .connect(
                addr(index),
                ServerName::try_from("localhost").expect("a name"),
                Arc::clone(&self.client_config),
                ConnOptions {
                    transport: Some(transport(false)),
                },
                session,
            )
            .expect("the client connects");
        let sessions = Rc::clone(&self.sessions[usize::from(index)]);
        let n = sessions.borrow().len();
        let probe = Rc::clone(&client);
        self.lab.run_until(|| {
            probe.connected.get()
                && sessions
                    .borrow()
                    .get(n)
                    .is_some_and(|server| server.connected.get())
        });
        let server = Rc::clone(&sessions.borrow()[n]);
        (client, server)
    }

    /// Returns a 1-RTT datagram that `client`, connected to worker `index`, sends it on a new
    /// stream, which that worker has not received.
    fn one_rtt(&self, index: u16, client: &Probe) -> Arrival {
        self.lab.net.hold(addr(index));
        client.open_streams(1);
        self.lab.settle_except(Some(self.task(index)));
        self.lab
            .net
            .take_held()
            .into_iter()
            .find(|arrival| arrival.data[0] & 0x80 == 0)
            .expect("the client sends a 1-RTT datagram")
    }
}

impl Group {
    /// Returns the datagram of the first Initial of a client, run by the test rather than the
    /// client driver, whose first destination connection ID is `dcid`.
    fn client_initial_to(&self, dcid: [u8; 8]) -> Vec<u8> {
        let now = self.lab.net.now();
        let mut endpoint = Endpoint::new(Arc::clone(&self.endpoint), None);
        let mut rng = Choosing(dcid);
        let mut inputs = Inputs {
            now,
            unix_now: UnixTime::now(),
            rng: &mut rng,
        };
        let key = ConnKey {
            index: 0,
            generation: 0,
        };
        let mut conn = endpoint
            .connect(
                &mut inputs,
                key,
                addr(0),
                ServerName::try_from("localhost").expect("a name"),
                &self.client_config,
                ConnOptions::default(),
            )
            .expect("a client connection");
        let mut sink = VecSink::new(1500);
        let limits = TxLimits {
            now,
            max_segments: 1,
            max_datagram: 1500,
            max_bytes: u32::MAX,
            epoch: None,
        };
        conn.poll_transmit(&limits, &mut sink, &mut InlineSealer, None);
        let initial = sink.take().swap_remove(0).data;
        assert_eq!(initial[6..14], dcid, "the Initial carries the chosen ID");
        initial
    }
}

/// A random source that gives the same eight bytes wherever eight are asked for, so that a client
/// endpoint picks them as its first destination connection ID.
struct Choosing([u8; 8]);

impl Random for Choosing {
    fn fill(&mut self, dest: &mut [u8]) {
        dest.chunks_mut(8)
            .for_each(|chunk| chunk.copy_from_slice(&self.0[..chunk.len()]));
    }
}

/// Takes `handle`'s stats into a new delta.
fn take(handle: &Handle) -> StatsDelta {
    let mut delta = StatsDelta::default();
    handle.take_stats(&mut delta);
    delta
}

/// Returns the receive metadata of `arrival` as it reaches a socket at `now`.
fn meta_of(arrival: &Arrival, now: Instant) -> RxMeta {
    RxMeta {
        src: arrival.src,
        dst_ip: None,
        ecn: Ecn::NotEct,
        ttl: None,
        stride: u16::try_from(arrival.data.len()).expect("a datagram"),
        rx_time: RxTime::at(now),
    }
}

/// Returns a version 1 Initial of 1,200 bytes from the `n`-th lab socket for an unknown
/// connection ID, with a payload that is not encrypted: it routes as a connection attempt, and
/// its packet fails to open.
fn forged_initial(n: u16) -> Arrival {
    forged_initial_to(n, [1; 8])
}

/// Returns [`forged_initial`]`(n)` with `dcid` as its destination connection ID.
fn forged_initial_to(n: u16, dcid: [u8; 8]) -> Arrival {
    let mut data = vec![0xc0, 0, 0, 0, 1, 8];
    data.extend_from_slice(&dcid);
    data.extend_from_slice(&[8, 2, 2, 2, 2, 2, 2, 2, 2, 0]);
    let rest = u16::try_from(1200 - data.len() - 2).expect("the length fits two bytes");
    data.extend_from_slice(&(0x4000 | rest).to_be_bytes());
    data.resize(1200, 0);
    Arrival {
        src: nth_socket(n),
        stride: 1200,
        data,
    }
}

/// Returns a version 2 connection ID of the servers' host that names worker `worker` and that no
/// connection has.
fn naming(worker: u8) -> [u8; 8] {
    let cid = MvfstV2Fields {
        host_id: HOST_ID,
        worker,
        process: false,
    }
    .encode([0, 0, 0, 0, 0, 0, 7, 8]);
    <[u8; 8]>::try_from(cid.as_slice()).expect("a version 2 ID takes 8 bytes")
}

/// Returns the addresses of the connection attempts that worker `index` took up after its first
/// `marks` record marks.
fn accepted_after(group: &Group, index: u16, marks: usize) -> Vec<SocketAddr> {
    group.worker(index).tx_record().marks[marks..]
        .iter()
        .filter_map(|mark| match mark {
            Mark::Accept(from) => Some(*from),
            _ => None,
        })
        .collect()
}

/// Returns limits whose inbox, and queue of waiting Initials, take `datagrams` datagrams of at
/// most 1,200 bytes.
fn room_for(datagrams: usize) -> Limits {
    Limits {
        waiting_initial_bytes: datagrams * MIN_INITIAL_DATAGRAM,
        ..Limits::default()
    }
}

#[test]
fn a_full_inbox_drops_what_does_not_fit_and_neither_worker_resets_it() {
    let group = Group::new(2, |index| match index {
        1 => room_for(2),
        _ => Limits::default(),
    });
    let (client, _) = group.establish(1);
    let datagram = group.one_rtt(1, &client);
    // Five copies reach worker 0 in one batch while worker 1 does not run.
    for _ in 0..5 {
        group.lab.net.inject(addr(0), datagram.clone());
    }
    group.lab.settle_except(Some(group.task(1)));
    let stats = group.worker(0).stats();
    assert_eq!(
        (stats.forwarded_out, stats.forward_dropped),
        (2, 3),
        "two fit worker 1's inbox: {stats:?}"
    );

    group.lab.settle();
    assert_eq!(group.worker(1).stats().forwarded_in, 2);
    let (zero, one) = (take(group.worker(0)), take(group.worker(1)));
    assert_eq!(
        (
            zero.counters.forwarded_out,
            zero.counters.forward_dropped,
            one.counters.forwarded_in
        ),
        (2, 3, 2)
    );
    assert_eq!(
        (
            zero.counters.stateless_resets,
            one.counters.stateless_resets
        ),
        (0, 0),
        "no reset leaves either worker"
    );
}

#[test]
fn a_forwarded_datagram_that_names_a_third_worker_is_dropped_not_forwarded_again() {
    // Worker 0 has no driver; the test forwards from its place in the group.
    let group = Group::with_workers(3, &[1, 2], |_| Limits::default());
    let (client, _) = group.establish(2);
    let datagram = group.one_rtt(2, &client);
    let zero = group
        .group
        .join(0, Arc::new(Shared::default()), None, 1 << 20);
    assert!(
        zero.forward(1, &meta_of(&datagram, group.lab.net.now()), &datagram.data),
        "worker 1 takes a datagram for worker 2's connection"
    );
    group.lab.settle();
    let (one, two) = (group.worker(1).stats(), group.worker(2).stats());
    assert_eq!(
        (one.forwarded_in, one.forward_dropped, one.forwarded_out),
        (1, 1, 0),
        "worker 1 drops it: {one:?}"
    );
    assert_eq!(two.forwarded_in, 0, "worker 2 never gets it: {two:?}");
}

#[test]
fn a_forwarded_datagram_is_delivered_in_the_turn_it_is_taken_while_initials_wait() {
    let group = Group::new(2, |index| match index {
        1 => Limits {
            handshakes: 1,
            ..Limits::default()
        },
        _ => Limits::default(),
    });
    let (client, server) = group.establish(1);
    let datagram = group.one_rtt(1, &client);
    // Worker 1 reads twelve Initials in its next poll's first turn: it takes up one and keeps the
    // rest, then takes up one in each of the poll's three further turns, so eight still wait.
    for n in 0..12 {
        group.lab.net.inject(addr(1), forged_initial(100 + n));
    }
    assert!(group.lab.poll(group.task(1)));
    group.lab.net.inject(addr(0), datagram);
    assert!(group.lab.poll(group.task(0)));
    assert_eq!(group.worker(0).stats().forwarded_out, 1);

    let received = server.received.get();
    let marks = group.worker(1).tx_record().marks.len();
    assert!(group.lab.poll(group.task(1)));
    let attempts = group.worker(1).tx_record().marks[marks..]
        .iter()
        .filter(|mark| matches!(mark, Mark::Accept(_)))
        .count();
    assert_eq!(
        server.received.get(),
        received + 100,
        "the poll delivers the stream bytes the forwarded datagram carries"
    );
    assert_eq!(
        attempts, 4,
        "the poll's four turns take up one attempt each, so Initials still wait"
    );
}

#[test]
fn a_burst_forwarded_in_one_turn_wakes_the_target_once() {
    const BURST: u64 = 64;
    let group = Group::new(2, |_| Limits::default());
    let (client, _) = group.establish(1);
    let datagram = group.one_rtt(1, &client);
    let before = [group.worker(0).stats(), group.worker(1).stats()];
    let woke = group.group.woke();
    // One receive takes up to 64 arrivals, so worker 0 routes the burst in one turn, while
    // worker 1 does not run.
    for _ in 0..BURST {
        group.lab.net.inject(addr(0), datagram.clone());
    }
    group.lab.settle_except(Some(group.task(1)));
    group.lab.settle();
    let after = [group.worker(0).stats(), group.worker(1).stats()];
    let wakes = group.group.woke() - woke;
    let delta = |index: usize, count: fn(&EndpointStats) -> u64| {
        count(&after[index]) - count(&before[index])
    };
    eprintln!(
        "a burst of {BURST} forwarded: {wakes} waking hand-offs; server_rx_batches {} on the \
         receiving worker and {} on the target; sendmmsg_calls {} and {}",
        delta(0, |stats| stats.server_rx_batches),
        delta(1, |stats| stats.server_rx_batches),
        delta(0, |stats| stats.sendmmsg_calls),
        delta(1, |stats| stats.sendmmsg_calls),
    );
    assert_eq!(
        (
            delta(0, |stats| stats.forwarded_out),
            delta(1, |stats| stats.forwarded_in)
        ),
        (BURST, BURST)
    );
    assert_eq!(
        wakes, 1,
        "the hand-offs after the first find a wake pending"
    );
}

#[test]
fn a_forwarded_initial_waits_for_a_connection_attempt_and_counts_once_as_a_client_initial() {
    let group = Group::new(2, |index| match index {
        1 => Limits {
            handshakes: 1,
            ..Limits::default()
        },
        _ => Limits::default(),
    });
    // Worker 1 takes up four of twelve Initials in its first poll, one in each turn, and keeps
    // eight waiting. The counts below start after that poll.
    for n in 0..12 {
        group.lab.net.inject(addr(1), forged_initial(100 + n));
    }
    assert!(group.lab.poll(group.task(1)));
    let _ = (take(group.worker(0)), take(group.worker(1)));
    // A client chose an ID of this host that names worker 1, and its Initial reached worker 0.
    let initial = forged_initial_to(200, naming(1));
    let from = initial.src;
    group.lab.net.inject(addr(0), initial);
    assert!(group.lab.poll(group.task(0)));
    assert_eq!(group.worker(0).stats().forwarded_out, 1);

    let marks = group.worker(1).tx_record().marks.len();
    assert!(group.lab.poll(group.task(1)));
    assert_eq!(group.worker(1).stats().forwarded_in, 1);
    let accepted = accepted_after(&group, 1, marks);
    assert_eq!(
        accepted.len(),
        4,
        "the poll's four turns take up one attempt each: {accepted:?}"
    );
    assert!(
        !accepted.contains(&from),
        "the forwarded Initial waits behind the Initials kept before it: {accepted:?}"
    );

    group.lab.settle();
    let accepted = accepted_after(&group, 1, marks);
    assert_eq!(
        accepted.last(),
        Some(&from),
        "worker 1 takes it up last, once the turns' attempts reach it: {accepted:?}"
    );
    let initials = [take(group.worker(0)), take(group.worker(1))]
        .map(|delta| delta.counters.initials.iter().sum::<u64>());
    assert_eq!(
        initials,
        [1, 0],
        "only worker 0, whose socket received it, counts the client Initial"
    );
}

/// A new connection gate that lets every client in and notes whom it is asked about.
struct Noting(Arc<Mutex<Vec<SocketAddr>>>);

impl NewConnectionGate for Noting {
    fn rejects(&self, client: SocketAddr) -> bool {
        self.0
            .lock()
            .expect("no test thread panicked holding it")
            .push(client);
        false
    }
}

#[test]
fn a_forwarded_initial_is_asked_about_once_on_the_worker_it_waits_on() {
    let group = Group::new(2, |_| Limits::default());
    let asked = Arc::default();
    for index in 0..2 {
        group
            .worker(index)
            .set_new_connection_gate(Some(Box::new(Noting(Arc::clone(&asked)))));
    }
    // A client chose an ID of this host that names worker 1, and its Initial reached worker 0.
    let initial = forged_initial_to(200, naming(1));
    let from = initial.src;
    group.lab.net.inject(addr(0), initial);
    group.lab.settle();
    assert_eq!(group.worker(1).stats().forwarded_in, 1);
    assert_eq!(
        accepted_after(&group, 1, 0),
        [from],
        "worker 1 takes the attempt up after it waited there"
    );
    assert_eq!(
        *asked.lock().unwrap(),
        [from],
        "worker 1 asks once, as the Initial joins its queue, and worker 0 not at all"
    );
}

#[test]
fn a_forwarded_short_header_for_no_connection_of_its_worker_gets_that_workers_reset() {
    let group = Group::new(2, |_| Limits::default());
    let mut data = vec![0x55; 1200];
    data[0] = 0x40;
    data[1..9].copy_from_slice(&naming(1));
    let from = nth_socket(300);
    group.lab.net.hold(from);
    group.lab.net.inject(
        addr(0),
        Arrival {
            src: from,
            stride: 1200,
            data,
        },
    );
    group.lab.settle();
    let (zero, one) = (take(group.worker(0)), take(group.worker(1)));
    assert_eq!(
        (
            zero.counters.forwarded_out,
            zero.counters.stateless_resets,
            one.counters.forwarded_in,
            one.counters.stateless_resets
        ),
        (1, 0, 1, 1),
        "worker 0 forwards it without a reset, and worker 1 resets it"
    );
    let replies: Vec<SocketAddr> = group
        .lab
        .net
        .take_held()
        .iter()
        .map(|arrival| arrival.src)
        .collect();
    assert_eq!(replies, [addr(1)], "the reset leaves worker 1's socket");
}

#[test]
fn a_forwarded_0rtt_packet_for_no_connection_is_buffered_on_its_worker_and_replayed_there() {
    let group = Group::new(2, |_| Limits::default());
    // A client chose an ID of this host that names worker 1, and its 0-RTT packet, then its
    // Initial, reached worker 0.
    let initial = group.client_initial_to(naming(1));
    for data in [zero_rtt_like(&initial), initial] {
        group.lab.net.inject(
            addr(0),
            Arrival {
                src: nth_socket(200),
                stride: u16::try_from(data.len()).expect("a datagram"),
                data,
            },
        );
        group.lab.settle();
    }
    assert_eq!(
        group.sessions[1].borrow().len(),
        1,
        "worker 1 accepts the connection"
    );
    let (zero, one) = (take(group.worker(0)), take(group.worker(1)));
    assert_eq!(
        (
            zero.counters.forwarded_out,
            one.counters.forwarded_in,
            one.counters.forward_dropped
        ),
        (2, 2, 0),
        "worker 0 forwards both packets to worker 1"
    );
    assert_eq!(
        (
            zero.counters.zero_rtt_buffered,
            one.counters.zero_rtt_buffered
        ),
        (0, 1),
        "worker 1 buffers the 0-RTT packet"
    );
    assert_eq!(
        one.counters.drops[PacketDrop::DecryptionError0Rtt.index()],
        1,
        "and replays it into the connection the Initial creates"
    );
    assert_eq!(
        (
            zero.counters.connection_not_found,
            one.counters.connection_not_found
        ),
        (0, 0),
        "neither worker counts the 0-RTT packet as for no connection"
    );
    let initials = [zero, one].map(|delta| delta.counters.initials.iter().sum::<u64>());
    assert_eq!(
        initials,
        [1, 0],
        "only worker 0, whose socket received it, counts the client Initial"
    );
}
