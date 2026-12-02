/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the in-process predecessor chain: server drivers in the lab bound to one address, as a
//! server rebound in process leaves its old driver beside the new one, and a client driver, all on
//! one lab worker. Drivers bound to one lab address share its inbox, as two descriptors of one
//! socket do.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mvfstr_io::Backend;
use mvfstr_proto::CidLayout;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::ConnectionId;
use mvfstr_proto::EndpointConfig;
use mvfstr_proto::ServerConfig;
use rustls::crypto::GetRandomFailed;
use rustls::crypto::SecureRandom;
use rustls::pki_types::ServerName;

use crate::ChainError;
use crate::EndpointDriver;
use crate::EndpointDriverBuilder;
use crate::EndpointHandle;
use crate::StatsBlock;
use crate::StatsDelta;
use crate::Steering;
use crate::WorkBudget;
use crate::chain::HOOK_CALLS;
use crate::lab::Arrival;
use crate::lab::Bulk;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::Probe;
use crate::lab::SERVER;
use crate::lab::lab_configs;
use crate::lab::nth_socket;
use crate::lab::transport;
use crate::test_support::configs_drawing_from;
use crate::turn::Limits;

type Handle = EndpointHandle<LabApp, MemBackend>;
type Builder = EndpointDriverBuilder<LabApp, MemBackend>;

/// The bytes of each request a client sends.
const REQUEST: usize = 1_000;

/// Takes `handle`'s QUIC stats since the last take.
fn take(handle: &Handle) -> StatsBlock {
    let mut delta = StatsDelta::default();
    handle.take_stats(&mut delta);
    delta.counters
}

/// A server driver, its task in the lab, and the probes of its sessions in accept order.
struct Server {
    handle: Handle,
    task: usize,
    sessions: Rc<RefCell<Vec<Rc<Probe>>>>,
}

/// A lab with a client driver, and the configs its server drivers start with.
struct Rebind {
    lab: Lab,
    options: MemOptions,
    client_config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    endpoint: Arc<EndpointConfig>,
    client: Handle,
}

impl Rebind {
    fn new() -> Self {
        Self::with_configs(lab_configs())
    }

    fn with_configs(
        (client_config, server_config, endpoint): (
            Arc<ClientConfig>,
            Arc<ServerConfig>,
            Arc<EndpointConfig>,
        ),
    ) -> Self {
        let lab = Lab::new();
        let options = MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        };
        let client = EndpointDriver::builder(Arc::clone(&endpoint), LabApp::client(&lab.net))
            .backend_options(options.clone())
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        Self {
            lab,
            options,
            client_config,
            server_config,
            endpoint,
            client,
        }
    }

    /// Starts a server driver on `addr` with `endpoint`, whose sessions send `len` bytes and the
    /// FIN on one stream once connected.
    fn serve_on(&self, addr: SocketAddr, endpoint: Arc<EndpointConfig>, len: usize) -> Server {
        self.serve_with(addr, endpoint, len, Limits::default())
    }

    /// Like [`serve_on`](Self::serve_on), with `limits`.
    fn serve_with(
        &self,
        addr: SocketAddr,
        endpoint: Arc<EndpointConfig>,
        len: usize,
        limits: Limits,
    ) -> Server {
        self.spawn(addr, endpoint, len, |builder| builder.limits(limits))
    }

    /// Like [`serve_on`](Self::serve_on), with the builder's other settings from `configure`.
    fn spawn(
        &self,
        addr: SocketAddr,
        endpoint: Arc<EndpointConfig>,
        len: usize,
        configure: impl FnOnce(Builder) -> Builder,
    ) -> Server {
        let net = self.lab.net.clone();
        let sessions: Rc<RefCell<Vec<Rc<Probe>>>> = Rc::default();
        let accepted = Rc::clone(&sessions);
        let app = LabApp::new(&self.lab.net, move |_, options| {
            options.transport = Some(transport(false));
            let (session, probe) = Bulk::new(&net, 1, Some(len));
            accepted.borrow_mut().push(probe);
            session
        });
        let socket = MemBackend::bind(addr, &self.options).expect("the lab binds");
        let builder = EndpointDriver::builder(endpoint, app)
            .serve(socket, Arc::clone(&self.server_config))
            .backend_options(self.options.clone())
            .host_timers(Lab::timers());
        let handle = configure(builder)
            .spawn(self.lab.ctx())
            .expect("the server starts");
        Server {
            handle,
            task: self.lab.last_spawned(),
            sessions,
        }
    }

    /// Starts a server driver on the server address with the lab's endpoint config.
    fn serve(&self, len: usize) -> Server {
        self.serve_on(SERVER, Arc::clone(&self.endpoint), len)
    }

    /// Opens a connection to the server address whose client reads all it receives and sends a
    /// request of [`REQUEST`] bytes on each stream it opens; returns the client session's probe.
    fn connect(&self) -> Rc<Probe> {
        let (session, probe) = Bulk::new(&self.lab.net, 0, Some(REQUEST));
        self.client
            .connect(
                SERVER,
                ServerName::try_from("localhost").expect("a name"),
                Arc::clone(&self.client_config),
                ConnOptions {
                    transport: Some(transport(false)),
                },
                session,
            )
            .expect("the client connects");
        probe
    }

    /// Runs the lab with `reader` woken and the drivers in `frozen` never polled, so `reader` is
    /// the only server driver that reads, until `done` holds and `tail` ms more have passed.
    fn run_on(
        &self,
        reader: &Server,
        frozen: &[&Server],
        tail: u32,
        mut done: impl FnMut() -> bool,
    ) {
        let frozen: Vec<usize> = frozen.iter().map(|server| server.task).collect();
        reader.handle.wake();
        let mut left = None;
        for _ in 0..10_000 {
            self.lab.settle_skipping(&frozen);
            left = match left {
                None if done() => Some(tail),
                Some(0) => return,
                left => left.map(|left: u32| left - 1),
            };
            self.lab.advance(Duration::from_millis(1));
        }
        panic!("the condition did not hold");
    }

    /// Returns the server connection IDs that each client connection may send to, in slot order.
    fn server_ids(&self) -> Vec<Vec<ConnectionId>> {
        let client = self.client.core().expect("the client runs");
        client.read_conns(|conn| {
            let ids = mvfstr_proto::testing::peer_cids(conn);
            ids.into_iter().map(|(_, cid)| cid).collect()
        })
    }

    /// Returns whether the client's connection in slot `n` holds a server ID besides the
    /// handshake's.
    fn issued(&self, n: usize) -> bool {
        self.server_ids().get(n).is_some_and(|ids| ids.len() > 1)
    }
}

/// A random source for the servers whose 8-byte draws, the connection IDs drawn for handshakes,
/// come from a script while it lasts, and whose 32-byte draws, among them the seed from which each
/// connection draws the IDs it issues, are all filled with one byte.
#[derive(Debug)]
struct Scripted {
    ids: Mutex<VecDeque<[u8; 8]>>,
    seed: AtomicU8,
}

impl Scripted {
    const fn new() -> Self {
        Self {
            ids: Mutex::new(VecDeque::new()),
            seed: AtomicU8::new(0),
        }
    }

    /// Answers the next 8-byte draws with `ids`.
    fn script(&self, ids: &[[u8; 8]]) {
        self.ids.lock().expect("the script").extend(ids);
    }

    /// Fills the 32-byte draws from now on with `byte`.
    fn seed(&self, byte: u8) {
        self.seed.store(byte, Ordering::SeqCst);
    }
}

impl SecureRandom for Scripted {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        if buf.len() == 32 {
            buf.fill(self.seed.load(Ordering::SeqCst));
            return Ok(());
        }
        if buf.len() == 8
            && let Some(id) = self.ids.lock().expect("the script").pop_front()
        {
            buf.copy_from_slice(&id);
            return Ok(());
        }
        mvfstr_crypto::default_provider().secure_random.fill(buf)
    }
}

#[test]
fn a_driver_links_only_while_unlinked_and_only_behind_the_newest_driver_of_its_address() {
    let rebind = Rebind::new();
    let (a, b, c) = (rebind.serve(0), rebind.serve(0), rebind.serve(0));
    let elsewhere = rebind.serve_on(
        SocketAddr::from(([127, 0, 0, 1], 444)),
        Arc::clone(&rebind.endpoint),
        0,
    );
    let (gone, aborted) = (rebind.serve(0), rebind.serve(0));
    rebind.lab.settle();
    gone.handle.abort();
    rebind.lab.settle();
    assert!(gone.handle.local_addr().is_none(), "the driver ended");
    aborted.handle.abort();

    assert_eq!(b.handle.set_predecessor(&b.handle), Err(ChainError::Itself));
    assert_eq!(
        b.handle.set_predecessor(&gone.handle),
        Err(ChainError::Stopped)
    );
    assert_eq!(
        b.handle.set_predecessor(&aborted.handle),
        Err(ChainError::Stopped)
    );
    assert_eq!(
        b.handle.set_predecessor(&elsewhere.handle),
        Err(ChainError::OtherAddress)
    );
    assert_eq!(
        b.handle.set_predecessor(&rebind.client),
        Err(ChainError::OtherAddress)
    );
    assert_eq!(b.handle.set_predecessor(&a.handle), Ok(()));
    assert_eq!(b.handle.set_predecessor(&a.handle), Err(ChainError::Linked));
    assert_eq!(a.handle.set_predecessor(&c.handle), Err(ChainError::Linked));
    assert_eq!(
        c.handle.set_predecessor(&a.handle),
        Err(ChainError::HasSuccessor)
    );
    assert_eq!(c.handle.set_predecessor(&b.handle), Ok(()));
}

#[test]
fn a_driver_refuses_a_successor_as_a_link_behind_it_would_without_linking() {
    let rebind = Rebind::new();
    let (a, b) = (rebind.serve(0), rebind.serve(0));
    let (gone, aborted) = (rebind.serve(0), rebind.serve(0));
    rebind.lab.settle();
    gone.handle.abort();
    rebind.lab.settle();
    assert!(gone.handle.local_addr().is_none(), "the driver ended");
    aborted.handle.abort();

    assert_eq!(gone.handle.accepts_successor(), Err(ChainError::Stopped));
    assert_eq!(aborted.handle.accepts_successor(), Err(ChainError::Stopped));
    assert_eq!(a.handle.accepts_successor(), Ok(()));
    assert_eq!(b.handle.set_predecessor(&a.handle), Ok(()));
    assert_eq!(a.handle.accepts_successor(), Err(ChainError::HasSuccessor));
    assert_eq!(b.handle.accepts_successor(), Ok(()));
    b.handle.unlink();
    assert_eq!(a.handle.accepts_successor(), Ok(()));
}

#[test]
fn connection_ids_stay_unique_across_the_chain_under_forced_collisions_both_ways() {
    static RANDOM: Scripted = Scripted::new();
    const X: [u8; 8] = [0x11; 8];
    const Y: [u8; 8] = [0x22; 8];
    const Z: [u8; 8] = [0x33; 8];
    let rebind = Rebind::with_configs(configs_drawing_from(&RANDOM));
    RANDOM.seed(0x5a);
    RANDOM.script(&[X, X, Y]);
    let a = rebind.serve(0);
    rebind.connect();
    rebind.run_on(&a, &[], 50, || rebind.issued(0));
    let b = rebind.serve(0);
    b.handle
        .set_predecessor(&a.handle)
        .expect("B links behind A");
    // B's handshake draws X, which A routes, and the first ID it issues is A's, from the same seed.
    rebind.connect();
    rebind.run_on(&b, &[&a], 50, || rebind.issued(1));
    // The ID A's new connection draws after its own is B's.
    rebind.connect();
    rebind.run_on(&a, &[&b], 50, || rebind.issued(2));
    let c = rebind.serve(0);
    c.handle
        .set_predecessor(&b.handle)
        .expect("C links behind B");
    // C's handshake draws X, which A routes, and A's next connection draws C's IDs.
    RANDOM.seed(0x6b);
    RANDOM.script(&[X, Z]);
    rebind.connect();
    rebind.run_on(&c, &[&a, &b], 50, || rebind.issued(3));
    rebind.connect();
    rebind.run_on(&a, &[&b, &c], 50, || rebind.issued(4));

    let ids = rebind.server_ids();
    let owners = ["A", "B", "A", "C", "A"];
    for i in 0..owners.len() {
        for j in i + 1..owners.len() {
            if owners[i] == owners[j] {
                continue;
            }
            let shared: Vec<_> = ids[i].iter().filter(|cid| ids[j].contains(cid)).collect();
            assert!(
                shared.is_empty(),
                "connection {i} on {} and connection {j} on {} were both sent {shared:?}",
                owners[i],
                owners[j]
            );
        }
    }
    let cid = |bytes: [u8; 8]| ConnectionId::new(&bytes).expect("an ID");
    assert!(
        ids[0].contains(&cid(X)) && ids[1].contains(&cid(Y)) && ids[3].contains(&cid(Z)),
        "the handshakes drew the scripted IDs: {ids:?}"
    );
}

#[test]
fn a_paused_predecessors_connections_finish_through_its_successor_where_new_ones_land() {
    const BODY: usize = 2_000_000;
    let rebind = Rebind::new();
    let a = rebind.serve(BODY);
    let old: Vec<Rc<Probe>> = (0..3).map(|_| rebind.connect()).collect();
    rebind
        .lab
        .run_until(|| old.iter().all(|client| client.received.get() > 0));
    assert!(
        old.iter().all(|client| client.finished.get() == 0),
        "the downloads are under way"
    );
    let b = rebind.serve(BODY);
    b.handle
        .set_predecessor(&a.handle)
        .expect("B links behind A");
    // B takes a new connection while A reads nothing, until its client sends only 1-RTT packets.
    let new = rebind.connect();
    rebind.run_on(&b, &[&a], 0, || new.confirmed.get());
    // A reads the request on B's connection, and hands it to B.
    rebind.lab.net.hold(SERVER);
    new.open_streams(1);
    rebind.lab.settle_skipping(&[a.task, b.task]);
    let held = rebind.lab.net.take_held();
    assert!(!held.is_empty(), "the client sent its request");
    for arrival in held {
        rebind.lab.net.inject(SERVER, arrival);
    }
    a.handle.wake();
    rebind.lab.poll(a.task);
    let mut a_stats = take(&a.handle);
    assert!(
        a_stats.routed_to_linked_worker > 0,
        "A handed B's datagrams to B: {a_stats:?}"
    );
    let served = Rc::clone(&b.sessions.borrow()[0]);
    rebind
        .lab
        .run_until(|| served.finished.get() == 1 && new.finished.get() == 1);

    a.handle.pause_reads();
    let batches = a.handle.stats().server_rx_batches;
    rebind.lab.run_until(|| {
        old.iter()
            .all(|client| client.finished.get() == 1 && client.received.get() == BODY as u64)
    });
    assert_eq!(
        a.handle.stats().server_rx_batches,
        batches,
        "a paused driver does not read"
    );
    let b_stats = take(&b.handle);
    assert!(
        b_stats.routed_to_linked_worker > 0,
        "B handed A's datagrams to A: {b_stats:?}"
    );
    let later = rebind.connect();
    rebind.lab.run_until(|| later.finished.get() == 1);
    assert_eq!(b.sessions.borrow().len(), 2, "the later connection is B's");
    assert_eq!(a.sessions.borrow().len(), 3);
    a_stats = take(&a.handle);
    assert_eq!(
        (
            a_stats.stateless_resets,
            b_stats.stateless_resets,
            take(&b.handle).stateless_resets
        ),
        (0, 0, 0),
        "neither driver reset the other's connections"
    );
    assert!(
        old.iter()
            .chain([&new, &later])
            .all(|client| !client.closed.get())
    );
}

#[test]
fn pausing_reads_asks_the_server_sockets_backend_to_stop_its_read_reports() {
    let rebind = Rebind::new();
    let a = rebind.serve(0);
    rebind.lab.settle();
    assert_eq!(rebind.lab.net.read_pauses(), 0);
    a.handle.pause_reads();
    assert_eq!(rebind.lab.net.read_pauses(), 1);
}

impl Rebind {
    /// Returns a 1-RTT datagram that `client` sends on a new stream, which no server driver has
    /// received.
    fn one_rtt(&self, client: &Probe) -> Arrival {
        self.lab.net.hold(SERVER);
        client.open_streams(1);
        self.lab.settle();
        let held = self.lab.net.take_held();
        let mut one_rtt = held
            .into_iter()
            .filter(|arrival| arrival.data[0] & 0x80 == 0);
        one_rtt.next().expect("the client sends a 1-RTT datagram")
    }

    /// Hands `count` copies of `arrival` to the server address, up to a receive batch at a time,
    /// settling the lab after each, with `frozen` never polled.
    fn flood(&self, arrival: &Arrival, count: usize, frozen: &[usize]) {
        for start in (0..count).step_by(64) {
            for _ in start..count.min(start + 64) {
                self.lab.net.inject(SERVER, arrival.clone());
            }
            self.lab.settle_skipping(frozen);
        }
    }
}

/// Returns server `a` with a confirmed connection, `b` linked behind it, `a`'s reads paused, and a
/// 1-RTT datagram of `a`'s connection.
fn paused_behind(rebind: &Rebind, a: &Server) -> (Server, Arrival) {
    let client = rebind.connect();
    rebind.lab.run_until(|| client.confirmed.get());
    let b = rebind.serve(0);
    b.handle
        .set_predecessor(&a.handle)
        .expect("B links behind A");
    a.handle.pause_reads();
    let datagram = rebind.one_rtt(&client);
    (b, datagram)
}

#[test]
fn a_warm_chain_inbox_allocates_nothing_per_datagram() {
    let rebind = Rebind::new();
    let a = rebind.serve(0);
    let (b, datagram) = paused_behind(&rebind, &a);
    let allocations = || a.handle.core().expect("A runs").chain_allocations();
    rebind.flood(&datagram, 64, &[]);
    let warm = allocations();
    rebind.flood(&datagram, 1_000, &[]);
    assert_eq!(
        allocations(),
        warm,
        "1,000 chained datagrams after 64 allocated"
    );
    assert!(take(&b.handle).routed_to_linked_worker >= 1_064);
}

#[test]
fn a_full_chain_inbox_drops_and_counts_what_does_not_fit_as_not_found() {
    let rebind = Rebind::new();
    let limits = Limits {
        waiting_initial_bytes: 3 * 1_200,
        ..Limits::default()
    };
    let a = rebind.serve_with(SERVER, Arc::clone(&rebind.endpoint), 0, limits);
    let (b, datagram) = paused_behind(&rebind, &a);
    take(&b.handle);
    // A is not polled, so its inbox holds what B hands it.
    rebind.flood(&datagram, 10, &[a.task]);
    let stats = take(&b.handle);
    assert_eq!(
        (
            stats.routed_to_linked_worker,
            stats.connection_not_found,
            stats.stateless_resets
        ),
        (3, 7, 0),
        "{stats:?}"
    );
}

impl Rebind {
    /// Runs every driver for `ms` milliseconds of the lab's clock.
    fn run_for(&self, ms: u32) {
        for _ in 0..ms {
            self.lab.settle();
            self.lab.advance(Duration::from_millis(1));
        }
    }
}

#[test]
fn an_initial_sent_again_during_a_rebind_goes_to_the_predecessor_that_holds_its_connection() {
    let rebind = Rebind::new();
    let a = rebind.serve(0);
    // A takes the client's first Initial, and its answer waits.
    rebind.lab.net.hold(nth_socket(0));
    let client = rebind.connect();
    rebind.lab.run_until(|| a.sessions.borrow().len() == 1);
    let b = rebind.serve(0);
    b.handle
        .set_predecessor(&a.handle)
        .expect("B links behind A");
    a.handle.pause_reads();
    // The client sends its Initial again, which only B reads.
    rebind.run_for(20);
    let routed = take(&b.handle).routed_to_linked_worker;
    assert_eq!(b.sessions.borrow().len(), 0, "B accepted the client again");
    assert!(routed > 0, "B handed the Initial to A");
    for arrival in rebind.lab.net.take_held() {
        rebind.lab.net.inject(nth_socket(0), arrival);
    }
    rebind.lab.run_until(|| client.confirmed.get());
    assert_eq!(a.sessions.borrow().len(), 1);
}

#[test]
fn a_waiting_initial_whose_connection_the_predecessor_took_since_goes_to_it() {
    let rebind = Rebind::new();
    let a = rebind.serve(0);
    let limits = Limits {
        handshakes: 1,
        ..Limits::default()
    };
    let b = rebind.serve_with(SERVER, Arc::clone(&rebind.endpoint), 0, limits);
    b.handle
        .set_predecessor(&a.handle)
        .expect("B links behind A");
    // B reads six first Initials at once. A poll's four turns accept one each, and two wait.
    rebind.lab.net.hold(SERVER);
    let clients: Vec<Rc<Probe>> = (0..6).map(|_| rebind.connect()).collect();
    rebind.lab.settle_skipping(&[a.task, b.task]);
    for arrival in rebind.lab.net.take_held() {
        rebind.lab.net.inject(SERVER, arrival);
    }
    b.handle.wake();
    rebind.lab.poll(b.task);
    assert_eq!((b.sessions.borrow().len(), b.handle.waiting().0), (4, 2));
    // A takes the waiting clients' Initials sent again, before B's next poll.
    a.handle.wake();
    for _ in 0..50 {
        rebind.lab.settle_skipping(&[b.task]);
        if a.sessions.borrow().len() == 2 {
            break;
        }
        rebind.lab.advance(Duration::from_millis(1));
    }
    assert_eq!(a.sessions.borrow().len(), 2, "A took the waiting clients");
    a.handle.pause_reads();
    take(&b.handle);
    b.handle.wake();
    rebind.lab.poll(b.task);
    assert_eq!(b.handle.waiting().0, 0, "B no longer keeps the Initials");
    assert!(take(&b.handle).routed_to_linked_worker >= 2);
    rebind
        .lab
        .run_until(|| clients.iter().all(|client| client.confirmed.get()));
    assert_eq!(
        (a.sessions.borrow().len(), b.sessions.borrow().len()),
        (2, 4)
    );
}

#[test]
fn a_kept_attempt_whose_connection_the_predecessor_took_since_goes_to_it() {
    let rebind = Rebind::new();
    let a = rebind.serve(0);
    let budget = WorkBudget::per_poll(Duration::from_secs(1));
    let b = rebind.spawn(SERVER, Arc::clone(&rebind.endpoint), 0, |builder| {
        builder.work_budget(budget.clone())
    });
    b.handle
        .set_predecessor(&a.handle)
        .expect("B links behind A");
    rebind.lab.settle();
    // B alone reads the client's first Initial, and its poll on a grant stops before the accept.
    budget.set_hold(true);
    rebind.lab.net.hold(SERVER);
    let client = rebind.connect();
    rebind.lab.settle_skipping(&[a.task, b.task]);
    for arrival in rebind.lab.net.take_held() {
        rebind.lab.net.inject(SERVER, arrival);
    }
    budget.grant();
    b.handle.wake();
    rebind.lab.poll(b.task);
    assert_eq!(b.handle.waiting(), (0, true), "B kept the attempt");
    // A takes the client's Initial sent again, before B's next poll.
    a.handle.wake();
    for _ in 0..1_000 {
        rebind.lab.settle_skipping(&[b.task]);
        if a.sessions.borrow().len() == 1 {
            break;
        }
        rebind.lab.advance(Duration::from_millis(1));
    }
    assert_eq!(a.sessions.borrow().len(), 1, "A took the client");
    take(&b.handle);
    budget.set_hold(false);
    b.handle.wake();
    rebind.lab.poll(b.task);
    assert_eq!(
        b.handle.waiting(),
        (0, false),
        "B no longer keeps the attempt"
    );
    assert_eq!(b.sessions.borrow().len(), 0, "B accepted the client again");
    assert!(
        take(&b.handle).routed_to_linked_worker >= 1,
        "B handed the kept Initial to A"
    );
    rebind.lab.run_until(|| client.confirmed.get());
    assert_eq!(
        (a.sessions.borrow().len(), b.sessions.borrow().len()),
        (1, 0)
    );
}

/// The host ID of a predecessor's version 2 connection IDs.
const OLD_HOST: u32 = 0x11_1111;

/// The host ID of its successor's, after a host ID change; the successor's previous host ID is 0,
/// as for an in-process successor.
const NEW_HOST: u32 = 0x22_2222;

/// Returns `endpoint` with version 2 connection IDs of host `host_id` and no previous host, and
/// the same reset key.
fn v2_ids(endpoint: &EndpointConfig, host_id: u32) -> Arc<EndpointConfig> {
    endpoint
        .to_builder()
        .cid_layout(CidLayout::MvfstV2 {
            host_id,
            prev_host_id: 0,
            process: false,
        })
        .build()
        .expect("an endpoint config")
}

#[test]
fn a_linked_successor_asks_its_chain_before_a_wrong_host_reset() {
    const BODY: usize = 2_000_000;
    for linked in [true, false] {
        let rebind = Rebind::new();
        let a = rebind.serve_on(SERVER, v2_ids(&rebind.endpoint, OLD_HOST), BODY);
        let client = rebind.connect();
        rebind
            .lab
            .run_until(|| client.confirmed.get() && client.received.get() > 0);
        let b = rebind.serve_on(SERVER, v2_ids(&rebind.endpoint, NEW_HOST), 0);
        if linked {
            b.handle
                .set_predecessor(&a.handle)
                .expect("B links behind A");
        }
        a.handle.pause_reads();
        b.handle.wake();
        take(&b.handle);
        // A request A has not seen, large enough to draw a reset.
        client.open_streams(1);
        rebind
            .lab
            .run_until(|| client.finished.get() == 1 || client.closed.get());
        let stats = take(&b.handle);
        if linked {
            assert_eq!(client.received.get(), BODY as u64, "A's body completes");
            assert_eq!(
                a.sessions.borrow()[0].finished.get(),
                1,
                "A got the request"
            );
            assert!(!client.closed.get());
            assert_eq!(
                (stats.stateless_resets, stats.wrong_host),
                (0, 0),
                "{stats:?}"
            );
        } else {
            assert!(client.closed.get(), "B's reset closed A's connection");
            assert!(
                stats.wrong_host > 0 && stats.stateless_resets > 0,
                "{stats:?}"
            );
        }
    }
}

#[test]
fn a_predecessors_handshake_finishes_through_the_chain_after_a_host_id_change() {
    let rebind = Rebind::new();
    let a = rebind.serve_on(SERVER, v2_ids(&rebind.endpoint, OLD_HOST), 0);
    let client = rebind.connect();
    rebind.lab.run_until(|| a.sessions.borrow().len() == 1);
    let b = rebind.serve_on(SERVER, v2_ids(&rebind.endpoint, NEW_HOST), 0);
    b.handle
        .set_predecessor(&a.handle)
        .expect("B links behind A");
    a.handle.pause_reads();
    b.handle.wake();
    take(&b.handle);
    // The client's first answer to A's flight, which still holds an Initial packet, is lost; what it
    // sends again is Handshake packets alone, to A's handshake ID of the old host.
    rebind.lab.net.hold(SERVER);
    rebind.lab.run_until(|| rebind.lab.net.held() > 0);
    drop(rebind.lab.net.take_held());
    rebind
        .lab
        .run_until(|| client.confirmed.get() || client.closed.get());
    assert!(client.confirmed.get(), "A's handshake completes");
    client.open_streams(1);
    let served = Rc::clone(&a.sessions.borrow()[0]);
    rebind.lab.run_until(|| served.finished.get() == 1);
    let stats = take(&b.handle);
    assert_eq!(
        (stats.wrong_host, stats.packets_sent),
        (0, 0),
        "B dropped nothing as another host's and sent nothing: {stats:?}"
    );
    assert!(stats.routed_to_linked_worker > 0);
}

/// Returns a short-header datagram for a connection ID that no driver routes.
fn stray() -> Arrival {
    let mut data = vec![0x40];
    data.extend_from_slice(&[0x77; 8]);
    data.resize(60, 0);
    Arrival {
        src: nth_socket(99),
        stride: 60,
        data,
    }
}

#[test]
fn a_chain_routes_past_a_middle_member_that_left_and_its_last_member_asks_no_one() {
    static RANDOM: Scripted = Scripted::new();
    const BODY: usize = 4_000_000;
    const X: [u8; 8] = [0x44; 8];
    const Z: [u8; 8] = [0x55; 8];
    let cid = |bytes: [u8; 8]| ConnectionId::new(&bytes).expect("an ID");
    for unlink in [false, true] {
        let rebind = Rebind::with_configs(configs_drawing_from(&RANDOM));
        RANDOM.script(&[X]);
        let a = rebind.serve(BODY);
        let client = rebind.connect();
        rebind.lab.run_until(|| client.received.get() > 0);
        let (b, c) = (rebind.serve(0), rebind.serve(0));
        b.handle
            .set_predecessor(&a.handle)
            .expect("B links behind A");
        c.handle
            .set_predecessor(&b.handle)
            .expect("C links behind B");
        a.handle.pause_reads();
        b.handle.pause_reads();
        c.handle.wake();
        rebind.run_for(5);
        assert!(
            take(&c.handle).routed_to_linked_worker > 0,
            "C hands A's datagrams to A"
        );
        assert_eq!(client.finished.get(), 0, "A's body is under way");
        let b = if unlink {
            b.handle.unlink();
            Some(b)
        } else {
            b.handle.abort();
            rebind.lab.settle();
            assert!(b.handle.local_addr().is_none(), "B ended");
            None
        };
        rebind
            .lab
            .run_until(|| client.finished.get() == 1 || client.closed.get());
        assert_eq!(client.received.get(), BODY as u64, "A's body completes");
        let stats = take(&c.handle);
        assert!(
            stats.routed_to_linked_worker > 0 && stats.stateless_resets == 0,
            "{stats:?}"
        );
        // C's next handshake draws A's handshake ID, and draws again.
        RANDOM.script(&[X, Z]);
        let later = rebind.connect();
        rebind.lab.run_until(|| later.connected.get());
        let ids = rebind.server_ids();
        assert!(
            ids[0].contains(&cid(X)) && ids[1].contains(&cid(Z)),
            "C vets its handshake ID against A: {ids:?}"
        );
        let a_core = a.handle.core().expect("A runs");
        assert!(
            a_core.refuses_new_cid(cid(Z)),
            "A vets the IDs it issues against C"
        );
        drop(a_core);
        // Once A drops, C is alone, and its misses ask no one.
        a.handle.abort();
        rebind.lab.settle();
        HOOK_CALLS.set(0);
        rebind.lab.net.inject(SERVER, stray());
        rebind.lab.settle();
        assert_eq!(HOOK_CALLS.get(), 0, "C, left alone, asked a hook");
        if let Some(b) = b {
            assert_eq!(
                b.handle.set_predecessor(&c.handle),
                Ok(()),
                "B, unlinked, may link again"
            );
        }
    }
}

/// Returns the lab address of worker `index` of two, each on an address of its own, as the
/// forwarding tests place a group's workers; worker 0's is the server address.
fn worker_addr(index: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 443 + index))
}

impl Rebind {
    /// Runs every driver, a millisecond of the lab's clock at a time, handing the datagrams sent
    /// to `from` meanwhile to `to` instead, as after a NAT rebind that moves a client to another
    /// worker's socket, until `done`, given how many have moved, holds; then lets the drivers
    /// settle. Panics after 10 seconds of the lab's clock.
    fn move_until(&self, from: SocketAddr, to: SocketAddr, mut done: impl FnMut(usize) -> bool) {
        let mut moved = 0;
        for _ in 0..10_000 {
            self.lab.net.hold(from);
            self.lab.settle();
            self.lab.advance(Duration::from_millis(1));
            for arrival in self.lab.net.take_held() {
                self.lab.net.inject(to, arrival);
                moved += 1;
            }
            if done(moved) {
                self.lab.settle();
                return;
            }
        }
        panic!("the condition did not hold after {moved} datagrams moved");
    }
}

#[test]
fn a_wrong_host_id_naming_another_worker_reaches_its_owner_through_that_workers_chain() {
    const BODY: usize = 6_000_000;
    let rebind = Rebind::new();
    let (old, new) = (
        v2_ids(&rebind.endpoint, OLD_HOST),
        v2_ids(&rebind.endpoint, NEW_HOST),
    );
    let group = Steering::forward_only(2);
    let a: Vec<Server> = (0..2)
        .map(|i| rebind.spawn(worker_addr(i), Arc::clone(&old), BODY, |b| b.worker(i, 2)))
        .collect();
    let client = rebind.connect();
    rebind.lab.run_until(|| client.received.get() > 0);
    let b: Vec<Server> = (0..2)
        .map(|i| {
            let group = Arc::clone(&group);
            rebind.spawn(worker_addr(i), Arc::clone(&new), 0, |b| {
                b.worker(i, 2).steering(group)
            })
        })
        .collect();
    for (a, b) in a.iter().zip(&b) {
        b.handle
            .set_predecessor(&a.handle)
            .expect("B links behind A");
        a.handle.pause_reads();
        b.handle.wake();
        take(&b.handle);
    }
    // A0's IDs name the old host and worker 0; B1 sends them to worker 0, where B0 hands them to A0.
    rebind.move_until(worker_addr(0), worker_addr(1), |moved| moved >= 4);
    let (b0, b1) = (take(&b[0].handle), take(&b[1].handle));
    assert!(b1.forwarded_out > 0, "B1 forwarded A0's datagrams: {b1:?}");
    assert!(
        b0.routed_to_linked_worker > 0,
        "B0 handed them to A0: {b0:?}"
    );
    assert_eq!(client.finished.get(), 0, "A0's body is under way");
    // A1 drops, so B1 is alone; it still reads the worker before the host.
    a[1].handle.abort();
    rebind.lab.settle();
    rebind.move_until(worker_addr(0), worker_addr(1), |moved| moved >= 4);
    let after = take(&b[1].handle);
    assert!(after.forwarded_out > 0, "B1, alone, forwarded: {after:?}");
    rebind
        .lab
        .run_until(|| client.finished.get() == 1 || client.closed.get());
    assert_eq!(client.received.get(), BODY as u64, "A0's body completes");
    for stats in [b0, b1, after, take(&b[0].handle), take(&b[1].handle)] {
        assert_eq!(
            (stats.stateless_resets, stats.wrong_host),
            (0, 0),
            "{stats:?}"
        );
    }
}

#[test]
fn a_predecessors_handshake_moved_to_another_worker_finishes_through_the_named_workers_chain() {
    let rebind = Rebind::new();
    let (old, new) = (
        v2_ids(&rebind.endpoint, OLD_HOST),
        v2_ids(&rebind.endpoint, NEW_HOST),
    );
    let group = Steering::forward_only(2);
    let a: Vec<Server> = (0..2)
        .map(|i| rebind.spawn(worker_addr(i), Arc::clone(&old), 0, |b| b.worker(i, 2)))
        .collect();
    let client = rebind.connect();
    rebind.lab.run_until(|| a[0].sessions.borrow().len() == 1);
    let b: Vec<Server> = (0..2)
        .map(|i| {
            let group = Arc::clone(&group);
            rebind.spawn(worker_addr(i), Arc::clone(&new), 0, |b| {
                b.worker(i, 2).steering(group)
            })
        })
        .collect();
    for (a, b) in a.iter().zip(&b) {
        b.handle
            .set_predecessor(&a.handle)
            .expect("B links behind A");
        a.handle.pause_reads();
        b.handle.wake();
        take(&b.handle);
    }
    // As in the one-worker test, the client's first answer is lost; its Handshake packets to A0's
    // ID, which names the old host and worker 0, then arrive at worker 1's socket.
    rebind.lab.net.hold(SERVER);
    rebind.lab.run_until(|| rebind.lab.net.held() > 0);
    drop(rebind.lab.net.take_held());
    rebind.move_until(SERVER, worker_addr(1), |_| {
        client.confirmed.get() || client.closed.get()
    });
    assert!(client.confirmed.get(), "A0's handshake completes");
    let (b0, b1) = (take(&b[0].handle), take(&b[1].handle));
    assert!(b1.forwarded_out > 0, "B1 forwarded them: {b1:?}");
    assert!(
        b0.routed_to_linked_worker > 0,
        "B0 handed them to A0: {b0:?}"
    );
    for stats in [b0, b1] {
        assert_eq!((stats.wrong_host, stats.packets_sent), (0, 0), "{stats:?}");
    }
}

#[test]
fn a_driver_never_linked_asks_no_hook_on_a_miss() {
    let rebind = Rebind::new();
    let a = rebind.serve(0);
    take(&a.handle);
    HOOK_CALLS.set(0);
    rebind.lab.net.inject(SERVER, stray());
    rebind.lab.settle();
    assert_eq!(take(&a.handle).datagrams_received, 1);
    assert_eq!(HOOK_CALLS.get(), 0);
}
