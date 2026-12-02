/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the draw that an endpoint driver makes from its random source as it is built: a server
//! driver and a client driver in the lab, the server's TLS config on a random source that counts
//! its draws.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use mvfstr_io::Backend;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::ConnectionId;
use mvfstr_proto::ServerConfig;
use mvfstr_proto::ServerTls;
use mvfstr_tls::testing::RustlsHost;
use rustls::crypto::GetRandomFailed;
use rustls::crypto::SecureRandom;
use rustls::pki_types::ServerName;

use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::lab::Bulk;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::Probe;
use crate::lab::SERVER;
use crate::lab::transport;
use crate::test_support::configs_drawing_from;
use crate::turn::Mark;

type Handle = EndpointHandle<LabApp, MemBackend>;

/// The bytes each session sends on each stream it opens.
const DATA: usize = 32 * 1024;

/// A random source that counts its draws and takes its bytes from the default provider's source,
/// or fills every 32-byte draw with the same bytes if it repeats seeds. Each test has its own
/// `static` one.
#[derive(Debug)]
struct Counting {
    draws: AtomicUsize,
    repeats_seeds: bool,
}

impl Counting {
    const fn new() -> Self {
        Self {
            draws: AtomicUsize::new(0),
            repeats_seeds: false,
        }
    }

    /// Returns a source whose 32-byte draws, among them the seed of each connection the server
    /// accepts, are all the same, so that its connections draw the same connection IDs.
    const fn repeating_seeds() -> Self {
        Self {
            draws: AtomicUsize::new(0),
            repeats_seeds: true,
        }
    }

    fn draws(&self) -> usize {
        self.draws.load(Ordering::SeqCst)
    }
}

impl SecureRandom for Counting {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        self.draws.fetch_add(1, Ordering::SeqCst);
        if self.repeats_seeds && buf.len() == 32 {
            buf.fill(0x5a);
            return Ok(());
        }
        mvfstr_crypto::default_provider().secure_random.fill(buf)
    }
}

/// Where a [`Scene`]'s server runs its handshakes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tls {
    /// On rustls, with a TLS config whose provider draws from the scene's [`Counting`] source.
    Rustls,
    /// On a TLS host, with an External server config, whose random source is the default
    /// provider's.
    External,
}

/// A server driver whose TLS config draws from a [`Counting`] source, unless its handshakes run on
/// a TLS host, and a client driver whose connections use the plain provider, on one lab worker.
struct Scene {
    random: &'static Counting,
    /// The source's draws just before the server driver was spawned.
    before: usize,
    /// The source's draws right after the server driver's `spawn` returned.
    at_spawn: usize,
    server: Handle,
    client: Handle,
    client_config: Arc<ClientConfig>,
    /// The server sessions' probes, in accept order.
    accepted: Rc<RefCell<Vec<Rc<Probe>>>>,
    lab: Lab,
}

impl Scene {
    fn new(random: &'static Counting, tls: Tls) -> Self {
        let lab = Lab::new();
        let (client_config, server_config, endpoint) = configs_drawing_from(random);
        let accepted: Rc<RefCell<Vec<Rc<Probe>>>> = Rc::default();
        let net = lab.net.clone();
        let probes = Rc::clone(&accepted);
        let app = LabApp::new(&lab.net, move |_, options| {
            options.transport = Some(transport(false));
            let (session, probe) = Bulk::new(&net, 0, Some(DATA));
            probes.borrow_mut().push(probe);
            session
        });
        let options = MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        };
        let socket = MemBackend::bind(SERVER, &options).expect("the lab binds");
        let mut builder = EndpointDriver::builder(Arc::clone(&endpoint), app);
        let mut server_config = server_config;
        if tls == Tls::External {
            let rustls = server_config.tls().rustls().expect("a rustls server");
            builder = builder.tls_host(Box::new(RustlsHost::server(Arc::clone(rustls))));
            server_config = ServerConfig::builder(ServerTls::External)
                .build()
                .expect("an External server config");
        }
        let builder = builder
            .serve(socket, server_config)
            .backend_options(options.clone())
            .host_timers(Lab::timers());
        let before = random.draws();
        let server = builder.spawn(lab.ctx()).expect("the server starts");
        let at_spawn = random.draws();
        let client = EndpointDriver::builder(endpoint, LabApp::client(&lab.net))
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        Self {
            random,
            before,
            at_spawn,
            server,
            client,
            client_config,
            accepted,
            lab,
        }
    }

    /// Returns the source's draws since just before the server driver was spawned.
    fn draws(&self) -> usize {
        self.random.draws() - self.before
    }

    /// Opens a client connection whose session opens `streams` streams once connected.
    fn connect(&self, streams: usize) -> Rc<Probe> {
        let (session, probe) = Bulk::new(&self.lab.net, streams, Some(DATA));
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

    /// Returns the probe of the server's first session, once it has accepted one.
    fn server_probe(&self) -> Option<Rc<Probe>> {
        self.accepted.borrow().first().cloned()
    }

    /// Runs the lab until both sides of the first connection report `Connected` and the server has
    /// received `received` stream bytes.
    fn run_until_connected(&self, client: &Probe, received: u64) {
        self.lab.run_until(|| {
            client.connected.get()
                && self.server_probe().is_some_and(|server| {
                    server.connected.get() && server.received.get() == received
                })
        });
    }
}

/// Asserts that `marks`, the record of `driver`, holds the draw at build exactly once, ahead of
/// every poll, and that the driver was polled.
fn assert_drawn_once_before_polls(marks: &[Mark], driver: &str) {
    let start = &marks[..marks.len().min(4)];
    let draws = marks
        .iter()
        .filter(|&&mark| mark == Mark::BuildDraw)
        .count();
    assert_eq!(draws, 1, "{driver} draws once as it is built: {start:?}");
    let draw = marks.iter().position(|&mark| mark == Mark::BuildDraw);
    let poll = marks.iter().position(|&mark| mark == Mark::Poll);
    let poll = poll.unwrap_or_else(|| panic!("{driver} was polled"));
    assert!(
        draw.is_some_and(|draw| draw < poll),
        "{driver} draws before its first poll: {start:?}"
    );
}

#[test]
fn a_server_draws_once_from_its_connection_id_source_as_its_driver_is_built() {
    static RANDOM: Counting = Counting::new();
    let scene = Scene::new(&RANDOM, Tls::Rustls);
    assert_eq!(
        scene.at_spawn - scene.before,
        1,
        "spawn draws once from the source of the server's connection IDs, before any poll"
    );
    scene.lab.settle();
    assert_eq!(
        scene.draws(),
        1,
        "a driver without traffic does not draw again"
    );
}

#[test]
fn moving_stream_data_does_not_draw_from_the_connection_id_source() {
    static RANDOM: Counting = Counting::new();
    let scene = Scene::new(&RANDOM, Tls::Rustls);
    let client = scene.connect(1);
    scene.run_until_connected(&client, DATA as u64);
    let server = scene.server_probe().expect("the server accepted");
    let settled = scene.draws();
    let turns = scene.server.stats().turns;
    server.open_streams(2);
    client.open_streams(2);
    scene
        .lab
        .run_until(|| server.finished.get() == 3 && client.finished.get() == 2);
    assert!(
        scene.server.stats().turns >= turns + 3,
        "the data took several server turns"
    );
    assert_eq!(
        scene.draws(),
        settled,
        "datagrams, turns and polls do not draw from the source"
    );
    assert_drawn_once_before_polls(&scene.server.tx_record().marks, "the server");
}

#[test]
fn the_first_accept_draws_from_the_source_that_the_build_drew_from() {
    static RANDOM: Counting = Counting::new();
    let scene = Scene::new(&RANDOM, Tls::Rustls);
    assert_eq!(scene.at_spawn - scene.before, 1, "spawn draws once");
    let client = scene.connect(0);
    scene.run_until_connected(&client, 0);
    assert!(
        scene.draws() > 1,
        "the accept draws the connection ID from the source that the build drew from"
    );
    let marks = scene.server.tx_record().marks;
    let start = &marks[..marks.len().min(4)];
    let first = |wanted: fn(&Mark) -> bool| marks.iter().position(wanted);
    let draw = first(|mark| *mark == Mark::BuildDraw)
        .unwrap_or_else(|| panic!("the server records its draw at build: {start:?}"));
    let poll = first(|mark| *mark == Mark::Poll).expect("the server polled");
    let accept = first(|mark| matches!(mark, Mark::Accept(_))).expect("the server accepted");
    assert!(
        draw < poll,
        "the build draw comes before the first poll: {start:?}"
    );
    assert!(
        draw < accept,
        "the build draw comes before the first accept"
    );
}

#[test]
fn a_client_only_driver_draws_once_as_it_is_built_before_its_first_poll() {
    static RANDOM: Counting = Counting::new();
    let scene = Scene::new(&RANDOM, Tls::Rustls);
    let client = scene.connect(0);
    scene.run_until_connected(&client, 0);
    assert_drawn_once_before_polls(&scene.client.tx_record().marks, "a client-only driver");
}

#[test]
fn a_rustls_server_draws_once_as_its_driver_is_built_before_its_first_poll() {
    static RANDOM: Counting = Counting::new();
    let scene = Scene::new(&RANDOM, Tls::Rustls);
    let client = scene.connect(0);
    scene.run_until_connected(&client, 0);
    assert_drawn_once_before_polls(&scene.server.tx_record().marks, "a rustls server");
}

#[test]
fn an_external_server_draws_once_as_its_driver_is_built_before_its_first_poll() {
    static RANDOM: Counting = Counting::new();
    let scene = Scene::new(&RANDOM, Tls::External);
    let client = scene.connect(0);
    scene.run_until_connected(&client, 0);
    assert_drawn_once_before_polls(&scene.server.tx_record().marks, "an External server");
}

/// Returns the server IDs each client connection may send to, in slot order.
fn server_ids(scene: &Scene) -> Vec<Vec<ConnectionId>> {
    let client = scene.client.core().expect("the client runs");
    client.read_conns(|conn| {
        let ids = mvfstr_proto::testing::peer_cids(conn);
        ids.into_iter().map(|(_, cid)| cid).collect()
    })
}

#[test]
fn a_new_id_another_connection_routes_is_replaced_before_it_is_sent() {
    static RANDOM: Counting = Counting::repeating_seeds();
    let scene = Scene::new(&RANDOM, Tls::Rustls);
    let first = scene.connect(0);
    scene
        .lab
        .run_until(|| first.connected.get() && server_ids(&scene)[0].len() > 1);
    // The second server connection draws the first's IDs, as its seed is the same, and the
    // handshake's receive batch issues them.
    let second = scene.connect(0);
    scene.lab.run_until(|| {
        second.connected.get() && server_ids(&scene).get(1).is_some_and(|ids| ids.len() > 1)
    });
    let ids = server_ids(&scene);
    assert!(
        ids[1].iter().all(|cid| !ids[0].contains(cid)),
        "the second connection was sent the first's IDs: {ids:?}"
    );
}
