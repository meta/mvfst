/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the driver's instrumentation buffer: endpoint drivers in the lab whose server
//! sessions set the recovery mask once connected. Each group carries the key of the connection that
//! wrote it, and both ways of draining hand over whole groups and leave the buffer empty with its
//! capacity.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use mvfstr_io::Backend;
use mvfstr_proto::AppCode;
use mvfstr_proto::Bytes;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::tap;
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
use crate::lab::lab_configs;

type Handle = EndpointHandle<LabApp, MemBackend>;

/// The bytes each server session sends on the stream it opens.
const LEN: usize = 20_000;

/// What the drains handed over: the records and their epoch.
type Drained = Rc<RefCell<Vec<(Vec<u8>, Instant)>>>;

/// A server driver whose sessions each send [`LEN`] bytes with the recovery mask set, and a client
/// driver, on one lab worker.
struct Scene {
    server: Handle,
    client: Handle,
    client_config: Arc<ClientConfig>,
    /// The server sessions' probes, in accept order.
    accepted: Rc<RefCell<Vec<Rc<Probe>>>>,
    /// What the server's `on_tap` hook took, if it has one.
    hooked: Drained,
    lab: Lab,
}

impl Scene {
    /// Starts the drivers; with `hook`, the server hands its records to an `on_tap` hook.
    fn new(hook: bool) -> Self {
        let lab = Lab::new();
        let (client_config, server_config, endpoint) = lab_configs();
        let accepted: Rc<RefCell<Vec<Rc<Probe>>>> = Rc::default();
        let (net, probes) = (lab.net.clone(), Rc::clone(&accepted));
        let app = LabApp::new(&lab.net, move |_, _| {
            let (session, probe) = Bulk::new(&net, 1, Some(LEN));
            probes.borrow_mut().push(probe);
            session.tapped(tap::mask::RECOVERY)
        });
        let options = MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        };
        let socket = MemBackend::bind(SERVER, &options).expect("the lab binds");
        let mut server = EndpointDriver::builder(Arc::clone(&endpoint), app)
            .serve(socket, server_config)
            .backend_options(options)
            .host_timers(Lab::timers());
        let hooked: Drained = Rc::default();
        if hook {
            let hooked = Rc::clone(&hooked);
            server = server.on_tap(move |records, epoch| {
                hooked.borrow_mut().push((records.to_vec(), epoch));
            });
        }
        let server = server.spawn(lab.ctx()).expect("the server starts");
        let client = EndpointDriver::builder(endpoint, LabApp::client(&lab.net))
            .backend_options(MemOptions {
                net: Some(lab.net.clone()),
                ..MemOptions::default()
            })
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        Self {
            server,
            client,
            client_config,
            accepted,
            hooked,
            lab,
        }
    }

    /// Opens a client connection and runs until it has read the server's stream; returns the
    /// client session's probe.
    fn transfer(&self) -> Rc<Probe> {
        let (session, probe) = Bulk::new(&self.lab.net, 0, Some(0));
        self.client
            .connect(
                SERVER,
                ServerName::try_from("localhost").expect("a name"),
                Arc::clone(&self.client_config),
                ConnOptions::default(),
                session,
            )
            .expect("the client connects");
        self.lab.run_until(|| probe.finished.get() == 1);
        self.lab.run_quiet(Duration::from_millis(500));
        probe
    }

    /// Drains the server's buffer through its handle.
    fn drain(&self) -> Option<(Vec<u8>, Instant)> {
        let mut drained = None;
        self.server
            .drain_tap(|records, epoch| drained = Some((records.to_vec(), epoch)));
        drained
    }

    /// Returns the server buffer's capacity and epoch.
    fn buffer(&self) -> (usize, Option<Instant>) {
        self.server.core().expect("the server runs").tap_buffer()
    }
}

/// Returns the slot and generation of each group in `records`, checking that the groups cover
/// them whole.
fn keys(records: &[u8]) -> Vec<(u32, u32)> {
    let groups: Vec<_> = tap::groups(records).collect();
    let len: usize = groups.iter().map(|g| g.header.len as usize).sum();
    assert_eq!(len, records.len(), "whole groups");
    groups
        .iter()
        .map(|g| (g.header.slot, g.header.generation))
        .collect()
}

#[test]
fn groups_carry_their_connections_keys_and_drain_tap_empties_the_buffer() {
    let scene = Scene::new(false);
    scene.transfer();
    scene.transfer();
    assert!(scene.server.tap_pending());
    let (records, epoch) = scene.drain().expect("records to drain");
    assert!(epoch <= scene.lab.net.now());
    let first: BTreeSet<(u32, u32)> = keys(&records).into_iter().collect();
    assert_eq!(first.len(), 2, "two connections: {first:?}");
    assert!(!scene.server.tap_pending());
    let (capacity, epoch) = scene.buffer();
    assert!(capacity >= records.len(), "the capacity is kept");
    assert_eq!(epoch, None, "the epoch resets");
    assert_eq!(scene.drain(), None, "nothing to drain");

    // A connection in a reused slot tags its groups with a new generation.
    let handle = scene.accepted.borrow()[0].handle.borrow().clone();
    handle
        .expect("the first server connection")
        .close(AppCode::from_u32(0), Bytes::new())
        .expect("the connection is open");
    scene.lab.run_quiet(Duration::from_secs(5));
    scene.drain();
    scene.transfer();
    let (records, _) = scene.drain().expect("records to drain");
    let later: BTreeSet<(u32, u32)> = keys(&records).into_iter().collect();
    assert!(
        later
            .iter()
            .any(|&(slot, generation)| first.contains(&(slot, generation.wrapping_sub(1)))),
        "a reused slot: {first:?} then {later:?}"
    );
}

#[test]
fn the_on_tap_hook_takes_whole_groups_at_the_end_of_each_poll() {
    let scene = Scene::new(true);
    scene.transfer();
    let hooked = scene.hooked.borrow();
    assert!(!hooked.is_empty(), "the hook took records");
    for (records, _) in hooked.iter() {
        assert!(!keys(records).is_empty());
    }
    assert!(!scene.server.tap_pending());
    let (capacity, epoch) = scene.buffer();
    assert!(capacity > 0, "the capacity is kept");
    assert_eq!(epoch, None, "the epoch resets");
}

#[test]
fn a_contained_session_panic_leaves_only_whole_groups() {
    let scene = Scene::new(false);
    scene.transfer();
    let server = Rc::clone(&scene.accepted.borrow()[0]);
    server.panics.set(true);
    server.poke(1);
    scene.lab.run_quiet(Duration::from_secs(1));
    assert_eq!(scene.server.stats().contained_panics, 1);
    let (records, _) = scene.drain().expect("records to drain");
    assert!(!keys(&records).is_empty());
}
