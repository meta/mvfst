/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Tests of the phase meter: a server driver and a client driver in the lab, on its test clock,
//! with meters that record each call and what the driver had done when it came.

use std::cell::RefCell;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::rc::Weak;
use std::sync::Arc;
use std::time::Duration;

use mvfstr_io::Backend;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::TransportConfig;
use rustls::pki_types::ServerName;

use crate::EndpointDriver;
use crate::EndpointHandle;
use crate::MeterSampling;
use crate::MeteredPhase;
use crate::PhaseMeter;
use crate::PhaseTotals;
use crate::StatsDelta;
use crate::WorkBudget;
use crate::lab::Bulk;
use crate::lab::Costs;
use crate::lab::Lab;
use crate::lab::LabApp;
use crate::lab::MemBackend;
use crate::lab::MemOptions;
use crate::lab::Probe;
use crate::lab::SERVER;
use crate::lab::lab_configs;
use crate::lab::transport;
use crate::meter::Sampler;
use crate::turn::Core;
use crate::turn::Mark;
use crate::turn::Phase;

type Handle = EndpointHandle<LabApp, MemBackend>;

/// A call to a meter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Start(MeteredPhase),
    Stop(MeteredPhase, PhaseTotals),
}

/// What a driver's connections had sent: packets, their bytes and the datagrams that held them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Sent {
    packets: u64,
    bytes: u64,
    datagrams: u64,
}

/// A meter call and what its driver had done when it came.
#[derive(Clone, Copy, Debug)]
struct Seen {
    call: Call,
    /// The marks the driver had recorded.
    marks: usize,
    /// The turns the driver had begun at its intake.
    turns: u64,
    sent: Sent,
}

/// What a [`Recorder`] shares with its test.
#[derive(Default)]
struct Log {
    /// The driver the meter is in, set once it spawns.
    core: RefCell<Weak<Core<LabApp, MemBackend>>>,
    seen: RefCell<Vec<Seen>>,
}

impl Log {
    fn seen(&self) -> Vec<Seen> {
        self.seen.borrow().clone()
    }

    fn calls(&self) -> Vec<Call> {
        self.seen.borrow().iter().map(|seen| seen.call).collect()
    }
}

/// A meter that logs each call with what its driver had done.
struct Recorder(Rc<Log>);

impl Recorder {
    fn see(&self, call: Call) {
        let core = self.0.core.borrow().upgrade().expect("the driver runs");
        let stats = core.stats();
        let seen = Seen {
            call,
            marks: core.tx_record().marks.len(),
            turns: stats.turns,
            sent: Sent {
                packets: stats.sent_packets,
                bytes: core.conn_stats().iter().map(|conn| conn.sent_bytes).sum(),
                datagrams: stats.sent_datagrams,
            },
        };
        self.0.seen.borrow_mut().push(seen);
    }
}

impl PhaseMeter for Recorder {
    fn start(&mut self, phase: MeteredPhase) {
        self.see(Call::Start(phase));
    }

    fn stop(&mut self, phase: MeteredPhase, totals: PhaseTotals) {
        self.see(Call::Stop(phase, totals));
    }
}

/// How a [`Rig`] is built.
struct Plan {
    /// The server's meter sampling, if it has a meter, and the client's.
    server_meter: Option<MeterSampling>,
    client_meter: Option<MeterSampling>,
    /// The server's work budget.
    budget: Option<WorkBudget>,
    /// Uni streams each accepted connection opens, and the bytes it sends on each.
    streams: usize,
    len: Option<usize>,
    /// The transport settings of every connection.
    transport: fn() -> Arc<TransportConfig>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            server_meter: None,
            client_meter: None,
            budget: None,
            streams: 0,
            len: Some(0),
            transport: || transport(false),
        }
    }
}

/// A server driver and a client driver on one lab worker, each with a recording meter if its
/// plan gives one.
struct Rig {
    lab: Lab,
    server: Handle,
    client: Handle,
    client_config: Arc<ClientConfig>,
    transport: fn() -> Arc<TransportConfig>,
    /// What the server's meter saw, and the client's.
    server_log: Rc<Log>,
    client_log: Rc<Log>,
    /// The server sessions' probes, in accept order.
    accepted: Rc<RefCell<Vec<Rc<Probe>>>>,
    /// The client sessions' probes, in connect order.
    clients: Vec<Rc<Probe>>,
}

impl Rig {
    fn new(plan: Plan) -> Self {
        let lab = Lab::new();
        let (client_config, server_config, endpoint) = lab_configs();
        let accepted: Rc<RefCell<Vec<Rc<Probe>>>> = Rc::default();
        let net = lab.net.clone();
        let probes = Rc::clone(&accepted);
        let Plan {
            server_meter,
            client_meter,
            budget,
            streams,
            len,
            transport,
        } = plan;
        let app = LabApp::new(&lab.net, move |_, options| {
            options.transport = Some(transport());
            let (session, probe) = Bulk::new(&net, streams, len);
            probes.borrow_mut().push(probe);
            session
        });
        let options = MemOptions {
            net: Some(lab.net.clone()),
            ..MemOptions::default()
        };
        let socket = MemBackend::bind(SERVER, &options).expect("the lab binds");
        let server_log = Rc::new(Log::default());
        let mut server = EndpointDriver::builder(Arc::clone(&endpoint), app);
        if let Some(sampling) = server_meter {
            server = server.phase_meter(Box::new(Recorder(Rc::clone(&server_log))), sampling);
        }
        if let Some(budget) = budget {
            server = server.work_budget(budget);
        }
        let server = server
            .serve(socket, server_config)
            .backend_options(options)
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the server starts");
        *server_log.core.borrow_mut() = Rc::downgrade(&server.core().expect("the server runs"));
        let client_log = Rc::new(Log::default());
        let mut client = EndpointDriver::builder(endpoint, LabApp::client(&lab.net));
        if let Some(sampling) = client_meter {
            client = client.phase_meter(Box::new(Recorder(Rc::clone(&client_log))), sampling);
        }
        let client = client
            .backend_options(MemOptions {
                net: Some(lab.net.clone()),
                ..MemOptions::default()
            })
            .host_timers(Lab::timers())
            .spawn(lab.ctx())
            .expect("the client starts");
        *client_log.core.borrow_mut() = Rc::downgrade(&client.core().expect("the client runs"));
        Self {
            lab,
            server,
            client,
            client_config,
            transport,
            server_log,
            client_log,
            accepted,
            clients: Vec::new(),
        }
    }

    /// Opens a client connection whose session opens `streams` uni streams of `len` bytes each.
    fn connect(&mut self, streams: usize, len: Option<usize>) -> Rc<Probe> {
        let (session, probe) = Bulk::new(&self.lab.net, streams, len);
        self.client
            .connect(
                SERVER,
                ServerName::try_from("localhost").expect("a name"),
                Arc::clone(&self.client_config),
                ConnOptions {
                    transport: Some((self.transport)()),
                },
                session,
            )
            .expect("the client connects");
        self.clients.push(Rc::clone(&probe));
        probe
    }

    /// Runs until every connection at both ends has read `finished` streams to their end.
    fn run_until_finished(&self, finished: usize) {
        let clients = self.clients.clone();
        let accepted = Rc::clone(&self.accepted);
        self.lab.run_until(|| {
            let accepted = accepted.borrow();
            accepted.len() == clients.len()
                && accepted
                    .iter()
                    .chain(&clients)
                    .all(|probe| probe.finished.get() == finished)
        });
    }
}

/// The slice of the tests' budgets.
const SLICE: Duration = Duration::from_micros(1_000);

/// Returns the lab's transport settings with a small window of stream data, so that a transfer
/// takes many round trips and so many turns.
fn windowed() -> Arc<TransportConfig> {
    TransportConfig::builder()
        .initial_window(1_000)
        .initial_rtt(Duration::from_millis(1))
        .max_data(1 << 30)
        .max_stream_data_uni(16 * 1024)
        .max_streams_uni(1 << 20)
        .build()
        .expect("a transport config")
}

fn one_in(n: u32, seed: u64) -> MeterSampling {
    MeterSampling {
        one_in: NonZeroU32::new(n),
        seed,
    }
}

/// Returns the phase of a turn that a meter brackets, if any.
fn metered(phase: Phase) -> Option<MeteredPhase> {
    match phase {
        Phase::Receive => Some(MeteredPhase::Receive),
        Phase::FirstTransmit | Phase::SecondTransmit => Some(MeteredPhase::Transmit),
        _ => None,
    }
}

/// Returns whether `mark` begins or ends a phase: a poll, a turn, a phase or a stop.
fn bounds_a_phase(mark: &Mark) -> bool {
    matches!(
        mark,
        Mark::Poll | Mark::Turn | Mark::Phase(_) | Mark::Stop(_)
    )
}

/// Checks that `seen` holds a start and a stop for each receive and transmit phase that `marks`
/// show the driver entered in a turn whose number `sampled` takes, in order and none for any
/// other: the start with only the phase's own mark recorded before it, and the stop with every
/// mark of the phase's work recorded, so before the mark that ends the phase. Returns the number
/// of phases checked.
fn check_brackets(marks: &[Mark], seen: &[Seen], sampled: impl Fn(u64) -> bool) -> usize {
    let mut phases = Vec::new();
    let mut turn = 0;
    for (at, mark) in marks.iter().enumerate() {
        if *mark == Mark::Turn {
            turn += 1;
        }
        let Mark::Phase(phase) = mark else {
            continue;
        };
        let Some(metered) = metered(*phase) else {
            continue;
        };
        if !sampled(turn) {
            continue;
        }
        let end = marks[at + 1..]
            .iter()
            .position(bounds_a_phase)
            .map_or(marks.len(), |after| at + 1 + after);
        phases.push((metered, at + 1, end));
    }
    let calls: Vec<(Call, usize)> = seen.iter().map(|seen| (seen.call, seen.marks)).collect();
    assert_eq!(
        calls.len(),
        2 * phases.len(),
        "one start and one stop per phase: {calls:?}"
    );
    for (pair, &(phase, start, end)) in calls.chunks(2).zip(&phases) {
        assert_eq!(pair[0], (Call::Start(phase), start), "{pair:?}");
        assert!(
            matches!(pair[1], (Call::Stop(stopped, _), at) if stopped == phase && at == end),
            "{pair:?} for {phase:?} ending at mark {end}"
        );
    }
    phases.len()
}

/// Sums the totals the stops of `phase` carried.
fn summed(seen: &[Seen], phase: MeteredPhase) -> PhaseTotals {
    seen.iter()
        .fold(PhaseTotals::default(), |sum, seen| match seen.call {
            Call::Stop(stopped, totals) if stopped == phase => PhaseTotals {
                bytes: sum.bytes + totals.bytes,
                packets: sum.packets + totals.packets,
            },
            _ => sum,
        })
}

/// Returns whether a turn of `marks` skipped its first transmit phase: its first application
/// phase is followed by its receive phase.
fn skips_first_transmit(marks: &[Mark]) -> bool {
    let phases: Vec<&Mark> = marks
        .iter()
        .filter(|mark| matches!(mark, Mark::Phase(_)))
        .collect();
    phases
        .windows(2)
        .any(|pair| pair == [&Mark::Phase(Phase::FirstApp), &Mark::Phase(Phase::Receive)])
}

#[test]
fn a_meter_at_one_in_one_brackets_every_receive_and_transmit_phase_with_its_totals() {
    let budget = WorkBudget::per_poll(SLICE);
    let mut rig = Rig::new(Plan {
        server_meter: Some(one_in(1, 7)),
        budget: Some(budget),
        streams: 1,
        len: Some(60_000),
        ..Plan::default()
    });
    rig.lab.net.set_costs(Costs {
        attempt: Duration::from_micros(250),
        chunk: Duration::from_micros(250),
        ..Costs::default()
    });
    for _ in 0..3 {
        rig.connect(1, Some(30_000));
    }
    rig.run_until_finished(1);
    let marks = rig.server.tx_record().marks;
    let seen = rig.server_log.seen();
    let phases = check_brackets(&marks, &seen, |_| true);
    assert!(phases > 20, "{phases} phases");
    assert!(
        marks.iter().any(|mark| matches!(
            mark,
            Mark::Stop(Phase::FirstTransmit | Phase::SecondTransmit)
        )),
        "a transmit phase stopped: {marks:?}"
    );
    assert!(skips_first_transmit(&marks), "{marks:?}");
    assert!(
        marks.contains(&Mark::Phase(Phase::SecondTransmit)),
        "{marks:?}"
    );
    let mut delta = StatsDelta::default();
    rig.server.take_stats(&mut delta);
    let block = delta.counters;
    assert_eq!(
        summed(&seen, MeteredPhase::Receive),
        PhaseTotals {
            bytes: block.bytes_received,
            packets: block.datagrams_received,
        }
    );
    assert_eq!(
        block.connection_not_found, 0,
        "every datagram reached a connection"
    );
    let sent = summed(&seen, MeteredPhase::Transmit);
    let core = rig.server.core().expect("the server runs");
    assert_eq!(sent, core.phase_totals(MeteredPhase::Transmit));
    assert!(
        sent.packets <= block.packets_sent && sent.bytes <= block.bytes_sent,
        "{sent:?}"
    );
}

/// Returns, for each transmit phase in `seen`, what its driver's connections sent in it, with the
/// totals its stop carried.
fn transmit_phases(seen: &[Seen]) -> Vec<(Sent, PhaseTotals)> {
    seen.chunks(2)
        .filter_map(|pair| match (pair[0].call, pair[1].call) {
            (Call::Start(MeteredPhase::Transmit), Call::Stop(MeteredPhase::Transmit, totals)) => {
                let (before, after) = (pair[0].sent, pair[1].sent);
                let sent = Sent {
                    packets: after.packets - before.packets,
                    bytes: after.bytes - before.bytes,
                    datagrams: after.datagrams - before.datagrams,
                };
                Some((sent, totals))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn a_transmit_phase_counts_only_the_packets_with_an_ack_eliciting_frame_and_their_bytes() {
    let mut rig = Rig::new(Plan {
        server_meter: Some(one_in(1, 7)),
        client_meter: Some(one_in(1, 7)),
        ..Plan::default()
    });
    let client = rig.connect(0, Some(20_000));
    rig.lab.run_until(|| client.connected.get());
    rig.lab.run_quiet(Duration::from_millis(500));
    let before = rig.server_log.seen().len();
    // The client sends data and the server has nothing to send but acknowledgments.
    client.open_streams(1);
    let accepted = Rc::clone(&rig.accepted);
    rig.lab
        .run_until(|| accepted.borrow()[0].finished.get() == 1);
    rig.lab.run_quiet(Duration::from_millis(500));
    let acks = transmit_phases(&rig.server_log.seen()[before..]);
    assert!(
        acks.iter()
            .any(|&(sent, totals)| sent.packets > 0 && totals == PhaseTotals::default()),
        "a phase that sent only ACK-only packets reports none: {acks:?}"
    );
    // The client's first datagram of more than one packet, its second flight, coalesces its
    // ACK-only Initial with ack-eliciting packets.
    let phases = transmit_phases(&rig.client_log.seen());
    let &(sent, totals) = phases
        .iter()
        .find(|(sent, _)| sent.packets > sent.datagrams)
        .expect("the client sent its second flight");
    assert_eq!(totals.packets, sent.packets - 1, "{phases:?}");
    assert!(totals.bytes < sent.bytes, "{phases:?}");
    for (handle, log) in [
        (&rig.server, &rig.server_log),
        (&rig.client, &rig.client_log),
    ] {
        let phases = transmit_phases(&log.seen());
        assert!(
            phases.iter().all(|&(sent, totals)| totals.packets <= sent.packets
                && totals.bytes <= sent.bytes),
            "{phases:?}"
        );
        let sent = summed(&log.seen(), MeteredPhase::Transmit);
        let core = handle.core().expect("the driver runs");
        assert_eq!(sent, core.phase_totals(MeteredPhase::Transmit));
        let mut delta = StatsDelta::default();
        handle.take_stats(&mut delta);
        assert!(
            sent.packets < delta.counters.packets_sent,
            "{sent:?} below {} packets sent",
            delta.counters.packets_sent
        );
    }
}

#[test]
fn the_gaps_between_metered_turns_are_uniform_from_one_to_twice_the_mean_less_one() {
    let sampler = Sampler::new(one_in(8, 0x5eed));
    let mut counts = [0u32; 16];
    let (mut gaps, mut gap) = (0, 0);
    while gaps < 10_000 {
        gap += 1;
        if sampler.decide() {
            assert!((1..=15).contains(&gap), "a gap of {gap}");
            counts[gap] += 1;
            (gaps, gap) = (gaps + 1, 0);
        }
    }
    let sum: usize = counts
        .iter()
        .enumerate()
        .map(|(gap, n)| gap * *n as usize)
        .sum();
    let mean = sum as f64 / 10_000.0;
    assert!((mean - 8.0).abs() < 0.16, "a mean of {mean}");
    // Each of the 15 gaps takes about 667 of the draws, within six standard deviations.
    assert!(
        counts[1..].iter().all(|n| (500..=833).contains(n)),
        "{counts:?}"
    );
}

/// Runs a server with a meter at one turn in four, seeded with `seed`, through a scripted
/// exchange, and returns the turns it metered by their numbers and the turns it ran.
fn metered_turns(seed: u64) -> (Vec<u64>, u64) {
    let mut rig = Rig::new(Plan {
        server_meter: Some(one_in(4, seed)),
        streams: 1,
        len: Some(400_000),
        transport: windowed,
        ..Plan::default()
    });
    for _ in 0..2 {
        rig.connect(1, Some(20_000));
    }
    rig.run_until_finished(1);
    let mut turns: Vec<u64> = rig
        .server_log
        .seen()
        .iter()
        .map(|seen| seen.turns)
        .collect();
    turns.dedup();
    (turns, rig.server.stats().turns)
}

#[test]
fn the_same_seed_meters_the_same_turns_and_another_seed_others() {
    let (turns, ran) = metered_turns(11);
    assert!(
        turns.len() > 5 && turns.len() * 2 < ran as usize,
        "{} of {ran} turns metered: {turns:?}",
        turns.len()
    );
    assert_eq!(metered_turns(11).0, turns);
    assert_ne!(metered_turns(12).0, turns);
}

/// Runs a server with a meter as `sampling` says, on a work budget whose slice two transmit
/// attempts use up, through an exchange with data both ways over many turns; returns the rig.
fn budgeted_run(sampling: MeterSampling) -> Rig {
    let mut rig = Rig::new(Plan {
        server_meter: Some(sampling),
        budget: Some(WorkBudget::per_poll(SLICE)),
        streams: 1,
        len: Some(200_000),
        transport: windowed,
        ..Plan::default()
    });
    rig.lab.net.set_costs(Costs {
        attempt: Duration::from_micros(600),
        chunk: Duration::from_micros(250),
        ..Costs::default()
    });
    for _ in 0..3 {
        rig.connect(1, Some(30_000));
    }
    rig.run_until_finished(1);
    rig
}

/// Returns whether a turn of `marks` stopped in a phase other than its last and resumed.
fn resumes(marks: &[Mark]) -> bool {
    marks
        .windows(2)
        .any(|pair| matches!(pair, [Mark::Stop(phase), _] if *phase != Phase::SecondTransmit))
}

#[test]
fn a_meter_is_not_called_on_unsampled_turns_and_counts_down_only_at_their_intakes() {
    // At N = infinity, and at a finite N whose first metered turn lies after the run.
    for one_in in [None, NonZeroU32::new(1_000_000)] {
        let rig = budgeted_run(MeterSampling { one_in, seed: 3 });
        let marks = rig.server.tx_record().marks;
        assert!(resumes(&marks), "a turn resumed: {marks:?}");
        assert_eq!(rig.server_log.calls(), [], "{one_in:?}");
        let core = rig.server.core().expect("the server runs");
        let turns = rig.server.stats().turns;
        let decrements = if one_in.is_some() { turns } else { 0 };
        assert_eq!(core.meter_decrements(), decrements, "{one_in:?}");
    }
}

#[test]
fn a_metered_turn_that_a_budget_stops_stays_metered_when_it_resumes_with_no_new_decision() {
    let rig = budgeted_run(one_in(4, 17));
    let marks = rig.server.tx_record().marks;
    let seen = rig.server_log.seen();
    let sampled: Vec<u64> = seen.iter().map(|seen| seen.turns).collect();
    check_brackets(&marks, &seen, |turn| sampled.contains(&turn));
    // The phases that stopped metered turns, each with whether a later poll resumed its turn.
    let mut turn = 0;
    let stops: Vec<(Phase, bool)> = marks
        .windows(2)
        .filter_map(|pair| {
            turn += u64::from(pair[0] == Mark::Turn);
            match pair {
                [Mark::Stop(phase), next] if sampled.contains(&turn) => Some((
                    *phase,
                    *phase != Phase::SecondTransmit && *next == Mark::Poll,
                )),
                _ => None,
            }
        })
        .collect();
    // Some metered turn stopped in a transmit phase, whose stop came with what it had sent, and
    // some metered turn stopped before its last phase and resumed in a later poll, where its later
    // phases were metered. The budget stops no first transmit phase in this run, so these are
    // different turns.
    assert!(
        stops
            .iter()
            .any(|(phase, _)| matches!(phase, Phase::FirstTransmit | Phase::SecondTransmit))
            && stops.iter().any(|&(_, resumed)| resumed),
        "{stops:?} in {marks:?}"
    );
    let core = rig.server.core().expect("the server runs");
    assert_eq!(
        core.meter_decrements(),
        rig.server.stats().turns,
        "one decision per turn"
    );
}

#[test]
fn a_live_change_of_the_sampling_takes_effect_at_the_next_turn_that_starts_at_its_intake() {
    let mut rig = Rig::new(Plan {
        server_meter: Some(MeterSampling {
            one_in: None,
            seed: 5,
        }),
        streams: 1,
        len: None,
        transport: windowed,
        ..Plan::default()
    });
    let client = rig.connect(0, Some(0));
    rig.lab.run_until(|| client.received.get() > 100_000);
    assert_eq!(rig.server_log.calls(), [], "none at N = infinity");
    let core = rig.server.core().expect("the server runs");
    assert_eq!(core.meter_decrements(), 0);
    assert!(rig.server.set_meter_sampling(NonZeroU32::new(1)));
    let changed_at = rig.server.stats().turns;
    rig.lab.run_until(|| client.received.get() > 300_000);
    let marks = rig.server.tx_record().marks;
    let seen = rig.server_log.seen();
    let phases = check_brackets(&marks, &seen, |turn| turn > changed_at);
    assert!(phases > 10, "{phases} phases metered");
    assert!(rig.server.set_meter_sampling(None));
    let (calls, decrements) = (seen.len(), core.meter_decrements());
    rig.lab.run_until(|| client.received.get() > 500_000);
    assert_eq!(
        rig.server_log.seen().len(),
        calls,
        "none after the meter is off"
    );
    assert_eq!(core.meter_decrements(), decrements);
    let unmetered = Rig::new(Plan::default());
    assert!(
        !unmetered.server.set_meter_sampling(NonZeroU32::new(1)),
        "a driver without a meter says so"
    );
}
