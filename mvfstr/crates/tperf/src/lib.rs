/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `mvfstr-tperf`: a QUIC throughput benchmark compatible with mvfst's tperf, for interop and
//! throughput comparison with mvfst. The server opens unidirectional streams and writes until the
//! client, which reads and discards, closes the connection after `--duration` seconds and prints
//! tperf's three output lines, then a `tperf_summary` line of `key=value` fields.
//!
//! For load shaped like media over QUIC, the client opens `--num_conns` connections, and under
//! `--object_rate` the server writes an object to every stream on each tick of a clock rather than
//! as fast as the streams take data. The client takes the server's `--num_streams`,
//! `--object_rate` and `--object_size` too, and its summary line reports them rather than what it
//! infers from the streams. Under `--object_rate` it reports each object's latency, and counts the
//! objects that do not match its flags as bad. Latency is measured on `--latency_clock`, which
//! both sides must be given: `monotonic` holds only when both run on one host, and `realtime`
//! holds across hosts whose clocks are synchronized. The server prints a `tperf_server_summary`
//! line when SIGINT or SIGTERM ends it. Under `--num_server_worker` the server runs several
//! workers, each with its own socket on the server's port, and that line adds up what they
//! counted. Under `--phase_meter` its driver calls a meter around sampled receive and transmit
//! phases, and the line ends with the meter's counts.
//!
//! A client connection that closes before its window ends counts as failed. The client names the
//! first ten on stderr with their reasons, then their total. Its summary line covers the
//! connections that measured and ends with `conns_failed`, and it fails only when none measured.
//!
//! Under `--handshakes` the client measures handshakes instead: it makes that many connections one
//! after another, each with a request and an answer of 64 bytes, as full, resumed or 0-RTT
//! handshakes (`--handshake_kind`), and prints a `tperf_handshake_summary` line. A server given
//! `--handshakes` stops after finishing with that many connections, warm-up ones included, and
//! prints a `tperf_handshake_server_summary` line, which it also prints before failing when SIGINT
//! or SIGTERM stops it sooner; `--tickets` has it issue tickets that allow early data and accept
//! early data on them.
//!
//! [`run_cli`] is the whole program, and [`run_cli_with`] is the program with a TLS host the
//! caller supplies for a server's External handshakes. [`start_hosted_server`] runs its server on
//! a worker that another event loop drives. The crate builds only on Linux.

#![deny(unsafe_code)]

mod client;
mod config;
mod flags;
mod handshake;
mod manual;
mod object;
mod pin;
mod report;
mod run;
mod server;
mod signal;

use std::io;
use std::io::Write;
use std::process;
use std::process::ExitCode;
use std::thread;

pub use crate::config::SetupError;
pub use crate::flags::FlagError;
pub use crate::flags::Flags;
use crate::flags::Mode;
use crate::flags::TlsBackend;
use crate::report::closed_line;
use crate::run::HandshakeStop;
pub use crate::run::HostedServer;
pub use crate::run::RunError;
pub use crate::run::SpawnDriver;
pub use crate::run::start_hosted_server;
pub use crate::run::start_hosted_server_with;
pub use crate::server::ExternalTlsHost;
use crate::server::MakeHost;
use crate::signal::SignalSet;

/// Runs tperf with `args`, the arguments after the program name, and returns its exit status.
/// Under `--help` it prints the help text instead.
pub fn run_cli(args: impl IntoIterator<Item = String>) -> ExitCode {
    match Flags::parse(args) {
        Ok(flags) => run(&flags, None),
        Err(help @ FlagError::Help) => {
            println!("{help}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("mvfstr-tperf: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Runs tperf as [`run_cli`] does, as a server with `--tls_backend=external` whose handshakes run
/// on the TLS host that `make_host` returns, called on the server's worker thread before its
/// driver starts, rather than on tperf's rustls host. `args` must name both, `--mode=server` and
/// `--tls_backend=external`.
pub fn run_cli_with(
    args: impl IntoIterator<Item = String>,
    make_host: impl FnOnce() -> ExternalTlsHost + Send + 'static,
) -> ExitCode {
    let flags = match Flags::parse(args) {
        Ok(flags) => flags,
        Err(help @ FlagError::Help) => {
            println!("{help}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("mvfstr-tperf: {error}");
            return ExitCode::FAILURE;
        }
    };
    if flags.mode != Mode::Server || flags.tls_backend != TlsBackend::External {
        eprintln!("mvfstr-tperf: a supplied TLS host serves --mode=server --tls_backend=external");
        return ExitCode::FAILURE;
    }
    run(&flags, Some(Box::new(make_host)))
}

/// Runs tperf with `flags`, a server's handshakes on the host `make_host` makes, if given.
fn run(flags: &Flags, make_host: Option<MakeHost>) -> ExitCode {
    let result = match flags.mode {
        Mode::Server => serve(flags, make_host),
        Mode::Client => {
            if flags.pin {
                match pin::pin(Mode::Client) {
                    Ok(cpu) => eprintln!("Pinned to CPU {cpu}"),
                    Err(error) => eprintln!("Not pinned: {error}"),
                }
            }
            run::run_client(flags, &mut io::stdout().lock())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mvfstr-tperf: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Runs a server until SIGINT or SIGTERM, with a stats line for each connection that closes under
/// `--stats`, and the server's summary line at the end. Under `--handshakes` it stops once it has
/// finished with that many connections, and prints its handshake summary line instead; a signal
/// that comes first stops it too, after the line, as a failure.
fn serve(flags: &Flags, make_host: Option<MakeHost>) -> Result<(), RunError> {
    // Resolved before the main thread pins, so that the count and the CPUs come from the CPUs the
    // process may run on.
    let workers = run::ServerWorkers::resolve(flags)?;
    if let Some(cpus) = workers.cpus()
        && let Some(&first) = cpus.first()
    {
        match pin::pin_to(first) {
            Ok(()) if cpus.len() == 1 => eprintln!("Pinned to CPU {first}"),
            Ok(()) => {
                let cpus: Vec<String> = cpus.iter().map(usize::to_string).collect();
                eprintln!("Pinned workers to CPUs {}", cpus.join(","));
            }
            Err(error) => eprintln!("Not pinned: {error}"),
        }
    }
    // Blocked before the server's threads start, so that they inherit the mask and only the wait
    // below takes the signals.
    let signals = SignalSet::block(&[libc::SIGINT, libc::SIGTERM]).map_err(RunError::Signals)?;
    let server = run::start_server_supplied(flags, make_host, workers)?;
    eprintln!("tperf server started at: {}", server.addr());
    eprintln!("{}", server.startup_line());
    if let Some(conns) = flags.handshakes {
        let (stop, tally) = server.wait_handshakes(conns, signals)?;
        let mut out = io::stdout().lock();
        writeln!(out, "{}", tally.line()).map_err(RunError::Output)?;
        out.flush().map_err(RunError::Output)?;
        return match stop {
            HandshakeStop::Finished => Ok(()),
            HandshakeStop::Signal(signal) => Err(RunError::Stopped(signal)),
        };
    }
    let summary = server.summary();
    thread::spawn(move || {
        if signals.wait().is_ok() {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{}", summary.line());
            let _ = out.flush();
            process::exit(0);
        }
    });
    for closed in server.closed_connections() {
        println!(
            "{}",
            closed_line(
                &closed.stats,
                closed.socket_stops,
                closed.phase_pacing_wakes,
                closed.dropped_initials,
                closed.ack_timestamps_legacy,
                closed.tap_recv_ts,
            )
        );
    }
    println!("{}", server.summary().line());
    Err(RunError::WorkerGone)
}
