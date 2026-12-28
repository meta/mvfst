/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Command-line flags: those of mvfst's tperf that matter for a fair comparison, with the same
//! defaults, in gflags syntax.

use std::fmt;
use std::num::NonZeroU32;
use std::num::NonZeroU64;
use std::str::FromStr;
use std::time::Duration;

use mvfstr_driver::RxProbe;
use mvfstr_proto::BurstProgram;
use mvfstr_proto::ConfigError;
use mvfstr_proto::CongestionControl;
use mvfstr_proto::LossRecoveryRules;
use mvfstr_proto::cc::Bbr3Config;
use mvfstr_proto::cc::Bbr3Rules;
use mvfstr_proto::recovery::RecoveryConfig;
use mvfstr_proto::tap;

use crate::object::HEADER_LEN;
use crate::object::monotonic_ns;
use crate::object::realtime_ns;

/// Which side of the benchmark to run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Accept connections and send.
    #[default]
    Server,
    /// Connect, receive and measure.
    Client,
}

/// The QUIC version and ALPN a client offers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum QuicVersion {
    /// Version 1 with ALPN `quic_test`, which the mvfst tperf server selects.
    #[default]
    V1,
    /// MVFST (0xfaceb002) without ALPN, as the mvfst tperf client offers.
    Mvfst,
}

/// The event loop each side's worker runs on, and so the backend its endpoint uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum HostLoop {
    /// A Roxygen managed worker on a tokio runtime, with `MmsgBackend`.
    #[default]
    Tokio,
    /// tperf's own epoll loop without a tokio runtime, with `HostBackend` on a `ManualHost`.
    Manual,
}

/// The layout of the connection IDs a side's endpoint issues.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum CidFormat {
    /// mvfstr's own: random bytes.
    #[default]
    Random,
    /// mvfst's version 2 server connection ID.
    V2,
}

/// Where a server runs its TLS handshakes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TlsBackend {
    /// On rustls inside each connection.
    #[default]
    Inline,
    /// On a TLS host outside the connections: rustls behind the External interface, as a TLS
    /// library such as Fizz would run.
    External,
}

/// The handshakes a client's measured connections make under `--handshakes`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum HandshakeKind {
    /// A full handshake, with resumption off.
    #[default]
    Full,
    /// A resumption of a ticket from the client's earlier connections, without early data.
    Resumed,
    /// A resumption with early data, the request sent in 0-RTT.
    ZeroRtt,
}

/// Which instrumentation records a server's connections write, which a null drain counts and
/// discards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Tap {
    /// None: the driver's buffer is passed, and every mask is 0.
    #[default]
    Off,
    /// The recovery records, mask `0x000f`.
    Recovery,
    /// The recovery records and the Sent records, mask `0x001f`.
    Send,
    /// The AckSample records alone, mask `0x0800`.
    AckSample,
}

impl Tap {
    /// Returns the mask each accepted connection gets.
    pub(crate) fn mask(self) -> u16 {
        match self {
            Self::Off => 0,
            Self::Recovery => tap::mask::RECOVERY,
            Self::Send => tap::mask::RECOVERY | tap::mask::SENT,
            Self::AckSample => tap::mask::ACK_SAMPLE,
        }
    }
}

/// The clock of the objects' send times and of what is compared with them under `--object_rate`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LatencyClock {
    /// CLOCK_MONOTONIC.
    #[default]
    Monotonic,
    /// CLOCK_REALTIME.
    Realtime,
}

impl LatencyClock {
    /// Returns the clock's name, as `--latency_clock` and the client's summary line spell it.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Monotonic => "monotonic",
            Self::Realtime => "realtime",
        }
    }

    /// Returns the clock's time in nanoseconds.
    pub(crate) fn now_ns(self) -> u64 {
        match self {
            Self::Monotonic => monotonic_ns(),
            Self::Realtime => realtime_ns(),
        }
    }
}

/// The parsed flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flags {
    pub(crate) mode: Mode,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) pin: bool,
    pub(crate) duration_secs: u32,
    pub(crate) block_size: usize,
    pub(crate) writes_per_loop: u16,
    pub(crate) window: u64,
    pub(crate) autotune_window: bool,
    pub(crate) congestion: CongestionControl,
    /// `--bbr3_config`, with `--congestion=bbr3`.
    pub(crate) bbr3: Bbr3Config,
    pub(crate) pacing: bool,
    pub(crate) gso: bool,
    pub(crate) max_cwnd_mss: u32,
    /// The data streams of each connection, which the server opens and the client reports.
    pub(crate) num_streams: u32,
    pub(crate) bytes_per_stream: u64,
    pub(crate) max_receive_packet_size: u16,
    pub(crate) override_packet_size: bool,
    pub(crate) compat_mvfst: bool,
    pub(crate) quic_version: QuicVersion,
    pub(crate) stats: bool,
    /// With `--pacing`, the pacing tick in µs instead of mvfst tperf's 200.
    pub(crate) pacing_granularity_us: Option<u32>,
    /// With `--pacing`, the minimum burst instead of mvfst's 5.
    pub(crate) pacing_min_burst: Option<u16>,
    /// With `--pacing`, whether the pacer keeps one run of burst credit; false releases one run
    /// after idle. Default true.
    pub(crate) pacing_burst_credit: Option<bool>,
    /// Kernel release of the server's runs through SO_TXTIME.
    pub(crate) txtime: bool,
    /// With `--txtime`, how far ahead of its release, in µs, a server connection may build.
    pub(crate) build_horizon_us: Option<u32>,
    /// Software receive timestamps (SO_TIMESTAMPING) on this side's socket.
    pub(crate) rx_timestamps: bool,
    /// The event loop of this side's worker.
    pub(crate) host_loop: HostLoop,
    /// The server driver's work budget per poll, in µs; 0 runs it without one.
    pub(crate) work_budget_us: u32,
    /// The layout of the connection IDs this side issues.
    pub(crate) cid_format: CidFormat,
    /// The workers of the server's forward-only group, which every worker's driver joins: 0
    /// builds no group, and any other value must be the server's worker count. Under
    /// `--num_server_worker=0` the server checks it at start, once it has counted its CPUs.
    pub(crate) forward_group: u16,
    /// The server's workers, each with its own thread, event loop and SO_REUSEPORT socket on the
    /// server's port, over which the kernel spreads connections by their addresses; 0 runs one
    /// per CPU the process may run on. The server runs at most one per such CPU and at most 256,
    /// as mvfst's tperf does. Under `--pin` each worker pins to a CPU of its own; mvfst's tperf
    /// pins before it creates its workers and so runs one, while mvfstr-tperf keeps the count.
    pub(crate) num_server_worker: u32,
    pub(crate) tls_backend: TlsBackend,
    /// The connections a client opens to the server.
    pub(crate) num_conns: u32,
    /// Objects per second that the server writes to each stream; 0 writes as fast as it can.
    /// A client given the server's value reads the objects and measures each one's latency
    /// against the send time in its header, on `latency_clock`.
    pub(crate) object_rate: u32,
    /// The length of each object when `object_rate` is set, its 16-byte header included. The
    /// client counts an object of another length as bad.
    pub(crate) object_size: u32,
    /// The clock of the objects' send times and of the client's read times. `--help` prints when
    /// each clock holds (`LATENCY_CLOCK_HELP`).
    pub(crate) latency_clock: LatencyClock,
    /// This side's initial RTT in milliseconds, from 1 to an hour: the RTT assumed before the first
    /// sample. Without it the transport's default applies.
    pub(crate) initial_rtt_ms: Option<u32>,
    /// `--loss_recovery`: `mvfst` runs mvfst's loss recovery: its rules, its fixed time threshold of
    /// 5/4 and its packet threshold, 4 here. Default `rfc9002`.
    pub(crate) loss_recovery: LossRecoveryRules,
    /// With `--txtime` and a build horizon, how long the server socket may hold a run that is due
    /// at once, so that one flush hands the kernel the runs of many connections; `Duration::MAX`
    /// sets no bound. `None` turns the hold off.
    pub(crate) release_hold: Option<Duration>,
    /// The receive calls one receive phase of the server driver makes on its socket.
    pub(crate) server_rx_calls: u16,
    /// The datagrams the server's connections send after which the server driver reads its socket
    /// past the readiness the host last reported; 0 sets no such count.
    pub(crate) rx_probe_datagrams: u64,
    /// The time in µs after which the server driver reads its socket past the readiness the host
    /// last reported; 0 sets no such time. With both at 0 the driver never does.
    pub(crate) rx_probe_us: u32,
    /// The connections a client makes one after another under `--handshakes`, each carrying one
    /// request and its answer, or the connections a server serves before it exits; `None` runs
    /// the throughput benchmark.
    pub(crate) handshakes: Option<u32>,
    /// The handshakes of a client's measured connections, if `--handshake_kind` was given; a full
    /// handshake otherwise.
    pub(crate) handshake_kind: Option<HandshakeKind>,
    /// Whether the server issues session tickets that allow early data and accepts early data on
    /// them.
    pub(crate) tickets: bool,
    /// The instrumentation records the server's connections write.
    pub(crate) tap: Tap,
    /// Whether `--tap` adds the RecvTs records to them.
    pub(crate) tap_recv_ts: bool,
    /// With `--ack_receive_timestamps=N`, the most receive timestamps per ACK the server requests
    /// of its peer; unset or 0 requests none. mvfst's tperf requests none without
    /// `--use_ack_receive_timestamps`, and with it asks for `--max_ack_receive_timestamps_to_send`,
    /// which defaults to 10. Production's VIPs ask for 30, and a parity run sets the same maximum
    /// on both arms.
    pub(crate) ack_receive_timestamps: Option<u32>,
    /// With `--pacing`, the cap in bytes per second the server sets on each connection's pacing
    /// rate once it is established.
    pub(crate) pacing_cap: Option<NonZeroU64>,
    /// With `--pacing`, the burst program the server sets on each established connection.
    pub(crate) burst_program: Option<BurstProgram>,
    /// The rate in bytes per second and the burst in bytes of the throttle bucket the server sets
    /// on each established connection, full.
    pub(crate) signal_bucket: Option<(u64, u64)>,
    /// The server driver's phase meter: `None` installs none, `Some(None)` installs one that
    /// meters no turn, and `Some(Some(n))` one that meters one turn in `n`.
    pub(crate) phase_meter: Option<Option<NonZeroU32>>,
    /// The seed of the phase meter's sampling.
    pub(crate) phase_meter_seed: u64,
}

/// The pacing tick mvfst tperf's `--pacing` sets, in µs.
pub(crate) const PACING_TICK_US: u32 = 200;

/// mvfst's default minimum pacing burst.
pub(crate) const MIN_BURST: u16 = 5;

/// The default `--object_size`, about one datagram's payload.
const OBJECT_SIZE: u32 = 1200;

/// The default `--phase_meter_seed`.
pub(crate) const PHASE_METER_SEED: u64 = 0x7470_6572_665f_6d74;

/// What `--help` says about `--latency_clock`.
const LATENCY_CLOCK_HELP: &str = "  --latency_clock=<monotonic|realtime>  (default: monotonic)
      The clock of the server's send stamps on paced objects (--object_rate)
      and of the client's read times. Both sides must be given the same value:
      a mismatch shows as absurd latencies and is not detected.
      monotonic is valid only when client and server run on one host.
      realtime needs the clocks of both hosts synchronized, by PTP or NTP. The
      client's lat_us_min then shows the synchronization floor: near the
      one-way delay when the clocks agree, and below 0 when the client's clock
      is behind the server's by more than that delay.";

/// The width `--help` wraps its lists of flags at.
const HELP_WIDTH: usize = 80;

impl Default for Flags {
    /// The defaults of mvfst's tperf.
    fn default() -> Self {
        Self {
            mode: Mode::Server,
            host: "::1".to_owned(),
            port: 6666,
            pin: false,
            duration_secs: 10,
            block_size: 1024 * 1024,
            writes_per_loop: 44,
            window: 1024 * 1024,
            autotune_window: true,
            congestion: CongestionControl::Cubic,
            bbr3: Bbr3Config::default(),
            pacing: false,
            gso: true,
            max_cwnd_mss: 860_000,
            num_streams: 1,
            bytes_per_stream: 0,
            max_receive_packet_size: 1452,
            override_packet_size: true,
            compat_mvfst: true,
            quic_version: QuicVersion::V1,
            stats: false,
            pacing_granularity_us: None,
            pacing_min_burst: None,
            pacing_burst_credit: None,
            txtime: false,
            build_horizon_us: None,
            rx_timestamps: false,
            host_loop: HostLoop::Tokio,
            work_budget_us: 0,
            cid_format: CidFormat::Random,
            forward_group: 0,
            num_server_worker: 1,
            tls_backend: TlsBackend::Inline,
            num_conns: 1,
            object_rate: 0,
            object_size: OBJECT_SIZE,
            latency_clock: LatencyClock::Monotonic,
            initial_rtt_ms: None,
            loss_recovery: LossRecoveryRules::Rfc9002,
            release_hold: None,
            server_rx_calls: 32,
            rx_probe_datagrams: 2_048,
            rx_probe_us: 0,
            handshakes: None,
            handshake_kind: None,
            tickets: false,
            tap: Tap::Off,
            tap_recv_ts: false,
            ack_receive_timestamps: None,
            pacing_cap: None,
            burst_program: None,
            signal_bucket: None,
            phase_meter: None,
            phase_meter_seed: PHASE_METER_SEED,
        }
    }
}

impl Flags {
    /// Returns the mask each connection the server accepts gets, from `--tap`.
    pub(crate) fn tap_mask(&self) -> u16 {
        let recv_ts = if self.tap_recv_ts {
            tap::mask::RECV_TS
        } else {
            0
        };
        self.tap.mask() | recv_ts
    }

    /// Returns the server driver's probe of its socket, from `--rx_probe_datagrams` and
    /// `--rx_probe_us`: `None` when both are 0.
    pub(crate) fn rx_probe(&self) -> Option<RxProbe> {
        let after =
            (self.rx_probe_us > 0).then(|| Duration::from_micros(u64::from(self.rx_probe_us)));
        let datagrams = NonZeroU64::new(self.rx_probe_datagrams);
        (datagrams.is_some() || after.is_some()).then_some(RxProbe { datagrams, after })
    }

    /// Parses the arguments after the program name.
    pub fn parse<I>(args: I) -> Result<Flags, FlagError>
    where
        I: IntoIterator<Item = String>,
    {
        let mut flags = Flags::default();
        let mut bbr3_config_given = false;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let Some(body) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
                return Err(FlagError::Unknown(arg));
            };
            if body == "help" {
                return Err(FlagError::Help);
            }
            if let Some((name, value)) = body.split_once('=') {
                flags.set(name, value)?;
                bbr3_config_given |= name == "bbr3_config";
            } else if BOOL_FLAGS.contains(&body) {
                flags.set(body, "true")?;
            } else if let Some(name) = body.strip_prefix("no")
                && BOOL_FLAGS.contains(&name)
            {
                flags.set(name, "false")?;
            } else if VALUE_FLAGS.contains(&body) {
                let value = args
                    .next()
                    .ok_or_else(|| FlagError::MissingValue(body.to_owned()))?;
                flags.set(body, &value)?;
                bbr3_config_given |= body == "bbr3_config";
            } else {
                return Err(FlagError::Unknown(body.to_owned()));
            }
        }
        // Only the server opens and ends streams, as in mvfst tperf, and only it takes
        // `--tls_backend`, `--tickets`, several workers, a forward-only group, `--tap`,
        // `--ack_receive_timestamps`, a release hold, since the client never builds ahead, and the
        // cap, program and bucket it sets on its connections. Only the client takes
        // `--handshake_kind`, the handshakes it makes. The client takes `--num_streams`,
        // `--object_rate` and `--object_size` too, with the server's values, to read what it
        // receives and label its summary line. Only the server takes a phase meter, since TRC,
        // which the meter serves, runs on the server.
        if flags.mode == Mode::Client {
            if flags.bytes_per_stream != 0 {
                return Err(FlagError::ServerOnly("bytes_per_stream"));
            }
            if flags.congestion == CongestionControl::Bbr3 {
                return Err(FlagError::Bbr3ServerSide);
            }
            if flags.tls_backend != TlsBackend::Inline {
                return Err(FlagError::ServerOnly("tls_backend"));
            }
            if flags.release_hold.is_some() {
                return Err(FlagError::ServerOnly("release_hold_us"));
            }
            if flags.forward_group != 0 {
                return Err(FlagError::ServerOnly("forward_group"));
            }
            if flags.num_server_worker != 1 {
                return Err(FlagError::ServerOnly("num_server_worker"));
            }
            if flags.tickets {
                return Err(FlagError::ServerOnly("tickets"));
            }
            if flags.handshake_kind.is_some() && flags.handshakes.is_none() {
                return Err(FlagError::HandshakeKindNeedsHandshakes);
            }
            if flags.tap != Tap::Off {
                return Err(FlagError::ServerOnly("tap"));
            }
            if flags.ack_receive_timestamps.is_some() {
                return Err(FlagError::ServerOnly("ack_receive_timestamps"));
            }
            if flags.pacing_cap.is_some() {
                return Err(FlagError::ServerOnly("pacing_cap"));
            }
            if flags.burst_program.is_some() {
                return Err(FlagError::ServerOnly("burst_program"));
            }
            if flags.signal_bucket.is_some() {
                return Err(FlagError::ServerOnly("signal_bucket"));
            }
            if flags.phase_meter.is_some() {
                return Err(FlagError::ServerOnly("phase_meter"));
            }
        } else if flags.num_conns != 1 {
            return Err(FlagError::ClientOnly("num_conns"));
        } else if flags.handshake_kind.is_some() {
            return Err(FlagError::ClientOnly("handshake_kind"));
        }
        if flags.num_server_worker != 1 {
            // Those servers run one TLS host and read one worker's driver counters.
            if flags.tls_backend == TlsBackend::External {
                return Err(FlagError::NeedsOneWorker("tls_backend=external"));
            }
            if flags.handshakes.is_some() {
                return Err(FlagError::NeedsOneWorker("handshakes"));
            }
        }
        if flags.forward_group != 0
            && flags.num_server_worker != 0
            && u32::from(flags.forward_group) != flags.num_server_worker
        {
            return Err(FlagError::ForwardGroupNotWorkerCount {
                forward_group: flags.forward_group,
                workers: flags.num_server_worker,
            });
        }
        if flags.congestion == CongestionControl::Bbr3 && !flags.pacing {
            return Err(FlagError::Bbr3NeedsPacing);
        }
        if flags.congestion != CongestionControl::Bbr3 && bbr3_config_given {
            return Err(FlagError::Bbr3ConfigNeedsBbr3);
        }
        let horizon_us = flags.build_horizon_us.unwrap_or(0);
        if !flags.pacing {
            if flags.pacing_granularity_us.is_some() {
                return Err(FlagError::NeedsPacing("pacing_granularity_us"));
            }
            if flags.pacing_min_burst.is_some() {
                return Err(FlagError::NeedsPacing("pacing_min_burst"));
            }
            if flags.pacing_burst_credit.is_some() {
                return Err(FlagError::NeedsPacing("pacing_burst_credit"));
            }
            if flags.pacing_cap.is_some() {
                return Err(FlagError::NeedsPacing("pacing_cap"));
            }
            if flags.burst_program.is_some() {
                return Err(FlagError::NeedsPacing("burst_program"));
            }
            // With a horizon an unpaced connection stamps its runs, due at once.
            if flags.txtime && horizon_us == 0 {
                return Err(FlagError::TxtimeNeedsPacing);
            }
        }
        if flags.build_horizon_us.is_some() && !flags.txtime {
            return Err(FlagError::BuildHorizonNeedsTxtime);
        }
        // --writes_per_loop, which caps mvfst tperf's GSO sends, is the maximum burst when pacing.
        let min_burst = flags.pacing_min_burst.unwrap_or(MIN_BURST);
        if flags.pacing && flags.writes_per_loop < min_burst {
            return Err(FlagError::BatchBelowMinimumBurst {
                writes_per_loop: flags.writes_per_loop,
                min_burst,
            });
        }
        if let Some(hold) = flags.release_hold {
            if !flags.txtime {
                return Err(FlagError::ReleaseHoldNeedsTxtime);
            }
            if horizon_us == 0 {
                return Err(FlagError::ReleaseHoldNeedsHorizon);
            }
            // `max` sets no bound, so the horizon cannot cap it.
            if hold != Duration::MAX && hold >= Duration::from_micros(u64::from(horizon_us)) {
                return Err(FlagError::ReleaseHoldNotBelowHorizon {
                    release_hold_us: u32::try_from(hold.as_micros()).unwrap_or(u32::MAX),
                    build_horizon_us: horizon_us,
                });
            }
        }
        Ok(flags)
    }

    /// Sets flag `name` from `value`.
    fn set(&mut self, name: &str, value: &str) -> Result<(), FlagError> {
        let bad = || FlagError::BadValue {
            flag: name.to_owned(),
            value: value.to_owned(),
        };
        let bool_value = || parse_bool(value).ok_or_else(bad);
        match name {
            "mode" => {
                self.mode = match value {
                    "server" => Mode::Server,
                    "client" => Mode::Client,
                    _ => return Err(bad()),
                }
            }
            "host" => self.host = value.to_owned(),
            "port" => self.port = value.parse().map_err(|_| bad())?,
            "pin" => self.pin = bool_value()?,
            "duration" => self.duration_secs = positive(value).ok_or_else(bad)?,
            "block_size" => self.block_size = positive(value).ok_or_else(bad)?,
            "writes_per_loop" => self.writes_per_loop = positive(value).ok_or_else(bad)?,
            "window" => self.window = value.parse().map_err(|_| bad())?,
            "autotune_window" => self.autotune_window = bool_value()?,
            "congestion" => {
                self.congestion = match value {
                    "newreno" => CongestionControl::NewReno,
                    "cubic" => CongestionControl::Cubic,
                    "bbr3" => CongestionControl::Bbr3,
                    _ => return Err(bad()),
                }
            }
            "bbr3_config" => self.bbr3 = parse_bbr3_config(self.bbr3, value).ok_or_else(bad)?,
            "pacing" => self.pacing = bool_value()?,
            "gso" => self.gso = bool_value()?,
            "max_cwnd_mss" => self.max_cwnd_mss = value.parse().map_err(|_| bad())?,
            "num_streams" => self.num_streams = positive(value).ok_or_else(bad)?,
            "bytes_per_stream" => self.bytes_per_stream = value.parse().map_err(|_| bad())?,
            "max_receive_packet_size" => {
                self.max_receive_packet_size = value.parse().map_err(|_| bad())?
            }
            "override_packet_size" => self.override_packet_size = bool_value()?,
            "compat_mvfst" => self.compat_mvfst = bool_value()?,
            "quic_version" => {
                self.quic_version = match value {
                    "v1" => QuicVersion::V1,
                    "mvfst" => QuicVersion::Mvfst,
                    _ => return Err(bad()),
                }
            }
            "stats" => self.stats = bool_value()?,
            "pacing_granularity_us" => {
                self.pacing_granularity_us = Some(positive(value).ok_or_else(bad)?)
            }
            "pacing_min_burst" => self.pacing_min_burst = Some(positive(value).ok_or_else(bad)?),
            "pacing_burst_credit" => self.pacing_burst_credit = Some(bool_value()?),
            "txtime" => self.txtime = bool_value()?,
            "rx_timestamps" => self.rx_timestamps = bool_value()?,
            "build_horizon_us" => self.build_horizon_us = Some(value.parse().map_err(|_| bad())?),
            "host_loop" => {
                self.host_loop = match value {
                    "tokio" => HostLoop::Tokio,
                    "manual" => HostLoop::Manual,
                    _ => return Err(bad()),
                }
            }
            "work_budget_us" => self.work_budget_us = value.parse().map_err(|_| bad())?,
            "cid_format" => {
                self.cid_format = match value {
                    "random" => CidFormat::Random,
                    "v2" => CidFormat::V2,
                    _ => return Err(bad()),
                }
            }
            "forward_group" => self.forward_group = value.parse().map_err(|_| bad())?,
            "num_server_worker" => self.num_server_worker = value.parse().map_err(|_| bad())?,
            "tls_backend" => {
                self.tls_backend = match value {
                    "inline" => TlsBackend::Inline,
                    "external" => TlsBackend::External,
                    _ => return Err(bad()),
                }
            }
            "num_conns" => self.num_conns = positive(value).ok_or_else(bad)?,
            "object_rate" => self.object_rate = value.parse().map_err(|_| bad())?,
            "latency_clock" => {
                self.latency_clock = match value {
                    "monotonic" => LatencyClock::Monotonic,
                    "realtime" => LatencyClock::Realtime,
                    _ => return Err(bad()),
                }
            }
            // An object holds at least its header.
            "object_size" => {
                self.object_size = value
                    .parse()
                    .ok()
                    .filter(|&size| size >= HEADER_LEN as u32)
                    .ok_or_else(bad)?
            }
            // The transport's bounds, checked here so that a bad value fails at parse.
            "initial_rtt_ms" => {
                self.initial_rtt_ms = Some(
                    positive(value)
                        .filter(|&ms: &u32| {
                            u128::from(ms) <= RecoveryConfig::MAX_TIMER_SETTING.as_millis()
                        })
                        .ok_or_else(bad)?,
                )
            }
            "loss_recovery" => {
                self.loss_recovery = match value {
                    "rfc9002" => LossRecoveryRules::Rfc9002,
                    "mvfst" => LossRecoveryRules::Mvfst,
                    _ => return Err(bad()),
                }
            }
            // 0 turns the hold off, as `--work_budget_us=0` does, and `max` sets no bound.
            "release_hold_us" => {
                self.release_hold = if value == "max" {
                    Some(Duration::MAX)
                } else {
                    let us: u32 = value.parse().map_err(|_| bad())?;
                    (us > 0).then(|| Duration::from_micros(u64::from(us)))
                }
            }
            "server_rx_calls" => self.server_rx_calls = positive(value).ok_or_else(bad)?,
            "rx_probe_datagrams" => self.rx_probe_datagrams = value.parse().map_err(|_| bad())?,
            "rx_probe_us" => self.rx_probe_us = value.parse().map_err(|_| bad())?,
            "handshakes" => self.handshakes = Some(positive(value).ok_or_else(bad)?),
            "handshake_kind" => {
                self.handshake_kind = Some(match value {
                    "full" => HandshakeKind::Full,
                    "resumed" => HandshakeKind::Resumed,
                    "zero_rtt" => HandshakeKind::ZeroRtt,
                    _ => return Err(bad()),
                })
            }
            "tickets" => self.tickets = bool_value()?,
            "tap" => {
                // A choice with records may add `,recvts`.
                let (records, recv_ts) = match value.split_once(',') {
                    None => (value, false),
                    Some((records, "recvts")) => (records, true),
                    Some(_) => return Err(bad()),
                };
                self.tap = match records {
                    "off" if !recv_ts => Tap::Off,
                    "recovery" => Tap::Recovery,
                    "send" => Tap::Send,
                    "acksample" => Tap::AckSample,
                    _ => return Err(bad()),
                };
                self.tap_recv_ts = recv_ts;
            }
            "ack_receive_timestamps" => {
                self.ack_receive_timestamps = Some(value.parse().map_err(|_| bad())?)
            }
            "pacing_cap" => self.pacing_cap = Some(value.parse().map_err(|_| bad())?),
            "burst_program" => {
                let program = burst_program(value).ok_or_else(bad)?;
                self.burst_program = Some(program.map_err(|error| FlagError::BadBurstProgram {
                    value: value.to_owned(),
                    error: error.to_string(),
                })?)
            }
            "signal_bucket" => {
                self.signal_bucket = Some(
                    value
                        .split_once(',')
                        .and_then(|(rate, burst)| Some((positive(rate)?, positive(burst)?)))
                        .ok_or_else(bad)?,
                )
            }
            // `off` installs no meter, and `inf` one that meters no turn.
            "phase_meter" => {
                self.phase_meter = match value {
                    "off" => None,
                    "inf" => Some(None),
                    _ => Some(Some(value.parse().map_err(|_| bad())?)),
                }
            }
            "phase_meter_seed" => self.phase_meter_seed = value.parse().map_err(|_| bad())?,
            // glog's flags, which mvfst tperf needs to print its results.
            "minloglevel" | "v" => {}
            "logtostderr" => {
                bool_value()?;
            }
            _ => return Err(FlagError::Unknown(name.to_owned())),
        }
        Ok(())
    }
}

/// The boolean flags, which gflags also takes as `--flag` and `--noflag`.
const BOOL_FLAGS: [&str; 12] = [
    "pin",
    "autotune_window",
    "pacing",
    "pacing_burst_credit",
    "txtime",
    "rx_timestamps",
    "gso",
    "override_packet_size",
    "compat_mvfst",
    "stats",
    "logtostderr",
    "tickets",
];

/// The flags that take a value, which gflags also takes from the next argument.
const VALUE_FLAGS: [&str; 44] = [
    "mode",
    "host",
    "port",
    "duration",
    "block_size",
    "writes_per_loop",
    "window",
    "congestion",
    "bbr3_config",
    "max_cwnd_mss",
    "num_streams",
    "bytes_per_stream",
    "max_receive_packet_size",
    "quic_version",
    "pacing_granularity_us",
    "pacing_min_burst",
    "build_horizon_us",
    "host_loop",
    "work_budget_us",
    "cid_format",
    "forward_group",
    "num_server_worker",
    "tls_backend",
    "num_conns",
    "object_rate",
    "object_size",
    "latency_clock",
    "initial_rtt_ms",
    "loss_recovery",
    "release_hold_us",
    "server_rx_calls",
    "rx_probe_datagrams",
    "rx_probe_us",
    "handshakes",
    "handshake_kind",
    "tap",
    "ack_receive_timestamps",
    "pacing_cap",
    "burst_program",
    "signal_bucket",
    "phase_meter",
    "phase_meter_seed",
    "minloglevel",
    "v",
];

/// Parses `<ceiling>,<burst_bytes>,<refill_rate>,<overhead>,<tail_rate>` and validates the
/// program, or returns `None` if the value does not parse.
fn burst_program(value: &str) -> Option<Result<BurstProgram, ConfigError>> {
    let fields: Vec<u64> = value
        .split(',')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let [ceiling, burst_bytes, refill_rate, overhead, tail_rate] = fields[..] else {
        return None;
    };
    let overhead = u16::try_from(overhead).ok()?;
    Some(BurstProgram::new(
        ceiling,
        burst_bytes,
        refill_rate,
        overhead,
        tail_rate,
    ))
}

/// Parses a number other than zero.
fn positive<T: FromStr + Default + PartialEq>(value: &str) -> Option<T> {
    value.parse().ok().filter(|number| *number != T::default())
}

/// Sets the BBR3 switches `value` names, as `<name>=<value>[,<name>=<value>...]`, over
/// `switches`. Each switch takes a boolean, and `rules` takes `draft` or `mvfst`.
fn parse_bbr3_config(mut switches: Bbr3Config, value: &str) -> Option<Bbr3Config> {
    for pair in value.split(',') {
        let (name, value) = pair.split_once('=')?;
        if name == "rules" {
            switches.rules = match value {
                "draft" => Bbr3Rules::Draft,
                "mvfst" => Bbr3Rules::Mvfst,
                _ => return None,
            };
            continue;
        }
        let on = parse_bool(value)?;
        match name {
            "spurious_undo" => switches.spurious_undo = on,
            "startup_loss_exit" => switches.startup_loss_exit = on,
            "inflight_longterm_cap" => switches.inflight_longterm_cap = on,
            "short_term_model" => switches.short_term_model = on,
            "pace_initial_window" => switches.pace_initial_window = on,
            "ack_aggregation_in_startup" => switches.ack_aggregation_in_startup = on,
            "reno_coexistence" => switches.reno_coexistence = on,
            "precautionary_probing" => switches.precautionary_probing = on,
            _ => return None,
        }
    }
    Some(switches)
}

/// Parses a boolean in gflags syntax.
fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "true" | "t" | "yes" | "y" | "1" => Some(true),
        "false" | "f" | "no" | "n" | "0" => Some(false),
        _ => None,
    }
}

/// Why the arguments start no run: they were refused, or they ask for the help text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlagError {
    /// `--help` asked for the help text, which this displays, instead of a run.
    Help,
    /// An unknown flag.
    Unknown(String),
    /// A flag that needs a value is the last argument.
    MissingValue(String),
    /// A server-only flag was set in client mode.
    ServerOnly(&'static str),
    /// A client-only flag was set in server mode.
    ClientOnly(&'static str),
    /// BBR3 was chosen without pacing, which it needs.
    Bbr3NeedsPacing,
    /// `--bbr3_config` was given with a controller other than BBR3, which ignores it.
    Bbr3ConfigNeedsBbr3,
    /// BBR3 was chosen for the client, which never paces.
    Bbr3ServerSide,
    /// A pacing flag was set without `--pacing`.
    NeedsPacing(&'static str),
    /// `--build_horizon_us` was set without `--txtime`.
    BuildHorizonNeedsTxtime,
    /// `--txtime` was set without `--pacing` or a `--build_horizon_us` above 0.
    TxtimeNeedsPacing,
    /// `--release_hold_us` was set without `--txtime`.
    ReleaseHoldNeedsTxtime,
    /// `--release_hold_us` was set without a `--build_horizon_us` above 0.
    ReleaseHoldNeedsHorizon,
    /// `--release_hold_us` is not below `--build_horizon_us`.
    ReleaseHoldNotBelowHorizon {
        /// `--release_hold_us`.
        release_hold_us: u32,
        /// `--build_horizon_us`.
        build_horizon_us: u32,
    },
    /// With `--pacing`, `--writes_per_loop`, the maximum burst, is below the minimum burst.
    BatchBelowMinimumBurst {
        /// `--writes_per_loop`.
        writes_per_loop: u16,
        /// The minimum burst.
        min_burst: u16,
    },
    /// `--forward_group` is neither 0 nor the server's worker count.
    ForwardGroupNotWorkerCount {
        /// `--forward_group`.
        forward_group: u16,
        /// The server's worker count.
        workers: u32,
    },
    /// A flag whose server runs one worker was set with `--num_server_worker` other than 1.
    NeedsOneWorker(&'static str),
    /// `--handshake_kind` was set without `--handshakes`.
    HandshakeKindNeedsHandshakes,
    /// The value does not parse or is out of the flag's range.
    BadValue {
        /// The flag's name.
        flag: String,
        /// The value given.
        value: String,
    },
    /// `--burst_program` parses but the program's validation refuses it.
    BadBurstProgram {
        /// The value given.
        value: String,
        /// The validation's error.
        error: String,
    },
}

/// Writes `heading`, then `flags` on lines of up to `HELP_WIDTH` columns.
fn write_flags<'a>(
    f: &mut fmt::Formatter<'_>,
    heading: &str,
    flags: impl Iterator<Item = &'a &'a str>,
) -> fmt::Result {
    write!(f, "{heading}\n ")?;
    let mut column = 1;
    for flag in flags {
        let width = flag.len() + 3;
        if column + width > HELP_WIDTH {
            write!(f, "\n ")?;
            column = 1;
        }
        write!(f, " --{flag}")?;
        column += width;
    }
    Ok(())
}

impl fmt::Display for FlagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Help => {
                write!(
                    f,
                    "usage: mvfstr-tperf [--flag=value ...]\n\n{LATENCY_CLOCK_HELP}\n\n"
                )?;
                write_flags(
                    f,
                    "Other flags, as --flag=value or --flag value:",
                    VALUE_FLAGS.iter().filter(|&&flag| flag != "latency_clock"),
                )?;
                write_flags(
                    f,
                    "\n\nBoolean flags, also as --flag or --noflag:",
                    BOOL_FLAGS.iter(),
                )
            }
            Self::Unknown(flag) => write!(f, "unknown command line flag '{flag}'"),
            Self::MissingValue(flag) => write!(f, "flag '{flag}' is missing its argument"),
            Self::ServerOnly(flag) => write!(f, "{flag} option is server only"),
            Self::ClientOnly(flag) => write!(f, "{flag} option is client only"),
            Self::Bbr3NeedsPacing => write!(
                f,
                "--congestion=bbr3 needs --pacing; mvfstr-tperf does not fall back to another controller"
            ),
            Self::Bbr3ConfigNeedsBbr3 => write!(f, "--bbr3_config needs --congestion=bbr3"),
            Self::Bbr3ServerSide => write!(
                f,
                "--congestion=bbr3 is server-side: the client never paces, so it takes newreno or cubic"
            ),
            Self::NeedsPacing(flag) => write!(f, "--{flag} needs --pacing"),
            Self::TxtimeNeedsPacing => write!(
                f,
                "--txtime needs --pacing or --build_horizon_us above 0: an unpaced connection that \
                 does not build ahead has no release times, so kernel release would only add a \
                 qdisc hop and a larger max_ack_delay"
            ),
            Self::BuildHorizonNeedsTxtime => write!(
                f,
                "--build_horizon_us needs --txtime: without kernel release the socket cannot hold \
                 a datagram until its release, so the server would build nothing ahead"
            ),
            Self::BatchBelowMinimumBurst {
                writes_per_loop,
                min_burst,
            } => write!(
                f,
                "with --pacing, --writes_per_loop={writes_per_loop} caps each pacing burst below \
                 the minimum burst of {min_burst}"
            ),
            Self::ForwardGroupNotWorkerCount {
                forward_group,
                workers,
            } => write!(
                f,
                "--forward_group={forward_group} must be 0 or the server's worker count, which is \
                 {workers}"
            ),
            Self::NeedsOneWorker(flag) => write!(f, "--{flag} needs --num_server_worker=1"),
            Self::BadValue { flag, value } => {
                write!(f, "illegal value '{value}' specified for flag '{flag}'")
            }
            Self::HandshakeKindNeedsHandshakes => write!(
                f,
                "--handshake_kind needs --handshakes: without it the client runs the throughput \
                 benchmark"
            ),
            Self::BadBurstProgram { value, error } => {
                write!(
                    f,
                    "illegal value '{value}' specified for flag 'burst_program': {error}"
                )
            }
            Self::ReleaseHoldNeedsTxtime => write!(
                f,
                "--release_hold_us needs --txtime: only a socket with kernel release holds runs"
            ),
            Self::ReleaseHoldNeedsHorizon => write!(
                f,
                "--release_hold_us needs --build_horizon_us above 0: only the runs of connections \
                 that build ahead are held"
            ),
            Self::ReleaseHoldNotBelowHorizon {
                release_hold_us,
                build_horizon_us,
            } => write!(
                f,
                "--release_hold_us={release_hold_us} is not below \
                 --build_horizon_us={build_horizon_us}; --release_hold_us=max sets no bound"
            ),
        }
    }
}

impl std::error::Error for FlagError {}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use super::*;

    #[test]
    fn the_defaults_are_mvfst_tperfs() {
        let flags = Flags::default();
        let expected = Flags {
            mode: Mode::Server,
            host: "::1".to_owned(),
            port: 6666,
            pin: false,
            duration_secs: 10,
            block_size: 1024 * 1024,
            writes_per_loop: 44,
            window: 1024 * 1024,
            autotune_window: true,
            congestion: CongestionControl::Cubic,
            bbr3: Bbr3Config::default(),
            pacing: false,
            gso: true,
            // mvfst's large maximum congestion window, in datagrams.
            max_cwnd_mss: 860_000,
            num_streams: 1,
            bytes_per_stream: 0,
            // mvfst's default max_udp_payload_size.
            max_receive_packet_size: 1452,
            override_packet_size: true,
            compat_mvfst: true,
            quic_version: QuicVersion::V1,
            stats: false,
            pacing_granularity_us: None,
            pacing_min_burst: None,
            pacing_burst_credit: None,
            txtime: false,
            build_horizon_us: None,
            rx_timestamps: false,
            host_loop: HostLoop::Tokio,
            work_budget_us: 0,
            cid_format: CidFormat::Random,
            forward_group: 0,
            num_server_worker: 1,
            tls_backend: TlsBackend::Inline,
            num_conns: 1,
            object_rate: 0,
            object_size: 1200,
            latency_clock: LatencyClock::Monotonic,
            initial_rtt_ms: None,
            loss_recovery: LossRecoveryRules::Rfc9002,
            release_hold: None,
            server_rx_calls: 32,
            rx_probe_datagrams: 2_048,
            rx_probe_us: 0,
            handshakes: None,
            handshake_kind: None,
            tickets: false,
            tap: Tap::Off,
            tap_recv_ts: false,
            ack_receive_timestamps: None,
            pacing_cap: None,
            burst_program: None,
            signal_bucket: None,
            phase_meter: None,
            phase_meter_seed: PHASE_METER_SEED,
        };
        assert_eq!(flags, expected);
    }

    fn parse(args: &[&str]) -> Result<Flags, FlagError> {
        Flags::parse(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn the_tap_flag_takes_off_recovery_send_or_acksample_on_the_server_only() {
        assert_eq!(parse(&[]).map(|flags| flags.tap), Ok(Tap::Off));
        assert_eq!(parse(&["--tap=off"]).map(|flags| flags.tap), Ok(Tap::Off));
        assert_eq!(
            parse(&["--tap=recovery"]).map(|flags| flags.tap),
            Ok(Tap::Recovery)
        );
        assert_eq!(
            parse(&["--tap=acksample"]).map(|flags| flags.tap),
            Ok(Tap::AckSample)
        );
        assert_eq!(
            parse(&["--tap", "send"]).map(|flags| flags.tap),
            Ok(Tap::Send)
        );
        for value in ["all", "base", "ull"] {
            assert_eq!(
                parse(&[&format!("--tap={value}")]),
                Err(FlagError::BadValue {
                    flag: "tap".to_owned(),
                    value: value.to_owned(),
                })
            );
        }
        for value in ["recovery", "send", "acksample"] {
            assert_eq!(
                parse(&["--mode=client", &format!("--tap={value}")]),
                Err(FlagError::ServerOnly("tap"))
            );
        }
        assert!(parse(&["--mode=client", "--tap=off"]).is_ok());
        assert_eq!(
            [Tap::Off, Tap::Recovery, Tap::Send, Tap::AckSample].map(Tap::mask),
            [0, 0x000f, 0x001f, 0x0800]
        );
    }

    #[test]
    fn the_loss_recovery_flag_takes_rfc9002_or_mvfst_on_either_side() {
        assert_eq!(
            parse(&[]).map(|flags| flags.loss_recovery),
            Ok(LossRecoveryRules::Rfc9002)
        );
        assert_eq!(
            parse(&["--loss_recovery=mvfst"]).map(|flags| flags.loss_recovery),
            Ok(LossRecoveryRules::Mvfst)
        );
        assert_eq!(
            parse(&["--loss_recovery", "rfc9002"]).map(|flags| flags.loss_recovery),
            Ok(LossRecoveryRules::Rfc9002)
        );
        assert_eq!(
            parse(&["--mode=client", "--loss_recovery", "mvfst"]).map(|flags| flags.loss_recovery),
            Ok(LossRecoveryRules::Mvfst)
        );
        assert_eq!(
            parse(&["--loss_recovery=x"]),
            Err(FlagError::BadValue {
                flag: "loss_recovery".to_owned(),
                value: "x".to_owned(),
            })
        );
    }

    #[test]
    fn the_tap_flag_adds_the_recv_ts_bit_to_a_choice_with_records_on_the_server_only() {
        assert_eq!(
            parse(&["--tap=recovery,recvts"]).map(|flags| (flags.tap, flags.tap_mask())),
            Ok((Tap::Recovery, 0x008f))
        );
        assert_eq!(
            parse(&["--tap", "send,recvts"]).map(|flags| (flags.tap, flags.tap_mask())),
            Ok((Tap::Send, 0x009f))
        );
        assert_eq!(
            parse(&["--tap=acksample,recvts"]).map(|flags| flags.tap_mask()),
            Ok(0x0880)
        );
        assert_eq!(
            parse(&["--tap=recovery"]).map(|flags| flags.tap_mask()),
            Ok(0x000f)
        );
        for value in [
            "off,recvts",
            "recvts",
            "recovery,all",
            "recovery,recvts,recvts",
        ] {
            assert_eq!(
                parse(&[&format!("--tap={value}")]),
                Err(FlagError::BadValue {
                    flag: "tap".to_owned(),
                    value: value.to_owned(),
                }),
                "{value}"
            );
        }
        assert_eq!(
            parse(&["--mode=client", "--tap=recovery,recvts"]),
            Err(FlagError::ServerOnly("tap"))
        );
    }

    #[test]
    fn ack_receive_timestamps_takes_a_maximum_or_0_on_the_server_only() {
        let max = |args: &[&str]| parse(args).map(|flags| flags.ack_receive_timestamps);
        assert_eq!(max(&[]), Ok(None));
        assert_eq!(max(&["--ack_receive_timestamps=30"]), Ok(Some(30)));
        assert_eq!(max(&["--ack_receive_timestamps", "8"]), Ok(Some(8)));
        assert_eq!(max(&["--ack_receive_timestamps=0"]), Ok(Some(0)));
        for value in ["-1", "x", ""] {
            assert_eq!(
                parse(&[&format!("--ack_receive_timestamps={value}")]),
                Err(FlagError::BadValue {
                    flag: "ack_receive_timestamps".to_owned(),
                    value: value.to_owned(),
                }),
                "{value:?}"
            );
        }
        for value in ["30", "0"] {
            assert_eq!(
                parse(&[
                    "--mode=client",
                    &format!("--ack_receive_timestamps={value}")
                ]),
                Err(FlagError::ServerOnly("ack_receive_timestamps")),
                "{value}"
            );
        }
    }

    #[test]
    fn every_flag_takes_the_flag_equals_value_form() {
        let client = parse(&[
            "--mode=client",
            "--host=127.0.0.1",
            "--port=7000",
            "--pin=true",
            "--duration=3",
            "--block_size=4096",
            "--writes_per_loop=16",
            "--window=2097152",
            "--autotune_window=false",
            "--congestion=newreno",
            "--pacing=true",
            "--gso=false",
            "--max_cwnd_mss=1000",
            "--max_receive_packet_size=1350",
            "--override_packet_size=false",
            "--compat_mvfst=false",
            "--quic_version=mvfst",
            "--stats=true",
            "--initial_rtt_ms=100",
        ])
        .unwrap();
        assert_eq!(
            client,
            Flags {
                mode: Mode::Client,
                host: "127.0.0.1".to_owned(),
                port: 7000,
                pin: true,
                duration_secs: 3,
                block_size: 4096,
                writes_per_loop: 16,
                window: 2 * 1024 * 1024,
                autotune_window: false,
                congestion: CongestionControl::NewReno,
                bbr3: Bbr3Config::default(),
                pacing: true,
                gso: false,
                max_cwnd_mss: 1000,
                num_streams: 1,
                bytes_per_stream: 0,
                max_receive_packet_size: 1350,
                override_packet_size: false,
                compat_mvfst: false,
                quic_version: QuicVersion::Mvfst,
                stats: true,
                pacing_granularity_us: None,
                pacing_min_burst: None,
                pacing_burst_credit: None,
                txtime: false,
                build_horizon_us: None,
                rx_timestamps: false,
                host_loop: HostLoop::Tokio,
                work_budget_us: 0,
                cid_format: CidFormat::Random,
                forward_group: 0,
                num_server_worker: 1,
                tls_backend: TlsBackend::Inline,
                num_conns: 1,
                object_rate: 0,
                object_size: 1200,
                latency_clock: LatencyClock::Monotonic,
                initial_rtt_ms: Some(100),
                loss_recovery: LossRecoveryRules::Rfc9002,
                release_hold: None,
                server_rx_calls: 32,
                rx_probe_datagrams: 2_048,
                rx_probe_us: 0,
                handshakes: None,
                handshake_kind: None,
                tickets: false,
                tap: Tap::Off,
                tap_recv_ts: false,
                ack_receive_timestamps: None,
                pacing_cap: None,
                burst_program: None,
                signal_bucket: None,
                phase_meter: None,
                phase_meter_seed: PHASE_METER_SEED,
            }
        );
        let server = parse(&[
            "--mode=server",
            "--num_streams=4",
            "--bytes_per_stream=1000000",
            "--congestion=cubic",
            "--quic_version=v1",
            "--tls_backend=external",
        ])
        .unwrap();
        assert_eq!(
            server,
            Flags {
                num_streams: 4,
                bytes_per_stream: 1_000_000,
                tls_backend: TlsBackend::External,
                ..Flags::default()
            }
        );
        let inline = parse(&["--tls_backend", "inline"]).unwrap();
        assert_eq!(inline.tls_backend, TlsBackend::Inline);
    }

    #[test]
    fn the_work_budget_takes_its_slice_in_microseconds_and_zero_turns_it_off() {
        assert_eq!(Flags::default().work_budget_us, 0, "off by default");
        assert_eq!(
            parse(&["--work_budget_us=250"]).unwrap().work_budget_us,
            250
        );
        assert_eq!(
            parse(&["--work_budget_us", "100"]).unwrap().work_budget_us,
            100
        );
        assert_eq!(parse(&["--work_budget_us=0"]).unwrap().work_budget_us, 0);
    }

    #[test]
    fn the_server_reads_up_to_32_calls_a_phase_and_probes_at_2048_datagrams_with_no_time_trigger_and_both_probe_flags_at_0_turn_the_probe_off()
     {
        let flags = Flags::default();
        assert_eq!(
            (
                flags.server_rx_calls,
                flags.rx_probe_datagrams,
                flags.rx_probe_us
            ),
            (32, 2_048, 0)
        );
        let count = std::num::NonZeroU64::new(2_048);
        assert_eq!(
            flags.rx_probe(),
            Some(RxProbe {
                datagrams: count,
                after: None,
            }),
            "the count alone by default"
        );
        // The parent's reads: four calls a phase and no probe.
        let parent = parse(&[
            "--server_rx_calls=4",
            "--rx_probe_datagrams=0",
            "--rx_probe_us=0",
        ])
        .unwrap();
        assert_eq!(
            (
                parent.server_rx_calls,
                parent.rx_probe_datagrams,
                parent.rx_probe_us
            ),
            (4, 0, 0)
        );
        assert_eq!(parent.rx_probe(), None, "both probe flags at 0: no probe");
        assert_eq!(
            parse(&["--rx_probe_datagrams=0"]).unwrap().rx_probe(),
            None,
            "no count and, by default, no time: no probe"
        );
        let ms2 = Some(Duration::from_millis(2));
        assert_eq!(
            parse(&["--rx_probe_us=2000"]).unwrap().rx_probe(),
            Some(RxProbe {
                datagrams: count,
                after: ms2,
            }),
            "the time trigger beside the count"
        );
        assert_eq!(
            parse(&["--rx_probe_datagrams=0", "--rx_probe_us=2000"])
                .unwrap()
                .rx_probe(),
            Some(RxProbe {
                datagrams: None,
                after: ms2,
            }),
            "no count"
        );
        let next = parse(&[
            "--server_rx_calls",
            "64",
            "--rx_probe_datagrams",
            "8192",
            "--rx_probe_us",
            "4000",
        ])
        .unwrap();
        assert_eq!(
            next.rx_probe(),
            Some(RxProbe {
                datagrams: std::num::NonZeroU64::new(8_192),
                after: Some(Duration::from_millis(4)),
            }),
            "from the next argument"
        );
        assert_eq!(next.server_rx_calls, 64);
        for arg in ["--server_rx_calls=0", "--server_rx_calls=65536"] {
            assert!(
                matches!(parse(&[arg]), Err(FlagError::BadValue { .. })),
                "{arg}"
            );
        }
        let client = parse(&["--mode=client", "--server_rx_calls=8"]).unwrap();
        assert_eq!(
            client.server_rx_calls, 8,
            "a client takes them and ignores them"
        );
    }

    #[test]
    fn booleans_take_the_bare_and_no_forms_and_one_dash_works_like_two() {
        let flags = parse(&[
            "--pacing",
            "--nogso",
            "-stats",
            "-noautotune_window",
            "--pin=1",
        ])
        .unwrap();
        assert!(flags.pacing && flags.stats && flags.pin);
        assert!(!flags.gso && !flags.autotune_window);
        let flags = parse(&[
            "-mode=client",
            "--override_packet_size=f",
            "--compat_mvfst=no",
        ])
        .unwrap();
        assert_eq!(flags.mode, Mode::Client);
        assert!(!flags.override_packet_size && !flags.compat_mvfst);
        assert_eq!(
            parse(&["--noport"]),
            Err(FlagError::Unknown("noport".to_owned())),
            "only booleans have a no form"
        );
    }

    #[test]
    fn other_flags_also_take_their_value_from_the_next_argument() {
        let flags = parse(&[
            "--port",
            "7000",
            "-host",
            "127.0.0.1",
            "--mode",
            "client",
            "--pacing",
        ])
        .unwrap();
        assert_eq!((flags.port, flags.host.as_str()), (7000, "127.0.0.1"));
        assert_eq!(flags.mode, Mode::Client);
        assert!(flags.pacing, "a boolean never takes the next argument");
        assert_eq!(
            parse(&["--duration"]),
            Err(FlagError::MissingValue("duration".to_owned()))
        );
    }

    #[test]
    fn values_outside_a_flags_range_are_refused() {
        for arg in [
            "--duration=0",
            "--block_size=0",
            "--writes_per_loop=0",
            "--num_streams=0",
            "--port=65536",
            "--duration=-1",
            "--congestion=bbr",
            "--pacing=maybe",
            "--pacing_granularity_us=0",
            "--pacing_min_burst=0",
            "--pacing_min_burst=65536",
            "--tls_backend=fizz",
        ] {
            let (flag, value) = arg[2..].split_once('=').unwrap();
            assert_eq!(
                parse(&[arg]),
                Err(FlagError::BadValue {
                    flag: flag.to_owned(),
                    value: value.to_owned(),
                }),
                "{arg}"
            );
        }
    }

    #[test]
    fn congestion_bbr3_selects_bbr3_and_bbr_and_bbr2_stay_refused() {
        // mvfst's spelling.
        let flags = parse(&["--congestion=bbr3", "--pacing"]).unwrap();
        assert_eq!(flags.congestion, CongestionControl::Bbr3);
        for value in ["bbr", "bbr2"] {
            assert_eq!(
                parse(&[&format!("--congestion={value}"), "--pacing"]),
                Err(FlagError::BadValue {
                    flag: "congestion".to_owned(),
                    value: value.to_owned(),
                })
            );
        }
    }

    #[test]
    fn bbr3_without_pacing_is_refused_rather_than_replaced() {
        // mvfst's tperf falls back to CUBIC with an error log.
        for args in [
            &["--congestion=bbr3"][..],
            &["--congestion=bbr3", "--nopacing"],
        ] {
            assert_eq!(parse(args), Err(FlagError::Bbr3NeedsPacing), "{args:?}");
        }
        assert!(parse(&["--pacing", "--congestion=bbr3"]).is_ok());
    }

    #[test]
    fn bbr3_config_turns_off_the_named_bbr3_switches_and_leaves_the_rest_on() {
        assert_eq!(
            parse(&["--congestion=bbr3", "--pacing"]).map(|flags| flags.bbr3),
            Ok(Bbr3Config::default())
        );
        let flags = parse(&[
            "--congestion=bbr3",
            "--pacing",
            "--bbr3_config=spurious_undo=false,short_term_model=false",
        ])
        .unwrap();
        assert_eq!(
            flags.bbr3,
            Bbr3Config {
                spurious_undo: false,
                short_term_model: false,
                ..Bbr3Config::default()
            }
        );
        // The other two names, gflags' booleans, the next-argument form, and the flag before the
        // controller.
        let flags = parse(&[
            "--bbr3_config",
            "startup_loss_exit=f,inflight_longterm_cap=0,spurious_undo=yes",
            "--pacing",
            "--congestion=bbr3",
        ])
        .unwrap();
        assert_eq!(
            flags.bbr3,
            Bbr3Config {
                startup_loss_exit: false,
                inflight_longterm_cap: false,
                ..Bbr3Config::default()
            }
        );
    }

    #[test]
    fn bbr3_config_names_the_paced_initial_window() {
        let flags = parse(&[
            "--congestion=bbr3",
            "--pacing",
            "--bbr3_config=pace_initial_window=false",
        ])
        .unwrap();
        assert_eq!(
            flags.bbr3,
            Bbr3Config {
                pace_initial_window: false,
                ..Bbr3Config::default()
            }
        );
    }

    #[test]
    fn bbr3_config_names_ack_aggregation_in_startup_and_the_rules() {
        let bbr3 = |value: &str| {
            parse(&[
                "--congestion=bbr3",
                "--pacing",
                &format!("--bbr3_config={value}"),
            ])
            .map(|flags| flags.bbr3)
        };
        assert_eq!(
            bbr3("ack_aggregation_in_startup=false,rules=mvfst"),
            Ok(Bbr3Config {
                ack_aggregation_in_startup: false,
                rules: Bbr3Rules::Mvfst,
                ..Bbr3Config::default()
            })
        );
        // The last value wins.
        assert_eq!(
            bbr3("rules=mvfst,rules=draft,ack_aggregation_in_startup=true"),
            Ok(Bbr3Config::default())
        );
        assert_eq!(
            bbr3("rules=draft,rules=mvfst").map(|b| b.rules),
            Ok(Bbr3Rules::Mvfst)
        );
        for value in [
            "rules=",
            "rules=true",
            "rules=Mvfst",
            "rules=rfc",
            "ack_aggregation_in_startup=mvfst",
            "ack_aggregation_in_startup=maybe",
        ] {
            assert_eq!(
                bbr3(value),
                Err(FlagError::BadValue {
                    flag: "bbr3_config".to_owned(),
                    value: value.to_owned(),
                }),
                "{value}"
            );
        }
    }

    #[test]
    fn bbr3_config_names_reno_coexistence() {
        let bbr3 = |value: &str| {
            parse(&[
                "--congestion=bbr3",
                "--pacing",
                &format!("--bbr3_config={value}"),
            ])
            .map(|flags| flags.bbr3)
        };
        assert_eq!(
            bbr3("reno_coexistence=false"),
            Ok(Bbr3Config {
                reno_coexistence: false,
                ..Bbr3Config::default()
            })
        );
        // The last value wins, and it takes gflags' booleans.
        assert_eq!(
            bbr3("reno_coexistence=f,reno_coexistence=1"),
            Ok(Bbr3Config::default())
        );
        for value in ["reno_coexistence=mvfst", "reno_coexistence="] {
            assert_eq!(
                bbr3(value),
                Err(FlagError::BadValue {
                    flag: "bbr3_config".to_owned(),
                    value: value.to_owned(),
                }),
                "{value}"
            );
        }
    }

    #[test]
    fn bbr3_config_names_precautionary_probing() {
        let bbr3 = |value: &str| {
            parse(&[
                "--congestion=bbr3",
                "--pacing",
                &format!("--bbr3_config={value}"),
            ])
            .map(|flags| flags.bbr3)
        };
        assert_eq!(
            bbr3("precautionary_probing=false"),
            Ok(Bbr3Config {
                precautionary_probing: false,
                ..Bbr3Config::default()
            })
        );
        // The last value wins, and it takes gflags' booleans.
        assert_eq!(
            bbr3("precautionary_probing=no,precautionary_probing=t"),
            Ok(Bbr3Config::default())
        );
        for value in ["precautionary_probing=mvfst", "precautionary_probing="] {
            assert_eq!(
                bbr3(value),
                Err(FlagError::BadValue {
                    flag: "bbr3_config".to_owned(),
                    value: value.to_owned(),
                }),
                "{value}"
            );
        }
    }

    #[test]
    fn bbr3_config_refuses_an_unknown_switch_or_a_bad_boolean() {
        for value in [
            "pace=false",
            "spurious_undo=maybe",
            "spurious_undo",
            "short_term_model=",
        ] {
            assert_eq!(
                parse(&[
                    "--congestion=bbr3",
                    "--pacing",
                    &format!("--bbr3_config={value}"),
                ]),
                Err(FlagError::BadValue {
                    flag: "bbr3_config".to_owned(),
                    value: value.to_owned(),
                }),
                "{value}"
            );
        }
    }

    #[test]
    fn bbr3_config_needs_bbr3() {
        for args in [
            &["--bbr3_config=spurious_undo=false"][..],
            &["--congestion=cubic", "--bbr3_config=short_term_model=false"],
            &[
                "--congestion=newreno",
                "--pacing",
                "--bbr3_config=startup_loss_exit=false",
            ],
            // Also when it leaves every switch on.
            &["--bbr3_config=spurious_undo=true"],
            &[
                "--congestion=cubic",
                "--bbr3_config",
                "short_term_model=true",
            ],
            &[
                "--congestion=newreno",
                "--pacing",
                "--bbr3_config=startup_loss_exit=1,inflight_longterm_cap=yes",
            ],
        ] {
            assert_eq!(parse(args), Err(FlagError::Bbr3ConfigNeedsBbr3), "{args:?}");
        }
    }

    #[test]
    fn a_client_refuses_bbr3_as_server_side_even_with_pacing() {
        // The client of mvfst's tperf paces only for bbr and falls back to CUBIC.
        for args in [
            &["--mode=client", "--congestion=bbr3"][..],
            &["--congestion=bbr3", "--pacing", "--mode=client"],
        ] {
            assert_eq!(parse(args), Err(FlagError::Bbr3ServerSide), "{args:?}");
        }
    }

    #[test]
    fn a_client_refuses_the_server_only_stream_flags() {
        assert_eq!(
            parse(&["--bytes_per_stream=10", "--mode=client"]),
            Err(FlagError::ServerOnly("bytes_per_stream")),
            "checked once every flag is read"
        );
        assert_eq!(
            parse(&["--mode=client", "--tls_backend=external"]),
            Err(FlagError::ServerOnly("tls_backend"))
        );
        assert!(parse(&["--mode=client", "--num_streams=1", "--bytes_per_stream=0"]).is_ok());
    }

    #[test]
    fn handshakes_handshake_kind_and_tickets_parse_and_each_side_refuses_the_others() {
        assert_eq!(
            parse(&[
                "--mode=client",
                "--handshakes=5",
                "--handshake_kind=resumed"
            ]),
            Ok(Flags {
                mode: Mode::Client,
                handshakes: Some(5),
                handshake_kind: Some(HandshakeKind::Resumed),
                ..Flags::default()
            })
        );
        for (value, kind) in [
            ("full", HandshakeKind::Full),
            ("resumed", HandshakeKind::Resumed),
            ("zero_rtt", HandshakeKind::ZeroRtt),
        ] {
            assert_eq!(
                parse(&[
                    "--mode",
                    "client",
                    "--handshakes",
                    "2000",
                    "--handshake_kind",
                    value
                ])
                .map(|flags| (flags.handshakes, flags.handshake_kind)),
                Ok((Some(2000), Some(kind))),
                "{value}"
            );
        }
        assert_eq!(
            parse(&["--mode=client", "--handshakes=5"]).map(|flags| flags.handshake_kind),
            Ok(None),
            "a full handshake unless the kind is given"
        );
        assert_eq!(
            parse(&["--handshakes=6", "--tickets"]),
            Ok(Flags {
                handshakes: Some(6),
                tickets: true,
                ..Flags::default()
            }),
            "a server takes the connections it serves before it exits, and tickets"
        );
        assert!(parse(&["--tickets=true"]).unwrap().tickets);
        assert!(!parse(&["--tickets", "--notickets"]).unwrap().tickets);
        assert_eq!(
            parse(&["--handshake_kind=resumed"]),
            Err(FlagError::ClientOnly("handshake_kind")),
            "a server is not told the kind"
        );
        assert_eq!(
            parse(&["--mode=client", "--handshakes=5", "--tickets"]),
            Err(FlagError::ServerOnly("tickets"))
        );
        assert_eq!(
            parse(&["--mode=client", "--handshake_kind=zero_rtt"]),
            Err(FlagError::HandshakeKindNeedsHandshakes),
            "a kind without --handshakes would run the throughput benchmark"
        );
        for arg in [
            "--handshakes=0",
            "--handshakes=-1",
            "--handshakes=many",
            "--handshake_kind=psk",
            "--tickets=maybe",
            "--tls_backend=fizz",
        ] {
            let (flag, value) = arg[2..].split_once('=').unwrap();
            assert_eq!(
                parse(&["--mode=client", arg]),
                Err(FlagError::BadValue {
                    flag: flag.to_owned(),
                    value: value.to_owned(),
                }),
                "{arg}"
            );
        }
    }

    #[test]
    fn a_paced_server_takes_a_pacing_cap_a_burst_program_and_a_signal_bucket_in_both_forms() {
        let program = BurstProgram::new(10_000_000, 1_000_000, 1_000, 28, 1_000_000).unwrap();
        let expected = (
            NonZeroU64::new(2_000_000),
            Some(program),
            Some((3_000_000, 100_000)),
        );
        let joined = parse(&[
            "--pacing",
            "--pacing_cap=2000000",
            "--burst_program=10000000,1000000,1000,28,1000000",
            "--signal_bucket=3000000,100000",
        ])
        .unwrap();
        assert_eq!(
            (
                joined.pacing_cap,
                joined.burst_program,
                joined.signal_bucket
            ),
            expected
        );
        let split = parse(&[
            "--pacing",
            "--pacing_cap",
            "2000000",
            "--burst_program",
            "10000000,1000000,1000,28,1000000",
            "--signal_bucket",
            "3000000,100000",
        ])
        .unwrap();
        assert_eq!(
            (split.pacing_cap, split.burst_program, split.signal_bucket),
            expected
        );
        let unpaced = parse(&["--signal_bucket=3000000,100000"]).unwrap();
        assert_eq!(
            unpaced.signal_bucket,
            Some((3_000_000, 100_000)),
            "a bucket limits an unpaced connection too"
        );
    }

    #[test]
    fn the_cap_the_program_and_the_bucket_are_server_only_and_the_cap_and_program_need_pacing() {
        for (arg, flag) in [
            ("--pacing_cap=2000000", "pacing_cap"),
            (
                "--burst_program=10000000,1000000,1000,28,1000000",
                "burst_program",
            ),
            ("--signal_bucket=3000000,100000", "signal_bucket"),
        ] {
            assert_eq!(
                parse(&["--mode=client", "--pacing", arg]),
                Err(FlagError::ServerOnly(flag)),
                "{arg}"
            );
        }
        for (arg, flag) in [
            ("--pacing_cap=2000000", "pacing_cap"),
            (
                "--burst_program=10000000,1000000,1000,28,1000000",
                "burst_program",
            ),
        ] {
            assert_eq!(parse(&[arg]), Err(FlagError::NeedsPacing(flag)), "{arg}");
        }
    }

    #[test]
    fn a_cap_a_program_or_a_bucket_outside_its_range_is_refused() {
        for arg in [
            "--pacing_cap=0",
            "--pacing_cap=fast",
            "--burst_program=10000000,1000000,1000,28",
            "--burst_program=10000000,1000000,1000,28,1000000,1",
            "--burst_program=10000000,1000000,1000,65536,1000000",
            "--signal_bucket=3000000",
            "--signal_bucket=0,100000",
            "--signal_bucket=3000000,0",
        ] {
            let (flag, value) = arg[2..].split_once('=').unwrap();
            assert_eq!(
                parse(&["--pacing", arg]),
                Err(FlagError::BadValue {
                    flag: flag.to_owned(),
                    value: value.to_owned(),
                }),
                "{arg}"
            );
        }
        // The program's own validation: a refill rate of 0 and a ceiling below the tail rate.
        for (value, field) in [
            ("10000000,1000000,0,28,1000000", "refill_rate"),
            ("1000,1000000,1000,28,1000000", "ceiling"),
        ] {
            let error = parse(&["--pacing", &format!("--burst_program={value}")]).unwrap_err();
            assert_eq!(
                error,
                FlagError::BadBurstProgram {
                    value: value.to_owned(),
                    error: format!("`{field}` is out of range"),
                },
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "illegal value '{value}' specified for flag 'burst_program': `{field}` is out \
                     of range"
                )
            );
        }
    }

    #[test]
    fn the_pacing_flags_override_the_tick_and_the_minimum_burst() {
        let flags = parse(&[
            "--pacing",
            "--pacing_granularity_us=100",
            "--pacing_min_burst",
            "8",
            "--pacing_burst_credit=false",
        ])
        .unwrap();
        assert_eq!(
            (
                flags.pacing_granularity_us,
                flags.pacing_min_burst,
                flags.pacing_burst_credit
            ),
            (Some(100), Some(8), Some(false))
        );
        // The burst credit is a boolean flag, in each of gflags' forms.
        for (arg, credit) in [
            ("--nopacing_burst_credit", false),
            ("--pacing_burst_credit", true),
            ("--pacing_burst_credit=true", true),
        ] {
            assert_eq!(
                parse(&["--pacing", arg]).map(|flags| flags.pacing_burst_credit),
                Ok(Some(credit)),
                "{arg}"
            );
        }
        assert_eq!(
            parse(&["--pacing"]).map(|flags| flags.pacing_burst_credit),
            Ok(None)
        );
    }

    #[test]
    fn rx_timestamps_turns_on_software_receive_timestamps() {
        assert!(!Flags::default().rx_timestamps);
        assert!(parse(&["--rx_timestamps"]).unwrap().rx_timestamps);
        assert!(parse(&["--rx_timestamps=true"]).unwrap().rx_timestamps);
        assert!(
            !parse(&["--rx_timestamps", "--norx_timestamps"])
                .unwrap()
                .rx_timestamps
        );
    }

    #[test]
    fn txtime_and_build_horizon_us_set_kernel_release_and_the_horizon() {
        let flags = parse(&["--pacing", "--txtime", "--build_horizon_us=5000"]).unwrap();
        assert_eq!((flags.txtime, flags.build_horizon_us), (true, Some(5000)));
        let flags = parse(&["--pacing", "--txtime=true", "--build_horizon_us", "2000"]).unwrap();
        assert_eq!((flags.txtime, flags.build_horizon_us), (true, Some(2000)));
        let flags = parse(&["--pacing", "--notxtime"]).unwrap();
        assert_eq!((flags.txtime, flags.build_horizon_us), (false, None));
    }

    #[test]
    fn a_build_horizon_without_txtime_is_refused_rather_than_ignored() {
        // Without release support connections do not build ahead, whatever the endpoint's setting.
        for args in [
            &["--pacing", "--build_horizon_us=5000"][..],
            &["--pacing", "--build_horizon_us=5000", "--notxtime"],
        ] {
            assert_eq!(
                parse(args),
                Err(FlagError::BuildHorizonNeedsTxtime),
                "{args:?}"
            );
        }
        let message = FlagError::BuildHorizonNeedsTxtime.to_string();
        assert!(message.contains("--txtime"), "{message}");
    }

    #[test]
    fn txtime_without_pacing_is_refused_without_a_build_horizon_above_zero() {
        for args in [
            &["--txtime"][..],
            &["--txtime", "--nopacing"],
            &["--txtime", "--build_horizon_us=0"],
            &["--mode=client", "--txtime"],
        ] {
            assert_eq!(parse(args), Err(FlagError::TxtimeNeedsPacing), "{args:?}");
        }
        let message = FlagError::TxtimeNeedsPacing.to_string();
        assert!(
            message.contains("--txtime needs --pacing or --build_horizon_us above 0"),
            "the horizon is the alternative: {message}"
        );
    }

    #[test]
    fn txtime_without_pacing_is_accepted_with_a_build_horizon_above_zero() {
        // With a horizon the runs of unpaced connections are stamped, due at once.
        assert_eq!(
            parse(&["--txtime", "--build_horizon_us=5000"]),
            Ok(Flags {
                txtime: true,
                build_horizon_us: Some(5000),
                ..Flags::default()
            })
        );
        assert_eq!(
            parse(&["--nopacing", "--txtime", "--build_horizon_us", "1"]).map(|flags| (
                flags.pacing,
                flags.txtime,
                flags.build_horizon_us
            )),
            Ok((false, true, Some(1)))
        );
        assert_eq!(
            parse(&[
                "--txtime",
                "--build_horizon_us=5000",
                "--release_hold_us=100"
            ]),
            Ok(Flags {
                txtime: true,
                build_horizon_us: Some(5000),
                release_hold: Some(Duration::from_micros(100)),
                ..Flags::default()
            }),
            "a hold over unpaced connections"
        );
        assert_eq!(
            parse(&["--mode=client", "--txtime", "--build_horizon_us=5000"]),
            Ok(Flags {
                mode: Mode::Client,
                txtime: true,
                build_horizon_us: Some(5000),
                ..Flags::default()
            }),
            "the client takes both and ignores them"
        );
        // What else needs --pacing still does.
        assert_eq!(
            parse(&["--congestion=bbr3", "--txtime", "--build_horizon_us=5000"]),
            Err(FlagError::Bbr3NeedsPacing)
        );
        assert_eq!(
            parse(&[
                "--pacing_granularity_us=1000",
                "--txtime",
                "--build_horizon_us=5000"
            ]),
            Err(FlagError::NeedsPacing("pacing_granularity_us"))
        );
    }

    #[test]
    fn the_pacing_flags_are_refused_without_pacing() {
        for (arg, flag) in [
            ("--pacing_granularity_us=100", "pacing_granularity_us"),
            ("--pacing_min_burst=8", "pacing_min_burst"),
            ("--pacing_burst_credit=false", "pacing_burst_credit"),
            ("--pacing_burst_credit", "pacing_burst_credit"),
        ] {
            assert_eq!(parse(&[arg]), Err(FlagError::NeedsPacing(flag)), "{arg}");
            assert_eq!(
                parse(&[arg, "--nopacing"]),
                Err(FlagError::NeedsPacing(flag))
            );
        }
    }

    #[test]
    fn pacing_refuses_a_batch_below_the_minimum_burst() {
        // --writes_per_loop is the maximum burst, which may not be below the minimum.
        assert_eq!(
            parse(&["--pacing", "--writes_per_loop=4"]),
            Err(FlagError::BatchBelowMinimumBurst {
                writes_per_loop: 4,
                min_burst: 5,
            })
        );
        assert_eq!(
            parse(&["--pacing_min_burst=8", "--writes_per_loop=7", "--pacing"]),
            Err(FlagError::BatchBelowMinimumBurst {
                writes_per_loop: 7,
                min_burst: 8,
            })
        );
        assert!(parse(&["--writes_per_loop=4"]).is_ok(), "unpaced");
        assert!(parse(&["--pacing", "--pacing_min_burst=4", "--writes_per_loop=4"]).is_ok());
    }

    #[test]
    fn host_loop_chooses_the_workers_event_loop() {
        assert_eq!(
            parse(&["--host_loop=manual"]).map(|flags| flags.host_loop),
            Ok(HostLoop::Manual)
        );
        assert_eq!(
            parse(&["--host_loop=manual", "--host_loop", "tokio"]).map(|flags| flags.host_loop),
            Ok(HostLoop::Tokio)
        );
        assert_eq!(
            parse(&["--host_loop=epoll"]),
            Err(FlagError::BadValue {
                flag: "host_loop".to_owned(),
                value: "epoll".to_owned(),
            })
        );
    }

    #[test]
    fn cid_format_v2_chooses_mvfsts_version_2_ids() {
        assert_eq!(Flags::default().cid_format, CidFormat::Random);
        assert_eq!(
            parse(&["--cid_format=v2"]).map(|flags| flags.cid_format),
            Ok(CidFormat::V2)
        );
        assert_eq!(
            parse(&["--cid_format=v2", "--cid_format", "random"]).map(|flags| flags.cid_format),
            Ok(CidFormat::Random)
        );
        assert_eq!(
            parse(&["--cid_format=v3"]),
            Err(FlagError::BadValue {
                flag: "cid_format".to_owned(),
                value: "v3".to_owned(),
            })
        );
    }

    #[test]
    fn forward_group_takes_the_servers_worker_count_or_none() {
        assert_eq!(Flags::default().forward_group, 0);
        assert_eq!(
            parse(&["--num_server_worker=2", "--forward_group=2"]),
            Ok(Flags {
                num_server_worker: 2,
                forward_group: 2,
                ..Flags::default()
            })
        );
        assert_eq!(
            parse(&["--num_server_worker", "2", "--forward_group", "0"])
                .map(|flags| flags.forward_group),
            Ok(0)
        );
        assert_eq!(
            parse(&["--forward_group=1"]).map(|flags| flags.forward_group),
            Ok(1)
        );
        let one = parse(&["--forward_group=2"]);
        assert_eq!(
            one,
            Err(FlagError::ForwardGroupNotWorkerCount {
                forward_group: 2,
                workers: 1,
            }),
            "the server runs one worker by default"
        );
        assert_eq!(
            one.unwrap_err().to_string(),
            "--forward_group=2 must be 0 or the server's worker count, which is 1"
        );
        for group in ["--forward_group=3", "--forward_group=1"] {
            let two = parse(&["--num_server_worker=2", group]);
            let forward_group = group["--forward_group=".len()..].parse().unwrap();
            assert_eq!(
                two,
                Err(FlagError::ForwardGroupNotWorkerCount {
                    forward_group,
                    workers: 2,
                }),
                "{group}"
            );
            assert_eq!(
                two.unwrap_err().to_string(),
                format!(
                    "--forward_group={forward_group} must be 0 or the server's worker count, \
                     which is 2"
                )
            );
        }
        assert_eq!(
            parse(&["--num_server_worker=0", "--forward_group=4"]),
            Ok(Flags {
                num_server_worker: 0,
                forward_group: 4,
                ..Flags::default()
            }),
            "one worker per CPU: the server checks the group once it has counted its CPUs"
        );
        assert_eq!(
            parse(&["--mode=client", "--forward_group=1"]),
            Err(FlagError::ServerOnly("forward_group"))
        );
    }

    #[test]
    fn num_server_worker_defaults_to_one_and_takes_both_forms() {
        assert_eq!(Flags::default().num_server_worker, 1);
        assert_eq!(
            parse(&["--num_server_worker=4"]),
            Ok(Flags {
                num_server_worker: 4,
                ..Flags::default()
            })
        );
        assert_eq!(
            parse(&["--num_server_worker", "3"]).map(|flags| flags.num_server_worker),
            Ok(3)
        );
        assert_eq!(
            parse(&["--num_server_worker=4", "--num_server_worker=1"]),
            Ok(Flags::default()),
            "the last value wins"
        );
    }

    #[test]
    fn num_server_worker_zero_runs_one_worker_per_cpu() {
        assert_eq!(
            parse(&["--num_server_worker=0"]).map(|flags| flags.num_server_worker),
            Ok(0)
        );
    }

    #[test]
    fn num_server_worker_refuses_a_negative_or_non_numeric_value() {
        for value in ["-1", "many", "4294967296"] {
            assert_eq!(
                parse(&[&format!("--num_server_worker={value}")]),
                Err(FlagError::BadValue {
                    flag: "num_server_worker".to_owned(),
                    value: value.to_owned(),
                }),
                "{value}"
            );
        }
    }

    #[test]
    fn a_client_refuses_num_server_worker_other_than_one_and_takes_one() {
        assert_eq!(
            parse(&["--mode=client", "--num_server_worker=2"]),
            Err(FlagError::ServerOnly("num_server_worker"))
        );
        assert_eq!(
            parse(&["--num_server_worker=0", "--mode=client"]),
            Err(FlagError::ServerOnly("num_server_worker")),
            "checked once every flag is read"
        );
        assert_eq!(
            parse(&["--mode=client", "--num_server_worker=1"]),
            Ok(Flags {
                mode: Mode::Client,
                ..Flags::default()
            }),
            "1 on either side, as the server takes --num_conns=1"
        );
    }

    #[test]
    fn several_workers_refuse_the_external_tls_backend_and_handshakes_naming_both_flags() {
        // Those servers run one TLS host and read one worker's driver counters.
        for workers in ["--num_server_worker=2", "--num_server_worker=0"] {
            for (other, flag, name) in [
                (
                    "--tls_backend=external",
                    "tls_backend=external",
                    "--tls_backend",
                ),
                ("--handshakes=5", "handshakes", "--handshakes"),
            ] {
                for args in [[workers, other], [other, workers]] {
                    let error = parse(&args).unwrap_err();
                    assert_eq!(error, FlagError::NeedsOneWorker(flag), "{args:?}");
                    let message = error.to_string();
                    assert!(
                        message.contains("--num_server_worker") && message.contains(name),
                        "{args:?}: {message}"
                    );
                }
            }
        }
        assert_eq!(
            parse(&[
                "--num_server_worker=1",
                "--tls_backend=external",
                "--handshakes=5"
            ]),
            Ok(Flags {
                tls_backend: TlsBackend::External,
                handshakes: Some(5),
                ..Flags::default()
            })
        );
    }

    #[test]
    fn mvfst_logging_flags_are_accepted_and_ignored() {
        // Interop runs pass the same logging flags to both tools.
        let flags = parse(&[
            "--minloglevel=0",
            "--logtostderr",
            "--v=2",
            "--nologtostderr",
        ])
        .unwrap();
        assert_eq!(flags, Flags::default());
    }

    #[test]
    fn the_object_and_connection_flags_default_to_todays_run_and_take_both_forms() {
        let defaults = Flags::default();
        assert_eq!(
            (
                defaults.num_conns,
                defaults.object_rate,
                defaults.object_size
            ),
            (1, 0, 1200),
            "one connection, writing as fast as it can"
        );
        let client = parse(&["--mode=client", "--num_conns=8"]).unwrap();
        assert_eq!(
            client,
            Flags {
                mode: Mode::Client,
                num_conns: 8,
                ..Flags::default()
            }
        );
        assert_eq!(
            parse(&["--mode", "client", "--num_conns", "4"]).map(|flags| flags.num_conns),
            Ok(4)
        );
        let server = parse(&["--num_streams=2", "--object_rate=50", "--object_size=4096"]).unwrap();
        assert_eq!(
            server,
            Flags {
                num_streams: 2,
                object_rate: 50,
                object_size: 4096,
                ..Flags::default()
            }
        );
        let server = parse(&["--object_rate", "30", "--object_size", "16"]).unwrap();
        assert_eq!((server.object_rate, server.object_size), (30, 16));
        assert_eq!(
            parse(&["--object_rate=50", "--object_rate=0"]).map(|flags| flags.object_rate),
            Ok(0),
            "0 writes as fast as it can"
        );
    }

    #[test]
    fn num_conns_is_client_only_and_both_sides_take_the_stream_and_object_flags() {
        assert_eq!(
            parse(&["--num_conns=4"]),
            Err(FlagError::ClientOnly("num_conns")),
            "a server by default"
        );
        assert_eq!(
            parse(&["--num_conns=2", "--mode=server"]),
            Err(FlagError::ClientOnly("num_conns"))
        );
        assert!(parse(&["--mode=server", "--num_conns=1"]).is_ok());
        // The client reads what the server writes with the server's values.
        for mode in ["--mode=client", "--mode=server"] {
            let flags = parse(&[
                mode,
                "--num_streams=2",
                "--object_rate=50",
                "--object_size=4096",
            ]);
            assert_eq!(
                flags.map(|flags| (flags.num_streams, flags.object_rate, flags.object_size)),
                Ok((2, 50, 4096)),
                "{mode}"
            );
        }
        assert_eq!(
            FlagError::ClientOnly("num_conns").to_string(),
            "num_conns option is client only"
        );
    }

    #[test]
    fn values_outside_the_object_and_connection_flags_ranges_are_refused() {
        // An object holds at least its 16-byte header, and its length fits the header's 4 bytes.
        for arg in [
            "--num_conns=0",
            "--num_conns=-1",
            "--num_conns=many",
            "--object_rate=-1",
            "--object_rate=fast",
            "--object_size=0",
            "--object_size=15",
            "--object_size=4294967296",
        ] {
            let (flag, value) = arg[2..].split_once('=').unwrap();
            assert_eq!(
                parse(&["--mode=client", arg]),
                Err(FlagError::BadValue {
                    flag: flag.to_owned(),
                    value: value.to_owned(),
                }),
                "{arg}"
            );
        }
        assert_eq!(
            parse(&["--object_size=16", "--object_size=4294967295"]).map(|flags| flags.object_size),
            Ok(u32::MAX)
        );
    }

    #[test]
    fn the_latency_clock_is_monotonic_by_default_and_either_side_takes_realtime() {
        assert_eq!(Flags::default().latency_clock, LatencyClock::Monotonic);
        for mode in ["--mode=server", "--mode=client"] {
            assert_eq!(
                parse(&[mode]).map(|flags| flags.latency_clock),
                Ok(LatencyClock::Monotonic),
                "{mode} without the flag"
            );
            for args in [
                [mode, "--latency_clock=realtime"].as_slice(),
                &[mode, "--latency_clock", "realtime"],
                &[
                    mode,
                    "--latency_clock=monotonic",
                    "--latency_clock=realtime",
                ],
            ] {
                assert_eq!(
                    parse(args).map(|flags| flags.latency_clock),
                    Ok(LatencyClock::Realtime),
                    "{args:?}"
                );
            }
            assert_eq!(
                parse(&[
                    mode,
                    "--latency_clock=realtime",
                    "--latency_clock=monotonic"
                ])
                .map(|flags| flags.latency_clock),
                Ok(LatencyClock::Monotonic),
                "{mode}: the last value wins"
            );
        }
        let paced = parse(&[
            "--mode=client",
            "--object_rate=50",
            "--latency_clock=realtime",
        ])
        .unwrap();
        assert_eq!(
            paced,
            Flags {
                mode: Mode::Client,
                object_rate: 50,
                latency_clock: LatencyClock::Realtime,
                ..Flags::default()
            },
            "the clock changes no other flag"
        );
    }

    #[test]
    fn a_latency_clock_other_than_monotonic_or_realtime_is_a_usage_error_naming_the_flag() {
        for mode in ["--mode=server", "--mode=client"] {
            for value in ["wall", ""] {
                let arg = format!("--latency_clock={value}");
                let error = parse(&[mode, &arg]).expect_err(&arg);
                assert_eq!(
                    error,
                    FlagError::BadValue {
                        flag: "latency_clock".to_owned(),
                        value: value.to_owned(),
                    },
                    "{mode} {arg}: a known flag with a value it refuses"
                );
                assert!(
                    error.to_string().contains("latency_clock"),
                    "{mode} {arg}: {error}"
                );
                // After the parse check: a run that started would not return.
                assert_eq!(
                    crate::run_cli([mode.to_owned(), arg.clone()]),
                    ExitCode::FAILURE,
                    "{mode} {arg}"
                );
            }
        }
    }

    #[test]
    fn help_says_when_each_latency_clock_holds_and_what_lat_us_min_shows() {
        for args in [
            ["--help"].as_slice(),
            &["-help"],
            &["--mode=client", "--object_rate=50", "--help"],
            &["--help", "--latency_clock=wall"],
        ] {
            let error = parse(args).expect_err("--help starts no run");
            let help = error
                .to_string()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            for says in [
                "--latency_clock=<monotonic|realtime>",
                "default: monotonic",
                "Both sides must be given the same value",
                "monotonic is valid only when client and server run on one host",
                "realtime needs the clocks of both hosts synchronized, by PTP or NTP",
                "lat_us_min then shows the synchronization floor: near the one-way delay when \
                 the clocks agree, and below 0 when the client's clock is behind",
            ] {
                assert!(help.contains(says), "{args:?}: no '{says}' in {help}");
            }
        }
    }

    #[test]
    fn help_prints_instead_of_starting_a_run_and_succeeds() {
        for mode in ["--mode=server", "--mode=client"] {
            // After the parse check: a run that started would not return.
            assert_eq!(
                crate::run_cli([mode.to_owned(), "--help".to_owned()]),
                ExitCode::SUCCESS,
                "{mode}"
            );
        }
    }

    #[test]
    fn help_prints_instead_of_starting_a_server_with_a_supplied_tls_host() {
        let args = ["--mode=server", "--tls_backend=external", "--help"].map(str::to_owned);
        // After the parse check: a run that started would not return.
        assert_eq!(
            crate::run_cli_with(args, || unreachable!("--help makes no TLS host")),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn initial_rtt_ms_takes_one_millisecond_to_an_hour_on_either_side() {
        assert_eq!(
            Flags::default().initial_rtt_ms,
            None,
            "the transport's default unless the flag is given"
        );
        assert_eq!(
            parse(&["--initial_rtt_ms=100"]),
            Ok(Flags {
                initial_rtt_ms: Some(100),
                ..Flags::default()
            }),
            "a server's, and nothing else changes"
        );
        assert_eq!(
            parse(&["--mode=client", "--initial_rtt_ms", "100"]),
            Ok(Flags {
                mode: Mode::Client,
                initial_rtt_ms: Some(100),
                ..Flags::default()
            }),
            "a client's, from the next argument"
        );
        // 333 is the transport's default, but a given flag stays given.
        for (arg, ms) in [
            ("--initial_rtt_ms=1", 1),
            ("--initial_rtt_ms=333", 333),
            ("--initial_rtt_ms=3600000", 3_600_000),
        ] {
            for mode in ["--mode=client", "--mode=server"] {
                assert_eq!(
                    parse(&[mode, arg]).map(|flags| flags.initial_rtt_ms),
                    Ok(Some(ms)),
                    "{mode} {arg}"
                );
            }
        }
        assert_eq!(
            parse(&["--initial_rtt_ms=50", "--initial_rtt_ms=100"])
                .map(|flags| flags.initial_rtt_ms),
            Ok(Some(100)),
            "the last one wins"
        );
    }

    #[test]
    fn initial_rtt_ms_outside_one_millisecond_to_an_hour_is_refused_at_parse() {
        // The transport refuses a zero initial RTT or one above an hour only when it is built,
        // after the flags are read.
        for mode in ["--mode=client", "--mode=server"] {
            for value in [
                "0",
                "-1",
                "3600001",
                "4294967296",
                "fast",
                "",
                "1.5",
                "100ms",
            ] {
                let arg = format!("--initial_rtt_ms={value}");
                assert_eq!(
                    parse(&[mode, &arg]),
                    Err(FlagError::BadValue {
                        flag: "initial_rtt_ms".to_owned(),
                        value: value.to_owned(),
                    }),
                    "{mode} {arg}"
                );
            }
        }
        assert_eq!(
            parse(&["--initial_rtt_ms"]),
            Err(FlagError::MissingValue("initial_rtt_ms".to_owned())),
            "it takes a value"
        );
        assert_eq!(
            parse(&["--mode=client", "--initial_rtt_ms=0"])
                .unwrap_err()
                .to_string(),
            "illegal value '0' specified for flag 'initial_rtt_ms'"
        );
    }

    /// Returns the flags of a server that builds 5 ms ahead with kernel release, followed by
    /// `more`.
    fn building_ahead_and(more: &[&str]) -> Result<Flags, FlagError> {
        parse(
            &[
                &["--pacing", "--txtime", "--build_horizon_us=5000"][..],
                more,
            ]
            .concat(),
        )
    }

    #[test]
    fn release_hold_us_takes_microseconds_or_max_and_zero_turns_it_off() {
        assert_eq!(Flags::default().release_hold, None, "off by default");
        assert_eq!(
            building_ahead_and(&["--release_hold_us=50"]),
            Ok(Flags {
                pacing: true,
                txtime: true,
                build_horizon_us: Some(5000),
                release_hold: Some(Duration::from_micros(50)),
                ..Flags::default()
            }),
            "and nothing else changes"
        );
        let hold = |more: &[&str]| building_ahead_and(more).map(|flags| flags.release_hold);
        assert_eq!(
            hold(&["--release_hold_us", "100"]),
            Ok(Some(Duration::from_micros(100))),
            "from the next argument"
        );
        assert_eq!(
            hold(&["--release_hold_us=max"]),
            Ok(Some(Duration::MAX)),
            "no bound on the wait"
        );
        assert_eq!(hold(&["--release_hold_us", "max"]), Ok(Some(Duration::MAX)));
        assert_eq!(
            hold(&["--release_hold_us=0"]),
            Ok(None),
            "0 names the arm without a hold"
        );
        assert_eq!(
            hold(&["--release_hold_us=50", "--release_hold_us=0"]),
            Ok(None),
            "the last one wins"
        );
        assert_eq!(
            hold(&["--release_hold_us=0", "--release_hold_us=4999"]),
            Ok(Some(Duration::from_micros(4999)))
        );
        // Off needs neither kernel release nor a horizon, on either side.
        for args in [
            &["--release_hold_us=0"][..],
            &["--mode=client", "--release_hold_us=0"],
            &["--release_hold_us=max", "--release_hold_us=0"],
        ] {
            assert_eq!(
                parse(args).map(|flags| flags.release_hold),
                Ok(None),
                "{args:?}"
            );
        }
    }

    #[test]
    fn release_hold_us_other_than_whole_microseconds_or_max_is_refused() {
        for value in ["-1", "4294967296", "MAX", "inf", "", "1.5", "50us", "none"] {
            let arg = format!("--release_hold_us={value}");
            assert_eq!(
                building_ahead_and(&[&arg]),
                Err(FlagError::BadValue {
                    flag: "release_hold_us".to_owned(),
                    value: value.to_owned(),
                }),
                "{arg}"
            );
        }
        assert_eq!(
            building_ahead_and(&["--release_hold_us"]),
            Err(FlagError::MissingValue("release_hold_us".to_owned())),
            "it takes a value"
        );
    }

    #[test]
    fn a_release_hold_needs_txtime_and_a_build_horizon_above_zero() {
        for (args, error) in [
            (
                &["--release_hold_us=50"][..],
                FlagError::ReleaseHoldNeedsTxtime,
            ),
            (
                &["--pacing", "--release_hold_us=max"],
                FlagError::ReleaseHoldNeedsTxtime,
            ),
            (
                &["--pacing", "--notxtime", "--release_hold_us=50"],
                FlagError::ReleaseHoldNeedsTxtime,
            ),
            (
                &["--pacing", "--txtime", "--release_hold_us=50"],
                FlagError::ReleaseHoldNeedsHorizon,
            ),
            (
                &["--pacing", "--txtime", "--release_hold_us=max"],
                FlagError::ReleaseHoldNeedsHorizon,
            ),
            (
                &[
                    "--pacing",
                    "--txtime",
                    "--build_horizon_us=0",
                    "--release_hold_us=50",
                ],
                FlagError::ReleaseHoldNeedsHorizon,
            ),
            (
                &[
                    "--pacing",
                    "--txtime",
                    "--build_horizon_us=0",
                    "--release_hold_us=max",
                ],
                FlagError::ReleaseHoldNeedsHorizon,
            ),
            // The checks that were there before come first.
            (
                &[
                    "--pacing",
                    "--build_horizon_us=5000",
                    "--release_hold_us=50",
                ],
                FlagError::BuildHorizonNeedsTxtime,
            ),
            (
                &["--txtime", "--release_hold_us=50"],
                FlagError::TxtimeNeedsPacing,
            ),
            (
                &["--txtime", "--build_horizon_us=0", "--release_hold_us=50"],
                FlagError::TxtimeNeedsPacing,
            ),
            (
                &[
                    "--congestion=bbr3",
                    "--txtime",
                    "--build_horizon_us=5000",
                    "--release_hold_us=50",
                ],
                FlagError::Bbr3NeedsPacing,
            ),
        ] {
            assert_eq!(parse(args), Err(error), "{args:?}");
        }
        let message = FlagError::ReleaseHoldNeedsTxtime.to_string();
        assert!(message.contains("--txtime"), "{message}");
        let message = FlagError::ReleaseHoldNeedsHorizon.to_string();
        assert!(message.contains("--build_horizon_us"), "{message}");
    }

    #[test]
    fn a_finite_release_hold_must_be_below_the_build_horizon_and_max_need_not_be() {
        let hold = |hold: &str, horizon: &str| {
            parse(&[
                "--pacing",
                "--txtime",
                &format!("--build_horizon_us={horizon}"),
                &format!("--release_hold_us={hold}"),
            ])
            .map(|flags| flags.release_hold)
        };
        assert_eq!(hold("4999", "5000"), Ok(Some(Duration::from_micros(4999))));
        assert_eq!(hold("1", "2"), Ok(Some(Duration::from_micros(1))));
        assert_eq!(
            hold("max", "5000"),
            Ok(Some(Duration::MAX)),
            "max sets no bound, so the horizon does not cap it"
        );
        assert_eq!(hold("max", "1"), Ok(Some(Duration::MAX)));
        for (release_hold_us, build_horizon_us) in
            [(5000, 5000), (5001, 5000), (1, 1), (u32::MAX, 5000)]
        {
            assert_eq!(
                hold(&release_hold_us.to_string(), &build_horizon_us.to_string()),
                Err(FlagError::ReleaseHoldNotBelowHorizon {
                    release_hold_us,
                    build_horizon_us,
                }),
                "{release_hold_us} against {build_horizon_us}"
            );
        }
        assert_eq!(
            parse(&[
                "--txtime",
                "--build_horizon_us=5000",
                "--release_hold_us=5000"
            ]),
            Err(FlagError::ReleaseHoldNotBelowHorizon {
                release_hold_us: 5000,
                build_horizon_us: 5000,
            }),
            "unpaced"
        );
        let message = FlagError::ReleaseHoldNotBelowHorizon {
            release_hold_us: 6000,
            build_horizon_us: 5000,
        }
        .to_string();
        for part in ["--release_hold_us", "6000", "--build_horizon_us", "5000"] {
            assert!(message.contains(part), "{part}: {message}");
        }
    }

    #[test]
    fn a_client_refuses_a_release_hold_other_than_off() {
        // The client never builds ahead.
        for args in [
            &["--mode=client", "--release_hold_us=50"][..],
            &["--release_hold_us=max", "--mode=client"],
            &[
                "--mode=client",
                "--pacing",
                "--txtime",
                "--build_horizon_us=5000",
                "--release_hold_us=50",
            ],
        ] {
            assert_eq!(
                parse(args),
                Err(FlagError::ServerOnly("release_hold_us")),
                "{args:?}"
            );
        }
        assert_eq!(
            parse(&["--mode=client", "--release_hold_us=0"]),
            Ok(Flags {
                mode: Mode::Client,
                ..Flags::default()
            }),
            "off"
        );
    }
}
