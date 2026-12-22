/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The transport and TLS settings each side runs with, which match those of mvfst's tperf.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use mvfstr_proto::AlpnPolicy;
use mvfstr_proto::CidLayout;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ConfigError;
use mvfstr_proto::DatagramSize;
use mvfstr_proto::EndpointConfig;
use mvfstr_proto::LossRecoveryRules;
use mvfstr_proto::ReceiveTimestamps;
use mvfstr_proto::ServerConfig;
use mvfstr_proto::ServerTls;
use mvfstr_proto::TimestampRequest;
use mvfstr_proto::TransportConfig;
use mvfstr_proto::Version;
use mvfstr_proto::config::TransportConfigBuilder;
use mvfstr_tls::ServerVerification;
use rustls::NamedGroup;
use rustls::client::Resumption;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::time_provider::DefaultTimeProvider;

use crate::flags::CidFormat;
use crate::flags::Flags;
use crate::flags::HandshakeKind;
use crate::flags::MIN_BURST;
use crate::flags::PACING_TICK_US;
use crate::flags::QuicVersion;
use crate::flags::TlsBackend;

/// The application protocol the mvfst tperf server selects.
pub(crate) const ALPN: &[u8] = b"quic_test";

/// The name the client sends as SNI and the certificate holds, as mvfst tperf's client sends.
pub(crate) const SERVER_NAME: &str = "tperf";

/// mvfst's ceiling for an autotuned connection receive window.
const AUTOTUNE_CEILING: u64 = 32 << 20;

/// What both mvfst tperf peers advertise for stream counts and the idle timeout.
const MAX_STREAMS: u64 = 2048;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The active_connection_id_limit an mvfst server advertises.
const SERVER_CONNECTION_ID_LIMIT: u64 = 5;

/// The datagram size mvfst sends to an IPv4 peer.
const V4_DATAGRAM: u16 = 1252;
/// The datagram size mvfst sends to an IPv6 peer, and a server's size before the client's
/// transport parameters arrive.
const V6_DATAGRAM: u16 = 1232;
/// The largest datagram mvfst sends when it trusts the peer's max_udp_payload_size.
const MAX_TRUSTED_DATAGRAM: u16 = 1452;

/// Returns the client's transport settings, those of mvfst's tperf client: a `--window`
/// connection window that autotunes up to 32 MiB with `--autotune_window`, a 4 GiB
/// unidirectional stream window, and `--max_receive_packet_size` as max_udp_payload_size.
/// Datagrams are 1,252 bytes to an IPv4 server at `peer` and 1,232 bytes to an IPv6 one, whatever
/// the server advertises, as that client does not take `--override_packet_size`.
/// `--initial_rtt_ms` sets the initial RTT and `--loss_recovery` the loss recovery, as on the
/// server.
pub(crate) fn client_transport(
    flags: &Flags,
    peer: IpAddr,
) -> Result<Arc<TransportConfig>, ConfigError> {
    let datagram_size = match peer {
        IpAddr::V4(_) => V4_DATAGRAM,
        IpAddr::V6(_) => V6_DATAGRAM,
    };
    loss_recovery(initial_rtt(TransportConfig::builder(), flags), flags)
        .max_data(flags.window)
        .max_data_autotune(
            flags
                .autotune_window
                .then(|| AUTOTUNE_CEILING.max(flags.window)),
        )
        .max_stream_data_uni(u64::from(u32::MAX))
        .max_streams_bidi(MAX_STREAMS)
        .max_streams_uni(MAX_STREAMS)
        .idle_timeout(Some(IDLE_TIMEOUT))
        .max_udp_payload_size(flags.max_receive_packet_size)
        .congestion_control(flags.congestion)
        .datagram_size(DatagramSize::Fixed(datagram_size))
        .build()
}

/// Returns the server's transport settings: `--congestion`, `--bbr3_config`, `--pacing` and
/// `--max_cwnd_mss`, and the datagram sizes of mvfst's tperf server: 1,232 bytes, and with
/// `--override_packet_size` the client's max_udp_payload_size up to 1,452 bytes once its transport
/// parameters arrive, whatever `--max_receive_packet_size` advertises. A
/// `--max_receive_packet_size` above 1,452 bytes, which mvfst does not send, is the cap instead.
/// `--pacing` also sets mvfst tperf's 200 µs tick and minimum burst of 5, or the pacing flags'
/// values, `--writes_per_loop` as the maximum burst, and the burst credit from
/// `--pacing_burst_credit`, on by default. `--initial_rtt_ms` sets the initial RTT and
/// `--loss_recovery` the loss recovery, as on the client. Flow-control windows are mvfst's
/// defaults. The server requests receive timestamps in ACKs as [`receive_timestamps`] says.
pub(crate) fn server_transport(flags: &Flags) -> Result<Arc<TransportConfig>, ConfigError> {
    let mut builder = loss_recovery(initial_rtt(TransportConfig::builder(), flags), flags);
    if flags.pacing {
        let tick = flags.pacing_granularity_us.unwrap_or(PACING_TICK_US);
        builder = builder
            .pacing_granularity(Duration::from_micros(u64::from(tick)))
            .pacing_min_burst(flags.pacing_min_burst.unwrap_or(MIN_BURST))
            .pacing_max_burst(flags.writes_per_loop)
            .pacing_burst_credit(flags.pacing_burst_credit.unwrap_or(true));
    }
    builder
        .max_streams_bidi(MAX_STREAMS)
        .max_streams_uni(MAX_STREAMS)
        .idle_timeout(Some(IDLE_TIMEOUT))
        .max_udp_payload_size(flags.max_receive_packet_size)
        .congestion_control(flags.congestion)
        .bbr3(flags.bbr3)
        .pacing(flags.pacing)
        .max_window(flags.max_cwnd_mss)
        .active_connection_id_limit(SERVER_CONNECTION_ID_LIMIT)
        .datagram_size(server_datagram_size(flags))
        .receive_timestamps(receive_timestamps(flags))
        .build()
}

/// The exponent of the receive timestamps the server requests: mvfst's
/// `kDefaultReceiveTimestampsExponent`.
const RECEIVE_TIMESTAMPS_EXPONENT: u64 = 3;

/// Returns the receive timestamps the server requests of its peer: none unless
/// `--ack_receive_timestamps` sets a maximum per ACK above 0, as mvfst's tperf server requests none
/// without `--use_ack_receive_timestamps`; with a maximum, mvfst's legacy parameters, which mvfst's
/// tperf client answers under that flag.
fn receive_timestamps(flags: &Flags) -> ReceiveTimestamps {
    let max = flags.ack_receive_timestamps.unwrap_or(0);
    if max == 0 {
        return ReceiveTimestamps::default();
    }
    ReceiveTimestamps {
        legacy: true,
        ietf: false,
        request: Some(TimestampRequest {
            max: u64::from(max),
            exponent: RECEIVE_TIMESTAMPS_EXPONENT,
        }),
        extended_ack_features: 0,
    }
}

/// Returns the server's datagram sizes, as [`server_transport`] describes them.
fn server_datagram_size(flags: &Flags) -> DatagramSize {
    if flags.override_packet_size {
        DatagramSize::PeerMaximum {
            initial: V6_DATAGRAM,
            cap: flags.max_receive_packet_size.max(MAX_TRUSTED_DATAGRAM),
        }
    } else {
        DatagramSize::Fixed(V6_DATAGRAM)
    }
}

/// Returns the largest datagram the server sends with `flags`.
pub(crate) fn largest_server_datagram(flags: &Flags) -> u16 {
    match server_datagram_size(flags) {
        DatagramSize::Fixed(size) => size,
        DatagramSize::PeerMaximum { initial, cap } => initial.max(cap),
    }
}

/// Sets `--initial_rtt_ms`, if given, as the RTT assumed before the first sample.
fn initial_rtt(builder: TransportConfigBuilder, flags: &Flags) -> TransportConfigBuilder {
    match flags.initial_rtt_ms {
        Some(ms) => builder.initial_rtt(Duration::from_millis(u64::from(ms))),
        None => builder,
    }
}

/// Sets `--loss_recovery=mvfst`'s loss recovery: mvfst's rules, its time threshold of 5/4, fixed
/// as mvfst's is by default, and its packet threshold of 3, which the distance must exceed there,
/// so 4 under RFC 9002's comparison.
fn loss_recovery(builder: TransportConfigBuilder, flags: &Flags) -> TransportConfigBuilder {
    match flags.loss_recovery {
        LossRecoveryRules::Mvfst => builder
            .loss_recovery_rules(LossRecoveryRules::Mvfst)
            .time_threshold(5, 4)
            .adaptive_time_threshold(false)
            .packet_threshold(4),
        LossRecoveryRules::Rfc9002 => builder,
    }
}

/// Generates the server's certificate and key; mvfst's tperf client accepts any certificate.
pub(crate) fn self_signed()
-> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), rcgen::Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()])?.self_signed(&key)?;
    Ok((
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    ))
}

/// Returns the server's settings: a fresh certificate, ALPN `quic_test`, and versions 1 and MVFST
/// and mvfst's aliases of them, which mvfst's tperf server accepts too. With `--compat_mvfst`, a
/// ClientHello of MVFST or its alias may also leave out ALPN, as mvfst's tperf client does. With
/// `--tls_backend=external` the second value is the rustls config for the TLS host that runs the
/// handshakes, and `--compat_mvfst` does not apply. With `--tickets` each connection gets one
/// session ticket, as mvfst's server writes one, which allows early data, and the server accepts
/// early data on it; without it the server keeps rustls's tickets, which do not.
pub(crate) fn server_config(
    flags: &Flags,
) -> Result<(Arc<ServerConfig>, Option<Arc<rustls::ServerConfig>>), SetupError> {
    let (cert, key) = self_signed()?;
    let tls = |alpn: &[&[u8]]| {
        mvfstr_tls::server_config(
            mvfstr_crypto::default_provider(),
            Arc::new(DefaultTimeProvider),
            vec![cert.clone()],
            key.clone_key(),
            alpn,
        )
    };
    let mut main = tls(&[ALPN])?;
    if flags.tickets {
        main.send_tls13_tickets = 1;
    }
    let (backend, host_tls) = match flags.tls_backend {
        TlsBackend::Inline => (ServerTls::Rustls(Arc::new(main)), None),
        // The host runs the config that accepting early data gives an inline server.
        TlsBackend::External if flags.tickets => (
            ServerTls::External,
            Some(Arc::new(mvfstr_tls::early_data_server_config(&main))),
        ),
        TlsBackend::External => (ServerTls::External, Some(Arc::new(main))),
    };
    let mut builder = ServerConfig::builder(backend)
        .accept_early_data(flags.tickets)
        .transport(server_transport(flags)?)
        .versions(vec![
            Version::V1,
            Version::MVFST,
            Version::QUIC_V1_ALIAS,
            Version::QUIC_V1_ALIAS2,
            Version::MVFST_ALIAS,
        ]);
    if flags.compat_mvfst && host_tls.is_none() {
        builder = builder.mvfst_tls(Arc::new(tls(&[])?));
    }
    Ok((builder.build()?, host_tls))
}

/// Returns how far ahead of its release a server connection may build: `--build_horizon_us`,
/// which needs `--txtime`. The server socket's release horizon caps it.
pub(crate) fn build_horizon(flags: &Flags) -> Duration {
    Duration::from_micros(flags.build_horizon_us.map_or(0, u64::from))
}

/// Returns an endpoint config with a random stateless reset key, the [`build_horizon`] and, with
/// `--cid_format=v2`, mvfst's version 2 connection IDs with host ID 1.
pub(crate) fn endpoint_config(flags: &Flags) -> Result<Arc<EndpointConfig>, SetupError> {
    let mut reset_key = [0; 32];
    mvfstr_crypto::default_provider()
        .secure_random
        .fill(&mut reset_key)
        .map_err(rustls::Error::from)?;
    let cid_layout = match flags.cid_format {
        CidFormat::Random => CidLayout::Random,
        CidFormat::V2 => CidLayout::MvfstV2 {
            host_id: 1,
            prev_host_id: 0,
            process: false,
        },
    };
    Ok(EndpointConfig::builder(reset_key)
        .build_horizon(build_horizon(flags))
        .cid_layout(cid_layout)
        .build()?)
}

/// Returns the client's settings: version 1 with ALPN `quic_test`, or with `--quic_version=mvfst`
/// MVFST without ALPN, as mvfst's tperf client offers. The client accepts any server certificate,
/// as that client does. Under `--handshakes` it offers only X25519, the group every server of the
/// handshake bench is compared on, and keeps the session tickets its connections receive unless
/// `--handshake_kind` is full; with zero_rtt it also sends early data.
pub(crate) fn client_config(flags: &Flags, peer: IpAddr) -> Result<Arc<ClientConfig>, SetupError> {
    let (version, alpn, policy): (Version, &[&[u8]], AlpnPolicy) = match flags.quic_version {
        QuicVersion::V1 => (Version::V1, &[ALPN], AlpnPolicy::Required),
        QuicVersion::Mvfst => (Version::MVFST, &[], AlpnPolicy::AllowMissing),
    };
    let mut provider = mvfstr_crypto::default_provider();
    if flags.handshakes.is_some() {
        provider
            .kx_groups
            .retain(|group| group.name() == NamedGroup::X25519);
    }
    let mut tls = mvfstr_tls::client_config(
        provider,
        Arc::new(DefaultTimeProvider),
        ServerVerification::AcceptAnyCertificate,
        alpn,
    )?;
    if flags.handshakes.is_some() {
        let kind = flags.handshake_kind.unwrap_or_default();
        if kind == HandshakeKind::Full {
            tls.resumption = Resumption::disabled();
        }
        tls.enable_early_data = kind == HandshakeKind::ZeroRtt;
    }
    Ok(ClientConfig::builder(Arc::new(tls))
        .transport(client_transport(flags, peer)?)
        .versions(vec![version])
        .alpn(policy)
        .build()?)
}

/// Why the settings could not be built.
#[derive(Debug)]
pub enum SetupError {
    /// Generating the certificate failed.
    Certificate(rcgen::Error),
    /// rustls refused the TLS settings.
    Tls(rustls::Error),
    /// A transport, server or client config refused its settings.
    Config(ConfigError),
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(error) => write!(f, "generating the certificate failed: {error}"),
            Self::Tls(error) => write!(f, "rustls refused the TLS settings: {error}"),
            Self::Config(error) => write!(f, "invalid settings: {error}"),
        }
    }
}

impl std::error::Error for SetupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Certificate(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Config(error) => Some(error),
        }
    }
}

impl From<rcgen::Error> for SetupError {
    fn from(error: rcgen::Error) -> Self {
        Self::Certificate(error)
    }
}

impl From<rustls::Error> for SetupError {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<ConfigError> for SetupError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;

    use mvfstr_proto::CongestionControl;
    use mvfstr_proto::cc::Bbr3Config;
    use rustls::CipherSuite;
    use rustls::SignatureAlgorithm;
    use rustls::SignatureScheme;
    use rustls::sign::CertifiedKey;

    use super::*;
    use crate::flags::Mode;

    /// The loopback address of each family, the default `--host` being IPv6's.
    const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    #[test]
    fn the_client_advertises_what_the_mvfst_tperf_client_does() {
        let config = client_transport(&Flags::default(), V6).unwrap();
        assert_eq!(config.max_data(), 1 << 20);
        assert_eq!(config.max_data_autotune(), Some(32 << 20));
        assert_eq!(config.max_stream_data_uni(), u64::from(u32::MAX));
        assert_eq!(config.max_stream_data_bidi_local(), 65 * 1024);
        assert_eq!(config.max_stream_data_bidi_remote(), 65 * 1024);
        assert_eq!(config.max_stream_data_autotune(), None);
        assert_eq!(
            (config.max_streams_bidi(), config.max_streams_uni()),
            (2048, 2048)
        );
        assert_eq!(config.idle_timeout(), Some(Duration::from_secs(60)));
        assert_eq!(config.max_udp_payload_size(), 1452);
        assert_eq!(config.active_connection_id_limit(), 2);
        assert_eq!(config.congestion_control(), CongestionControl::Cubic);

        let flags = Flags {
            window: 3 << 20,
            max_receive_packet_size: 1350,
            congestion: CongestionControl::NewReno,
            ..Flags::default()
        };
        let config = client_transport(&flags, V6).unwrap();
        assert_eq!(config.max_data(), 3 << 20);
        assert_eq!(config.max_udp_payload_size(), 1350);
        assert_eq!(config.congestion_control(), CongestionControl::NewReno);
        let fixed = Flags {
            autotune_window: false,
            ..Flags::default()
        };
        assert_eq!(
            client_transport(&fixed, V6).unwrap().max_data_autotune(),
            None
        );
        let large = Flags {
            window: 64 << 20,
            ..Flags::default()
        };
        assert_eq!(
            client_transport(&large, V6).unwrap().max_data_autotune(),
            Some(64 << 20),
            "a window above 32 MiB is its own ceiling"
        );
    }

    #[test]
    fn the_server_sends_as_the_mvfst_tperf_server_does() {
        let config = server_transport(&Flags::default()).unwrap();
        assert_eq!(config.max_window(), 860_000);
        assert_eq!(config.congestion_control(), CongestionControl::Cubic);
        assert!(!config.pacing());
        assert_eq!(config.max_udp_payload_size(), 1452);
        // mvfst's own defaults: the server ignores --window.
        assert_eq!(config.max_data(), 1 << 20);
        assert_eq!(config.max_data_autotune(), None);
        assert_eq!(config.max_stream_data_uni(), 65 * 1024);
        assert_eq!(
            (config.max_streams_bidi(), config.max_streams_uni()),
            (2048, 2048)
        );
        assert_eq!(config.idle_timeout(), Some(Duration::from_secs(60)));
        assert_eq!(config.active_connection_id_limit(), 5);

        let flags = Flags {
            override_packet_size: false,
            max_cwnd_mss: 1000,
            congestion: CongestionControl::NewReno,
            pacing: true,
            max_receive_packet_size: 1300,
            window: 8 << 20,
            ..Flags::default()
        };
        let config = server_transport(&flags).unwrap();
        assert_eq!(config.max_window(), 1000);
        assert_eq!(config.congestion_control(), CongestionControl::NewReno);
        assert!(config.pacing());
        assert_eq!(config.max_udp_payload_size(), 1300);
        assert_eq!(config.max_data(), 1 << 20);
    }

    #[test]
    fn the_server_requests_receive_timestamps_only_up_to_the_flags_maximum() {
        let int = |value: Option<mvfstr_proto::VarInt>| value.map(|value| value.into_inner());
        let requested = |args: &[&str]| {
            let flags = Flags::parse(args.iter().map(|arg| (*arg).to_owned())).unwrap();
            server_transport(&flags).unwrap().receive_timestamps()
        };
        assert_eq!(
            requested(&[]),
            ReceiveTimestamps::default(),
            "unset requests none, like mvfst's tperf without --use_ack_receive_timestamps"
        );
        for (max, args) in [
            (30, &["--ack_receive_timestamps=30"][..]),
            (8, &["--ack_receive_timestamps=8"][..]),
        ] {
            let params = requested(args).params();
            assert_eq!(
                (
                    int(params.enabled),
                    int(params.max_per_ack),
                    int(params.exponent)
                ),
                (Some(1), Some(max), Some(3)),
                "{args:?}"
            );
            assert_eq!(
                (
                    params.draft02_max_per_ack,
                    params.draft02_exponent,
                    params.extended_ack_features
                ),
                (None, None, None),
                "{args:?}"
            );
        }
        assert_eq!(
            requested(&["--ack_receive_timestamps=0"]),
            ReceiveTimestamps::default(),
            "0 requests none"
        );
    }

    #[test]
    fn the_server_runs_bbr3_with_the_bbr3_config_flags_switches() {
        let paced = Flags {
            congestion: CongestionControl::Bbr3,
            pacing: true,
            ..Flags::default()
        };
        assert_eq!(
            server_transport(&paced).unwrap().bbr3(),
            Bbr3Config::default()
        );
        let switches = Bbr3Config {
            spurious_undo: false,
            short_term_model: false,
            ..Bbr3Config::default()
        };
        let flags = Flags {
            bbr3: switches,
            ..paced
        };
        assert_eq!(server_transport(&flags).unwrap().bbr3(), switches);
    }

    #[test]
    fn the_server_sends_mvfsts_packet_sizes_and_trusts_the_client_up_to_1452_bytes() {
        let sizes = |flags: &Flags| {
            let config = server_transport(flags).unwrap();
            (config.datagram_size(), config.max_udp_payload_size())
        };
        let peer = |cap| DatagramSize::PeerMaximum { initial: 1232, cap };
        // With --override_packet_size, mvfst's server sends 1,232 bytes until the client's
        // parameters arrive, then the client's max_udp_payload_size up to 1,452 bytes, whatever
        // it advertises itself.
        assert_eq!(sizes(&Flags::default()), (peer(1452), 1452));
        let small = Flags {
            max_receive_packet_size: 1300,
            ..Flags::default()
        };
        assert_eq!(sizes(&small), (peer(1452), 1300));
        let fixed = Flags {
            override_packet_size: false,
            ..Flags::default()
        };
        assert_eq!(sizes(&fixed), (DatagramSize::Fixed(1232), 1452));
        // Above 1,452 bytes, which mvfst does not send, the advertised size is the cap.
        let jumbo = Flags {
            max_receive_packet_size: 9000,
            ..Flags::default()
        };
        assert_eq!(sizes(&jumbo), (peer(9000), 9000));
        let jumbo_fixed = Flags {
            override_packet_size: false,
            ..jumbo
        };
        assert_eq!(sizes(&jumbo_fixed), (DatagramSize::Fixed(1232), 9000));
    }

    #[test]
    fn the_client_sends_mvfsts_packet_sizes_for_the_servers_address_family() {
        // mvfst's tperf client does not trust the server's max_udp_payload_size, so
        // --override_packet_size does not change its size.
        for override_packet_size in [true, false] {
            for max_receive_packet_size in [1452, 9000] {
                let flags = Flags {
                    mode: Mode::Client,
                    override_packet_size,
                    max_receive_packet_size,
                    ..Flags::default()
                };
                let case = format!(
                    "--override_packet_size={override_packet_size} \
                     --max_receive_packet_size={max_receive_packet_size}"
                );
                for (peer, size) in [(V4, 1252), (V6, 1232)] {
                    let config = client_transport(&flags, peer).unwrap();
                    assert_eq!(
                        config.datagram_size(),
                        DatagramSize::Fixed(size),
                        "{case}, server {peer}"
                    );
                    assert_eq!(
                        config.max_udp_payload_size(),
                        max_receive_packet_size,
                        "{case}"
                    );
                }
            }
        }
        let flags = Flags {
            mode: Mode::Client,
            ..Flags::default()
        };
        assert_eq!(
            client_config(&flags, V4)
                .unwrap()
                .transport()
                .datagram_size(),
            DatagramSize::Fixed(1252),
            "the client's connections take it"
        );
    }

    #[test]
    fn pacing_sets_mvfst_tperfs_tick_and_minimum_burst_and_the_batch_as_maximum_burst() {
        let bursts = |flags: &Flags| {
            let config = server_transport(flags).unwrap();
            (
                config.pacing_granularity(),
                config.pacing_min_burst(),
                config.pacing_max_burst(),
                config.pacing_burst_credit(),
            )
        };
        let us = Duration::from_micros;
        let paced = Flags {
            pacing: true,
            ..Flags::default()
        };
        // The burst credit stays on without --pacing_burst_credit.
        assert_eq!(bursts(&paced), (us(200), 5, 44, true));
        for credit in [false, true] {
            let flags = Flags {
                pacing_burst_credit: Some(credit),
                ..paced.clone()
            };
            assert_eq!(
                bursts(&flags),
                (us(200), 5, 44, credit),
                "--pacing_burst_credit={credit}"
            );
        }
        let tuned = Flags {
            pacing_granularity_us: Some(100),
            pacing_min_burst: Some(8),
            writes_per_loop: 16,
            ..paced
        };
        assert_eq!(bursts(&tuned), (us(100), 8, 16, true));
        // Unpaced, the library's defaults stay.
        let unpaced = Flags {
            writes_per_loop: 4,
            ..Flags::default()
        };
        assert_eq!(bursts(&unpaced), (us(1000), 5, 44, true));
    }

    /// The initial RTTs `--initial_rtt_ms` may give, from the smallest to the largest the
    /// transport accepts, with the RTT each sets.
    const INITIAL_RTTS: [(u32, Duration); 4] = [
        (1, Duration::from_millis(1)),
        (100, Duration::from_millis(100)),
        (333, Duration::from_millis(333)),
        (3_600_000, Duration::from_secs(3600)),
    ];

    #[test]
    fn initial_rtt_ms_sets_the_client_transports_initial_rtt_and_without_it_the_default_stays() {
        let client = Flags {
            mode: Mode::Client,
            ..Flags::default()
        };
        assert_eq!(
            client_transport(&client, V6).unwrap().initial_rtt(),
            TransportConfig::default().initial_rtt(),
            "the transport's default without the flag"
        );
        for (ms, rtt) in INITIAL_RTTS {
            let flags = Flags {
                initial_rtt_ms: Some(ms),
                ..client.clone()
            };
            assert_eq!(
                client_transport(&flags, V6).unwrap().initial_rtt(),
                rtt,
                "--initial_rtt_ms={ms}"
            );
        }
        let lowered = Flags {
            initial_rtt_ms: Some(100),
            ..client
        };
        assert_eq!(
            client_config(&lowered, V6)
                .unwrap()
                .transport()
                .initial_rtt(),
            Duration::from_millis(100),
            "the client's connections take it"
        );
    }

    #[test]
    fn initial_rtt_ms_sets_the_server_transports_initial_rtt_and_without_it_the_default_stays() {
        assert_eq!(
            server_transport(&Flags::default()).unwrap().initial_rtt(),
            TransportConfig::default().initial_rtt(),
            "the transport's default without the flag"
        );
        for (ms, rtt) in INITIAL_RTTS {
            let flags = Flags {
                initial_rtt_ms: Some(ms),
                ..Flags::default()
            };
            assert_eq!(
                server_transport(&flags).unwrap().initial_rtt(),
                rtt,
                "--initial_rtt_ms={ms}"
            );
        }
        let lowered = Flags {
            initial_rtt_ms: Some(100),
            ..Flags::default()
        };
        let (config, _) = server_config(&lowered).unwrap();
        assert_eq!(
            config.transport().initial_rtt(),
            Duration::from_millis(100),
            "the server's connections take it"
        );
        let external = Flags {
            tls_backend: TlsBackend::External,
            ..lowered
        };
        let (config, _) = server_config(&external).unwrap();
        assert_eq!(
            config.transport().initial_rtt(),
            Duration::from_millis(100),
            "with handshakes on an external TLS host too"
        );
    }

    /// Returns `transport`'s loss recovery rules, time threshold, packet threshold and whether
    /// the time threshold adapts.
    fn recovery_settings(
        transport: &TransportConfig,
    ) -> (LossRecoveryRules, (u32, u32), u32, bool) {
        (
            transport.loss_recovery_rules(),
            transport.time_threshold(),
            transport.packet_threshold(),
            transport.adaptive_time_threshold(),
        )
    }

    #[test]
    fn loss_recovery_mvfst_gives_both_sides_mvfsts_rules_and_thresholds_and_without_it_rfc_9002s() {
        // mvfst's rules, its time threshold of 5/4, fixed as mvfst's is by default, and its
        // packet threshold of 3, which the distance must exceed there, so 4 under RFC 9002's
        // comparison.
        let mvfst = (LossRecoveryRules::Mvfst, (5, 4), 4, false);
        // RFC 9002's rules and recommended thresholds, with the time threshold adapting: the
        // transport's defaults.
        let rfc = (LossRecoveryRules::Rfc9002, (9, 8), 3, true);
        let server = Flags {
            loss_recovery: LossRecoveryRules::Mvfst,
            ..Flags::default()
        };
        assert_eq!(
            recovery_settings(&server_transport(&server).unwrap()),
            mvfst
        );
        assert_eq!(
            recovery_settings(&server_transport(&Flags::default()).unwrap()),
            rfc
        );
        let client = Flags {
            mode: Mode::Client,
            ..Flags::default()
        };
        let mvfst_client = Flags {
            loss_recovery: LossRecoveryRules::Mvfst,
            ..client.clone()
        };
        assert_eq!(
            recovery_settings(&client_transport(&mvfst_client, V6).unwrap()),
            mvfst
        );
        assert_eq!(
            recovery_settings(&client_transport(&client, V6).unwrap()),
            rfc
        );
    }

    #[test]
    fn the_server_certificate_is_a_fresh_self_signed_p256_one() {
        let (cert, key) = self_signed().unwrap();
        // The mvfst tperf client offers only ECDSA and RSA-PSS signature schemes.
        let provider = mvfstr_crypto::default_provider();
        let signer = provider
            .key_provider
            .load_private_key(key.clone_key())
            .expect("a key the provider loads");
        assert_eq!(signer.algorithm(), SignatureAlgorithm::ECDSA);
        assert!(
            signer
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_some()
        );
        assert!(
            signer
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
                .is_none(),
            "a P-256 key"
        );
        CertifiedKey::from_der(vec![cert.clone()], key, &provider)
            .expect("the certificate holds the key's public half");
        let (other, _) = self_signed().unwrap();
        assert_ne!(cert, other, "every run makes its own");
    }

    /// Returns the first cipher suite of `provider`, its most preferred one.
    fn first_suite(provider: &rustls::crypto::CryptoProvider) -> CipherSuite {
        provider.cipher_suites[0].suite()
    }

    /// The versions mvfst's tperf server accepts that mvfstr implements.
    const SERVER_VERSIONS: [Version; 5] = [
        Version::V1,
        Version::MVFST,
        Version::QUIC_V1_ALIAS,
        Version::QUIC_V1_ALIAS2,
        Version::MVFST_ALIAS,
    ];

    #[test]
    fn the_server_takes_quic_test_and_in_compat_mode_mvfst_without_alpn() {
        let (config, host) = server_config(&Flags::default()).unwrap();
        assert!(host.is_none());
        assert_eq!(config.versions(), SERVER_VERSIONS);
        assert_eq!(config.transport().max_window(), 860_000);
        assert_eq!(
            config.tls().rustls().unwrap().alpn_protocols,
            [b"quic_test".to_vec()]
        );
        assert_eq!(
            first_suite(config.tls().rustls().unwrap().crypto_provider()),
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            "AES-128-GCM, which mvfst peers negotiate"
        );
        let (v1, policy) = config.tls_without_alpn(Version::V1);
        assert!(v1.is_none());
        assert_eq!(policy, AlpnPolicy::Required);
        let (mvfst, policy) = config.tls_without_alpn(Version::MVFST);
        assert!(
            mvfst
                .expect("a config without ALPN")
                .alpn_protocols
                .is_empty()
        );
        assert_eq!(policy, AlpnPolicy::AllowMissing);

        let strict = Flags {
            compat_mvfst: false,
            ..Flags::default()
        };
        let (config, _) = server_config(&strict).unwrap();
        assert_eq!(config.versions(), SERVER_VERSIONS);
        let (mvfst, policy) = config.tls_without_alpn(Version::MVFST);
        assert!(mvfst.is_none());
        assert_eq!(policy, AlpnPolicy::Required);
    }

    #[test]
    fn an_external_tls_backend_gives_the_host_the_quic_test_config() {
        let external = Flags {
            tls_backend: TlsBackend::External,
            ..Flags::default()
        };
        let (config, host) = server_config(&external).unwrap();
        assert!(config.tls().rustls().is_none());
        let host = host.expect("a rustls config for the host");
        assert_eq!(host.alpn_protocols, [b"quic_test".to_vec()]);
        assert_eq!(
            first_suite(host.crypto_provider()),
            CipherSuite::TLS13_AES_128_GCM_SHA256
        );
        assert_eq!(config.versions(), SERVER_VERSIONS);
        assert_eq!(config.transport().max_window(), 860_000);
        // The host answers ClientHellos without ALPN itself, so the compat mode does not apply.
        let (mvfst, policy) = config.tls_without_alpn(Version::MVFST);
        assert!(mvfst.is_none());
        assert_eq!(policy, AlpnPolicy::Required);
    }

    #[test]
    fn the_client_offers_version_1_with_quic_test_or_mvfst_without_alpn() {
        let config = client_config(&Flags::default(), V6).unwrap();
        assert_eq!(config.versions(), [Version::V1]);
        assert_eq!(
            config.tls().rustls().unwrap().alpn_protocols,
            [b"quic_test".to_vec()]
        );
        assert_eq!(config.alpn(), AlpnPolicy::Required);
        assert_eq!(config.transport().max_data_autotune(), Some(32 << 20));
        assert_eq!(
            first_suite(config.tls().rustls().unwrap().crypto_provider()),
            CipherSuite::TLS13_AES_128_GCM_SHA256
        );

        let mvfst = Flags {
            mode: crate::flags::Mode::Client,
            quic_version: QuicVersion::Mvfst,
            ..Flags::default()
        };
        let config = client_config(&mvfst, V6).unwrap();
        assert_eq!(config.versions(), [Version::MVFST]);
        assert!(config.tls().rustls().unwrap().alpn_protocols.is_empty());
        assert_eq!(config.alpn(), AlpnPolicy::AllowMissing);
    }

    #[test]
    fn build_horizon_us_sets_how_far_ahead_the_server_may_build() {
        assert_eq!(
            endpoint_config(&Flags::default()).unwrap().build_horizon(),
            Duration::ZERO
        );
        let flags = Flags {
            pacing: true,
            txtime: true,
            build_horizon_us: Some(5000),
            ..Flags::default()
        };
        assert_eq!(
            endpoint_config(&flags).unwrap().build_horizon(),
            Duration::from_millis(5)
        );
    }

    #[test]
    fn cid_format_v2_gives_the_endpoint_mvfsts_version_2_ids() {
        assert_eq!(
            endpoint_config(&Flags::default()).unwrap().cid_layout(),
            CidLayout::Random
        );
        let flags = Flags {
            cid_format: CidFormat::V2,
            ..Flags::default()
        };
        assert_eq!(
            endpoint_config(&flags).unwrap().cid_layout(),
            CidLayout::MvfstV2 {
                host_id: 1,
                prev_host_id: 0,
                process: false,
            }
        );
    }

    #[test]
    fn every_endpoint_gets_its_own_reset_key() {
        let first = endpoint_config(&Flags::default()).unwrap();
        let second = endpoint_config(&Flags::default()).unwrap();
        assert_ne!(first.reset_key(), second.reset_key());
        assert_eq!(first.worker(), (0, 1), "one worker, as mvfst tperf");
    }
}
