/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Address validation tokens on a server (RFC 9000): the token check of a client's first Initial,
//! the NEW_TOKEN frame a server with a token secret sends, the credit a valid NEW_TOKEN token
//! lifts, and what the ticket check's verdict then does to the credit, as on mvfst.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Duration;

use mvfstr_tls::app_token::AppToken;
use mvfstr_tls::app_token::Rejection;
use mvfstr_tls::app_token::SourceTokenPolicy;
use mvfstr_tls::app_token::TicketParams;
use mvfstr_tls::app_token::Validator;
use mvfstr_tls::app_token::Verdict;
use mvfstr_tls::testing::RustlsHost;
use mvfstr_wire::ConnectionId;
use mvfstr_wire::Side;
use mvfstr_wire::Version;
use rustls::pki_types::ServerName;

use super::tests::Accepted;
use super::tests::GRANT;
use super::tests::LARGE_CERT;
use super::tests::LIMIT;
use super::tests::accepting_verdict;
use super::tests::client_addr;
use super::tests::credit_of;
use super::tests::deliver;
use super::tests::flight;
use super::tests::handshake;
use super::tests::limits;
use super::tests::server_addr;
use super::tests::start;
use super::tests::total_len;
use super::tls_tests::Rewriting;
use crate::AmplificationCredit;
use crate::ClientTls;
use crate::ConnEvent;
use crate::ConnKey;
use crate::ConnOptions;
use crate::Ecn;
use crate::Endpoint;
use crate::EndpointConfig;
use crate::EndpointCounters;
use crate::InlineSealer;
use crate::Inputs;
use crate::NEW_TOKEN_LIFETIME;
use crate::Route;
use crate::RxMeta;
use crate::RxTime;
use crate::ServerTls;
use crate::Stop;
use crate::TlsConnId;
use crate::TlsHost;
use crate::TlsInput;
use crate::TlsPoll;
use crate::TlsStep;
use crate::TokenCheck;
use crate::TokenCipher;
use crate::TransportConfig;
use crate::recovery::test_epoch;
use crate::sources::delivery::Delivery;
use crate::testing::Loss;
use crate::testing::Pair;
use crate::testing::PairConfig;
use crate::testing::TestRng;
use crate::testing::VecSink;
use crate::testing::fixtures::Setup;
use crate::testing::fixtures::unix_now;

/// The token secret of the tests' servers.
const SECRET: [u8; 32] = [0x42; 32];

fn tokens() -> TokenCipher {
    TokenCipher::new(&SECRET)
}

/// The Unix time of the tests' token checks, the pair's included.
fn unix_time() -> Duration {
    Duration::from_secs(unix_now().as_secs())
}

fn other_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))
}

/// An endpoint config with the tests' token secret.
fn with_secret() -> Arc<EndpointConfig> {
    EndpointConfig::builder([7; 32])
        .retry_token_secret(SECRET)
        .build()
        .unwrap()
}

/// The token a test client puts in its Initials.
#[derive(Clone, Copy, Debug)]
enum Sent {
    Nothing,
    /// A NEW_TOKEN token for this IP, issued at the check.
    NewToken(IpAddr),
    /// A NEW_TOKEN token for the client's IP, issued a moment more than its lifetime before the
    /// check.
    ExpiredNewToken,
    /// A retry token from a Retry whose Source Connection ID is the Initial's Destination
    /// Connection ID, to the client's IP.
    RetryToken,
    /// 60 bytes that are no token.
    Random,
}

impl Sent {
    /// Returns the token, for a client whose first Destination Connection ID is `dcid`.
    fn token(self, dcid: &ConnectionId) -> Option<Vec<u8>> {
        let mut token = Vec::new();
        match self {
            Sent::Nothing => return None,
            Sent::NewToken(ip) => tokens().seal_new_token(&[1; 32], ip, unix_time(), &mut token),
            Sent::ExpiredNewToken => {
                let issued = unix_time() - NEW_TOKEN_LIFETIME - Duration::from_millis(1);
                tokens().seal_new_token(&[1; 32], client_addr().ip(), issued, &mut token);
            }
            Sent::RetryToken => {
                let original = ConnectionId::new(&[9; 8]).unwrap();
                tokens().seal_retry_token(
                    &[2; 32],
                    &original,
                    dcid,
                    client_addr().ip(),
                    unix_time(),
                    &mut token,
                );
            }
            Sent::Random => token.extend((0..60_u8).map(|i| i.wrapping_mul(37) ^ 0x5a)),
        }
        Some(token)
    }
}

/// A server connection accepted after the token check of the client's first Initial.
struct Checked {
    accepted: Accepted,
    check: TokenCheck,
    counters: EndpointCounters,
}

/// Accepts a client's ClientHello, whose Initials carry the token `sent` makes, at a server
/// endpoint with config `endpoint`, after the token check that the driver makes at its accept
/// point.
fn accepted_with(setup: &Setup, endpoint: Arc<EndpointConfig>, sent: Sent) -> Checked {
    let now = test_epoch();
    let config = setup.pair();
    let mut rng = TestRng::new(1);
    let mut cx = Inputs {
        now,
        unix_now: unix_now(),
        rng: &mut rng,
    };
    let key = ConnKey {
        index: 1,
        generation: 1,
    };
    let mut client = Endpoint::new(config.endpoint.clone(), None)
        .connect(
            &mut cx,
            key,
            server_addr(),
            ServerName::try_from("localhost").unwrap(),
            &config.client,
            ConnOptions::default(),
        )
        .unwrap();
    if let Some(token) = sent.token(&client.original_dcid) {
        client.set_test_token(token);
    }
    let mut sink = VecSink::new(1500);
    client.poll_transmit(&limits(now), &mut sink, &mut InlineSealer);
    let mut datagrams = sink.take().into_iter().map(|datagram| datagram.data);
    let first = datagrams.next().unwrap();
    let meta = RxMeta {
        src: client_addr(),
        dst_ip: None,
        ecn: Ecn::NotEct,
        ttl: None,
        stride: 0,
        rx_time: RxTime::at(now),
    };
    let mut endpoint = Endpoint::new(endpoint, Some(config.server.clone()));
    let Route::Accept(mut incoming) = endpoint.route(now, &meta, &first) else {
        panic!("the server does not accept the ClientHello");
    };
    let check = endpoint.check_token(&mut incoming, unix_time);
    let mut server = endpoint
        .accept(
            &mut cx,
            key,
            incoming,
            &config.server,
            ConnOptions::default(),
        )
        .expect("the server accepts the Initial");
    for datagram in datagrams {
        deliver(&mut server, now, client_addr(), datagram);
    }
    Checked {
        accepted: Accepted {
            now,
            client,
            server,
        },
        check,
        counters: endpoint.take_counters(),
    }
}

/// The credits for an unvalidated address the tests run under, each with the bytes that a
/// ClientHello in one Initial lets the server send: mvfst's per-packet credit of elb.prod-a,
/// which K3's mode copies, and RFC 9000's three times the bytes received.
fn credits() -> [(&'static str, Arc<TransportConfig>, u64); 2] {
    [
        (
            "mvfst's per-packet credit",
            credit_of(AmplificationCredit::PerPacket { datagrams: 5 }),
            GRANT,
        ),
        (
            "RFC 9000's 3x credit",
            credit_of(AmplificationCredit::Rfc),
            3 * 1200,
        ),
    ]
}

/// A setup whose server has `transport` and a certificate whose flight passes two grants.
fn large_flight(transport: Arc<TransportConfig>) -> Setup {
    Setup {
        cert_names: LARGE_CERT,
        server_transport: transport,
        ..Setup::default()
    }
}

#[test]
fn a_token_valid_as_neither_kind_counts_as_a_decrypt_failure_and_the_initial_is_accepted() {
    let client_ip = client_addr().ip();
    for (sent, check, received, failures) in [
        (Sent::Random, TokenCheck::Invalid, 0, 1),
        (Sent::NewToken(other_ip()), TokenCheck::Invalid, 0, 1),
        (Sent::ExpiredNewToken, TokenCheck::Invalid, 0, 1),
        (Sent::NewToken(client_ip), TokenCheck::NewToken, 1, 0),
        (Sent::RetryToken, TokenCheck::Retry, 0, 0),
        (Sent::Nothing, TokenCheck::NoToken, 0, 0),
    ] {
        let checked = accepted_with(&Setup::default(), with_secret(), sent);
        assert_eq!(checked.check, check, "{sent:?}");
        let counters = checked.counters;
        assert_eq!(
            (
                counters.new_tokens_received,
                counters.token_decrypt_failures
            ),
            (received, failures),
            "{sent:?}"
        );
        assert_eq!(counters.conns_rate_limited, 0, "{sent:?}");
    }
}

#[test]
fn a_valid_new_token_lifts_the_credit_and_no_other_token_does() {
    for (credit, transport, limit) in credits() {
        let setup = large_flight(transport);
        for (sent, lifts) in [
            (Sent::NewToken(client_addr().ip()), true),
            (Sent::Nothing, false),
            (Sent::Random, false),
            (Sent::NewToken(other_ip()), false),
            (Sent::RetryToken, false),
        ] {
            let Checked {
                accepted: Accepted {
                    now, mut server, ..
                },
                counters,
                ..
            } = accepted_with(&setup, with_secret(), sent);
            let (datagrams, stop) = flight(&mut server, now);
            let sent_bytes = total_len(&datagrams);
            if lifts {
                assert_ne!(stop, Stop::Amplification, "{credit}, {sent:?}");
                assert!(sent_bytes > limit, "{credit}, {sent:?}: sent {sent_bytes}");
            } else {
                assert_eq!(stop, Stop::Amplification, "{credit}, {sent:?}");
                assert!(sent_bytes <= limit, "{credit}, {sent:?}: sent {sent_bytes}");
            }
            assert_eq!(
                counters.new_tokens_received,
                u32::from(lifts),
                "{credit}, {sent:?}"
            );
        }
    }
}

#[test]
fn without_a_secret_no_token_is_opened_or_counted_and_the_credit_holds() {
    let setup = large_flight(credit_of(AmplificationCredit::PerPacket { datagrams: 5 }));
    for sent in [
        Sent::Nothing,
        Sent::NewToken(client_addr().ip()),
        Sent::Random,
    ] {
        let Checked {
            accepted: Accepted {
                now, mut server, ..
            },
            check,
            counters,
        } = accepted_with(&setup, setup.pair().endpoint, sent);
        assert_eq!(check, TokenCheck::NoSecret, "{sent:?}");
        assert_eq!(
            (
                counters.new_tokens_received,
                counters.token_decrypt_failures,
                counters.conns_rate_limited
            ),
            (0, 0, 0),
            "{sent:?}"
        );
        let (datagrams, stop) = flight(&mut server, now);
        assert_eq!(stop, Stop::Amplification, "{sent:?}");
        assert!(total_len(&datagrams) <= GRANT, "{sent:?}");
    }
}

/// A pair whose server endpoint has the tests' token secret.
fn secret_pair() -> PairConfig {
    let mut config = Setup::default().pair();
    config.endpoint = with_secret();
    config
}

#[test]
fn a_server_with_a_secret_sends_one_new_token_for_the_clients_ip_after_the_handshake() {
    let (_, mut pair) = handshake(secret_pair());
    let quiet = pair.now + Duration::from_secs(1);
    pair.run(quiet);
    let received = pair.client.conn().new_tokens().to_vec();
    assert_eq!(received.len(), 1, "one NEW_TOKEN");
    let at = unix_time() + Duration::from_secs(1);
    assert!(tokens().opens_new_token(&received[0], client_addr().ip(), at));
    assert!(!tokens().opens_new_token(&received[0], other_ip(), at));
    let server = pair.server.conn_mut();
    assert_eq!(server.take_counters().new_tokens_issued, 1);
    assert_eq!(
        server.sources.new_token.state(),
        (None, Delivery::Delivered),
        "the token is freed once acknowledged"
    );
    assert_eq!(pair.client.conn_mut().take_counters().new_tokens_issued, 0);
}

#[test]
fn a_server_without_a_secret_sends_no_new_token() {
    let (_, mut pair) = handshake(Setup::default().pair());
    let quiet = pair.now + Duration::from_secs(1);
    pair.run(quiet);
    assert!(pair.client.conn().new_tokens().is_empty());
    let server = pair.server.conn_mut();
    assert_eq!(server.take_counters().new_tokens_issued, 0);
    assert_eq!(server.sources.new_token.state(), (None, Delivery::Idle));
}

#[test]
fn a_lost_new_token_goes_again_with_the_same_token() {
    // A first run finds the server's datagrams of the step that wrote the NEW_TOKEN frame.
    let (epoch, mut pair) = start(secret_pair());
    let mut before = 0;
    let found = pair.run_until(epoch + LIMIT, |pair| {
        let in_flight = pair
            .server
            .conn
            .as_ref()
            .is_some_and(|conn| conn.sources.new_token.state().1 == Delivery::InFlight);
        if !in_flight {
            before = pair.server.sent.len();
        }
        in_flight
    });
    assert!(found, "no NEW_TOKEN frame in flight");
    let carriers = before..pair.server.sent.len();
    let token = pair
        .server
        .conn()
        .sources
        .new_token
        .state()
        .0
        .unwrap()
        .to_vec();
    // The same run, but for the loss of those datagrams.
    let mut lossy = secret_pair();
    lossy.to_client.loss = Loss::Drop(carriers.collect());
    let (_, mut pair) = handshake(lossy);
    let quiet = pair.now + Duration::from_secs(2);
    pair.run(quiet);
    let received = pair.client.conn().new_tokens();
    assert!(!received.is_empty(), "sent again");
    assert!(received.iter().all(|copy| *copy == token), "the same token");
    let server = pair.server.conn_mut();
    assert_eq!(server.take_counters().new_tokens_issued, 1);
    assert_eq!(
        server.sources.new_token.state(),
        (None, Delivery::Delivered)
    );
}

/// A ticket check's verdict that refuses 0-RTT on the client's address without limiting what the
/// server sends.
fn refusing_verdict() -> Verdict {
    Verdict {
        rejection: Some(Rejection::SourceToken),
        transport_params_matching: true,
        source_token_matching: false,
        client_address_verified: false,
        limit_writable_bytes: false,
        source_addresses: vec![client_addr().ip()],
    }
}

/// How a verdict test runs: the server's credit, whether the client's Initials carry a valid
/// NEW_TOKEN token, the verdict the server's TLS host attaches to its step for the ClientHello,
/// and how many of the client's first datagrams arrive.
struct VerdictRun {
    transport: Arc<TransportConfig>,
    new_token: bool,
    verdict: Option<Verdict>,
    client_alpn: &'static [&'static [u8]],
    arriving: usize,
    /// Instead of `verdict`, the host checks a ticket issued to these addresses under this policy.
    ticket: Option<(SourceTokenPolicy, Vec<IpAddr>)>,
}

impl VerdictRun {
    fn new(transport: Arc<TransportConfig>, new_token: bool, verdict: Option<Verdict>) -> Self {
        Self {
            transport,
            new_token,
            verdict,
            client_alpn: &[b"h3"],
            arriving: 1,
            ticket: None,
        }
    }

    /// Runs a server with a large flight and the tests' token secret on a host that attaches the
    /// verdict. Returns the bytes the server received and sent, and the pair.
    fn run(self) -> (u64, u64, Pair) {
        let setup = Setup {
            client_alpn: self.client_alpn,
            ..large_flight(self.transport)
        };
        let (server_tls, client_tls) = setup.rustls();
        let mut config = setup.pair_with(ServerTls::External, ClientTls::Rustls(client_tls));
        config.endpoint = with_secret();
        config.to_server.loss = Loss::Drop((self.arriving..1000).collect());
        let (epoch, mut pair) = start(config);
        if self.new_token {
            let token = Sent::NewToken(client_addr().ip()).token(&ConnectionId::EMPTY);
            pair.client.conn_mut().set_test_token(token.unwrap());
        }
        let inner = RustlsHost::server(server_tls);
        let host: Box<dyn TlsHost> = match self.ticket {
            Some((policy, sources)) => Box::new(TicketChecking {
                inner,
                policy,
                sources,
                start: None,
            }),
            None => {
                let verdict = self.verdict;
                Box::new(Rewriting(inner, move |step: &mut TlsStep| {
                    if step.handshake.is_some() {
                        step.app_token.clone_from(&verdict);
                    }
                }))
            }
        };
        pair.set_tls_host(Side::Server, host, Duration::ZERO);
        pair.run(epoch + LIMIT);
        let received = pair.server.conn().stats().recv_bytes;
        let sent = pair
            .server
            .sent
            .iter()
            .map(|(_, d)| d.data.len() as u64)
            .sum();
        (received, sent, pair)
    }
}

/// A server's host that checks a resumed ticket's app token as FizzHost's check does, with mvfst's
/// validator under `policy` against the client address the connection gives at its start, on a
/// ticket for the server's own parameters issued to `sources`.
struct TicketChecking {
    inner: RustlsHost,
    policy: SourceTokenPolicy,
    sources: Vec<IpAddr>,
    /// The server's transport parameters and the client's address, from the `Start` input.
    start: Option<(Vec<u8>, Option<IpAddr>)>,
}

impl TicketChecking {
    fn check(&self, step: &mut TlsStep) {
        let (Some((params, Some(peer))), Some(_)) = (&self.start, &step.handshake) else {
            return;
        };
        let current = TicketParams::from_transport_params(params).expect("proto's parameters");
        let ticket = AppToken {
            params: current,
            source_addresses: self.sources.clone(),
            version: Version::V1,
            app_params: Vec::new(),
        };
        let mut token = Vec::new();
        ticket.encode(&mut token).expect("the token encodes");
        let validator = Validator {
            current,
            policy: self.policy,
        };
        step.app_token = Some(
            validator
                .validate(Some(&token), *peer, |_| true)
                .expect("a well-formed token"),
        );
    }
}

impl TlsHost for TicketChecking {
    fn handle(&mut self, conn: TlsConnId, input: TlsInput<'_>) -> TlsPoll {
        if let TlsInput::Start {
            transport_params,
            peer,
            ..
        } = &input
        {
            self.start = Some((transport_params.to_vec(), *peer));
        }
        match self.inner.handle(conn, input) {
            TlsPoll::Ready(mut step) => {
                self.check(&mut step);
                TlsPoll::Ready(step)
            }
            TlsPoll::Pending => TlsPoll::Pending,
        }
    }

    fn poll_ready(&mut self) -> Option<(TlsConnId, TlsStep)> {
        let (conn, mut step) = self.inner.poll_ready()?;
        self.check(&mut step);
        Some((conn, step))
    }

    fn cancel(&mut self, conn: TlsConnId) {
        self.inner.cancel(conn);
    }
}

fn amplification_stopped(pair: &Pair) -> bool {
    pair.server
        .outcomes
        .iter()
        .any(|outcome| outcome.stop == Stop::Amplification)
}

#[test]
fn a_verdict_that_limits_the_writable_bytes_puts_back_the_credit_a_new_token_lifted() {
    for (credit, transport, limit) in credits() {
        let run = VerdictRun::new(transport.clone(), true, Some(accepting_verdict(false)));
        let (received, sent, pair) = run.run();
        assert_eq!(received, 1200, "{credit}");
        assert!(sent <= limit, "{credit}: sent {sent}");
        assert!(amplification_stopped(&pair), "{credit}");
        // With every datagram arriving, the client's first Handshake packet lifts the credit.
        let run = VerdictRun {
            arriving: 1000,
            ..VerdictRun::new(transport, true, Some(accepting_verdict(false)))
        };
        let (_, _, pair) = run.run();
        assert!(pair.server.has_event(&ConnEvent::Connected), "{credit}");
        assert!(pair.server.conn().path.validated, "{credit}");
    }
}

#[test]
fn a_new_token_keeps_the_credit_lifted_under_any_other_verdict() {
    for (credit, transport, limit) in credits() {
        for (name, verdict) in [
            ("an address match", Some(accepting_verdict(true))),
            ("a refusal without a limit", Some(refusing_verdict())),
            ("a full handshake", None),
        ] {
            let (received, sent, pair) = VerdictRun::new(transport.clone(), true, verdict).run();
            assert_eq!(received, 1200, "{credit}, {name}");
            assert!(sent > limit, "{credit}, {name}: sent {sent}");
            assert!(!amplification_stopped(&pair), "{credit}, {name}");
        }
    }
}

#[test]
fn under_the_per_packet_credit_an_address_match_lifts_nothing() {
    for (credit, transport, limit) in credits() {
        let per_packet = limit == GRANT;
        let (received, sent, pair) =
            VerdictRun::new(transport, false, Some(accepting_verdict(true))).run();
        assert_eq!(received, 1200, "{credit}");
        if per_packet {
            assert!(sent <= limit, "{credit}: sent {sent}");
            assert!(amplification_stopped(&pair), "{credit}");
        } else {
            assert!(sent > limit, "{credit}: sent {sent}");
            assert!(!amplification_stopped(&pair), "{credit}");
        }
    }
}

/// Protocols that make a ClientHello take three Initial packets, and "h3".
fn many_protocols() -> &'static [&'static [u8]] {
    static NAMES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
        (0..100)
            .map(|i| format!("an-unknown-protocol-{i:03}").into_bytes())
            .collect()
    });
    static PROTOCOLS: LazyLock<Vec<&'static [u8]>> = LazyLock::new(|| {
        NAMES
            .iter()
            .map(Vec::as_slice)
            .chain([&b"h3"[..]])
            .collect()
    });
    &PROTOCOLS
}

#[test]
fn under_the_per_packet_credit_a_limit_restarts_at_one_grant_counted_against_every_byte_sent() {
    let transport = credit_of(AmplificationCredit::PerPacket { datagrams: 5 });
    for new_token in [false, true] {
        let run = VerdictRun {
            client_alpn: many_protocols(),
            arriving: 3,
            ..VerdictRun::new(transport.clone(), new_token, Some(accepting_verdict(false)))
        };
        let (received, sent, pair) = run.run();
        assert_eq!(received, 3 * 1200, "a ClientHello in three Initials");
        assert!(sent <= GRANT, "{new_token}: sent {sent}");
        assert!(amplification_stopped(&pair), "{new_token}");
    }
}

#[test]
fn only_a_valid_new_token_starts_a_connection_validated() {
    for (sent, validated) in [
        (Sent::NewToken(client_addr().ip()), true),
        (Sent::RetryToken, false),
        (Sent::Nothing, false),
    ] {
        let checked = accepted_with(&Setup::default(), with_secret(), sent);
        assert_eq!(
            checked.accepted.server.path.validated, validated,
            "{sent:?}"
        );
    }
}

#[test]
fn a_new_token_leaves_the_source_token_match_to_the_ticket() {
    let client = client_addr().ip();
    for policy in [
        SourceTokenPolicy::RejectIfNoExactMatch,
        SourceTokenPolicy::LimitIfNoExactMatch,
    ] {
        for (sources, matched) in [(vec![client], true), (vec![other_ip()], false)] {
            let run = VerdictRun {
                arriving: 1000,
                ticket: Some((policy, sources)),
                ..VerdictRun::new(credit_of(AmplificationCredit::Rfc), true, None)
            };
            let (_, _, mut pair) = run.run();
            let counters = pair.server.endpoint.take_counters();
            assert_eq!(counters.new_tokens_received, 1, "{policy:?}");
            let verdict = pair.server.conn().tls.app_token_verdict().cloned();
            assert_eq!(
                verdict.map(|verdict| verdict.source_token_matching),
                Some(matched),
                "{policy:?}"
            );
        }
    }
}
