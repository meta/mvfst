/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Connections whose handshakes run on scripted TLS hosts outside them. They use nothing of
//! rustls, so they also run with the `rustls` feature off, where only the External arm is built.

use std::time::Duration;
use std::time::Instant;

use mvfstr_crypto::TrafficSecret;
use mvfstr_proto::Bytes;
use mvfstr_proto::ClientConfig;
use mvfstr_proto::ClientTls;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::Dir;
use mvfstr_proto::EndpointConfig;
use mvfstr_proto::SendOrder;
use mvfstr_proto::ServerConfig;
use mvfstr_proto::ServerTls;
use mvfstr_proto::Side;
use mvfstr_proto::TlsConnId;
use mvfstr_proto::TlsHost;
use mvfstr_proto::TlsInput;
use mvfstr_proto::TlsPoll;
use mvfstr_proto::TlsStep;
use mvfstr_proto::Version;
use mvfstr_proto::testing::Pair;
use mvfstr_proto::testing::PairConfig;
use mvfstr_tls::Level;
use mvfstr_tls::SecretPair;
use mvfstr_tls::TlsSuite;
use rustls_pki_types::UnixTime;

/// The transport parameters extension of QUIC v1 (RFC 9001).
const TRANSPORT_PARAMETERS: u16 = 0x39;
/// The ALPN extension (RFC 7301).
const ALPN: u16 = 16;
const H3: &[u8] = b"h3";
const CLIENT_FINISHED: &[u8] = b"client finished";

/// A TLS host that runs a fixed exchange in place of TLS 1.3, with fixed secrets.
///
/// The client's first flight is a ClientHello that carries its transport parameters and offers
/// h3. The server answers with a stand-in ServerHello and, at Handshake, its transport parameters
/// behind a two-byte length; the client then sends a stand-in Finished. Both hosts deliver the
/// same Handshake and 1-RTT secrets of TLS_AES_128_GCM_SHA256, so the two connections derive the
/// same packet keys.
struct Scripted {
    side: Side,
    /// This endpoint's transport parameters, from the `Start` input.
    params: Vec<u8>,
    /// The bytes received at Handshake so far.
    handshake: Vec<u8>,
}

impl Scripted {
    fn new(side: Side) -> Scripted {
        Scripted {
            side,
            params: Vec::new(),
            handshake: Vec::new(),
        }
    }

    fn client(&mut self, input: TlsInput<'_>) -> TlsStep {
        let mut step = TlsStep::default();
        match input {
            TlsInput::Start {
                version,
                transport_params,
                ..
            } => {
                assert_eq!(version, Version::V1);
                step.crypto[Level::Initial as usize] = client_hello(transport_params);
            }
            TlsInput::Crypto {
                level: Level::Initial,
                ..
            } => {
                step.suite = Some(TlsSuite::Aes128GcmSha256);
                step.handshake = Some(handshake_secrets());
            }
            TlsInput::Crypto {
                level: Level::Handshake,
                data,
            } => {
                self.handshake.extend(data.iter().flat_map(|b| b.iter()));
                let Some(server_params) = length_prefixed(&self.handshake) else {
                    return step;
                };
                step.peer_transport_params = Some(server_params.to_vec());
                step.alpn = Some(H3.to_vec());
                step.crypto[Level::Handshake as usize] = CLIENT_FINISHED.to_vec();
                step.suite = Some(TlsSuite::Aes128GcmSha256);
                step.app = Some(app_secrets());
                step.handshake_success = true;
            }
            TlsInput::Crypto {
                level: Level::OneRtt,
                ..
            }
            | TlsInput::WriteTicket { .. }
            | TlsInput::Finish => {}
        }
        step
    }

    fn server(&mut self, input: TlsInput<'_>) -> TlsStep {
        let mut step = TlsStep::default();
        match input {
            TlsInput::Start {
                transport_params, ..
            } => self.params = transport_params.to_vec(),
            TlsInput::Crypto {
                level: Level::Initial,
                data,
            } => {
                let hello: Vec<u8> = data.iter().flat_map(|b| b.iter().copied()).collect();
                let client_params =
                    extension(&hello, TRANSPORT_PARAMETERS).expect("the client's parameters");
                step.peer_transport_params = Some(client_params.to_vec());
                step.alpn = Some(H3.to_vec());
                step.crypto[Level::Initial as usize] = b"server hello".to_vec();
                let len = u16::try_from(self.params.len()).expect("short parameters");
                step.crypto[Level::Handshake as usize] =
                    [&len.to_be_bytes()[..], &self.params].concat();
                step.suite = Some(TlsSuite::Aes128GcmSha256);
                step.handshake = Some(handshake_secrets());
                step.app = Some(app_secrets());
            }
            TlsInput::Crypto {
                level: Level::Handshake,
                data,
            } => {
                self.handshake.extend(data.iter().flat_map(|b| b.iter()));
                step.handshake_success = self.handshake == CLIENT_FINISHED;
            }
            TlsInput::Crypto {
                level: Level::OneRtt,
                ..
            }
            | TlsInput::WriteTicket { .. }
            | TlsInput::Finish => {}
        }
        step
    }
}

impl TlsHost for Scripted {
    fn handle(&mut self, _conn: TlsConnId, input: TlsInput<'_>) -> TlsPoll {
        TlsPoll::Ready(match self.side {
            Side::Client => self.client(input),
            Side::Server => self.server(input),
        })
    }

    fn poll_ready(&mut self) -> Option<(TlsConnId, TlsStep)> {
        None
    }

    fn cancel(&mut self, _conn: TlsConnId) {}
}

fn secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(&[byte; 32]).expect("a SHA-256 secret")
}

fn handshake_secrets() -> SecretPair {
    SecretPair {
        client: secret(0x11),
        server: secret(0x22),
    }
}

fn app_secrets() -> SecretPair {
    SecretPair {
        client: secret(0x33),
        server: secret(0x44),
    }
}

/// Encodes a TLS vector with a `len_bytes`-byte length.
fn vector(len_bytes: usize, body: &[u8]) -> Vec<u8> {
    let len = body.len().to_be_bytes();
    [&len[len.len() - len_bytes..], body].concat()
}

/// A ClientHello message with the transport parameters and ALPN extensions (RFC 8446).
fn client_hello(transport_params: &[u8]) -> Vec<u8> {
    let extensions = [
        &TRANSPORT_PARAMETERS.to_be_bytes()[..],
        &vector(2, transport_params),
        &ALPN.to_be_bytes(),
        &vector(2, &vector(2, &vector(1, H3))),
    ]
    .concat();
    let body = [
        &[0x03, 0x03][..],
        &[7; 32],
        &vector(1, &[]),
        &vector(2, &[0x13, 0x01]),
        &vector(1, &[0]),
        &vector(2, &extensions),
    ]
    .concat();
    [&[1][..], &vector(3, &body)].concat()
}

/// Splits a TLS vector with a `len_bytes`-byte length off the front of `bytes`.
fn split_vector(bytes: &[u8], len_bytes: usize) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_at_checked(len_bytes)?;
    let len = len.iter().fold(0, |len, &b| len << 8 | usize::from(b));
    rest.split_at_checked(len)
}

/// Returns the body of extension `kind` in a ClientHello message.
fn extension(hello: &[u8], kind: u16) -> Option<&[u8]> {
    let body = hello.get(4 + 34..)?;
    let (_, rest) = split_vector(body, 1)?;
    let (_, rest) = split_vector(rest, 2)?;
    let (_, rest) = split_vector(rest, 1)?;
    let (mut extensions, _) = split_vector(rest, 2)?;
    while let Some((ty, rest)) = extensions.split_first_chunk::<2>() {
        let (data, rest) = split_vector(rest, 2)?;
        if u16::from_be_bytes(*ty) == kind {
            return Some(data);
        }
        extensions = rest;
    }
    None
}

/// The body behind a two-byte length, once all of it has arrived.
fn length_prefixed(bytes: &[u8]) -> Option<&[u8]> {
    split_vector(bytes, 2).map(|(body, _)| body)
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test needs one real Instant as the epoch of the pair's virtual clock"
)]
fn epoch() -> Instant {
    Instant::now()
}

fn unix_now() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(1_790_000_000))
}

#[cfg(not(feature = "rustls"))]
#[test]
fn only_the_external_arm_is_built() {
    use std::mem::size_of;

    use mvfstr_tls::TlsSession;

    assert_eq!(
        size_of::<TlsSession>(),
        size_of::<usize>(),
        "a session is the External arm's box alone"
    );
    assert_eq!(
        size_of::<ClientTls>(),
        0,
        "a client config holds no rustls config"
    );
    assert_eq!(
        size_of::<ServerTls>(),
        0,
        "a server config holds no rustls config"
    );
}

#[test]
fn an_external_client_and_server_on_scripted_hosts_connect_and_carry_data() {
    let client = ClientConfig::builder(ClientTls::External)
        .build()
        .expect("a client config");
    let server = ServerConfig::builder(ServerTls::External)
        .build()
        .expect("a server config");
    let endpoint = EndpointConfig::builder([7; 32])
        .build()
        .expect("an endpoint config");
    let epoch = epoch();
    let mut pair = Pair::new(epoch, unix_now(), PairConfig::new(client, server, endpoint));
    for side in [Side::Client, Side::Server] {
        pair.set_tls_host(side, Box::new(Scripted::new(side)), Duration::ZERO);
    }
    assert!(
        pair.handshake(epoch + Duration::from_secs(5)),
        "no handshake: client {:?}, server {:?}",
        pair.client.events,
        pair.server.events
    );
    for peer in [&pair.client, &pair.server] {
        assert_eq!(peer.conn().alpn(), Some(H3));
    }

    let order = SendOrder {
        class: 0,
        urgency: 0,
        incremental: false,
        order: 0,
    };
    let message = b"carried in 1-RTT packets keyed from a TLS host's secrets";
    let id = pair
        .client
        .conn_mut()
        .open_stream(Dir::Bi, order)
        .expect("a stream opens");
    let mut stream = pair.client.conn_mut().stream(id).expect("the stream");
    let mut data = Bytes::from_static(message);
    stream.send(&mut data).expect("the stream takes the data");
    assert!(data.is_empty());
    stream.finish().expect("the stream finishes");
    // Many round trips of the pair's 10 ms links.
    pair.run(pair.now + Duration::from_millis(500));
    let stream = pair.server.conn_mut().stream(id).expect("the stream");
    let received: Vec<u8> = stream
        .readable()
        .segments()
        .flat_map(|b| b.iter().copied())
        .collect();
    assert_eq!(received, message);
    assert!(stream.peer_finished());
    for peer in [&pair.client, &pair.server] {
        assert!(
            !peer
                .events
                .iter()
                .any(|event| matches!(event, ConnEvent::Closed { .. })),
            "{:?}",
            peer.events
        );
    }
}
