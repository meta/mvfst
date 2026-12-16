# Changelog

Notable changes to mvfstr are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- `StreamMut::credit_limit`, the peer's absolute limit on a send half, and
  `StreamMut::notify_credit_above`, which arms one `StreamReady::CreditRaised`
  edge for a raise of that limit above a given value. `StreamReady` gains the
  `CreditRaised` variant, so exhaustive matches on it need a new arm.
- 0-RTT for `ClientTls::External` clients. `TlsStep` gains
  `resumed_transport_params`, the server's transport parameters remembered with
  the resumed session, which a client's TLS host delivers with `client_early`
  in its first step. Code that builds a `TlsStep` without `..Default::default()`
  needs the new field. A client step that brings either later, or that first
  reports early data accepted after the server's transport parameters, fails
  with `TlsError::InvalidStep`.
- `TlsStep::protocol_violation`, with which a TLS host fails the handshake on a
  peer error that RFC 9001 makes a PROTOCOL_VIOLATION, such as a ticket whose
  max_early_data_size is not 0xffffffff. The session fails with the new
  `TlsError::HostProtocolViolation`, and the connection closes with
  PROTOCOL_VIOLATION. Exhaustive matches on `TlsError` need a new arm, and code
  that builds a `TlsStep` without `..Default::default()` needs the new field.
- `TlsError::ProtocolViolation`, with which a session on rustls fails when rustls
  refuses a session ticket whose max_early_data_size is any value other than
  0xffffffff. The connection closes with PROTOCOL_VIOLATION, as RFC 9001
  requires, where it closed with INTERNAL_ERROR. Exhaustive matches on
  `TlsError` need a new arm.

### Changed

- mvfstr-crypto has its own `PacketKey` and `HeaderProtectionKey` traits, with
  `Tag`, `PacketKeyError` and `HeaderKeyError`, in place of rustls's.
  `PacketKeys::new` and `with_shared_header` take them, `PacketKeys::packet`
  and `header` return keys that implement them, and `protect_header` and
  `unprotect_header` take any key that implements mvfstr's trait. mvfstr's keys
  still implement rustls's traits, and `PacketKeys::from_rustls` still takes
  rustls's keys.
- mvfstr-tls reports failures in `TlsError::Config`, `TlsError::Alert` and
  `TlsError::Failed` with its own `TlsFailure`, `AlertDescription`,
  `HandshakeType` and `PeerMisbehaved`, in place of rustls's. Their text is
  rustls's for the same failure, and a failure rustls reported is
  `TlsFailure::Rustls`.
- mvfstr-proto's `ConnectError::Tls`, `AcceptError::Tls` and
  `Connection::local_tls_error` carry a `TlsFailure`, which mvfstr-proto
  re-exports.

## 0.1.0

The first public version of mvfstr:

- A sans-IO QUIC core for clients and servers of QUIC version 1 (RFC 9000,
  RFC 9001 and RFC 9002) and of mvfst's version 0xfaceb002.
- QUIC packet protection on aws-lc-rs by default, or on ring, with rustls
  running the TLS 1.3 handshake.
- Loss recovery, NewReno and CUBIC congestion control, optional pacing, key
  updates, connection ID management, stateless resets and passive migration.
- A Linux UDP backend on `sendmmsg` and `recvmmsg`, with GSO and GRO.
- An endpoint driver on Roxygen's runtime, with optional steering by
  connection ID for several workers on one server address.
- `mvfstr-tperf`, a throughput tool compatible with mvfst's tperf. It is not
  published to crates.io.
