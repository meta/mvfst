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
