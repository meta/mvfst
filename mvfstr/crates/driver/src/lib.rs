/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The mvfstr endpoint driver on the Roxygen runtime, and the QUIC application traits.
//!
//! One [`EndpointDriver`] runs per Roxygen worker as a task polled only when woken. It owns the
//! worker's UDP sockets through I/O backends of the [`Backend`](mvfstr_io::Backend) type it is
//! built for, the sans-IO [`Endpoint`](mvfstr_proto::Endpoint) and a slab of connections with
//! their sessions. Each time it is woken it runs one turn: intake, application phase, transmit
//! and flush, receive, application phase, transmit and flush. Under a [`WorkBudget`], which the
//! drivers of one host share, a poll stops once the host's slice of time has closed and its next
//! poll continues where it stopped. A [`PhaseMeter`] brackets the receive and transmit phases of a
//! seeded sample of turns, so that a caller can measure what the protocol work costs.
//! Applications implement [`QuicApplication`] (one per driver) and [`QuicSession`] (one per
//! connection); sessions run only between transport operations, through [`Conn`], so re-entry is
//! impossible. A panic in a session or its connection tears down that connection alone.
//! Server drivers of several workers that share an address spread new connections evenly over
//! the workers through a [`Steering`] group.
//! An [`AlpnRouter`] serves several applications on one endpoint, and picks the application of
//! each connection by the ALPN protocol that its handshake negotiated.

#![cfg_attr(not(counting_allocator), forbid(unsafe_code))]
// The allocation census installs a global allocator, which implements an unsafe trait.
#![cfg_attr(counting_allocator, deny(unsafe_code))]

#[cfg(test)]
mod alpn_tests;
mod app;
mod budget;
#[cfg(test)]
mod budget_tests;
mod chain;
#[cfg(test)]
mod chain_tests;
mod conn;
#[cfg(test)]
mod count_tests;
mod endpoint;
#[cfg(test)]
mod forward_tests;
#[cfg(test)]
mod gated;
#[cfg(test)]
mod hold_tests;
#[cfg(test)]
mod lab;
#[cfg(all(test, counting_allocator))]
mod lab_census;
mod limits;
#[cfg(test)]
mod loss_tests;
mod meter;
#[cfg(test)]
mod meter_tests;
#[cfg(test)]
mod overload_tests;
#[cfg(test)]
mod random_tests;
#[cfg(test)]
mod receive_tests;
mod slab;
mod stats;
#[cfg(test)]
mod stats_tests;
mod steer;
#[cfg(test)]
mod tap_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
mod timers;
#[cfg(test)]
mod tls_tests;
mod turn;
#[cfg(test)]
mod waiting_tests;
mod wake;

pub use app::AlpnRouter;
pub use app::AlpnSession;
pub use app::ConnInfo;
pub use app::QuicApplication;
pub use app::QuicSession;
pub use app::Refusal;
pub use budget::BudgetStats;
pub use budget::PollOutcome;
pub use budget::UnitKind;
pub use budget::WorkBudget;
pub use chain::ChainError;
pub use conn::Conn;
pub use conn::ConnHandle;
pub use conn::DatagramSink;
pub use conn::SendSink;
pub use conn::SinkError;
pub use endpoint::DriverConnectError;
pub use endpoint::DriverError;
pub use endpoint::EndpointDriver;
pub use endpoint::EndpointDriverBuilder;
pub use endpoint::EndpointHandle;
pub use limits::NewConnLimits;
pub use limits::SlidingWindowLimiter;
pub use limits::UnfinishedHandshakes;
pub use meter::MeterSampling;
pub use meter::MeteredPhase;
pub use meter::PhaseMeter;
pub use meter::PhaseTotals;
pub use roxygen_runtime::worker::SubmitError;
pub use stats::CloseCode;
pub use stats::CodeCounts;
pub use stats::ConnTotals;
pub use stats::StatsBlock;
pub use stats::StatsDelta;
pub use steer::Steering;
pub use timers::FineTimer;
pub use timers::HostTimers;
pub use turn::ConnectionSnapshot;
pub use turn::EndpointStats;
pub use turn::RxProbe;
