/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The admission table and the ranking of the limits that refuse candidates.
//!
//! A frame source's candidate has a [`Class`]; [`may_start`] decides whether it may start a
//! packet and [`may_join`] whether it may join one being built, both from the same [`Gate`].
//! A candidate that may not start names the limit that refused it. [`Blocked`] collects those
//! limits across candidates, and [`Blocked::stop`] picks the highest binding one.

use std::time::Instant;

use crate::transmit::Stop;

/// The class of a frame source's candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// Joins, never starts: an ACK that is not due.
    Piggyback,
    /// A PTO probe.
    Probe,
    /// PATH_RESPONSE or CONNECTION_CLOSE.
    Response,
    /// A due ACK.
    AckOnly,
    /// Retransmitted data.
    Lost,
    /// Control frames and new CRYPTO data.
    Control,
    /// A DATAGRAM frame.
    Datagram,
    /// New stream bytes, which also need connection credit.
    NewStream,
}

impl Class {
    /// Returns whether a packet started by this class takes the backend's urgent slot quota.
    pub(crate) fn is_urgent(self) -> bool {
        matches!(self, Class::AckOnly | Class::Probe | Class::Response)
    }

    /// Returns whether the frames of this class take pacing tokens.
    pub(crate) fn is_paced(self) -> bool {
        matches!(
            self,
            Class::Lost | Class::Control | Class::Datagram | Class::NewStream
        )
    }
}

/// Whether the throttle bucket lets data start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bucket {
    /// No bucket is set, or its level is above 0.
    Open,
    /// The level is at or below 0, and rises above 0 at this time, if it ever does.
    Empty(Option<Instant>),
}

impl Bucket {
    /// Returns the hold on data starts, its time as [`Gate::pacing`] keeps it and what holds, when
    /// the pacer holds them until `pacing`: an empty bucket comes before the pacer. A bucket that
    /// never refills holds at `now`, a time that is not read.
    pub(crate) fn hold(self, pacing: Option<Instant>, now: Instant) -> (Option<Instant>, Hold) {
        match self {
            Bucket::Open => (pacing, Hold::Pacing),
            Bucket::Empty(Some(refill)) => (Some(refill), Hold::Throttled),
            Bucket::Empty(None) => (Some(now), Hold::Drained),
        }
    }
}

/// What holds data starts until [`Gate::pacing`]'s time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hold {
    /// The pacer.
    Pacing,
    /// The throttle bucket, until it refills.
    Throttled,
    /// The throttle bucket, which never refills.
    Drained,
}

impl Hold {
    /// Returns `start` with its pacing refusal named after what holds data starts: [`may_start`]
    /// names the pacer for every hold.
    // The gate does not carry the hold, which would grow it and the closures that capture it on
    // every packet's path; only the scan, which records refusals, names them.
    pub(crate) fn name(self, start: Start) -> Start {
        match (self, start) {
            (Hold::Throttled, Start::Blocked(Block::Pacing(at))) => {
                Start::Blocked(Block::Throttled(Some(at)))
            }
            (Hold::Drained, Start::Blocked(Block::Pacing(_))) => {
                Start::Blocked(Block::Throttled(None))
            }
            _ => start,
        }
    }
}

/// The admission table's inputs: the state of a candidate's space, path and datagram.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gate {
    /// Whether the space has its write key.
    pub(crate) keys: bool,
    /// The path's anti-amplification credit; `u64::MAX` once the path is validated.
    pub(crate) credit: u64,
    /// The size the datagram is charged if the candidate starts or joins it: 1,200 bytes when it
    /// then carries an ack-eliciting Initial, else what it must at least hold.
    pub(crate) datagram_size: u64,
    /// Probes due in the space.
    pub(crate) probes_due: u8,
    /// Bytes in flight.
    pub(crate) bytes_in_flight: u64,
    /// The congestion window.
    pub(crate) cwnd: u64,
    /// When data may start again, if it is held now: while the throttle bucket is empty, when it
    /// refills, as the window refuses data while full; else when an attempt can build the next
    /// paced run, if the pacer holds it: its release less the build horizon. The attempt keeps
    /// which as a [`Hold`] beside the gate; under [`Hold::Drained`] this is `now`, a placeholder
    /// that is never read.
    pub(crate) pacing: Option<Instant>,
    /// Connection flow control credit for new stream bytes.
    pub(crate) conn_credit: u64,
    /// Whether the egress grant has room for the datagram; data classes need it to start or join.
    pub(crate) grant: bool,
}

/// A limit that refuses a candidate's start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Block {
    /// The path's anti-amplification credit is short.
    Amplification,
    /// The space does not have a write key.
    KeysPending,
    /// The congestion window is full.
    Cwnd,
    /// The throttle bucket is empty, until this time if it refills.
    Throttled(Option<Instant>),
    /// The pacer holds the packet until this time, its release less the build horizon; or the
    /// throttle bucket does, as [`may_start`] reports it before [`Hold::name`] names it.
    Pacing(Instant),
    /// Connection credit for new stream bytes is used up.
    ConnFlowControl,
    /// The egress grant does not have room for the datagram.
    Endpoint,
}

/// Whether a candidate may start a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Start {
    /// It may.
    Yes,
    /// Its class never starts a packet, whatever the limits.
    Never,
    /// A limit refuses it.
    Blocked(Block),
}

/// Decides whether a candidate may start a packet: the "may start" column of the admission table.
// The attempt tests every candidate and frame here and in `may_join`. As on `Sources::fill`,
// `#[inline]` puts a copy of both into the attempt's codegen unit, so LLVM can inline them there.
#[inline]
pub(crate) fn may_start(class: Class, gate: &Gate) -> Start {
    if class == Class::Piggyback || (class == Class::Probe && gate.probes_due == 0) {
        return Start::Never;
    }
    if !gate.keys {
        return Start::Blocked(Block::KeysPending);
    }
    if gate.credit < gate.datagram_size {
        return Start::Blocked(Block::Amplification);
    }
    match class {
        Class::Piggyback | Class::Probe | Class::Response | Class::AckOnly => Start::Yes,
        Class::Lost | Class::Control | Class::Datagram | Class::NewStream => {
            if gate.bytes_in_flight >= gate.cwnd {
                return Start::Blocked(Block::Cwnd);
            }
            if let Some(at) = gate.pacing {
                return Start::Blocked(Block::Pacing(at));
            }
            if class == Class::NewStream && gate.conn_credit == 0 {
                return Start::Blocked(Block::ConnFlowControl);
            }
            // Only data starts wait for the grant; other starts are only charged to it.
            if !gate.grant {
                return Start::Blocked(Block::Endpoint);
            }
            Start::Yes
        }
    }
}

/// Decides whether a candidate may join the packet being built: the "may join" column of the
/// admission table. `probe_packet` is whether that packet is a probe, built because its space has
/// probes due; data may then pass the congestion window, which RFC 9002 does not let block a probe,
/// as well as pacing and the egress grant. Otherwise data joins only what its own start test would
/// admit, whatever started the datagram.
///
/// The amplification credit binds every class, since every byte sent before validation is
/// charged to the path: a joiner that would make the datagram an ack-eliciting Initial needs the
/// credit for the 1,200 bytes such a datagram takes at least.
#[inline]
pub(crate) fn may_join(class: Class, gate: &Gate, probe_packet: bool) -> bool {
    if !gate.keys || gate.credit < gate.datagram_size {
        return false;
    }
    let passes = || may_start(class, gate) == Start::Yes;
    match class {
        Class::Piggyback | Class::Probe | Class::Response | Class::AckOnly => true,
        Class::Lost | Class::Control | Class::Datagram => probe_packet || passes(),
        Class::NewStream => gate.conn_credit > 0 && (probe_packet || passes()),
    }
}

/// The limits that refused candidates during one scan of the frame sources.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Blocked {
    amplification: bool,
    /// Whether the anti-amplification credit refused a due ACK or a probe.
    ack_or_probe: bool,
    keys_pending: bool,
    cwnd: bool,
    pacing: Option<Instant>,
    conn_flow_control: bool,
    endpoint: bool,
}

impl Blocked {
    /// Records that `block` refused a candidate of `class`.
    pub(crate) fn note(&mut self, class: Class, block: Block) {
        match block {
            Block::Amplification => {
                self.amplification = true;
                self.ack_or_probe |= matches!(class, Class::AckOnly | Class::Probe);
            }
            Block::KeysPending => self.keys_pending = true,
            Block::Cwnd => self.cwnd = true,
            // A bucket that refills wakes the connection as the pacer does; one that never
            // refills waits for new input.
            Block::Pacing(at) | Block::Throttled(Some(at)) => {
                self.pacing = Some(self.pacing.map_or(at, |t| t.min(at)));
            }
            Block::Throttled(None) => {}
            Block::ConnFlowControl => self.conn_flow_control = true,
            Block::Endpoint => self.endpoint = true,
        }
    }

    /// Returns the highest binding limit: Endpoint, then Amplification, KeysPending, Cwnd, Pacing
    /// and ConnFlowControl, or `None` if [`note`](Self::note) was not called. Endpoint comes first
    /// because only its wake, the next grant, retries the slot without new input.
    pub(crate) fn stop(&self) -> Option<Stop> {
        if self.endpoint {
            Some(Stop::Endpoint)
        } else if self.amplification {
            Some(Stop::Amplification)
        } else if self.keys_pending {
            Some(Stop::KeysPending)
        } else if self.cwnd {
            Some(Stop::Cwnd)
        } else if let Some(at) = self.pacing {
            Some(Stop::Pacing(at))
        } else if self.conn_flow_control {
            Some(Stop::ConnFlowControl)
        } else {
            None
        }
    }

    /// Returns when an attempt can next build a pacing-blocked candidate, whatever the stop.
    pub(crate) fn pacing_at(&self) -> Option<Instant> {
        self.pacing
    }

    /// Returns whether the anti-amplification credit refused a due ACK or a probe. Either had its
    /// write key, which [`may_start`] checks first.
    pub(crate) fn holds_ack_or_probe(&self) -> bool {
        self.ack_or_probe
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::recovery::test_epoch;

    /// Returns a gate that admits everything: keys, credit, room in the window and a ready pacer.
    fn open() -> Gate {
        Gate {
            keys: true,
            credit: u64::MAX,
            datagram_size: 1200,
            probes_due: 0,
            bytes_in_flight: 0,
            cwnd: 12_000,
            pacing: None,
            conn_credit: 1 << 20,
            grant: true,
        }
    }

    /// Returns `gate` with `bucket` set beside its pacer, and what then holds data starts.
    fn with_bucket(gate: Gate, bucket: Bucket) -> (Gate, Hold) {
        let (pacing, hold) = bucket.hold(gate.pacing, test_epoch());
        (Gate { pacing, ..gate }, hold)
    }

    #[test]
    fn piggyback_joins_but_never_starts() {
        let gate = open();
        assert_eq!(may_start(Class::Piggyback, &gate), Start::Never);
        assert!(may_join(Class::Piggyback, &gate, false));
        let full = Gate {
            bytes_in_flight: 12_000,
            ..gate
        };
        assert!(
            may_join(Class::Piggyback, &full, false),
            "a piggybacked ACK ignores cwnd"
        );
    }

    #[test]
    fn probes_start_only_when_due_and_ignore_cwnd_and_pacing() {
        let held = Gate {
            bytes_in_flight: 20_000,
            pacing: Some(test_epoch() + Duration::from_millis(5)),
            ..open()
        };
        assert_eq!(may_start(Class::Probe, &held), Start::Never);
        let due = Gate {
            probes_due: 1,
            ..held
        };
        assert_eq!(may_start(Class::Probe, &due), Start::Yes);
    }

    #[test]
    fn responses_and_due_acks_need_only_keys_and_credit() {
        let full = Gate {
            bytes_in_flight: 20_000,
            ..open()
        };
        for class in [Class::Response, Class::AckOnly] {
            assert_eq!(may_start(class, &full), Start::Yes);
            let short = Gate {
                credit: 1199,
                ..full
            };
            assert_eq!(
                may_start(class, &short),
                Start::Blocked(Block::Amplification)
            );
            let keyless = Gate {
                keys: false,
                ..full
            };
            assert_eq!(
                may_start(class, &keyless),
                Start::Blocked(Block::KeysPending)
            );
        }
    }

    #[test]
    fn data_classes_need_cwnd_and_the_pacer() {
        let gate = open();
        for class in [Class::Lost, Class::Control] {
            assert_eq!(may_start(class, &gate), Start::Yes);
            let full = Gate {
                bytes_in_flight: 12_000,
                ..gate
            };
            assert_eq!(may_start(class, &full), Start::Blocked(Block::Cwnd));
            assert!(!may_join(class, &full, false));
            assert!(
                may_join(class, &full, true),
                "a probe packet carries data past cwnd"
            );
            let at = test_epoch() + Duration::from_millis(1);
            let paced = Gate {
                pacing: Some(at),
                ..gate
            };
            assert_eq!(may_start(class, &paced), Start::Blocked(Block::Pacing(at)));
        }
    }

    #[test]
    fn an_empty_throttle_bucket_refuses_data_after_the_window_and_before_the_pacer() {
        let refill = test_epoch() + Duration::from_millis(2);
        let bucket = Bucket::Empty(Some(refill));
        let (empty, hold) = with_bucket(
            Gate {
                probes_due: 1,
                ..open()
            },
            bucket,
        );
        // The table names the pacer for any hold; what holds names the refusal.
        let held = Start::Blocked(Block::Pacing(refill));
        let throttled = Start::Blocked(Block::Throttled(Some(refill)));
        for class in [
            Class::Lost,
            Class::Control,
            Class::Datagram,
            Class::NewStream,
        ] {
            assert_eq!(may_start(class, &empty), held, "{class:?}");
            assert_eq!(hold.name(may_start(class, &empty)), throttled, "{class:?}");
            assert!(!may_join(class, &empty, false), "{class:?}");
            // A full window binds first, so the stop waits for an ACK.
            let full = Gate {
                bytes_in_flight: 12_000,
                ..empty
            };
            let cwnd = Start::Blocked(Block::Cwnd);
            assert_eq!(hold.name(may_start(class, &full)), cwnd, "{class:?}");
            let (paced, hold) = with_bucket(
                Gate {
                    pacing: Some(test_epoch() + Duration::from_millis(1)),
                    probes_due: 1,
                    ..open()
                },
                bucket,
            );
            assert_eq!(hold.name(may_start(class, &paced)), throttled, "{class:?}");
            // A bucket that never refills holds data without a time.
            let (drained, hold) = with_bucket(paced, Bucket::Empty(None));
            assert_eq!(
                hold.name(may_start(class, &drained)),
                Start::Blocked(Block::Throttled(None)),
                "{class:?}"
            );
        }
        // As the window does not refuse them, the bucket does not either.
        for class in [Class::Probe, Class::Response, Class::AckOnly] {
            assert_eq!(hold.name(may_start(class, &empty)), Start::Yes, "{class:?}");
        }
        // Without a bucket, the pacer's hold keeps its name.
        let (paced, hold) = with_bucket(
            Gate {
                pacing: Some(refill),
                ..open()
            },
            Bucket::Open,
        );
        assert_eq!(hold.name(may_start(Class::NewStream, &paced)), held);
    }

    #[test]
    fn a_throttle_refusal_wakes_as_the_pacer_does_unless_the_bucket_never_refills() {
        let mut blocked = Blocked::default();
        blocked.note(Class::NewStream, Block::Throttled(None));
        assert_eq!((blocked.stop(), blocked.pacing_at()), (None, None));
        let (sooner, later) = (test_epoch(), test_epoch() + Duration::from_millis(1));
        blocked.note(Class::NewStream, Block::Pacing(later));
        blocked.note(Class::NewStream, Block::Throttled(Some(sooner)));
        assert_eq!(
            (blocked.stop(), blocked.pacing_at()),
            (Some(Stop::Pacing(sooner)), Some(sooner))
        );
    }

    #[test]
    fn new_stream_bytes_also_need_connection_credit() {
        let dry = Gate {
            conn_credit: 0,
            ..open()
        };
        assert_eq!(
            may_start(Class::NewStream, &dry),
            Start::Blocked(Block::ConnFlowControl)
        );
        assert!(!may_join(Class::NewStream, &dry, true));
        assert_eq!(may_start(Class::NewStream, &open()), Start::Yes);
    }

    #[test]
    fn data_joins_only_with_grant_left_unless_the_packet_is_a_probe() {
        let spent = Gate {
            grant: false,
            ..open()
        };
        for class in [Class::Lost, Class::Control, Class::NewStream] {
            assert!(!may_join(class, &spent, false), "{class:?}");
            assert!(
                may_join(class, &spent, true),
                "{class:?}: a probe packet ignores the grant"
            );
        }
        for class in [
            Class::Piggyback,
            Class::Probe,
            Class::Response,
            Class::AckOnly,
        ] {
            assert!(may_join(class, &spent, false), "{class:?}");
        }
    }

    #[test]
    fn only_data_starts_wait_for_the_egress_grant() {
        let spent = Gate {
            grant: false,
            probes_due: 1,
            ..open()
        };
        for class in [Class::Lost, Class::Control, Class::NewStream] {
            assert_eq!(
                may_start(class, &spent),
                Start::Blocked(Block::Endpoint),
                "{class:?}"
            );
        }
        for class in [Class::Probe, Class::Response, Class::AckOnly] {
            assert_eq!(may_start(class, &spent), Start::Yes, "{class:?}");
        }
        let full = Gate {
            bytes_in_flight: 12_000,
            ..spent
        };
        assert_eq!(
            may_start(Class::Lost, &full),
            Start::Blocked(Block::Cwnd),
            "a start the window also refuses waits for an ACK, not for the grant"
        );
    }

    #[test]
    fn a_start_refused_by_the_grant_outranks_every_other_limit() {
        let mut blocked = Blocked::default();
        blocked.note(Class::NewStream, Block::Amplification);
        blocked.note(Class::NewStream, Block::Cwnd);
        blocked.note(Class::NewStream, Block::Endpoint);
        assert_eq!(
            blocked.stop(),
            Some(Stop::Endpoint),
            "only Endpoint keeps the slot dirty until the next grant"
        );
    }

    #[test]
    fn the_credit_binds_every_joiner() {
        let short = Gate {
            credit: 600,
            ..open()
        };
        for class in [Class::Piggyback, Class::Probe, Class::AckOnly, Class::Lost] {
            assert!(!may_join(class, &short, true), "{class:?}");
        }
        let fits = Gate {
            datagram_size: 0,
            ..short
        };
        assert!(may_join(Class::AckOnly, &fits, false));
    }

    #[test]
    fn classify_reports_the_highest_binding_limit_and_the_earliest_release() {
        let mut blocked = Blocked::default();
        assert_eq!(blocked.stop(), None);
        let later = test_epoch() + Duration::from_millis(9);
        let sooner = test_epoch() + Duration::from_millis(3);
        blocked.note(Class::NewStream, Block::ConnFlowControl);
        assert_eq!(blocked.stop(), Some(Stop::ConnFlowControl));
        blocked.note(Class::NewStream, Block::Pacing(later));
        blocked.note(Class::NewStream, Block::Pacing(sooner));
        assert_eq!(blocked.stop(), Some(Stop::Pacing(sooner)));
        blocked.note(Class::NewStream, Block::Cwnd);
        assert_eq!(blocked.stop(), Some(Stop::Cwnd));
        blocked.note(Class::NewStream, Block::KeysPending);
        assert_eq!(blocked.stop(), Some(Stop::KeysPending));
        blocked.note(Class::NewStream, Block::Amplification);
        assert_eq!(blocked.stop(), Some(Stop::Amplification));
        assert_eq!(
            blocked.pacing_at(),
            Some(sooner),
            "pacing_at is reported whatever the stop"
        );
    }
}
