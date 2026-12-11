/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Loss detection for a connection: the sent packets of the three spaces, the RTT estimator,
//! the loss detection timer with PTO backoff, probes and per-space discard (RFC 9002).

use std::num::NonZeroU32;
use std::ops::RangeInclusive;
use std::time::Duration;
use std::time::Instant;

use mvfstr_wire::Side;

use super::RttEstimator;
use super::Space;
use super::sent::AckError;
use super::sent::AckSummary;
use super::sent::LossParams;
use super::sent::LossSummary;
use super::sent::LostSample;
use super::sent::PacketEvent;
use super::sent::SendSnapshot;
use super::sent::SentError;
use super::sent::SentFlags;
use super::sent::SentFrame;
use super::sent::SentPacket;
use super::sent::SentPackets;
use crate::config::ConfigError;
use crate::config::LossRecoveryRules;
use crate::transmit::TxSeqRange;

/// Loss detection constants (RFC 9002). The defaults are the RFC's; mvfst's differ where noted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryConfig {
    /// kInitialRtt: the RTT assumed before the first sample (`TransportConfig::initial_rtt`),
    /// nonzero and at most [`RecoveryConfig::MAX_TIMER_SETTING`]. RFC 333 ms; mvfst 50 ms.
    pub initial_rtt: Duration,
    /// kPacketThreshold, at least 3 (RFC 9002): a packet this many numbers below the largest
    /// acknowledged is lost. RFC 3; mvfst's 3, which the distance must exceed there, is 4 here.
    pub packet_threshold: u32,
    /// Whether a packet that proves to be lost spuriously after loss detection declared it lost
    /// by the packet threshold raises the connection's threshold past the distance it was lost
    /// at, as mvfst does by default. Off by default: the RFC has no such rule.
    pub adaptive_packet_threshold: bool,
    /// Which rules apply where mvfst's differ from RFC 9002. Default
    /// [`LossRecoveryRules::Rfc9002`].
    pub rules: LossRecoveryRules,
    /// kTimeThreshold as (numerator, denominator). RFC 9/8; mvfst 5/4.
    pub time_threshold: (u32, u32),
    /// Whether a packet that loss detection declared lost by the time threshold in force, and
    /// that is later acknowledged, raises the connection's time threshold by one step of
    /// ⌊denominator / 8⌋ on the numerator, at least 1 (an eighth of the RTT at 9/8), up to twice
    /// the RTT, as RFC 9002 allows. Off by default: the RFC specifies no algorithm.
    pub adaptive_time_threshold: bool,
    /// kGranularity: the floor of the loss delay, of how long records are kept, under RFC 9002's
    /// rules of the PTO's variation term and, under mvfst's rules, of the PTO before the first RTT
    /// sample; nonzero and at most [`RecoveryConfig::MAX_TIMER_SETTING`]. RFC 1 ms.
    pub granularity: Duration,
    /// kPersistentCongestionThreshold, in PTO periods. RFC 3.
    pub persistent_congestion_threshold: u32,
    /// The probe datagrams due in the space whose PTO expired, 1 or 2 (RFC 9002).
    pub pto_probes: u8,
    /// Whether to keep the per-packet send snapshots and the connection's delivery state that
    /// delivery-rate samples and per-packet losses are built from, for a controller that takes
    /// them ([`crate::cc::takes_rate_samples`]). Off by default.
    pub rate_samples: bool,
}

const _: () = assert!(size_of::<RecoveryConfig>() == 56);

impl RecoveryConfig {
    /// The largest initial RTT and granularity accepted: far above any real path, and small
    /// enough that the timer arithmetic cannot overflow.
    pub const MAX_TIMER_SETTING: Duration = Duration::from_secs(3600);

    /// Refuses settings that loss detection cannot work with. Fails with
    /// [`ConfigError::OutOfRange`], naming the first field out of range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let check = |ok: bool, field| {
            if ok {
                Ok(())
            } else {
                Err(ConfigError::OutOfRange { field })
            }
        };
        let timer = |d: Duration| !d.is_zero() && d <= Self::MAX_TIMER_SETTING;
        check(timer(self.initial_rtt), "initial_rtt")?;
        // A zero RTT sample with a zero granularity would make the PTO period zero, which
        // backoff cannot grow.
        check(timer(self.granularity), "granularity")?;
        check(self.packet_threshold >= 3, "packet_threshold")?;
        check(
            self.time_threshold.0 > 0 && self.time_threshold.1 > 0,
            "time_threshold",
        )?;
        check(
            self.persistent_congestion_threshold >= 1,
            "persistent_congestion_threshold",
        )?;
        check((1..=2).contains(&self.pto_probes), "pto_probes")
    }
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            initial_rtt: Duration::from_millis(333),
            packet_threshold: 3,
            adaptive_packet_threshold: false,
            rules: LossRecoveryRules::Rfc9002,
            time_threshold: (9, 8),
            adaptive_time_threshold: false,
            granularity: Duration::from_millis(1),
            persistent_congestion_threshold: 3,
            pto_probes: 2,
            rate_samples: false,
        }
    }
}

/// The outcome of one ACK frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AckOutcome {
    /// A summary of the packets it newly acknowledged; under mvfst's rules its RTT sample also
    /// needs the frame's largest to be ack-eliciting.
    pub ack: AckSummary,
    /// A summary of the packets loss detection then declared lost in the same space.
    pub loss: LossSummary,
    /// Whether it updated the RTT estimate.
    pub rtt_updated: bool,
    /// When it proved every loss of the current loss episode spurious, the episode's start: the
    /// congestion controller may undo the reduction of the recovery period that began then
    /// ([`crate::cc::Cc::on_spurious_loss`], RFC 9438).
    pub spurious_congestion: Option<Instant>,
    /// The send time of the frame's largest newly acknowledged packet that is in flight and went
    /// on the current path; kept only when [`RecoveryConfig::rate_samples`] is on.
    pub largest_in_flight_sent: Option<Instant>,
    /// The frame's delivery-rate sample, when [`RecoveryConfig::rate_samples`] is on and it newly
    /// acknowledged an in-flight packet sent on the current path.
    pub rate: Option<RateSample>,
}

/// One delivery-rate sample of the BBR draft (draft-ietf-ccwg-bbr-07), built per ACK frame from the
/// newest on-path in-flight packet the frame newly acknowledged, as mvfst's BBR3 builds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateSample {
    /// RS.prior_delivered: C.delivered when the newest packet was sent.
    pub prior_delivered: u64,
    /// RS.delivered: the bytes delivered since then, the frame's included.
    pub delivered: u64,
    /// RS.interval: the larger of the send and ACK elapsed times, in whole microseconds.
    pub interval: Duration,
    /// RS.delivery_rate in bytes per second; 0 when the interval is.
    pub delivery_rate: u64,
    /// RS.is_app_limited: whether the sample is application-limited.
    pub is_app_limited: bool,
    /// RS.tx_in_flight: the bytes in flight, the newest packet included, right after it was
    /// sent.
    pub tx_in_flight: u64,
    /// RS.lost: the bytes declared lost since the newest packet was sent, this frame's losses
    /// included.
    pub lost: u64,
    /// The bytes sent on the connection through the newest packet.
    pub total_sent: u64,
}

/// The newest (latest send, then largest number) and the largest-numbered of the on-path packets
/// with send snapshots that an ACK frame newly acknowledges, as send times and packet numbers; the
/// newest packet's snapshot is read from the ring once the walk ends. Send times are offsets from
/// the epoch of the space's ring; [`AckedSnapshots::send_times`] converts them once per frame.
#[derive(Default)]
struct AckedSnapshots {
    newest: Option<(u64, u64)>,
    largest: Option<(u64, u64)>,
}

impl AckedSnapshots {
    /// Takes in a newly acknowledged packet `p` that has a send snapshot. Kept out of line so the
    /// per-packet event path stays small enough to inline for connections without snapshots.
    #[inline(never)]
    fn note(&mut self, p: &SentPacket<'_>) {
        let sent = p.sent_offset();
        if self.newest.is_none_or(|newest| (sent, p.pn) > newest) {
            self.newest = Some((sent, p.pn));
        }
        if self.largest.is_none_or(|(pn, _)| p.pn > pn) {
            self.largest = Some((p.pn, sent));
        }
    }

    /// Returns the newest packet's send time, as an `Instant` of `ring`, with its packet number,
    /// and the largest packet's send time as an offset and an `Instant`. `summary` is the frame's
    /// [`AckSummary::largest_newly_acked`], whose send time is taken when it names the largest
    /// packet, and a send time the two packets share is converted once.
    fn send_times(
        self,
        ring: &SentPackets,
        summary: Option<(u64, Instant)>,
    ) -> (Option<(Instant, u64)>, Option<(u64, Instant)>) {
        let largest = self.largest.map(|(pn, sent)| match summary {
            Some((largest, at)) if largest == pn => (sent, at),
            _ => (sent, ring.instant(sent)),
        });
        let newest = self.newest.map(|(sent, pn)| match largest {
            Some((offset, at)) if offset == sent => (at, pn),
            _ => (ring.instant(sent), pn),
        });
        (newest, largest)
    }
}

/// The event the loss detection timer is set for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LossTimer {
    /// An outstanding packet in the space passes the time threshold.
    LossTime(Space),
    /// The probe timeout of the space expires.
    Pto(Space),
}

/// The outcome of [`LossRecovery::on_timeout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutOutcome {
    /// The timer had not expired.
    None,
    /// Time threshold loss detection ran in the space.
    Lost(Space, LossSummary),
    /// The PTO of the space expired: probes are due (see [`LossRecovery::probes_due`]).
    Probe(Space),
}

/// A decoded ACK Delay longer than this counts as 0, as mvfst decodes it.
const LONGEST_ACK_DELAY: Duration = Duration::from_secs(1000);

/// Returns an ACK frame's adjusted ACK time for rate samples: its receive time `now` less its
/// decoded ACK Delay, in every space and without clamping to max_ack_delay. As in mvfst, a delay
/// above 1,000 s counts as 0. mvfst rejects a field whose scaled value overflows with
/// FRAME_ENCODING_ERROR, where mvfstr's ACK decoding gives `u64::MAX` µs, so such a delay counts
/// as 0 too, as does one that would reach back before the clock's origin.
fn adjusted_ack_time(now: Instant, ack_delay: Duration) -> Instant {
    if ack_delay > LONGEST_ACK_DELAY {
        return now;
    }
    now.checked_sub(ack_delay).unwrap_or(now)
}

/// Returns a decoded ACK Delay in whole microseconds, or 0 when it is longer than
/// [`LONGEST_ACK_DELAY`].
fn plausible_ack_delay_us(ack_delay: Duration) -> u32 {
    if ack_delay > LONGEST_ACK_DELAY {
        return 0;
    }
    // At most 10^9, which fits.
    ack_delay.as_micros() as u32
}

/// Loss detection state for one connection and its current path (RFC 9002).
#[derive(Clone, Debug)]
pub struct LossRecovery {
    config: RecoveryConfig,
    side: Side,
    rtt: RttEstimator,
    spaces: [SentPackets; 3],
    handshake_confirmed: bool,
    /// Whether a client has received an acknowledgment of a Handshake packet.
    handshake_acked: bool,
    handshake_keys: bool,
    peer_max_ack_delay: Duration,
    /// The largest ACK Delay, in whole microseconds, of an ACK frame that gave an RTT sample, in
    /// any space and on any path, with a delay longer than [`LONGEST_ACK_DELAY`] counting as 0.
    largest_ack_delay_us: u32,
    pto_count: u32,
    probes_due: [u8; 3],
    /// The last event that restarts the PTO timer; a client's anti-deadlock PTO runs from it.
    timer_base: Instant,
    /// When the current loss episode began: the `now` of the detection that declared its first
    /// loss, which is when the controller starts the recovery period for it.
    episode_start: Option<Instant>,
    /// Whether a packet declared lost since the current episode began was forgotten unacknowledged,
    /// when old or with its space; if so, the episode's losses cannot all prove spurious.
    loss_confirmed: bool,
    /// The delivery state rate samples are built from, kept while
    /// [`RecoveryConfig::rate_samples`] is on.
    delivery: Delivery,
    /// The per-packet losses of the last ACK frame or loss timeout, reused.
    lost_samples: Vec<LostSample>,
    /// Under mvfst's rules, the send time intervals of the packets the last Application Data ACK
    /// frame newly acknowledged ([`SentPackets::on_ack`]), reused; reserved only under those rules.
    acked_intervals: Vec<(u64, u64)>,
    /// The low 32 bits of the Data space's next packet number at the last grown drain
    /// ([`LossRecovery::give_back`]), or at its start before one.
    drain_pn: u32,
    /// When the last busy drain ([`LossRecovery::give_back_after_drain`]) happened, in
    /// milliseconds since the epoch, truncated to 32 bits, with 1 in place of 0.
    busy_drain_ms: Option<NonZeroU32>,
    /// How many times [`LossRecovery::prune`] computed how long records are kept, for tests of
    /// its cost.
    #[cfg(test)]
    keep_computed: u64,
    /// Send snapshots that ACK processing read for rate samples, for tests of its cost.
    #[cfg(test)]
    snapshot_copies: u64,
    /// The PTO expirations over the connection's life.
    total_ptos: u64,
    /// The ack-eliciting packets sealed while their space had probes due, over the connection's
    /// life.
    pto_probe_packets: u64,
    /// Calls of [`LossRecovery::give_back`], for tests of where it runs.
    #[cfg(test)]
    give_back_checks: u64,
}

/// The connection's delivery state across the spaces, as the BBR draft defines it, with the
/// app-limited state of [`LossRecovery::mark_app_limited`] in place of C.app_limited.
#[derive(Clone, Debug)]
struct Delivery {
    /// C.delivered: bytes of on-path in-flight packets acknowledged before being declared lost.
    delivered: u64,
    /// C.total_sent: bytes of every packet sent on the current path or an earlier one, in flight
    /// or not.
    total_sent: u64,
    /// C.lost: bytes of on-path in-flight packets declared lost by loss detection since the
    /// current path began.
    lost: u64,
    /// The last frame's largest acknowledged packet: its send time (C.first_send_time) and the
    /// frame's adjusted ACK time (C.delivered_time), as offsets from the epoch.
    last_ack: Option<(i64, i64)>,
    /// The send time of the last packet sent into an empty pipe, which restarts the interval, as
    /// an offset from the epoch.
    restart: Option<i64>,
    /// Whether packets sent now are stamped application-limited.
    app_limited: bool,
    /// The mark that [`LossRecovery::mark_app_limited`] sets, kept after the flag clears.
    app_limited_mark: Option<Instant>,
    /// The send time of the latest on-path in-flight packet, kept across a path change.
    last_send: Option<Instant>,
    /// The connection's start, where an interval starts when it does not follow an ACK or restart.
    /// It is also the epoch of the rings, from which send snapshots count their times.
    epoch: Instant,
}

impl Delivery {
    fn new(epoch: Instant) -> Self {
        Self {
            delivered: 0,
            total_sent: 0,
            lost: 0,
            last_ack: None,
            restart: None,
            app_limited: false,
            app_limited_mark: None,
            last_send: None,
            epoch,
        }
    }

    /// Returns the send time, ACK time and kind of the start of the delivery interval of a
    /// packet sent now, as offsets from the epoch: the last restart if it came after the last ACK,
    /// else the last ACK, else the connection's start.
    fn interval_start(&self) -> (i64, i64, bool) {
        match (self.restart, self.last_ack) {
            (Some(restart), Some((_, acked))) if restart > acked => (restart, restart, true),
            (_, Some((sent, acked))) => (sent, acked, false),
            (Some(restart), None) => (restart, restart, true),
            (None, None) => (0, 0, true),
        }
    }

    /// Returns `t` as nanoseconds from the epoch, negative before it: the form of a send
    /// snapshot's times. Saturates about 292 years either side.
    fn offset(&self, t: Instant) -> i64 {
        match t.checked_duration_since(self.epoch) {
            Some(after) => i64::try_from(after.as_nanos()).unwrap_or(i64::MAX),
            None => i64::try_from(self.epoch.duration_since(t).as_nanos())
                .map_or(i64::MIN, |before| -before),
        }
    }

    /// Returns the `Instant` `offset` nanoseconds from the epoch.
    fn instant(&self, offset: i64) -> Instant {
        let distance = Duration::from_nanos(offset.unsigned_abs());
        if offset < 0 {
            self.epoch - distance
        } else {
            self.epoch + distance
        }
    }

    /// Builds the rate sample of an ACK frame received at `now` whose newest packet was sent at
    /// `sent` with `snapshot`; `adjusted` is the frame's receive time less its ACK Delay.
    fn sample(
        &self,
        sent: Instant,
        snapshot: &SendSnapshot,
        now: Instant,
        adjusted: Instant,
    ) -> RateSample {
        let delivered = self.delivered.saturating_sub(snapshot.delivered);
        let first_send_time = self.instant(snapshot.first_send_time);
        let send_elapsed = sent.saturating_duration_since(first_send_time);
        let ack_time = if snapshot.from_send { now } else { adjusted };
        let ack_elapsed = ack_time.saturating_duration_since(self.instant(snapshot.delivered_time));
        let interval = send_elapsed.max(ack_elapsed);
        let micros = u64::try_from(interval.as_micros()).unwrap_or(u64::MAX);
        // Samples shorter than min_rtt are kept, and a zero interval has a rate of 0.
        let delivery_rate = match delivered.checked_mul(1_000_000) {
            Some(scaled) => scaled.checked_div(micros).unwrap_or(0),
            None => delivery_rate_wide(delivered, micros),
        };
        RateSample {
            prior_delivered: snapshot.delivered,
            delivered,
            interval: Duration::from_micros(micros),
            delivery_rate,
            is_app_limited: snapshot.app_limited
                || self
                    .app_limited_mark
                    .is_some_and(|mark| first_send_time < mark),
            tx_in_flight: snapshot.tx_in_flight,
            lost: self.lost.saturating_sub(snapshot.lost),
            total_sent: snapshot.total_sent,
        }
    }
}

/// [`Delivery::sample`]'s delivery rate in u128, for byte counts whose product with 10^6 is past
/// 64 bits.
#[cold]
#[inline(never)]
fn delivery_rate_wide(delivered: u64, micros: u64) -> u64 {
    let rate = (u128::from(delivered) * 1_000_000)
        .checked_div(u128::from(micros))
        .unwrap_or(0);
    u64::try_from(rate).unwrap_or(u64::MAX)
}

impl LossRecovery {
    /// The PTO backoff stops doubling here; the idle timeout ends the connection long before.
    const MAX_BACKOFF_SHIFT: u32 = 30;

    /// Creates the state for a new connection on `side`. Packet numbers in each space start at
    /// `first_pn[space]`; times are kept relative to `epoch`, the connection's creation. Fails
    /// with [`ConfigError::OutOfRange`] when [`RecoveryConfig::validate`] refuses `config`.
    pub fn new(
        config: RecoveryConfig,
        side: Side,
        epoch: Instant,
        first_pn: [u64; 3],
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            side,
            rtt: RttEstimator::new(config.initial_rtt),
            spaces: first_pn.map(|pn| SentPackets::new(epoch, pn)),
            handshake_confirmed: false,
            handshake_acked: false,
            handshake_keys: false,
            // RFC 9000's default when the transport parameter is absent.
            peer_max_ack_delay: Duration::from_millis(25),
            largest_ack_delay_us: 0,
            pto_count: 0,
            probes_due: [0; 3],
            timer_base: epoch,
            episode_start: None,
            loss_confirmed: false,
            delivery: Delivery::new(epoch),
            lost_samples: Vec::new(),
            acked_intervals: match config.rules {
                LossRecoveryRules::Rfc9002 => Vec::new(),
                LossRecoveryRules::Mvfst => Vec::with_capacity(SentPackets::ACKED_SPANS),
            },
            drain_pn: first_pn[Space::Data.index()] as u32,
            busy_drain_ms: None,
            #[cfg(test)]
            keep_computed: 0,
            #[cfg(test)]
            snapshot_copies: 0,
            total_ptos: 0,
            pto_probe_packets: 0,
            #[cfg(test)]
            give_back_checks: 0,
        })
    }

    /// Returns whether the delivery state and send snapshots are kept
    /// ([`RecoveryConfig::rate_samples`]).
    pub fn takes_rate_samples(&self) -> bool {
        self.config.rate_samples
    }

    /// Turns rate sampling on for a connection whose controller a test replaced with one that
    /// takes samples; packets already sent do not have a snapshot.
    #[cfg(test)]
    pub(crate) fn enable_rate_samples(&mut self) {
        self.config.rate_samples = true;
    }

    /// Returns the capacity of the buffer that records what an ACK frame newly acknowledges, for
    /// tests of when it is reserved.
    #[cfg(test)]
    pub(crate) fn acked_intervals_capacity(&self) -> usize {
        self.acked_intervals.capacity()
    }

    /// Makes `probes` probe datagrams due in `space` at once, as the space's PTO would with
    /// [`RecoveryConfig::pto_probes`] at `probes`, for a test that needs a probe sooner after a
    /// send than a PTO period allows.
    #[cfg(test)]
    pub(crate) fn make_probes_due(&mut self, space: Space, probes: u8) {
        self.probes_due[space.index()] = probes;
    }

    /// Returns C.delivered: bytes of on-path in-flight packets acknowledged before being declared
    /// lost, over the connection's life; 0 while [`RecoveryConfig::rate_samples`] is off.
    pub fn delivered(&self) -> u64 {
        self.delivery.delivered
    }

    /// Returns C.total_sent: bytes of every packet sent over the connection's life, off-path
    /// packets excepted; 0 while [`RecoveryConfig::rate_samples`] is off.
    pub fn total_sent(&self) -> u64 {
        self.delivery.total_sent
    }

    /// Returns C.lost: bytes of on-path in-flight packets declared lost by loss detection since
    /// the current path began; 0 while [`RecoveryConfig::rate_samples`] is off.
    pub fn lost(&self) -> u64 {
        self.delivery.lost
    }

    /// Returns whether packets sent now are stamped application-limited.
    pub fn is_app_limited(&self) -> bool {
        self.delivery.app_limited
    }

    /// Marks the connection application-limited, as mvfst's BBR3 does: packets sent from now on are
    /// stamped so. The mark is one microsecond after the latest on-path in-flight send, if any, and
    /// a sample whose interval starts before it, at that send included, is application-limited. The
    /// flag clears once the largest in-flight packet that an ACK frame newly acknowledges on the
    /// current path was sent at or after the mark.
    pub fn mark_app_limited(&mut self) {
        let d = &mut self.delivery;
        d.app_limited = true;
        d.app_limited_mark = d.last_send.map(|sent| sent + Duration::from_micros(1));
    }

    /// Returns the per-packet losses of the last ACK frame or loss timeout, in send order: the
    /// on-path in-flight packets loss detection declared lost, not those in dropped datagrams.
    pub fn lost_samples(&self) -> &[LostSample] {
        &self.lost_samples
    }

    /// Returns the RTT estimator.
    pub fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }

    /// Returns the settings loss recovery runs with.
    #[cfg(test)]
    pub(crate) fn config(&self) -> &RecoveryConfig {
        &self.config
    }

    /// Returns the packet threshold loss detection uses now: the configured one, raised by
    /// spurious reordering losses while [`RecoveryConfig::adaptive_packet_threshold`] is on.
    pub fn packet_threshold(&self) -> u32 {
        self.config.packet_threshold
    }

    /// Returns the time threshold loss detection uses now, as (numerator, denominator): the
    /// configured one, raised by spurious losses while [`RecoveryConfig::adaptive_time_threshold`]
    /// is on.
    pub fn time_threshold(&self) -> (u32, u32) {
        self.config.time_threshold
    }

    /// Starts over for a new current path (RFC 9000): the RTT estimator restarts from the initial
    /// RTT, and Application Data packets sent before no longer give samples, leave
    /// [`LossRecovery::bytes_in_flight`] and do not feed the congestion controller acknowledged
    /// bytes, congestion events or persistent congestion, though loss detection still tracks them.
    /// Packets sent later to the alternate path's address carry [`SentFlags::OFF_PATH`], which
    /// keeps them out the same way.
    pub fn reset_for_new_path(&mut self) {
        self.rtt = RttEstimator::new(self.config.initial_rtt);
        self.spaces[Space::Data.index()].start_path();
        // C.delivered and C.total_sent count over the connection's life, as mvfst's
        // totalBytesAcked and totalBytesSent do; the newest send time is the connection's too.
        let d = &self.delivery;
        self.delivery = Delivery {
            delivered: d.delivered,
            total_sent: d.total_sent,
            last_send: d.last_send,
            ..Delivery::new(d.epoch)
        };
    }

    /// Returns the sent packets of `space`.
    pub fn space(&self, space: Space) -> &SentPackets {
        &self.spaces[space.index()]
    }

    /// Notes that the handshake is confirmed (RFC 9001): under RFC 9002's rules, ACK delays are
    /// clamped to the peer's max_ack_delay from now on, and the Application Data PTO may be armed.
    pub fn set_handshake_confirmed(&mut self) {
        self.handshake_confirmed = true;
    }

    /// Notes that Handshake keys are available: a client's anti-deadlock probe is then a
    /// Handshake packet rather than an Initial one (RFC 9002).
    pub fn set_handshake_keys(&mut self) {
        self.handshake_keys = true;
    }

    /// Sets the peer's max_ack_delay transport parameter.
    pub fn set_peer_max_ack_delay(&mut self, max_ack_delay: Duration) {
        self.peer_max_ack_delay = max_ack_delay;
    }

    /// Drops `space` when its keys are discarded (RFC 9002) and returns the bytes that leave
    /// flight, which are not a congestion signal. The PTO backoff resets.
    pub fn discard_space(&mut self, space: Space, now: Instant) -> u64 {
        self.loss_confirmed |= self.spaces[space.index()].declared_lost() > 0;
        self.probes_due[space.index()] = 0;
        self.pto_count = 0;
        self.timer_base = now;
        self.spaces[space.index()].discard()
    }

    /// Forgets the packets of `space` without declaring them lost or signalling congestion, and
    /// returns the bytes that leave flight: a client's 0-RTT packets that the server rejected
    /// (RFC 9001). Packet numbers go on.
    pub fn forget_space(&mut self, space: Space) -> u64 {
        self.probes_due[space.index()] = 0;
        self.spaces[space.index()].discard()
    }

    /// Declares lost, in every space, the outstanding packets carried by datagrams `tx`, which
    /// the backend reports did not leave. Not a congestion signal.
    pub fn on_tx_dropped(
        &mut self,
        tx: TxSeqRange,
        mut on_event: impl FnMut(PacketEvent<'_>),
    ) -> LossSummary {
        let mut summary = LossSummary::default();
        for sent in &mut self.spaces {
            summary.merge(sent.on_tx_dropped(tx, &mut on_event));
        }
        summary
    }

    /// Declares lost the outstanding packets of `space` carried by datagrams `tx`, as
    /// [`on_tx_dropped`](Self::on_tx_dropped) does in every space.
    pub fn on_tx_dropped_in(
        &mut self,
        space: Space,
        tx: TxSeqRange,
        on_event: impl FnMut(PacketEvent<'_>),
    ) -> LossSummary {
        self.spaces[space.index()].on_tx_dropped(tx, on_event)
    }

    /// Returns the bytes in flight across the spaces, as the current path's congestion controller
    /// counts them: without the Data packets sent before the last new path or to the alternate
    /// path's address.
    pub fn bytes_in_flight(&self) -> u64 {
        self.spaces
            .iter()
            .map(SentPackets::path_bytes_in_flight)
            .sum()
    }

    /// Records a frame written into the packet being built in `space`.
    pub fn push_frame(&mut self, space: Space, frame: SentFrame) {
        self.spaces[space.index()].push_frame(frame);
    }

    /// Forgets the frames of a packet in `space` that was not sealed.
    pub fn abandon_frames(&mut self, space: Space) {
        self.spaces[space.index()].abandon_frames();
    }

    /// Records a sealed packet in `space`; an ack-eliciting one counts as one of the space's due
    /// probes. Fails with [`SentError`] as [`SentPackets::on_sent`] does, leaving the state
    /// unchanged.
    pub fn on_packet_sent(
        &mut self,
        space: Space,
        pn: u64,
        now: Instant,
        size: u16,
        flags: SentFlags,
        tx_seq: u64,
    ) -> Result<(), SentError> {
        self.spaces[space.index()].on_sent(pn, now, size, flags, tx_seq)?;
        if self.config.rate_samples {
            self.snapshot_send(space, now, size, flags);
        }
        if flags.contains(SentFlags::ACK_ELICITING) {
            let due = &mut self.probes_due[space.index()];
            self.pto_probe_packets += u64::from(*due != 0);
            *due = due.saturating_sub(1);
        }
        if flags.contains(SentFlags::IN_FLIGHT) {
            self.timer_base = now;
        }
        self.prune(space, now);
        Ok(())
    }

    /// Updates the delivery state for a packet of `size` bytes with `flags` just recorded in
    /// `space` at `now`, and records the send snapshot of an on-path in-flight one. Off-path
    /// packets do not feed any of it, since RFC 9000 keeps one path's packets out of another's
    /// congestion control. Every on-path packet counts toward C.total_sent, as toward mvfst's
    /// totalBytesSent; only in-flight ones take part in the samples, as only they are in mvfst's
    /// outstanding packets. Out of line, off the send path of connections without rate samples.
    #[inline(never)]
    fn snapshot_send(&mut self, space: Space, now: Instant, size: u16, flags: SentFlags) {
        if flags.contains(SentFlags::OFF_PATH) {
            return;
        }
        self.delivery.total_sent += u64::from(size);
        if !flags.contains(SentFlags::IN_FLIGHT) {
            return;
        }
        let tx_in_flight = self.bytes_in_flight();
        let d = &mut self.delivery;
        // A packet sent into an empty pipe restarts the interval, as in the BBR draft.
        if tx_in_flight == u64::from(size) {
            d.restart = Some(d.offset(now));
        }
        d.last_send = Some(now);
        let (first_send_time, delivered_time, from_send) = d.interval_start();
        let snapshot = SendSnapshot {
            delivered: d.delivered,
            first_send_time,
            delivered_time,
            from_send,
            app_limited: d.app_limited,
            tx_in_flight,
            lost: d.lost,
            total_sent: d.total_sent,
        };
        let sent = &mut self.spaces[space.index()];
        sent.set_last_snapshot(snapshot);
        // One ACK frame or loss timeout may declare every packet of the space lost; growing the
        // buffer here keeps the ACK pass from growing it.
        let records = sent.tracked();
        self.lost_samples
            .reserve(records.saturating_sub(self.lost_samples.len()));
    }

    /// Processes one ACK frame received in `space` (RFC 9002): newly acknowledged packets, the
    /// RTT sample, then loss detection in that space if the frame newly acknowledged a packet or
    /// raised the largest acknowledged. `ack_delay` is the decoded ACK Delay field. Every packet
    /// event goes to `on_event`. Fails with [`AckError`] when the frame acknowledges a packet
    /// number that was not sent or was skipped on purpose.
    pub fn on_ack_received<I>(
        &mut self,
        space: Space,
        ranges: I,
        ack_delay: Duration,
        now: Instant,
        mut on_event: impl FnMut(PacketEvent<'_>),
    ) -> Result<AckOutcome, AckError>
    where
        I: IntoIterator<Item = RangeInclusive<u64>>,
    {
        self.lost_samples.clear();
        self.acked_intervals.clear();
        let largest_before = self.spaces[space.index()].largest_acked();
        let mut acked = AckedSnapshots::default();
        let reorder_sent_from = self.reorder_cutoff(space, now);
        // Only mvfst's rules judge persistent congestion by what the frame newly acknowledged, and
        // only on an Application Data acknowledgment.
        let spans = (self.config.rules == LossRecoveryRules::Mvfst && space == Space::Data)
            .then_some(&mut self.acked_intervals);
        let mut ack =
            self.spaces[space.index()].on_ack(ranges, now, reorder_sent_from, spans, |event| {
                if let PacketEvent::Acked(p) = &event
                    && p.snapshot.is_some()
                    && p.on_path
                {
                    acked.note(p);
                }
                on_event(event);
            })?;
        // Under mvfst's rules a sample needs the frame's largest to be ack-eliciting, as mvfst
        // does.
        if self.config.rules == LossRecoveryRules::Mvfst
            && ack.largest_newly_acked_eliciting != ack.largest_newly_acked.map(|(pn, _)| pn)
        {
            ack.rtt_sample = None;
        }
        // As in mvfst, the raises apply to this frame's loss detection.
        if ack.spurious > 0 && self.config.adaptive_packet_threshold {
            self.raise_packet_threshold(ack.spurious_reorder);
        }
        if ack.spurious > 0 && self.config.adaptive_time_threshold {
            self.raise_time_threshold(ack.spurious_timeout);
        }
        let mut outcome = AckOutcome {
            ack,
            ..AckOutcome::default()
        };
        if self.config.rate_samples {
            self.delivery.delivered += ack.acked_bytes;
        }
        if let Some(latest) = ack.rtt_sample {
            // RFC 9002's rules ignore the delay of Initial acknowledgments, as the RFC allows,
            // and clamp it to the peer's max_ack_delay once the handshake is confirmed; mvfst's
            // rules use it in every space, unclamped.
            let rfc = self.config.rules == LossRecoveryRules::Rfc9002;
            let delay = if rfc && space == Space::Initial {
                Duration::ZERO
            } else {
                ack_delay
            };
            let max_ack_delay =
                (rfc && self.handshake_confirmed).then_some(self.peer_max_ack_delay);
            self.rtt
                .update_with_rules(now, latest, delay, max_ack_delay, self.config.rules);
            self.largest_ack_delay_us = self
                .largest_ack_delay_us
                .max(plausible_ack_delay_us(ack_delay));
            outcome.rtt_updated = true;
        }
        // Without a new acknowledgment the RTT and the outstanding packets did not change, so the
        // loss time still holds, unless an acknowledgment of a dropped packet raised the largest
        // acknowledged.
        if ack.newly_acked > 0 || self.spaces[space.index()].largest_acked() != largest_before {
            outcome.loss = self.detect_lost(space, now, true, on_event);
        }
        if self.config.rate_samples {
            let adjusted = adjusted_ack_time(now, ack_delay);
            let ring = &self.spaces[space.index()];
            let (newest, largest) = acked.send_times(ring, ack.largest_newly_acked);
            outcome.largest_in_flight_sent = largest.map(|(_, at)| at);
            let d = &mut self.delivery;
            if let Some(sent) = outcome.largest_in_flight_sent
                && d.app_limited_mark.is_none_or(|mark| mark <= sent)
            {
                d.app_limited = false;
            }
            // Pruning runs after the sample, so the ring still holds the newest packet's snapshot.
            if let Some((sent, pn)) = newest
                && let Some(snapshot) = ring.snapshot(pn)
            {
                #[cfg(test)]
                {
                    self.snapshot_copies += 1;
                }
                outcome.rate = Some(self.delivery.sample(sent, snapshot, now, adjusted));
            }
            if let Some((sent, _)) = largest {
                debug_assert_eq!(
                    ring.offset_of(self.delivery.epoch),
                    Some(0),
                    "the rings count send times from the delivery state's epoch"
                );
                let sent = i64::try_from(sent).unwrap_or(i64::MAX);
                self.delivery.last_ack = Some((sent, self.delivery.offset(adjusted)));
            }
        }
        if space == Space::Handshake {
            self.handshake_acked = true;
        }
        // RFC 9002 resets the backoff on any newly acknowledged packet, and mvfst only on an
        // ack-eliciting one. As RFC 9002 requires, a client keeps the backoff until an
        // acknowledgment of a Handshake packet or handshake confirmation shows that the server
        // validated its address.
        let reset = match self.config.rules {
            LossRecoveryRules::Rfc9002 => ack.newly_acked > 0,
            LossRecoveryRules::Mvfst => ack.largest_newly_acked_eliciting.is_some(),
        };
        if reset && self.peer_completed_address_validation() {
            self.pto_count = 0;
        }
        if ack.newly_acked > 0 {
            self.timer_base = now;
        }
        self.prune(space, now);
        self.give_back(space, now);
        // RFC 9438 allows the undo only once the losses are known to be spurious: every packet
        // declared lost has been acknowledged, not merely one of them.
        if ack.spurious > 0 && self.declared_lost() == 0 && !self.loss_confirmed {
            outcome.spurious_congestion = self.episode_start;
        }
        Ok(outcome)
    }

    /// Returns the earliest send time of a packet whose late acknowledgment in `space` at `now` may
    /// raise the packet threshold, or `None` for no bound. Under RFC 9002's rules the bound is
    /// smoothed_rtt + 4 * rttvar + the peer's max_ack_delay. Under mvfst's rules it is mvfst's
    /// PTO, with the RTT and the largest ACK Delay seen before this frame's sample, since mvfst
    /// forgets a packet declared lost once an ACK finds it older than that. Lost records live
    /// longer here under both rules. There is no bound without adaptation, or with no packet
    /// declared lost in the space, since then nothing can raise the threshold.
    #[inline]
    fn reorder_cutoff(&self, space: Space, now: Instant) -> Option<Instant> {
        let lost = self.spaces[space.index()].declared_lost();
        if !self.config.adaptive_packet_threshold || lost == 0 {
            return None;
        }
        let bound = match self.config.rules {
            LossRecoveryRules::Rfc9002 => {
                self.rtt.smoothed() + 4 * self.rtt.var() + self.peer_max_ack_delay
            }
            LossRecoveryRules::Mvfst => self.mvfst_pto(),
        };
        now.checked_sub(bound)
    }

    /// Raises the packet threshold past `distance`, the largest distance at which a packet that
    /// proved to be lost spuriously was declared lost by it, as mvfst does: the threshold never
    /// falls and has no cap, and a distance of 0, for losses by time alone, never raises it.
    #[cold]
    fn raise_packet_threshold(&mut self, distance: u16) {
        let threshold = &mut self.config.packet_threshold;
        *threshold = (*threshold).max(u32::from(distance) + 1);
    }

    /// Raises the time threshold by one step of ⌊denominator / 8⌋ on the numerator, at least 1, so
    /// by an eighth of the RTT at 9/8 whatever the terms' scale, when `dividend`, the largest
    /// dividend under which a packet that proved to be lost spuriously was declared lost by the
    /// time threshold, is the one in force, up to twice the RTT. A loss declared under a threshold
    /// since raised does not raise it again, and 0, for losses by the packet threshold alone,
    /// never does. The threshold never falls.
    #[cold]
    fn raise_time_threshold(&mut self, dividend: u32) {
        let (num, den) = &mut self.config.time_threshold;
        let cap = den.saturating_mul(2);
        if dividend >= *num && *num < cap {
            *num = num.saturating_add((*den / 8).max(1)).min(cap);
        }
    }

    /// Counts the in-flight packets declared lost, in every space, that may still be acknowledged
    /// late.
    pub fn declared_lost(&self) -> u32 {
        self.spaces.iter().map(SentPackets::declared_lost).sum()
    }

    /// Returns when the loss detection timer fires and why (RFC 9002), or `None` when it is not
    /// armed. `amplification_blocked` is whether a server is at its anti-amplification limit.
    pub fn loss_detection_timer(
        &self,
        amplification_blocked: bool,
    ) -> Option<(Instant, LossTimer)> {
        let mut earliest: Option<(Instant, LossTimer)> = None;
        for space in Space::ALL {
            if let Some(at) = self.spaces[space.index()].loss_time()
                && earliest.is_none_or(|(t, _)| at < t)
            {
                earliest = Some((at, LossTimer::LossTime(space)));
            }
        }
        if earliest.is_some() || amplification_blocked {
            return earliest;
        }
        let in_flight = |space: Space| self.spaces[space.index()].ack_eliciting_in_flight() > 0;
        for space in Space::ALL {
            let Some(last) = self.spaces[space.index()].last_ack_eliciting_time() else {
                continue;
            };
            if !in_flight(space) {
                continue;
            }
            if space == Space::Data && !self.handshake_confirmed {
                break;
            }
            let at = last + self.pto_period(space);
            if earliest.is_none_or(|(t, _)| at < t) {
                earliest = Some((at, LossTimer::Pto(space)));
            }
        }
        if earliest.is_some() || self.side == Side::Server || self.handshake_confirmed {
            return earliest;
        }
        if self.handshake_acked && !in_flight(Space::Data) {
            return None;
        }
        // As RFC 9002 requires, a client that the server has not validated keeps a probe armed.
        // The probe unblocks a server at its anti-amplification limit and sends a Handshake flight
        // that the congestion window holds behind 0-RTT data, even after a Handshake ACK.
        let space = if self.handshake_keys {
            Space::Handshake
        } else {
            Space::Initial
        };
        Some((
            self.timer_base + self.pto_period(space),
            LossTimer::Pto(space),
        ))
    }

    /// Returns the probe timeout period of `space` with the backoff (RFC 9002): the period without
    /// it, doubled for each PTO expiration since the last reset.
    pub fn pto_period(&self, space: Space) -> Duration {
        self.unbacked_pto_period(space)
            .saturating_mul(1 << self.pto_count.min(Self::MAX_BACKOFF_SHIFT))
    }

    /// Returns the PTO without backoff: RFC 9002's for `space`, or under mvfst's rules the value
    /// mvfst computes, the same in every space.
    pub fn unbacked_pto_period(&self, space: Space) -> Duration {
        if self.config.rules == LossRecoveryRules::Mvfst {
            return self.mvfst_pto();
        }
        let mut period = self.rtt.pto_base(self.config.granularity);
        if space == Space::Data {
            period += self.peer_max_ack_delay;
        }
        period
    }

    /// Returns the PTO without backoff as mvfst computes it, the same in every space: two initial
    /// RTTs, at least the granularity, before the first RTT sample or while the smoothed RTT is
    /// zero, then smoothed_rtt + 4 * rttvar + the largest ACK Delay seen, up to the peer's
    /// max_ack_delay, without a granularity floor. The period is never zero, so backoff can grow
    /// it.
    fn mvfst_pto(&self) -> Duration {
        if self.rtt.first_sample_time().is_none() || self.rtt.smoothed().is_zero() {
            return (2 * self.config.initial_rtt).max(self.config.granularity);
        }
        let seen = Duration::from_micros(u64::from(self.largest_ack_delay_us));
        self.rtt.smoothed() + 4 * self.rtt.var() + seen.min(self.peer_max_ack_delay)
    }

    /// Handles the loss detection timer at `now` (RFC 9002); a call before the timer expires
    /// leaves the state unchanged. Packets declared lost go to `on_event`.
    pub fn on_timeout(
        &mut self,
        now: Instant,
        amplification_blocked: bool,
        on_event: impl FnMut(PacketEvent<'_>),
    ) -> TimeoutOutcome {
        let Some((at, timer)) = self.loss_detection_timer(amplification_blocked) else {
            return TimeoutOutcome::None;
        };
        if at > now {
            return TimeoutOutcome::None;
        }
        self.lost_samples.clear();
        // RFC 9002's pseudocode rearms the timer either way, which restarts the anti-deadlock PTO.
        self.timer_base = now;
        match timer {
            LossTimer::LossTime(space) => {
                TimeoutOutcome::Lost(space, self.detect_lost(space, now, false, on_event))
            }
            LossTimer::Pto(space) => {
                // Probe the expired space and, as RFC 9002 recommends, the other spaces with data
                // in flight too, since the peer may hold keys for only one of them.
                for other in Space::ALL {
                    if self.spaces[other.index()].ack_eliciting_in_flight() > 0 {
                        let due = &mut self.probes_due[other.index()];
                        *due = (*due).max(1);
                    }
                }
                self.probes_due[space.index()] = self.config.pto_probes;
                self.pto_count += 1;
                self.total_ptos += 1;
                TimeoutOutcome::Probe(space)
            }
        }
    }

    /// Returns the number of PTO expirations since an acknowledgment or a discarded space last
    /// reset the backoff.
    pub fn pto_count(&self) -> u32 {
        self.pto_count
    }

    /// Returns the number of ack-eliciting probe packets due in `space`; each ack-eliciting packet
    /// sealed in the space counts as one.
    pub fn probes_due(&self, space: Space) -> u8 {
        self.probes_due[space.index()]
    }

    /// Returns the number of PTO expirations over the connection's life.
    pub fn total_ptos(&self) -> u64 {
        self.total_ptos
    }

    /// Returns the number of ack-eliciting packets sealed while their space had probes due, over
    /// the connection's life: the probe packets, as mvfst counts each one it writes.
    pub fn pto_probe_packets(&self) -> u64 {
        self.pto_probe_packets
    }

    /// Forgets the records of `space` too old to matter: an acknowledgment of a lost packet sent
    /// more than a loss delay and a PTO period ago is no longer expected. A loss declared after
    /// that, as one found after a PTO usually is, is forgotten at once and counts as real: the
    /// ACK that declared it lost would have covered the packet had it reached the peer in time.
    fn prune(&mut self, space: Space, now: Instant) {
        if self.spaces[space.index()].front_in_flight() {
            return;
        }
        #[cfg(test)]
        {
            self.keep_computed += 1;
        }
        if let Some(forget_before) = now.checked_sub(self.keep_period()) {
            self.loss_confirmed |= self.spaces[space.index()].prune(forget_before) > 0;
        }
    }

    /// Returns how long a record is kept after its packet was sent: a loss delay and RFC 9002's PTO
    /// period of the Data space without backoff, under both rules.
    fn keep_period(&self) -> Duration {
        self.loss_delay() + self.rtt.pto_base(self.config.granularity) + self.peer_max_ack_delay
    }

    /// Passes an ACK frame in `space`, received at `now`, to
    /// [`LossRecovery::give_back_after_drain`] when the Data space is empty after its record ring
    /// or the lost sample buffer grew past [`SentPackets::SHRINK_ABOVE`] entries. ACK processing
    /// calls it once per frame, and sending never does.
    #[inline]
    fn give_back(&mut self, space: Space, now: Instant) {
        #[cfg(test)]
        {
            self.give_back_checks += 1;
        }
        let ring = &self.spaces[Space::Data.index()];
        if space != Space::Data || ring.tracked() > 0 {
            return;
        }
        if ring.emptied_after_growth() || self.lost_samples.capacity() > SentPackets::SHRINK_ABOVE {
            self.give_back_after_drain(now);
        }
    }

    /// Gives back the capacity of the Data space's rings and the lost sample buffer at a grown
    /// drain at `now`, unless the drain is busy, more than [`SentPackets::SHRINK_TO`] packet
    /// numbers after the previous grown drain, and comes less than a keep period after the
    /// previous busy drain. Every round of a busy flow whose flights drain is such a drain, so the
    /// flow keeps its rings instead of shrinking and growing them each round. A flow that stops
    /// after such a drain keeps its rings until its next grown drain.
    ///
    /// A grown drain is the first ACK frame that leaves the space empty after packets were sent.
    /// Later frames before the next send, such as a repeat of that ACK, leave its decision in
    /// place.
    #[cold]
    fn give_back_after_drain(&mut self, now: Instant) {
        let next_pn = self.spaces[Space::Data.index()].next_pn() as u32;
        let sent = next_pn.wrapping_sub(self.drain_pn);
        if sent == 0 {
            return;
        }
        self.drain_pn = next_pn;
        if sent > SentPackets::SHRINK_TO as u32 {
            let nanos = self.spaces[Space::Data.index()].offset_of(now).unwrap_or(0);
            let at = NonZeroU32::new((nanos / 1_000_000) as u32).unwrap_or(NonZeroU32::MIN);
            if let Some(previous) = self.busy_drain_ms.replace(at) {
                let keep = self.keep_period().as_nanos().div_ceil(1_000_000);
                if u128::from(at.get().wrapping_sub(previous.get())) < keep {
                    return;
                }
            }
        }
        let ring = &mut self.spaces[Space::Data.index()];
        if ring.emptied_after_growth() {
            ring.shrink();
        }
        // `shrink_to` keeps the losses of the ACK that emptied the space.
        if self.lost_samples.capacity() > SentPackets::SHRINK_ABOVE {
            self.lost_samples.shrink_to(SentPackets::SHRINK_TO);
        }
    }

    /// Returns whether the peer has validated this endpoint's address (RFC 9002).
    fn peer_completed_address_validation(&self) -> bool {
        self.side == Side::Server || self.handshake_acked || self.handshake_confirmed
    }

    /// Runs loss detection in `space`, for an acknowledgment if `on_ack`, else for the loss timer.
    /// Under RFC 9002's rules persistent congestion is judged on loss timer passes too, and resets
    /// min_rtt; under mvfst's rules it is judged on Application Data acknowledgments only. Each
    /// loss with a send snapshot adds a [`LostSample`] and grows C.lost.
    fn detect_lost(
        &mut self,
        space: Space,
        now: Instant,
        on_ack: bool,
        mut on_event: impl FnMut(PacketEvent<'_>),
    ) -> LossSummary {
        let params = self.loss_params(space, on_ack);
        let Self {
            spaces,
            delivery,
            lost_samples,
            acked_intervals,
            ..
        } = self;
        let acked: &[(u64, u64)] = if on_ack { acked_intervals } else { &[] };
        let loss = spaces[space.index()].detect_lost(now, &params, acked, |event| {
            if let PacketEvent::Lost(p) = &event
                && let Some(snapshot) = p.snapshot
                && p.on_path
            {
                delivery.lost += u64::from(p.size);
                lost_samples.push(LostSample {
                    size: p.size,
                    pn: p.pn,
                    space,
                    tx_in_flight: snapshot.tx_in_flight,
                    is_app_limited: snapshot.app_limited,
                });
            }
            on_event(event);
        });
        // As in RFC 9002, the controller ignores a loss of a packet sent before its recovery
        // period began and keeps that period's reduction, so the loss stays in the episode; only
        // a later packet's loss starts a new reduction and a new episode.
        if let Some(sent) = loss.largest_lost_sent
            && self.episode_start.is_none_or(|start| sent > start)
        {
            self.episode_start = Some(now);
            self.loss_confirmed = false;
        }
        if loss.persistent_congestion && self.config.rules == LossRecoveryRules::Rfc9002 {
            self.rtt.on_persistent_congestion();
        }
        loss
    }

    /// Returns the time threshold for loss: max(kTimeThreshold * max(smoothed_rtt, latest_rtt),
    /// kGranularity) (RFC 9002).
    fn loss_delay(&self) -> Duration {
        let (num, den) = self.config.time_threshold;
        let rtt = self.rtt.smoothed().max(self.rtt.latest());
        (rtt * num / den).max(self.config.granularity)
    }

    /// Returns the thresholds of a loss detection pass in `space`, for an acknowledgment if
    /// `on_ack`. Under RFC 9002's rules every pass after the first RTT sample has a persistent
    /// congestion duration. Under mvfst's rules only a pass on an Application Data acknowledgment
    /// has one, as mvfst judges persistent congestion on Application Data acknowledgments with an
    /// RTT estimate. A pass before the first sample does not have one under either rule; RFC
    /// 9002's rules do not count packets sent before it anyway.
    fn loss_params(&self, space: Space, on_ack: bool) -> LossParams {
        let first_rtt_sample = self.rtt.first_sample_time();
        let judged = match self.config.rules {
            LossRecoveryRules::Rfc9002 => true,
            LossRecoveryRules::Mvfst => on_ack && space == Space::Data,
        };
        // The persistent congestion duration counts PTOs with max_ack_delay whatever the space
        // (RFC 9002), as the Application Data period does; under mvfst's rules every space has
        // mvfst's period.
        let persistent_congestion = (judged && first_rtt_sample.is_some()).then(|| {
            self.unbacked_pto_period(Space::Data) * self.config.persistent_congestion_threshold
        });
        let (time_dividend, _) = self.config.time_threshold;
        LossParams {
            rules: self.config.rules,
            loss_delay: self.loss_delay(),
            time_dividend,
            packet_threshold: u64::from(self.config.packet_threshold),
            first_rtt_sample,
            persistent_congestion,
        }
    }
}

#[cfg(test)]
mod rate_tests;

#[cfg(test)]
#[expect(
    clippy::single_range_in_vec_init,
    reason = "a one-element array of ranges is an ACK frame with one range"
)]
mod tests {
    use super::*;
    use crate::cc::AckEvent;
    use crate::cc::Cc;
    use crate::cc::CcConfig;
    use crate::cc::CongestionSignal;
    use crate::cc::SentEvent;
    use crate::config::CongestionControl;

    const MS: Duration = Duration::from_millis(1);
    const ELICITING: SentFlags = SentFlags::ACK_ELICITING.union(SentFlags::IN_FLIGHT);

    fn recovery(side: Side, t0: Instant) -> LossRecovery {
        LossRecovery::new(RecoveryConfig::default(), side, t0, [0, 0, 0]).unwrap()
    }

    /// Sends `count` ack-eliciting 1,200-byte packets in `space` at `at`.
    fn send(r: &mut LossRecovery, space: Space, count: u64, at: Instant) {
        for _ in 0..count {
            let pn = r.space(space).next_pn();
            r.on_packet_sent(space, pn, at, 1200, ELICITING, pn)
                .unwrap();
        }
    }

    fn ack(
        r: &mut LossRecovery,
        space: Space,
        ranges: &[RangeInclusive<u64>],
        ack_delay: Duration,
        now: Instant,
    ) -> AckOutcome {
        r.on_ack_received(space, ranges.iter().cloned(), ack_delay, now, |_| {})
            .unwrap()
    }

    #[test]
    fn settings_that_cannot_work_are_refused() {
        let t0 = crate::recovery::test_epoch();
        let ok = RecoveryConfig::default();
        let refused = |config| LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap_err();
        let out_of_range = |field| ConfigError::OutOfRange { field };
        let zero_rtt = RecoveryConfig {
            initial_rtt: Duration::ZERO,
            ..ok
        };
        assert_eq!(refused(zero_rtt), out_of_range("initial_rtt"));
        // RFC 9002 advises against a packet threshold below 3.
        let reorder = RecoveryConfig {
            packet_threshold: 2,
            ..ok
        };
        assert_eq!(refused(reorder), out_of_range("packet_threshold"));
        for time_threshold in [(9, 0), (0, 8)] {
            let time = RecoveryConfig {
                time_threshold,
                ..ok
            };
            assert_eq!(refused(time), out_of_range("time_threshold"));
        }
        let persistent = RecoveryConfig {
            persistent_congestion_threshold: 0,
            ..ok
        };
        assert_eq!(
            refused(persistent),
            out_of_range("persistent_congestion_threshold")
        );
        for pto_probes in [0, 3] {
            let probes = RecoveryConfig { pto_probes, ..ok };
            assert_eq!(refused(probes), out_of_range("pto_probes"));
        }
    }

    #[test]
    fn a_zero_granularity_is_refused() {
        // With a zero RTT sample, as over a zero-delay link, the PTO period would be zero, which
        // backoff cannot grow.
        let t0 = crate::recovery::test_epoch();
        let config = RecoveryConfig {
            granularity: Duration::ZERO,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap_err(),
            ConfigError::OutOfRange {
                field: "granularity"
            }
        );
    }

    #[test]
    fn timer_settings_above_an_hour_are_refused() {
        let t0 = crate::recovery::test_epoch();
        let ok = RecoveryConfig::default();
        let new = |config| LossRecovery::new(config, Side::Server, t0, [0, 0, 0]);
        let hour = Duration::from_secs(3600);
        for (initial_rtt, granularity) in [(hour, ok.granularity), (ok.initial_rtt, hour)] {
            assert!(
                new(RecoveryConfig {
                    initial_rtt,
                    granularity,
                    ..ok
                })
                .is_ok()
            );
        }
        // Duration::MAX would overflow the loss delay on the first packet sent.
        for initial_rtt in [hour + Duration::from_nanos(1), Duration::MAX] {
            let config = RecoveryConfig { initial_rtt, ..ok };
            assert_eq!(
                new(config).unwrap_err(),
                ConfigError::OutOfRange {
                    field: "initial_rtt"
                }
            );
        }
        for granularity in [hour + Duration::from_nanos(1), Duration::MAX] {
            let config = RecoveryConfig { granularity, ..ok };
            assert_eq!(
                new(config).unwrap_err(),
                ConfigError::OutOfRange {
                    field: "granularity"
                }
            );
        }
    }

    #[test]
    fn the_largest_timer_settings_accepted_do_not_overflow() {
        let t0 = crate::recovery::test_epoch();
        let hour = RecoveryConfig::MAX_TIMER_SETTING;
        let config = RecoveryConfig {
            initial_rtt: hour,
            granularity: hour,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Client, t0, [0, 0, 0]).unwrap();
        r.set_handshake_confirmed();
        // The largest valid max_ack_delay, 2^14 - 1 ms (RFC 9000).
        r.set_peer_max_ack_delay(Duration::from_millis(16_383));
        send(&mut r, Space::Data, 1, t0);
        let mut now = t0;
        for _ in 0..3 {
            now = r.loss_detection_timer(false).unwrap().0;
            assert_eq!(
                r.on_timeout(now, false, |_| {}),
                TimeoutOutcome::Probe(Space::Data)
            );
            send(&mut r, Space::Data, 1, now);
        }
        // The last probe is acknowledged an hour later: an RTT sample, loss detection of the
        // three earlier packets, and pruning.
        let outcome = ack(&mut r, Space::Data, &[3..=3], Duration::ZERO, now + hour);
        assert!(outcome.rtt_updated);
        assert_eq!(outcome.loss.lost_packets, 3);
        // The PTO at the largest backoff: (1 h + max(4 * 30 min, 1 h) + 16.383 s) * 2^30.
        send(&mut r, Space::Data, 1, now + hour);
        r.pto_count = u32::MAX;
        let period = Duration::from_millis(10_816_383) * (1 << 30);
        assert_eq!(r.pto_period(Space::Data), period);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((now + hour + period, LossTimer::Pto(Space::Data)))
        );
    }

    /// Returns the loss recovery of `side` under `rules`, with RFC 9002's other defaults.
    fn recovery_under(rules: LossRecoveryRules, side: Side, t0: Instant) -> LossRecovery {
        let config = RecoveryConfig {
            rules,
            ..RecoveryConfig::default()
        };
        LossRecovery::new(config, side, t0, [0, 0, 0]).unwrap()
    }

    #[test]
    fn acks_use_the_ack_delay_of_the_initial_space_only_under_mvfst_rules() {
        let t0 = crate::recovery::test_epoch();
        // The rttvar and smoothed RTT after the second Initial sample, then the smoothed RTT after
        // the Handshake and the Application Data samples, under each rules.
        for (rules, initial_var, initial_smoothed, handshake_smoothed, data_smoothed) in [
            // Initial: the delay is ignored, so adjusted = 120: rttvar = (3 * 50 + |100 - 120|) /
            // 4 = 42.5, smoothed = (7 * 100 + 120) / 8 = 102.5. Handshake: the delay is used
            // unclamped before confirmation; 150 - 40 = 110 >= 100, so adjusted = 110: smoothed =
            // (7 * 102.5 + 110) / 8 = 103.4375. Application Data: the 40 ms delay is clamped to
            // max_ack_delay 25 ms; 150 - 25 = 125 >= 100, so adjusted = 125: smoothed =
            // (7 * 103_437_500 + 125_000_000) / 8 = 106_132_812.5, truncated to whole nanoseconds.
            (
                LossRecoveryRules::Rfc9002,
                Duration::from_micros(42_500),
                Duration::from_micros(102_500),
                Duration::from_nanos(103_437_500),
                Duration::from_nanos(106_132_812),
            ),
            // Initial: the delay is used; 120 > 100 + 10, so adjusted = 110: rttvar = (3 * 50 +
            // |100 - 110|) / 4 = 40, smoothed = (7 * 100 + 110) / 8 = 101.25. Handshake: 150 >
            // 100 + 40, so adjusted = 110: smoothed = (7 * 101.25 + 110) / 8 = 102.34375.
            // Application Data: the whole 40 ms is subtracted; 150 > 100 + 40, so adjusted = 110:
            // smoothed = (716_406_250 + 110_000_000) / 8 = 103_300_781.25, truncated.
            (
                LossRecoveryRules::Mvfst,
                40 * MS,
                Duration::from_micros(101_250),
                Duration::from_nanos(102_343_750),
                Duration::from_nanos(103_300_781),
            ),
        ] {
            let mut r = recovery_under(rules, Side::Client, t0);
            send(&mut r, Space::Initial, 1, t0);
            // The first sample ignores the 10 ms ACK delay whatever the space.
            assert!(ack(&mut r, Space::Initial, &[0..=0], 10 * MS, t0 + 100 * MS).rtt_updated);
            assert_eq!(r.rtt().smoothed(), 100 * MS, "{rules:?}");
            // A 120 ms Initial sample with a 10 ms delay.
            send(&mut r, Space::Initial, 1, t0 + 100 * MS);
            ack(&mut r, Space::Initial, &[1..=1], 10 * MS, t0 + 220 * MS);
            assert_eq!(r.rtt().var(), initial_var, "{rules:?}");
            assert_eq!(r.rtt().smoothed(), initial_smoothed, "{rules:?}");
            // A 150 ms Handshake sample with a 40 ms delay.
            send(&mut r, Space::Handshake, 1, t0 + 300 * MS);
            ack(&mut r, Space::Handshake, &[0..=0], 40 * MS, t0 + 450 * MS);
            assert_eq!(r.rtt().smoothed(), handshake_smoothed, "{rules:?}");
            // Application Data after confirmation, a 150 ms sample with a 40 ms delay.
            r.set_handshake_confirmed();
            send(&mut r, Space::Data, 1, t0 + 500 * MS);
            ack(&mut r, Space::Data, &[0..=0], 40 * MS, t0 + 650 * MS);
            assert_eq!(r.rtt().smoothed(), data_smoothed, "{rules:?}");
            // An ACK of the same range does not newly acknowledge a packet, so the RTT is not
            // updated.
            assert!(
                !ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 700 * MS).rtt_updated,
                "{rules:?}"
            );
        }
    }

    /// Returns a server's loss recovery under `rules` after handshake confirmation, the peer's
    /// max_ack_delay at RFC 9000's default of 25 ms, and a first Application Data sample of
    /// 100 ms; then takes a 150 ms sample with a 40 ms ACK delay.
    fn confirmed_sample_with_a_40_ms_delay(rules: LossRecoveryRules) -> LossRecovery {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_under(rules, Side::Server, t0);
        r.set_handshake_confirmed();
        send(&mut r, Space::Data, 1, t0);
        ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
        send(&mut r, Space::Data, 1, t0 + 100 * MS);
        assert!(ack(&mut r, Space::Data, &[1..=1], 40 * MS, t0 + 250 * MS).rtt_updated);
        r
    }

    #[test]
    fn after_confirmation_rfc_9002_rules_clamp_the_ack_delay_to_max_ack_delay() {
        let r = confirmed_sample_with_a_40_ms_delay(LossRecoveryRules::Rfc9002);
        // The 40 ms delay counts as 25 ms; 150 > 100 + 25, so adjusted = 125: rttvar = (3 * 50 +
        // 25) / 4 = 43.75, smoothed = (700 + 125) / 8 = 103.125.
        assert_eq!(r.rtt().latest(), 150 * MS);
        assert_eq!(r.rtt().var(), Duration::from_micros(43_750));
        assert_eq!(r.rtt().smoothed(), Duration::from_micros(103_125));
    }

    #[test]
    fn after_confirmation_mvfst_rules_subtract_the_whole_ack_delay() {
        let r = confirmed_sample_with_a_40_ms_delay(LossRecoveryRules::Mvfst);
        // The whole 40 ms is subtracted; 150 > 100 + 40, so adjusted = 110: rttvar = (3 * 50 +
        // 10) / 4 = 40, smoothed = (700 + 110) / 8 = 101.25.
        assert_eq!(r.rtt().latest(), 150 * MS);
        assert_eq!(r.rtt().var(), 40 * MS);
        assert_eq!(r.rtt().smoothed(), Duration::from_micros(101_250));
    }

    #[test]
    fn an_ack_delay_that_leaves_exactly_min_rtt_is_subtracted_only_under_rfc_9002_rules() {
        let t0 = crate::recovery::test_epoch();
        for (rules, var, smoothed) in [
            // RFC 9002 subtracts when latest_rtt >= min_rtt + ack_delay, so adjusted = 100:
            // rttvar = (3 * 50 + 0) / 4 = 37.5, smoothed = (7 * 100 + 100) / 8 = 100.
            (
                LossRecoveryRules::Rfc9002,
                Duration::from_micros(37_500),
                100 * MS,
            ),
            // mvfst subtracts only when the sample exceeds min_rtt by more than the delay, so
            // adjusted = 110: rttvar = (3 * 50 + 10) / 4 = 40, smoothed = (7 * 100 + 110) / 8 =
            // 101.25.
            (
                LossRecoveryRules::Mvfst,
                40 * MS,
                Duration::from_micros(101_250),
            ),
        ] {
            // A server before confirmation, so the delay is not clamped under either rules. The
            // first sample is 100 ms; the second is 110 ms with a 10 ms delay, exactly min_rtt
            // 100 ms + the delay.
            let mut r = recovery_under(rules, Side::Server, t0);
            send_one(&mut r, Space::Data, t0);
            ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
            send_one(&mut r, Space::Data, t0 + 100 * MS);
            assert!(ack(&mut r, Space::Data, &[1..=1], 10 * MS, t0 + 210 * MS).rtt_updated);
            assert_eq!(r.rtt().latest(), 110 * MS, "{rules:?}");
            assert_eq!(r.rtt().min(), 100 * MS, "{rules:?}");
            assert_eq!(r.rtt().var(), var, "{rules:?}");
            assert_eq!(r.rtt().smoothed(), smoothed, "{rules:?}");
        }
    }

    fn send_one(r: &mut LossRecovery, space: Space, at: Instant) -> u64 {
        let pn = r.space(space).next_pn();
        r.on_packet_sent(space, pn, at, 1200, ELICITING, pn)
            .unwrap();
        pn
    }

    #[test]
    fn acks_run_loss_detection_with_the_updated_rtt() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Data, t0);
        ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
        send_one(&mut r, Space::Data, t0 + 100 * MS);
        send_one(&mut r, Space::Data, t0 + 190 * MS);
        send_one(&mut r, Space::Data, t0 + 200 * MS);
        // latest = smoothed = 100 ms, so the loss delay is 112.5 ms: packet 1 (sent at 100) is
        // lost at 300, packet 2 (sent at 190) waits until 302.5.
        let outcome = ack(&mut r, Space::Data, &[3..=3], Duration::ZERO, t0 + 300 * MS);
        assert_eq!(outcome.loss.lost_packets, 1);
        assert_eq!(outcome.loss.lost_bytes, 1200);
        assert_eq!(
            r.space(Space::Data).loss_time(),
            Some(t0 + Duration::from_micros(302_500))
        );
    }

    #[test]
    fn under_mvfst_rules_an_rtt_sample_needs_the_frames_largest_to_be_ack_eliciting() {
        let t0 = crate::recovery::test_epoch();
        // A server sends ack-eliciting Data packet 0 at `t0` and ACK-only packet 1 1 ms later. One
        // frame acknowledges both at 100 ms with a 5 ms ACK Delay: its largest, 1, is newly
        // acknowledged, and so is the ack-eliciting 0.
        let first_ack = |rules: LossRecoveryRules| {
            let mut r = recovery_under(rules, Side::Server, t0);
            send_one(&mut r, Space::Data, t0);
            r.on_packet_sent(Space::Data, 1, t0 + MS, 50, SentFlags::empty(), 1)
                .unwrap();
            let outcome = ack(&mut r, Space::Data, &[0..=1], 5 * MS, t0 + 100 * MS);
            // Rate samples and the controller still see 1 as the largest newly acknowledged.
            assert_eq!(
                outcome.ack.largest_newly_acked,
                Some((1, t0 + MS)),
                "{rules:?}"
            );
            (r, outcome)
        };

        // RFC 9002's two conditions hold: a sample of 100 - 1 = 99 ms, from 1's send.
        let (r, outcome) = first_ack(LossRecoveryRules::Rfc9002);
        assert!(outcome.rtt_updated);
        assert_eq!(outcome.ack.rtt_sample, Some(99 * MS));
        assert_eq!(r.rtt().first_sample_time(), Some(t0 + 100 * MS));

        // mvfst takes a sample only when the frame's largest is ack-eliciting.
        let (mut r, outcome) = first_ack(LossRecoveryRules::Mvfst);
        assert!(
            !outcome.rtt_updated,
            "a frame whose largest is ACK-only updated the RTT"
        );
        assert_eq!(outcome.ack.rtt_sample, None);
        assert_eq!(r.rtt().first_sample_time(), None);
        // Ack-eliciting 2, sent at 100 ms and acknowledged alone at 150 ms, gives the first sample.
        assert_eq!(send_one(&mut r, Space::Data, t0 + 100 * MS), 2);
        let outcome = ack(&mut r, Space::Data, &[2..=2], Duration::ZERO, t0 + 150 * MS);
        assert!(outcome.rtt_updated);
        assert_eq!(outcome.ack.rtt_sample, Some(50 * MS));
        assert_eq!(r.rtt().first_sample_time(), Some(t0 + 150 * MS));
        // The 5 ms ACK Delay of the frame without a sample is not seen: smoothed 50 ms and rttvar
        // 25 ms make the PTO 50 + 4 * 25 + 0 = 150 ms.
        assert_eq!(r.unbacked_pto_period(Space::Data), 150 * MS);
    }

    #[test]
    fn only_acknowledging_every_pending_loss_proves_the_congestion_spurious() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send(&mut r, Space::Data, 30, t0);
        ack(&mut r, Space::Data, &[0..=9], Duration::ZERO, t0 + 100 * MS);
        // The network dropped 10-15 and reordered 16: 10-16 are declared lost.
        let outcome = ack(
            &mut r,
            Space::Data,
            &[17..=29, 0..=9],
            Duration::ZERO,
            t0 + 110 * MS,
        );
        assert_eq!(outcome.loss.lost_packets, 7);
        // The late acknowledgment of 16 does not make the other six losses spurious.
        let outcome = ack(
            &mut r,
            Space::Data,
            &[16..=29, 0..=9],
            Duration::ZERO,
            t0 + 120 * MS,
        );
        assert_eq!(outcome.ack.spurious, 1);
        assert_eq!(outcome.spurious_congestion, None);
        // Once all seven are acknowledged, all seven losses prove spurious.
        let outcome = ack(
            &mut r,
            Space::Data,
            &[0..=29],
            Duration::ZERO,
            t0 + 130 * MS,
        );
        assert_eq!(outcome.ack.spurious, 6);
        // The episode, and the controller's recovery period, began with the losses at 110 ms.
        assert_eq!(outcome.spurious_congestion, Some(t0 + 110 * MS));
    }

    #[test]
    fn a_loss_forgotten_unacknowledged_keeps_its_episode_from_proving_spurious() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Data, t0);
        ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
        send_one(&mut r, Space::Data, t0 + 100 * MS);
        send(&mut r, Space::Data, 4, t0 + 600 * MS);
        // 1 and 2 are lost. Records sent before 312.5 ms (now - loss delay 112.5 ms - PTO
        // 250 ms - max_ack_delay 25 ms) are forgotten, so 1 goes unacknowledged: a real loss.
        let outcome = ack(&mut r, Space::Data, &[5..=5], Duration::ZERO, t0 + 700 * MS);
        assert_eq!(outcome.loss.lost_packets, 2);
        assert!(r.space(Space::Data).get(1).is_none());
        let outcome = ack(&mut r, Space::Data, &[2..=5], Duration::ZERO, t0 + 710 * MS);
        assert_eq!(outcome.ack.spurious, 1);
        assert_eq!(outcome.spurious_congestion, None);
        // A loss of a packet sent after that episode began starts a new one, which may prove
        // spurious.
        send(&mut r, Space::Data, 4, t0 + 800 * MS);
        let outcome = ack(&mut r, Space::Data, &[9..=9], Duration::ZERO, t0 + 900 * MS);
        assert_eq!(outcome.loss.lost_packets, 1);
        let outcome = ack(&mut r, Space::Data, &[6..=9], Duration::ZERO, t0 + 910 * MS);
        assert_eq!(outcome.ack.spurious, 1);
        assert_eq!(outcome.spurious_congestion, Some(t0 + 900 * MS));

        // Losses dropped with their space are not known to be spurious either.
        let mut r = recovery(Side::Server, t0);
        send(&mut r, Space::Initial, 5, t0);
        send(&mut r, Space::Data, 5, t0);
        ack(
            &mut r,
            Space::Initial,
            &[4..=4],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        ack(&mut r, Space::Data, &[4..=4], Duration::ZERO, t0 + 100 * MS);
        r.discard_space(Space::Initial, t0 + 105 * MS);
        let outcome = ack(&mut r, Space::Data, &[0..=4], Duration::ZERO, t0 + 110 * MS);
        assert_eq!(outcome.ack.spurious, 2);
        assert_eq!(outcome.spurious_congestion, None);
    }

    /// Feeds one ACK frame's outcome to `cc` as the connection does. The ACKs of these tests do not
    /// acknowledge packets on both sides of a recovery period's start, so `acked_in_recovery` is 0.
    fn feed(cc: &mut Cc, r: &LossRecovery, outcome: &AckOutcome, now: Instant) {
        if let Some(sent) = outcome.loss.largest_lost_sent {
            cc.on_congestion_event(now, sent, CongestionSignal::Loss);
        }
        if outcome.loss.persistent_congestion {
            cc.on_persistent_congestion();
        }
        if let Some((_, sent)) = outcome.ack.largest_newly_acked {
            cc.on_ack(&AckEvent {
                now,
                acked_bytes: outcome.ack.acked_bytes,
                acked_in_recovery: 0,
                largest_acked_sent: sent,
                rtt: r.rtt().smoothed(),
                rtt_sample: outcome.ack.rtt_sample,
                app_limited: false,
            });
        }
        if let Some(start) = outcome.spurious_congestion {
            cc.on_spurious_loss(start);
        }
    }

    /// Sends a Data packet at `at`, reporting the send to `cc` first.
    fn send_at(r: &mut LossRecovery, cc: &mut Cc, at: Instant) {
        cc.on_sent(&SentEvent {
            time_sent: at,
            bytes_in_flight: r.bytes_in_flight(),
            size: 1200,
            total_sent: 0,
            on_path: true,
        });
        send_one(r, Space::Data, at);
    }

    /// Processes a Data ACK frame at `now` and feeds its outcome to `cc`.
    fn ack_fed(
        r: &mut LossRecovery,
        cc: &mut Cc,
        ranges: &[RangeInclusive<u64>],
        now: Instant,
    ) -> AckOutcome {
        let outcome = ack(r, Space::Data, ranges, Duration::ZERO, now);
        feed(cc, r, &outcome, now);
        outcome
    }

    #[test]
    fn a_reordered_loss_in_the_recovery_period_of_a_real_loss_does_not_undo_it() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        r.set_handshake_confirmed();
        let mut cc = Cc::new(CongestionControl::Cubic, &CcConfig::default(), 1200).unwrap();
        send_at(&mut r, &mut cc, t0);
        ack_fed(&mut r, &mut cc, &[0..=0], t0 + 100 * MS);
        assert_eq!(cc.cwnd(), 13_200);
        // The tail packet 1 is really lost. Its PTO, 100 + 4 * 50 + 25 ms after it, sends probes
        // 2 and 3, then new data 4 and 5-7.
        send_at(&mut r, &mut cc, t0 + 101 * MS);
        let pto = t0 + 426 * MS;
        assert_eq!(timeout(&mut r, pto), TimeoutOutcome::Probe(Space::Data));
        for at in [
            pto,
            pto,
            t0 + 430 * MS,
            t0 + 440 * MS,
            t0 + 440 * MS,
            t0 + 440 * MS,
        ] {
            send_at(&mut r, &mut cc, at);
        }
        // Packet 1 is lost by time and reduces the window. Its record is forgotten at once: it
        // was sent more than loss delay + PTO + max_ack_delay (387.5 ms) ago, so its loss is
        // real.
        let outcome = ack_fed(&mut r, &mut cc, &[2..=3], t0 + 526 * MS);
        assert_eq!(outcome.loss.lost_packets, 1);
        assert!(r.space(Space::Data).get(1).is_none());
        assert_eq!(cc.cwnd(), 9240);
        // Packet 4, sent before that reduction, is reordered and declared lost: the controller
        // counts it in the same recovery period.
        let outcome = ack_fed(&mut r, &mut cc, &[5..=7, 2..=3], t0 + 540 * MS);
        assert_eq!(outcome.loss.lost_packets, 1);
        assert_eq!(cc.cwnd(), 9240);
        // Its late acknowledgment does not make packet 1's loss spurious.
        let outcome = ack_fed(&mut r, &mut cc, &[2..=7], t0 + 545 * MS);
        assert_eq!(outcome.ack.spurious, 1);
        assert_eq!(outcome.spurious_congestion, None);
        assert_eq!(cc.cwnd(), 9240);
    }

    #[test]
    fn a_spurious_episode_after_a_real_loss_undoes_only_its_own_reduction() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        r.set_handshake_confirmed();
        let mut cc = Cc::new(CongestionControl::Cubic, &CcConfig::default(), 1200).unwrap();
        send_at(&mut r, &mut cc, t0);
        ack_fed(&mut r, &mut cc, &[0..=0], t0 + 100 * MS);
        for _ in 1..=4 {
            send_at(&mut r, &mut cc, t0 + 100 * MS);
        }
        // Packet 1 is lost: 13,200 * 0.7.
        ack_fed(&mut r, &mut cc, &[2..=4, 0..=0], t0 + 200 * MS);
        assert_eq!(cc.cwnd(), 9240);
        // Sending at 600 ms forgets it unacknowledged (sent more than 387.5 ms ago): a real loss.
        for _ in 5..=8 {
            send_at(&mut r, &mut cc, t0 + 600 * MS);
        }
        assert!(r.space(Space::Data).get(1).is_none());
        // Packet 5, sent after that reduction, is lost and reduces the window again.
        ack_fed(&mut r, &mut cc, &[6..=8, 0..=4], t0 + 700 * MS);
        assert_eq!(cc.cwnd(), 6468);
        // Its late acknowledgment undoes the second reduction, not the first.
        let outcome = ack_fed(&mut r, &mut cc, &[0..=8], t0 + 710 * MS);
        assert_eq!(outcome.spurious_congestion, Some(t0 + 700 * MS));
        assert_eq!(cc.cwnd(), 9240);
    }

    /// Returns a server's recovery with a packet threshold of 4, mvfst's threshold of 3 under RFC
    /// 9002's comparison, raised on spurious reordering losses when `adaptive`.
    fn recovery_at_4(adaptive: bool, t0: Instant) -> LossRecovery {
        let config = RecoveryConfig {
            packet_threshold: 4,
            adaptive_packet_threshold: adaptive,
            ..RecoveryConfig::default()
        };
        LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap()
    }

    /// Processes one ACK frame in `space` at `now` without ACK Delay, and returns its outcome and
    /// the packets it declared lost.
    fn ack_lost(
        r: &mut LossRecovery,
        space: Space,
        ranges: &[RangeInclusive<u64>],
        now: Instant,
    ) -> (AckOutcome, Vec<u64>) {
        let mut lost = Vec::new();
        let outcome = r
            .on_ack_received(
                space,
                ranges.iter().cloned(),
                Duration::ZERO,
                now,
                |event| {
                    if let PacketEvent::Lost(p) = event {
                        lost.push(p.pn);
                    }
                },
            )
            .unwrap();
        (outcome, lost)
    }

    /// Sends packets 0-6 in `space` at `t0` and acknowledges 6 at `t0 + 10 ms`, the first RTT
    /// sample, which declares 0, 1 and 2 lost by the packet threshold of 4, at distances 6, 5 and
    /// 4, and leaves 3, 4 and 5 waiting for the time threshold at `t0 + 11.25 ms`. Sends `extra`
    /// more packets at `t0` before the ACK.
    fn lose_0_1_2(r: &mut LossRecovery, space: Space, extra: u64, t0: Instant) {
        send(r, space, 7 + extra, t0);
        let (outcome, lost) = ack_lost(r, space, &[6..=6], t0 + 10 * MS);
        assert_eq!(lost, [0, 1, 2]);
        assert_eq!(
            (outcome.loss.lost_by_reorder, outcome.loss.lost_by_time),
            (3, 0)
        );
    }

    #[test]
    fn a_spurious_reordering_loss_raises_the_packet_threshold_past_its_distance() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_at_4(true, t0);
        lose_0_1_2(&mut r, Space::Data, 0, t0);
        // mvfst raises its threshold to the distance, 6; a packet passes mvfstr's at equality.
        let late = ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 11 * MS);
        assert_eq!(late.ack.spurious, 1);
        assert_eq!(r.packet_threshold(), 7, "lost at 6");
        let late = ack(&mut r, Space::Data, &[1..=1], Duration::ZERO, t0 + 11 * MS);
        assert_eq!(late.ack.spurious, 1);
        assert_eq!(r.packet_threshold(), 7, "lost at 5: never lower");

        // 3, 4 and 5 pass the time threshold alone. 3 is acknowledged late in a frame that takes
        // the largest acknowledged 17 above it.
        let at = r.space(Space::Data).loss_time().unwrap();
        let TimeoutOutcome::Lost(Space::Data, loss) = r.on_timeout(at, false, |_| {}) else {
            panic!("the loss timer should fire");
        };
        assert_eq!((loss.lost_by_time, loss.lost_by_reorder), (3, 0));
        send(&mut r, Space::Data, 14, t0 + 12 * MS);
        let late = ack(
            &mut r,
            Space::Data,
            &[7..=20, 3..=3],
            Duration::ZERO,
            t0 + 13 * MS,
        );
        assert_eq!(late.ack.spurious, 1);
        assert_eq!(r.packet_threshold(), 7, "lost by time alone");

        // No cap at mvfst's maximum of 256, which nothing in mvfst reads.
        send(&mut r, Space::Data, 301, t0 + 14 * MS);
        let (_, lost) = ack_lost(&mut r, Space::Data, &[321..=321], t0 + 15 * MS);
        assert_eq!((lost.first(), lost.len()), (Some(&21), 294));
        let late = ack(
            &mut r,
            Space::Data,
            &[21..=21],
            Duration::ZERO,
            t0 + 16 * MS,
        );
        assert_eq!(late.ack.spurious, 1);
        assert_eq!(r.packet_threshold(), 301, "lost at 300");
    }

    #[test]
    fn one_ack_of_several_spurious_losses_raises_the_threshold_past_the_largest_distance() {
        let t0 = crate::recovery::test_epoch();
        // mvfst raises once per packet in its ACK walk, so the frame's largest distance wins
        // wherever the walk meets it: first in `0..=5`, whose 3, 4 and 5 were lost by time
        // alone, and last in `[2..=5, 0..=0]`, whose ranges are walked largest first.
        for (ranges, spurious) in [(&[0..=5][..], 6), (&[2..=5, 0..=0][..], 5)] {
            let mut r = recovery_at_4(true, t0);
            lose_0_1_2(&mut r, Space::Data, 0, t0);
            let at = r.space(Space::Data).loss_time().unwrap();
            let TimeoutOutcome::Lost(Space::Data, loss) = r.on_timeout(at, false, |_| {}) else {
                panic!("the loss timer should fire");
            };
            assert_eq!((loss.lost_by_time, loss.lost_by_reorder), (3, 0));
            let late = ack(&mut r, Space::Data, ranges, Duration::ZERO, t0 + 12 * MS);
            assert_eq!(
                (late.ack.spurious, late.ack.spurious_reorder),
                (spurious, 6),
                "{ranges:?}"
            );
            assert_eq!(r.packet_threshold(), 7, "{ranges:?}");
        }
    }

    #[test]
    fn the_raise_applies_to_the_loss_detection_of_the_same_ack() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_at_4(true, t0);
        lose_0_1_2(&mut r, Space::Data, 14, t0);
        // One frame acknowledges 0, lost at 6, and takes the largest acknowledged to 9, which
        // stands 6, 5 and 4 above 3, 4 and 5. As in mvfst, the raise comes first.
        let (outcome, lost) = ack_lost(&mut r, Space::Data, &[7..=9, 0..=0], t0 + 11 * MS);
        assert_eq!(outcome.ack.spurious, 1);
        assert_eq!(lost, Vec::<u64>::new());
        assert_eq!(r.packet_threshold(), 7);
    }

    #[test]
    fn without_adaptation_the_packet_threshold_stays_where_it_started() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_at_4(false, t0);
        lose_0_1_2(&mut r, Space::Data, 14, t0);
        let (outcome, lost) = ack_lost(&mut r, Space::Data, &[7..=9, 0..=0], t0 + 11 * MS);
        // The frame still reports the distance 0 was lost at.
        assert_eq!((outcome.ack.spurious, outcome.ack.spurious_reorder), (1, 6));
        assert_eq!(lost, [3, 4, 5]);
        assert_eq!(r.packet_threshold(), 4);
    }

    #[test]
    fn a_spurious_reordering_loss_in_the_handshake_space_raises_the_threshold_of_the_data_space() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_at_4(true, t0);
        lose_0_1_2(&mut r, Space::Handshake, 0, t0);
        let late = ack(
            &mut r,
            Space::Handshake,
            &[0..=0],
            Duration::ZERO,
            t0 + 11 * MS,
        );
        assert_eq!(late.ack.spurious, 1);
        assert_eq!(r.packet_threshold(), 7);
        // One threshold per connection, as mvfst keeps: a Data packet 6 below the largest
        // acknowledged is not lost.
        send(&mut r, Space::Data, 7, t0 + 11 * MS);
        let (_, lost) = ack_lost(&mut r, Space::Data, &[6..=6], t0 + 12 * MS);
        assert_eq!(lost, Vec::<u64>::new());
    }

    #[test]
    fn a_late_ack_past_the_reorder_bound_counts_as_spurious_but_leaves_the_threshold() {
        let t0 = crate::recovery::test_epoch();
        let max_ack_delay = 20 * MS;
        for (past, distance, threshold) in [(Duration::from_nanos(1), 0, 4), (Duration::ZERO, 6, 7)]
        {
            let mut r = recovery_at_4(true, t0);
            r.set_peer_max_ack_delay(max_ack_delay);
            lose_0_1_2(&mut r, Space::Data, 0, t0);
            // By default the raise's bound is smoothed + 4 * rttvar + max_ack_delay, mvfst's reap
            // age with the peer's max_ack_delay in place of the largest delay seen; mvfstr keeps
            // the record a loss delay longer. Here 10 + 4 * 5 + 20 = 50 ms, and the record is kept
            // 11.25 + 30 + 20 = 61.25 ms.
            let rtt = *r.rtt();
            let bound = rtt.smoothed() + 4 * rtt.var() + max_ack_delay;
            assert_eq!(bound, 50 * MS);
            assert!(bound + past < r.keep_period());
            // 0 was sent at `t0`. The frame acknowledges only it, so it gives no RTT sample.
            let late = ack(
                &mut r,
                Space::Data,
                &[0..=0],
                Duration::ZERO,
                t0 + bound + past,
            );
            assert!(!late.rtt_updated);
            assert_eq!(
                (late.ack.spurious, late.ack.spurious_reorder),
                (1, distance),
                "{past:?} past the bound"
            );
            assert_eq!(r.packet_threshold(), threshold, "{past:?} past the bound");
        }
    }

    #[test]
    fn the_reorder_cutoff_is_mvfsts_pto_only_under_mvfst_rules() {
        let t0 = crate::recovery::test_epoch();
        for (rules, bound) in [
            // smoothed + 4 * rttvar + the peer's max_ack_delay: 10 + 4 * 5 + 25 = 55 ms.
            (LossRecoveryRules::Rfc9002, 55 * MS),
            // mvfst reaps 0 once it is older than its PTO: 10 + 4 * 5 + the largest ACK delay
            // seen, 0, so 30 ms. The peer's max_ack_delay, 25 ms, does not count.
            (LossRecoveryRules::Mvfst, 30 * MS),
        ] {
            for (past, distance, threshold) in
                [(Duration::from_nanos(1), 0, 3), (Duration::ZERO, 4, 5)]
            {
                let config = RecoveryConfig {
                    adaptive_packet_threshold: true,
                    rules,
                    ..RecoveryConfig::default()
                };
                let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
                send(&mut r, Space::Data, 5, t0);
                // The ACK of 1-4 at 10 ms, without ACK delay, is the first sample, smoothed 10 ms
                // and rttvar 5 ms, and declares 0 lost 4 below the largest acknowledged.
                let (_, lost) = ack_lost(&mut r, Space::Data, &[1..=4], t0 + 10 * MS);
                assert_eq!(lost, [0], "{rules:?}");
                // The record outlives either bound: it is kept a loss delay and RFC 9002's PTO,
                // 11.25 + 30 + 25 = 66.25 ms, under both rules.
                assert!(bound + past < r.keep_period(), "{rules:?}");
                let late = ack(
                    &mut r,
                    Space::Data,
                    &[0..=0],
                    Duration::ZERO,
                    t0 + bound + past,
                );
                assert_eq!(
                    (late.ack.spurious, late.ack.spurious_reorder),
                    (1, distance),
                    "{rules:?}: {past:?} past the bound"
                );
                assert_eq!(
                    r.packet_threshold(),
                    threshold,
                    "{rules:?}: {past:?} past the bound"
                );
            }
        }
    }

    #[test]
    fn under_mvfst_rules_the_reorder_distance_is_measured_from_the_largest_acknowledged_ack_eliciting_packet()
     {
        let t0 = crate::recovery::test_epoch();
        // A server sends ack-eliciting 0-4 and ACK-only 5 and 6 at `t0`, with the packet threshold
        // of 3 raised on spurious reordering losses. Each case gives the packets the ACK of 4-6
        // declares lost with their reorder distances, then the distance and the threshold after a
        // late ACK of 0.
        for (rules, lost, distance, threshold) in [
            // The frame's largest, 6, stands 6, 5, 4 and 3 above 0-3.
            (
                LossRecoveryRules::Rfc9002,
                &[(0, 6), (1, 5), (2, 4), (3, 3)][..],
                6,
                7,
            ),
            // The largest acknowledged ack-eliciting packet, 4, stands 4 and 3 above 0 and 1.
            (LossRecoveryRules::Mvfst, &[(0, 4), (1, 3)][..], 4, 5),
        ] {
            let config = RecoveryConfig {
                adaptive_packet_threshold: true,
                rules,
                ..RecoveryConfig::default()
            };
            let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
            send(&mut r, Space::Data, 5, t0);
            for pn in 5..7 {
                r.on_packet_sent(Space::Data, pn, t0, 50, SentFlags::empty(), pn)
                    .unwrap();
            }
            let mut declared = Vec::new();
            r.on_ack_received(Space::Data, [4..=6], Duration::ZERO, t0 + 10 * MS, |e| {
                if let PacketEvent::Lost(p) = e {
                    declared.push((p.pn, p.reorder_distance));
                }
            })
            .unwrap();
            assert_eq!(declared, lost, "{rules:?}");
            // 0 is acknowledged 1 ms later, inside the bound on late acknowledgments that raise the
            // threshold: 10 + 4 * 5 + max_ack_delay 25 = 55 ms after the 10 ms sample under RFC
            // 9002's rules, and mvfst's PTO, two initial RTTs, 666 ms, under mvfst's, whose frame
            // gave no sample.
            let late = ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 11 * MS);
            assert_eq!(
                (late.ack.spurious, late.ack.spurious_reorder),
                (1, distance),
                "{rules:?}"
            );
            assert_eq!(r.packet_threshold(), threshold, "{rules:?}");
        }
    }

    /// Runs ten rounds, `period` apart from `t0`, over a path that delays every other packet: at a
    /// round's start t a server sends Data packets a = 2k and b = 2k + 1, b is acknowledged alone
    /// at t + 80 ms, an 80 ms sample, and a with b at `t + late`, a frame that takes no sample. A
    /// loss timer due before that fires at its deadline. Returns the `Lost` events as (packet
    /// number, time, dividend), and for each round when a's loss timer was due after the sample,
    /// counted from t, with the spurious losses and the new acknowledgments of the late ACK.
    fn jittered_rounds(
        r: &mut LossRecovery,
        t0: Instant,
        period: Duration,
        late: Duration,
    ) -> (Vec<(u64, Instant, u32)>, Vec<(Duration, u32, u32)>) {
        let mut lost = Vec::new();
        let mut rounds = Vec::new();
        for k in 0..10 {
            let t = t0 + period * k;
            let a = send_one(r, Space::Data, t);
            let b = send_one(r, Space::Data, t);
            let sample = ack(r, Space::Data, &[b..=b], Duration::ZERO, t + 80 * MS);
            assert_eq!(sample.ack.rtt_sample, Some(80 * MS), "round {k}");
            let Some((at, timer)) = r.loss_detection_timer(false) else {
                panic!("round {k}: a should wait for the time threshold");
            };
            assert_eq!(timer, LossTimer::LossTime(Space::Data), "round {k}");
            if at < t + late {
                let outcome = r.on_timeout(at, false, |event| {
                    if let PacketEvent::Lost(p) = event {
                        lost.push((p.pn, at, p.timeout_dividend));
                    }
                });
                assert!(
                    matches!(outcome, TimeoutOutcome::Lost(Space::Data, _)),
                    "round {k}: {outcome:?}"
                );
            }
            let late_ack = ack(r, Space::Data, &[a..=b], Duration::ZERO, t + late);
            assert!(!late_ack.rtt_updated, "round {k}");
            rounds.push((at - t, late_ack.ack.spurious, late_ack.ack.newly_acked));
        }
        (lost, rounds)
    }

    #[test]
    fn on_a_jittered_path_the_adaptive_time_threshold_stops_the_spurious_losses_the_fixed_one_keeps_declaring()
     {
        let t0 = crate::recovery::test_epoch();
        for rules in [LossRecoveryRules::Rfc9002, LossRecoveryRules::Mvfst] {
            for adaptive in [false, true] {
                let case = format!("{rules:?}, adaptive {adaptive}");
                let config = RecoveryConfig {
                    rules,
                    adaptive_time_threshold: adaptive,
                    ..RecoveryConfig::default()
                };
                let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
                let (lost, rounds) = jittered_rounds(&mut r, t0, 200 * MS, 105 * MS);
                let spurious: u32 = rounds.iter().map(|&(_, spurious, _)| spurious).sum();
                if !adaptive {
                    // The smoothed RTT stays at 80 ms, so at 9/8 every round's timer is due at
                    // t + 90 ms, 15 ms before a arrives: it declares a lost with dividend 9, and
                    // a's late ACK proves the loss spurious, round after round.
                    assert_eq!((spurious, r.time_threshold()), (10, (9, 8)), "{case}");
                    let declared: Vec<_> = (0..10u32)
                        .map(|k| (u64::from(2 * k), t0 + (200 * k + 90) * MS, 9))
                        .collect();
                    assert_eq!(lost, declared, "{case}");
                    assert_eq!(rounds, vec![(90 * MS, 1, 0); 10], "{case}");
                    continue;
                }
                // Round 0 declares 0 at 90 ms under 9/8, and its late ACK raises the threshold to
                // 10/8. Round 1's timer is then due at t + 100 ms, 300 ms, and declares 2 under
                // 10/8, whose late ACK raises it to 11/8. From round 2 on a would be lost at
                // t + 110 ms, and its ACK at t + 105 ms newly acknowledges it.
                assert_eq!((spurious, r.time_threshold()), (2, (11, 8)), "{case}");
                assert_eq!(
                    lost,
                    [(0, t0 + 90 * MS, 9), (2, t0 + 300 * MS, 10)],
                    "{case}"
                );
                let mut declared = vec![(110 * MS, 0, 1); 10];
                declared[0] = (90 * MS, 1, 0);
                declared[1] = (100 * MS, 1, 0);
                assert_eq!(rounds, declared, "{case}");
            }
        }
    }

    /// Returns a server's recovery with the adaptive time threshold on and RFC 9002's other
    /// defaults, whose loss timer at 90 ms has declared Data packets 0 and 1, sent at `t0`, lost
    /// by the time threshold of 9/8: the ACK of 2 at 80 ms, the first sample, left them two and
    /// one below the largest acknowledged, under the packet threshold of 3, and 80 ms old.
    fn two_lost_under_nine_eighths(t0: Instant) -> LossRecovery {
        let config = RecoveryConfig {
            adaptive_time_threshold: true,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
        send(&mut r, Space::Data, 3, t0);
        ack(&mut r, Space::Data, &[2..=2], Duration::ZERO, t0 + 80 * MS);
        let mut declared = Vec::new();
        let outcome = r.on_timeout(t0 + 90 * MS, false, |event| {
            if let PacketEvent::Lost(p) = event {
                declared.push((p.pn, p.timeout_dividend));
            }
        });
        assert!(matches!(outcome, TimeoutOutcome::Lost(Space::Data, _)));
        assert_eq!(declared, [(0, 9), (1, 9)]);
        r
    }

    #[test]
    fn one_disproved_time_threshold_raises_it_once_however_many_of_its_losses_prove_spurious() {
        let t0 = crate::recovery::test_epoch();
        // The first frame proves 0's loss spurious and raises 9/8 to 10/8. The second proves 1's
        // loss spurious too, but 1 was declared under 9/8, which the threshold has left.
        let mut r = two_lost_under_nine_eighths(t0);
        let late = ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 95 * MS);
        assert_eq!((late.ack.spurious, late.ack.spurious_timeout), (1, 9));
        assert_eq!(r.time_threshold(), (10, 8));
        let late = ack(&mut r, Space::Data, &[1..=1], Duration::ZERO, t0 + 97 * MS);
        assert_eq!((late.ack.spurious, late.ack.spurious_timeout), (1, 9));
        assert_eq!(r.time_threshold(), (10, 8), "1 was declared under 9/8");

        // One frame that proves both losses spurious raises the threshold once.
        let mut r = two_lost_under_nine_eighths(t0);
        let late = ack(&mut r, Space::Data, &[0..=2], Duration::ZERO, t0 + 95 * MS);
        assert_eq!((late.ack.spurious, late.ack.spurious_timeout), (2, 9));
        assert_eq!(r.time_threshold(), (10, 8));
        // The raise lives in the settings, which neither a new path nor a key discard resets.
        r.reset_for_new_path();
        assert_eq!(r.time_threshold(), (10, 8), "after a new path");
        r.discard_space(Space::Initial, t0 + 96 * MS);
        assert_eq!(r.time_threshold(), (10, 8), "after a key discard");
    }

    #[test]
    fn the_time_threshold_rises_by_an_eighth_of_the_rtt_at_most_to_twice_the_rtt() {
        let t0 = crate::recovery::test_epoch();
        // Rounds every 300 ms whose late ACK comes 180 ms after the sends. Every loss delay a
        // threshold reaches here, 90-160 ms at 9/8 and 90/80, 100-160 ms at 5/4 and 160 ms at 2/1,
        // is under 180 ms, so every round declares a lost and proves the loss spurious. The
        // records outlive 180 ms: they are kept a loss delay and a PTO period, at least
        // 90 + (80 + 1) + 25 ms, and the ACK walk runs before they are pruned. Each case gives the
        // dividend of each round's loss and the threshold the connection ends at, twice the RTT
        // at most.
        for (start, dividends, end) in [
            // Steps of one, an eighth of the RTT, in rounds 0-6, then 16/8 stays.
            ((9, 8), [9, 10, 11, 12, 13, 14, 15, 16, 16, 16], (16, 8)),
            // The same fraction written large steps by ⌊80 / 8⌋ = 10, in the same rounds.
            (
                (90, 80),
                [90, 100, 110, 120, 130, 140, 150, 160, 160, 160],
                (160, 80),
            ),
            // ⌊4 / 8⌋ is 0, so steps of one, a quarter of the RTT, in rounds 0-2.
            ((5, 4), [5, 6, 7, 8, 8, 8, 8, 8, 8, 8], (8, 4)),
            // At the cap from the start: it never rises.
            ((2, 1), [2; 10], (2, 1)),
        ] {
            let config = RecoveryConfig {
                time_threshold: start,
                adaptive_time_threshold: true,
                ..RecoveryConfig::default()
            };
            let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
            let (lost, rounds) = jittered_rounds(&mut r, t0, 300 * MS, 180 * MS);
            let spurious: u32 = rounds.iter().map(|&(_, spurious, _)| spurious).sum();
            assert_eq!((spurious, r.time_threshold()), (10, end), "from {start:?}");
            let declared: Vec<u32> = lost.iter().map(|&(_, _, dividend)| dividend).collect();
            assert_eq!(declared, dividends, "from {start:?}");
        }
    }

    #[test]
    fn the_time_threshold_raise_applies_to_the_loss_detection_of_the_same_ack() {
        let t0 = crate::recovery::test_epoch();
        for adaptive in [false, true] {
            let config = RecoveryConfig {
                adaptive_time_threshold: adaptive,
                ..RecoveryConfig::default()
            };
            let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
            // a = 0 and 1 at `t0`, c = 2 at 15 ms and x = 3 at 30 ms. The ACK of 1 at 80 ms is
            // the first sample, 80 ms, and leaves a waiting for the loss timer at 9/8 of it,
            // 90 ms; c and x are above the largest acknowledged.
            send(&mut r, Space::Data, 2, t0);
            send_one(&mut r, Space::Data, t0 + 15 * MS);
            send_one(&mut r, Space::Data, t0 + 30 * MS);
            ack(&mut r, Space::Data, &[1..=1], Duration::ZERO, t0 + 80 * MS);
            assert_eq!(r.space(Space::Data).loss_time(), Some(t0 + 90 * MS));
            let mut declared = Vec::new();
            let outcome = r.on_timeout(t0 + 90 * MS, false, |event| {
                if let PacketEvent::Lost(p) = event {
                    declared.push((p.pn, p.timeout_dividend));
                }
            });
            assert!(matches!(outcome, TimeoutOutcome::Lost(Space::Data, _)));
            assert_eq!(declared, [(0, 9)], "adaptive {adaptive}");
            // One frame at 110 ms newly acknowledges x, an 80 ms sample that keeps the smoothed
            // RTT at 80 ms, proves a's loss spurious, and leaves c a hole one below the largest
            // acknowledged, 95 ms old.
            let (outcome, lost) = ack_lost(&mut r, Space::Data, &[3..=3, 0..=0], t0 + 110 * MS);
            assert_eq!(outcome.ack.rtt_sample, Some(80 * MS), "adaptive {adaptive}");
            assert_eq!(outcome.ack.spurious, 1, "adaptive {adaptive}");
            if adaptive {
                // As in mvfst, the raise to 10/8 comes before the frame's loss detection: the
                // loss delay is 100 ms, and c waits until 15 + 100 ms.
                assert_eq!(lost, Vec::<u64>::new());
                assert_eq!(r.space(Space::Data).loss_time(), Some(t0 + 115 * MS));
                assert_eq!(r.time_threshold(), (10, 8));
            } else {
                // At 9/8 the loss delay is 90 ms, so c is lost by time.
                assert_eq!(lost, [2]);
                assert_eq!(r.time_threshold(), (9, 8));
            }
        }
    }

    #[test]
    fn a_spurious_loss_by_the_packet_threshold_alone_leaves_the_time_threshold() {
        let t0 = crate::recovery::test_epoch();
        let config = RecoveryConfig {
            packet_threshold: 4,
            adaptive_packet_threshold: true,
            adaptive_time_threshold: true,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
        lose_0_1_2(&mut r, Space::Data, 0, t0);
        // 0 was lost 6 below by the packet threshold alone, 10 ms old against a loss delay of
        // 11.25 ms: its late ACK raises the packet threshold to 7 and reports no dividend, which
        // leaves the time threshold.
        let late = ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 11 * MS);
        let reported = |late: &AckOutcome| {
            let ack = late.ack;
            (ack.spurious, ack.spurious_reorder, ack.spurious_timeout)
        };
        assert_eq!(reported(&late), (1, 6, 0));
        assert_eq!((r.packet_threshold(), r.time_threshold()), (7, (9, 8)));
        // 3, 4 and 5 pass the time threshold alone at 11.25 ms, under 9/8. 3's late ACK raises the
        // time threshold, and the distance 0 it reports leaves the packet threshold.
        let at = r.space(Space::Data).loss_time().unwrap();
        assert_eq!(at, t0 + Duration::from_micros(11_250));
        let TimeoutOutcome::Lost(Space::Data, loss) = r.on_timeout(at, false, |_| {}) else {
            panic!("the loss timer should fire");
        };
        assert_eq!((loss.lost_by_time, loss.lost_by_reorder), (3, 0));
        let late = ack(&mut r, Space::Data, &[3..=3], Duration::ZERO, t0 + 12 * MS);
        assert_eq!(reported(&late), (1, 0, 9));
        assert_eq!((r.packet_threshold(), r.time_threshold()), (7, (10, 8)));
    }

    #[test]
    fn an_ack_of_nothing_new_leaves_loss_detection_to_the_timer() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Data, t0);
        send_one(&mut r, Space::Data, t0 + 10 * MS);
        // The 90 ms sample makes the loss delay 101.25 ms: packet 0 waits for the loss timer.
        ack(&mut r, Space::Data, &[1..=1], Duration::ZERO, t0 + 100 * MS);
        let loss_time = t0 + Duration::from_micros(101_250);
        // As in RFC 9002's pseudocode, an ACK frame that does not newly acknowledge a packet
        // does not run loss detection, even after the loss time.
        let outcome = ack(&mut r, Space::Data, &[1..=1], Duration::ZERO, t0 + 200 * MS);
        assert_eq!(outcome.loss.lost_packets, 0);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((loss_time, LossTimer::LossTime(Space::Data)))
        );
    }

    #[test]
    fn persistent_congestion_resets_min_rtt() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Data, t0);
        ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
        assert_eq!(r.rtt().min(), 100 * MS);
        send_one(&mut r, Space::Data, t0 + 200 * MS);
        send_one(&mut r, Space::Data, t0 + 1500 * MS);
        send_one(&mut r, Space::Data, t0 + 1600 * MS);
        // The 200 ms sample makes smoothed 112.5 ms and rttvar 62.5 ms, so the persistent
        // congestion duration is (112.5 + 250 + 25) * 3 = 1162.5 ms; packets 1 and 2 are lost by
        // time (225 ms) and span 1300 ms.
        let outcome = ack(
            &mut r,
            Space::Data,
            &[3..=3],
            Duration::ZERO,
            t0 + 1800 * MS,
        );
        assert_eq!(outcome.loss.lost_packets, 2);
        assert!(outcome.loss.persistent_congestion);
        assert_eq!(r.rtt().min(), 200 * MS);
    }

    /// Runs the scenario of `persistent_congestion_resets_min_rtt` under `rules`: a server takes a
    /// 100 ms sample and a 200 ms sample, and the ACK of the second declares packets 1 and 2
    /// lost by time across 1300 ms. Returns the recovery and that ACK's outcome.
    fn persistent_congestion_under(
        rules: LossRecoveryRules,
        t0: Instant,
    ) -> (LossRecovery, AckOutcome) {
        let mut r = recovery_under(rules, Side::Server, t0);
        send_one(&mut r, Space::Data, t0);
        ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
        send_one(&mut r, Space::Data, t0 + 200 * MS);
        send_one(&mut r, Space::Data, t0 + 1500 * MS);
        send_one(&mut r, Space::Data, t0 + 1600 * MS);
        let outcome = ack(
            &mut r,
            Space::Data,
            &[3..=3],
            Duration::ZERO,
            t0 + 1800 * MS,
        );
        (r, outcome)
    }

    #[test]
    fn under_mvfst_rules_persistent_congestion_keeps_min_rtt() {
        let t0 = crate::recovery::test_epoch();
        // The 200 ms sample makes smoothed 112.5 ms and rttvar 62.5 ms, and no ACK carries a delay,
        // so the persistent congestion duration is (112.5 + 250 + 0) * 3 = 1087.5 ms; packets 1
        // and 2 are lost by time (225 ms) and span 1300 ms.
        let (r, outcome) = persistent_congestion_under(LossRecoveryRules::Mvfst, t0);
        assert_eq!(outcome.loss.lost_packets, 2);
        assert!(outcome.loss.persistent_congestion);
        // min_rtt moves only with samples: the 100 ms sample is still the smallest.
        assert_eq!(r.rtt().min(), 100 * MS);
    }

    #[test]
    fn after_persistent_congestion_a_later_ack_delay_is_subtracted_against_the_kept_min_rtt_only_under_mvfst_rules()
     {
        let t0 = crate::recovery::test_epoch();
        // Both scenarios leave latest 200 ms, smoothed 112.5 ms and rttvar 62.5 ms; min_rtt is
        // 200 ms under RFC 9002's rules and 100 ms under mvfst's. The next sample is 215 ms with a
        // 20 ms ACK delay; the handshake is not confirmed and 20 ms is below max_ack_delay, so
        // neither rule clamps it.
        for (rules, smoothed, var) in [
            // 215 is not above 200 + 20, so the delay is kept and adjusted = 215: rttvar = (3 *
            // 62.5 + |112.5 - 215|) / 4 = (187.5 + 102.5) / 4 = 72.5, smoothed = (7 * 112.5 +
            // 215) / 8 = 1002.5 / 8 = 125.3125.
            (
                LossRecoveryRules::Rfc9002,
                Duration::from_nanos(125_312_500),
                Duration::from_micros(72_500),
            ),
            // 215 > 100 + 20, so the delay is subtracted and adjusted = 195: rttvar = (187.5 +
            // |112.5 - 195|) / 4 = (187.5 + 82.5) / 4 = 67.5, smoothed = (787.5 + 195) / 8 =
            // 982.5 / 8 = 122.8125.
            (
                LossRecoveryRules::Mvfst,
                Duration::from_nanos(122_812_500),
                Duration::from_micros(67_500),
            ),
        ] {
            let (mut r, outcome) = persistent_congestion_under(rules, t0);
            assert!(outcome.loss.persistent_congestion, "{rules:?}");
            send_one(&mut r, Space::Data, t0 + 1800 * MS);
            assert!(
                ack(&mut r, Space::Data, &[4..=4], 20 * MS, t0 + 2015 * MS).rtt_updated,
                "{rules:?}"
            );
            assert_eq!(r.rtt().latest(), 215 * MS, "{rules:?}");
            assert_eq!(
                (r.rtt().smoothed(), r.rtt().var()),
                (smoothed, var),
                "{rules:?}"
            );
        }
    }

    #[test]
    fn persistent_congestion_lasts_three_ptos_of_the_rules_in_force() {
        let t0 = crate::recovery::test_epoch();
        // As in `persistent_congestion_resets_min_rtt`, with packet 1 sent at 400 ms: the 200 ms
        // sample makes smoothed 112.5 ms and rttvar 62.5 ms, no ACK carries a delay, and packets 1
        // and 2 are lost by time (225 ms) and span 1500 - 400 = 1100 ms.
        for (rules, persistent) in [
            // (112.5 + 250 + 25) * 3 = 1162.5 ms: max_ack_delay counts whatever the space.
            (LossRecoveryRules::Rfc9002, false),
            // (112.5 + 250 + 0) * 3 = 1087.5 ms: mvfst's PTO adds the largest ACK delay seen.
            (LossRecoveryRules::Mvfst, true),
        ] {
            let mut r = recovery_under(rules, Side::Server, t0);
            send_one(&mut r, Space::Data, t0);
            ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
            send_one(&mut r, Space::Data, t0 + 400 * MS);
            send_one(&mut r, Space::Data, t0 + 1500 * MS);
            send_one(&mut r, Space::Data, t0 + 1600 * MS);
            let outcome = ack(
                &mut r,
                Space::Data,
                &[3..=3],
                Duration::ZERO,
                t0 + 1800 * MS,
            );
            assert_eq!(outcome.loss.lost_packets, 2, "{rules:?}");
            assert_eq!(outcome.loss.persistent_congestion, persistent, "{rules:?}");
        }
    }

    #[test]
    fn under_mvfst_rules_packets_sent_before_the_first_rtt_sample_count_toward_persistent_congestion()
     {
        let t0 = crate::recovery::test_epoch();
        // A server with no RTT sample sends Data packet 0 at `t0`, 1 at 1000 ms, and 2, 3 and 4 at
        // 1005, 1008 and 1010 ms. The ACK of 4 at 1060 ms with no ACK Delay gives the first sample,
        // 50 ms. The loss delay is 9/8 * 50 = 56.25 ms, so 2 and 3 are not lost by time, and 0 and
        // 1 are lost by the packet threshold (4 >= 1 + 3), a span of 1000 ms.
        for (rules, pto, persistent) in [
            // The PTO is 50 + 4 * 25 + 25 = 175 ms, so the duration is 525 ms, but both packets
            // were sent before the first sample.
            (LossRecoveryRules::Rfc9002, 175 * MS, false),
            // The PTO is 50 + 4 * 25 + min(0, 25) = 150 ms, so the duration is 450 ms, and mvfst
            // counts packets sent before the first sample.
            (LossRecoveryRules::Mvfst, 150 * MS, true),
        ] {
            let mut r = recovery_under(rules, Side::Server, t0);
            send_one(&mut r, Space::Data, t0);
            for at in [1000, 1005, 1008, 1010] {
                send_one(&mut r, Space::Data, t0 + at * MS);
            }
            let outcome = ack(
                &mut r,
                Space::Data,
                &[4..=4],
                Duration::ZERO,
                t0 + 1060 * MS,
            );
            assert_eq!(
                r.rtt().first_sample_time(),
                Some(t0 + 1060 * MS),
                "{rules:?}"
            );
            assert_eq!(r.unbacked_pto_period(Space::Data), pto, "{rules:?}");
            assert_eq!(outcome.loss.lost_packets, 2, "{rules:?}");
            assert_eq!(outcome.loss.lost_by_reorder, 2, "{rules:?}");
            assert_eq!(outcome.loss.persistent_congestion, persistent, "{rules:?}");
        }
    }

    #[test]
    fn persistent_congestion_needs_an_rtt_sample_and_under_mvfst_rules_an_acknowledgment() {
        let t0 = crate::recovery::test_epoch();
        // The duration after a 100 ms sample, on an acknowledgment and on a loss timer pass.
        for (rules, duration, timer_duration) in [
            // 3 * (100 + 4 * 50 + 25) ms on every pass.
            (LossRecoveryRules::Rfc9002, 975 * MS, Some(975 * MS)),
            // 3 * (100 + 4 * 50 + 0) ms, since no ACK carried a delay, and only on an
            // acknowledgment, as mvfst's loss timer never judges persistent congestion.
            (LossRecoveryRules::Mvfst, 900 * MS, None),
        ] {
            let mut r = recovery_under(rules, Side::Server, t0);
            // Without an RTT sample there is no duration under either rules: mvfst has no PTO for
            // it then, and RFC 9002's rules count no packet sent before the first sample anyway.
            for on_ack in [true, false] {
                assert_eq!(
                    r.loss_params(Space::Data, on_ack).persistent_congestion,
                    None,
                    "{rules:?}, on_ack {on_ack}"
                );
            }
            send_one(&mut r, Space::Data, t0);
            ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
            // After one, an acknowledgment's loss detection has three PTOs.
            assert_eq!(
                r.loss_params(Space::Data, true).persistent_congestion,
                Some(duration),
                "{rules:?}"
            );
            assert_eq!(
                duration,
                3 * r.unbacked_pto_period(Space::Data),
                "{rules:?}"
            );
            assert_eq!(
                r.loss_params(Space::Data, false).persistent_congestion,
                timer_duration,
                "{rules:?}"
            );
        }
    }

    #[test]
    fn under_mvfst_rules_only_data_acknowledgments_establish_persistent_congestion() {
        let t0 = crate::recovery::test_epoch();
        for (space, expected) in [
            (Space::Initial, false),
            (Space::Handshake, false),
            (Space::Data, true),
        ] {
            let mut r = recovery_under(LossRecoveryRules::Mvfst, Side::Client, t0);
            // Three copies sent over 400 ms before the first RTT sample; acknowledging the last
            // with a 10 ms RTT declares the earlier two lost across more than three PTOs.
            send_one(&mut r, space, t0);
            send_one(&mut r, space, t0 + 300 * MS);
            send_one(&mut r, space, t0 + 400 * MS);
            let outcome = ack(&mut r, space, &[2..=2], Duration::ZERO, t0 + 410 * MS);
            assert_eq!(outcome.loss.lost_packets, 2, "{space:?}");
            assert_eq!(outcome.loss.persistent_congestion, expected, "{space:?}");
            assert_eq!(
                r.loss_params(space, true).persistent_congestion.is_some(),
                expected,
                "{space:?}"
            );
        }
    }

    #[test]
    fn the_losses_of_a_loss_timer_pass_establish_persistent_congestion_only_under_rfc_9002_rules() {
        let t0 = crate::recovery::test_epoch();
        let at = |ms: u32| t0 + ms * MS;
        // A time threshold of 16 makes the loss delay 1600 ms, longer than three PTOs, so the
        // losses of one pass can span the duration. A server takes a 100 ms sample, then sends Data
        // packets 1 at 1000 ms, 2 at 2000 ms and 3 at 2010 ms. The ACK frame of 3 at 2110 ms
        // declares nothing: 1 is two numbers below it and 1110 ms old. 1 and 2 are then declared
        // lost by time, a span of 1000 ms with no packet acknowledged between them, either by the
        // loss timer read at 3700 ms or by the ACK frame at 3700 ms of 4, sent at 3600 ms.
        for (rules, pc_duration) in [
            // The ACK of 3 is a second 100 ms sample: smoothed (7 * 100 + 100) / 8 = 100 ms and
            // rttvar (3 * 50 + 0) / 4 = 37.5 ms, so the duration is 3 * (100 + 4 * 37.5 + 25) =
            // 825 ms. The timer pass takes no sample and keeps it; the ACK at 3700 ms takes a third
            // 100 ms sample, rttvar 28.125 ms, which only shortens it, to 712.5 ms.
            (LossRecoveryRules::Rfc9002, 825 * MS),
            // 3 * (100 + 4 * 37.5 + 0) = 750 ms, since no ACK carried a delay, shortened to
            // 637.5 ms by the ACK at 3700 ms.
            (LossRecoveryRules::Mvfst, 750 * MS),
        ] {
            for by_timer in [false, true] {
                let config = RecoveryConfig {
                    rules,
                    time_threshold: (16, 1),
                    ..RecoveryConfig::default()
                };
                let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
                send_one(&mut r, Space::Data, t0);
                ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, at(100));
                for sent in [1000, 2000, 2010] {
                    send_one(&mut r, Space::Data, at(sent));
                }
                let outcome = ack(&mut r, Space::Data, &[3..=3], Duration::ZERO, at(2110));
                assert_eq!(outcome.loss.lost_packets, 0, "{rules:?}");
                assert_eq!(
                    r.loss_params(Space::Data, true).persistent_congestion,
                    Some(pc_duration),
                    "{rules:?}"
                );
                let loss = if by_timer {
                    let outcome = timeout(&mut r, at(3700));
                    let TimeoutOutcome::Lost(Space::Data, loss) = outcome else {
                        panic!("{rules:?}: {outcome:?}");
                    };
                    loss
                } else {
                    send_one(&mut r, Space::Data, at(3600));
                    ack(&mut r, Space::Data, &[4..=4], Duration::ZERO, at(3700)).loss
                };
                assert_eq!(loss.lost_packets, 2, "{rules:?}, by timer {by_timer}");
                // An acknowledgment establishes persistent congestion under both rules. A loss
                // timer pass does so only under RFC 9002's, as its Appendix B.8 does; mvfst's
                // timer path never judges it.
                assert_eq!(
                    loss.persistent_congestion,
                    !by_timer || rules == LossRecoveryRules::Rfc9002,
                    "{rules:?}, by timer {by_timer}"
                );
            }
        }
    }

    #[test]
    fn the_losses_of_a_loss_timer_pass_sent_before_the_first_rtt_sample_never_establish_persistent_congestion()
     {
        let t0 = crate::recovery::test_epoch();
        let at = |ms: u32| t0 + ms * MS;
        // A time threshold of 16 makes the loss delay 16 * 50 = 800 ms after the first sample. A
        // server with no RTT sample sends Data packets 0 at 1000 ms, 1 at 1600 ms and 2 at
        // 1650 ms. The ACK of 2 at 1700 ms gives the first sample, 50 ms, and declares nothing: 0
        // is two numbers below it and 700 ms old. The loss timer then fires at 1000 + 800 =
        // 1800 ms.
        for (rules, pc_duration) in [
            // 3 * (50 + 4 * 25 + 25) = 525 ms.
            (LossRecoveryRules::Rfc9002, 525 * MS),
            // 3 * (50 + 4 * 25 + 0) = 450 ms.
            (LossRecoveryRules::Mvfst, 450 * MS),
        ] {
            let config = RecoveryConfig {
                rules,
                time_threshold: (16, 1),
                ..RecoveryConfig::default()
            };
            let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
            for sent in [1000, 1600, 1650] {
                send_one(&mut r, Space::Data, at(sent));
            }
            let outcome = ack(&mut r, Space::Data, &[2..=2], Duration::ZERO, at(1700));
            assert_eq!(r.rtt().first_sample_time(), Some(at(1700)), "{rules:?}");
            assert_eq!(outcome.loss.lost_packets, 0, "{rules:?}");
            assert_eq!(
                r.loss_detection_timer(false),
                Some((at(1800), LossTimer::LossTime(Space::Data))),
                "{rules:?}"
            );
            assert_eq!(
                r.loss_params(Space::Data, true).persistent_congestion,
                Some(pc_duration),
                "{rules:?}"
            );
            // The timer read at 2500 ms declares 0 and 1 lost by time, a run that spans 600 ms,
            // longer than either duration, with no packet acknowledged between them.
            let outcome = timeout(&mut r, at(2500));
            let TimeoutOutcome::Lost(Space::Data, loss) = outcome else {
                panic!("{rules:?}: {outcome:?}");
            };
            assert_eq!((loss.lost_packets, loss.lost_by_time), (2, 2), "{rules:?}");
            // Under RFC 9002's rules both packets were sent before the first sample, so they count
            // for nothing; under mvfst's a loss timer pass never judges persistent congestion.
            assert!(!loss.persistent_congestion, "{rules:?}");
        }
    }

    #[test]
    fn only_mvfst_rules_reserve_the_buffer_of_acknowledged_intervals_and_only_at_construction() {
        let t0 = crate::recovery::test_epoch();
        for rules in [LossRecoveryRules::Rfc9002, LossRecoveryRules::Mvfst] {
            let mut r = recovery_under(rules, Side::Server, t0);
            // Under RFC 9002's rules nothing is recorded, so nothing is reserved. Under mvfst's the
            // buffer is reserved for eight intervals when the connection is created.
            let reserved = r.acked_intervals_capacity();
            match rules {
                LossRecoveryRules::Rfc9002 => assert_eq!(reserved, 0, "{rules:?}"),
                LossRecoveryRules::Mvfst => assert!(reserved >= 8, "{rules:?}: {reserved}"),
            }
            // An ACK frame of nine ranges, each newly acknowledging an ack-eliciting packet, holds
            // more intervals than the buffer, which does not grow.
            send(&mut r, Space::Data, 20, t0);
            let ranges = [19, 17, 15, 13, 11, 9, 7, 5, 1].map(|pn| pn..=pn);
            ack(&mut r, Space::Data, &ranges, Duration::ZERO, t0 + 100 * MS);
            assert_eq!(r.acked_intervals_capacity(), reserved, "{rules:?}");
        }
    }

    #[test]
    fn under_mvfst_rules_only_a_packet_the_same_ack_acknowledges_inside_the_span_prevents_persistent_congestion()
     {
        let t0 = crate::recovery::test_epoch();
        // A server takes a 100 ms sample at 100 ms, then sends Data packets 1 at 1000 ms, 2 at
        // 1010 ms, 3 at 2000 ms, and 4, 5 and 6 at 2040, 2045 and 2050 ms. The last ACK frame, at
        // 2150 ms, acknowledges 6. Every sample is 100 ms, so the loss delay is 9/8 * 100 =
        // 112.5 ms: that frame declares 1 and 3 lost, and not 4, sent 110 ms before it. Their span,
        // from 1000 to 2000 ms, is longer than three PTOs under either rules, which is at most
        // 3 * (100 + 4 * 50 + 25) = 975 ms.
        for (rules, earlier, same) in [
            // 2, acknowledged by either frame, lies between 1 and 3.
            (LossRecoveryRules::Rfc9002, false, false),
            // Only the frame that declares the losses breaks their span, when it acknowledges 2.
            (LossRecoveryRules::Mvfst, true, false),
        ] {
            for (early_ack, persistent) in [(true, earlier), (false, same)] {
                let mut r = recovery_under(rules, Side::Server, t0);
                send_one(&mut r, Space::Data, t0);
                ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
                for at in [1000, 1010] {
                    send_one(&mut r, Space::Data, t0 + at * MS);
                }
                if early_ack {
                    // An ACK frame of 2 at 1110 ms: 1 is one number below it and 110 ms old, so
                    // it is not lost.
                    let outcome = ack(
                        &mut r,
                        Space::Data,
                        &[2..=2],
                        Duration::ZERO,
                        t0 + 1110 * MS,
                    );
                    assert_eq!(outcome.loss.lost_packets, 0, "{rules:?}");
                }
                for at in [2000, 2040, 2045, 2050] {
                    send_one(&mut r, Space::Data, t0 + at * MS);
                }
                let ranges: &[RangeInclusive<u64>] =
                    if early_ack { &[6..=6] } else { &[6..=6, 2..=2] };
                let outcome = ack(&mut r, Space::Data, ranges, Duration::ZERO, t0 + 2150 * MS);
                assert_eq!(
                    outcome.loss.lost_packets, 2,
                    "{rules:?}, early ACK {early_ack}"
                );
                assert_eq!(
                    outcome.loss.persistent_congestion, persistent,
                    "{rules:?}, early ACK {early_ack}"
                );
            }
        }
    }

    #[test]
    fn resetting_the_rtt_forgets_every_sample() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Data, t0);
        ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
        assert_eq!(r.rtt().smoothed(), 100 * MS);
        r.reset_for_new_path();
        let initial = RecoveryConfig::default().initial_rtt;
        assert_eq!(r.rtt().smoothed(), initial);
        assert_eq!(r.rtt().var(), initial / 2);
        assert_eq!(r.rtt().min(), Duration::ZERO);
        assert_eq!(r.rtt().first_sample_time(), None);
    }

    #[test]
    fn the_pto_is_the_earliest_space_with_max_ack_delay_only_for_confirmed_data() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        // smoothed 100 ms, rttvar 50 ms: the base PTO period is 300 ms. The only packet sent is
        // acknowledged.
        assert_eq!(r.loss_detection_timer(false), None);
        send_one(&mut r, Space::Data, t0 + 110 * MS);
        // Application Data is not armed before the handshake is confirmed.
        assert_eq!(r.loss_detection_timer(false), None);
        send_one(&mut r, Space::Handshake, t0 + 150 * MS);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 450 * MS, LossTimer::Pto(Space::Handshake)))
        );
        r.set_handshake_confirmed();
        // 110 + 300 + 25 (max_ack_delay) is earlier than 450.
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 435 * MS, LossTimer::Pto(Space::Data)))
        );
    }

    #[test]
    fn under_mvfst_rules_the_pto_is_the_same_in_every_space_and_application_data_waits_for_confirmation()
     {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_under(LossRecoveryRules::Mvfst, Side::Server, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        // smoothed 100 ms, rttvar 50 ms and no ACK delay seen: the period is 300 ms in every space.
        assert_eq!(r.loss_detection_timer(false), None);
        send_one(&mut r, Space::Data, t0 + 110 * MS);
        // Application Data is not armed before the handshake is confirmed.
        assert_eq!(r.loss_detection_timer(false), None);
        send_one(&mut r, Space::Handshake, t0 + 150 * MS);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 450 * MS, LossTimer::Pto(Space::Handshake)))
        );
        r.set_handshake_confirmed();
        // 110 + 300, with no max_ack_delay, is earlier than 450.
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 410 * MS, LossTimer::Pto(Space::Data)))
        );
    }

    /// Returns the PTO periods without backoff of the Initial, Handshake and Application Data
    /// spaces.
    fn unbacked_ptos(r: &LossRecovery) -> [Duration; 3] {
        Space::ALL.map(|space| r.unbacked_pto_period(space))
    }

    /// Returns a client's loss recovery under `rules` with an initial RTT of 20 ms.
    fn initial_rtt_of_20_ms(rules: LossRecoveryRules, t0: Instant) -> LossRecovery {
        let config = RecoveryConfig {
            initial_rtt: 20 * MS,
            rules,
            ..RecoveryConfig::default()
        };
        LossRecovery::new(config, Side::Client, t0, [0, 0, 0]).unwrap()
    }

    #[test]
    fn before_the_first_rtt_sample_the_pto_is_two_initial_rtts_under_mvfst_rules() {
        let t0 = crate::recovery::test_epoch();
        let mut r = initial_rtt_of_20_ms(LossRecoveryRules::Mvfst, t0);
        // 2 * 20 ms, the same in every space.
        assert_eq!(unbacked_ptos(&r), [40 * MS; 3]);
        send_one(&mut r, Space::Initial, t0);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 40 * MS, LossTimer::Pto(Space::Initial)))
        );
    }

    #[test]
    fn before_the_first_rtt_sample_the_pto_is_three_initial_rtts_under_rfc_9002_rules() {
        let t0 = crate::recovery::test_epoch();
        let mut r = initial_rtt_of_20_ms(LossRecoveryRules::Rfc9002, t0);
        // smoothed 20 ms + 4 * rttvar 10 ms = 60 ms; Application Data adds the 25 ms
        // max_ack_delay.
        assert_eq!(unbacked_ptos(&r), [60 * MS, 60 * MS, 85 * MS]);
        send_one(&mut r, Space::Initial, t0);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 60 * MS, LossTimer::Pto(Space::Initial)))
        );
    }

    #[test]
    fn before_the_first_rtt_sample_the_pto_is_at_least_the_granularity() {
        let t0 = crate::recovery::test_epoch();
        let us = Duration::from_micros;
        // The PTO periods without backoff at initial RTTs of 501 µs and 1 µs, then after a zero
        // RTT sample at 1 µs.
        for (rules, at_501_us, at_1_us, after_zero) in [
            // smoothed + max(4 * rttvar, 1 ms), and Application Data adds the 25 ms max_ack_delay:
            // 501 µs + max(1002 µs, 1 ms) and 1 µs + max(2 µs, 1 ms), then 0 + max(0, 1 ms).
            (
                LossRecoveryRules::Rfc9002,
                [us(1503), us(1503), us(26_503)],
                [us(1001), us(1001), us(26_001)],
                [MS, MS, 26 * MS],
            ),
            // Two initial RTTs, but at least the 1 ms granularity, as RFC 9002 requires of the
            // PTO: 1002 µs, and 1 ms rather than 2 µs. A zero smoothed RTT counts as no sample.
            (LossRecoveryRules::Mvfst, [us(1002); 3], [MS; 3], [MS; 3]),
        ] {
            let config = |initial_rtt| RecoveryConfig {
                initial_rtt,
                rules,
                ..RecoveryConfig::default()
            };
            let r = LossRecovery::new(config(us(501)), Side::Client, t0, [0, 0, 0]).unwrap();
            assert_eq!(unbacked_ptos(&r), at_501_us, "{rules:?}");
            let mut r = LossRecovery::new(config(us(1)), Side::Client, t0, [0, 0, 0]).unwrap();
            assert_eq!(unbacked_ptos(&r), at_1_us, "{rules:?}");
            send_one(&mut r, Space::Initial, t0);
            assert_eq!(
                r.loss_detection_timer(false),
                Some((t0 + at_1_us[0], LossTimer::Pto(Space::Initial))),
                "{rules:?}"
            );
            // A packet acknowledged at the instant it was sent gives a zero sample: smoothed 0 and
            // rttvar 0.
            assert!(
                ack(&mut r, Space::Initial, &[0..=0], Duration::ZERO, t0).rtt_updated,
                "{rules:?}"
            );
            assert_eq!(r.rtt().smoothed(), Duration::ZERO, "{rules:?}");
            assert_eq!(unbacked_ptos(&r), after_zero, "{rules:?}");
        }
    }

    /// Returns a server's loss recovery under `rules`, the peer's max_ack_delay at 20 ms, after a
    /// first RTT sample of 1 ms from a Handshake ACK whose ACK Delay is `ack_delay`: smoothed
    /// 1 ms and rttvar 0.5 ms, since the first sample ignores the delay.
    fn first_handshake_sample_of_1_ms(
        rules: LossRecoveryRules,
        ack_delay: Duration,
        t0: Instant,
    ) -> LossRecovery {
        let mut r = recovery_under(rules, Side::Server, t0);
        r.set_peer_max_ack_delay(20 * MS);
        send_one(&mut r, Space::Handshake, t0);
        assert!(ack(&mut r, Space::Handshake, &[0..=0], ack_delay, t0 + MS).rtt_updated);
        r
    }

    #[test]
    fn under_mvfst_rules_the_pto_adds_the_largest_ack_delay_seen_below_max_ack_delay() {
        let t0 = crate::recovery::test_epoch();
        // The first sample's ACK carries a 5 ms delay. A Handshake packet sent at 2 ms then has
        // its PTO one Handshake period later.
        for (rules, ptos, fires) in [
            // 1 + max(4 * 0.5, 1) = 3 ms; Application Data adds max_ack_delay, 23 ms.
            (
                LossRecoveryRules::Rfc9002,
                [3 * MS, 3 * MS, 23 * MS],
                t0 + 5 * MS,
            ),
            // 1 + 4 * 0.5 + min(5, 20) = 8 ms in every space.
            (LossRecoveryRules::Mvfst, [8 * MS; 3], t0 + 10 * MS),
        ] {
            let mut r = first_handshake_sample_of_1_ms(rules, 5 * MS, t0);
            assert_eq!(unbacked_ptos(&r), ptos, "{rules:?}");
            send_one(&mut r, Space::Handshake, t0 + 2 * MS);
            assert_eq!(
                r.loss_detection_timer(false),
                Some((fires, LossTimer::Pto(Space::Handshake))),
                "{rules:?}"
            );
        }
    }

    #[test]
    fn under_mvfst_rules_the_pto_bounds_the_largest_ack_delay_seen_by_max_ack_delay() {
        let t0 = crate::recovery::test_epoch();
        // The first sample's ACK carries a 20 s delay: 1 + 4 * 0.5 + min(20 s, 20 ms) = 23 ms in
        // every space.
        let mut r = first_handshake_sample_of_1_ms(LossRecoveryRules::Mvfst, 20_000 * MS, t0);
        assert_eq!(unbacked_ptos(&r), [23 * MS; 3]);
        send_one(&mut r, Space::Handshake, t0 + 2 * MS);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 25 * MS, LossTimer::Pto(Space::Handshake)))
        );
    }

    #[test]
    fn under_mvfst_rules_the_largest_ack_delay_seen_never_decreases_and_survives_a_path_change() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_under(LossRecoveryRules::Mvfst, Side::Server, t0);
        send_one(&mut r, Space::Data, t0);
        assert!(ack(&mut r, Space::Data, &[0..=0], 5 * MS, t0 + 100 * MS).rtt_updated);
        // The first sample, smoothed 100 ms and rttvar 50 ms, with a 5 ms delay: 100 + 200 +
        // min(5, 25) = 305 ms.
        assert_eq!(unbacked_ptos(&r), [305 * MS; 3]);
        send_one(&mut r, Space::Data, t0 + 100 * MS);
        assert!(ack(&mut r, Space::Data, &[1..=1], 3 * MS, t0 + 200 * MS).rtt_updated);
        // 100 is not above min_rtt 100 + 3, so the delay is not subtracted: smoothed 100 ms,
        // rttvar (3 * 50 + 0) / 4 = 37.5 ms. The 3 ms delay leaves the largest seen at 5 ms:
        // 100 + 150 + 5 = 255 ms.
        assert_eq!(unbacked_ptos(&r), [255 * MS; 3]);
        r.reset_for_new_path();
        // Two initial RTTs of 333 ms until the new path's first sample.
        assert_eq!(unbacked_ptos(&r), [666 * MS; 3]);
        send_one(&mut r, Space::Data, t0 + 300 * MS);
        assert!(ack(&mut r, Space::Data, &[2..=2], Duration::ZERO, t0 + 400 * MS).rtt_updated);
        // The new path's first sample, smoothed 100 ms and rttvar 50 ms, without delay; the 5 ms
        // seen on the old path still counts: 100 + 200 + 5 = 305 ms.
        assert_eq!(unbacked_ptos(&r), [305 * MS; 3]);
    }

    #[test]
    fn an_ack_delay_beyond_a_thousand_seconds_counts_as_zero_for_the_largest_seen() {
        let t0 = crate::recovery::test_epoch();
        // The first sample is smoothed 100 ms and rttvar 50 ms, and its ACK's delay is seen as mvfst
        // decodes it.
        for (ack_delay, ptos) in [
            // Above 1,000 s, the delay counts as 0: 100 + 200 = 300 ms.
            (Duration::from_secs(1001), [300 * MS; 3]),
            // 1,000 s itself counts, bounded by max_ack_delay: 100 + 200 + 25 = 325 ms.
            (Duration::from_secs(1000), [325 * MS; 3]),
        ] {
            let mut r = recovery_under(LossRecoveryRules::Mvfst, Side::Server, t0);
            send_one(&mut r, Space::Data, t0);
            assert!(ack(&mut r, Space::Data, &[0..=0], ack_delay, t0 + 100 * MS).rtt_updated);
            assert_eq!(unbacked_ptos(&r), ptos, "{ack_delay:?}");
        }
    }

    #[test]
    fn only_an_rtt_sample_raises_the_largest_ack_delay_seen() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_under(LossRecoveryRules::Mvfst, Side::Server, t0);
        send_one(&mut r, Space::Data, t0);
        ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0 + 100 * MS);
        // smoothed 100 ms, rttvar 50 ms and no delay seen: 300 ms.
        assert_eq!(unbacked_ptos(&r), [300 * MS; 3]);
        // A repeated ACK newly acknowledges nothing, so it gives no sample, and its 30 ms delay
        // is not seen.
        assert!(!ack(&mut r, Space::Data, &[0..=0], 30 * MS, t0 + 150 * MS).rtt_updated);
        assert_eq!(unbacked_ptos(&r), [300 * MS; 3]);
    }

    #[test]
    fn under_mvfst_rules_the_pto_after_an_rtt_sample_has_no_granularity_floor() {
        let t0 = crate::recovery::test_epoch();
        for rules in [LossRecoveryRules::Rfc9002, LossRecoveryRules::Mvfst] {
            let mut r = recovery_under(rules, Side::Server, t0);
            // Twenty 50 ms samples without ACK delay: the first makes rttvar 25 ms and each later
            // one multiplies it by 3/4, so 4 * rttvar is 4 * 25 * 0.75^19 ms, about 0.42 ms.
            for i in 0..20_u32 {
                let sent = t0 + i * 100 * MS;
                send_one(&mut r, Space::Handshake, sent);
                let pn = u64::from(i);
                assert!(
                    ack(
                        &mut r,
                        Space::Handshake,
                        &[pn..=pn],
                        Duration::ZERO,
                        sent + 50 * MS
                    )
                    .rtt_updated
                );
            }
            let rtt = *r.rtt();
            assert_eq!(rtt.smoothed(), 50 * MS, "{rules:?}");
            assert!(4 * rtt.var() < MS, "{rules:?}: {:?}", rtt.var());
            let pto = match rules {
                // The 1 ms granularity floors the variation term.
                LossRecoveryRules::Rfc9002 => rtt.smoothed() + MS,
                // No floor, and no delay seen.
                LossRecoveryRules::Mvfst => rtt.smoothed() + 4 * rtt.var(),
            };
            assert_eq!(r.unbacked_pto_period(Space::Handshake), pto, "{rules:?}");
        }
    }

    #[test]
    fn under_mvfst_rules_a_zero_smoothed_rtt_gives_the_pto_of_two_initial_rtts() {
        let t0 = crate::recovery::test_epoch();
        // A packet acknowledged at the instant it was sent, as on a stopped clock, gives a zero
        // sample: smoothed 0 and rttvar 0.
        for (rules, ptos) in [
            // max(4 * 0, 1) = 1 ms; Application Data adds the 25 ms max_ack_delay.
            (LossRecoveryRules::Rfc9002, [MS, MS, 26 * MS]),
            // A zero smoothed RTT counts as no sample: 2 * 333 ms, never a zero period.
            (LossRecoveryRules::Mvfst, [666 * MS; 3]),
        ] {
            let mut r = recovery_under(rules, Side::Server, t0);
            send_one(&mut r, Space::Data, t0);
            assert!(ack(&mut r, Space::Data, &[0..=0], Duration::ZERO, t0).rtt_updated);
            assert_eq!(r.rtt().smoothed(), Duration::ZERO, "{rules:?}");
            assert_eq!(unbacked_ptos(&r), ptos, "{rules:?}");
        }
    }

    #[test]
    fn a_pending_loss_time_takes_precedence_over_the_pto() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Handshake, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        send_one(&mut r, Space::Data, t0 + 250 * MS);
        send_one(&mut r, Space::Data, t0 + 260 * MS);
        ack(&mut r, Space::Data, &[1..=1], Duration::ZERO, t0 + 330 * MS);
        // The 70 ms sample: smoothed 96.25 ms, rttvar 45 ms. The Handshake PTO is at 276.25 ms,
        // but Data packet 0 passes the 108.28125 ms time threshold at 358.28125 ms.
        assert_eq!(
            r.loss_detection_timer(false),
            Some((
                t0 + Duration::from_nanos(358_281_250),
                LossTimer::LossTime(Space::Data)
            ))
        );
    }

    #[test]
    fn no_pto_is_armed_at_the_anti_amplification_limit() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Initial, t0);
        assert!(r.loss_detection_timer(false).is_some());
        assert_eq!(r.loss_detection_timer(true), None);
    }

    fn timeout(r: &mut LossRecovery, now: Instant) -> TimeoutOutcome {
        r.on_timeout(now, false, |_| {})
    }

    #[test]
    fn pto_expiry_doubles_the_period_and_owes_probes() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        send_one(&mut r, Space::Handshake, t0 + 100 * MS);
        send_one(&mut r, Space::Initial, t0 + 150 * MS);
        // Base PTO period 300 ms: Handshake at 400, Initial at 450.
        assert_eq!(timeout(&mut r, t0 + 399 * MS), TimeoutOutcome::None);
        assert_eq!(r.pto_count(), 0);
        assert_eq!(
            timeout(&mut r, t0 + 400 * MS),
            TimeoutOutcome::Probe(Space::Handshake)
        );
        assert_eq!(r.pto_count(), 1);
        // Two probes in the expired space, one in the other space with data in flight.
        assert_eq!(r.probes_due(Space::Handshake), 2);
        assert_eq!(r.probes_due(Space::Initial), 1);
        assert_eq!(r.probes_due(Space::Data), 0);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 700 * MS, LossTimer::Pto(Space::Handshake)))
        );
        assert_eq!(
            timeout(&mut r, t0 + 700 * MS),
            TimeoutOutcome::Probe(Space::Handshake)
        );
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 1300 * MS, LossTimer::Pto(Space::Handshake)))
        );
        // max_ack_delay backs off too.
        assert_eq!(r.pto_period(Space::Data), 1300 * MS);
    }

    #[test]
    fn under_mvfst_rules_pto_expiry_doubles_the_period_without_max_ack_delay() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery_under(LossRecoveryRules::Mvfst, Side::Server, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        send_one(&mut r, Space::Handshake, t0 + 100 * MS);
        send_one(&mut r, Space::Initial, t0 + 150 * MS);
        // smoothed 100 ms, rttvar 50 ms and no ACK delay seen: the period is 300 ms in every
        // space. Handshake at 400, Initial at 450.
        assert_eq!(timeout(&mut r, t0 + 399 * MS), TimeoutOutcome::None);
        assert_eq!(
            timeout(&mut r, t0 + 400 * MS),
            TimeoutOutcome::Probe(Space::Handshake)
        );
        assert_eq!(r.probes_due(Space::Handshake), 2);
        assert_eq!(r.probes_due(Space::Initial), 1);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 700 * MS, LossTimer::Pto(Space::Handshake)))
        );
        assert_eq!(
            timeout(&mut r, t0 + 700 * MS),
            TimeoutOutcome::Probe(Space::Handshake)
        );
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 1300 * MS, LossTimer::Pto(Space::Handshake)))
        );
        // 300 * 4, with no max_ack_delay in Application Data either.
        assert_eq!(r.pto_period(Space::Data), 1200 * MS);
    }

    #[test]
    fn the_loss_timer_declares_packets_lost_by_time() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        send_one(&mut r, Space::Data, t0 + 250 * MS);
        send_one(&mut r, Space::Data, t0 + 260 * MS);
        ack(&mut r, Space::Data, &[1..=1], Duration::ZERO, t0 + 330 * MS);
        // Data packet 0 passes the 108.28125 ms time threshold at 358.28125 ms.
        let at = t0 + Duration::from_nanos(358_281_250);
        let mut lost = Vec::new();
        assert_eq!(
            r.on_timeout(at - Duration::from_nanos(1), false, |_| {}),
            TimeoutOutcome::None
        );
        let outcome = r.on_timeout(at, false, |e| {
            if let PacketEvent::Lost(p) = e {
                lost.push(p.pn);
            }
        });
        let TimeoutOutcome::Lost(Space::Data, summary) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(summary.lost_packets, 1);
        assert_eq!(lost, [0]);
        assert_eq!(r.pto_count(), 0);
        assert_eq!(r.loss_detection_timer(false), None);
    }

    #[test]
    fn the_anti_deadlock_timer_restarts_when_the_loss_timer_fires() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Client, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        send_one(&mut r, Space::Initial, t0 + 200 * MS);
        send_one(&mut r, Space::Initial, t0 + 210 * MS);
        ack(
            &mut r,
            Space::Initial,
            &[2..=2],
            Duration::ZERO,
            t0 + 310 * MS,
        );
        // Packet 1 passes the 112.5 ms time threshold at 312.5 ms, and bytes in flight fall to 0.
        let at = t0 + Duration::from_micros(312_500);
        assert!(matches!(
            timeout(&mut r, at),
            TimeoutOutcome::Lost(Space::Initial, _)
        ));
        // RFC 9002's pseudocode rearms the timer then, so the probe runs a PTO (250 ms) from it.
        assert_eq!(
            r.loss_detection_timer(false),
            Some((at + 250 * MS, LossTimer::Pto(Space::Initial)))
        );
    }

    #[test]
    fn acks_reset_the_backoff_once_the_peer_validated_the_address() {
        let t0 = crate::recovery::test_epoch();
        let second = t0 + Duration::from_millis(999);
        // Every packet is ack-eliciting, so both rules reset the backoff alike. The first PTO,
        // 999 ms under RFC 9002's rules and 666 ms under mvfst's, has expired by `second`.
        for rules in [LossRecoveryRules::Rfc9002, LossRecoveryRules::Mvfst] {
            // A server's address is validated by the client from the start.
            let mut server = recovery_under(rules, Side::Server, t0);
            send_one(&mut server, Space::Initial, t0);
            assert_eq!(
                timeout(&mut server, second),
                TimeoutOutcome::Probe(Space::Initial),
                "{rules:?}"
            );
            send_one(&mut server, Space::Initial, second);
            ack(
                &mut server,
                Space::Initial,
                &[0..=0],
                Duration::ZERO,
                second + 10 * MS,
            );
            assert_eq!(server.pto_count(), 0, "{rules:?}");

            // A client keeps the backoff until a Handshake packet is acknowledged.
            let mut client = recovery_under(rules, Side::Client, t0);
            send_one(&mut client, Space::Initial, t0);
            assert_eq!(
                timeout(&mut client, second),
                TimeoutOutcome::Probe(Space::Initial),
                "{rules:?}"
            );
            send_one(&mut client, Space::Initial, second);
            ack(
                &mut client,
                Space::Initial,
                &[0..=1],
                Duration::ZERO,
                second + 100 * MS,
            );
            assert_eq!(client.pto_count(), 1, "{rules:?}");
            send_one(&mut client, Space::Handshake, second + 100 * MS);
            ack(
                &mut client,
                Space::Handshake,
                &[0..=0],
                Duration::ZERO,
                second + 200 * MS,
            );
            assert_eq!(client.pto_count(), 0, "{rules:?}");
        }
    }

    #[test]
    fn an_ack_of_nothing_new_keeps_the_backoff() {
        let t0 = crate::recovery::test_epoch();
        let second = t0 + Duration::from_millis(999);
        for rules in [LossRecoveryRules::Rfc9002, LossRecoveryRules::Mvfst] {
            let mut server = recovery_under(rules, Side::Server, t0);
            send_one(&mut server, Space::Initial, t0);
            send_one(&mut server, Space::Initial, t0);
            ack(
                &mut server,
                Space::Initial,
                &[0..=0],
                Duration::ZERO,
                t0 + 10 * MS,
            );
            // Base PTO 30 ms after the 10 ms sample under both rules: 10 + 4 * 5, with no ACK
            // Delay seen.
            assert_eq!(
                timeout(&mut server, t0 + 30 * MS),
                TimeoutOutcome::Probe(Space::Initial),
                "{rules:?}"
            );
            ack(
                &mut server,
                Space::Initial,
                &[0..=0],
                Duration::ZERO,
                second,
            );
            assert_eq!(server.pto_count(), 1, "{rules:?}");
        }
    }

    #[test]
    fn under_mvfst_rules_an_acknowledgment_of_only_ack_only_packets_keeps_the_pto_backoff() {
        let t0 = crate::recovery::test_epoch();
        // A server's ack-eliciting Data packet 0, sent at `t0` after handshake confirmation, has
        // its PTO before any sample at 333 + 4 * 166.5 + 25 = 1024 ms under RFC 9002's rules and
        // at 2 * 333 = 666 ms under mvfst's. Each case gives that PTO and the backoff after an ACK
        // of only ACK-only packet 1, sent at the expiry.
        for (rules, pto, after_ack_only) in [
            // Any newly acknowledged packet resets the backoff.
            (LossRecoveryRules::Rfc9002, 1024 * MS, 0),
            // Only a newly acknowledged ack-eliciting packet does.
            (LossRecoveryRules::Mvfst, 666 * MS, 1),
        ] {
            let mut r = recovery_under(rules, Side::Server, t0);
            r.set_handshake_confirmed();
            send_one(&mut r, Space::Data, t0);
            assert_eq!(
                timeout(&mut r, t0 + pto),
                TimeoutOutcome::Probe(Space::Data),
                "{rules:?}"
            );
            assert_eq!(r.pto_count(), 1, "{rules:?}");
            r.on_packet_sent(Space::Data, 1, t0 + pto, 50, SentFlags::empty(), 1)
                .unwrap();
            let outcome = ack(
                &mut r,
                Space::Data,
                &[1..=1],
                Duration::ZERO,
                t0 + pto + 10 * MS,
            );
            assert_eq!(outcome.ack.newly_acked, 1, "{rules:?}");
            assert_eq!(r.pto_count(), after_ack_only, "{rules:?}");
            if rules == LossRecoveryRules::Mvfst {
                // A later ACK newly acknowledges the ack-eliciting 0, which resets it.
                ack(
                    &mut r,
                    Space::Data,
                    &[0..=1],
                    Duration::ZERO,
                    t0 + pto + 20 * MS,
                );
                assert_eq!(r.pto_count(), 0);
            }
        }
    }

    #[test]
    fn a_client_probes_with_nothing_in_flight_until_the_server_validated_it() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Client, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        // The only packet is acknowledged, but the server may be blocked by its amplification
        // limit: the PTO runs from the last timer event, the ACK at 100 ms.
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 400 * MS, LossTimer::Pto(Space::Initial)))
        );
        r.set_handshake_keys();
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 400 * MS, LossTimer::Pto(Space::Handshake)))
        );
        assert_eq!(
            timeout(&mut r, t0 + 400 * MS),
            TimeoutOutcome::Probe(Space::Handshake)
        );
        assert_eq!(r.probes_due(Space::Handshake), 2);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 1000 * MS, LossTimer::Pto(Space::Handshake)))
        );
        r.set_handshake_confirmed();
        assert_eq!(r.loss_detection_timer(false), None);
    }

    #[test]
    fn a_client_arms_handshake_pto_when_only_0rtt_data_is_in_flight() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Client, t0);
        // Client sends an Initial and a 0-RTT packet (in the Data space). The Initial is
        // acknowledged, then discarded, leaving only the 0-RTT packet in flight before
        // confirmation.
        send_one(&mut r, Space::Initial, t0);
        send_one(&mut r, Space::Data, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        // Before Handshake keys exist, the client probes Initial despite 0-RTT being in flight.
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 400 * MS, LossTimer::Pto(Space::Initial)))
        );
        r.set_handshake_keys();
        r.discard_space(Space::Initial, t0 + 105 * MS);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 405 * MS, LossTimer::Pto(Space::Handshake)))
        );
        assert_eq!(
            timeout(&mut r, t0 + 405 * MS),
            TimeoutOutcome::Probe(Space::Handshake)
        );
        assert_eq!(r.probes_due(Space::Handshake), 2);
        assert_eq!(r.probes_due(Space::Data), 1);
        // Even after a Handshake packet is acknowledged, Handshake PTO stays armed while 0-RTT
        // data remains in flight before confirmation so a lost Finished can still be resent.
        send_one(&mut r, Space::Handshake, t0 + 405 * MS);
        ack(
            &mut r,
            Space::Handshake,
            &[0..=0],
            Duration::ZERO,
            t0 + 415 * MS,
        );
        let hs_pto = r.pto_period(Space::Handshake);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 415 * MS + hs_pto, LossTimer::Pto(Space::Handshake)))
        );
        // Once the handshake is confirmed, the Data PTO takes over for the 0-RTT packet.
        r.set_handshake_confirmed();
        let data_pto = r.pto_period(Space::Data);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + data_pto, LossTimer::Pto(Space::Data)))
        );

        // After a Handshake ACK with Data space empty, an unconfirmed client disarms PTO.
        let mut r2 = recovery(Side::Client, t0);
        r2.set_handshake_keys();
        send_one(&mut r2, Space::Handshake, t0);
        ack(
            &mut r2,
            Space::Handshake,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        assert_eq!(r2.loss_detection_timer(false), None);
    }

    #[test]
    fn each_sealed_ack_eliciting_packet_pays_one_probe() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send_one(&mut r, Space::Initial, t0);
        send_one(&mut r, Space::Handshake, t0);
        let pto = t0 + Duration::from_millis(999);
        assert_eq!(timeout(&mut r, pto), TimeoutOutcome::Probe(Space::Initial));
        assert_eq!(
            (r.probes_due(Space::Initial), r.probes_due(Space::Handshake)),
            (2, 1)
        );
        // An ACK-only packet is not a probe.
        r.on_packet_sent(Space::Initial, 1, pto, 50, SentFlags::empty(), 1)
            .unwrap();
        assert_eq!(r.probes_due(Space::Initial), 2);
        send_one(&mut r, Space::Initial, pto);
        assert_eq!(r.probes_due(Space::Initial), 1);
        send_one(&mut r, Space::Initial, pto);
        send_one(&mut r, Space::Initial, pto);
        assert_eq!(r.probes_due(Space::Initial), 0);
        assert_eq!(r.probes_due(Space::Handshake), 1);
        send_one(&mut r, Space::Handshake, pto);
        assert_eq!(r.probes_due(Space::Handshake), 0);
    }

    #[test]
    fn an_in_flight_packet_restarts_the_anti_deadlock_timer() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Client, t0);
        send_one(&mut r, Space::Initial, t0);
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 100 * MS,
        );
        // A PADDING-only datagram counts in flight but is not ack-eliciting.
        r.on_packet_sent(
            Space::Initial,
            1,
            t0 + 200 * MS,
            1200,
            SentFlags::IN_FLIGHT,
            1,
        )
        .unwrap();
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 500 * MS, LossTimer::Pto(Space::Initial)))
        );
    }

    #[test]
    fn discarding_a_space_drops_its_packets_and_resets_the_backoff() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send(&mut r, Space::Initial, 2, t0);
        send_one(&mut r, Space::Handshake, t0 + 10 * MS);
        let pto = t0 + Duration::from_millis(999);
        assert_eq!(timeout(&mut r, pto), TimeoutOutcome::Probe(Space::Initial));
        assert_eq!(r.discard_space(Space::Initial, pto), 2400);
        assert_eq!(r.space(Space::Initial).bytes_in_flight(), 0);
        assert_eq!(r.space(Space::Initial).tracked(), 0);
        assert_eq!(r.pto_count(), 0);
        assert_eq!(r.probes_due(Space::Initial), 0);
        assert_eq!(r.probes_due(Space::Handshake), 1);
        assert_eq!(
            r.loss_detection_timer(false),
            Some((t0 + 1009 * MS, LossTimer::Pto(Space::Handshake)))
        );
    }

    #[test]
    fn dropped_datagrams_lose_their_packets_in_every_space() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        // Datagram 7 coalesces Initial 0 and Handshake 0; datagram 8 carries Handshake 1.
        r.on_packet_sent(Space::Initial, 0, t0, 600, ELICITING, 7)
            .unwrap();
        r.on_packet_sent(Space::Handshake, 0, t0, 600, ELICITING, 7)
            .unwrap();
        r.on_packet_sent(Space::Handshake, 1, t0, 1200, ELICITING, 8)
            .unwrap();
        assert_eq!(r.bytes_in_flight(), 2400);
        let mut lost = Vec::new();
        let summary = r.on_tx_dropped(TxSeqRange { start: 7, end: 8 }, |e| {
            if let PacketEvent::Lost(p) = e {
                lost.push(p.pn);
            }
        });
        assert_eq!(summary.lost_packets, 2);
        assert_eq!(summary.lost_bytes, 1200);
        assert_eq!(lost, [0, 0]);
        assert_eq!(r.bytes_in_flight(), 1200);
    }

    #[test]
    fn acks_forget_old_lost_and_acknowledged_packets() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send(&mut r, Space::Data, 4, t0);
        // Packet 0 is lost by the packet threshold, 1 and 2 stay outstanding.
        assert_eq!(
            ack(&mut r, Space::Data, &[3..=3], Duration::ZERO, t0 + 100 * MS)
                .loss
                .lost_packets,
            1
        );
        assert_eq!(r.space(Space::Data).tracked(), 4);
        // Long after: packet 0 is too old to be acknowledged spuriously any more.
        ack(
            &mut r,
            Space::Data,
            &[1..=3],
            Duration::ZERO,
            t0 + 2000 * MS,
        );
        assert_eq!(r.space(Space::Data).tracked(), 0);
    }

    #[test]
    fn a_receiver_sending_only_acks_keeps_a_bounded_ring() {
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Client, t0);
        for pn in 0..10_000 {
            let at = t0 + Duration::from_millis(pn);
            r.on_packet_sent(Space::Data, pn, at, 50, SentFlags::empty(), pn)
                .unwrap();
        }
        // With the initial RTT, packets are kept for loss_delay + PTO, about 1.4 s.
        assert!(
            r.space(Space::Data).tracked() < 1500,
            "{}",
            r.space(Space::Data).tracked()
        );
    }

    #[test]
    fn sends_behind_an_in_flight_front_skip_the_prune_time_math() {
        // On the send path the oldest record is usually outstanding and in flight, so pruning has
        // nothing to drop and does not compute how long records are kept.
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send(&mut r, Space::Data, 100, t0);
        assert_eq!(r.keep_computed, 0);
        assert_eq!(r.space(Space::Data).tracked(), 100);
        // After an ACK that leaves the in-flight front unacknowledged, pruning skips that math too.
        ack(&mut r, Space::Data, &[1..=2], Duration::ZERO, t0 + 100 * MS);
        assert_eq!((r.keep_computed, r.space(Space::Data).tracked()), (0, 100));
        // An acknowledged front is pruned at once.
        ack(
            &mut r,
            Space::Data,
            &[0..=99],
            Duration::ZERO,
            t0 + 200 * MS,
        );
        assert_eq!((r.keep_computed, r.space(Space::Data).tracked()), (1, 0));

        // An ACK-only sender's records age out only when it sends, so each of its sends prunes.
        let mut r = recovery(Side::Client, t0);
        for pn in 0..100 {
            let at = t0 + pn as u32 * MS;
            r.on_packet_sent(Space::Data, pn, at, 50, SentFlags::empty(), pn)
                .unwrap();
        }
        assert_eq!(r.keep_computed, 100);
    }

    #[test]
    fn an_ack_of_packets_with_send_snapshots_converts_at_most_two_send_times() {
        // The ACK path of a controller that takes rate samples, as BBR3 does. The newest and the
        // largest packet's send times, which the rate sample and the controller need, are built
        // once per frame, not converted for each packet the frame acknowledges.
        let t0 = crate::recovery::test_epoch();
        let config = RecoveryConfig {
            rate_samples: true,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
        for pn in 0..32 {
            r.on_packet_sent(Space::Data, pn, t0 + pn as u32 * MS, 1200, ELICITING, pn)
                .unwrap();
        }
        let before = r.space(Space::Data).instants();
        let outcome = r
            .on_ack_received(Space::Data, [0..=31], Duration::ZERO, t0 + 40 * MS, |e| {
                let (PacketEvent::Acked(p) | PacketEvent::AckedAfterLoss(p) | PacketEvent::Lost(p)) =
                    &e;
                std::hint::black_box((p.flags, p.frames()));
            })
            .unwrap();
        let conversions = r.space(Space::Data).instants() - before;
        assert_eq!(outcome.ack.newly_acked, 32);
        assert_eq!(outcome.largest_in_flight_sent, Some(t0 + 31 * MS));
        assert_eq!(outcome.rate.map(|rate| rate.delivered), Some(32 * 1200));
        assert!(
            conversions <= 2,
            "send times converted for an ACK of 32 packets with send snapshots: {conversions}"
        );
    }

    #[test]
    fn an_ack_whose_newest_packet_is_not_its_largest_gives_each_its_own_send_time() {
        // Send times need not follow packet numbers. The rate sample's send elapsed time runs to
        // the newest packet's send, and the largest packet gives the controller its send time,
        // the one the frame's summary already converted.
        let t0 = crate::recovery::test_epoch();
        let config = RecoveryConfig {
            rate_samples: true,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
        for pn in 0..2 {
            r.on_packet_sent(Space::Data, pn, t0, 1200, ELICITING, pn)
                .unwrap();
        }
        r.on_ack_received(Space::Data, [0..=0], Duration::ZERO, t0 + 100 * MS, |_| {})
            .unwrap();
        // Both intervals start at the ACK of packet 0: sent at t0, acknowledged 100 ms later.
        r.on_packet_sent(Space::Data, 2, t0 + 200 * MS, 1200, ELICITING, 2)
            .unwrap();
        r.on_packet_sent(Space::Data, 3, t0 + 150 * MS, 1200, ELICITING, 3)
            .unwrap();
        let before = r.space(Space::Data).instants();
        let outcome = r
            .on_ack_received(Space::Data, [1..=3], Duration::ZERO, t0 + 210 * MS, |_| {})
            .unwrap();
        let conversions = r.space(Space::Data).instants() - before;
        assert_eq!(outcome.largest_in_flight_sent, Some(t0 + 150 * MS));
        let rate = outcome.rate.unwrap();
        // Packet 2 is the newest: 200 ms of send elapsed time, against 110 ms of ACK elapsed time.
        assert_eq!((rate.delivered, rate.interval), (3600, 200 * MS));
        assert!(
            conversions <= 2,
            "send times converted for an ACK whose newest packet is not its largest: {conversions}"
        );
    }

    #[test]
    fn an_ack_of_packets_with_send_snapshots_copies_one_snapshot() {
        // Only the newest packet's snapshot goes into the rate sample. Each packet of an
        // ascending range is the newest so far as the walk reaches it, so ACK processing reads
        // the newest packet's snapshot once, after the walk, rather than copying one per packet.
        let t0 = crate::recovery::test_epoch();
        let config = RecoveryConfig {
            rate_samples: true,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
        for pn in 0..32 {
            r.on_packet_sent(Space::Data, pn, t0 + pn as u32 * MS, 1200, ELICITING, pn)
                .unwrap();
        }
        let before = r.snapshot_copies;
        let outcome = ack(&mut r, Space::Data, &[0..=31], Duration::ZERO, t0 + 40 * MS);
        assert_eq!(outcome.ack.newly_acked, 32);
        // Packet 31's snapshot: every interval starts at packet 0's send into the empty pipe, and
        // the 40 ms since then is longer than the 31 ms of sending.
        assert_eq!(
            outcome.rate,
            Some(RateSample {
                prior_delivered: 0,
                delivered: 32 * 1200,
                interval: 40 * MS,
                delivery_rate: 960_000,
                is_app_limited: false,
                tx_in_flight: 32 * 1200,
                lost: 0,
                total_sent: 32 * 1200,
            })
        );
        assert_eq!(
            r.snapshot_copies - before,
            1,
            "send snapshots copied for an ACK of 32 packets with send snapshots"
        );
    }

    #[test]
    fn an_ack_that_empties_the_data_ring_gives_back_the_lost_sample_buffer() {
        // Sends with send snapshots grow the lost sample buffer to hold a loss of every tracked
        // packet. An ACK that leaves records in the ring keeps it. The ACK that empties the ring
        // declares ten packets lost and forgets them at once, since they are older than records
        // are kept; their samples stay readable after it.
        let t0 = crate::recovery::test_epoch();
        let config = RecoveryConfig {
            rate_samples: true,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
        send(&mut r, Space::Data, 1500, t0);
        // An RTT of 10 ms; packets 1,490 to 1,499 stay outstanding above the largest acknowledged.
        ack(
            &mut r,
            Space::Data,
            &[0..=1489],
            Duration::ZERO,
            t0 + 10 * MS,
        );
        assert_eq!(r.space(Space::Data).tracked(), 10);
        let held = r.lost_samples.capacity();
        assert!(
            held >= 1500,
            "the buffer of a ring that still holds records: {held}"
        );
        let at = t0 + Duration::from_secs(1);
        send(&mut r, Space::Data, 1, at);
        let outcome = ack(
            &mut r,
            Space::Data,
            &[1500..=1500],
            Duration::ZERO,
            at + 10 * MS,
        );
        assert_eq!(outcome.loss.newly_lost, 10);
        assert_eq!(r.space(Space::Data).tracked(), 0);
        assert_eq!(
            r.lost_samples().iter().map(|l| l.pn).collect::<Vec<_>>(),
            (1490..1500).collect::<Vec<u64>>(),
            "the losses of the ACK that emptied the ring"
        );
        let kept = r.lost_samples.capacity();
        assert!(
            kept <= 256,
            "the lost sample buffer once the ring is empty: {kept}, from {held}"
        );
        let rings = r.space(Space::Data).capacities();
        assert!(
            rings.iter().all(|&c| c <= 256),
            "the rings of the emptied space: {rings:?}"
        );
    }

    #[test]
    fn an_ack_that_empties_the_initial_ring_keeps_the_lost_sample_buffer_of_the_data_ring() {
        // A client sends 0-RTT under a large window before its Initial packet is acknowledged.
        // The lost sample buffer holds the Data space's losses, so the ACK that empties the
        // Initial ring leaves it at its capacity while Data holds records.
        let t0 = crate::recovery::test_epoch();
        let config = RecoveryConfig {
            rate_samples: true,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Client, t0, [0, 0, 0]).unwrap();
        send(&mut r, Space::Initial, 1, t0);
        send(&mut r, Space::Data, 1500, t0);
        let held = r.lost_samples.capacity();
        assert!(held > 512, "the buffer of 1,500 Data records: {held}");
        ack(
            &mut r,
            Space::Initial,
            &[0..=0],
            Duration::ZERO,
            t0 + 10 * MS,
        );
        assert_eq!(
            (
                r.space(Space::Initial).tracked(),
                r.space(Space::Data).tracked()
            ),
            (0, 1500)
        );
        assert_eq!(
            r.lost_samples.capacity(),
            held,
            "the lost sample buffer once the Initial ring is empty"
        );
    }

    #[test]
    fn bursts_below_the_threshold_keep_the_lost_sample_buffer() {
        // Each burst of 400 packets with send snapshots grows the lost sample buffer to 512
        // entries, which the ACK that empties the Data ring keeps for the next burst.
        let t0 = crate::recovery::test_epoch();
        let config = RecoveryConfig {
            rate_samples: true,
            ..RecoveryConfig::default()
        };
        let mut r = LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap();
        for burst in 0..10u32 {
            let at = t0 + burst * Duration::from_secs(1);
            let first = r.space(Space::Data).next_pn();
            send(&mut r, Space::Data, 400, at);
            let sent = r.lost_samples.capacity();
            ack(
                &mut r,
                Space::Data,
                &[first..=first + 399],
                Duration::ZERO,
                at + 10 * MS,
            );
            assert_eq!(r.space(Space::Data).tracked(), 0);
            assert_eq!(
                (sent, r.lost_samples.capacity()),
                (512, 512),
                "burst {burst}: the lost sample buffer after its sends and after its ACK"
            );
        }
    }

    /// A server with send snapshots, as BBR3 has, so that its sends grow the snapshot ring and the
    /// lost sample buffer with the record ring.
    fn sampling_server(t0: Instant) -> LossRecovery {
        let config = RecoveryConfig {
            rate_samples: true,
            ..RecoveryConfig::default()
        };
        LossRecovery::new(config, Side::Server, t0, [0, 0, 0]).unwrap()
    }

    /// The capacities of the Data space's record, frame, hole and snapshot rings, and of the lost
    /// sample buffer.
    fn held(r: &LossRecovery) -> ([usize; 4], usize) {
        (r.space(Space::Data).capacities(), r.lost_samples.capacity())
    }

    /// Sends a flight of `count` packets in Data at `at` and acknowledges all of it 10 ms later,
    /// which empties the space. Returns what the rings and the buffer held after the sends.
    fn drained_flight(r: &mut LossRecovery, count: u64, at: Instant) -> ([usize; 4], usize) {
        let first = r.space(Space::Data).next_pn();
        send(r, Space::Data, count, at);
        let sent = held(r);
        ack(
            r,
            Space::Data,
            &[first..=first + count - 1],
            Duration::ZERO,
            at + 10 * MS,
        );
        assert_eq!(r.space(Space::Data).tracked(), 0);
        sent
    }

    #[test]
    fn flights_that_drain_every_round_keep_their_rings() {
        // Each round, a flight of 1,000 packets leaves at one instant and its ACK arrives 10 ms
        // later, which empties the Data space. The first drain gives the capacity back. Each later
        // one comes less than a keep period after the previous, since a keep period includes the
        // peer's max_ack_delay of 25 ms, so the rings and the buffer keep what the flights grow.
        // A repeat of a round's ACK before the next flight keeps them too.
        let t0 = crate::recovery::test_epoch();
        let mut r = sampling_server(t0);
        drained_flight(&mut r, 1000, t0);
        let (rings, buffer) = held(&r);
        assert!(
            rings.iter().all(|&c| c <= 256) && buffer <= 256,
            "after the first drain: {rings:?}, {buffer}"
        );
        let mut grown = None;
        for round in 1..10u32 {
            let at = t0 + round * 10 * MS;
            let first = r.space(Space::Data).next_pn();
            let sent = drained_flight(&mut r, 1000, at);
            assert_eq!(
                held(&r),
                sent,
                "round {round}: what its ACK keeps of what its sends grew"
            );
            let repeat = ack(
                &mut r,
                Space::Data,
                &[first..=first + 999],
                Duration::ZERO,
                at + 10 * MS,
            );
            assert_eq!(
                (repeat.ack.newly_acked, held(&r)),
                (0, sent),
                "round {round}: what a repeat of its ACK keeps"
            );
            assert_eq!(
                sent,
                *grown.get_or_insert(sent),
                "round {round}: what its sends grew, against round 1"
            );
        }
        assert_eq!(
            grown,
            Some(([1024, 0, 0, 1024], 1024)),
            "the rings and the buffer after round 1's sends"
        );
    }

    #[test]
    fn lossy_bursts_a_second_apart_each_give_their_rings_back() {
        // An ACK of only the last packet of a burst of 1,500 leaves 1,499 holes, most of them
        // declared lost, and an ACK of the rest 10 ms later empties the space. Bursts a second
        // apart, more than a keep period, each give the capacity back at that drain. Sending does
        // not grow the hole ring, so each burst's first ACK grows it.
        let t0 = crate::recovery::test_epoch();
        let mut r = sampling_server(t0);
        let mut holes = Vec::new();
        for burst in 0..2u32 {
            let at = t0 + burst * Duration::from_secs(1);
            let first = r.space(Space::Data).next_pn();
            let last = first + 1499;
            send(&mut r, Space::Data, 1500, at);
            let sent = r.space(Space::Data).capacities()[2];
            ack(
                &mut r,
                Space::Data,
                &[last..=last],
                Duration::ZERO,
                at + 10 * MS,
            );
            holes.push((sent, r.space(Space::Data).capacities()[2]));
            ack(
                &mut r,
                Space::Data,
                &[first..=last],
                Duration::ZERO,
                at + 20 * MS,
            );
            assert_eq!(r.space(Space::Data).tracked(), 0);
            let (rings, buffer) = held(&r);
            assert!(
                rings.iter().all(|&c| c <= 256) && buffer <= 256,
                "burst {burst}: after the drain: {rings:?}, {buffer}"
            );
        }
        assert_eq!(
            holes,
            [(0, 2048), (256, 2048)],
            "each burst's hole ring after its sends and after the ACK of its last packet"
        );
    }

    #[test]
    fn a_flow_that_slows_down_gets_its_rings_back() {
        // Rounds of 1,000 packets that drain every 10 ms keep their rings after the first. A
        // flight of 10 packets fits in the rings that a give-back leaves, so its drain gives the
        // capacity back at once, 10 ms after the last round's.
        let t0 = crate::recovery::test_epoch();
        let mut r = sampling_server(t0);
        for round in 0..4u32 {
            drained_flight(&mut r, 1000, t0 + round * 10 * MS);
        }
        drained_flight(&mut r, 10, t0 + 40 * MS);
        let (rings, buffer) = held(&r);
        assert!(
            rings.iter().all(|&c| c <= 256) && buffer <= 256,
            "after the drain of the small flight: {rings:?}, {buffer}"
        );
    }

    #[test]
    fn sends_never_check_for_a_give_back() {
        // Each ACK frame checks once whether to give the capacity back. A send records its packet
        // before it prunes, so it cannot empty the space and does not check.
        let t0 = crate::recovery::test_epoch();
        let mut r = recovery(Side::Server, t0);
        send(&mut r, Space::Data, 1000, t0);
        assert_eq!(r.give_back_checks, 0);
        ack(
            &mut r,
            Space::Data,
            &[0..=999],
            Duration::ZERO,
            t0 + 10 * MS,
        );
        assert_eq!((r.give_back_checks, r.space(Space::Data).tracked()), (1, 0));
        send(&mut r, Space::Data, 10, t0 + 10 * MS);
        assert_eq!(r.give_back_checks, 1);

        // Each send of an ACK-only sender prunes past the in-flight front's early return.
        let mut r = recovery(Side::Client, t0);
        for pn in 0..100 {
            let at = t0 + pn as u32 * MS;
            r.on_packet_sent(Space::Data, pn, at, 50, SentFlags::empty(), pn)
                .unwrap();
        }
        assert_eq!((r.keep_computed, r.give_back_checks), (100, 0));
    }
}
