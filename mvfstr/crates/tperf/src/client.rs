/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The client: each of its connections reads and discards what the server sends and measures from
//! its first stream for `--duration` seconds, then closes with an application CONNECTION_CLOSE of
//! code 0, as mvfst's tperf client does. It counts each stream's bytes. Under `--object_rate`, set
//! to the server's, it also reads each stream's objects of `--object_size` bytes, and counts each
//! object's latency and the objects that do not match those flags.

use std::mem;
use std::sync::mpsc;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;

use mvfstr_driver::Conn;
use mvfstr_driver::ConnInfo;
use mvfstr_driver::QuicApplication;
use mvfstr_driver::QuicSession;
use mvfstr_driver::Refusal;
use mvfstr_driver::SendSink;
use mvfstr_proto::AppCode;
use mvfstr_proto::BufQueue;
use mvfstr_proto::Bytes;
use mvfstr_proto::CloseReason;
use mvfstr_proto::ConnEvent;
use mvfstr_proto::ConnOptions;
use mvfstr_proto::ConnStats;
use mvfstr_proto::Initiator;
use mvfstr_proto::StreamId;
use mvfstr_proto::StreamReady;

use crate::flags::LatencyClock;
use crate::object::Found;
use crate::object::ObjectReader;
use crate::report::ConnTally;
use crate::report::Measurement;

/// What the client's connection reports to the thread running the client.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// The window closed and the client closed the connection.
    Measured(ConnReport),
    /// Connection `index` closed before its window did, for `reason`, closed by `initiator`.
    Closed {
        index: usize,
        reason: CloseReason,
        initiator: Initiator,
    },
    /// The connection is drained.
    Drained,
}

/// The client application; it only opens connections.
#[derive(Debug)]
pub(crate) struct ClientApp;

impl QuicApplication for ClientApp {
    type Session = ClientSession;

    fn accept(
        &mut self,
        _info: &ConnInfo,
        _options: &mut ConnOptions,
    ) -> Result<ClientSession, Refusal> {
        Err(Refusal::Refuse)
    }
}

/// What a connection reports once its window has closed and it has closed.
#[derive(Clone, Debug)]
pub(crate) struct ConnReport {
    /// The connection's place among the client's connections.
    pub(crate) index: usize,
    /// What was measured.
    pub(crate) measurement: Measurement,
    /// What each stream received.
    pub(crate) received: ConnTally,
    /// The connection's counters at that point.
    pub(crate) stats: ConnStats,
}

/// The client's connection.
#[derive(Debug)]
pub(crate) struct ClientSession {
    index: usize,
    meter: Meter,
    streams: Streams,
    outcomes: mpsc::Sender<Outcome>,
    /// Whether the measurement, or the connection's early close, has been reported.
    reported: bool,
}

impl ClientSession {
    /// Returns connection `index` of a client, which measures for `duration_secs` seconds,
    /// reads objects of `object_size` bytes under `--object_rate` and compares their send times
    /// with `latency_clock`, and reports to `outcomes`.
    pub(crate) fn new(
        index: usize,
        duration_secs: u32,
        object_size: Option<u32>,
        latency_clock: LatencyClock,
        outcomes: mpsc::Sender<Outcome>,
    ) -> Self {
        Self {
            index,
            meter: Meter::new(duration_secs),
            streams: Streams::new(object_size, latency_clock),
            outcomes,
            reported: false,
        }
    }

    /// Closes the connection and reports the measurement once the window has closed.
    fn close_if_over(&mut self, conn: &mut Conn<'_>) {
        let now = conn.now();
        if self.reported || !self.meter.is_over(now) {
            return;
        }
        self.reported = true;
        conn.close(now, AppCode::from_u32(0), Bytes::new());
        let report = self.report(conn.stats());
        let _ = self.outcomes.send(Outcome::Measured(report));
    }

    /// Returns what the connection measured and received, with its counters `stats`, and moves
    /// the latencies out.
    fn report(&mut self, stats: ConnStats) -> ConnReport {
        ConnReport {
            index: self.index,
            measurement: self.meter.measurement(),
            received: ConnTally {
                window_end_ns: self.meter.end_ns(self.streams.latency_clock),
                ..self.streams.received()
            },
            stats,
        }
    }
}

impl QuicSession for ClientSession {
    fn on_event(&mut self, _conn: &mut Conn<'_>, event: ConnEvent) {
        match event {
            ConnEvent::Closed { reason, initiator } if !self.reported => {
                self.reported = true;
                let _ = self.outcomes.send(Outcome::Closed {
                    index: self.index,
                    reason,
                    initiator,
                });
            }
            ConnEvent::Drained => {
                let _ = self.outcomes.send(Outcome::Drained);
            }
            _ => {}
        }
    }

    fn on_stream(&mut self, conn: &mut Conn<'_>, id: StreamId, ready: StreamReady) {
        let now = conn.now();
        if ready == StreamReady::Opened {
            self.meter.stream_opened(now);
            self.streams.opened(id);
        }
        if let Ok(mut stream) = conn.stream(id) {
            let len = stream.readable().chain_length();
            if len > 0 {
                self.streams
                    .read(id, stream.readable(), self.meter.counts(now));
                if stream.consume(len).is_ok() {
                    self.meter.received(now, len as u64);
                }
            }
        }
        if ready == StreamReady::Finished {
            self.streams.finished(id, self.meter.counts(now));
        }
        self.close_if_over(conn);
    }

    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        _id: StreamId,
        _sink: &mut SendSink<'_>,
    ) -> Poll<()> {
        Poll::Pending
    }

    fn poll_session(&mut self, _cx: &mut Context<'_>, conn: &mut Conn<'_>) -> Poll<()> {
        self.close_if_over(conn);
        Poll::Pending
    }

    fn deadline(&self) -> Option<Instant> {
        self.meter.deadline().filter(|_| !self.reported)
    }
}

/// The measured window: it opens when the server's first stream arrives and lasts the duration.
#[derive(Clone, Debug)]
pub(crate) struct Meter {
    duration_secs: u32,
    deadline: Option<Instant>,
    bytes: u64,
    streams: u64,
}

impl Meter {
    /// Returns a meter for a window of `duration_secs` seconds that has not opened.
    pub(crate) fn new(duration_secs: u32) -> Self {
        Self {
            duration_secs,
            deadline: None,
            bytes: 0,
            streams: 0,
        }
    }

    /// Counts a stream the server opened at `now`; the first one opens the window.
    pub(crate) fn stream_opened(&mut self, now: Instant) {
        self.streams += 1;
        self.deadline
            .get_or_insert(now + Duration::from_secs(u64::from(self.duration_secs)));
    }

    /// Counts `len` stream bytes that arrived at `now`, if the window is open.
    pub(crate) fn received(&mut self, now: Instant, len: u64) {
        if self.counts(now) {
            self.bytes += len;
        }
    }

    /// Returns whether the window is open at `now`, so that what arrives counts.
    pub(crate) fn counts(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|deadline| now < deadline)
    }

    /// Returns when the window closes, once it has opened.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Returns when the window closes on `clock`, the clock of the objects' send times, in ns; 0
    /// before it opens.
    pub(crate) fn end_ns(&self, clock: LatencyClock) -> u64 {
        let Some(deadline) = self.deadline else {
            return 0;
        };
        // `Instant` does not expose its value, so this pairs a reading of it with one of `clock`.
        let now = Instant::now();
        let now_ns = clock.now_ns();
        let nanos = |duration: Duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        match deadline.checked_duration_since(now) {
            Some(ahead) => now_ns.saturating_add(nanos(ahead)),
            None => now_ns.saturating_sub(nanos(now.duration_since(deadline))),
        }
    }

    /// Returns whether the window has closed by `now`.
    pub(crate) fn is_over(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|deadline| now >= deadline)
    }

    /// Returns what was measured.
    pub(crate) fn measurement(&self) -> Measurement {
        Measurement {
            bytes: self.bytes,
            duration_secs: self.duration_secs,
            streams: self.streams,
        }
    }
}

/// What a connection reads from each of the server's streams.
#[derive(Clone, Debug)]
struct Streams {
    /// The length of the objects the streams carry, under `--object_rate`.
    object_size: Option<u32>,
    /// The clock of the objects' send times, on which they are read.
    latency_clock: LatencyClock,
    /// Each stream by its index among the server's unidirectional streams.
    streams: Vec<StreamTally>,
    /// The tick of each object completed in the window, named by the send time in its header in
    /// ns, with the object's latency in µs.
    tick_latencies_us: Vec<(u64, i64)>,
    /// The bad objects found in the window: of another length than `object_size`, or that their
    /// stream's FIN cut short.
    bad_objects: u64,
}

/// What one stream received.
#[derive(Clone, Debug)]
struct StreamTally {
    /// Whether the stream has arrived. A later stream can arrive first, and its index makes room
    /// for this one.
    arrived: bool,
    /// Bytes in the window.
    bytes: u64,
    /// The stream's objects, under `--object_rate`.
    reader: Option<ObjectReader>,
}

/// Returns stream `id` of `streams`, which holds each stream by its index, and counts it as
/// arrived. A stream carries objects of `object_size` bytes, if given.
fn stream_of(
    streams: &mut Vec<StreamTally>,
    id: StreamId,
    object_size: Option<u32>,
) -> &mut StreamTally {
    let index = usize::try_from(id.index()).unwrap_or(usize::MAX);
    if index >= streams.len() {
        streams.resize_with(index + 1, || StreamTally {
            arrived: false,
            bytes: 0,
            reader: object_size.map(ObjectReader::new),
        });
    }
    let stream = &mut streams[index];
    stream.arrived = true;
    stream
}

impl Streams {
    /// Creates the streams of a connection, which carry objects of `object_size` bytes under
    /// `--object_rate`, sent on `latency_clock`.
    fn new(object_size: Option<u32>, latency_clock: LatencyClock) -> Self {
        Self {
            object_size,
            latency_clock,
            streams: Vec::new(),
            tick_latencies_us: Vec::new(),
            bad_objects: 0,
        }
    }

    /// Counts stream `id`, which the server opened.
    fn opened(&mut self, id: StreamId) {
        stream_of(&mut self.streams, id, self.object_size);
    }

    /// Reads `readable`, the next bytes of stream `id`, and counts them and the objects they
    /// complete if `counted`. The latency of an object runs from the send time in its header to
    /// when its last byte is read, on the latency clock, which both sides must use.
    fn read(&mut self, id: StreamId, readable: &BufQueue, counted: bool) {
        let stream = stream_of(&mut self.streams, id, self.object_size);
        if counted {
            stream.bytes += readable.chain_length() as u64;
        }
        let Some(reader) = &mut stream.reader else {
            return;
        };
        let mut now_ns = None;
        for segment in readable.segments() {
            reader.feed(segment, |found| {
                if !counted {
                    return;
                }
                match found {
                    Found::Object(header) => {
                        let now = *now_ns.get_or_insert_with(|| self.latency_clock.now_ns());
                        let latency_us = latency_us(now, header.sent_ns);
                        self.tick_latencies_us.push((header.sent_ns, latency_us));
                    }
                    Found::Bad => self.bad_objects += 1,
                }
            });
        }
    }

    /// Counts the end of stream `id`, whose FIN arrived, if `counted`: a FIN inside an object
    /// makes that object bad.
    fn finished(&mut self, id: StreamId, counted: bool) {
        let stream = stream_of(&mut self.streams, id, self.object_size);
        if counted
            && stream
                .reader
                .as_ref()
                .is_some_and(ObjectReader::inside_object)
        {
            self.bad_objects += 1;
        }
    }

    /// Returns what the streams that arrived received, and moves the latencies out.
    fn received(&mut self) -> ConnTally {
        let tick_latencies_us = mem::take(&mut self.tick_latencies_us);
        ConnTally {
            stream_bytes: self
                .streams
                .iter()
                .filter(|stream| stream.arrived)
                .map(|stream| stream.bytes)
                .collect(),
            latencies_us: tick_latencies_us
                .iter()
                .map(|&(_, latency)| latency)
                .collect(),
            tick_latencies_us,
            bad_objects: self.bad_objects,
            window_end_ns: 0,
        }
    }
}

/// Returns the time from `sent_ns` to `read_ns` in µs, rounded down, so negative when the send
/// time is later.
fn latency_us(read_ns: u64, sent_ns: u64) -> i64 {
    let us = (i128::from(read_ns) - i128::from(sent_ns)).div_euclid(1000);
    // Two u64 values lie less than 2^64 ns, so less than 2^55 µs, apart.
    i64::try_from(us).expect("a difference of u64 ns fits i64 µs")
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;
    use std::time::UNIX_EPOCH;

    use mvfstr_proto::Dir;
    use mvfstr_proto::Side;

    use super::*;
    use crate::object::ObjectHeader;
    use crate::object::monotonic_ns;

    /// Returns the server's unidirectional stream `index`.
    fn id(index: u64) -> StreamId {
        StreamId::new(Side::Server, Dir::Uni, index).unwrap()
    }

    /// Returns `bytes` as a stream's readable bytes.
    fn readable(bytes: &[u8]) -> BufQueue {
        BufQueue::copy_from_slice(bytes, usize::MAX).unwrap()
    }

    /// Returns an object of `len` bytes, at least a header, with sequence number `seq`.
    fn object(len: u32, seq: u32) -> Vec<u8> {
        let mut bytes = ObjectHeader {
            len,
            seq,
            sent_ns: 1,
        }
        .encode()
        .to_vec();
        bytes.resize(len as usize, 0);
        bytes
    }

    #[test]
    fn a_replacement_whose_data_comes_before_its_predecessors_fin_counts_as_a_stream_of_its_own() {
        let mut streams = Streams::new(None, LatencyClock::Monotonic);
        streams.opened(id(0));
        streams.read(id(0), &readable(&[0; 100]), true);
        streams.opened(id(1));
        streams.read(id(1), &readable(&[0; 100]), true);
        // Stream 2 replaces stream 0.
        streams.opened(id(2));
        streams.read(id(2), &readable(&[0; 50]), true);
        streams.finished(id(0), true);
        assert_eq!(streams.received().stream_bytes, [100, 100, 50]);
    }

    #[test]
    fn a_stream_that_ends_before_the_others_open_still_counts() {
        let mut streams = Streams::new(None, LatencyClock::Monotonic);
        streams.opened(id(0));
        streams.read(id(0), &readable(&[0; 100]), true);
        streams.finished(id(0), true);
        streams.opened(id(1));
        streams.read(id(1), &readable(&[0; 100]), true);
        streams.finished(id(1), true);
        streams.opened(id(2));
        assert_eq!(streams.received().stream_bytes, [100, 100, 0]);
    }

    #[test]
    fn a_stream_counts_once_it_arrives_even_after_a_later_stream() {
        let mut streams = Streams::new(None, LatencyClock::Monotonic);
        streams.opened(id(0));
        streams.read(id(0), &readable(&[0; 100]), true);
        // Stream 2's first bytes arrive before stream 1's.
        streams.opened(id(2));
        streams.read(id(2), &readable(&[0; 30]), true);
        assert_eq!(
            streams.received().stream_bytes,
            [100, 30],
            "stream 1 has not arrived"
        );
    }

    #[test]
    fn a_client_without_an_object_rate_reads_no_objects_whatever_its_streams_carry() {
        let mut streams = Streams::new(None, LatencyClock::Monotonic);
        streams.opened(id(0));
        let objects = [object(1200, 0), object(1200, 1)].concat();
        streams.read(id(0), &readable(&objects[..1800]), true);
        streams.finished(id(0), true);
        let tally = streams.received();
        assert_eq!((tally.latencies_us, tally.bad_objects), (vec![], 0));
    }

    #[test]
    fn a_paced_stream_counts_an_object_of_another_length_as_bad_and_reads_no_further() {
        let mut streams = Streams::new(Some(1200), LatencyClock::Monotonic);
        streams.opened(id(0));
        let objects = [object(1200, 0), object(1000, 1), object(1200, 2)].concat();
        streams.read(id(0), &readable(&objects), true);
        // A saturating server's zeros.
        streams.opened(id(1));
        streams.read(id(1), &readable(&[0; 1200]), true);
        // A bad object outside the window does not count.
        streams.opened(id(2));
        streams.read(id(2), &readable(&[0; 1200]), false);
        let tally = streams.received();
        assert_eq!(tally.latencies_us.len(), 1, "stream 0's first object");
        assert_eq!(
            tally.bad_objects, 2,
            "the first bad object of streams 0 and 1"
        );
    }

    /// Returns an object of `len` bytes, at least a header, made on the tick that started at
    /// `sent_ns`.
    fn object_of_tick(len: u32, sent_ns: u64) -> Vec<u8> {
        let mut bytes = ObjectHeader {
            len,
            seq: 0,
            sent_ns,
        }
        .encode()
        .to_vec();
        bytes.resize(len as usize, 0);
        bytes
    }

    #[test]
    fn a_paced_stream_keeps_the_tick_of_each_counted_object_with_its_latency() {
        let mut streams = Streams::new(Some(1200), LatencyClock::Monotonic);
        streams.opened(id(0));
        let two = [object_of_tick(1200, 10), object_of_tick(1200, 20)].concat();
        streams.read(id(0), &readable(&two[..1800]), true);
        streams.opened(id(1));
        streams.read(id(1), &readable(&object_of_tick(1200, 10)), true);
        streams.read(id(0), &readable(&two[1800..]), true);
        // Neither an object outside the window nor a bad one names a tick.
        streams.opened(id(2));
        streams.read(id(2), &readable(&object_of_tick(1200, 30)), false);
        streams.opened(id(3));
        streams.read(id(3), &readable(&object_of_tick(1000, 40)), true);
        let tally = streams.received();
        assert_eq!(
            tally
                .tick_latencies_us
                .iter()
                .map(|&(tick, _)| tick)
                .collect::<Vec<_>>(),
            [10, 10, 20],
            "the send times in the headers, as the objects completed"
        );
        assert_eq!(
            tally
                .tick_latencies_us
                .iter()
                .map(|&(_, latency)| latency)
                .collect::<Vec<_>>(),
            tally.latencies_us,
            "each object's latency"
        );
        assert_eq!(tally.bad_objects, 1);
    }

    #[test]
    fn a_paced_stream_whose_fin_comes_inside_an_object_counts_that_object_as_bad() {
        let mut streams = Streams::new(Some(1200), LatencyClock::Monotonic);
        let objects = [object(1200, 0), object(1200, 1)].concat();
        streams.opened(id(0));
        streams.read(id(0), &readable(&objects[..1800]), true);
        streams.finished(id(0), true);
        // A FIN on an object boundary.
        streams.opened(id(1));
        streams.read(id(1), &readable(&objects), true);
        streams.finished(id(1), true);
        // A FIN outside the window does not count.
        streams.opened(id(2));
        streams.read(id(2), &readable(&objects[..100]), true);
        streams.finished(id(2), false);
        let tally = streams.received();
        assert_eq!(
            tally.bad_objects, 1,
            "stream 0 ended inside its second object"
        );
        assert_eq!(tally.latencies_us.len(), 3);
    }

    #[test]
    fn the_window_opens_with_the_first_stream_and_counts_only_bytes_inside_it() {
        let t0 = Instant::now();
        let mut meter = Meter::new(2);
        assert_eq!(meter.deadline(), None);
        assert!(
            !meter.is_over(t0 + Duration::from_secs(100)),
            "not opened yet"
        );

        meter.stream_opened(t0);
        let end = t0 + Duration::from_secs(2);
        assert_eq!(meter.deadline(), Some(end));
        meter.stream_opened(t0 + Duration::from_secs(1));
        assert_eq!(
            meter.deadline(),
            Some(end),
            "later streams leave the window alone"
        );

        meter.received(t0 + Duration::from_millis(500), 100);
        meter.received(end - Duration::from_nanos(1), 7);
        assert!(!meter.is_over(end - Duration::from_nanos(1)));
        assert!(meter.is_over(end));
        meter.received(end, 50);
        assert_eq!(
            meter.measurement(),
            Measurement {
                bytes: 107,
                duration_secs: 2,
                streams: 2,
            }
        );
    }

    #[test]
    fn the_window_closes_on_the_clock_of_the_objects_send_times() {
        assert_eq!(
            Meter::new(2).end_ns(LatencyClock::Monotonic),
            0,
            "not opened"
        );
        let before = monotonic_ns();
        let mut ahead = Meter::new(2);
        ahead.stream_opened(Instant::now());
        let mut past = Meter::new(0);
        past.stream_opened(Instant::now());
        let (ahead_end, past_end) = (
            ahead.end_ns(LatencyClock::Monotonic),
            past.end_ns(LatencyClock::Monotonic),
        );
        let after = monotonic_ns();
        assert!(
            before + 2_000_000_000 <= ahead_end && ahead_end <= after + 2_000_000_000,
            "2 s after it opened: {before} + 2 s <= {ahead_end} <= {after} + 2 s"
        );
        assert!(
            before <= past_end && past_end <= after,
            "as it opened, which has passed: {before} <= {past_end} <= {after}"
        );
    }

    #[test]
    fn a_connections_report_says_when_its_window_closed() {
        let (outcomes, _) = mpsc::channel();
        let mut session = ClientSession::new(3, 0, Some(1200), LatencyClock::Monotonic, outcomes);
        assert_eq!(
            session.report(ConnStats::default()).received.window_end_ns,
            0,
            "no window opened"
        );
        let before = monotonic_ns();
        session.meter.stream_opened(Instant::now());
        session.streams.opened(id(0));
        session
            .streams
            .read(id(0), &readable(&object_of_tick(1200, 10)), true);
        let report = session.report(ConnStats::default());
        let after = monotonic_ns();
        let end = report.received.window_end_ns;
        assert!(
            before <= end && end <= after,
            "its window of 0 s closed as it opened: {before} <= {end} <= {after}"
        );
        assert_eq!(report.index, 3);
        assert_eq!(
            report.received.tick_latencies_us.len(),
            1,
            "with what its streams received"
        );
    }

    /// Returns the host's CLOCK_REALTIME in ns, which `SystemTime` reads.
    fn realtime_ns() -> u64 {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970");
        u64::try_from(since.as_nanos()).expect("before 2554")
    }

    #[test]
    fn an_objects_latency_is_signed_so_a_send_time_after_the_read_gives_a_negative_latency() {
        let (outcomes, _) = mpsc::channel();
        let mut session = ClientSession::new(0, 10, Some(1200), LatencyClock::Monotonic, outcomes);
        let ahead = monotonic_ns() + 10_000_000_000;
        session.streams.opened(id(0));
        session
            .streams
            .read(id(0), &readable(&object_of_tick(1200, ahead)), true);
        let tally = session.report(ConnStats::default()).received;
        let [latency] = tally.latencies_us[..] else {
            panic!("one object: {:?}", tally.latencies_us);
        };
        assert!(
            (-10_000_000..-9_000_000).contains(&latency),
            "sent 10 s after the read on CLOCK_MONOTONIC: {latency} µs"
        );
        assert_eq!(tally.tick_latencies_us, [(ahead, latency)]);
    }

    #[test]
    fn a_latency_rounds_down_to_the_microsecond_on_either_side_of_the_send_time() {
        assert_eq!(latency_us(10_999, 10_000), 0);
        assert_eq!(latency_us(11_000, 10_000), 1);
        assert_eq!(
            latency_us(9_999, 10_000),
            -1,
            "a read 1 ns before the send time is below 0"
        );
        assert_eq!(latency_us(9_000, 10_000), -1);
        assert_eq!(latency_us(8_999, 10_000), -2);
        // Whatever send time a header carries, its latency fits.
        assert_eq!(latency_us(u64::MAX, 0), 18_446_744_073_709_551);
        assert_eq!(latency_us(0, u64::MAX), -18_446_744_073_709_552);
    }

    #[test]
    fn under_the_realtime_clock_a_paced_stream_reads_its_objects_on_clock_realtime() {
        let (outcomes, _) = mpsc::channel();
        let mut session = ClientSession::new(0, 10, Some(1200), LatencyClock::Realtime, outcomes);
        let now = realtime_ns();
        let (past, ahead) = (now - 5_000_000, now + 10_000_000_000);
        session.streams.opened(id(0));
        let objects = [object_of_tick(1200, past), object_of_tick(1200, ahead)].concat();
        session.streams.read(id(0), &readable(&objects), true);
        let tally = session.report(ConnStats::default()).received;
        let [after_5_ms, ahead_10_s] = tally.latencies_us[..] else {
            panic!("two objects: {:?}", tally.latencies_us);
        };
        assert!(
            (5_000..1_005_000).contains(&after_5_ms),
            "sent 5 ms before the read on CLOCK_REALTIME: {after_5_ms} µs"
        );
        assert!(
            (-10_000_000..-9_000_000).contains(&ahead_10_s),
            "sent 10 s after the read on CLOCK_REALTIME: {ahead_10_s} µs"
        );
        assert_eq!(
            tally.tick_latencies_us,
            [(past, after_5_ms), (ahead, ahead_10_s)]
        );
    }

    #[test]
    fn under_the_realtime_clock_the_window_closes_on_clock_realtime() {
        let (outcomes, _) = mpsc::channel();
        let mut past =
            ClientSession::new(0, 0, Some(1200), LatencyClock::Realtime, outcomes.clone());
        let mut ahead = ClientSession::new(1, 2, Some(1200), LatencyClock::Realtime, outcomes);
        assert_eq!(
            past.report(ConnStats::default()).received.window_end_ns,
            0,
            "not opened"
        );
        let before = realtime_ns();
        past.meter.stream_opened(Instant::now());
        ahead.meter.stream_opened(Instant::now());
        let past_end = past.report(ConnStats::default()).received.window_end_ns;
        let ahead_end = ahead.report(ConnStats::default()).received.window_end_ns;
        let after = realtime_ns();
        assert!(
            before <= past_end && past_end <= after,
            "a window of 0 s closed as it opened: {before} <= {past_end} <= {after}"
        );
        assert!(
            before + 2_000_000_000 <= ahead_end && ahead_end <= after + 2_000_000_000,
            "2 s after it opened: {before} + 2 s <= {ahead_end} <= {after} + 2 s"
        );
    }
}
