/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Socket readiness from the host that runs the driver, and the backend that uses it.
//!
//! [`HostBackend`] does what [`MmsgBackend`](crate::MmsgBackend) does, over the same transmit and
//! receive halves, but takes its sockets' readiness from an [`IoHost`], an event loop such as a
//! folly EventBase, instead of tokio. Each socket is registered with the host once, for reads, and
//! stays registered; the host [sets](Readiness::set) its [`Readiness`] whenever its loop reports
//! the socket ready, which wakes the task waiting for it, and the backend
//! [clears](Readiness::clear) it when the socket returns EAGAIN or after a receive that fills fewer
//! buffers than the backend has, which ends at the socket's last datagram or at an ICMP error. The
//! backend reads until then or until its caller's batch budget runs out; with a level-triggered
//! host, a socket left readable is reported again on the loop's next iteration. On a socket with
//! IP_RECVERR, a queued ICMP error keeps the socket reported until it is read, so a receive that
//! meets an ICMP error or EAGAIN drains the socket's error queue. Write interest is requested only
//! after a send returned EAGAIN. [`ManualHost`] is such a host on an epoll instance that its owner
//! runs by hand.

use std::cell::Cell;
use std::cell::RefCell;
use std::fmt;
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use std::time::Instant;

use mvfstr_proto::ConnKey;
use mvfstr_proto::RxMeta;
use mvfstr_proto::TxReport;
use socket2::Socket;

use crate::Backend;
use crate::FlushOutcome;
use crate::IoSamples;
use crate::MmsgOptions;
use crate::RxBackend;
use crate::TxBackend;
use crate::TxCaps;
use crate::TxCounters;
use crate::mmsg::open_connected;
use crate::mmsg::ready;
use crate::rx::Rx;
use crate::socket;
use crate::tx::MmsgSink;
use crate::tx::Tx;

/// A kind of socket readiness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interest {
    /// The socket has datagrams to receive, or an error to report.
    Read,
    /// The socket's send buffer has room again after an EAGAIN.
    Write,
}

/// One socket's readiness, shared on the host's thread by the host that watches the socket and
/// the backend that reads and writes it.
///
/// The host sets it when its event loop reports the socket ready, which wakes the task the backend
/// registered for that interest. The backend clears it after the socket returns EAGAIN, or after a
/// receive that fills fewer buffers than the backend has, then registers its task to be woken by
/// the next set.
#[derive(Clone, Default)]
pub struct Readiness(Rc<State>);

#[derive(Default)]
struct State {
    read: Cell<bool>,
    write: Cell<bool>,
    read_waker: Cell<Option<Waker>>,
    write_waker: Cell<Option<Waker>>,
}

impl Readiness {
    /// Marks the socket ready for `interest` and wakes the task registered for it, if any. Called
    /// by the host.
    pub fn set(&self, interest: Interest) {
        let (flag, waker) = self.0.slots(interest);
        flag.set(true);
        if let Some(waker) = waker.take() {
            waker.wake();
        }
    }

    /// Marks the socket not ready for `interest`, after it returned EAGAIN or a receive filled
    /// fewer buffers than the backend has. Called by the backend.
    pub fn clear(&self, interest: Interest) {
        self.0.slots(interest).0.set(false);
    }

    /// Returns whether the socket may be ready for `interest`: set and not cleared since.
    pub fn is_set(&self, interest: Interest) -> bool {
        self.0.slots(interest).0.get()
    }

    /// Registers `waker` to be woken at the next [`set`](Self::set) for `interest`, replacing
    /// the task registered before.
    pub fn wake_when_set(&self, interest: Interest, waker: &Waker) {
        let slot = self.0.slots(interest).1;
        let kept = slot.take().filter(|kept| kept.will_wake(waker));
        slot.set(Some(kept.unwrap_or_else(|| waker.clone())));
    }
}

impl State {
    fn slots(&self, interest: Interest) -> (&Cell<bool>, &Cell<Option<Waker>>) {
        match interest {
            Interest::Read => (&self.read, &self.read_waker),
            Interest::Write => (&self.write, &self.write_waker),
        }
    }
}

/// An event loop that reports socket readiness to [`HostBackend`]s on its own thread.
pub trait IoHost: 'static {
    /// A handle that keeps one socket registered; dropping it deregisters the socket. A backend
    /// drops it before it closes the socket.
    type Registration;

    /// Registers `fd` for reads for as long as the registration lives: whenever the loop finds
    /// `fd` readable, or with an error to report, it calls `readiness.set(Interest::Read)`. A
    /// backend registers each socket once, and changes its read interest only through
    /// [`set_read_interest`](Self::set_read_interest).
    fn register(&self, fd: BorrowedFd<'_>, readiness: Readiness) -> io::Result<Self::Registration>;

    /// Requests one `set(Interest::Write)` on the registration's readiness once its socket is
    /// writable. A backend calls it only after a send returned EAGAIN, and after a failure here it
    /// calls it again at its next poll.
    fn watch_writable(&self, registration: &Self::Registration) -> io::Result<()>;

    /// Stops reporting the registration's socket readable while `on` is false, and reports it
    /// again once it is true; a requested write report still comes. The default does neither and
    /// returns `Unsupported`.
    fn set_read_interest(&self, registration: &Self::Registration, on: bool) -> io::Result<()> {
        let _ = (registration, on);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Settings for every [`HostBackend`] a driver opens.
pub struct HostOptions<H> {
    /// The host that reports the readiness of every socket the driver opens. Opening a backend
    /// fails without one. Default `None`.
    pub host: Option<H>,
    /// The socket, buffer and batch settings, as for [`MmsgBackend`](crate::MmsgBackend).
    pub mmsg: MmsgOptions,
}

impl<H> Default for HostOptions<H> {
    fn default() -> Self {
        Self {
            host: None,
            mmsg: MmsgOptions::default(),
        }
    }
}

impl<H> fmt::Debug for HostOptions<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostOptions")
            .field("host", &self.host.is_some())
            .field("mmsg", &self.mmsg)
            .finish()
    }
}

/// The `sendmmsg`/`recvmmsg` backend on one UDP socket, with GSO and GRO, whose readiness comes
/// from an [`IoHost`] rather than tokio, so it runs on a thread without a tokio runtime.
///
/// It sends and receives as [`MmsgBackend`](crate::MmsgBackend) does, kernel release with
/// [`MmsgOptions::txtime`] included. Each [`poll_recv`](RxBackend::poll_recv) makes at most one
/// `recvmmsg` call, so the caller's batch budget bounds a busy socket. On a kernel-release socket
/// it also samples TX timestamps: a poll whose wake did not bring a datagram reads the error
/// queue, as a report there raises the wake, and every receive, a full batch included, reads the
/// reports of sampled messages that are due. With IP_RECVERR, the reports share that queue with
/// ICMP errors, and every read of it, by either half, hands each report to its sampled message and
/// counts each error in [`icmp_errors`](Self::icmp_errors).
pub struct HostBackend<H: IoHost> {
    // Declared before `socket`, so the socket is deregistered before it closes.
    registration: H::Registration,
    host: H,
    readiness: Readiness,
    /// Whether write readiness was requested from the host since the last EAGAIN.
    watching: bool,
    /// Whether a receive since the host last reported read readiness returned a full batch. An
    /// empty read then leaves any error-queue report to the wake that it causes without datagrams.
    read_full: bool,
    socket: Socket,
    tx: Tx,
    rx: Rx,
}

impl<H: IoHost> HostBackend<H> {
    /// Opens a backend on an existing socket with readiness from `host`, probing the socket's
    /// capabilities and readying it as
    /// [`MmsgBackend::from_socket`](crate::MmsgBackend::from_socket) does, and registers the socket
    /// with the host for as long as the backend lives.
    ///
    /// Fails with `InvalidInput` when `options` are invalid, and with the host's error when it
    /// cannot register the socket.
    pub fn from_socket(socket: Socket, host: H, options: &MmsgOptions) -> io::Result<Self> {
        options.validate()?;
        let (tx, rx) = ready(&socket, options, true)?;
        let readiness = Readiness::default();
        let registration = host.register(socket.as_fd(), readiness.clone())?;
        Ok(Self {
            registration,
            host,
            readiness,
            watching: false,
            read_full: false,
            socket,
            tx,
            rx,
        })
    }

    /// Returns how many ICMP errors the backend has read from the socket's error queue since it
    /// opened, one per queued error, and always 0 on a socket that does not queue errors. A send
    /// the kernel refuses with EMSGSIZE, as larger than the path allows, also queues an error,
    /// which counts here too. TX timestamp reports, which share the queue, do not count.
    pub fn icmp_errors(&self) -> u64 {
        self.tx.icmp_errors
    }

    /// Reads the socket's send buffer into [`TxCaps::send_buffer`] again, for a caller that
    /// resized the buffer after the open, which the capabilities otherwise report as it was then.
    pub fn reread_send_buffer(&mut self) {
        // An unreadable size is reported as 0, as the open's probe reports it.
        self.tx
            .set_send_buffer(self.socket.send_buffer_size().unwrap_or(0));
    }
}

impl<H: IoHost> TxBackend for HostBackend<H> {
    type Sink<'a> = MmsgSink<'a>;

    fn caps(&self) -> &TxCaps {
        self.tx.caps()
    }

    fn sink(&mut self, conn: ConnKey) -> MmsgSink<'_> {
        MmsgSink::new(&mut self.tx, self.socket.as_fd(), conn)
    }

    fn flush(&mut self, _now: Instant) -> FlushOutcome {
        let datagrams = self.tx.send(self.socket.as_fd());
        FlushOutcome {
            datagrams,
            blocked: self.tx.blocked(),
        }
    }

    fn queued_datagrams(&self) -> u32 {
        self.tx.queued_datagrams()
    }

    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            if !self.tx.blocked() {
                return Poll::Ready(());
            }
            if !self.watching {
                // A send met EAGAIN: wait for the host's next report of writability.
                self.readiness.clear(Interest::Write);
                if self.host.watch_writable(&self.registration).is_err() {
                    // The host will not report, so retry at the next poll.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.watching = true;
            }
            if !self.readiness.is_set(Interest::Write) {
                self.readiness.wake_when_set(Interest::Write, cx.waker());
                return Poll::Pending;
            }
            self.watching = false;
            self.tx.send(self.socket.as_fd());
        }
    }

    fn drain_reports(&mut self, f: impl FnMut(ConnKey, TxReport)) {
        self.tx.drain_reports(f);
    }

    fn take_counters(&mut self) -> TxCounters {
        self.tx.take_counters()
    }
}

impl<H: IoHost> RxBackend for HostBackend<H> {
    /// Makes one `recvmmsg` call while the host has the socket readable. A batch whose every
    /// datagram was discarded is `Ready(Ok(0))`. A batch that fills every buffer leaves the
    /// readiness set, so the caller reads on while its budget lasts. A shorter one, which ends at
    /// the socket's last datagram or at an ICMP error, clears it, and so does EAGAIN. On a socket
    /// that queues errors, an ICMP error from `recvmmsg`, which the call retries past, and EAGAIN
    /// first drain the socket's error queue, which counts in [`icmp_errors`](Self::icmp_errors).
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.readiness.is_set(Interest::Read) {
            match self.rx.recv(self.socket.as_raw_fd(), &mut self.tx) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // A wake without datagrams is the one a report on the error queue causes. On a
                    // socket that queues errors, the receive read the whole queue already.
                    if !mem::take(&mut self.read_full) && !self.tx.queues_errors() {
                        self.tx.drain_errors(self.socket.as_fd());
                    }
                    self.readiness.clear(Interest::Read);
                }
                result => {
                    if result.is_ok() {
                        self.tx.drain_due(self.socket.as_fd());
                        if self.rx.drained() {
                            self.read_full = false;
                            self.readiness.clear(Interest::Read);
                        } else {
                            self.read_full = true;
                        }
                    }
                    return Poll::Ready(result);
                }
            }
        }
        self.readiness.wake_when_set(Interest::Read, cx.waker());
        Poll::Pending
    }

    /// Makes one `recvmmsg` call whatever the readiness says, and leaves the readiness as it is.
    fn poll_recv_now(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        match self.rx.recv(self.socket.as_raw_fd(), &mut self.tx) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            result => Poll::Ready(result),
        }
    }

    fn last_full(&self) -> bool {
        !self.rx.drained()
    }

    fn buffers(&mut self) -> impl Iterator<Item = (&RxMeta, &mut [u8])> {
        self.rx.buffers()
    }

    /// Turns the host's read interest in the socket off.
    fn pause_reads(&mut self) -> io::Result<()> {
        self.host.set_read_interest(&self.registration, false)
    }
}

impl<H: IoHost + Clone> Backend for HostBackend<H> {
    type Options = HostOptions<H>;

    fn bind(addr: SocketAddr, options: &HostOptions<H>) -> io::Result<Self> {
        let host = options.host.clone().ok_or_else(no_host)?;
        Self::from_socket(
            socket::open(addr, None, &options.mmsg.socket)?,
            host,
            &options.mmsg,
        )
    }

    fn connect(remote: SocketAddr, options: &HostOptions<H>) -> io::Result<Self> {
        let host = options.host.clone().ok_or_else(no_host)?;
        let (socket, mmsg) = open_connected(remote, &options.mmsg)?;
        Self::from_socket(socket, host, &mmsg)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket
            .local_addr()?
            .as_socket()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "not an IP socket"))
    }

    fn stats(&mut self) -> Option<IoSamples<'_>> {
        let (rx_delay_us, truncated) = self.rx.samples();
        Some(IoSamples {
            rx_delay_us,
            txtime_lateness_us: self.tx.lateness(),
            truncated,
        })
    }
}

/// Returns the error for options without a host.
fn no_host() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "HostBackend needs HostOptions::host",
    )
}

/// The `epoll_event` data that names the host's own eventfd rather than a socket.
const NOTIFY_TOKEN: u64 = u64::MAX;

/// Events taken from the kernel per [`ManualHost::poll`].
const EVENTS_PER_POLL: usize = 64;

/// An [`IoHost`] on an epoll instance that its owner runs by hand with [`poll`](Self::poll), for a
/// thread without another event loop, such as a test or a benchmark's own loop. It is a cheap
/// handle: clones share one instance, on one thread.
///
/// Sockets are registered level-triggered for reads, once, so one that is left readable is
/// reported again at every poll. Write interest is added only while a backend waits for
/// writability, and removed when it is reported. A [`Notifier`] interrupts a poll from any thread.
#[derive(Clone)]
pub struct ManualHost(Rc<Manual>);

struct Manual {
    epoll: OwnedFd,
    notify: Arc<OwnedFd>,
    /// The registered sockets, by token; a token is an index here.
    sockets: RefCell<Vec<Option<Watched>>>,
    events: RefCell<Vec<libc::epoll_event>>,
    /// The readiness the last poll found, set once the sockets are no longer borrowed.
    found: RefCell<Vec<(Readiness, Interest)>>,
    epoll_ctls: Cell<u64>,
}

struct Watched {
    fd: RawFd,
    readiness: Readiness,
    /// Whether write interest is on, until writability is reported.
    writing: bool,
}

/// A socket's registration with a [`ManualHost`]; dropping it deregisters the socket.
pub struct ManualRegistration {
    host: Rc<Manual>,
    token: usize,
}

impl ManualHost {
    /// Creates a host without sockets.
    pub fn new() -> io::Result<Self> {
        // SAFETY: plain system calls with constant flags; each new descriptor is owned at once.
        let (epoll, notify) = unsafe {
            let epoll = cvt(libc::epoll_create1(libc::EPOLL_CLOEXEC))?;
            let epoll = OwnedFd::from_raw_fd(epoll);
            let notify = cvt(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC))?;
            (epoll, OwnedFd::from_raw_fd(notify))
        };
        epoll_ctl(
            &epoll,
            libc::EPOLL_CTL_ADD,
            notify.as_raw_fd(),
            libc::EPOLLIN,
            NOTIFY_TOKEN,
        )?;
        Ok(Self(Rc::new(Manual {
            epoll,
            notify: Arc::new(notify),
            sockets: RefCell::new(Vec::new()),
            events: RefCell::new(vec![
                libc::epoll_event { events: 0, u64: 0 };
                EVENTS_PER_POLL
            ]),
            found: RefCell::new(Vec::new()),
            epoll_ctls: Cell::new(0),
        })))
    }

    /// Returns a handle that interrupts this host's [`poll`](Self::poll) from any thread.
    pub fn notifier(&self) -> Notifier {
        Notifier(Arc::clone(&self.0.notify))
    }

    /// Returns how many `epoll_ctl` calls the host has made for sockets: one per registration, two
    /// per wait for writability, one per deregistration.
    pub fn epoll_ctls(&self) -> u64 {
        self.0.epoll_ctls.get()
    }

    /// Waits up to `timeout`, or without limit if `None`, for registered sockets to become ready
    /// or for a [`Notifier`], and sets the readiness of every socket the kernel reports. Returns
    /// the number of events, 0 when the wait timed out or was interrupted. The timeout is rounded
    /// up to whole milliseconds.
    pub fn poll(&self, timeout: Option<Duration>) -> io::Result<usize> {
        let timeout = match timeout {
            None => -1,
            Some(timeout) => {
                let millis = timeout.as_nanos().div_ceil(1_000_000);
                i32::try_from(millis).unwrap_or(i32::MAX)
            }
        };
        let manual = &*self.0;
        let mut events = manual.events.borrow_mut();
        // SAFETY: the kernel writes at most `events.len()` entries into `events`, which is live.
        let rc = unsafe {
            libc::epoll_wait(
                manual.epoll.as_raw_fd(),
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                timeout,
            )
        };
        let n = match cvt(rc) {
            Ok(n) => n as usize,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => 0,
            Err(error) => return Err(error),
        };
        let mut found = manual.found.borrow_mut();
        let mut sockets = manual.sockets.borrow_mut();
        for event in &events[..n] {
            // `epoll_event` is packed on x86-64, so its fields are copied out, never borrowed.
            let (flags, token) = (event.events as libc::c_int, event.u64);
            if token == NOTIFY_TOKEN {
                let mut count = [0u8; 8];
                // SAFETY: reads at most 8 bytes into `count`, which is live. Reading resets the
                // eventfd's counter, so the notifications so far end this poll only.
                unsafe { libc::read(manual.notify.as_raw_fd(), count.as_mut_ptr().cast(), 8) };
                continue;
            }
            let Some(token) = usize::try_from(token).ok() else {
                continue;
            };
            let Some(watched) = sockets.get_mut(token).and_then(Option::as_mut) else {
                continue;
            };
            if flags & (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) != 0 {
                found.push((watched.readiness.clone(), Interest::Read));
            }
            if watched.writing && flags & (libc::EPOLLOUT | libc::EPOLLERR | libc::EPOLLHUP) != 0 {
                // One report per request: back to reads only. Should that fail, the next poll
                // reports writability again, which only costs a spurious wake.
                if manual
                    .ctl(libc::EPOLL_CTL_MOD, watched.fd, libc::EPOLLIN, token)
                    .is_ok()
                {
                    watched.writing = false;
                }
                found.push((watched.readiness.clone(), Interest::Write));
            }
        }
        drop(sockets);
        drop(events);
        // Wakers run here, after `sockets` and `events` are released, so they may register and
        // watch sockets.
        for (readiness, interest) in found.drain(..) {
            readiness.set(interest);
        }
        Ok(n)
    }
}

/// The epoll instance's descriptor, which is readable while a registered socket is ready or a
/// [`Notifier`] has notified. A loop that watches it can run [`poll`](ManualHost::poll) whenever
/// it is readable, without blocking.
impl AsFd for ManualHost {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.epoll.as_fd()
    }
}

impl IoHost for ManualHost {
    type Registration = ManualRegistration;

    fn register(&self, fd: BorrowedFd<'_>, readiness: Readiness) -> io::Result<ManualRegistration> {
        let manual = &*self.0;
        let mut sockets = manual.sockets.borrow_mut();
        let token = sockets
            .iter()
            .position(Option::is_none)
            .unwrap_or(sockets.len());
        manual.ctl(libc::EPOLL_CTL_ADD, fd.as_raw_fd(), libc::EPOLLIN, token)?;
        let watched = Watched {
            fd: fd.as_raw_fd(),
            readiness,
            writing: false,
        };
        match sockets.get_mut(token) {
            Some(slot) => *slot = Some(watched),
            None => sockets.push(Some(watched)),
        }
        Ok(ManualRegistration {
            host: Rc::clone(&self.0),
            token,
        })
    }

    fn watch_writable(&self, registration: &ManualRegistration) -> io::Result<()> {
        let manual = &*self.0;
        let mut sockets = manual.sockets.borrow_mut();
        let Some(watched) = sockets[registration.token].as_mut() else {
            return Ok(());
        };
        if watched.writing {
            return Ok(());
        }
        manual.ctl(
            libc::EPOLL_CTL_MOD,
            watched.fd,
            libc::EPOLLIN | libc::EPOLLOUT,
            registration.token,
        )?;
        watched.writing = true;
        Ok(())
    }
}

impl Drop for ManualRegistration {
    fn drop(&mut self) {
        let Some(watched) = self.host.sockets.borrow_mut()[self.token].take() else {
            return;
        };
        // The socket is still open, so this fails only if the descriptor was closed early; it
        // leaves the epoll set then anyway.
        let _ = self
            .host
            .ctl(libc::EPOLL_CTL_DEL, watched.fd, 0, self.token);
    }
}

impl Manual {
    /// Changes a socket's registration, counting the call.
    fn ctl(&self, op: libc::c_int, fd: RawFd, events: libc::c_int, token: usize) -> io::Result<()> {
        self.epoll_ctls.set(self.epoll_ctls.get() + 1);
        epoll_ctl(&self.epoll, op, fd, events, token as u64)
    }
}

/// A handle that wakes a [`ManualHost`] blocked in [`poll`](ManualHost::poll), from any thread.
#[derive(Clone)]
pub struct Notifier(Arc<OwnedFd>);

impl Notifier {
    /// Makes the host's current or next poll return. Notifications before that poll merge.
    pub fn notify(&self) {
        let one = 1u64.to_ne_bytes();
        // SAFETY: writes the 8 bytes of `one`, which is live, to the eventfd. EAGAIN means the
        // counter is already as high as it goes, so the host will wake anyway.
        unsafe { libc::write(self.0.as_raw_fd(), one.as_ptr().cast(), one.len()) };
    }
}

/// Returns the result of a successful call, or the error a failed one set.
fn cvt(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Adds, changes or removes `fd`'s registration with `epoll`.
fn epoll_ctl(
    epoll: &OwnedFd,
    op: libc::c_int,
    fd: RawFd,
    events: libc::c_int,
    token: u64,
) -> io::Result<()> {
    let mut event = libc::epoll_event {
        events: events as u32,
        u64: token,
    };
    // SAFETY: `event` is a live `epoll_event`; the kernel only reads it.
    cvt(unsafe { libc::epoll_ctl(epoll.as_raw_fd(), op, fd, &raw mut event) }).map(drop)
}

#[cfg(test)]
mod netns_tests;

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;
    use std::net::UdpSocket;
    use std::os::fd::AsFd;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::task::Wake;

    use mvfstr_proto::PathId;
    use mvfstr_proto::Release;
    use mvfstr_proto::SegmentSink;
    use mvfstr_proto::TxClass;
    use mvfstr_proto::TxMeta;
    use mvfstr_proto::TxSeqRange;
    use socket2::Domain;
    use socket2::Protocol;
    use socket2::Type;

    use super::*;
    use crate::SocketOptions;
    use crate::sys;

    /// A waker that counts its wakes.
    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn counter() -> (Arc<Count>, Waker) {
        let count = Arc::new(Count::default());
        (Arc::clone(&count), Waker::from(count))
    }

    fn wakes(count: &Count) -> usize {
        count.0.load(Ordering::Relaxed)
    }

    /// A host that registers nothing and records the read interest each call asks for.
    #[derive(Clone, Default)]
    struct Interests(Rc<RefCell<Vec<bool>>>);

    impl IoHost for Interests {
        type Registration = ();

        fn register(&self, _: BorrowedFd<'_>, _: Readiness) -> io::Result<()> {
            Ok(())
        }

        fn watch_writable(&self, (): &()) -> io::Result<()> {
            Ok(())
        }

        fn set_read_interest(&self, (): &(), on: bool) -> io::Result<()> {
            self.0.borrow_mut().push(on);
            Ok(())
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn pausing_reads_turns_the_hosts_read_interest_off() {
        let host = Interests::default();
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions::default(),
        };
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let mut backend = HostBackend::bind(addr, &options).unwrap();
        backend.pause_reads().unwrap();
        assert_eq!(*host.0.borrow(), [false]);
    }

    #[test]
    fn a_set_wakes_the_task_waiting_for_that_interest_once_and_a_clear_undoes_it() {
        let readiness = Readiness::default();
        let (reads, read_waker) = counter();
        let (writes, write_waker) = counter();
        readiness.wake_when_set(Interest::Read, &read_waker);
        readiness.wake_when_set(Interest::Write, &write_waker);
        assert!(!readiness.is_set(Interest::Read) && !readiness.is_set(Interest::Write));

        readiness.set(Interest::Write);
        assert!(readiness.is_set(Interest::Write));
        assert!(!readiness.is_set(Interest::Read), "only the interest set");
        assert_eq!((wakes(&reads), wakes(&writes)), (0, 1));

        readiness.set(Interest::Read);
        readiness.set(Interest::Read);
        assert!(readiness.is_set(Interest::Read));
        assert_eq!(
            wakes(&reads),
            1,
            "a registration is woken once; the task registers again when it waits again"
        );

        readiness.clear(Interest::Read);
        assert!(!readiness.is_set(Interest::Read));
        assert!(
            readiness.is_set(Interest::Write),
            "each interest clears alone"
        );
    }

    /// Fails a test that would otherwise hang; passing runs never reach it.
    const HANG_GUARD: Duration = Duration::from_secs(20);

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_poll_sets_read_readiness_while_a_registered_socket_has_a_datagram() {
        let host = ManualHost::new().unwrap();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let readiness = Readiness::default();
        let (reads, waker) = counter();
        readiness.wake_when_set(Interest::Read, &waker);
        let _registration = host.register(socket.as_fd(), readiness.clone()).unwrap();
        assert_eq!(host.poll(Some(Duration::ZERO)).unwrap(), 0, "nothing yet");
        assert!(!readiness.is_set(Interest::Read));

        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sender
            .send_to(&[7; 40], socket.local_addr().unwrap())
            .unwrap();
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1);
        assert!(readiness.is_set(Interest::Read));
        assert!(
            !readiness.is_set(Interest::Write),
            "no write interest was asked for"
        );
        assert_eq!(wakes(&reads), 1);

        // Level-triggered: a datagram left unread is reported again without registering again.
        readiness.clear(Interest::Read);
        assert_eq!(host.poll(Some(Duration::ZERO)).unwrap(), 1);
        assert!(readiness.is_set(Interest::Read));
        let mut buf = [0; 64];
        assert_eq!(socket.recv(&mut buf).unwrap(), 40);
        readiness.clear(Interest::Read);
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            0,
            "read to EAGAIN"
        );
        assert!(!readiness.is_set(Interest::Read));
    }

    #[test]
    fn a_notifier_ends_a_blocked_poll_from_another_thread_and_is_consumed_by_it() {
        let host = ManualHost::new().unwrap();
        let notifier = host.notifier();
        let other = std::thread::spawn(move || {
            notifier.notify();
            notifier.notify();
        });
        assert_eq!(
            host.poll(Some(HANG_GUARD)).unwrap(),
            1,
            "woken by the notifier"
        );
        other.join().unwrap();
        // Both notifications may land before the poll, in one event.
        let again = host.poll(Some(Duration::ZERO)).unwrap();
        assert!(again <= 1, "{again}");
        assert_eq!(host.poll(Some(Duration::ZERO)).unwrap(), 0, "consumed");
    }

    /// Binds a backend on `host` to an IPv4 loopback port, with `rx_batch` receive buffers.
    fn bind(host: &ManualHost, rx_batch: u16) -> HostBackend<ManualHost> {
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions {
                rx_batch,
                ..MmsgOptions::default()
            },
        };
        HostBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap()
    }

    /// Binds a backend on `host` to an IPv4 loopback port, with `rx_batch` receive buffers and
    /// [`MmsgOptions::recv_errors`].
    fn bind_queueing_errors(host: &ManualHost, rx_batch: u16) -> HostBackend<ManualHost> {
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions {
                rx_batch,
                recv_errors: true,
                ..MmsgOptions::default()
            },
        };
        HostBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap()
    }

    /// Sends one datagram per id in `ids` to `backend`, each of its own length, and returns them.
    fn send(
        sender: &UdpSocket,
        backend: &HostBackend<ManualHost>,
        ids: std::ops::Range<u8>,
    ) -> Vec<Vec<u8>> {
        let to = backend.local_addr().unwrap();
        ids.map(|id| {
            let datagram = vec![id; 10 + usize::from(id)];
            sender.send_to(&datagram, to).unwrap();
            datagram
        })
        .collect()
    }

    /// Sends `count` empty datagrams to `backend`.
    fn send_empty(sender: &UdpSocket, backend: &HostBackend<ManualHost>, count: usize) {
        let to = backend.local_addr().unwrap();
        for _ in 0..count {
            sender.send_to(&[], to).unwrap();
        }
    }

    fn datagrams(backend: &mut HostBackend<ManualHost>) -> Vec<Vec<u8>> {
        backend.buffers().map(|(_, data)| data.to_vec()).collect()
    }

    /// Polls `backend` until it has a batch, running `host` while it waits, and returns the
    /// batch's datagrams.
    fn recv(host: &ManualHost, backend: &mut HostBackend<ManualHost>) -> Vec<Vec<u8>> {
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..8 {
            if let Poll::Ready(n) = backend.poll_recv(&mut cx) {
                let got = datagrams(backend);
                assert_eq!(got.len(), n.unwrap());
                return got;
            }
            host.poll(Some(HANG_GUARD)).unwrap();
        }
        panic!("no batch within 8 host polls");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_reread_reports_the_send_buffer_the_socket_was_resized_to_after_the_open() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 1);
        let opened = backend.caps().send_buffer;
        backend.socket.set_send_buffer_size(64 * 1024).unwrap();
        let resized = backend.socket.send_buffer_size().unwrap();
        assert_ne!(resized, opened, "the kernel took the new size");
        assert_eq!(backend.caps().send_buffer, opened, "as probed at the open");

        backend.reread_send_buffer();
        assert_eq!(backend.caps().send_buffer, resized);
    }

    /// Binds a backend on `host` to an IPv4 loopback port, with kernel release when `txtime` is
    /// set and receive stamps when `rx_timestamps` is.
    fn bind_with(host: &ManualHost, txtime: bool, rx_timestamps: bool) -> HostBackend<ManualHost> {
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions {
                socket: SocketOptions {
                    rx_timestamps,
                    ..SocketOptions::default()
                },
                txtime,
                ..MmsgOptions::default()
            },
        };
        HostBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_socket_with_kernel_release_reports_tx_timestamps_by_key_without_their_datagrams() {
        let host = ManualHost::new().unwrap();
        let flags = |backend: &HostBackend<ManualHost>| {
            crate::sys::get_int(&backend.socket, libc::SOL_SOCKET, libc::SO_TIMESTAMPING).unwrap()
                as u32
        };
        let tx = libc::SOF_TIMESTAMPING_SOFTWARE
            | libc::SOF_TIMESTAMPING_OPT_ID
            | libc::SOF_TIMESTAMPING_OPT_TSONLY;
        // Without receive stamps, the filter keeps receive stamps that another socket turned on
        // for the host out of the receive sets. Kernels before the filter refuse it, and the
        // backend then does not sample.
        let probe = Socket::from(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        let filter = socket::tx_timestamps(&probe, false).is_ok();
        let without = bind_with(&host, true, false);
        assert_eq!(without.tx.samples_tx(), filter);
        assert_eq!(
            flags(&without),
            if filter {
                tx | libc::SOF_TIMESTAMPING_OPT_RX_FILTER
            } else {
                0
            }
        );
        let with = bind_with(&host, true, true);
        assert!(with.tx.samples_tx());
        assert_eq!(flags(&with), tx | libc::SOF_TIMESTAMPING_RX_SOFTWARE);
        assert_eq!(flags(&bind_with(&host, false, false)), 0, "the timer path");
        assert_eq!(
            flags(&bind_with(&host, false, true)),
            libc::SOF_TIMESTAMPING_SOFTWARE | libc::SOF_TIMESTAMPING_RX_SOFTWARE
        );
    }

    /// Sends `dst` one datagram from `backend` released at `release`, after which the backend
    /// samples the next stamped message.
    fn send_sampled(backend: &mut HostBackend<ManualHost>, dst: SocketAddr, release: Instant) {
        let epoch = backend.caps().release.epoch().expect("kernel release");
        backend.tx.sample_next();
        let conn = ConnKey {
            index: 1,
            generation: 1,
        };
        let mut sink = backend.sink(conn);
        let (_, slot) = sink.next_segment(100, TxClass::Data).expect("a slot");
        slot.fill(1);
        sink.end_segment(100);
        sink.end_run(TxMeta {
            path: PathId(0),
            dst,
            src_ip: None,
            tos: 0,
            segment_size: 100,
            segments: 1,
            release: Release::At(epoch.tick_at(release)),
            class: TxClass::Data,
            tx: TxSeqRange { start: 0, end: 1 },
            sealed: true,
        });
        drop(sink);
        assert_eq!(backend.flush(Instant::now()).datagrams, 1);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_tx_timestamp_on_the_error_queue_is_drained_by_the_poll_it_wakes_and_wakes_no_more() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind_with(&host, true, true);
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // Loopback does not have fq, so the datagram leaves at once, 10 ms early.
        send_sampled(
            &mut backend,
            peer.local_addr().unwrap(),
            Instant::now() + Duration::from_millis(10),
        );
        assert_eq!(
            host.poll(Some(HANG_GUARD)).unwrap(),
            1,
            "the report makes the socket report an error, as read readiness"
        );
        assert!(
            backend
                .poll_recv(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "no datagram to receive"
        );
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            0,
            "the poll drained the report"
        );
        let lateness = backend
            .stats()
            .unwrap()
            .txtime_lateness_us
            .samples()
            .to_vec();
        assert!(
            matches!(lateness[..], [late] if late < -8_000),
            "{lateness:?}"
        );
        assert_eq!(backend.take_counters().txtime_early, 1);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_receive_that_empties_the_socket_drains_a_due_tx_timestamp() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind_with(&host, true, true);
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // Released 2 ms ago, so its report is due as soon as it arrives.
        send_sampled(
            &mut backend,
            peer.local_addr().unwrap(),
            Instant::now() - Duration::from_millis(2),
        );
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1, "the report");
        peer.send_to(&[7; 10], backend.local_addr().unwrap())
            .unwrap();
        assert!(matches!(
            backend.poll_recv(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            0,
            "the receive drained the report"
        );
        let lateness = backend
            .stats()
            .unwrap()
            .txtime_lateness_us
            .samples()
            .to_vec();
        assert!(
            matches!(lateness[..], [late] if late >= 2_000),
            "{lateness:?}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_full_batch_drains_a_due_tx_timestamp() {
        let host = ManualHost::new().unwrap();
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions {
                rx_batch: 1,
                txtime: true,
                socket: SocketOptions {
                    rx_timestamps: true,
                    ..SocketOptions::default()
                },
                ..MmsgOptions::default()
            },
        };
        let mut backend =
            HostBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // Released 2 ms ago, so its report is due as soon as it arrives.
        send_sampled(
            &mut backend,
            peer.local_addr().unwrap(),
            Instant::now() - Duration::from_millis(2),
        );
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1, "the report");
        for _ in 0..2 {
            peer.send_to(&[7; 10], backend.local_addr().unwrap())
                .unwrap();
        }
        assert!(
            matches!(
                backend.poll_recv(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(1))
            ),
            "a full batch"
        );
        assert_eq!(
            backend.stats().unwrap().txtime_lateness_us.samples().len(),
            1,
            "the full batch drained the report"
        );
        assert_eq!(
            crate::sys::recv_error(backend.socket.as_raw_fd(), &mut [0; 256])
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
            "the error queue is empty"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_empty_read_after_a_full_batch_leaves_a_report_to_the_wake_it_causes() {
        let host = ManualHost::new().unwrap();
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions {
                rx_batch: 1,
                txtime: true,
                socket: SocketOptions {
                    rx_timestamps: true,
                    ..SocketOptions::default()
                },
                ..MmsgOptions::default()
            },
        };
        let mut backend =
            HostBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // Released 10 ms ahead, so its report is not due yet.
        send_sampled(
            &mut backend,
            peer.local_addr().unwrap(),
            Instant::now() + Duration::from_millis(10),
        );
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1, "the report");
        peer.send_to(&[7; 10], backend.local_addr().unwrap())
            .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(backend.poll_recv(&mut cx), Poll::Ready(Ok(1))),
            "a full batch"
        );
        assert!(backend.poll_recv(&mut cx).is_pending(), "an empty read");
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            1,
            "the report wakes the socket again"
        );
        assert!(backend.poll_recv(&mut cx).is_pending());
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            0,
            "the wake without datagrams drained it"
        );
        assert_eq!(
            backend.stats().unwrap().txtime_lateness_us.samples().len(),
            1
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn stats_lend_the_receive_delays_of_a_socket_with_receive_stamps() {
        let host = ManualHost::new().unwrap();
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions {
                socket: SocketOptions {
                    rx_timestamps: true,
                    ..SocketOptions::default()
                },
                ..MmsgOptions::default()
            },
        };
        let mut backend =
            HostBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // Of different lengths, growing, so GRO keeps each datagram in a buffer of its own.
        let sent = send(&sender, &backend, 0..16);
        std::thread::sleep(Duration::from_millis(2));
        let mut got = Vec::new();
        while got.len() < sent.len() {
            got.extend(recv(&host, &mut backend));
        }
        assert_eq!(got, sent);

        let stats = backend.stats().expect("a HostBackend lends its samples");
        let delays = stats.rx_delay_us.samples().to_vec();
        assert_eq!(delays.len(), 1, "one buffer in 16: {delays:?}");
        assert!(delays[0] >= 2000, "it waited at least 2 ms: {delays:?}");
        assert!(stats.txtime_lateness_us.samples().is_empty());
        stats.rx_delay_us.clear();
        assert!(backend.stats().unwrap().rx_delay_us.samples().is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_short_batch_clears_read_readiness_and_the_next_poll_waits_without_a_receive() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..3);
        assert_eq!(recv(&host, &mut backend), sent);
        assert!(
            !backend.readiness.is_set(Interest::Read),
            "3 datagrams in 32 buffers emptied the socket"
        );

        let (woken, waker) = counter();
        assert!(
            backend
                .poll_recv(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert_eq!(
            backend.rx.calls, 1,
            "the poll after a short batch reads nothing"
        );
        backend.readiness.set(Interest::Read);
        assert_eq!(wakes(&woken), 1, "the pending poll registered the task");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn datagrams_that_arrive_after_a_short_batch_wake_the_task_and_are_delivered() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..3);
        assert_eq!(recv(&host, &mut backend), sent);
        let (woken, waker) = counter();
        let mut cx = Context::from_waker(&waker);

        // Datagrams that arrive before the next poll wait for the host to report the socket.
        let late = send(&sender, &backend, 3..5);
        assert!(
            backend.poll_recv(&mut cx).is_pending(),
            "the short batch emptied the socket"
        );
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1);
        assert_eq!(wakes(&woken), 1);
        assert!(matches!(backend.poll_recv(&mut cx), Poll::Ready(Ok(2))));
        assert_eq!(datagrams(&mut backend), late);

        // So do datagrams that arrive after a pending poll.
        assert!(backend.poll_recv(&mut cx).is_pending());
        let later = send(&sender, &backend, 5..7);
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1);
        assert_eq!(wakes(&woken), 2);
        assert!(matches!(backend.poll_recv(&mut cx), Poll::Ready(Ok(2))));
        assert_eq!(datagrams(&mut backend), later);
        assert_eq!(
            backend.rx.calls, 3,
            "one receive per batch, and none that found the socket empty"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_full_batch_reads_on_without_a_wake_and_the_short_batch_after_it_clears_readiness() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 4);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sent = send(&sender, &backend, 0..6);
        assert_eq!(recv(&host, &mut backend), sent[..4]);
        assert!(
            backend.readiness.is_set(Interest::Read),
            "a full batch leaves the socket readable"
        );

        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(backend.poll_recv(&mut cx), Poll::Ready(Ok(2))),
            "read on without a wake"
        );
        assert_eq!(datagrams(&mut backend), sent[4..]);
        assert!(
            !backend.readiness.is_set(Interest::Read),
            "the batch of 2 was short"
        );
        assert!(backend.poll_recv(&mut cx).is_pending());
        assert_eq!(backend.rx.calls, 2);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_full_batch_of_only_discarded_datagrams_reads_on_and_a_short_one_clears_readiness() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 4);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        send_empty(&sender, &backend, 4);
        let sent = send(&sender, &backend, 7..8);
        assert!(recv(&host, &mut backend).is_empty());
        assert!(
            backend.readiness.is_set(Interest::Read),
            "4 empty datagrams fill the batch, so the socket may hold more"
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(backend.poll_recv(&mut cx), Poll::Ready(Ok(1))),
            "read on without a wake"
        );
        assert_eq!(datagrams(&mut backend), sent);
        assert!(
            !backend.readiness.is_set(Interest::Read),
            "the batch of 1 was short"
        );

        send_empty(&sender, &backend, 2);
        assert!(recv(&host, &mut backend).is_empty());
        assert!(
            !backend.readiness.is_set(Interest::Read),
            "a short batch clears readiness also when every datagram in it was discarded"
        );
        assert!(backend.poll_recv(&mut cx).is_pending());
        assert_eq!(backend.rx.calls, 3);
    }

    /// Waits until the socket of `backend` has something to read, so a receive now does not
    /// depend on timing.
    fn wait_readable(backend: &HostBackend<ManualHost>) {
        let mut ready = libc::pollfd {
            fd: backend.socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live `pollfd`; the timeout only guards against a hang.
        let n = unsafe { libc::poll(&raw mut ready, 1, HANG_GUARD.as_millis() as libc::c_int) };
        assert_eq!(n, 1, "readable within the hang guard");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn receiving_now_reads_datagrams_a_short_batch_left_unreported() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let first = send(&sender, &backend, 0..1);
        assert_eq!(recv(&host, &mut backend), first);
        assert_eq!(backend.rx.calls, 1);

        let late = send(&sender, &backend, 1..3);
        wait_readable(&backend);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            backend.poll_recv(&mut cx).is_pending(),
            "the short batch cleared readiness, and the host has not polled since"
        );
        assert_eq!(backend.rx.calls, 1);
        assert!(matches!(backend.poll_recv_now(&mut cx), Poll::Ready(Ok(2))));
        assert_eq!(datagrams(&mut backend), late);
        assert_eq!(backend.rx.calls, 2);
        assert!(
            !backend.readiness.is_set(Interest::Read),
            "receiving now left the readiness clear"
        );
        assert!(backend.poll_recv(&mut cx).is_pending());
        assert_eq!(backend.rx.calls, 2);
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            0,
            "the level-triggered host does not report the socket the receive emptied"
        );
        assert!(!backend.readiness.is_set(Interest::Read));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn receiving_now_on_an_empty_socket_is_pending_and_a_later_datagram_still_wakes_the_task() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let first = send(&sender, &backend, 0..3);
        assert_eq!(recv(&host, &mut backend), first);

        let (woken, waker) = counter();
        let mut cx = Context::from_waker(&waker);
        assert!(
            backend.poll_recv(&mut cx).is_pending(),
            "registers the task"
        );
        assert!(
            backend.poll_recv_now(&mut cx).is_pending(),
            "the socket is empty"
        );
        assert_eq!(backend.rx.calls, 2, "one receive found the socket empty");
        assert_eq!(wakes(&woken), 0);

        let later = send(&sender, &backend, 3..4);
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1);
        assert_eq!(wakes(&woken), 1, "the registration stood");
        assert!(matches!(backend.poll_recv(&mut cx), Poll::Ready(Ok(1))));
        assert_eq!(datagrams(&mut backend), later);
        assert_eq!(backend.rx.calls, 3);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn after_receiving_now_the_reactors_report_of_the_same_datagrams_costs_at_most_one_empty_receive()
     {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let first = send(&sender, &backend, 0..1);
        assert_eq!(recv(&host, &mut backend), first);
        let late = send(&sender, &backend, 1..3);
        wait_readable(&backend);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(backend.poll_recv_now(&mut cx), Poll::Ready(Ok(2))));
        assert_eq!(datagrams(&mut backend), late);

        // A level-triggered host reports only what is still queued.
        assert_eq!(host.poll(Some(Duration::ZERO)).unwrap(), 0);
        assert!(!backend.readiness.is_set(Interest::Read));
        assert!(backend.poll_recv(&mut cx).is_pending());
        assert_eq!(backend.rx.calls, 2, "the host's poll cost no receive");

        // A full batch of 32 leaves the 33rd datagram, which the next poll reports.
        let mut sent = send(&sender, &backend, 0..33);
        wait_readable(&backend);
        assert!(matches!(
            backend.poll_recv_now(&mut cx),
            Poll::Ready(Ok(32))
        ));
        assert!(backend.last_full());
        assert_eq!(datagrams(&mut backend), sent[..32]);
        assert!(!backend.readiness.is_set(Interest::Read));
        assert_eq!(host.poll(Some(Duration::ZERO)).unwrap(), 1);
        assert!(backend.readiness.is_set(Interest::Read));
        assert!(matches!(backend.poll_recv(&mut cx), Poll::Ready(Ok(1))));
        assert_eq!(datagrams(&mut backend), sent.split_off(32));
        assert_eq!(backend.rx.calls, 4);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn last_full_is_set_exactly_when_a_call_fills_every_buffer() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 32);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(!backend.last_full(), "before any receive");

        let sent = send(&sender, &backend, 0..32);
        assert_eq!(recv(&host, &mut backend), sent);
        assert!(backend.last_full(), "32 datagrams fill the 32 buffers");

        let mut cx = Context::from_waker(Waker::noop());
        send(&sender, &backend, 0..31);
        assert!(matches!(backend.poll_recv(&mut cx), Poll::Ready(Ok(31))));
        assert!(!backend.last_full(), "31 datagrams leave a buffer empty");

        send_empty(&sender, &backend, 32);
        wait_readable(&backend);
        assert!(
            matches!(backend.poll_recv_now(&mut cx), Poll::Ready(Ok(0))),
            "a full batch of only discarded datagrams makes no buffer available"
        );
        assert!(backend.last_full(), "but the call filled every buffer");
        send(&sender, &backend, 0..2);
        wait_readable(&backend);
        assert!(matches!(backend.poll_recv_now(&mut cx), Poll::Ready(Ok(2))));
        assert!(!backend.last_full());
    }

    /// How long a loopback port unreachable has to reach a socket; it takes well under a
    /// millisecond.
    const ICMP_WAIT: Duration = Duration::from_secs(2);

    /// Sends one datagram from `backend`'s socket to a closed loopback port, and returns once the
    /// port unreachable has reached the socket, whose poll then reports an error.
    fn draw_port_unreachable(backend: &HostBackend<ManualHost>) {
        let closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = closed.local_addr().unwrap();
        drop(closed);
        backend.socket.send_to(&[1; 10], &to.into()).unwrap();
        let mut ready = libc::pollfd {
            fd: backend.socket.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one live `pollfd`; the timeout only bounds the wait.
        let n = unsafe { libc::poll(&raw mut ready, 1, ICMP_WAIT.as_millis() as libc::c_int) };
        assert!(
            n == 1 && ready.revents & libc::POLLERR != 0,
            "the port unreachable never reached the socket; without IP_RECVERR an unconnected \
             socket ignores it"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_queued_icmp_error_costs_one_error_queue_read_and_one_that_finds_the_queue_empty() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind_queueing_errors(&host, 32);
        let mut cx = Context::from_waker(Waker::noop());

        // The receive takes the pending error, reads the queued error and then the empty queue,
        // and its next `recvmmsg` meets EAGAIN without reading the queue again.
        draw_port_unreachable(&backend);
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1);
        assert!(backend.poll_recv(&mut cx).is_pending());
        assert_eq!(
            (
                backend.icmp_errors(),
                backend.tx.errqueue_reads,
                backend.rx.calls
            ),
            (1, 2, 2),
            "the receive that took the pending error"
        );
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            0,
            "the socket fell quiet"
        );

        // A send takes the pending error first, so the receive meets EAGAIN, then reads the queued
        // error and the empty queue.
        draw_port_unreachable(&backend);
        let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let refused = backend
            .socket
            .send_to(&[2; 10], &sink.local_addr().unwrap().into())
            .unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::ECONNREFUSED));
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1);
        assert!(backend.poll_recv(&mut cx).is_pending());
        assert_eq!(
            (
                backend.icmp_errors(),
                backend.tx.errqueue_reads,
                backend.rx.calls
            ),
            (2, 4, 3),
            "the receive that met EAGAIN"
        );
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            0,
            "the socket fell quiet"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn only_a_socket_that_queues_errors_has_its_error_queue_read() {
        let host = ManualHost::new().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let queueing = MmsgOptions {
            recv_errors: true,
            ..MmsgOptions::default()
        };

        // A UDP socket queues errors, so a receive that meets EAGAIN reads its empty error queue.
        let mut udp = bind_queueing_errors(&host, 32);
        udp.readiness.set(Interest::Read);
        assert!(udp.poll_recv(&mut cx).is_pending());
        assert_eq!((udp.rx.calls, udp.tx.errqueue_reads), (1, 1), "UDP");

        // A Unix datagram socket refuses the option and has no error queue: a read with
        // MSG_ERRQUEUE would take one of its datagrams.
        let (a, _b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let socket = Socket::from(OwnedFd::from(a));
        let mut unix = HostBackend::from_socket(socket, host.clone(), &queueing).unwrap();
        unix.readiness.set(Interest::Read);
        assert!(unix.poll_recv(&mut cx).is_pending());
        assert_eq!((unix.rx.calls, unix.tx.errqueue_reads), (1, 0), "Unix");
    }

    /// Returns `socket`'s value of the integer option `name` at `level`.
    fn sockopt(socket: &Socket, level: libc::c_int, name: libc::c_int) -> libc::c_int {
        sys::get_int(socket, level, name).unwrap()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_default_server_socket_has_no_ip_recverr_and_never_reads_its_error_queue() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind(&host, 32);
        assert_eq!(
            sockopt(&backend.socket, libc::IPPROTO_IP, libc::IP_RECVERR),
            0,
            "the option is off by default"
        );
        backend.readiness.set(Interest::Read);
        assert!(
            backend
                .poll_recv(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(
            (backend.rx.calls, backend.tx.errqueue_reads),
            (1, 0),
            "the receive that met EAGAIN made no other system call"
        );
        assert_eq!(backend.icmp_errors(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_option_gives_a_handed_over_socket_ip_recverr_and_a_dual_stack_one_both_options() {
        let host = ManualHost::new().unwrap();
        let queueing = MmsgOptions {
            recv_errors: true,
            ..MmsgOptions::default()
        };

        let v4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        v4.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        let v4 = HostBackend::from_socket(v4, host.clone(), &queueing).unwrap();
        assert_eq!(
            sockopt(&v4.socket, libc::IPPROTO_IP, libc::IP_RECVERR),
            1,
            "IP_RECVERR on an AF_INET socket"
        );

        // IPv4-mapped sends and their ICMP errors on a dual-stack socket follow IP_RECVERR.
        let dual = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        dual.set_only_v6(false).unwrap();
        dual.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())
            .unwrap();
        let dual = HostBackend::from_socket(dual, host.clone(), &queueing).unwrap();
        assert_eq!(
            (
                sockopt(&dual.socket, libc::IPPROTO_IP, libc::IP_RECVERR),
                sockopt(&dual.socket, libc::IPPROTO_IPV6, libc::IPV6_RECVERR),
            ),
            (1, 1),
            "IP_RECVERR and IPV6_RECVERR on a dual-stack socket"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_socket_opened_for_a_client_connection_never_gets_ip_recverr() {
        let host = ManualHost::new().unwrap();
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions {
                recv_errors: true,
                ..MmsgOptions::default()
            },
        };
        let mut client = HostBackend::connect(server.local_addr().unwrap(), &options).unwrap();
        assert_eq!(
            sockopt(&client.socket, libc::IPPROTO_IP, libc::IP_RECVERR),
            0,
            "the option is the server socket's"
        );
        client.readiness.set(Interest::Read);
        assert!(
            client
                .poll_recv(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(
            (client.rx.calls, client.tx.errqueue_reads),
            (1, 0),
            "the receive that met EAGAIN read no error queue"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_handed_over_socket_that_already_queues_errors_is_drained_without_the_option() {
        let host = ManualHost::new().unwrap();
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        socket
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        sys::set_int(&socket, libc::IPPROTO_IP, libc::IP_RECVERR, 1).unwrap();
        let mut backend =
            HostBackend::from_socket(socket, host.clone(), &MmsgOptions::default()).unwrap();
        assert_eq!(
            sockopt(&backend.socket, libc::IPPROTO_IP, libc::IP_RECVERR),
            1,
            "the backend leaves the socket's own setting"
        );

        // A queued error would keep a level-triggered host reporting the socket until it is read,
        // so the drain follows what the socket does, not the option.
        backend.readiness.set(Interest::Read);
        assert!(
            backend
                .poll_recv(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(
            (backend.rx.calls, backend.tx.errqueue_reads),
            (1, 1),
            "the receive that met EAGAIN read the empty error queue"
        );
    }

    /// Binds a backend on `host` to an IPv4 loopback port with kernel release, receive stamps and
    /// [`MmsgOptions::recv_errors`], so that its error queue holds both TX timestamp reports and
    /// ICMP errors.
    fn bind_sampling_with_recv_errors(host: &ManualHost) -> HostBackend<ManualHost> {
        let options = HostOptions {
            host: Some(host.clone()),
            mmsg: MmsgOptions {
                socket: SocketOptions {
                    rx_timestamps: true,
                    ..SocketOptions::default()
                },
                txtime: true,
                recv_errors: true,
                ..MmsgOptions::default()
            },
        };
        HostBackend::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &options).unwrap()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn with_ip_recverr_a_tx_timestamp_reaches_its_message_and_is_not_an_icmp_error() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind_sampling_with_recv_errors(&host);
        assert!(backend.tx.samples_tx());
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // Loopback does not have fq, so the datagram leaves at once, 10 ms early.
        send_sampled(
            &mut backend,
            peer.local_addr().unwrap(),
            Instant::now() + Duration::from_millis(10),
        );
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1, "the report");
        // The receive meets EAGAIN, which reads the error queue on a socket with IP_RECVERR.
        assert!(
            backend
                .poll_recv(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let lateness = backend
            .stats()
            .unwrap()
            .txtime_lateness_us
            .samples()
            .to_vec();
        assert!(
            matches!(lateness[..], [late] if late < -8_000),
            "{lateness:?}"
        );
        assert_eq!(backend.take_counters().txtime_early, 1);
        assert_eq!(backend.icmp_errors(), 0, "a report is not an ICMP error");
        assert_eq!(
            host.poll(Some(Duration::ZERO)).unwrap(),
            0,
            "the error queue is empty"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn with_tx_sampling_an_icmp_error_counts_once_and_gives_no_sample() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind_sampling_with_recv_errors(&host);
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // A port unreachable queues an error and sets the pending error, which a send takes, so
        // the receive below meets neither and only the due drain reads the queued error.
        draw_port_unreachable(&backend);
        let refused = backend
            .socket
            .send_to(&[2; 10], &peer.local_addr().unwrap().into())
            .unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::ECONNREFUSED));
        // Released 2 ms ago, so its report, queued behind the error, is due as soon as it arrives.
        // Loopback takes the TX timestamp within the send.
        send_sampled(
            &mut backend,
            peer.local_addr().unwrap(),
            Instant::now() - Duration::from_millis(2),
        );
        peer.send_to(&[7; 10], backend.local_addr().unwrap())
            .unwrap();
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1);
        assert!(matches!(
            backend.poll_recv(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(backend.icmp_errors(), 1, "the error counts once");
        let lateness = backend
            .stats()
            .unwrap()
            .txtime_lateness_us
            .samples()
            .to_vec();
        assert!(
            matches!(lateness[..], [late] if late >= 2_000),
            "only the report gives a sample: {lateness:?}"
        );
        assert_eq!(
            sys::recv_error(backend.socket.as_raw_fd(), &mut [0; 256])
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
            "the error queue is empty"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn with_tx_sampling_an_icmp_error_behind_a_report_is_read_and_fails_no_send() {
        let host = ManualHost::new().unwrap();
        let mut backend = bind_sampling_with_recv_errors(&host);
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // Released 2 ms ago, so its report is due as soon as it arrives. Loopback takes the TX
        // timestamp within the send.
        send_sampled(
            &mut backend,
            peer.local_addr().unwrap(),
            Instant::now() - Duration::from_millis(2),
        );
        // A port unreachable queues behind the report and sets the pending error, which is taken
        // here as a send would take it.
        let closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = closed.local_addr().unwrap();
        drop(closed);
        backend.socket.send_to(&[1; 10], &to.into()).unwrap();
        let deadline = Instant::now() + ICMP_WAIT;
        let taken = loop {
            if let Some(error) = backend.socket.take_error().unwrap() {
                break error;
            }
            assert!(
                Instant::now() < deadline,
                "the port unreachable never reached the socket"
            );
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(taken.raw_os_error(), Some(libc::ECONNREFUSED));

        // The receive's due drain reads the report, after which no message waits, and the error.
        peer.send_to(&[7; 10], backend.local_addr().unwrap())
            .unwrap();
        assert_eq!(host.poll(Some(HANG_GUARD)).unwrap(), 1);
        assert!(matches!(
            backend.poll_recv(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(
            backend
                .socket
                .take_error()
                .unwrap()
                .map(|error| error.raw_os_error()),
            None,
            "taking the report set the pending error again, and reading the error cleared it"
        );
        assert_eq!(backend.icmp_errors(), 1, "the error counts once");
        let lateness = backend
            .stats()
            .unwrap()
            .txtime_lateness_us
            .samples()
            .to_vec();
        assert!(
            matches!(lateness[..], [late] if late >= 2_000),
            "the report gives its sample: {lateness:?}"
        );
    }
}
