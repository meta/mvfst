/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The in-process predecessor chain: server drivers on one thread that share a server address, as
//! a server rebound in process leaves its old driver beside the new one.

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::rc::Rc;
use std::rc::Weak;

use mvfstr_proto::CidChain;
use mvfstr_proto::ConnectionId;
use mvfstr_proto::MemberId;
use mvfstr_proto::RxMeta;

use crate::turn::WaitingQueue;

/// Why [`EndpointHandle::set_predecessor`](crate::EndpointHandle::set_predecessor) refused a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// The two drivers do not serve the same local address.
    OtherAddress,
    /// A driver has stopped, the older one or this one.
    Stopped,
    /// The older driver is this one.
    Itself,
    /// This driver is linked already.
    Linked,
    /// The older driver has a successor already.
    HasSuccessor,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OtherAddress => "the drivers serve different addresses",
            Self::Stopped => "a driver has stopped",
            Self::Itself => "a driver cannot follow itself",
            Self::Linked => "the driver is linked already",
            Self::HasSuccessor => "the older driver has a successor already",
        })
    }
}

impl std::error::Error for ChainError {}

/// What a chain asks of a member's core, so that drivers of any application and backend link.
pub(crate) trait ChainMember {
    /// Returns the server socket's address, if the driver serves.
    fn local_addr(&self) -> Option<SocketAddr>;

    /// Returns whether the driver is ending.
    fn stopped(&self) -> bool;

    /// Returns the driver's link state, if it has one.
    fn linked(&self) -> Option<&Linked>;

    /// Returns the driver's link state, made on first use.
    fn link(&self) -> &Linked;

    /// Returns whether the driver's endpoint routes `cid`. A borrowed endpoint, which no member
    /// should find, answers that it does.
    fn holds(&self, cid: &ConnectionId) -> bool;

    /// Replaces what the driver's endpoint asks about the IDs it does not route.
    fn set_hook(&self, hook: Option<Box<dyn CidChain>>);

    /// Copies `datagram` into the driver's inbox, and wakes the driver if the inbox was empty.
    /// Returns whether it took the datagram.
    fn hand(&self, meta: &RxMeta, datagram: &[u8]) -> bool;
}

/// A driver's link state.
#[derive(Default)]
pub(crate) struct Linked {
    /// The driver's chain and its number there, while it is linked.
    membership: RefCell<Option<(Rc<Chain>, MemberId)>>,
    /// The datagrams other members handed the driver.
    pub(crate) inbox: RefCell<ChainInbox>,
    /// Whether the driver has stopped reading its server socket.
    pub(crate) paused: Cell<bool>,
    /// Whether the server socket's backend is still to be paused, once the driver has routed the
    /// rest of a batch a work-budget stop left.
    pub(crate) pause_due: Cell<bool>,
    /// The wakes that hand-offs into the inbox made.
    #[cfg(test)]
    pub(crate) wakes: Cell<u64>,
}

impl Linked {
    /// Hands `datagram` to member `id` of the driver's chain; returns whether that member took it.
    pub(crate) fn hand(&self, id: MemberId, meta: &RxMeta, datagram: &[u8]) -> bool {
        let membership = self.membership.borrow();
        let owner = membership.as_ref().and_then(|(chain, _)| chain.member(id));
        drop(membership);
        owner.is_some_and(|owner| owner.hand(meta, datagram))
    }
}

/// The datagrams other members handed a driver, oldest first, in buffers it reuses: each copy goes
/// into a buffer that an earlier datagram left, so a warm inbox allocates nothing.
#[derive(Default)]
pub(crate) struct ChainInbox {
    queue: VecDeque<(RxMeta, Vec<u8>)>,
    free: Vec<Vec<u8>>,
    /// The bytes charged for the datagrams queued.
    bytes: usize,
    /// The allocations the inbox has made: buffers made or grown, and growth of its queue and
    /// free list.
    #[cfg(test)]
    pub(crate) allocations: u64,
}

impl ChainInbox {
    /// Queues a copy of `datagram` if it fits within `bound` bytes, each datagram charged as a
    /// waiting queue charges it; returns whether it fit.
    pub(crate) fn push(&mut self, meta: &RxMeta, datagram: &[u8], bound: usize) -> bool {
        let charge = WaitingQueue::charge(datagram.len());
        if charge > bound.saturating_sub(self.bytes) {
            return false;
        }
        self.bytes += charge;
        #[cfg(test)]
        let queue = self.queue.capacity();
        let mut buffer = self.free.pop().unwrap_or_default();
        #[cfg(test)]
        let held = buffer.capacity();
        buffer.clear();
        buffer.extend_from_slice(datagram);
        #[cfg(test)]
        {
            self.allocations += u64::from(buffer.capacity() != held);
        }
        self.queue.push_back((*meta, buffer));
        #[cfg(test)]
        {
            self.allocations += u64::from(self.queue.capacity() != queue);
        }
        true
    }

    /// Takes the oldest datagram.
    pub(crate) fn pop(&mut self) -> Option<(RxMeta, Vec<u8>)> {
        let (meta, datagram) = self.queue.pop_front()?;
        self.bytes -= WaitingQueue::charge(datagram.len());
        Some((meta, datagram))
    }

    /// Takes back the buffer of a datagram that [`pop`](Self::pop) returned.
    pub(crate) fn recycle(&mut self, buffer: Vec<u8>) {
        #[cfg(test)]
        let free = self.free.capacity();
        self.free.push(buffer);
        #[cfg(test)]
        {
            self.allocations += u64::from(self.free.capacity() != free);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// The linked drivers on one thread, oldest first, by the numbers the chain gave them. A member
/// that has dropped no longer upgrades, and the next change prunes it.
#[derive(Default)]
pub(crate) struct Chain {
    members: RefCell<Vec<(MemberId, Weak<dyn ChainMember>)>>,
    next: Cell<u32>,
}

impl Chain {
    /// Appends `member` under a new number.
    fn add(self: &Rc<Self>, member: &Rc<dyn ChainMember>) {
        let id = MemberId::new(self.next.get());
        self.next.set(self.next.get() + 1);
        let mut members = self.members.borrow_mut();
        members.retain(|(_, member)| member.strong_count() > 0);
        members.push((id, Rc::downgrade(member)));
        drop(members);
        *member.link().membership.borrow_mut() = Some((Rc::clone(self), id));
        member.set_hook(Some(Box::new(Hook {
            chain: Rc::clone(self),
            own: id,
        })));
    }

    /// Returns member `id`, unless it has left or dropped.
    fn member(&self, id: MemberId) -> Option<Rc<dyn ChainMember>> {
        let members = self.members.borrow();
        let (_, member) = members.iter().find(|(other, _)| *other == id)?;
        member.upgrade()
    }

    /// Returns the newest member that has not dropped.
    fn newest(&self) -> Option<MemberId> {
        let members = self.members.borrow();
        let mut live = members.iter().rev();
        live.find(|(_, member)| member.strong_count() > 0)
            .map(|(id, _)| *id)
    }

    /// Takes member `id` out, and the members that have dropped. The others stay linked to each
    /// other, and one left alone returns to no chain.
    fn leave(&self, id: MemberId) {
        let alone = {
            let mut members = self.members.borrow_mut();
            members.retain(|(other, member)| *other != id && member.strong_count() > 0);
            match members.as_slice() {
                [(_, last)] => last.upgrade(),
                _ => None,
            }
        };
        if let Some(last) = alone {
            self.members.borrow_mut().clear();
            if let Some(linked) = last.linked() {
                linked.membership.take();
            }
            last.set_hook(None);
        }
    }
}

/// What a member's endpoint asks about an ID it does not route: which other member that has not
/// dropped routes it, newest first, as mvfst's `dispatchToLinkedWorker` walks back from the newest
/// linked worker.
struct Hook {
    chain: Rc<Chain>,
    own: MemberId,
}

#[cfg(test)]
thread_local! {
    /// The calls of every hook on this thread.
    pub(crate) static HOOK_CALLS: Cell<u64> = const { Cell::new(0) };
}

impl CidChain for Hook {
    fn routes(&self, cid: &ConnectionId) -> Option<MemberId> {
        #[cfg(test)]
        HOOK_CALLS.set(HOOK_CALLS.get() + 1);
        let members = self.chain.members.borrow();
        let mut others = members.iter().rev().filter(|(id, _)| *id != self.own);
        others.find_map(|(id, member)| member.upgrade()?.holds(cid).then_some(*id))
    }
}

/// Takes `member` out of its chain, if it is in one, and clears its endpoint's hook. The members
/// before and after it stay linked to each other, and one left alone returns to no chain.
pub(crate) fn leave(member: &dyn ChainMember) {
    let Some((chain, id)) = member.linked().and_then(|linked| linked.membership.take()) else {
        return;
    };
    member.set_hook(None);
    chain.leave(id);
}

/// Returns why `older` would refuse a newer driver behind it, as [`link`] checks it, without
/// linking: it has stopped, or a newer driver follows it.
pub(crate) fn accepts_successor(older: &dyn ChainMember) -> Result<(), ChainError> {
    if older.stopped() {
        return Err(ChainError::Stopped);
    }
    let membership = older
        .linked()
        .and_then(|linked| linked.membership.borrow().clone());
    match membership {
        Some((chain, id)) if chain.newest() != Some(id) => Err(ChainError::HasSuccessor),
        _ => Ok(()),
    }
}

/// Links `newer` behind `older`, as [`EndpointHandle::set_predecessor`](
/// crate::EndpointHandle::set_predecessor) describes.
pub(crate) fn link(
    newer: Rc<dyn ChainMember>,
    older: Rc<dyn ChainMember>,
) -> Result<(), ChainError> {
    if std::ptr::addr_eq(Rc::as_ptr(&newer), Rc::as_ptr(&older)) {
        return Err(ChainError::Itself);
    }
    if older.stopped() {
        return Err(ChainError::Stopped);
    }
    let addr = newer.local_addr();
    if addr.is_none() || addr != older.local_addr() {
        return Err(ChainError::OtherAddress);
    }
    let membership = |member: &Rc<dyn ChainMember>| {
        member
            .linked()
            .and_then(|linked| linked.membership.borrow().clone())
    };
    if membership(&newer).is_some() {
        return Err(ChainError::Linked);
    }
    let chain = match membership(&older) {
        Some((chain, id)) if chain.newest() == Some(id) => chain,
        Some(_) => return Err(ChainError::HasSuccessor),
        None => {
            let chain = Rc::<Chain>::default();
            chain.add(&older);
            chain
        }
    };
    chain.add(&newer);
    Ok(())
}
