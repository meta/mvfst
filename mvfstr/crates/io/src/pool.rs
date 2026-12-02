/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The buffers that the [`HostBackend`](crate::HostBackend)s of one event loop's thread share.
//!
//! A server with many sockets per thread, most of them idle at any moment, would hold a full
//! receive batch and a full transmit pool on every socket. With an [`IoPools`], each backend opened
//! with it starts small, and the buffers of a busy one come from the pools, within one bound for
//! the thread whatever its traffic.

use std::cell::Cell;
use std::io;
use std::ops::Add;
use std::rc::Rc;
use std::time::Instant;

use crate::rx::RxStorage;

/// The sizes of an [`IoPools`] and of the buffers of each backend opened with it. The defaults
/// hold 18 backends per thread on 40 threads, and the successor of one of them while its address
/// is rebound, within 190,000,000 B with every receive storage made and the budget spent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolOptions {
    /// Buffers in the receive batch that the backends share. Default 32.
    pub rx_batch: u16,
    /// Bytes per receive buffer, in the shared batch and in each backend's own storage. Default
    /// 65,536, which holds any datagram or GRO run.
    pub rx_buffer: u32,
    /// Buffers in the receive storage of a backend's own. Default 1.
    pub rx_own: u16,
    /// Transmit slots each backend starts with, more than its urgent slots. Default 8.
    pub tx_start: u32,
    /// Bytes by which the transmit halves of the backends, together, may grow past their start.
    /// Default 853,552, what one backend's 8 slots of 1,500 B take to grow to 512.
    pub tx_budget: usize,
}

impl PoolOptions {
    /// Checks that every receive storage the pools make holds at least one buffer.
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.rx_batch == 0 || self.rx_own == 0 || self.rx_buffer == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rx_batch, rx_own and rx_buffer must be positive",
            ));
        }
        Ok(())
    }
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            rx_batch: 32,
            rx_buffer: 65_536,
            rx_own: 1,
            tx_start: 8,
            tx_budget: 853_552,
        }
    }
}

/// The buffers that the backends of one thread share, by `Rc`, with no lock: clones are handles
/// to one set of pools.
#[derive(Clone)]
pub struct IoPools(Rc<Pools>);

struct Pools {
    options: PoolOptions,
    /// The receive batch, once made, while no backend holds it.
    batch: Cell<Option<RxStorage>>,
    /// The bytes of the receive batch, once made.
    batch_bytes: Cell<Option<Footprint>>,
    /// The bytes left of the transmit budget.
    tx_left: Cell<usize>,
}

impl IoPools {
    /// Creates pools sized by `options`, without any buffer yet.
    pub fn new(options: PoolOptions) -> Self {
        Self(Rc::new(Pools {
            tx_left: Cell::new(options.tx_budget),
            options,
            batch: Cell::new(None),
            batch_bytes: Cell::new(None),
        }))
    }

    /// Returns the sizes the pools were created with.
    pub fn options(&self) -> &PoolOptions {
        &self.0.options
    }

    /// Returns the bytes the pools hold themselves, not counting what a backend holds: the receive
    /// batch once made, whichever backend holds it.
    pub fn footprint(&self) -> Footprint {
        self.0.batch_bytes.get().unwrap_or_default()
    }

    /// Takes the receive batch, making it the first time. Returns `None` while a backend holds it.
    pub(crate) fn take_batch(&self) -> Option<RxStorage> {
        if self.0.batch_bytes.get().is_none() {
            let options = &self.0.options;
            let batch = RxStorage::new(
                usize::from(options.rx_batch),
                options.rx_buffer as usize,
                Instant::now(),
            );
            self.0.batch_bytes.set(Some(batch.footprint()));
            return Some(batch);
        }
        self.0.batch.take()
    }

    /// Gives back the receive batch that [`take_batch`](Self::take_batch) returned.
    pub(crate) fn give_back(&self, batch: RxStorage) {
        let held = self.0.batch.replace(Some(batch));
        debug_assert!(held.is_none(), "a second receive batch came back");
    }

    /// Returns the bytes left of the transmit budget.
    pub fn tx_budget_left(&self) -> usize {
        self.0.tx_left.get()
    }

    /// Draws `bytes` from the transmit budget, if that many are left. Returns whether it did.
    pub(crate) fn draw(&self, bytes: usize) -> bool {
        let left = self.0.tx_left.get();
        if bytes > left {
            return false;
        }
        self.0.tx_left.set(left - bytes);
        true
    }

    /// Gives back `bytes` that [`draw`](Self::draw) drew from the transmit budget.
    pub(crate) fn refund(&self, bytes: usize) {
        let left = self.0.tx_left.get() + bytes;
        debug_assert!(
            left <= self.0.options.tx_budget,
            "more came back to the transmit budget than it holds"
        );
        self.0.tx_left.set(left);
    }
}

/// The heap bytes of a backend's or the pools' buffers, by capacity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Footprint {
    /// Receive buffers.
    pub rx_buffers: usize,
    /// The receive buffers' addresses, control space, iovecs, headers and metadata, and the
    /// receive-delay reservoir.
    pub rx_side: usize,
    /// The transmit slots.
    pub tx_pool: usize,
    /// The arrays sized by the transmit slots or the messages per call, and the TX lateness
    /// samples.
    pub tx_side: usize,
    /// The largest single allocation among them.
    pub largest: usize,
}

impl Footprint {
    /// Returns the bytes of the receive buffers and the transmit slots.
    pub fn pools(&self) -> usize {
        self.rx_buffers + self.tx_pool
    }

    /// Returns every byte counted.
    pub fn total(&self) -> usize {
        self.rx_buffers + self.rx_side + self.tx_pool + self.tx_side
    }
}

impl Add for Footprint {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            rx_buffers: self.rx_buffers + other.rx_buffers,
            rx_side: self.rx_side + other.rx_side,
            tx_pool: self.tx_pool + other.tx_pool,
            tx_side: self.tx_side + other.tx_side,
            largest: self.largest.max(other.largest),
        }
    }
}

/// Returns the bytes a heap array of `capacity` `T`s holds.
pub(crate) fn bytes_of<T>(capacity: usize) -> usize {
    capacity * size_of::<T>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MmsgOptions;
    use crate::ReleaseSupport;
    use crate::TxCaps;
    use crate::rx::Rx;
    use crate::tx::Tx;
    use crate::tx::TxConfig;

    /// The bound on a server process's io buffers: 190 MB.
    const BOUND: usize = 190_000_000;

    /// The transmit half of a server socket with `options`, its slots from `pools`, that samples
    /// TX timestamps, as proxygend's sockets with a build horizon do, which holds the most.
    fn server_tx(options: &MmsgOptions, pools: &IoPools) -> Tx {
        let caps = TxCaps {
            max_segments: 64,
            max_datagram: options.max_datagram,
            gro: true,
            ecn: false,
            pktinfo: true,
            release: ReleaseSupport::None,
            send_buffer: 0,
        };
        let config = TxConfig {
            slots: options.tx_slots,
            urgent_slots: options.urgent_slots,
            max_unsent: options.max_unsent,
            batch: usize::from(options.tx_batch),
            connected: false,
            ipv6: false,
            bound_ip: None,
            sample_tx: true,
        };
        Tx::pooled(caps, config, pools)
    }

    #[test]
    fn every_endpoint_of_18_addresses_and_one_rebinding_on_40_workers_grown_to_its_maximum_stays_inside_190_mb()
     {
        const HOSTS: usize = 40;
        // 18 addresses, and the successor of one of them while that address is rebound in
        // process, which has two endpoints on each host until the older one goes.
        const PER_HOST: usize = 19;
        let options = MmsgOptions::default();
        let (mut endpoints, mut owners) = (Footprint::default(), Footprint::default());
        for _ in 0..HOSTS {
            let pools = IoPools::new(PoolOptions::default());
            // Every socket reads TTLs and takes receive stamps, the larger receive state.
            let mut host: Vec<(Rx, Tx)> = (0..PER_HOST)
                .map(|_| (Rx::pooled(&pools, true, true), server_tx(&options, &pools)))
                .collect();
            // The worst case: one endpoint holds the host's batch, and every endpoint holds
            // the storage of its own that it made once it met the batch held.
            for (rx, _) in &mut host {
                rx.acquire();
            }
            host[0].0.release();
            host[1].0.release();
            host[1].0.acquire();
            host[0].0.acquire();
            for (_, tx) in &mut host {
                while tx.grow() {}
            }
            let most = options.tx_slots as usize * usize::from(options.max_datagram);
            assert_eq!(
                host[0].1.footprint().tx_pool,
                most,
                "the first endpoint grew to as many transmit slots as a socket without pools has"
            );
            for (i, (rx, tx)) in host.iter().enumerate() {
                let rx = rx.footprint();
                assert!(
                    rx.rx_buffers > 0,
                    "endpoint {i} holds storage of its own: {rx:?}"
                );
                endpoints = endpoints + rx + tx.footprint();
            }
            owners = owners + pools.footprint();
        }
        let all = endpoints + owners;
        eprintln!(
            "{HOSTS} hosts of {PER_HOST} endpoints at full growth: endpoints {endpoints:?}, \
             pools {owners:?}; receive {} B, transmit {} B, total {} B",
            all.rx_buffers + all.rx_side,
            all.tx_pool + all.tx_side,
            all.total()
        );
        assert!(
            all.total() <= BOUND,
            "{} B at full growth, against {BOUND} B: receive {} B, transmit {} B",
            all.total(),
            all.rx_buffers + all.rx_side,
            all.tx_pool + all.tx_side
        );
    }
}
