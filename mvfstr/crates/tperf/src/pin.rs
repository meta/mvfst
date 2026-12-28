/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `--pin`: best effort, the server pins itself to the first CPU it may run on and the client to
//! the first one on another physical core of the same package, so the two run on distinct cores
//! when started with the same affinity mask, as mvfst's tperf does. A server of several workers
//! pins each worker to a CPU of its own, on distinct physical cores while there are any.

use std::fs;
use std::io;
use std::mem;
use std::path::Path;

use crate::flags::Mode;

/// Where a CPU sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Topology {
    /// The physical package (socket).
    pub(crate) package: u32,
    /// The core within the package; SMT siblings share it.
    pub(crate) core: u32,
}

/// Returns the CPU that `mode` pins to among `allowed`, which is in ascending order, given each
/// CPU's topology where known.
pub(crate) fn select_cpu(
    mode: Mode,
    allowed: &[usize],
    topology: impl Fn(usize) -> Option<Topology>,
) -> Option<usize> {
    let &server = allowed.first()?;
    if mode == Mode::Server {
        return Some(server);
    }
    let another_core = topology(server).and_then(|ours| {
        allowed.iter().copied().find(|&cpu| {
            topology(cpu)
                .is_some_and(|theirs| theirs.package == ours.package && theirs.core != ours.core)
        })
    });
    Some(another_core.or(allowed.get(1).copied()).unwrap_or(server))
}

/// Returns the CPUs that the `workers` workers of a server pin to among `allowed`, which is in
/// ascending order, given each CPU's topology where known: one per worker, in worker order. The
/// first is the server's CPU, `allowed[0]`. Then come the CPUs of physical cores not taken yet,
/// those in the first CPU's package before those in other packages, and then the rest, each group
/// in ascending order. Without the first CPU's topology the order is ascending. More workers than
/// CPUs take the same order again.
pub(crate) fn select(
    workers: usize,
    allowed: &[usize],
    topology: impl Fn(usize) -> Option<Topology>,
) -> Vec<usize> {
    let topologies: Vec<Option<Topology>> = allowed.iter().map(|&cpu| topology(cpu)).collect();
    let mut order = Vec::with_capacity(allowed.len());
    if let Some(&Some(first)) = topologies.first() {
        // A physical core is a package and a core within it.
        let mut taken = vec![first];
        order.push(0);
        for same_package in [true, false] {
            for (index, cpu) in topologies.iter().enumerate() {
                if let Some(cpu) = cpu
                    && (cpu.package == first.package) == same_package
                    && !taken.contains(cpu)
                {
                    taken.push(*cpu);
                    order.push(index);
                }
            }
        }
    }
    let rest: Vec<usize> = (0..allowed.len())
        .filter(|index| !order.contains(index))
        .collect();
    order.extend(rest);
    order
        .iter()
        .cycle()
        .take(workers)
        .map(|&index| allowed[index])
        .collect()
}

/// Returns the CPUs that [`select`] picks for the `workers` workers of a server among `allowed`,
/// with the topology that sysfs reports.
pub(crate) fn worker_cpus(workers: usize, allowed: &[usize]) -> Vec<usize> {
    let root = Path::new(SYSFS_CPUS);
    select(workers, allowed, |cpu| topology_in(root, cpu))
}

/// Reads the topology of `cpu` from the sysfs CPU directory `root` ([`SYSFS_CPUS`] on a live
/// system), or `None` if its files are missing or do not hold numbers.
pub(crate) fn topology_in(root: &Path, cpu: usize) -> Option<Topology> {
    let dir = root.join(format!("cpu{cpu}/topology"));
    let read = |name| fs::read_to_string(dir.join(name)).ok()?.trim().parse().ok();
    Some(Topology {
        package: read("physical_package_id")?,
        core: read("core_id")?,
    })
}

/// Pins the calling thread, and the threads it starts later, to the CPU [`select_cpu`] picks for
/// `mode` among those it may run on now, and returns that CPU.
pub(crate) fn pin(mode: Mode) -> io::Result<usize> {
    let root = Path::new(SYSFS_CPUS);
    let cpu = select_cpu(mode, &allowed_cpus()?, |cpu| topology_in(root, cpu))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no CPU to run on"))?;
    pin_to(cpu)?;
    Ok(cpu)
}

/// The sysfs CPU directory [`topology_in`] reads on a live system.
const SYSFS_CPUS: &str = "/sys/devices/system/cpu";

/// The CPUs a `cpu_set_t` holds.
const SET_SIZE: usize = libc::CPU_SETSIZE as usize;

/// Returns the CPUs the calling thread may run on, in ascending order.
#[expect(unsafe_code, reason = "sched_getaffinity(2) through libc")]
pub(crate) fn allowed_cpus() -> io::Result<Vec<usize>> {
    // SAFETY: a `cpu_set_t` is a bit array, for which all zeros is valid.
    let mut set: libc::cpu_set_t = unsafe { mem::zeroed() };
    // SAFETY: `set` is a writable `cpu_set_t` of the size passed; pid 0 is the calling thread.
    if unsafe { libc::sched_getaffinity(0, size_of_val(&set), &mut set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((0..SET_SIZE)
        // SAFETY: every index is below `CPU_SETSIZE`, so within `set`.
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
        .collect())
}

/// Lets the calling thread, and the threads it starts later, run only on `cpu`.
#[expect(unsafe_code, reason = "sched_setaffinity(2) through libc")]
pub(crate) fn pin_to(cpu: usize) -> io::Result<()> {
    if cpu >= SET_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("CPU {cpu} is beyond a cpu_set_t"),
        ));
    }
    // SAFETY: a `cpu_set_t` is a bit array, for which all zeros is valid.
    let mut set: libc::cpu_set_t = unsafe { mem::zeroed() };
    // SAFETY: `cpu` is below `CPU_SETSIZE`, so within `set`.
    unsafe { libc::CPU_SET(cpu, &mut set) };
    // SAFETY: `set` is a `cpu_set_t` of the size passed; pid 0 is the calling thread.
    if unsafe { libc::sched_setaffinity(0, size_of_val(&set), &set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns `cpu`'s topology in a layout of SMT sibling pairs 2k and 2k + 1, all in one package.
    fn siblings_in_pairs(cpu: usize) -> Option<Topology> {
        Some(Topology {
            package: 0,
            core: (cpu / 2) as u32,
        })
    }

    #[test]
    fn the_server_takes_the_first_cpu_and_the_client_another_core() {
        let allowed = [8, 9, 10, 11];
        assert_eq!(
            select_cpu(Mode::Server, &allowed, siblings_in_pairs),
            Some(8)
        );
        assert_eq!(
            select_cpu(Mode::Client, &allowed, siblings_in_pairs),
            Some(10),
            "not 9, the server's SMT sibling"
        );
        assert_eq!(
            select_cpu(Mode::Client, &allowed, |_| None),
            Some(9),
            "the second CPU when the topology is unknown"
        );
        let other_package = |cpu| {
            Some(Topology {
                package: u32::from(cpu == 2),
                core: 0,
            })
        };
        assert_eq!(
            select_cpu(Mode::Client, &[0, 1, 2], other_package),
            Some(1),
            "never a core of another package"
        );
        assert_eq!(select_cpu(Mode::Client, &[5], siblings_in_pairs), Some(5));
        assert_eq!(select_cpu(Mode::Server, &[], siblings_in_pairs), None);
    }

    #[test]
    fn workers_take_distinct_physical_cores_before_smt_siblings() {
        let allowed: Vec<usize> = (0..16).collect();
        assert_eq!(select(4, &allowed, siblings_in_pairs), [0, 2, 4, 6]);
        assert_eq!(
            select(4, &[0, 1, 2, 3], siblings_in_pairs),
            [0, 2, 1, 3],
            "then the siblings of the cores taken, in ascending order"
        );
        assert_eq!(
            select(3, &[9, 10, 11, 12, 13], siblings_in_pairs),
            [9, 10, 12],
            "from the first CPU allowed, whatever its position in its core"
        );
    }

    #[test]
    fn workers_take_the_cores_of_the_first_cpus_package_before_those_of_other_packages() {
        // Packages alternate, even CPUs on package 0 and odd ones on 1, one CPU per core; the
        // cores of each package are numbered from 0, so CPUs 0 and 1 have the same core number.
        let alternating = |cpu: usize| {
            Some(Topology {
                package: (cpu % 2) as u32,
                core: (cpu / 2) as u32,
            })
        };
        let allowed: Vec<usize> = (0..8).collect();
        assert_eq!(select(3, &allowed, alternating), [0, 2, 4]);
        assert_eq!(select(6, &allowed, alternating), [0, 2, 4, 6, 1, 3]);
        assert_eq!(
            select(4, &[5, 6, 7, 8], alternating),
            [5, 7, 6, 8],
            "the package of the first CPU allowed comes first"
        );
        // Two packages of four cores of two SMT siblings: CPUs 0 to 7 on package 0, 8 to 15 on 1.
        let two_packages = |cpu: usize| {
            Some(Topology {
                package: (cpu / 8) as u32,
                core: ((cpu % 8) / 2) as u32,
            })
        };
        let allowed: Vec<usize> = (0..16).collect();
        assert_eq!(select(6, &allowed, two_packages), [0, 2, 4, 6, 8, 10]);
        assert_eq!(
            select(16, &allowed, two_packages),
            [0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15],
            "every physical core before any sibling"
        );
    }

    #[test]
    fn without_a_topology_workers_take_the_cpus_in_ascending_order_and_wrap_around() {
        assert_eq!(select(3, &[4, 5, 6, 7], |_| None), [4, 5, 6]);
        assert_eq!(
            select(5, &[4, 5], |_| None),
            [4, 5, 4, 5, 4],
            "more workers than CPUs"
        );
        assert_eq!(
            select(5, &[0, 1, 2, 3], siblings_in_pairs),
            [0, 2, 1, 3, 0],
            "more workers than CPUs, in the order of the first round"
        );
    }

    #[test]
    fn one_worker_takes_the_servers_cpu() {
        for allowed in [&[8, 9, 10, 11][..], &[3], &[0, 5, 9]] {
            assert_eq!(
                select(1, allowed, siblings_in_pairs),
                [select_cpu(Mode::Server, allowed, siblings_in_pairs).unwrap()],
                "{allowed:?}"
            );
            assert_eq!(
                select(1, allowed, |_| None),
                [select_cpu(Mode::Server, allowed, |_| None).unwrap()],
                "{allowed:?} without a topology"
            );
        }
    }

    #[test]
    fn the_topology_comes_from_the_sysfs_files() {
        let root =
            std::env::temp_dir().join(format!("mvfstr-tperf-topology-{}", std::process::id()));
        let cpu = |n: usize, package: &str, core: &str| {
            let dir = root.join(format!("cpu{n}/topology"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("physical_package_id"), package).unwrap();
            fs::write(dir.join("core_id"), core).unwrap();
        };
        cpu(3, "0\n", "17\n");
        cpu(4, "1\n", "core\n");
        assert_eq!(
            topology_in(&root, 3),
            Some(Topology {
                package: 0,
                core: 17,
            })
        );
        assert_eq!(topology_in(&root, 4), None, "a value that is not a number");
        assert_eq!(topology_in(&root, 5), None, "no such CPU");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_pinned_thread_may_run_only_on_its_cpu() {
        std::thread::spawn(|| {
            let allowed = allowed_cpus().unwrap();
            assert!(!allowed.is_empty());
            assert!(allowed.is_sorted());
            let last = *allowed.last().unwrap();
            pin_to(last).unwrap();
            assert_eq!(allowed_cpus().unwrap(), [last]);
            let error = pin_to(libc::CPU_SETSIZE as usize).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                allowed_cpus().unwrap(),
                [last],
                "a refused pin changes nothing"
            );
        })
        .join()
        .unwrap();
    }

    #[test]
    fn each_side_pins_itself_to_the_cpu_it_selects() {
        for mode in [Mode::Server, Mode::Client] {
            std::thread::spawn(move || {
                let allowed = allowed_cpus().unwrap();
                let expected = select_cpu(mode, &allowed, |cpu| {
                    topology_in(Path::new(SYSFS_CPUS), cpu)
                })
                .unwrap();
                assert_eq!(pin(mode).unwrap(), expected, "{mode:?}");
                assert_eq!(allowed_cpus().unwrap(), [expected], "{mode:?}");
            })
            .join()
            .unwrap();
        }
    }
}
