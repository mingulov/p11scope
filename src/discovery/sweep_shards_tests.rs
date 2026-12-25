//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C7 A4: the sharded maps sweep is the serial sweep, result for result and
//! charge for charge, at every ceiling.

use super::*;
use crate::discovery::scan::{
    IO_CEILING_REASON, InventoryDiscoveryLimits, InventoryRetainedLimits, InventoryWindowLimits,
    MAPS_CEILING_REASON, MAPS_ENTRY_CEILING_REASON, MapsSweepBudgetState, SCAN_CLOCK_REASON,
    SCAN_DEADLINE_REASON, ScanLimits, WindowId,
};
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

const T0: u64 = 1_000_000;

thread_local! {
    /// The pid this thread opened last: the fake clock reads it, so every
    /// clock reading during one pid's read is a function of that pid, on
    /// any thread, in any interleaving.
    static CURRENT: Cell<u32> = const { Cell::new(0) };
}

/// The fake clock: `T0 + 10 * pid`, or no clock for pids in `broken`.
fn clock(broken: &HashSet<u32>) -> impl Fn() -> Option<u64> + Sync + '_ {
    move || {
        let pid = CURRENT.with(Cell::get);
        (!broken.contains(&pid)).then(|| T0 + 10 * u64::from(pid))
    }
}

/// One pid's fake `/proc/<pid>/maps`.
#[derive(Clone)]
enum Maps {
    Missing,
    Text {
        bytes: Vec<u8>,
        chunk: usize,
        fail_after: Option<usize>,
    },
}

/// A deterministic population: sizes, line counts and short-read sizes
/// vary by pid; some pids are gone, some fail mid-read.
fn world(pids: &[u32]) -> BTreeMap<u32, Maps> {
    pids.iter()
        .map(|&pid| {
            let maps = if pid % 11 == 3 {
                Maps::Missing
            } else {
                let lines = 1 + (pid as usize * 7) % 13;
                let mut bytes = Vec::new();
                for line in 0..lines as u64 {
                    let start = 0x7f00_0000_0000 + u64::from(pid) * 0x10_0000 + line * 0x1000;
                    bytes.extend_from_slice(
                        format!(
                            "{start:x}-{:x} r-xp {:08x} 08:01 {} /usr/lib/libp{pid}-{line}.so\n",
                            start + 0x1000,
                            line * 0x1000,
                            1000 + u64::from(pid)
                        )
                        .as_bytes(),
                    );
                }
                Maps::Text {
                    chunk: 7 + (pid as usize * 13) % 97,
                    fail_after: (pid % 17 == 5).then_some(1 + (pid as usize % 3)),
                    bytes,
                }
            };
            (pid, maps)
        })
        .collect()
}

struct FakeReader {
    bytes: Vec<u8>,
    offset: usize,
    chunk: usize,
    reads: usize,
    fail_after: Option<usize>,
    served: &'static AtomicU64,
}

impl Read for FakeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.fail_after == Some(self.reads) {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        self.reads += 1;
        let n = self
            .chunk
            .min(buf.len())
            .min(self.bytes.len() - self.offset);
        buf[..n].copy_from_slice(&self.bytes[self.offset..self.offset + n]);
        self.offset += n;
        self.served.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

type Results = Vec<(u32, Result<Vec<MapEntry>, String>)>;

struct Run {
    results: Results,
    state: MapsSweepBudgetState,
    threads: usize,
    served: u64,
}

/// One sweep over `world` with `shards` shards (1 = the serial path),
/// against the budget `make` builds.
fn run(
    world: &BTreeMap<u32, Maps>,
    shards: usize,
    limits: MapsReadLimits,
    broken_clock: &HashSet<u32>,
    make: &dyn Fn() -> CaptureWorkBudget,
) -> Run {
    let served: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
    let threads = Mutex::new(HashSet::new());
    // The run thread counts even when a known stop skips every open: the
    // sweep still ran (recording the stop per pid) on this one thread.
    threads.lock().unwrap().insert(std::thread::current().id());
    let pids: Vec<u32> = world.keys().copied().collect();
    let open = |pid: u32| -> std::io::Result<FakeReader> {
        CURRENT.with(|current| current.set(pid));
        threads.lock().unwrap().insert(std::thread::current().id());
        match &world[&pid] {
            Maps::Missing => Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
            Maps::Text {
                bytes,
                chunk,
                fail_after,
            } => Ok(FakeReader {
                bytes: bytes.clone(),
                offset: 0,
                chunk: *chunk,
                reads: 0,
                fail_after: *fail_after,
                served,
            }),
        }
    };
    let now = clock(broken_clock);
    let mut budget = make();
    let mut results = Vec::new();
    sweep_maps(
        &pids,
        &mut budget,
        shards,
        limits,
        &open,
        &now,
        &mut |pid, result| results.push((pid, result)),
    );
    let threads = threads.lock().unwrap().len();
    Run {
        results,
        state: budget.maps_sweep_state_for_test(),
        threads,
        served: served.load(Ordering::Relaxed),
    }
}

/// Serial against every shard count from 2 to 5 (5 > the pid count's
/// natural split for some lists), for one budget shape: equal results in
/// pid order and an equal final budget state.
fn assert_equivalent(
    world: &BTreeMap<u32, Maps>,
    limits: MapsReadLimits,
    broken_clock: &HashSet<u32>,
    make: &dyn Fn() -> CaptureWorkBudget,
    what: &str,
) -> Results {
    let serial = run(world, 1, limits, broken_clock, make);
    assert_eq!(serial.threads, 1, "{what}: serial is one thread");
    for shards in 2..=5 {
        let sharded = run(world, shards, limits, broken_clock, make);
        assert_eq!(
            sharded.results.len(),
            world.len(),
            "{what}: one result per pid ({shards} shards)"
        );
        assert_eq!(
            sharded.results, serial.results,
            "{what}: results ({shards} shards)"
        );
        assert_eq!(
            sharded.state, serial.state,
            "{what}: budget state ({shards} shards)"
        );
    }
    serial.results
}

fn pids(n: u32) -> Vec<u32> {
    (1..=n).map(|i| 100 + i * 3).collect()
}

fn snapshot_len(maps: &Maps) -> u64 {
    match maps {
        Maps::Missing => 0,
        Maps::Text { bytes, .. } => bytes.len() as u64,
    }
}

fn legacy(total_bytes: u64) -> impl Fn() -> CaptureWorkBudget {
    move || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 1 << 20,
            total_bytes,
        })
    }
}

fn reasons(results: &Results) -> Vec<&str> {
    results
        .iter()
        .filter_map(|(_, result)| result.as_ref().err().map(String::as_str))
        .collect()
}

#[test]
fn shard_ranges_cover_every_index_once_in_order() {
    for len in 0..40 {
        for shards in 1..=6 {
            let ranges = shard_ranges(len, shards);
            assert!(!ranges.is_empty());
            assert!(ranges.len() <= shards.max(1));
            let flat: Vec<usize> = ranges.iter().cloned().flatten().collect();
            assert_eq!(
                flat,
                (0..len).collect::<Vec<_>>(),
                "len {len} shards {shards}"
            );
            let sizes: Vec<usize> = ranges.iter().map(ExactSizeIterator::len).collect();
            let (min, max) = (sizes.iter().min().unwrap(), sizes.iter().max().unwrap());
            assert!(max - min <= 1, "balanced: {sizes:?}");
        }
    }
}

#[test]
fn shard_count_is_coarse_and_capped() {
    assert_eq!(shard_count(4096, 1), 1);
    assert_eq!(shard_count(4096, 2), 2);
    assert_eq!(shard_count(4096, 4), 4);
    assert_eq!(shard_count(4096, 64), MAX_SHARD_THREADS);
    assert_eq!(shard_count(MIN_PIDS_PER_SHARD * 2 - 1, 4), 1);
    assert_eq!(shard_count(MIN_PIDS_PER_SHARD * 2, 4), 2);
    assert_eq!(shard_count(MIN_PIDS_PER_SHARD * 3, 4), 3);
    assert_eq!(shard_count(0, 4), 1);
    assert_eq!(shard_count(10, 0), 1);
}

#[test]
fn the_shard_knob_parses_like_the_proof_stat_knob() {
    assert_eq!(parse_thread_knob(None, 4), None);
    assert_eq!(parse_thread_knob(Some("0"), 4), Some(1));
    assert_eq!(parse_thread_knob(Some("1"), 4), Some(1));
    assert_eq!(parse_thread_knob(Some(" 3 "), 4), Some(3));
    assert_eq!(parse_thread_knob(Some("+2"), 4), Some(2));
    assert_eq!(parse_thread_knob(Some("99"), 4), Some(4));
    assert_eq!(parse_thread_knob(Some("-1"), 4), None);
    assert_eq!(parse_thread_knob(Some("two"), 4), None);
    let (threads, note) = resolve_thread_knob(
        SHARD_THREADS_VAR,
        "shard",
        MAX_SHARD_THREADS,
        Some(std::ffi::OsStr::new("1")),
        2,
    );
    assert_eq!(threads, Some(1));
    assert_eq!(
        note.as_deref(),
        Some("p11scope: P11SCOPE_SHARD_THREADS=1 selects 1 shard thread")
    );
    let (threads, note) = resolve_thread_knob(
        SHARD_THREADS_VAR,
        "shard",
        MAX_SHARD_THREADS,
        Some(std::ffi::OsStr::new("x\x1b")),
        2,
    );
    assert_eq!(threads, None);
    assert_eq!(
        note.as_deref(),
        Some(
            "p11scope: ignoring invalid P11SCOPE_SHARD_THREADS=x\\u{1b}; using the default 2 shard threads"
        )
    );
    assert_eq!(
        resolve_thread_knob(SHARD_THREADS_VAR, "shard", 4, None, 2),
        (None, None)
    );
}

/// No ceiling: every shard count gives the serial results (reads, gone
/// pids, mid-read I/O errors) and the same I/O charge, and the shards
/// really run on more than one thread.
#[test]
fn sharded_sweep_equals_serial_without_a_ceiling() {
    let world = world(&pids(60));
    let results = assert_equivalent(
        &world,
        MapsReadLimits::LIVE,
        &HashSet::new(),
        &legacy(1 << 30),
        "unbounded",
    );
    assert!(results.iter().filter(|(_, r)| r.is_ok()).count() > 40);
    assert!(
        results
            .iter()
            .any(|(_, r)| r.as_ref().is_err_and(|e| e.contains("os error 2")))
    );
    assert!(
        results
            .iter()
            .any(|(_, r)| r.as_ref().is_err_and(|e| e.contains("os error 5")))
    );
    let sharded = run(
        &world,
        4,
        MapsReadLimits::LIVE,
        &HashSet::new(),
        &legacy(1 << 30),
    );
    assert!(
        sharded.threads > 1,
        "sharding must use more than one thread"
    );
}

/// The capture I/O ceiling (a byte total over all pids) crossed at every
/// offset of the sweep: inside each shard, on shard boundaries, exactly at
/// a snapshot's end (which the serial read still refuses: it needs one
/// more allowed byte to see end of file), and before the first byte.
#[test]
fn sharded_sweep_equals_serial_at_every_capture_io_ceiling() {
    let world = world(&pids(48));
    let total: u64 = world.values().map(snapshot_len).sum();
    let mut ends = Vec::new();
    let mut sum = 0;
    for maps in world.values() {
        sum += snapshot_len(maps);
        ends.push(sum);
    }
    let mut ceilings: Vec<u64> = (0..=total + 5).step_by(97).collect();
    for end in &ends {
        ceilings.extend([end.saturating_sub(1), *end, end + 1]);
    }
    let mut refused_mid_shard = false;
    for ceiling in ceilings {
        let results = assert_equivalent(
            &world,
            MapsReadLimits::LIVE,
            &HashSet::new(),
            &legacy(ceiling),
            &format!("capture I/O ceiling {ceiling}"),
        );
        let first = results
            .iter()
            .position(|(_, r)| r.as_ref().is_err_and(|e| e == IO_CEILING_REASON));
        refused_mid_shard |= first.is_some_and(|i| i > 12 && i % 12 != 0);
    }
    assert!(refused_mid_shard, "the ceiling must land inside a shard");
}

/// A shard reads no more than its share of the capture I/O that was left
/// when the sweep began, plus one chunk: past the ceiling it stops.
#[test]
fn a_shard_stops_reading_once_the_capture_io_is_spent() {
    let world = world(&pids(48));
    let ceiling = 600;
    let serial = run(
        &world,
        1,
        MapsReadLimits::LIVE,
        &HashSet::new(),
        &legacy(ceiling),
    );
    assert_eq!(serial.served, ceiling);
    for shards in 2..=4 {
        let sharded = run(
            &world,
            shards,
            MapsReadLimits::LIVE,
            &HashSet::new(),
            &legacy(ceiling),
        );
        assert!(
            sharded.served <= ceiling * shards as u64,
            "{shards} shards read {} bytes",
            sharded.served
        );
    }
}

/// The per-snapshot byte and entry ceilings on pids in the middle of a
/// shard: the same refusals, and the same bytes charged for the refused
/// reads.
#[test]
fn sharded_sweep_equals_serial_at_snapshot_byte_and_entry_ceilings() {
    let world = world(&pids(48));
    for max_bytes in [60, 300, 700] {
        let limits = MapsReadLimits {
            max_bytes,
            max_entries: MapsReadLimits::LIVE.max_entries,
            chunk: 64,
        };
        let results = assert_equivalent(
            &world,
            limits,
            &HashSet::new(),
            &legacy(1 << 30),
            &format!("max_bytes {max_bytes}"),
        );
        assert!(reasons(&results).contains(&MAPS_CEILING_REASON));
    }
    for max_entries in [1, 4, 9] {
        let limits = MapsReadLimits {
            max_bytes: MapsReadLimits::LIVE.max_bytes,
            max_entries,
            chunk: 50,
        };
        let results = assert_equivalent(
            &world,
            limits,
            &HashSet::new(),
            &legacy(1 << 30),
            &format!("max_entries {max_entries}"),
        );
        assert!(reasons(&results).contains(&MAPS_ENTRY_CEILING_REASON));
    }
}

/// A deadline crossed at every pid of the sweep: the serial sweep refuses
/// from the first pid read at or after it (reporting the reason once, on
/// that pid) and every later one; the shards give exactly that.
#[test]
fn sharded_sweep_equals_serial_at_every_deadline() {
    let world = world(&pids(48));
    let pids: Vec<u32> = world.keys().copied().collect();
    let mut deadlines: Vec<u64> = pids.iter().map(|pid| T0 + 10 * u64::from(*pid)).collect();
    deadlines.extend(pids.iter().map(|pid| T0 + 10 * u64::from(*pid) + 5));
    deadlines.push(T0);
    for deadline in deadlines {
        let make = move || {
            let mut budget = legacy(1 << 30)();
            budget.set_deadline(Some(deadline));
            budget
        };
        let results = assert_equivalent(
            &world,
            MapsReadLimits::LIVE,
            &HashSet::new(),
            &make,
            &format!("deadline {deadline}"),
        );
        let refused: Vec<u32> = results
            .iter()
            .filter(|(_, r)| r.as_ref().is_err_and(|e| e == SCAN_DEADLINE_REASON))
            .map(|(pid, _)| *pid)
            .collect();
        let late = pids
            .iter()
            .filter(|pid| {
                T0 + 10 * u64::from(**pid) >= deadline && !matches!(world[pid], Maps::Missing)
            })
            .count();
        assert_eq!(refused.len(), late, "deadline {deadline}");
    }
}

/// A clock that fails on one pid mid-shard stops the sweep there with the
/// clock reason, in both paths.
#[test]
fn sharded_sweep_equals_serial_when_the_clock_fails_mid_shard() {
    let world = world(&pids(48));
    let broken: HashSet<u32> = [world.keys().nth(20).copied().unwrap()].into();
    let make = || {
        let mut budget = legacy(1 << 30)();
        budget.set_deadline(Some(u64::MAX));
        budget
    };
    let results = assert_equivalent(&world, MapsReadLimits::LIVE, &broken, &make, "clock");
    assert!(reasons(&results).contains(&SCAN_CLOCK_REASON));
}

fn inventory_budget(window_io: u64, deadline: u64, scan: bool) -> CaptureWorkBudget {
    let limits = InventoryDiscoveryLimits::new(
        window_io,
        InventoryWindowLimits::new(window_io, 1 << 20, 64, 1 << 16, 64).unwrap(),
        InventoryRetainedLimits::new(16, 16, 16, 4, 4, 64 * 1024).unwrap(),
    )
    .unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    if scan {
        let token = budget.begin_window(WindowId::new(1), deadline).unwrap();
        budget.checkpoint(token).unwrap();
    }
    budget
}

/// Inventory policy: the window's I/O ceiling sets a sticky stop (with
/// the window's stop reason and exhaustion count), and the window deadline
/// applies, crossed inside a shard; both paths agree on all of it.
#[test]
fn sharded_sweep_equals_serial_under_an_inventory_window() {
    let world = world(&pids(48));
    let total: u64 = world.values().map(snapshot_len).sum();
    let pids: Vec<u32> = world.keys().copied().collect();
    for window_io in [1, total / 3, total / 2 + 7, total + 1, total * 2] {
        for deadline in [
            T0,
            T0 + 10 * u64::from(pids[17]) + 1,
            T0 + 10 * u64::from(pids[40]),
            u64::MAX,
        ] {
            let make = move || inventory_budget(window_io, deadline, true);
            assert_equivalent(
                &world,
                MapsReadLimits::LIVE,
                &HashSet::new(),
                &make,
                &format!("inventory io {window_io} deadline {deadline}"),
            );
        }
    }
    // No active scan: every read is refused at the I/O allowance, with no
    // sticky stop, in both paths.
    let results = assert_equivalent(
        &world,
        MapsReadLimits::LIVE,
        &HashSet::new(),
        &|| inventory_budget(total, u64::MAX, false),
        "inventory without a scan",
    );
    assert!(results.iter().all(|(_, r)| r.is_err()));
}

/// A budget already stopped before the sweep refuses every opened pid
/// with that reason, in both paths, and reports nothing new.
#[test]
fn sharded_sweep_equals_serial_on_an_already_stopped_budget() {
    let world = world(&pids(30));
    let make = || {
        let mut budget = legacy(1 << 30)();
        budget.set_deadline(Some(0));
        assert!(budget.check_deadline_now().is_some());
        budget
    };
    let results = assert_equivalent(
        &world,
        MapsReadLimits::LIVE,
        &HashSet::new(),
        &make,
        "stopped",
    );
    assert!(results.iter().all(|(_, r)| r.is_err()));
}

/// A shard whose thread dies is read again by the calling thread: the
/// sweep still equals the serial one.
#[test]
fn a_panicking_shard_is_read_again_on_the_calling_thread() {
    let world = world(&pids(40));
    let caller = std::thread::current().id();
    let pids: Vec<u32> = world.keys().copied().collect();
    let open = |pid: u32| -> std::io::Result<std::io::Cursor<Vec<u8>>> {
        CURRENT.with(|current| current.set(pid));
        assert_eq!(std::thread::current().id(), caller, "a shard thread fails");
        match &world[&pid] {
            Maps::Missing => Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
            Maps::Text { bytes, .. } => Ok(std::io::Cursor::new(bytes.clone())),
        }
    };
    let working = HashSet::new();
    let now = clock(&working);
    let mut serial = Vec::new();
    let mut budget = legacy(1500)();
    sweep_maps(
        &pids,
        &mut budget,
        1,
        MapsReadLimits::LIVE,
        &open,
        &now,
        &mut |pid, r| {
            serial.push((pid, r));
        },
    );
    let serial_state = budget.maps_sweep_state_for_test();
    let mut sharded = Vec::new();
    let mut budget = legacy(1500)();
    sweep_maps(
        &pids,
        &mut budget,
        3,
        MapsReadLimits::LIVE,
        &open,
        &now,
        &mut |pid, r| {
            sharded.push((pid, r));
        },
    );
    assert_eq!(sharded, serial);
    assert_eq!(budget.maps_sweep_state_for_test(), serial_state);
}

/// The legacy capture I/O ceiling does not stick, so a replay can stop
/// early on it while its shard read on: crossed together with a deadline
/// (and a failing clock, and the snapshot ceilings), the sharded sweep is
/// still the serial one.
#[test]
fn sharded_sweep_equals_serial_at_a_legacy_io_ceiling_with_a_deadline() {
    let world = world(&pids(40));
    let pids: Vec<u32> = world.keys().copied().collect();
    let total: u64 = world.values().map(snapshot_len).sum();
    let tight = MapsReadLimits {
        max_bytes: 300,
        max_entries: 4,
        chunk: 64,
    };
    for broken in [HashSet::new(), [pids[27]].into()] {
        for io in (0..=total + 1).step_by(usize::try_from(total / 12).unwrap()) {
            for pid in pids.iter().step_by(8) {
                let deadline = T0 + 10 * u64::from(*pid) + 5;
                let make = move || {
                    let mut budget = legacy(io)();
                    budget.set_deadline(Some(deadline));
                    budget
                };
                for limits in [MapsReadLimits::LIVE, tight] {
                    assert_equivalent(
                        &world,
                        limits,
                        &broken,
                        &make,
                        &format!("io {io} deadline {deadline} {limits:?}"),
                    );
                }
            }
        }
    }
}

/// A sharded sweep publishes heartbeats on three layers — per returned
/// read (live), per finished shard (coarse completion), and per replayed
/// read — and the sink changes nothing about the sweep itself. The exact
/// per-layer counts are pinned below; this one pins the equivalence.
#[test]
fn sharded_sweep_publishes_shard_completions_without_changing_results() {
    use scopekit_cgroup::walk::CollectionProgress;
    let world = world(&pids(30));
    let plain = run(
        &world,
        4,
        MapsReadLimits::LIVE,
        &HashSet::new(),
        &legacy(1 << 30),
    );
    let progress = CollectionProgress::new();
    let make = || {
        let mut budget = legacy(1 << 30)();
        budget.set_progress(progress.clone());
        budget
    };
    let sunk = run(&world, 4, MapsReadLimits::LIVE, &HashSet::new(), &make);
    assert_eq!(
        sunk.results, plain.results,
        "the sink must not change results"
    );
    assert_eq!(sunk.state, plain.state, "the sink must not change charges");
    assert!(progress.get() > 0, "finished shards must publish progress");
}

/// Shard reads publish per returned read with no replay involved:
/// ten single-read pids through `read_shard` (which never replays)
/// bump exactly ten times. Removing the shadow's per-read bump leaves
/// the counter at zero and fails this test.
#[test]
fn shard_reads_publish_per_returned_read_without_replay() {
    use scopekit_cgroup::walk::CollectionProgress;
    let pids = pids(10);
    let world: BTreeMap<u32, Maps> = pids
        .iter()
        .map(|&pid| {
            let bytes = format!(
                "7f0000000000-7f0000001000 r-xp 00000000 08:01 1000 /usr/lib/libp{pid}.so\n"
            )
            .into_bytes();
            (
                pid,
                Maps::Text {
                    bytes,
                    chunk: 1 << 16,
                    fail_after: None,
                },
            )
        })
        .collect();
    let served: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
    let open = |pid: u32| -> std::io::Result<FakeReader> {
        CURRENT.with(|current| current.set(pid));
        match &world[&pid] {
            Maps::Missing => Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
            Maps::Text {
                bytes,
                chunk,
                fail_after,
            } => Ok(FakeReader {
                bytes: bytes.clone(),
                offset: 0,
                chunk: *chunk,
                reads: 0,
                fail_after: *fail_after,
                served,
            }),
        }
    };
    let unbroken = HashSet::new();
    let progress = CollectionProgress::new();
    let mut budget = legacy(1 << 30)();
    budget.set_progress(progress.clone());
    let shadow = budget.maps_shadow();
    let reads = super::read_shard(
        &pids,
        shadow,
        MapsReadLimits::LIVE,
        &open,
        &clock(&unbroken),
    );
    assert_eq!(reads.len(), 10, "one transcript per pid");
    assert!(
        reads
            .iter()
            .all(|read| matches!(read.outcome, ShardOutcome::Read(_))),
        "every pid's single read returns"
    );
    assert_eq!(
        progress.get(),
        10,
        "one bump per returned read, no replay to hide behind"
    );
}

/// A finished shard publishes once even when every open fails: with no
/// reads there is nothing to bump per-read and nothing to replay, so
/// two shards bump exactly twice. Removing the completion bump leaves
/// zero and fails this test.
#[test]
fn finished_shards_publish_once_with_no_reads_to_replay() {
    use scopekit_cgroup::walk::CollectionProgress;
    let pids = pids(10);
    let world: BTreeMap<u32, Maps> = pids.iter().map(|&pid| (pid, Maps::Missing)).collect();
    let served: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
    let open = |pid: u32| -> std::io::Result<FakeReader> {
        CURRENT.with(|current| current.set(pid));
        match &world[&pid] {
            Maps::Missing => Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
            Maps::Text {
                bytes,
                chunk,
                fail_after,
            } => Ok(FakeReader {
                bytes: bytes.clone(),
                offset: 0,
                chunk: *chunk,
                reads: 0,
                fail_after: *fail_after,
                served,
            }),
        }
    };
    let unbroken = HashSet::new();
    let progress = CollectionProgress::new();
    let mut budget = legacy(1 << 30)();
    budget.set_progress(progress.clone());
    let mut results = Vec::new();
    sweep_maps(
        &pids,
        &mut budget,
        2,
        MapsReadLimits::LIVE,
        &open,
        &clock(&unbroken),
        &mut |pid, result| results.push((pid, result)),
    );
    assert_eq!(results.len(), 10, "one result per pid");
    assert_eq!(
        progress.get(),
        2,
        "one completion bump per shard, nothing else"
    );
}

/// Slow-but-progressing sharded reads keep the pass alive past the
/// deadline: every returned read inside a shard is a heartbeat, so a
/// 100 ms no-progress window never trips while 50 ms reads keep
/// returning. With shard completions alone the wait would see no movement
/// for ~250 ms. The wait's clock is posed and the reads are stepped, so
/// the host's speed decides nothing: each tick waits until both shards are
/// inside their next read (every earlier one has published), moves the
/// clock by the 50 ms those reads took, and lets them return.
#[test]
fn slow_sharded_maps_reads_are_progress_not_a_stall() {
    use crate::inventory_capture::{CollectionOutcome, collect_off_thread_with_deadline};
    use scopekit_cgroup::walk::CollectionProgress;
    use std::sync::mpsc;
    use std::time::Duration;

    const PIDS_PER_SHARD: usize = 5;
    const LINE: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 1000 /usr/lib/libx.so\n";

    /// Tells the wait it is inside a read, then stays there until let go.
    struct SteppedReader {
        served: bool,
        inside: mpsc::Sender<mpsc::Sender<()>>,
    }
    impl Read for SteppedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.served {
                return Ok(0);
            }
            let (let_go, go) = mpsc::channel();
            // A test that already failed dropped its end: just return.
            let _ = self.inside.send(let_go);
            let _ = go.recv();
            self.served = true;
            let n = LINE.len().min(buf.len());
            buf[..n].copy_from_slice(&LINE[..n]);
            Ok(n)
        }
    }

    let progress = CollectionProgress::new();
    let worker_progress = progress.clone();
    let (inside, reading) = mpsc::channel();
    let mut steps = 0;
    let posed = crate::clock::posed::pose();
    let outcome = collect_off_thread_with_deadline(
        move || {
            let pids: Vec<u32> = (100..110).collect();
            let open = |pid: u32| -> std::io::Result<SteppedReader> {
                CURRENT.with(|current| current.set(pid));
                Ok(SteppedReader {
                    served: false,
                    inside: inside.clone(),
                })
            };
            let mut budget = legacy(1 << 30)();
            budget.set_progress(worker_progress);
            let mut results = Vec::new();
            sweep_maps(
                &pids,
                &mut budget,
                2,
                MapsReadLimits::LIVE,
                &open,
                &|| Some(T0),
                &mut |pid, result| results.push((pid, result)),
            );
            results
        },
        Duration::from_millis(1),
        &mut || {
            if steps == PIDS_PER_SHARD {
                return;
            }
            // One from each shard. The 600 s only ends a run whose
            // sweep stopped being sharded, instead of hanging it.
            let both: Vec<mpsc::Sender<()>> = (0..2)
                .map(|_| {
                    reading
                        .recv_timeout(Duration::from_secs(600))
                        .expect("both shards reach their next read")
                })
                .collect();
            crate::clock::sleep(Duration::from_millis(50));
            for let_go in both {
                let_go.send(()).expect("the read is waiting");
            }
            steps += 1;
        },
        Some(crate::clock::now() - Duration::from_secs(1)),
        &|| false,
        Duration::from_secs(1),
        Duration::from_millis(100),
        &progress,
    );
    drop(posed);
    let CollectionOutcome::Completed(results) = outcome else {
        panic!("continuously returning shard reads must keep the pass alive");
    };
    assert_eq!(steps, PIDS_PER_SHARD, "the sweep ran as two shards");
    assert_eq!(results.len(), 10, "every pid's read completes");
    assert!(
        results.iter().all(|(_, result)| result.is_ok()),
        "every read parses: {results:?}"
    );
    assert!(
        progress.get() >= 10,
        "the ten live reads publish (replay only adds): {}",
        progress.get()
    );
}

/// A sweep with a known stop opens nothing: every pid records the stop
/// without touching the filesystem — including pids whose files are
/// missing (the skip runs before the open). Serial and sharded paths
/// record identical rows.
#[test]
fn sweep_with_a_known_stop_opens_no_pid() {
    const STOP: &str = "the scan already stopped";
    let mut paths = Vec::new();
    for shards in [1, 4] {
        let world = world(&pids(12));
        let pids: Vec<u32> = world.keys().copied().collect();
        let served: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
        let opens = AtomicU64::new(0);
        let open = |pid: u32| -> std::io::Result<FakeReader> {
            opens.fetch_add(1, Ordering::SeqCst);
            CURRENT.with(|current| current.set(pid));
            match &world[&pid] {
                Maps::Missing => Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
                Maps::Text {
                    bytes,
                    chunk,
                    fail_after,
                } => Ok(FakeReader {
                    bytes: bytes.clone(),
                    offset: 0,
                    chunk: *chunk,
                    reads: 0,
                    fail_after: *fail_after,
                    served,
                }),
            }
        };
        let broken = HashSet::new();
        let now = clock(&broken);
        let mut budget = legacy(1 << 30)();
        budget.pass_owner().set_scan_stop(STOP);
        let mut results = Vec::new();
        sweep_maps(
            &pids,
            &mut budget,
            shards,
            MapsReadLimits::LIVE,
            &open,
            &now,
            &mut |pid, result| results.push((pid, result)),
        );
        assert_eq!(
            opens.load(Ordering::SeqCst),
            0,
            "{shards} shards: a known stop must open nothing"
        );
        assert_eq!(results.len(), pids.len(), "one row per pid");
        assert!(
            results
                .iter()
                .all(|(_, result)| matches!(result, Err(reason) if reason == STOP)),
            "{shards} shards: every row carries the stop: {results:?}"
        );
        paths.push(results);
    }
    assert_eq!(
        paths[1], paths[0],
        "sharded skips record exactly the serial rows"
    );
}

/// The serial sweep publishes through the budget's own read records.
#[test]
fn serial_sweep_publishes_reads_through_the_budget_sink() {
    use scopekit_cgroup::walk::CollectionProgress;
    let world = world(&pids(10));
    let progress = CollectionProgress::new();
    let make = || {
        let mut budget = legacy(1 << 30)();
        budget.set_progress(progress.clone());
        budget
    };
    run(&world, 1, MapsReadLimits::LIVE, &HashSet::new(), &make);
    assert!(
        progress.get() > 0,
        "serial sweep reads must publish progress"
    );
}
