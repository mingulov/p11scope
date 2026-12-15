//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine_tests.rs

use super::*;

/// Two quantum-exhausted ticks deferring different refreshed counts file
/// one deferral record, not one per tick: the reason carries no count,
/// so the exact-text dedup in the skip filing merges them instead of
/// accumulating a row per exhausted tick for the whole capture.
#[test]
fn quantum_deferral_records_dedupe_across_deferred_counts() {
    let first = e06_spawn_sleeps(1);
    let kept_pid = first[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[kept_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    engine.request_refresh(kept_pid, None);
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    refresh_inventory_once(&mut engine);

    let second = e06_spawn_sleeps(1);
    let second_pid = second[0].pid();
    e06_write_listing(scope_dir.path(), &[kept_pid, second_pid]);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.views.len(),
        2,
        "the second view admits once unblocked"
    );

    engine.request_refresh(kept_pid, None);
    engine.request_refresh(second_pid, None);
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    refresh_inventory_once(&mut engine);
    let filed = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery tick"
                && skip.reason
                    == "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
        })
        .count();
    assert_eq!(
        filed, 1,
        "one deferral record across both ticks: {:?}",
        engine.counters.object_skips
    );
}

#[test]
fn prefault_ranges_select_only_matching_readable_nonexec_file_mappings() {
    use crate::discovery::identity::test_fixture::pin_set;
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let pins = pin_set(&[(key, "sha-module", 7)], false);
    let object = pins.pinned().next().unwrap().id;
    let entry = |start, end, permissions, inode| MapEntry {
        start,
        end,
        file_offset: 0,
        permissions,
        device: key.device,
        inode,
        raw_path: None,
    };
    let maps = vec![
        entry(0x1000, 0x2000, *b"r--p", 42),
        entry(0x3000, 0x4000, *b"r-xp", 42),
        entry(0x5000, 0x6000, *b"rw-p", 43),
        entry(0x7000, 0x8000, *b"rw-p", 0),
        entry(0x9000, 0xa000, *b"-w-p", 42),
        entry(0xb000, 0xc000, *b"rw-p", 42),
    ];
    let ranges =
        crate::discovery::engine::getter::prefault::prefault_getter_ranges(&maps, &[object], &pins);
    assert_eq!(
        ranges,
        vec![
            (0x1000, 0x2000, key.device, 42),
            (0xb000, 0xc000, key.device, 42)
        ]
    );
    assert!(
        crate::discovery::engine::getter::prefault::prefault_getter_ranges(
            &maps,
            &[PinnedObjectId(424242)],
            &pins
        )
        .is_empty(),
        "an unpinned site object matches nothing"
    );
}

#[test]
fn prefault_read_ranges_chunks_charges_and_skips_failed_ranges() {
    let ranges = [(0x1000u64, 0x1000 + 0x18000), (0x90000, 0x90000 + 0x8000)];
    let mut attempted: Vec<u64> = Vec::new();
    let mut charges = 0usize;
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &ranges,
        &mut || {
            charges += 1;
            true
        },
        &mut |addr, buf| {
            attempted.push(addr);
            Ok(buf.len())
        },
    );
    assert_eq!(attempted, vec![0x1000, 0x11000, 0x90000]);
    assert_eq!(charges, 3);
    assert_eq!(total, 0x18000 + 0x8000);

    let mut attempted: Vec<u64> = Vec::new();
    let mut left = 2usize;
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &ranges,
        &mut || {
            if left == 0 {
                false
            } else {
                left -= 1;
                true
            }
        },
        &mut |addr, buf| {
            attempted.push(addr);
            Ok(buf.len())
        },
    );
    assert_eq!(
        attempted,
        vec![0x1000, 0x11000],
        "a spent charge stops the pass"
    );
    assert_eq!(total, 0x18000);

    let mut attempted: Vec<u64> = Vec::new();
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &ranges,
        &mut || true,
        &mut |addr, buf| {
            attempted.push(addr);
            if addr == 0x11000 {
                Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
            } else {
                Ok(buf.len())
            }
        },
    );
    assert_eq!(
        attempted,
        vec![0x1000, 0x11000, 0x90000],
        "a failed read ends only its range"
    );
    assert_eq!(total, 0x10000 + 0x8000);
}
