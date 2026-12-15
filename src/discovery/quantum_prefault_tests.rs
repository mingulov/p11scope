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
    let counted_variants = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery tick"
                && skip.reason.contains("refreshed views deferred")
                && skip.reason
                    != "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
        })
        .count();
    assert_eq!(
        counted_variants, 0,
        "no counted variant of the quantum deferral survives: {:?}",
        engine.counters.object_skips
    );
}

#[test]
fn prefault_ranges_select_only_matching_readable_file_mappings() {
    use crate::discovery::identity::test_fixture::pin_set;
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let pins = pin_set(&[(key, "sha-module", 7)], false);
    let object = pins.pinned().next().unwrap().id;
    let entry = |start, end, permissions, device, inode| MapEntry {
        start,
        end,
        file_offset: 0,
        permissions,
        device,
        inode,
        raw_path: None,
    };
    let kept = key.device;
    let maps = vec![
        entry(0x1000, 0x2000, *b"r--p", kept, 42),
        // Getter tables can sit in an executable segment; the prefault
        // bytes are discarded, so readable RX ranges are kept.
        entry(0x3000, 0x4000, *b"r-xp", kept, 42),
        entry(0x5000, 0x6000, *b"rw-p", kept, 43),
        entry(0x7000, 0x8000, *b"rw-p", kept, 0),
        entry(0x9000, 0xa000, *b"-w-p", kept, 42),
        entry(0xb000, 0xc000, *b"rwxp", kept, 42),
        // A reversed span and a foreign device never select.
        entry(0xe000, 0xd000, *b"rw-p", kept, 42),
        entry(0xf000, 0x10000, *b"rw-p", Device { major: 8, minor: 2 }, 42),
    ];
    let ranges =
        crate::discovery::engine::getter::prefault::prefault_getter_ranges(&maps, &[object], &pins);
    assert_eq!(
        ranges,
        vec![
            (0x1000, 0x2000, vec![object]),
            (0x3000, 0x4000, vec![object]),
            (0xb000, 0xc000, vec![object])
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
            Some(usize::MAX)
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
                None
            } else {
                left -= 1;
                Some(usize::MAX)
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
        &mut || Some(usize::MAX),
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

    // A short read advances by what it delivered, not by the chunk.
    let mut attempted: Vec<u64> = Vec::new();
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &[(0x1000u64, 0x1000 + 0x8000)],
        &mut || Some(usize::MAX),
        &mut |addr, buf| {
            attempted.push(addr);
            let _ = buf;
            Ok(0x1000usize.min(buf.len()))
        },
    );
    assert_eq!(attempted.len(), 8, "0x8000 bytes in 0x1000 pieces");
    assert_eq!(
        attempted[1], 0x2000,
        "the cursor advances by the short read"
    );
    assert_eq!(total, 0x8000);

    // An empty read ends only its range, like a failed one.
    let mut attempted: Vec<u64> = Vec::new();
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &ranges,
        &mut || Some(usize::MAX),
        &mut |addr, buf| {
            attempted.push(addr);
            if addr == 0x1000 { Ok(0) } else { Ok(buf.len()) }
        },
    );
    assert_eq!(
        attempted,
        vec![0x1000, 0x90000],
        "an empty read ends only its range"
    );
    assert_eq!(total, 0x8000);

    // The charge cap bounds each piece (the window-remainder cap):
    // a 0x1000 cap reads 0x8000 bytes in 0x1000 pieces, never more.
    let mut attempted: Vec<u64> = Vec::new();
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &[(0x1000u64, 0x1000 + 0x8000)],
        &mut || Some(0x1000),
        &mut |addr, buf| {
            attempted.push(addr);
            Ok(buf.len())
        },
    );
    assert_eq!(attempted.len(), 8, "the cap pieces the read");
    assert_eq!(attempted[1], 0x2000, "each piece honours the cap");
    assert_eq!(total, 0x8000);
}

/// Custody compares kernel `vm_file` identities like-for-like (both
/// sides stat a `map_files` entry): the maps-rendered device never
/// enters the comparison, so the ext4 raw-word trap and the
/// btrfs/overlay split-device shapes prove exactly when the kernel
/// identities are equal and refuse otherwise.
#[test]
fn prefault_custody_compares_kernel_identities_not_maps_devices() {
    use crate::discovery::engine::getter::prefault::prefault_range_proven_any_with;
    use crate::discovery::identity::FileIdentity;
    // ext4 shape: `st_dev` word makedev(8,1) decodes under the kernel
    // layout as (0,2049), never the maps device (8,1); the old proof
    // dropped every such range.
    let ext4 = FileIdentity {
        dev: libc::makedev(8, 1),
        ino: 42,
    };
    assert!(prefault_range_proven_any_with(
        0x1000,
        0x2000,
        &[ext4],
        &mut |_, _| Ok(ext4)
    ));
    // btrfs shape: one maps device for every subvolume; this file's
    // kernel identity carries its own subvolume device.
    let btrfs = FileIdentity {
        dev: libc::makedev(0, 37),
        ino: 42,
    };
    assert!(prefault_range_proven_any_with(
        0x1000,
        0x2000,
        &[btrfs],
        &mut |_, _| Ok(btrfs)
    ));
    // The stranger twin: same inode number, another subvolume.
    let stranger = FileIdentity {
        dev: libc::makedev(0, 38),
        ino: 42,
    };
    assert!(!prefault_range_proven_any_with(
        0x1000,
        0x2000,
        &[btrfs],
        &mut |_, _| Ok(stranger)
    ));
    // An unreadable candidate identity proves nothing.
    assert!(!prefault_range_proven_any_with(
        0x1000,
        0x2000,
        &[btrfs],
        &mut |_, _| { Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)) }
    ));
    // Maps-key collision: the first candidate is the stranger twin,
    // the second is this file — the range proves against the second,
    // never silently skipped behind the first.
    assert!(prefault_range_proven_any_with(
        0x1000,
        0x2000,
        &[stranger, btrfs],
        &mut |_, _| Ok(btrfs)
    ));
    assert!(!prefault_range_proven_any_with(
        0x1000,
        0x2000,
        &[stranger, ext4],
        &mut |_, _| Ok(btrfs)
    ));
}

/// The prefault gate predicates, clause by clause: removing any one
/// clause flips exactly its row.
#[test]
fn prefault_gate_predicates_admit_only_when_every_clause_passes() {
    use crate::discovery::engine::getter::prefault::{
        prefault_chunk_cap, prefault_custody_admitted, prefault_frame_spent,
    };
    // Frame: deadline reached, or cancelled outside a collected finish.
    assert!(prefault_frame_spent(Some(100), false, false, Some(100)));
    assert!(!prefault_frame_spent(Some(100), false, false, Some(99)));
    assert!(prefault_frame_spent(Some(100), true, false, Some(0)));
    assert!(!prefault_frame_spent(Some(100), true, true, Some(0)));
    assert!(!prefault_frame_spent(None, true, false, Some(u64::MAX)));
    // Custody: frame spent or budget deadline hit each refuse alone.
    assert!(prefault_custody_admitted(false, false));
    assert!(!prefault_custody_admitted(true, false));
    assert!(!prefault_custody_admitted(false, true));
    assert!(!prefault_custody_admitted(true, true));
    // Chunk cap: each stop clause alone stops; a live window caps at
    // its remainder; no window leaves the chunk uncapped.
    assert_eq!(prefault_chunk_cap(false, false, None), Some(usize::MAX));
    assert_eq!(prefault_chunk_cap(false, false, Some(4096)), Some(4096));
    assert_eq!(prefault_chunk_cap(false, false, Some(0)), None);
    assert_eq!(prefault_chunk_cap(true, false, None), None);
    assert_eq!(prefault_chunk_cap(false, true, None), None);
    assert_eq!(prefault_chunk_cap(true, true, Some(4096)), None);
}

/// The single pre-attach call site stays wired ahead of the export
/// attach, and the prefault never decodes a userspace `st_dev` word
/// with the kernel-layout decoder again.
#[test]
fn prefault_call_site_precedes_attach_and_never_decodes_st_dev() {
    let getter = read_source("src/discovery/engine/getter.rs");
    let call = "self.prefault_manifest_getter_data(view, &sites);";
    assert_eq!(getter.matches(call).count(), 1, "exactly one prefault call");
    let call_at = getter.find(call).expect("the prefault call");
    let attach_at = getter[call_at..]
        .find("self.attach_export_work(view")
        .expect("the export attach after the prefault")
        + call_at;
    assert!(call_at < attach_at, "prefault runs before hooks attach");
    let prefault = read_source("src/discovery/engine/getter/prefault.rs");
    assert!(
        !prefault.contains("from_kdev"),
        "the kernel-layout device decoder never sees a userspace st_dev word"
    );
}

fn read_source(rel: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .expect("read the pinned source file")
}

fn dedup_key(subject: &str, reason: &str) -> (String, String) {
    crate::discovery::engine::skip_dedup::skipped_dedup_key(subject, reason)
}

use crate::discovery::engine::skip_dedup::{
    DeferralReason as R, DeferralShape, ReconTail, ScanCapForm,
};

/// One canonical typed filing per shape, for cross-shape distinctness.
fn canonical_deferrals() -> Vec<R> {
    vec![
        R::NewcomerIsolation {
            pending: 2,
            admitted: 2,
            limit: 2,
        },
        R::Reconciliation {
            read: 2,
            enumerated: 2,
            revalidated: 2,
            deferred: 2,
            tail: ReconTail::Plain,
        },
        R::Reconciliation {
            read: 2,
            enumerated: 2,
            revalidated: 2,
            deferred: 2,
            tail: ReconTail::ClockUnavailable,
        },
        R::Reconciliation {
            read: 2,
            enumerated: 2,
            revalidated: 2,
            deferred: 2,
            tail: ReconTail::QuantumExhausted,
        },
        R::MapsSweepUnavailable {
            unavailable: 2,
            attempted: 2,
        },
        R::ScanCap {
            total: 2,
            selected: 2,
            limit: 2,
            form: ScanCapForm::Initial,
        },
        R::ScanCap {
            total: 2,
            selected: 2,
            limit: 2,
            form: ScanCapForm::Live,
        },
        R::ScanCap {
            total: 2,
            selected: 2,
            limit: 2,
            form: ScanCapForm::Deferred,
        },
        R::CoolingRotation { cooling: 2 },
        R::InvisibleMembers { invisible: 2 },
        R::ExploratoryEviction {
            evicted: 2,
            limit: 2,
        },
        R::TransportUnavailable {
            records: 2,
            malformed: 2,
        },
    ]
}

/// Every producer-constructed deferral round-trips: recognition of
/// its render is its shape, count variants of one family merge at
/// the owner key, and distinct shapes (and non-enrolled reasons)
/// never merge.
#[test]
fn deferral_reasons_round_trip_and_merge_count_variants() {
    let pairs: &[(&str, R, R)] = &[
        (
            "live discovery tick",
            R::NewcomerIsolation {
                pending: 3,
                admitted: 2,
                limit: 4,
            },
            R::NewcomerIsolation {
                pending: 1,
                admitted: 1,
                limit: 4,
            },
        ),
        (
            "scope",
            R::Reconciliation {
                read: 9,
                enumerated: 10,
                revalidated: 2,
                deferred: 1,
                tail: ReconTail::Plain,
            },
            R::Reconciliation {
                read: 4,
                enumerated: 10,
                revalidated: 0,
                deferred: 6,
                tail: ReconTail::Plain,
            },
        ),
        (
            "scope",
            R::Reconciliation {
                read: 9,
                enumerated: 10,
                revalidated: 2,
                deferred: 1,
                tail: ReconTail::ClockUnavailable,
            },
            R::Reconciliation {
                read: 4,
                enumerated: 10,
                revalidated: 2,
                deferred: 6,
                tail: ReconTail::ClockUnavailable,
            },
        ),
        (
            "scope",
            R::Reconciliation {
                read: 9,
                enumerated: 10,
                revalidated: 2,
                deferred: 1,
                tail: ReconTail::QuantumExhausted,
            },
            R::Reconciliation {
                read: 4,
                enumerated: 10,
                revalidated: 2,
                deferred: 6,
                tail: ReconTail::QuantumExhausted,
            },
        ),
        (
            "process maps sweep",
            R::MapsSweepUnavailable {
                unavailable: 2,
                attempted: 9,
            },
            R::MapsSweepUnavailable {
                unavailable: 5,
                attempted: 9,
            },
        ),
        (
            "scope",
            scan_cap_deferral(30, 2, 4, false),
            scan_cap_deferral(41, 3, 9, false),
        ),
        (
            "scope",
            scan_cap_deferral(30, 2, 4, true),
            scan_cap_deferral(30, 1, 4, true),
        ),
        (
            "scope",
            R::ScanCap {
                total: 7,
                selected: 3,
                limit: 4,
                form: ScanCapForm::Deferred,
            },
            R::ScanCap {
                total: 9,
                selected: 1,
                limit: 8,
                form: ScanCapForm::Deferred,
            },
        ),
        (
            "live discovery rotation",
            R::CoolingRotation { cooling: 3 },
            R::CoolingRotation { cooling: 1 },
        ),
        (
            "/cgroup",
            R::InvisibleMembers { invisible: 1 },
            R::InvisibleMembers { invisible: 7 },
        ),
        (
            "live discovery rotation",
            R::ExploratoryEviction {
                evicted: 1,
                limit: 2,
            },
            R::ExploratoryEviction {
                evicted: 3,
                limit: 2,
            },
        ),
        (
            "live discovery transport",
            R::TransportUnavailable {
                records: 5,
                malformed: 2,
            },
            R::TransportUnavailable {
                records: 9,
                malformed: 1,
            },
        ),
    ];
    for (subject, first, second) in pairs {
        assert_eq!(
            first.shape(),
            second.shape(),
            "pair shares a shape: {first:?}"
        );
        assert_eq!(
            R::recognize(&first.render()),
            Some(first.shape()),
            "round-trip: {first:?}"
        );
        assert_eq!(
            R::recognize(&second.render()),
            Some(second.shape()),
            "round-trip: {second:?}"
        );
        assert_eq!(
            dedup_key(subject, &first.render()),
            dedup_key(subject, &second.render()),
            "count variants merge: {first:?} / {second:?}"
        );
    }
    let canonicals = canonical_deferrals();
    assert_eq!(canonicals.len(), 12, "one canonical filing per shape");
    for (index, reason) in canonicals.iter().enumerate() {
        assert_eq!(R::recognize(&reason.render()), Some(reason.shape()));
        for other in &canonicals[index + 1..] {
            assert_ne!(
                dedup_key("scope", &reason.render()),
                dedup_key("scope", &other.render()),
                "distinct shapes stay distinct: {reason:?} / {other:?}"
            );
        }
    }
    assert_ne!(
        dedup_key(
            "scope",
            "planned object '/lib/a.so178' lost its comparable pin before evidence rendered; its calls are unattributed"
        ),
        dedup_key(
            "scope",
            "planned object '/lib/a.so179' lost its comparable pin before evidence rendered; its calls are unattributed"
        ),
        "non-enrolled per-object reasons stay exact"
    );
}

/// Filing each enrolled family twice with different counts through
/// the owner leaves exactly one record per (subject, shape) carrying
/// the newest filed text — asserted per family, exact strings.
#[test]
fn counted_deferral_sites_dedupe_at_the_owner() {
    let mut engine = Engine::empty();
    let filings: &[(&str, R, R)] = &[
        (
            "live discovery rotation",
            R::CoolingRotation { cooling: 3 },
            R::CoolingRotation { cooling: 1 },
        ),
        (
            "live discovery rotation",
            R::ExploratoryEviction {
                evicted: 1,
                limit: 2,
            },
            R::ExploratoryEviction {
                evicted: 3,
                limit: 2,
            },
        ),
        (
            "live discovery transport",
            R::TransportUnavailable {
                records: 5,
                malformed: 2,
            },
            R::TransportUnavailable {
                records: 9,
                malformed: 1,
            },
        ),
        (
            "process maps sweep",
            R::MapsSweepUnavailable {
                unavailable: 2,
                attempted: 9,
            },
            R::MapsSweepUnavailable {
                unavailable: 5,
                attempted: 9,
            },
        ),
        (
            "scope",
            R::Reconciliation {
                read: 9,
                enumerated: 10,
                revalidated: 2,
                deferred: 1,
                tail: ReconTail::Plain,
            },
            R::Reconciliation {
                read: 4,
                enumerated: 10,
                revalidated: 0,
                deferred: 6,
                tail: ReconTail::Plain,
            },
        ),
        (
            "scope",
            R::Reconciliation {
                read: 9,
                enumerated: 10,
                revalidated: 2,
                deferred: 1,
                tail: ReconTail::ClockUnavailable,
            },
            R::Reconciliation {
                read: 4,
                enumerated: 10,
                revalidated: 2,
                deferred: 6,
                tail: ReconTail::ClockUnavailable,
            },
        ),
        (
            "scope",
            R::Reconciliation {
                read: 9,
                enumerated: 10,
                revalidated: 2,
                deferred: 1,
                tail: ReconTail::QuantumExhausted,
            },
            R::Reconciliation {
                read: 4,
                enumerated: 10,
                revalidated: 2,
                deferred: 6,
                tail: ReconTail::QuantumExhausted,
            },
        ),
        (
            "scope",
            scan_cap_deferral(30, 2, 4, false),
            scan_cap_deferral(41, 3, 9, false),
        ),
        (
            "scope",
            scan_cap_deferral(30, 2, 4, true),
            scan_cap_deferral(30, 1, 4, true),
        ),
        (
            "scope",
            R::ScanCap {
                total: 7,
                selected: 3,
                limit: 4,
                form: ScanCapForm::Deferred,
            },
            R::ScanCap {
                total: 9,
                selected: 5,
                limit: 8,
                form: ScanCapForm::Deferred,
            },
        ),
    ];
    for (subject, first, second) in filings {
        engine.mark_deferral(subject, *first);
        engine.mark_deferral(subject, *second);
    }
    // The vec-flowing families (retire newcomer, invisible members)
    // arrive as stored skips through note_object_skips.
    engine.note_object_skips(vec![
        R::NewcomerIsolation {
            pending: 3,
            admitted: 2,
            limit: 4,
        }
        .skipped("live discovery tick"),
        R::InvisibleMembers { invisible: 1 }.skipped("/cgroup"),
    ]);
    engine.note_object_skips(vec![
        R::NewcomerIsolation {
            pending: 5,
            admitted: 4,
            limit: 4,
        }
        .skipped("live discovery tick"),
        R::InvisibleMembers { invisible: 7 }.skipped("/cgroup"),
    ]);
    let newest = |subject: &str, shape: DeferralShape| -> String {
        let rows: Vec<&Skipped> = engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == subject && R::recognize(&skip.reason) == Some(shape))
            .collect();
        assert_eq!(
            rows.len(),
            1,
            "one record for {subject}/{shape:?}: {rows:?}"
        );
        rows[0].reason.clone()
    };
    for (subject, _first, second) in filings {
        assert_eq!(
            newest(subject, second.shape()),
            second.render(),
            "newest text carried for {subject}/{:?}",
            second.shape()
        );
    }
    assert_eq!(
        newest("live discovery tick", DeferralShape::NewcomerIsolation),
        "5 new processes pending; tick admitted 4 for deep scanning (tick limit 4)"
    );
    assert_eq!(
        newest("/cgroup", DeferralShape::InvisibleMembers),
        "7 members are listed as 0 in cgroup.procs: outside this observer's PID namespace, so none of them was scanned; a provider only they map is never discovered"
    );
}

/// The newest-count upsert reaches the plan and the history losses,
/// not only the counters: two count variants fold to one row with
/// the newest text at each consumer.
#[test]
fn deferral_upserts_reach_plan_and_losses_with_newest_text() {
    use crate::discovery::engine::skip_dedup::fold_counter_skips_into_losses;
    let first = R::MapsSweepUnavailable {
        unavailable: 2,
        attempted: 9,
    }
    .skipped("process maps sweep");
    let second = R::MapsSweepUnavailable {
        unavailable: 5,
        attempted: 9,
    }
    .skipped("process maps sweep");
    let mut plan = plan::AttachPlan::from_slots(vec![]);
    let mut tombstones = BTreeSet::new();
    record_object_skips(&mut plan, std::slice::from_ref(&first), &mut tombstones);
    record_object_skips(&mut plan, std::slice::from_ref(&second), &mut tombstones);
    assert_eq!(plan.skipped.len(), 1, "one plan row: {:?}", plan.skipped);
    assert_eq!(
        plan.skipped[0].reason, second.reason,
        "plan carries newest text"
    );
    let mut losses = BTreeMap::new();
    let mut loss_tombstones = BTreeSet::new();
    fold_counter_skips_into_losses(&mut losses, &mut loss_tombstones, &[first], &[]);
    fold_counter_skips_into_losses(
        &mut losses,
        &mut loss_tombstones,
        std::slice::from_ref(&second),
        &[],
    );
    assert_eq!(losses.len(), 1, "one losses row: {losses:?}");
    assert_eq!(
        losses.values().next().expect("the folded loss").reason,
        second.reason,
        "losses carry newest text"
    );
}

#[path = "prefault_gate_seam_tests.rs"]
mod gate_seam;
