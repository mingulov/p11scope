//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! O2a table-gap proof-of-emptiness owe decisions: two complete scans
//! of the same retained generation, separated by the settle bound,
//! with an unchanged module set. Expiry twins for every trigger.

use super::*;
use crate::discovery::scan::{ScannedModule, ScannedTable};
use crate::process::MountNamespaceId;
use p11scope_manifest::maps::{Device, ObjectKey};

/// A retained view for the owe-decision tests: a live settled child
/// opened as the engine's only retained view. The owe decision is
/// pure engine state (no process probe), so the fixture only proves
/// retention.
fn retained_view_for_owe_tests() -> (SettledChild, tempfile::TempDir, Engine, ProcessViewId) {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let child = SettledChild::spawn();
    let view = ProcessViewId(9);
    engine
        .views
        .push(ProcessView::open(view, child.id()).unwrap());
    (child, _dir, engine, view)
}

/// One evidenced gap sight: a complete scan that found its modules
/// and left a hook-bearing module with zero decoded tables, with the
/// scan's module-set fingerprint. Tests inject fingerprint values
/// directly; the helper's own production comes from
/// `table_gap_maps_fingerprint` (pinned below).
fn gap_sight(
    engine: &mut Engine,
    view: ProcessViewId,
    tick: u64,
    complete: bool,
    fp: Option<u64>,
) -> bool {
    engine.inventory_tick_serial = tick;
    engine.owe_incomplete_owned_rescan_inner(view, complete, true, true, fp)
}

/// One hook-bearing module with zero decoded tables (the gap shape:
/// exports present, tables empty) for fingerprint tests.
fn gap_module(path: &str, inode: u64) -> ScannedModule {
    ScannedModule {
        mapped_identity: None,
        key_is_identity: true,
        view: ProcessViewId(9),
        mount_namespace: MountNamespaceId {
            device: 0,
            inode: 1,
        },
        key: ObjectKey {
            device: Device { major: 0, minor: 1 },
            inode,
        },
        double_loaded: false,
        module_hint: None,
        same_file_loads: 1,
        pre_copy_up: None,
        path: path.to_string(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        table_decode_attempted: true,
        decoder_abi: None,
        exports: vec!["C_GetFunctionList".to_string()],
        tables: Vec::new(),
        interfaces: Vec::new(),
    }
}

/// One decoded table, for the fingerprint's decode-shape sensitivity.
fn decoded_table() -> ScannedTable {
    ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x1000,
        file_offset: Some(0x200),
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    }
}

/// The first gap sight still owes its rescan: one complete decode
/// proves no absence, however evidenced. Records count 1, the first
/// complete tick, the admission and the fingerprint.
#[test]
fn table_gap_first_sight_owes_its_rescan() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(
        gap_sight(&mut engine, view, 0, true, Some(0xA11CE)),
        "the first gap sight still owes its rescan"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 1, "one retry spent: {entry:?}");
    assert_eq!(entry.2, 0, "the first complete sight is tick 0: {entry:?}");
    assert!(entry.3.is_some(), "the admission is recorded: {entry:?}");
    assert_eq!(
        entry.4,
        Some(0xA11CE),
        "the fingerprint is recorded: {entry:?}"
    );
}

/// A single-tick repeat still owes: two complete sights on adjacent
/// ticks are one boundary, and the settle bound needs a full tick
/// between them (the loader may not have run yet).
#[test]
fn table_gap_single_tick_repeat_owes() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(gap_sight(&mut engine, view, 0, true, Some(0xA11CE)));
    assert!(
        gap_sight(&mut engine, view, 1, true, Some(0xA11CE)),
        "one tick is not settled: the repeat still owes"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 2, "two retries spent: {entry:?}");
    assert_eq!(entry.2, 0, "the first sight still stands: {entry:?}");
}

/// A settled repeat proves a stable decode: the same retained
/// generation, complete across the settle bound with an unchanged
/// module set, owes no further rescan, tick after tick.
#[test]
fn table_gap_settled_repeat_proves_stable_decode() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(gap_sight(&mut engine, view, 0, true, Some(0xA11CE)));
    assert!(gap_sight(&mut engine, view, 1, true, Some(0xA11CE)));
    assert!(
        !gap_sight(&mut engine, view, 2, true, Some(0xA11CE)),
        "across the settle bound the stable decode proves"
    );
    assert!(
        !gap_sight(&mut engine, view, 3, true, Some(0xA11CE)),
        "the proof persists while the generation and module set hold"
    );
    assert!(
        gap_sight(&mut engine, view, 4, false, Some(0xA11CE)),
        "an incomplete sight still owes: only complete scans prove"
    );
    assert!(
        !gap_sight(&mut engine, view, 5, true, Some(0xA11CE)),
        "the next complete sight proves again"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 3, "only the owed sights spent: {entry:?}");
}

/// An incomplete earlier record never proves early: the incomplete
/// sight spends its retry but sets no first-complete tick, so the
/// proof counts its settle from the first complete sight instead.
#[test]
fn table_gap_incomplete_earlier_record_proves_from_first_complete() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(
        gap_sight(&mut engine, view, 0, false, Some(0xA11CE)),
        "the incomplete sight owes its retry"
    );
    assert!(
        gap_sight(&mut engine, view, 1, true, Some(0xA11CE)),
        "the first complete sight still owes: the incomplete one set nothing"
    );
    assert!(
        gap_sight(&mut engine, view, 2, true, Some(0xA11CE)),
        "one tick past the first complete sight still owes"
    );
    assert!(
        !gap_sight(&mut engine, view, 3, true, Some(0xA11CE)),
        "across the settle bound from the first complete sight it proves"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.2, 1, "settle counts from tick 1: {entry:?}");
}

/// A remap expires the proof: the module set that moved re-proves
/// from scratch instead of inheriting the old set's sights, so the
/// tables the relocation uncovers are still found by the owed
/// rescan. The healed decode then forgets the record.
#[test]
fn table_gap_remap_expires_the_proof() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(gap_sight(&mut engine, view, 0, true, Some(0xA11CE)));
    assert!(gap_sight(&mut engine, view, 1, true, Some(0xA11CE)));
    assert!(!gap_sight(&mut engine, view, 2, true, Some(0xA11CE)));
    assert!(
        gap_sight(&mut engine, view, 3, true, Some(0xBEEF)),
        "the remapped module set owes its re-proof rescan"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 3, "within the bound: owed, not proven: {entry:?}");
    assert_eq!(entry.2, 3, "the new set re-proves from tick 3: {entry:?}");
    assert_eq!(entry.4, Some(0xBEEF), "the new set is recorded: {entry:?}");
    engine.inventory_tick_serial = 4;
    assert!(
        !engine.owe_incomplete_owned_rescan_inner(view, true, true, false, Some(0xBEEF)),
        "the healed decode owes nothing"
    );
    assert!(
        !engine.owned_table_gap_scans.contains_key(&view),
        "the healed decode forgot the record"
    );
}

/// An exec expires the proof: the new generation restarts the
/// episode with a fresh budget instead of proving the new image
/// from the old image's sights.
#[test]
fn table_gap_exec_expires_the_proof() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(gap_sight(&mut engine, view, 0, true, Some(0xA11CE)));
    assert!(gap_sight(&mut engine, view, 1, true, Some(0xA11CE)));
    assert!(!gap_sight(&mut engine, view, 2, true, Some(0xA11CE)));
    let child = _child.id();
    let position = engine
        .views
        .iter()
        .position(|retained| retained.id() == view)
        .unwrap();
    engine.views[position] = ProcessView::open(view, child).unwrap();
    assert!(
        gap_sight(&mut engine, view, 3, true, Some(0xA11CE)),
        "the new generation owes its own first sights"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 1, "a fresh budget for the new image: {entry:?}");
    assert_eq!(entry.2, 3, "re-proof starts at tick 3: {entry:?}");
}

/// A same-tick repeat still owes and spends no second retry: no
/// boundary passed, so the settle cannot have advanced.
#[test]
fn table_gap_same_tick_repeat_owes() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(gap_sight(&mut engine, view, 0, true, Some(0xA11CE)));
    assert!(
        gap_sight(&mut engine, view, 0, true, Some(0xA11CE)),
        "no boundary passed: the repeat still owes"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 1, "the tick spent one retry: {entry:?}");
}

/// Without a retained view the decode never proves, however
/// evidenced: the evidence is recorded, but the proof withholds
/// until the engine retains the generation it describes.
#[test]
fn table_gap_unretained_view_never_proves() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId(9);
    for tick in 0..3 {
        assert!(
            gap_sight(&mut engine, view, tick, true, Some(0xA11CE)),
            "tick {tick} owes without a retained view"
        );
    }
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 3, "three retries spent: {entry:?}");
    assert_eq!(entry.2, 0, "complete sights still record: {entry:?}");
    assert_eq!(entry.4, Some(0xA11CE), "evidence still records: {entry:?}");
    assert!(entry.3.is_none(), "no view, no admission: {entry:?}");
}

/// The first sight of a newly admitted generation still owes: the
/// admission adopts the record (same allocation pushed), while the
/// settle clock keeps the pre-admission complete sights (the
/// admission object is the same view object in production).
#[test]
fn table_gap_first_retained_sight_after_admit_owes() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId(9);
    assert!(gap_sight(&mut engine, view, 0, true, Some(0xA11CE)));
    assert!(gap_sight(&mut engine, view, 1, true, Some(0xA11CE)));
    let child = SettledChild::spawn();
    engine
        .views
        .push(ProcessView::open(view, child.id()).unwrap());
    assert!(
        gap_sight(&mut engine, view, 2, true, Some(0xA11CE)),
        "the admitted generation owes its first sights"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert!(entry.3.is_some(), "the admission is adopted: {entry:?}");
    assert_eq!(entry.2, 0, "the sights still stand: {entry:?}");
}

/// A substituted gap population still owes: module A proves empty
/// across the settle bound, then A heals while newly loaded module
/// B gaps. No clean scan intervenes (the gap predicate stays true),
/// but B was never proven empty, so A's proof must not transfer.
/// Production-shaped: real modules through the real fingerprint
/// and the real gap predicate into the rescan owe decision.
#[test]
fn table_gap_substituted_module_still_owes() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    let sight = |engine: &mut Engine, tick: u64, modules: &[ScannedModule]| {
        engine.inventory_tick_serial = tick;
        let gap = Engine::table_gap_rescan_owed(modules);
        let fp = table_gap_maps_fingerprint(modules);
        (
            gap,
            engine.owe_incomplete_owned_rescan_inner(view, true, true, gap, Some(fp)),
        )
    };
    let only_a = vec![gap_module("/lib/a.so", 21)];
    let (gap0, owed0) = sight(&mut engine, 0, &only_a);
    assert!(gap0 && owed0, "tick 0: the first sight owes");
    let (gap1, owed1) = sight(&mut engine, 1, &[gap_module("/lib/a.so", 21)]);
    assert!(gap1 && owed1, "tick 1: the repeat still owes");
    let (gap2, owed2) = sight(&mut engine, 2, &[gap_module("/lib/a.so", 21)]);
    assert!(gap2 && !owed2, "tick 2: module A proves empty");
    let mut healed_a = gap_module("/lib/a.so", 21);
    healed_a.tables.push(decoded_table());
    let mixed = vec![healed_a, gap_module("/lib/b.so", 22)];
    let (gap3, owed3) = sight(&mut engine, 3, &mixed);
    assert!(gap3, "no clean scan intervenes: B still gaps");
    assert!(
        owed3,
        "B was never proven empty: A's proof must not transfer"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 3, "within the bound: owed, not proven: {entry:?}");
    assert_eq!(
        entry.2, 3,
        "the new population re-proves from tick 3: {entry:?}"
    );
}

/// A healed decode forgets the proof: once a module decodes its
/// tables the gap is gone, and the record with it.
#[test]
fn table_gap_healed_decode_forgets_the_proof() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(gap_sight(&mut engine, view, 0, true, Some(0xA11CE)));
    assert!(gap_sight(&mut engine, view, 1, true, Some(0xA11CE)));
    assert!(!gap_sight(&mut engine, view, 2, true, Some(0xA11CE)));
    engine.inventory_tick_serial = 3;
    assert!(
        !engine.owe_incomplete_owned_rescan_inner(view, true, true, false, Some(0xA11CE)),
        "the healed decode owes nothing"
    );
    assert!(
        !engine.owned_table_gap_scans.contains_key(&view),
        "the healed decode forgot the record"
    );
}

/// A sight without mapping evidence never proves: the admission
/// scan records its tick and admission, but the proof waits for an
/// evidenced repeat. The bound still applies: past it the partial
/// result stands, as before.
#[test]
fn table_gap_sight_without_evidence_never_proves() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    for tick in 0..3 {
        engine.inventory_tick_serial = tick;
        assert!(
            engine.owe_incomplete_owned_rescan(view, true, true, true),
            "tick {tick} owes without evidence"
        );
    }
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.2, 0, "the first sight still records: {entry:?}");
    assert!(entry.3.is_some(), "the admission still records: {entry:?}");
    assert_eq!(entry.4, None, "no evidence recorded: {entry:?}");
    engine.inventory_tick_serial = 3;
    assert!(
        !engine.owe_incomplete_owned_rescan(view, true, true, true),
        "past the bound the partial result stands"
    );
}

/// The fingerprint trips on module-set moves: it is stable for the
/// same set, and any arrival, departure, replacement, double-load
/// count move or decode-shape change trips it. Position-sensitive:
/// a reorder trips it too (a flap only re-opens the proof).
#[test]
fn table_gap_fingerprint_trips_on_module_set_moves() {
    let loader = gap_module("/lib/loader.so", 11);
    let provider = gap_module("/lib/provider.so", 12);
    let set = vec![loader.clone(), provider.clone()];
    let fp = table_gap_maps_fingerprint(&set);
    assert_eq!(
        table_gap_maps_fingerprint(&[loader.clone(), provider.clone()]),
        fp,
        "the same set fingerprints the same"
    );
    assert_ne!(
        table_gap_maps_fingerprint(std::slice::from_ref(&loader)),
        fp,
        "a departure trips"
    );
    assert_ne!(
        table_gap_maps_fingerprint(&[
            loader.clone(),
            provider.clone(),
            gap_module("/lib/extra.so", 13)
        ]),
        fp,
        "an arrival trips"
    );
    let mut relinked = provider.clone();
    relinked.key.inode = 99;
    assert_ne!(
        table_gap_maps_fingerprint(&[loader.clone(), relinked]),
        fp,
        "a replacement trips"
    );
    let mut double_loaded = provider.clone();
    double_loaded.same_file_loads = 2;
    assert_ne!(
        table_gap_maps_fingerprint(&[loader.clone(), double_loaded]),
        fp,
        "a double-load count move trips"
    );
    let renamed = gap_module("/lib/provider-v2.so", 12);
    assert_ne!(
        table_gap_maps_fingerprint(&[loader.clone(), renamed]),
        fp,
        "a path change trips"
    );
    let mut more_exports = provider.clone();
    more_exports.exports.push("C_GetInterface".to_string());
    assert_ne!(
        table_gap_maps_fingerprint(&[loader.clone(), more_exports]),
        fp,
        "an export-set change trips"
    );
    let mut reflagged = provider.clone();
    reflagged.double_loaded = true;
    assert_ne!(
        table_gap_maps_fingerprint(&[loader.clone(), reflagged]),
        fp,
        "a double-load flag change trips"
    );
    let mut unproven = provider.clone();
    unproven.key_is_identity = false;
    assert_ne!(
        table_gap_maps_fingerprint(&[loader.clone(), unproven]),
        fp,
        "an identity-proof change trips"
    );
    let mut decoded = provider.clone();
    decoded.tables.push(decoded_table());
    assert_ne!(
        table_gap_maps_fingerprint(&[loader, decoded]),
        fp,
        "a decode-shape change trips"
    );
    assert_ne!(
        table_gap_maps_fingerprint(&[provider, gap_module("/lib/loader.so", 11)]),
        fp,
        "a reorder trips"
    );
}

/// The fingerprint trips on a device move: the same path and inode
/// on another device is another file (a second mount of one lower
/// file compares unequal: `file_proofs_keys` probed `(66, 11)` vs
/// `(68, 11)`), so the proof must not transfer across it.
#[test]
fn table_gap_fingerprint_trips_on_device_move() {
    let mut first_mount = gap_module("/lib/provider.so", 11);
    first_mount.key.device = Device {
        major: 66,
        minor: 11,
    };
    let mut second_mount = gap_module("/lib/provider.so", 11);
    second_mount.key.device = Device {
        major: 68,
        minor: 11,
    };
    assert_ne!(
        table_gap_maps_fingerprint(std::slice::from_ref(&first_mount)),
        table_gap_maps_fingerprint(std::slice::from_ref(&second_mount)),
        "the same inode on another device trips"
    );
    let mut minor_moved = gap_module("/lib/provider.so", 11);
    minor_moved.key.device = Device {
        major: 66,
        minor: 12,
    };
    assert_ne!(
        table_gap_maps_fingerprint(std::slice::from_ref(&first_mount)),
        table_gap_maps_fingerprint(std::slice::from_ref(&minor_moved)),
        "a minor-number move alone trips"
    );
}

/// An exec without reallocation still expires the proof: the view
/// keeps its allocation and the new image keeps the same paths and
/// (dev, ino), so no same-tick key trips — the observed exec drops
/// the record by event, and the next sight owes its re-proof.
#[test]
fn table_gap_exec_without_reallocation_owes() {
    let (child, _dir, mut engine, view) = retained_view_for_owe_tests();
    engine.admitted_cgroup_views.insert(
        view,
        CgroupAdmission {
            pid: child.id(),
            admitted_ns: 1,
            closed_ns: None,
        },
    );
    assert!(gap_sight(&mut engine, view, 0, true, Some(0xA11CE)));
    assert!(gap_sight(&mut engine, view, 1, true, Some(0xA11CE)));
    assert!(!gap_sight(&mut engine, view, 2, true, Some(0xA11CE)));
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec_record_for(child.id()),
        &mut PendingViewRetirements::new(),
    );
    assert!(
        !engine.owned_table_gap_scans.contains_key(&view),
        "the observed exec dropped the proof by event"
    );
    assert!(
        gap_sight(&mut engine, view, 3, true, Some(0xA11CE)),
        "the new image owes its own first sights"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.0, 1, "a fresh budget for the new image: {entry:?}");
    assert_eq!(entry.2, 3, "re-proof starts at tick 3: {entry:?}");
}

/// A same-path relink still owes: module A proves empty across the
/// settle bound, then the path is replaced by another file (same
/// path, new inode). The proof must not transfer to the new file.
/// Production-shaped: real modules through the real fingerprint
/// and the real gap predicate into the rescan owe decision.
#[test]
fn table_gap_same_path_new_inode_owes() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    let sight = |engine: &mut Engine, tick: u64, modules: &[ScannedModule]| {
        engine.inventory_tick_serial = tick;
        let gap = Engine::table_gap_rescan_owed(modules);
        let fp = table_gap_maps_fingerprint(modules);
        (
            gap,
            engine.owe_incomplete_owned_rescan_inner(view, true, true, gap, Some(fp)),
        )
    };
    let only_a = vec![gap_module("/lib/a.so", 21)];
    let (gap0, owed0) = sight(&mut engine, 0, &only_a);
    assert!(gap0 && owed0, "tick 0: the first sight owes");
    let (gap1, owed1) = sight(&mut engine, 1, &[gap_module("/lib/a.so", 21)]);
    assert!(gap1 && owed1, "tick 1: the repeat still owes");
    let (gap2, owed2) = sight(&mut engine, 2, &[gap_module("/lib/a.so", 21)]);
    assert!(gap2 && !owed2, "tick 2: module A proves empty");
    let (gap3, owed3) = sight(&mut engine, 3, &[gap_module("/lib/a.so", 99)]);
    assert!(gap3, "the relinked module still gaps");
    assert!(
        owed3,
        "the new inode was never proven empty: A's proof must not transfer"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(entry.2, 3, "the new file re-proves from tick 3: {entry:?}");
}

/// A device move still owes: module A proves empty across the
/// settle bound, then the same path and inode appear on another
/// device (another mount's view of the file). The proof must not
/// transfer across the device. Production-shaped: real modules
/// through the real fingerprint into the rescan owe decision.
#[test]
fn table_gap_same_inode_new_device_owes() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    let sight = |engine: &mut Engine, tick: u64, modules: &[ScannedModule]| {
        engine.inventory_tick_serial = tick;
        let gap = Engine::table_gap_rescan_owed(modules);
        let fp = table_gap_maps_fingerprint(modules);
        (
            gap,
            engine.owe_incomplete_owned_rescan_inner(view, true, true, gap, Some(fp)),
        )
    };
    let mut here = gap_module("/lib/a.so", 21);
    here.key.device = Device {
        major: 66,
        minor: 11,
    };
    let (gap0, owed0) = sight(&mut engine, 0, std::slice::from_ref(&here));
    assert!(gap0 && owed0, "tick 0: the first sight owes");
    let (gap1, owed1) = sight(&mut engine, 1, std::slice::from_ref(&here));
    assert!(gap1 && owed1, "tick 1: the repeat still owes");
    let (gap2, owed2) = sight(&mut engine, 2, std::slice::from_ref(&here));
    assert!(gap2 && !owed2, "tick 2: the module proves empty here");
    let mut there = gap_module("/lib/a.so", 21);
    there.key.device = Device {
        major: 68,
        minor: 11,
    };
    let (gap3, owed3) = sight(&mut engine, 3, std::slice::from_ref(&there));
    assert!(gap3, "the moved module still gaps");
    assert!(
        owed3,
        "the other device was never proven empty: the proof must not transfer"
    );
    let entry = engine.owned_table_gap_scans.get(&view).unwrap();
    assert_eq!(
        entry.2, 3,
        "the moved module re-proves from tick 3: {entry:?}"
    );
}
