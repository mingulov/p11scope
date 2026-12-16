//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! O2a table-gap proof-of-emptiness owe decisions.

use super::*;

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

/// A complete table-gap scan of a retained generation that an
/// earlier tick already saw stops the owed rescan: the first sight
/// still rescans (the racing newcomer below), but a proven-empty
/// complete generation is not rescanned again, tick after tick.
#[test]
fn table_gap_proven_empty_complete_generation_owes_no_further_rescan() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true),
        "the first gap sight still owes its rescan"
    );
    engine.inventory_tick_serial += 1;
    assert!(
        !engine.owe_incomplete_owned_rescan(view, true, true, true),
        "the complete repeat of a retained generation proves the decode empty"
    );
    engine.inventory_tick_serial += 1;
    assert!(
        !engine.owe_incomplete_owned_rescan(view, true, true, true),
        "the proof persists: no rescan is owed on later ticks either"
    );
    assert!(
        engine.owned_table_gap_scans.contains_key(&view),
        "the proof keeps its gap record: {:?}",
        engine.owned_table_gap_scans
    );
}

/// Without a retained view the decode never proves: a gap the
/// engine never retained (the racing newcomer at admission, or a
/// direct call with no view) keeps owing its bounded rescan. The
/// twin of the proven-empty test above with retention removed: the
/// bounded-rescan test pins the full 3-retry bound, this pins the
/// fail-closed default the proven-empty predicate must preserve.
#[test]
fn table_gap_unretained_view_never_proves_its_decode() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId(9);
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true),
        "tick 0 owes its rescan"
    );
    engine.inventory_tick_serial += 1;
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true),
        "tick 1 still owes without a retained view: no proof without retention"
    );
}

/// The proof resets when the gap heals: a clean scan forgets the
/// record, so a later gap (a newly racing module) owes its rescan
/// again instead of inheriting a stale proof.
#[test]
fn table_gap_proof_resets_when_the_gap_heals() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true),
        "tick 0 owes its rescan"
    );
    engine.inventory_tick_serial += 1;
    assert!(
        !engine.owe_incomplete_owned_rescan(view, true, true, false),
        "the clean scan owes none and forgets the record"
    );
    engine.inventory_tick_serial += 1;
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true),
        "the new gap episode owes its rescan again"
    );
}

/// A same-tick repeat never proves: the loader had no tick boundary
/// to settle across, so the tick's second rescan of the same view
/// still owes it (spending no further retry, as before); the
/// next-tick repeat proves.
#[test]
fn table_gap_same_tick_repeat_does_not_prove() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true),
        "tick 0 owes its rescan"
    );
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true),
        "the same-tick repeat still owes: no proof without a tick boundary"
    );
    engine.inventory_tick_serial += 1;
    assert!(
        !engine.owe_incomplete_owned_rescan(view, true, true, true),
        "the next-tick repeat proves the decode empty"
    );
}

/// An incomplete repeat never proves: only a complete scan of the
/// retained generation establishes the emptiness, so incomplete gap
/// scans keep owing within the bound.
#[test]
fn table_gap_incomplete_repeat_never_proves() {
    let (_child, _dir, mut engine, view) = retained_view_for_owe_tests();
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true),
        "tick 0 owes its rescan"
    );
    engine.inventory_tick_serial += 1;
    assert!(
        engine.owe_incomplete_owned_rescan(view, false, true, true),
        "an incomplete repeat still owes: only complete scans prove"
    );
    engine.inventory_tick_serial += 1;
    assert!(
        engine.owe_incomplete_owned_rescan(view, false, true, true),
        "incomplete repeats keep owing within the bound"
    );
}
