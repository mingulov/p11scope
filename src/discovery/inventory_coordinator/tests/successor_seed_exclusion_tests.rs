//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Weak-evidence exclusion tests: the six S3-S8 flipped pins plus the
//! residual, module-less and no-double-disclosure pins. Nested under
//! `successor_seed_tests` (size ratchet: neither file may pass 1,000
//! lines); the gap counter lives in the parent.
use super::super::tests::{
    pair_base, pair_staged, rebase_gaps, watched_native_blind_with_setup, watched_native_with_setup,
};
use super::super::*;
use super::unproven_seed_gaps;

#[test]
fn counts_for_a_setup_endpoint_attached_after_the_spawn_exclude_the_single_call() {
    // Partial attach: the setup endpoint came live at tick 600,
    // after the caller spawned (start 500), so the seed may have
    // been missed — or witnessed. The first recorded entry is a
    // single call, which may be the seed: ruling 12-16 excludes it
    // (base 1) and discloses the ambiguity, so refresh to 44 reads
    // 43 with exactly one exclusion gap; the staged growth demotes
    // once at fold like any rebased seed.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 600);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.read(vec![row.clone()]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    // The bind staged at the drain; publication folds staged into
    // the base at commit, so the bind base is read here.
    assert_eq!(pair_base(&native, &row), 1);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Settle through the real Finish arm before asserting the
    // disclosed marker row.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    // The shared finish function (what every terminal tail
    // calls) discloses the settled aggregates.
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 43);
    assert_eq!(rebase_gaps(&native), 1);
    assert_eq!(unproven_seed_gaps(&native), 1);
}

#[test]
fn counts_for_a_setup_first_row_with_same_tick_birth_exclude_the_single_call() {
    // Equality boundary: the caller spawned exactly at the initial
    // attach tick (start 500 == attach 500), so the spawn-after
    // proof fails — but the single observed call may be the seed:
    // ruling 12-16 excludes it (base 1) and discloses the ambiguity,
    // so refresh to 44 reads 43 with exactly one exclusion gap; the
    // staged growth demotes once at fold like any rebased seed.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(500);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.read(vec![row.clone()]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    // The bind staged at the drain; publication folds staged into
    // the base at commit, so the bind base is read here.
    assert_eq!(pair_base(&native, &row), 1);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Settle through the real Finish arm before asserting the
    // disclosed marker row.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    // The shared finish function (what every terminal tail
    // calls) discloses the settled aggregates.
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 43);
    assert_eq!(rebase_gaps(&native), 1);
    assert_eq!(unproven_seed_gaps(&native), 1);
}

#[test]
fn counts_for_a_setup_first_row_with_same_tick_activation_exclude_the_single_call() {
    // Equality boundary: the setup endpoint came live exactly when
    // the caller spawned (live 500 == start 500), so the
    // live-before-spawn proof fails — but the single observed call
    // may be the seed: ruling 12-16 excludes it (base 1) and
    // discloses the ambiguity, so refresh to 44 reads 43 with
    // exactly one exclusion gap; the staged growth demotes once at
    // fold like any rebased seed.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 500);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.read(vec![row.clone()]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    // The bind staged at the drain; publication folds staged into
    // the base at commit, so the bind base is read here.
    assert_eq!(pair_base(&native, &row), 1);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Settle through the real Finish arm before asserting the
    // disclosed marker row.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    // The shared finish function (what every terminal tail
    // calls) discloses the settled aggregates.
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 43);
    assert_eq!(rebase_gaps(&native), 1);
    assert_eq!(unproven_seed_gaps(&native), 1);
}

#[test]
fn counts_for_a_setup_first_row_with_unknown_start_exclude_the_single_call() {
    // Unknown process start: the record never learned when the
    // caller spawned, so the spawn-after proof fails — but the
    // single observed call may be the seed: ruling 12-16 excludes
    // it (base 1) and discloses the ambiguity. Without a proven
    // start the caller wins no edge, so the pair stages its held
    // absolute (44) and the commit fold keeps base 44, subsuming
    // the exclusion; the bind-time gap still discloses the
    // decision, which the bind cannot foresee losing.
    let (mut native, caller, setup, _ordinary) = watched_native_blind_with_setup();
    assert_eq!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .start_time,
        None
    );
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.read(vec![row.clone()]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    // The bind staged at the drain; publication folds staged into
    // the base at commit, so the bind base is read here.
    assert_eq!(pair_base(&native, &row), 1);
    assert_eq!(pair_staged(&native, &row), Some(44));
    assert_eq!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .start_time,
        None,
        "the start time stays unknown through the bind"
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(pair_base(&native, &row), 44);
    assert_eq!(rebase_gaps(&native), 0);
    // Settle through the real Finish arm before asserting the
    // disclosed marker row.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    // The shared finish function (what every terminal tail
    // calls) discloses the settled aggregates.
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(unproven_seed_gaps(&native), 1);
}

#[test]
fn counts_for_a_setup_first_row_with_delayed_receipt_exclude_the_single_call() {
    // Delayed attach receipt: the endpoint activated at tick 300,
    // before the caller spawned and ran its setup entry at tick
    // 500 — but the receipt landed at 501, after the spawn, and the
    // gate reads only the receipt. The row's single observed call
    // may be the seed: ruling 12-16 excludes it (base 1) and
    // discloses the ambiguity, so refresh to 44 reads 43 with
    // exactly one exclusion gap; the staged growth demotes once at
    // fold like any rebased seed. The activation/receipt gap stays
    // unobservable to the gate; the exclusion names it instead of
    // staging the call.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 501);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.read(vec![row.clone()]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    // The bind staged at the drain; publication folds staged into
    // the base at commit, so the bind base is read here.
    assert_eq!(pair_base(&native, &row), 1);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Settle through the real Finish arm before asserting the
    // disclosed marker row.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    // The shared finish function (what every terminal tail
    // calls) discloses the settled aggregates.
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 43);
    assert_eq!(rebase_gaps(&native), 1);
    assert_eq!(unproven_seed_gaps(&native), 1);
}

#[test]
fn counts_for_a_setup_revival_past_a_zero_tombstone_disclose_no_second_exclusion() {
    // Revival twin of the weak single-call exclusion: the pre-mint
    // setup rows drop with nothing attributed, the drop prunes to
    // a zero tombstone, and the successor revives past it through
    // the setup endpoint with weak timing. The revival keeps the
    // tombstone's exact drop lineage (base 0, stages whole: refresh
    // to 44 reads 44) and files no exclusion — the base was decided
    // by lineage, not by fresh weak evidence.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 600);
    native.answer(7, 500, 41);
    let mut first = native.row(41, 1, 7, 100, setup);
    first.entry_count = 0;
    native.witness(vec![first]);
    let mut later = native.row(41, 2, 7, 1_100, setup);
    later.entry_count = 0;
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the row path must mint the successor: {events:?}");
    };
    assert_eq!(*old, caller);
    let successor = *new;
    // The zero drop prunes to a zero tombstone before the
    // successor's rows bind.
    let at = native.stamps.tick();
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    native.scene.project(7, at + 10);
    native.scene.coordinator.commit_batch(false).unwrap();
    let bound = native.row(41, 2, 7, at + 20, setup);
    let bound_events = native.witness(vec![bound]);
    assert!(bound_events.is_empty(), "{bound_events:?}");
    native.counts_read(Vec::new(), vec![(41, 2, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 44);
    // Settle, then prove the revival disclosed no exclusion.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    native
        .scene
        .coordinator
        .disclose_settled_aggregates_for_final();
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(unproven_seed_gaps(&native), 0);
}

#[test]
fn counts_for_a_setup_first_row_with_missing_attach_cutover_exclude_the_single_call() {
    // Missing cutover: the initial-attach tick was never stamped, so
    // the spawn-after proof cannot hold — but the single observed
    // call may be the seed: ruling 12-16 excludes it (base 1) and
    // discloses the ambiguity, so refresh to 44 reads 43 with
    // exactly one exclusion gap; the staged growth demotes once at
    // fold like any rebased seed.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    assert_eq!(native.scene.coordinator.pairs.attach_ticks, None);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.read(vec![row.clone()]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    assert_eq!(pair_base(&native, &row), 1);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Settle through the real Finish arm before asserting the
    // disclosed marker row.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    // The shared finish function (what every terminal tail
    // calls) discloses the settled aggregates.
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 43);
    assert_eq!(rebase_gaps(&native), 1);
    assert_eq!(unproven_seed_gaps(&native), 1);
}

#[test]
fn counts_for_a_weak_setup_first_row_with_many_calls_keep_base_zero() {
    // Multi-call residual (ruling 12-16): the setup endpoint came
    // live after the spawn (weak evidence, S3 timing) but the first
    // sight already holds five calls. Excluding would drop proven
    // calls along with the possible seed, so the row keeps base 0
    // and stages whole: refresh to 44 reads 44 with no exclusion.
    // The +1 risk on this shape is explicit and undisclosed.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 600);
    native.answer(7, 500, 41);
    let mut row = native.row(41, 1, 7, 200, setup);
    row.entry_count = 5;
    native.read(vec![row.clone()]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    assert_eq!(pair_base(&native, &row), 0);
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 44);
    assert_eq!(rebase_gaps(&native), 0);
    // Settle through the real Finish arm, then prove the absence:
    // nothing was pending, so no exclusion discloses.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(unproven_seed_gaps(&native), 0);
}

#[test]
fn counts_for_a_weak_setup_first_row_without_modules_disclose_immediately() {
    // Bind-harness shape: the bind resolved no module (production
    // always resolves at least one — `witness_modules` refuses
    // empty). The weak single-call exclusion still applies (base 1)
    // and still discloses — immediately, module-less — never
    // silently.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 600);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    assert_eq!(pair_base(&native, &row), 1);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(unproven_seed_gaps(&native), 1);
    let gap = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .find(|gap| gap.subject == crate::discovery::caller_registry::UNPROVEN_SETUP_SEED_EXCLUDED)
        .expect("the exclusion gap is retained");
    assert_eq!(gap.module, None);
    assert!(
        gap.reason.contains("(1 exclusion, no recorder resolved)"),
        "empty reason says so: {}",
        gap.reason
    );
    assert!(
        !gap.reason.contains("this module's count"),
        "module-less reason never claims a module: {}",
        gap.reason
    );
}
