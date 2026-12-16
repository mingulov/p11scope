//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Seed-base count tests: how a pair's absolute base treats the setup
//! seed across fresh binds, dropped rebinds and tombstone revivals,
//! for first images and minted successors. Split whole from
//! `inventory_coordinator.rs` (one cohesive family); the family names
//! only `pub(super)` harness helpers, so no new visibility leaks.
use super::tests::{
    exec_hook_drain, pair_base, pair_staged, rebase_gaps, unproven_seed_gaps,
    watched_native_blind_with_setup, watched_native_with_setup, watched_native_with_setup_prepared,
};
use super::*;

#[test]
fn counts_for_a_setup_first_row_base_past_the_seed() {
    // Confirmed setup-first: the newcomer's first recorded entry
    // passed through the C_GetFunctionList setup endpoint, live
    // since tick 300, and the caller spawned after the initial
    // attach (start 500 > attach 400): the bind bases past exactly
    // the setup seed, and refresh to 44 reads 43.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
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
    assert_eq!(
        registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == crate::discovery::caller_registry::DEMOTED_COUNT_PLACED)
            .count(),
        1,
        "the rebased seed discloses its window: {:?}",
        registry.gaps()
    );
    assert_eq!(unproven_seed_gaps(&native), 0);
}

#[test]
fn counts_for_an_ordinary_first_row_keep_base_zero_at_the_same_timing() {
    // Same timing as the setup-first row, but the newcomer's first
    // recorded entry passed through the ordinary C_Initialize
    // endpoint: a real first entry, never the setup seed. The bind
    // keeps base 0 and refresh to 44 reads 44.
    let (mut native, caller, _setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[ordinary].id;
    native
        .scene
        .coordinator
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, ordinary);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 44);
}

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
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
    native.scene.coordinator.attach_ticks = Some(500);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
fn counts_for_a_prepared_setup_first_row_base_past_the_seed() {
    // The setup-first scene through the prepared absorb: the
    // newcomer's first recorded entry passed through the
    // C_GetFunctionList setup endpoint (classified from the
    // prepared commit's own matches, with no provider read at
    // consumption), live since tick 300, and the caller spawned
    // after the initial attach (start 500 > attach 400): refresh
    // to 44 reads 43 with exactly one rebase disclosure.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup_prepared();
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, setup);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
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
    assert_eq!(
        registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == crate::discovery::caller_registry::DEMOTED_COUNT_PLACED)
            .count(),
        1,
        "the rebased seed discloses its window: {:?}",
        registry.gaps()
    );
    assert_eq!(unproven_seed_gaps(&native), 0);
}

#[test]
fn counts_for_a_prepared_ordinary_first_row_keep_base_zero() {
    // Same timing through the prepared absorb, but the newcomer's
    // first recorded entry passed through the ordinary
    // C_Initialize endpoint: a real first entry, never the setup
    // seed. The bind keeps base 0 and refresh to 44 reads 44.
    let (mut native, caller, _setup, ordinary) = watched_native_with_setup_prepared();
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[ordinary].id;
    native
        .scene
        .coordinator
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, ordinary);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 44);
}

#[test]
fn counts_for_a_minted_successor_with_dropped_setup_row_keep_base_zero() {
    // Fail-closed successor arm: gen-0 binds, then its next image
    // proves the row-proven transition and the mint retires gen-0.
    // The setup witness never lands for the successor (refused
    // pre-mint: no binding for the new exec yet): its first bound
    // row passes through the ordinary endpoint. No witness proves a
    // setup seed inside the successor's absolute, so the bind keeps
    // base 0 and refresh to 44 reads 44: the seed is never inferred
    // from spawn timing or a live setup endpoint.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    // Both endpoints attached at capture start (before the spawn):
    // the pair's counter and the setup seed are both observed.
    for member in [setup, ordinary] {
        let endpoint = native.scene.delta.endpoints[member].id;
        native
            .scene
            .coordinator
            .capture
            .as_mut()
            .expect("capture began")
            .attached_ticks
            .insert(endpoint, 300);
    }
    native.answer(7, 500, 41);
    // Gen-0 is the pre-exec image: it made no calls (the child
    // execs first), so its rows carry no first-sight count.
    let mut first = native.row(41, 1, 7, 100, ordinary);
    first.entry_count = 0;
    native.witness(vec![first]);
    let mut later = native.row(41, 2, 7, 1_100, ordinary);
    later.entry_count = 0;
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the row path must mint the successor: {events:?}");
    };
    assert_eq!(*old, caller);
    let successor = *new;
    assert_eq!(
        native
            .scene
            .coordinator
            .adapter
            .record(successor)
            .unwrap()
            .incarnation,
        1
    );
    // The scan maps the successor's image before its rows bind.
    native.scene.project(7, 1_150);
    native.scene.coordinator.commit_batch(false).unwrap();
    // The transition row proves but does not bind: the
    // successor's own first row binds to it, through the
    // ordinary endpoint (the setup witness dropped pre-mint).
    let bound = native.row(41, 2, 7, 1_200, ordinary);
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
}

#[test]
fn counts_for_a_hook_minted_successor_with_unread_setup_row_keep_base_zero() {
    // The hook route ("none were read"): the exec hook — not a
    // row — proves the transition, so the successor's pair binds
    // fresh through the ordinary endpoint with no setup witness
    // ever landed. Fail closed like every unwitnessed shape:
    // refresh to 44 reads 44. Contrast the witnessed successor in
    // `successor_seed_scope_tests`, whose setup-first row bases
    // past exactly one seed.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    // Both endpoints attached at capture start (before the spawn):
    // the pair's counter and the setup seed are both observed.
    for member in [setup, ordinary] {
        let endpoint = native.scene.delta.endpoints[member].id;
        native
            .scene
            .coordinator
            .capture
            .as_mut()
            .expect("capture began")
            .attached_ticks
            .insert(endpoint, 300);
    }
    native.answer(7, 500, 41);
    native.scene.coordinator.exit_clocks_comparable = true;
    // No rows at all: the live pin, comparable clocks and an
    // ordered hook with an agreeing ticket mint the successor for
    // the never-bound predecessor.
    let at = native.stamps.tick();
    let admitted = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .unwrap()
        .admitted_ns;
    let mut drain = exec_hook_drain(native.domain, at, admitted + 10);
    drain.records[0].binding_id = 41;
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::ExecRetired { old, new }] = receipt.events.as_slice() else {
        panic!("the hook must mint the successor: {:?}", receipt.events);
    };
    assert_eq!(*old, caller);
    let successor = *new;
    assert_eq!(
        native
            .scene
            .coordinator
            .adapter
            .record(successor)
            .unwrap()
            .incarnation,
        1
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native
            .gap_subjects()
            .contains(&"exec successor minted without a held predecessor".to_string())
    );
    // The scan maps the successor's image before its rows bind.
    native.scene.project(7, at + 10);
    native.scene.coordinator.commit_batch(false).unwrap();
    // The successor's first bound row is ordinary (no setup
    // witness was ever read for the new image).
    let row = native.row(41, 1, 7, at + 20, ordinary);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 44);
}

#[test]
fn counts_for_a_successor_without_named_setup_endpoints_keep_base_zero() {
    // On a setup-less plan a successor's ordinary first row keeps
    // base 0 (there is no seed to base past).
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    for member in [setup, ordinary] {
        let endpoint = native.scene.delta.endpoints[member].id;
        native
            .scene
            .coordinator
            .capture
            .as_mut()
            .expect("capture began")
            .attached_ticks
            .insert(endpoint, 300);
    }
    native.answer(7, 500, 41);
    native.scene.coordinator.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let admitted = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .unwrap()
        .admitted_ns;
    let mut drain = exec_hook_drain(native.domain, at, admitted + 10);
    drain.records[0].binding_id = 41;
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::ExecRetired { old, new }] = receipt.events.as_slice() else {
        panic!("the hook must mint the successor: {:?}", receipt.events);
    };
    assert_eq!(*old, caller);
    let successor = *new;
    native.scene.coordinator.commit_batch(false).unwrap();
    // The plan names no setup endpoint for this bind.
    native.scene.coordinator.setup_endpoints.clear();
    native.scene.project(7, at + 10);
    native.scene.coordinator.commit_batch(false).unwrap();
    let row = native.row(41, 1, 7, at + 20, ordinary);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 44);
}

#[test]
fn counts_for_a_successor_with_late_setup_endpoint_keep_base_zero() {
    // A successor whose setup endpoint attached after the spawn
    // keeps base 0 on its ordinary first row even though the
    // pair's own endpoint was live: no setup witness row bounds
    // the pair, so no seed is taken.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[ordinary].id;
    native
        .scene
        .coordinator
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    let setup_endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(setup_endpoint, 600);
    native.answer(7, 500, 41);
    native.scene.coordinator.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let admitted = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .unwrap()
        .admitted_ns;
    let mut drain = exec_hook_drain(native.domain, at, admitted + 10);
    drain.records[0].binding_id = 41;
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::ExecRetired { old, new }] = receipt.events.as_slice() else {
        panic!("the hook must mint the successor: {:?}", receipt.events);
    };
    assert_eq!(*old, caller);
    let successor = *new;
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.project(7, at + 10);
    native.scene.coordinator.commit_batch(false).unwrap();
    let row = native.row(41, 1, 7, at + 20, ordinary);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 44);
}

#[test]
fn counts_for_a_successor_reviving_past_a_zero_tombstone_keep_base_zero() {
    // The tombstoned twin of the dropped-setup route: the
    // pre-mint rows drop with nothing attributed, the drop
    // prunes to a zero tombstone, and the successor revives
    // past it through the ordinary endpoint. A zero tombstone
    // carries no seed proof, so the revival keeps base 0 and
    // refresh to 44 reads 44.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    for member in [setup, ordinary] {
        let endpoint = native.scene.delta.endpoints[member].id;
        native
            .scene
            .coordinator
            .capture
            .as_mut()
            .expect("capture began")
            .attached_ticks
            .insert(endpoint, 300);
    }
    native.answer(7, 500, 41);
    let mut first = native.row(41, 1, 7, 100, ordinary);
    first.entry_count = 0;
    native.witness(vec![first]);
    let mut later = native.row(41, 2, 7, 1_100, ordinary);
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
    let bound = native.row(41, 2, 7, at + 20, ordinary);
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
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
fn counts_for_a_successor_rebinding_past_a_nonzero_drop_cover_no_seed() {
    // Complement of the zero-drop arm: the pre-mint rows drop
    // with 5 attributed (folded to the unbound bucket, not the
    // edge), so the dropped prefix already covers the seed and the
    // successor's rebind adds none: refresh to 44 past the drop of
    // 5 reads 39.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    for member in [setup, ordinary] {
        let endpoint = native.scene.delta.endpoints[member].id;
        native
            .scene
            .coordinator
            .capture
            .as_mut()
            .expect("capture began")
            .attached_ticks
            .insert(endpoint, 300);
    }
    native.answer(7, 500, 41);
    let mut first = native.row(41, 1, 7, 100, ordinary);
    first.entry_count = 0;
    native.witness(vec![first]);
    let mut later = native.row(41, 2, 7, 1_100, ordinary);
    later.entry_count = 5;
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the row path must mint the successor: {events:?}");
    };
    assert_eq!(*old, caller);
    let successor = *new;
    native.scene.project(7, 1_150);
    native.scene.coordinator.commit_batch(false).unwrap();
    let bound = native.row(41, 2, 7, 1_200, ordinary);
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
    assert_eq!(edge.entry_count, 39);
}

#[test]
fn counts_for_a_successor_reviving_past_a_nonzero_tombstone_cover_no_seed() {
    // Tombstoned twin of the nonzero-drop pin: the drop of 5
    // prunes to a nonzero tombstone, and the revival past it adds
    // no seed (the tombstoned prefix already covers it): refresh
    // to 44 reads 39.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    for member in [setup, ordinary] {
        let endpoint = native.scene.delta.endpoints[member].id;
        native
            .scene
            .coordinator
            .capture
            .as_mut()
            .expect("capture began")
            .attached_ticks
            .insert(endpoint, 300);
    }
    native.answer(7, 500, 41);
    let mut first = native.row(41, 1, 7, 100, ordinary);
    first.entry_count = 0;
    native.witness(vec![first]);
    let mut later = native.row(41, 2, 7, 1_100, ordinary);
    later.entry_count = 5;
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the row path must mint the successor: {events:?}");
    };
    assert_eq!(*old, caller);
    let successor = *new;
    let at = native.stamps.tick();
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    native.scene.project(7, at + 10);
    native.scene.coordinator.commit_batch(false).unwrap();
    let bound = native.row(41, 2, 7, at + 20, ordinary);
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
    assert_eq!(edge.entry_count, 39);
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
    assert_eq!(native.scene.coordinator.attach_ticks, None);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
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
}

#[test]
fn counts_for_a_late_bound_setup_first_row_base_past_the_seed() {
    // Scan-admission (late-bound) seed arm: the caller was admitted
    // at tick 50 (`watched_native` admits ScanPinned at 50; 500 is
    // the process start tick the seed proofs read, not the
    // admission), and the setup row was recorded at t0 40, before
    // that admission. The late bind proves the same task held the
    // same image from the row's first entry to the sighting. The
    // first recorded entry passed through the setup endpoint live
    // since 300 and the caller spawned after the initial attach
    // (500 > 400), so the bind bases past the seed exactly like an
    // on-time row: refresh to 44 reads 43 with one rebase
    // disclosure.
    let (mut native, caller, setup, _ordinary) = watched_native_with_setup();
    native.scene.coordinator.attach_ticks = Some(400);
    let endpoint = native.scene.delta.endpoints[setup].id;
    native
        .scene
        .coordinator
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, 300);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 40, setup);
    let admitted_ns = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .unwrap()
        .admitted_ns;
    assert!(
        row.recorded_at_ns < admitted_ns,
        "pre-admission row: recorded {} < admitted {admitted_ns}",
        row.recorded_at_ns
    );
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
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
    // The seed entry itself is excluded from the first-seen stamp
    // (the first counted sighting is the refresh at tick 1031),
    // while coverage counts from the pre-admission row at 40: the
    // late bind counted the row's pre-admission calls from t0.
    assert_eq!(edge.entry_first_seen_ns, Some(1031));
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 40,
            lossy: false,
            pid_exit: false
        }
    );
    assert_eq!(
        registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == crate::discovery::caller_registry::DEMOTED_COUNT_PLACED)
            .count(),
        1,
        "the rebased seed discloses its window: {:?}",
        registry.gaps()
    );
    assert_eq!(unproven_seed_gaps(&native), 0);
}
