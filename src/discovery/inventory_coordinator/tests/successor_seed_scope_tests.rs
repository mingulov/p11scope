//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Seed-scope tests: a successor pair bases past its seed only on
//! a witnessed setup row for its own object, and every clause of
//! the seed predicate (first-image ordinary rows, timing proofs)
//! has a killing test. Split beside `successor_seed_tests.rs` for
//! the size ratchet; the family names only `pub(super)` harness
//! helpers.
use super::successor_seed_tests::{settle_disclosure, unproven_seed_gaps};
use super::tests::{NativeScene, exec_hook_drain, watched_native_with_setup};
use super::*;

fn attach_at(native: &mut NativeScene, member: usize, tick: u64) {
    let endpoint = native.scene.delta.endpoints[member].id;
    native
        .scene
        .coordinator
        .coverage
        .capture
        .as_mut()
        .expect("capture began")
        .attached_ticks
        .insert(endpoint, tick);
}

/// Mints pid 7's successor through the exec hook (the "none were
/// read" route) and maps the successor's image. Returns the
/// successor caller and the hook tick.
fn hook_mint_successor(native: &mut NativeScene, caller: CallerId) -> (CallerId, u64) {
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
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
    native.scene.project(7, at + 10);
    native.scene.coordinator.commit_batch(false).unwrap();
    (successor, at)
}

/// Absorbs a second provider module (its own file object, with the
/// same setup and ordinary offsets) beside the scene's first
/// provider. Returns the delta member indexes of the second
/// provider's setup and ordinary endpoints.
fn extend_with_second_setup_module(native: &mut NativeScene) -> (usize, usize) {
    use crate::discovery::inventory_attach_set::tests as fx;
    let path = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let pins = fx::pass_pins(&[(&path, "sha-b")]);
    let module = fx::module_with_named_targets(
        &pins,
        &path,
        &[
            (&path, 0x2000, "C_GetFunctionList"),
            (&path, 0x2010, "C_Initialize"),
        ],
    );
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let plan = fx::lower_named(std::slice::from_ref(&module), &pins, policy);
    let absorbed = native.scene.coordinator.attach_set.absorb(&plan, &pins);
    native
        .scene
        .coordinator
        .note_setup_endpoints(&plan, &absorbed);
    native
        .scene
        .delta
        .endpoints
        .extend(absorbed.delta.endpoints);
    native.scene.delta.objects.extend(absorbed.delta.objects);
    let setup = native
        .scene
        .delta
        .endpoints
        .iter()
        .rposition(|endpoint| endpoint.file_offset == 0x2000)
        .expect("the second setup endpoint joined the delta");
    let ordinary = native
        .scene
        .delta
        .endpoints
        .iter()
        .rposition(|endpoint| endpoint.file_offset == 0x2010)
        .expect("the second ordinary endpoint joined the delta");
    (setup, ordinary)
}

#[test]
fn counts_for_a_successor_seeded_only_by_another_objects_setup_endpoint_keep_base_zero() {
    // Cross-object scope: the successor binds a pair on provider A
    // (its ordinary row), while only provider B's setup endpoint
    // is live before the spawn; provider A's own setup endpoint
    // came live after it. B's setup call can never be inside A's
    // pair absolute, so the bind keeps base 0 and refresh to 44
    // reads 44, never 43.
    let (mut native, caller, setup_a, ordinary_a) = watched_native_with_setup();
    let (setup_b, _ordinary_b) = extend_with_second_setup_module(&mut native);
    let (setup_a_object, ordinary_a_object, setup_a_id, setup_b_object, setup_b_id) = {
        let endpoints = &native.scene.delta.endpoints;
        (
            endpoints[setup_a].object,
            endpoints[ordinary_a].object,
            endpoints[setup_a].id,
            endpoints[setup_b].object,
            endpoints[setup_b].id,
        )
    };
    assert_eq!(
        setup_a_object, ordinary_a_object,
        "provider A setup and ordinary endpoints share A's object"
    );
    assert_ne!(
        setup_b_object, ordinary_a_object,
        "provider B's setup endpoint is a second object"
    );
    assert!(
        native
            .scene
            .coordinator
            .pairs
            .setup_endpoints
            .contains(&setup_b_id),
        "B's setup endpoint is classified setup-class"
    );
    assert!(
        native
            .scene
            .coordinator
            .pairs
            .setup_endpoints
            .contains(&setup_a_id),
        "A's setup endpoint is classified setup-class"
    );
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    attach_at(&mut native, ordinary_a, 300);
    attach_at(&mut native, setup_b, 300);
    attach_at(&mut native, setup_a, 600);
    native.answer(7, 500, 41);
    let (successor, at) = hook_mint_successor(&mut native, caller);
    let row = native.row(41, 1, 7, at + 20, ordinary_a);
    assert_eq!(row.object, ordinary_a_object);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, ordinary_a, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 44);
    settle_disclosure(&mut native);
    assert_eq!(unproven_seed_gaps(&native), 0);
}

#[test]
fn counts_for_an_ordinary_first_row_with_live_setup_endpoint_keep_base_zero() {
    // Incarnation guard: a first-image (generation 0) pair whose
    // first bound row is ordinary keeps base 0 even when the setup
    // endpoint was live before the spawn beside it. Its setup
    // call, had it happened, would have landed as the first row
    // through the already-live gen-0 binding, so an ordinary first
    // entry is genuinely seedless: refresh to 44 reads 44.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    attach_at(&mut native, setup, 300);
    attach_at(&mut native, ordinary, 300);
    assert_eq!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .incarnation,
        0,
        "the first-image caller is generation 0"
    );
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
    settle_disclosure(&mut native);
    assert_eq!(unproven_seed_gaps(&native), 0);
}

#[test]
fn counts_for_a_successor_with_witnessed_setup_row_base_past_one_seed_only() {
    // Witnessed successor: a hook-minted successor whose setup
    // witness lands after the mint and binds as its first row
    // through the setup endpoint bases past exactly one seed, so
    // refresh to 44 reads 43, never 42.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    attach_at(&mut native, setup, 300);
    attach_at(&mut native, ordinary, 300);
    native.answer(7, 500, 41);
    let (successor, at) = hook_mint_successor(&mut native, caller);
    let row = native.row(41, 1, 7, at + 20, setup);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, setup, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 43);
    settle_disclosure(&mut native);
    assert_eq!(unproven_seed_gaps(&native), 0);
}

#[test]
fn counts_for_a_successor_whose_own_endpoint_attached_after_the_spawn_keep_base_zero() {
    // The successor's own-object setup endpoint was live before
    // the spawn, but the pair's own (ordinary) endpoint attached
    // only after it and its first bound row is ordinary: no
    // witnessed setup seed bounds the pair, so the bind keeps
    // base 0 and refresh to 44 reads 44.
    let (mut native, caller, setup, ordinary) = watched_native_with_setup();
    native.scene.coordinator.pairs.attach_ticks = Some(400);
    attach_at(&mut native, setup, 300);
    attach_at(&mut native, ordinary, 600);
    native.answer(7, 500, 41);
    let (successor, at) = hook_mint_successor(&mut native, caller);
    let row = native.row(41, 1, 7, at + 20, ordinary);
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, ordinary, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 44);
    settle_disclosure(&mut native);
    assert_eq!(unproven_seed_gaps(&native), 0);
}
