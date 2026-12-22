//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which exact hooks a closed or failed apply owes, and to which view: the
//! publisher of a hook and the file it lives in are separate identities.

use super::*;
use crate::discovery::engine::attach_debt::BlockedStaticTarget;

/// The failed-replacement arm records its exact target: a
/// replacement attach failure deactivates the downgraded slots and
/// owes their exact sites beside the module key. Positive control
/// for the closed-before-replacement shape below, which skips this
/// arm with every generation live.
#[test]
fn failed_replacement_records_its_exact_target() {
    let (sibling, mut engine, modules) = engine_with_one_accepted_provider();
    let descriptor = crate::kinds::function_id("C_Initialize").unwrap() + 1;
    let accepted = &mut engine.publish.plan.slots[0];
    accepted.descriptor_index = descriptor;
    accepted.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    accepted.semantic_authorized = true;
    accepted.semantic_ambiguous = false;
    engine.publish.plan.validate_slot_index().unwrap();
    let batch = peer_candidate(&mut engine, &modules);
    assert_eq!(
        batch.delta.replace.len(),
        1,
        "the candidate carries the downgraded replacement"
    );
    let replaced_site = {
        let slot = &batch.delta.replace[0];
        (slot.object, slot.file_offset)
    };
    let mut session = ScriptedSession::default();
    session.fail_replacements([true]);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, batch, &mut additions, false, &[])
        .unwrap();
    sibling.close();
    assert!(
        !additions,
        "the replacement's detach failure closed the tick"
    );
    assert!(
        outcome.stale_views.is_empty(),
        "every generation stayed live"
    );
    assert!(
        outcome.static_failure_targets.iter().any(|target| {
            target.hook.object == replaced_site.0 && target.hook.file_offset == replaced_site.1
        }),
        "the failed replacement's exact target rides the outcome: {:?}",
        outcome.static_failure_targets
    );
}

/// The completed-replacement leg records its inactive survivors'
/// exact targets: a replacement whose cleanup detach failed leaves
/// its downgraded slots deactivated, and their sites ride beside
/// the module key.
#[test]
fn completed_replacement_records_inactive_survivor_targets() {
    let (sibling, mut engine, modules) = engine_with_one_accepted_provider();
    let descriptor = crate::kinds::function_id("C_Initialize").unwrap() + 1;
    let accepted = &mut engine.publish.plan.slots[0];
    accepted.descriptor_index = descriptor;
    accepted.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    accepted.semantic_authorized = true;
    accepted.semantic_ambiguous = false;
    engine.publish.plan.validate_slot_index().unwrap();
    let batch = peer_candidate(&mut engine, &modules);
    assert_eq!(
        batch.delta.replace.len(),
        1,
        "the candidate carries the downgraded replacement"
    );
    let replaced_site = {
        let slot = &batch.delta.replace[0];
        (slot.object, slot.file_offset)
    };
    let mut session = ScriptedSession::default();
    session.fail_replacement_detaches([true]);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, batch, &mut additions, false, &[])
        .unwrap();
    sibling.close();
    assert!(
        !additions,
        "the replacement's detach failure closed the tick"
    );
    assert!(
        outcome.stale_views.is_empty(),
        "every generation stayed live"
    );
    assert!(
        outcome.static_failure_targets.iter().any(|target| {
            target.hook.object == replaced_site.0 && target.hook.file_offset == replaced_site.1
        }),
        "the inactive survivor's exact target rides the outcome: {:?}",
        outcome.static_failure_targets
    );
}

/// F3 probe, permanent: a replacement skipped because additions
/// closed mid-apply records its exact target. The replacement's
/// old-link detach succeeds, then a failed new slot's cleanup fails
/// and closes additions before replacement — every generation stays
/// live, so no finalization fill can cover the `else` arm. Without
/// the exact target the outcome owes no debt for the skipped hooks.
#[test]
fn closed_before_replacement_records_its_exact_target() {
    let (sibling, mut engine, modules) = engine_with_one_accepted_provider();
    // Downgrade the accepted slot so the next candidate replaces it.
    let descriptor = crate::kinds::function_id("C_Initialize").unwrap() + 1;
    let accepted = &mut engine.publish.plan.slots[0];
    accepted.descriptor_index = descriptor;
    accepted.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    accepted.semantic_authorized = true;
    accepted.semantic_ambiguous = false;
    engine.publish.plan.validate_slot_index().unwrap();
    let batch = peer_candidate(&mut engine, &modules);
    let replaced: Vec<plan::Slot> = batch.delta.replace.clone();
    assert_eq!(
        replaced.len(),
        1,
        "the candidate carries the downgraded replacement"
    );
    let failed_new_site = {
        let slot = &batch.delta.new[0];
        (slot.object, slot.file_offset)
    };
    let mut session = ScriptedSession::default();
    session.fail_target_slots([1]);
    session.fail_slot_detaches([false, true]);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, batch, &mut additions, false, &[])
        .unwrap();
    sibling.close();
    assert!(!additions, "the failed cleanup closed the tick");
    assert!(outcome.accepted(), "the outcome is accepted");
    assert!(
        !outcome.retains_intent(),
        "no refusal/deferral intent is retained"
    );
    assert!(
        outcome.stale_views.is_empty(),
        "every generation stayed live: no incidental finalization fill"
    );
    assert_eq!(
        session.failed_cleanup_slot_indices,
        [vec![1]],
        "the failed cleanup targeted the new slot"
    );
    let replace_slot = &replaced[0];
    assert!(
        !outcome.static_failures.is_empty(),
        "the key-level failure is still present: {:?}",
        outcome.static_failures
    );
    assert!(
        outcome.static_failure_targets.iter().any(|target| {
            target.hook.object == replace_slot.object
                && target.hook.file_offset == replace_slot.file_offset
        }),
        "the exact replacement target ({:?}, {}) rides the outcome: {:?}",
        replace_slot.object,
        replace_slot.file_offset,
        outcome.static_failure_targets
    );
    assert!(
        outcome.static_failure_targets.iter().any(|target| {
            target.hook.object == failed_new_site.0 && target.hook.file_offset == failed_new_site.1
        }),
        "the failed new slot's per-slot target rides too: {:?}",
        outcome.static_failure_targets
    );
}

/// Counts the typed rows a skip still owed at capture end files.
fn unpaid_skip_rows(engine: &Engine) -> usize {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == UNPAID_SKIP_SUBJECT && skip.reason == UNPAID_SKIP_REASON)
        .count()
}

/// The production blocked-target shape for the dependency slot: the
/// publisher half from the claiming plan module row, the hook half
/// from the dependency probe site.
fn dependency_slot_targets(engine: &Engine) -> Vec<BlockedStaticTarget> {
    let owners = rebuild_timing_owners(&engine.publish.pinned, &engine.publish.plan);
    let dep_slot = engine
        .publish
        .plan
        .slots
        .iter()
        .find(|slot| slot.object_path == DEP_PATH)
        .cloned()
        .expect("dependency slot planned");
    crate::discovery::engine::records::slot_timing_targets(
        &dep_slot,
        &owners,
        &engine.publish.plan.modules,
        &engine.publish.pinned,
    )
}

/// F1 probe (a), permanent: a dependency hook's blocked target owes the
/// publisher's view. The committed module row names the publisher
/// object, never the dependency object, so attribution through the
/// hook object would owe nobody — silent loss. The capture end names
/// the debt when the hook never returns.
#[test]
fn dependency_target_is_owed_to_the_publisher_view() {
    let (mut engine, dep_object, publisher) = committed_engine_with_dependency_slot();
    assert!(
        engine
            .publish
            .modules
            .iter()
            .all(|module| module.object != dep_object),
        "control: no module row has the dependency object"
    );
    let committed_publisher = engine
        .publish
        .modules
        .iter()
        .find(|module| module.object == publisher.object)
        .cloned()
        .expect("the publisher module row is committed");
    let targets = dependency_slot_targets(&engine);
    assert_eq!(targets.len(), 1, "one publisher claims the slot");
    let target = &targets[0];
    assert_eq!(target.publisher.object, publisher.object);
    assert_eq!(
        target.publisher.key,
        engine.publish.pinned.owned_timing_key(publisher.object)
    );
    assert_eq!(target.hook.object, dep_object);
    assert_eq!(
        target.hook.key,
        engine.publish.pinned.owned_timing_key(dep_object)
    );
    assert_ne!(
        target.publisher.key, target.hook.key,
        "control: the two identities differ"
    );
    engine.owe_tick_blocked_static(&targets.iter().cloned().collect());
    let debt = engine
        .attach_debt
        .closed_skip_debt
        .get(&committed_publisher.scanned.view)
        .expect("the publisher view owes the dependency hook");
    assert_eq!(
        debt.static_targets,
        targets.iter().cloned().collect(),
        "the exact dependency target is owed: {debt:?}"
    );
    engine.name_unpaid_skip_debt_at_capture_end();
    assert_eq!(
        unpaid_skip_rows(&engine),
        1,
        "the never-returning hook is named, not lost"
    );
    // Without the publisher key there is no fallback: attribution by
    // the publisher object alone still owes the publisher's view.
    // Matching the hook object instead would owe nobody.
    let mut keyless = targets[0].clone();
    keyless.publisher.key = None;
    engine.owe_tick_blocked_static(&BTreeSet::from([keyless.clone()]));
    assert_eq!(
        engine
            .attach_debt
            .closed_skip_debt
            .get(&committed_publisher.scanned.view)
            .map(|debt| debt.static_targets.contains(&keyless)),
        Some(true),
        "the keyless publisher object still attributes: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.name_unpaid_skip_debt_at_capture_end();
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "naming consumes the keyless debt"
    );
    assert_eq!(
        unpaid_skip_rows(&engine),
        1,
        "the keyless debt names through the deduped row"
    );
}

/// F1 probe (b), permanent: the keyed payment fallback follows the hook
/// identity across a re-pin. A stale owe-time hook object does not pay
/// by number, but the hook timing key plus the exact offset still
/// matches the re-attached probe — while the publisher key alone pays
/// nothing.
#[test]
fn dependency_static_key_fallback_pays_after_repin() {
    let (mut engine, dep_object, publisher) = committed_engine_with_dependency_slot();
    let committed_publisher = engine
        .publish
        .modules
        .iter()
        .find(|module| module.object == publisher.object)
        .cloned()
        .expect("the publisher module row is committed");
    let view = committed_publisher.scanned.view;
    let targets = dependency_slot_targets(&engine);
    assert_eq!(targets.len(), 1, "one publisher claims the slot");
    let mut target = targets[0].clone();
    assert_ne!(
        target.publisher.key, target.hook.key,
        "control: publisher and dependency timing keys differ"
    );
    let dep_slot = engine
        .publish
        .plan
        .slots
        .iter()
        .find(|slot| slot.object == dep_object)
        .cloned()
        .expect("dependency slot planned");
    assert!(
        engine.publish.plan.is_active(dep_slot.index),
        "control: the probe is attached"
    );
    // A re-pin retires the owe-time hook object id but keeps the
    // stable hook key on the active probe.
    target.hook.object = PinnedObjectId(u32::MAX);
    assert!(
        engine
            .publish
            .plan
            .slots
            .iter()
            .filter(|slot| engine.publish.plan.is_active(slot.index))
            .all(|slot| slot.object != target.hook.object),
        "control: no active slot has the stale object"
    );
    engine.owe_tick_blocked_static(&BTreeSet::from([target.clone()]));
    assert!(
        engine
            .attach_debt
            .closed_skip_debt
            .get(&view)
            .is_some_and(|debt| debt.static_targets.contains(&target)),
        "the stale-object target is owed through its publisher half"
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        !engine
            .attach_debt
            .closed_skip_debt
            .get(&view)
            .is_some_and(|debt| debt.static_targets.contains(&target)),
        "the hook key plus the exact offset pays across the re-pin"
    );
    engine.name_unpaid_skip_debt_at_capture_end();
    assert_eq!(
        unpaid_skip_rows(&engine),
        0,
        "no row for a hook that attached again"
    );
}

/// F1 probe (c), permanent: an active same-offset probe in the publisher
/// object does not pay a dependency hook's debt. File offsets are exact
/// only within one object; the publisher sibling was never the blocked
/// probe site.
#[test]
fn dependency_debt_is_not_paid_by_same_offset_publisher_slot() {
    let (mut engine, dep_object, publisher) =
        committed_engine_with_dependency_slot_and_collisions(&[0x2000]);
    let committed_publisher = engine
        .publish
        .modules
        .iter()
        .find(|module| module.object == publisher.object)
        .cloned()
        .expect("the publisher module row is committed");
    let view = committed_publisher.scanned.view;
    let dep_slot = engine
        .publish
        .plan
        .slots
        .iter()
        .find(|slot| slot.object == dep_object)
        .cloned()
        .expect("dependency slot planned");
    // The naturally planned collision: a publisher-object probe at the
    // same file offset, claimed by the same publisher.
    let sibling = engine
        .publish
        .plan
        .slots
        .iter()
        .find(|slot| slot.object == publisher.object && slot.file_offset == dep_slot.file_offset)
        .cloned()
        .expect("the collision sibling is planned");
    assert!(
        sibling.module_ids.contains(&publisher.id),
        "control: the publisher claims the sibling too"
    );
    assert!(
        engine.publish.plan.is_active(sibling.index),
        "control: the publisher sibling stays active"
    );
    engine
        .publish
        .plan
        .validate_slot_index()
        .expect("the collision plan validates");
    // The dependency probe blocked exactly as a failed slot does.
    engine.publish.plan.deactivate(dep_slot.index);
    let targets = dependency_slot_targets(&engine);
    assert_eq!(targets.len(), 1, "one publisher claims the slot");
    engine.owe_tick_blocked_static(&targets.iter().cloned().collect());
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert_eq!(
        engine
            .attach_debt
            .closed_skip_debt
            .get(&view)
            .map(|debt| debt.static_targets.clone())
            .unwrap_or_default(),
        targets.iter().cloned().collect(),
        "the publisher sibling pays nothing for the dependency probe"
    );
    engine.name_unpaid_skip_debt_at_capture_end();
    assert_eq!(
        unpaid_skip_rows(&engine),
        1,
        "the never-returning hook is named, not lost"
    );
}

/// F1 probe (d), permanent: attribution follows the publisher key
/// across a publisher re-pin, never the hook key. A stale publisher
/// object with the publisher timing key still owes the publisher's
/// view; the hook key (which names the dependency object no module
/// row carries) attributes nothing anywhere.
#[test]
fn dependency_publisher_key_fallback_attributes_across_repin() {
    let (mut engine, dep_object, publisher) = committed_engine_with_dependency_slot();
    let committed_publisher = engine
        .publish
        .modules
        .iter()
        .find(|module| module.object == publisher.object)
        .cloned()
        .expect("the publisher module row is committed");
    let view = committed_publisher.scanned.view;
    let targets = dependency_slot_targets(&engine);
    assert_eq!(targets.len(), 1, "one publisher claims the slot");
    let mut target = targets[0].clone();
    assert_ne!(
        target.publisher.key, target.hook.key,
        "control: the two identities differ"
    );
    // The publisher re-pinned: the owe-time publisher object is stale
    // but the publisher key still names the committed module row.
    target.publisher.object = PinnedObjectId(u32::MAX);
    assert!(
        engine
            .publish
            .modules
            .iter()
            .all(|module| module.object != target.publisher.object),
        "control: no module row has the stale publisher object"
    );
    engine.owe_tick_blocked_static(&BTreeSet::from([target.clone()]));
    assert_eq!(
        engine
            .attach_debt
            .closed_skip_debt
            .get(&view)
            .map(|debt| debt.static_targets.contains(&target)),
        Some(true),
        "the publisher key attributes across the re-pin: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    assert_eq!(
        engine.attach_debt.closed_skip_debt.len(),
        1,
        "the hook key attributes nothing elsewhere: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    // The hook half still pays by its own identity: the probe is
    // attached, so settlement clears the fallback-attributed debt.
    let dep_slot = engine
        .publish
        .plan
        .slots
        .iter()
        .find(|slot| slot.object == dep_object)
        .cloned()
        .expect("dependency slot planned");
    assert!(
        engine.publish.plan.is_active(dep_slot.index),
        "control: the probe is attached"
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        !engine
            .attach_debt
            .closed_skip_debt
            .get(&view)
            .is_some_and(|debt| debt.static_targets.contains(&target)),
        "payment follows the hook half, not the stale publisher object"
    );
}
