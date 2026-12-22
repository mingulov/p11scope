//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owed hooks by exact site.

use super::*;

/// F2 probe (b), permanent: blocking unperformed static work records
/// each new and replacement slot's exact target — publisher half from
/// the claiming plan module row plus owners, hook half from the slot
/// plus the hook key — and deactivates the slots. A later growth slot
/// for an already-active module is therefore owed as its own site,
/// never as the module.
#[test]
fn blocked_static_records_exact_slot_targets() {
    use crate::discovery::engine::ApplyOutcome;
    use crate::discovery::engine::records::{block_unperformed_static, delta_blocked_static};
    use crate::discovery::identity::PinnedObjectId;
    use crate::plan::{AttachDelta, AttachPlan, ModuleId, Slot};

    fn slot(index: u32, object: u32, file_offset: u64, module: u32) -> Slot {
        Slot {
            index,
            descriptor_index: 1,
            object: PinnedObjectId(object),
            object_path: format!("/proc/self/fd/{object}"),
            file_offset,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: crate::kinds::DESCRIPTORS[1],
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![ModuleId(module)],
        }
    }

    let (_fixture, engine, _session) = initial_export_route();
    let module = engine.publish.modules[0].clone();
    let key = engine
        .publish
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    let owners = BTreeMap::from([(ModuleId(3), key.clone())]);
    // A growth addition plus a partial replacement for the owned
    // module, and an addition whose module has no timing owner.
    let delta = AttachDelta {
        new: vec![slot(0, 7, 0x1000, 3), slot(1, 7, 0x2000, 9)],
        replace: vec![slot(2, 7, 0x3000, 3)],
        retire: Vec::new(),
    };
    let mut plan =
        AttachPlan::from_slots(delta.new.iter().chain(&delta.replace).cloned().collect());
    // The publisher object comes from the claiming plan module row,
    // never from the slot: point module 3 at a distinct object so the
    // split is visible. Module 9 has no row and falls back to the hook
    // object, exact for the ordinary same-object shape.
    let mut summary = engine.publish.plan.modules[0].clone();
    summary.id = ModuleId(3);
    summary.object = PinnedObjectId(70);
    plan.modules = vec![summary];
    let hook_key = engine.publish.pinned.owned_timing_key(PinnedObjectId(7));
    let mut outcome = ApplyOutcome::default();
    block_unperformed_static(
        &mut plan,
        &delta,
        &owners,
        &engine.publish.pinned,
        &mut outcome,
    );
    assert_eq!(
        outcome.static_failure_targets,
        BTreeSet::from([
            BlockedStaticTarget {
                publisher: BlockedPublisherIdentity {
                    key: Some(key.clone()),
                    object: PinnedObjectId(70),
                },
                hook: BlockedHookIdentity {
                    key: hook_key.clone(),
                    object: PinnedObjectId(7),
                    file_offset: 0x1000,
                },
            },
            BlockedStaticTarget {
                publisher: BlockedPublisherIdentity {
                    key: None,
                    object: PinnedObjectId(7),
                },
                hook: BlockedHookIdentity {
                    key: hook_key.clone(),
                    object: PinnedObjectId(7),
                    file_offset: 0x2000,
                },
            },
            BlockedStaticTarget {
                publisher: BlockedPublisherIdentity {
                    key: Some(key.clone()),
                    object: PinnedObjectId(70),
                },
                hook: BlockedHookIdentity {
                    key: hook_key.clone(),
                    object: PinnedObjectId(7),
                    file_offset: 0x3000,
                },
            },
        ]),
        "every blocked slot owed at its own site: {:?}",
        outcome.static_failure_targets
    );
    assert_eq!(
        outcome.static_failures,
        BTreeSet::from([key]),
        "the key-level failures are unchanged"
    );
    assert!(
        [0, 1, 2].iter().all(|index| !plan.is_active(*index)),
        "blocked slots deactivate"
    );
    assert_eq!(
        delta_blocked_static(&delta, &owners, &plan.modules, &engine.publish.pinned).targets,
        outcome.static_failure_targets,
        "the delta helper agrees with the blocked set"
    );
}

/// Stride probe, permanent: the pre-scan resume stride does not pay
/// static debt for hook sites that never re-derived. The stride runs
/// the export wrapper before the tick's scan rebuilds candidates; an
/// exact growth target stays owed through it and is named at capture
/// end, while the tick owe still requests the retry.
#[test]
fn resume_stride_does_not_pay_static_before_rederivation() {
    let (_fixture, mut engine, record, mut session, view, pid) = closed_loader_record_route();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "control: the open batch owes nothing"
    );
    let module = engine.publish.modules[0].clone();
    let key = engine
        .publish
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    let active: BTreeSet<u64> = engine
        .publish
        .plan
        .slots
        .iter()
        .filter(|slot| engine.publish.plan.is_active(slot.index) && slot.object == module.object)
        .map(|slot| slot.file_offset)
        .collect();
    assert!(
        !active.is_empty(),
        "control: the seed slot is active for the module"
    );
    let growth = static_target(
        Some(key),
        module.object,
        active.iter().max().expect("active offsets") + 0x1000,
    );
    let _ = skipped_export_requests();
    engine.owe_tick_blocked_static(&BTreeSet::from([growth]));
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::TickStaticClosed)],
        "the tick owe requests the retry"
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the request is queued"
    );
    engine.record_resume_arm(view);
    let mut additions = true;
    let mut incomplete = BTreeSet::new();
    engine
        .serve_resume_arm_stride(
            &mut session,
            &mut additions,
            &mut PendingViewRetirements::new(),
            &mut PauseClosure::new(true),
            &mut incomplete,
        )
        .expect("the stride serves the intent");
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the pre-scan stride pays no unrederived site: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}

/// The tick-owe predicate, pinned as a truth table over real
/// outcomes: a refused or deferred apply never owes (its retained
/// request owns the retry), an open apply never owes, and a committed
/// closed apply owes exactly when it blocked targets.
#[test]
fn tick_owe_predicate_refusals_and_open_applies_owe_nothing() {
    use crate::discovery::engine::{ApplyDisposition, ApplyOutcome};

    let target = static_target(None, crate::discovery::identity::PinnedObjectId(7), 0x1000);
    let outcome_with = |disposition: ApplyDisposition, blocked: bool| ApplyOutcome {
        disposition,
        static_failure_targets: if blocked {
            BTreeSet::from([target.clone()])
        } else {
            BTreeSet::new()
        },
        ..ApplyOutcome::default()
    };
    for disposition in [
        ApplyDisposition::Refused,
        ApplyDisposition::Deferred,
        ApplyDisposition::ConservativeRetirement,
        ApplyDisposition::Accepted,
    ] {
        for additions_allowed in [true, false] {
            for blocked in [true, false] {
                let outcome = outcome_with(disposition, blocked);
                let want = !outcome.retains_intent() && !additions_allowed && blocked;
                assert_eq!(
                    Engine::should_owe_tick_blocked_static(&outcome, additions_allowed),
                    want,
                    "disposition={disposition:?} additions_allowed={additions_allowed} blocked={blocked}"
                );
            }
        }
    }
}

/// The tick owe requests only still-live views: a dead mapped view
/// keeps its debt for release/capture-end naming but gets no request,
/// since no retry can run for it.
#[test]
fn tick_owe_requests_only_live_views() {
    let (mut fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    let module = engine.publish.modules[0].clone();
    let key = engine
        .publish
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "control: the view is dead"
    );
    let _ = skipped_export_requests();
    engine.owe_tick_blocked_static(&BTreeSet::from([static_target(
        Some(key),
        module.object,
        0x40,
    )]));
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the dead view still owes its blocked site"
    );
    assert!(
        skipped_export_requests().is_empty(),
        "no request for a dead view"
    );
}

/// An export hook whose attach failed is not attached: the open pass that
/// tried it pays nothing, and the hook stays owed by its exact site until a
/// later pass attaches it.
#[test]
fn failed_export_reattach_keeps_the_exact_hook_owed() {
    let (_fixture, mut engine, record, mut session, view, pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    let owed = engine.attach_debt.closed_skip_debt[&view].exports.clone();
    assert!(!owed.unlisted, "the scan listed the hooks it skipped");
    assert!(!owed.hooks.is_empty(), "and owes each by its site");
    session.fail_dynamic_attach_for(pid);
    let mut additions = true;
    engine.attach_refreshed_exports(view, &mut session, &mut additions);
    assert_eq!(
        engine.attach_debt.closed_skip_debt[&view].exports, owed,
        "a failed attach pays nothing"
    );
    session.clear_dynamic_attach_failures();
    engine.attach_refreshed_exports(view, &mut session, &mut additions);
    assert!(
        engine
            .attach_debt
            .closed_skip_debt
            .get(&view)
            .is_none_or(|debt| !debt.exports.is_owed()),
        "the attached hook is paid"
    );
}
