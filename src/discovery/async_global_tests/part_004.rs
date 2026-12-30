
/// A pending global retirement voids its planned reattach: the apply
/// deactivates the ticket's slots and returns Deferred without ever
/// attaching the reattach, so judging the exclusion on intent would stay
/// silent. The pending path files for every attached selected slot. The
/// planned reattach is a rival owner (same index and endpoint, a different
/// stable module id): the window must attribute to the committed owner.
#[test]
fn async_global_pending_retirement_with_planned_reattach_files_for_every_attached_slot() {
    let mut case = Case::new();
    let mut candidate = case
        .engine
        .live_candidate(
            case.engine.publish.pinned.clone(),
            vec![case.modules[0].clone()],
            vec![],
        )
        .unwrap();
    assert!(
        candidate.delta.new.is_empty(),
        "premise: nothing is left to attach"
    );
    let mut replacement = case.engine.publish.plan.slots[0].clone();
    replacement.module_ids = vec![crate::plan::ModuleId(1)];
    assert_ne!(
        replacement.module_ids, case.engine.publish.plan.slots[0].module_ids,
        "premise: the proposal names a rival owner for the same endpoint"
    );
    assert_eq!(
        crate::plan::AttachKey::of(&replacement),
        crate::plan::AttachKey::of(&case.engine.publish.plan.slots[0]),
        "premise: the rival reuses the same endpoint and index"
    );
    candidate.delta.replace.push(replacement);
    let retired_index = case.engine.publish.plan.slots[0].index;
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> = case.engine.publish.plan.slots
        [0]
    .module_ids
    .iter()
    .copied()
    .collect();
    case.session.scripted_stamps.insert(retired_index, 1);
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(
        outcome.disposition,
        ApplyDisposition::Deferred,
        "premise: the retire pends on the async worker"
    );
    assert!(
        case.engine.retire.pending_global_retirement.is_some(),
        "premise: the ticket parks the retirement"
    );
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        case.session.replaced_slot_indices.is_empty(),
        "premise: the planned reattach never ran"
    );
    assert_eq!(
        case.engine.coverage_retire_windows().len(),
        1,
        "the pending retire files its window"
    );
    let windows_view = case.engine.coverage_retire_windows();
    let window = &windows_view[0];
    assert_eq!(window.modules, retired_modules);
    assert_eq!(window.slots, 1);
    assert_eq!(window.end_ns, None, "nothing revived it yet");
    assert_eq!(case.engine.coverage_retired_slots(), 1);
    assert!(
        case.engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT
                && skip.reason == crate::report_reasons::COVERAGE_RETIRED_REASON
        }),
        "the paired finite gap row files: {:?}",
        case.engine.publish.counters.object_skips
    );
    let facts = case.engine.capture_facts();
    let record = facts
        .discovery
        .modules
        .iter()
        .find(|record| retired_modules.contains(&record.id))
        .expect("the retired owner projects a record");
    assert!(
        record
            .unobserved_windows
            .as_ref()
            .is_some_and(|windows| windows.iter().any(|window| {
                window.reason == crate::render::UnobservedReason::CoverageRetired
            })),
        "the original owner's record carries the window: {record:?}"
    );
}

// ---------------------------------------------------------------------
// v0.7.2 retire-window lane (F1/F2): a proof-backed retire that leaves
// zero mappers loses nothing and opens no window; a mapper seen again
// before the re-attach discloses from the detach instant; the ledger
// stays bounded with an exact distinct-slot count.
// ---------------------------------------------------------------------

fn retire_skip_filed(engine: &Engine) -> bool {
    engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT
            && skip.reason == crate::report_reasons::COVERAGE_RETIRED_REASON
    })
}

fn record_retire_windows(engine: &Engine, module: crate::plan::ModuleId) -> Vec<(u64, u64)> {
    engine
        .capture_facts()
        .discovery
        .modules
        .iter()
        .filter(|record| record.id == module)
        .flat_map(|record| record.unobserved_windows.clone().unwrap_or_default())
        .filter(|window| window.reason == crate::render::UnobservedReason::CoverageRetired)
        .map(|window| (window.start_ns, window.end_ns))
        .collect()
}

/// The published `coverage_retired_folded` key of every record of
/// `module`, read from the rendered v3 evidence (the typed JSON a consumer
/// sees, not the ledger): `None` where the key is absent. Panics when the
/// module has no record, so an assertion over it is never vacuous.
fn published_retire_folded(
    engine: &Engine,
    module: crate::plan::ModuleId,
) -> Vec<Option<serde_json::Value>> {
    let facts = engine.capture_facts();
    let ids: Vec<crate::plan::ModuleId> = facts
        .discovery
        .modules
        .iter()
        .map(|record| record.id)
        .collect();
    let mut ev = crate::render::tests::evidence();
    ev.discovery = facts.discovery;
    ev.coverage_retired_slots = engine.coverage_retired_slots();
    let capture = crate::render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: crate::attach::CapturePolicy::Allowlisted,
        scope: "system",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let document = crate::render::json(&[], &ev, &capture, false);
    let records = document["evidence"]["discovery"]
        .as_array()
        .expect("evidence.discovery is a list");
    assert_eq!(
        records.len(),
        ids.len(),
        "one JSON record per module record"
    );
    let published: Vec<Option<serde_json::Value>> = ids
        .iter()
        .zip(records)
        .filter(|(id, _)| **id == module)
        .map(|(_, record)| record.get("coverage_retired_folded").cloned())
        .collect();
    assert!(!published.is_empty(), "premise: the module has a record");
    published
}

/// System-scope engine whose only provider mapper exits: the slot is
/// session-proven attached, the child is killed and reaped, and the real
/// ExpectedRemoval path (pin-proven readiness, view removal, conservative
/// replay) runs through `process_discovery_records`. Returns the engine,
/// session, the scanned modules and the retired slot's module ids.
fn system_zero_mapper_exit() -> (
    Engine,
    ScriptedSession,
    Vec<ScannedModule>,
    std::collections::BTreeSet<crate::plan::ModuleId>,
) {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let slot = engine.publish.plan.slots[0].index;
    let retired: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    assert!(!retired.is_empty(), "premise: the slot names its module");
    let mut session = ScriptedSession::default();
    session.scripted_stamps.insert(slot, 1);
    child.close();
    let view = engine.view_table.views[0].id();
    let mut pending = PendingViewRetirements::new();
    engine.queue_retirement(view, RetirementCause::ExpectedRemoval, &mut pending);
    let mut collect = |_: &mut dyn EngineSession| Ok((Vec::new(), 0));
    engine
        .process_discovery_records(
            &mut session,
            &mut Vec::new(),
            &mut pending,
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .unwrap();
    assert!(
        engine.view_table.views.is_empty(),
        "premise: the proven exit removed the only view"
    );
    assert!(
        !engine.publish.plan.is_active(slot),
        "premise: the replay retired the provider's live slot"
    );
    assert!(
        engine.retire.pending_retirements.is_empty(),
        "premise: the conservative replay consumed the retirement"
    );
    (engine, session, modules, retired)
}

/// Commit a candidate in which a new live process maps the provider
/// again. `reattach` false strips the re-attach (the mapper is seen but
/// its cover does not return in this apply).
fn remap_provider(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    reattach: bool,
) -> ParkedSleep {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let view = ProcessView::open(ProcessViewId::for_test(5), child.pid()).unwrap();
    let modules = child_provider_modules(&view);
    engine.view_table.ids.set_next(engine.view_table.ids.next().max(6));
    engine.view_table.views.push(view);
    let mut pins = engine.publish.pinned.clone();
    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == ProcessViewId::for_test(5))
        .unwrap();
    let skipped = pins.absorb(pin_test_modules(view, &modules[..1]));
    let mut candidate = engine
        .live_candidate(pins, vec![modules[0].clone()], skipped)
        .expect("the new mapper offers a candidate");
    assert!(
        !candidate.delta.new.is_empty(),
        "premise: the new mapper re-attaches the provider"
    );
    if !reattach {
        for slot in std::mem::take(&mut candidate.delta.new) {
            candidate.plan.deactivate(slot.index);
        }
    }
    let outcome = engine
        .apply_candidate(session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(outcome.accepted(), "premise: the remap commits");
    child
}

/// F1 twin (a): the most common `--system` flow. A client maps the
/// provider, runs and exits; every scanned mapper exited or provably
/// left the scope and none remains. The retire files no window, no gap
/// row and no retired-slot count: the verdict stays COMPLETE. The retire
/// is parked for the module, in case a mapper returns.
#[test]
fn system_proven_exit_with_zero_mappers_opens_no_coverage_window() {
    let (engine, _session, _modules, retired) = system_zero_mapper_exit();
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "no window: {:?}",
        engine.coverage_retire_windows()
    );
    assert_eq!(engine.coverage_retired_slots(), 0);
    assert!(
        !retire_skip_filed(&engine),
        "no coverage-retired row: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.coverage_retire_parked(),
        retired,
        "the zero-mapper retire is parked for its module"
    );
    for module in &retired {
        assert!(record_retire_windows(&engine, *module).is_empty());
    }
}

/// F1 twin (b), re-attach in the same apply: a new process maps the
/// provider after the zero-mapper retire. Its calls before the re-attach
/// were not observed, so the parked retire turns into a disclosed window
/// from the detach instant, closed at the re-attach, with the row and an
/// exact one-slot count.
#[test]
fn system_mapper_seen_after_zero_mapper_retire_discloses_until_reattach() {
    let (mut engine, mut session, _modules, retired) = system_zero_mapper_exit();
    let child = remap_provider(&mut engine, &mut session, true);
    let windows = engine.coverage_retire_windows();
    assert_eq!(
        windows.len(),
        retired.len(),
        "one window per module: {windows:?}"
    );
    for window in &windows {
        assert!(retired.is_superset(&window.modules));
        assert_eq!(window.slots, 1);
        let end = window.end_ns.expect("the same-apply re-attach closes it");
        assert!(end >= window.start_ns && window.start_ns > 0);
    }
    assert_eq!(engine.coverage_retired_slots(), 1);
    assert!(retire_skip_filed(&engine), "the row files on promotion");
    assert!(engine.coverage_retire_parked().is_empty());
    for module in &retired {
        assert_eq!(record_retire_windows(&engine, *module).len(), 1);
    }
    child.close();
}

/// F1 twin (b), no re-attach yet: the mapper is seen but its cover has
/// not returned, so the promoted window stays open (PARTIAL), and a later
/// re-attach closes it without opening another.
#[test]
fn system_mapper_seen_without_reattach_keeps_the_window_open() {
    let (mut engine, mut session, _modules, retired) = system_zero_mapper_exit();
    let child = remap_provider(&mut engine, &mut session, false);
    let windows = engine.coverage_retire_windows();
    assert_eq!(windows.len(), retired.len());
    assert!(
        windows.iter().all(|window| window.end_ns.is_none()),
        "no cover yet: the window stays open: {windows:?}"
    );
    assert_eq!(engine.coverage_retired_slots(), 1);
    assert!(retire_skip_filed(&engine));
    for module in &retired {
        let projected = record_retire_windows(&engine, *module);
        assert_eq!(projected.len(), 1, "the record discloses it open-ended");
        assert!(projected[0].1 >= projected[0].0);
    }
    let mut pins = engine.publish.pinned.clone();
    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == ProcessViewId::for_test(5))
        .unwrap();
    let modules = child_provider_modules(view);
    let skipped = pins.absorb(pin_test_modules(view, &modules[..1]));
    let revive = engine
        .live_candidate(pins, vec![modules[0].clone()], skipped)
        .unwrap();
    assert!(
        !revive.delta.new.is_empty(),
        "premise: the re-attach is planned"
    );
    engine
        .apply_candidate(&mut session, revive, &mut true, false, &[])
        .unwrap();
    let windows = engine.coverage_retire_windows();
    assert_eq!(
        windows.len(),
        retired.len(),
        "the re-attach opens no new window"
    );
    assert!(windows.iter().all(|window| window.end_ns.is_some()));
    assert_eq!(
        engine.coverage_retired_slots(),
        1,
        "the endpoint counts once"
    );
    child.close();
}

/// Promotion counts only live mappers: while a pending retire still
/// lists the module in the committed plan, the exited view's stale
/// module row must not promote the parked retire. A live view mapping
/// the provider does.
#[test]
fn parked_retire_promotes_only_for_a_live_mapper() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let module = engine.publish.plan.slots[0].module_ids[0];
    let endpoint = crate::discovery::coverage_retire::RetiredEndpoint::Pinned {
        object: engine.publish.plan.slots[0].object,
        file_offset: engine.publish.plan.slots[0].file_offset,
    };
    engine
        .retire.coverage_retire
        .park(&[module].into_iter().collect(), endpoint, 1);
    let view = engine.view_table.views.remove(0);
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|summary| summary.id == module),
        "premise: the plan still lists the module"
    );
    assert!(
        !engine.promote_remapped_coverage_retires(),
        "an exited view's row is no mapper"
    );
    assert!(engine.coverage_retire_windows().is_empty());
    engine.view_table.views.push(view);
    assert!(
        engine.promote_remapped_coverage_retires(),
        "a live view maps it"
    );
    assert_eq!(engine.coverage_retire_windows().len(), 1);
    assert!(retire_skip_filed(&engine));
    child.close();
}

/// Killing twin for the exit proof: the same replay with the retiring
/// view still tracked live (a lost generation or an unproven removal)
/// keeps the lossy window, even when an exit proof was recorded for it.
#[test]
fn system_replay_without_a_proven_exit_keeps_the_lossy_window() {
    for recorded_proof in [false, true] {
        let (child, mut engine, _modules) = engine_with_one_accepted_provider();
        engine.inputs.scope = Scope::System;
        let slot = engine.publish.plan.slots[0].index;
        let mut session = ScriptedSession::default();
        session.scripted_stamps.insert(slot, 1);
        let view = engine.view_table.views[0].id();
        if recorded_proof {
            engine.retire.exit_proven_views.insert(view);
        }
        engine.retire.pending_retirements.insert(view);
        engine.replay_pending_conservative(
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        );
        assert!(!engine.publish.plan.is_active(slot), "premise: the slot retired");
        assert_eq!(
            engine.coverage_retire_windows().len(),
            1,
            "recorded_proof={recorded_proof}: a live retiring mapper keeps the window"
        );
        assert_eq!(engine.coverage_retired_slots(), 1);
        assert!(retire_skip_filed(&engine));
        assert!(engine.coverage_retire_parked().is_empty());
        child.close();
    }
}

/// Killing twin for the proof source: the same proven-exit replay with
/// the exit proof absent (only `exit_proven_views` vouches for a removed
/// view) keeps the lossy window.
#[test]
fn system_removed_view_without_exit_proof_keeps_the_lossy_window() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let slot = engine.publish.plan.slots[0].index;
    let mut session = ScriptedSession::default();
    session.scripted_stamps.insert(slot, 1);
    child.close();
    let view = engine.view_table.views.remove(0).id();
    engine.retire.pending_retirements.insert(view);
    engine.replay_pending_conservative(&mut session, &mut true, &mut PendingViewRetirements::new());
    assert!(!engine.publish.plan.is_active(slot), "premise: the slot retired");
    assert_eq!(engine.coverage_retire_windows().len(), 1);
    assert!(retire_skip_filed(&engine));
    // Twin: the same removal with the pin-proven exit recorded parks.
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let slot = engine.publish.plan.slots[0].index;
    let mut session = ScriptedSession::default();
    session.scripted_stamps.insert(slot, 1);
    child.close();
    let view = engine.view_table.views.remove(0).id();
    engine.retire.exit_proven_views.insert(view);
    engine.retire.pending_retirements.insert(view);
    engine.replay_pending_conservative(&mut session, &mut true, &mut PendingViewRetirements::new());
    assert!(!engine.publish.plan.is_active(slot));
    assert!(engine.coverage_retire_windows().is_empty());
    assert!(!retire_skip_filed(&engine));
    assert!(
        engine.retire.exit_proven_views.is_empty(),
        "the settled replay drops its proof"
    );
}

/// Killing twin for rejected keys: a replay that also retries a rejected
/// object carries no exit proof (the rejected object's mappers live on),
/// so the retire keeps its lossy window.
#[test]
fn system_replay_with_rejected_keys_keeps_the_lossy_window() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let slot = engine.publish.plan.slots[0].index;
    let mut session = ScriptedSession::default();
    session.scripted_stamps.insert(slot, 1);
    child.close();
    let view = engine.view_table.views.remove(0).id();
    engine.retire.exit_proven_views.insert(view);
    engine.retire.pending_retirements.insert(view);
    engine.retire.pending_rejected_keys.insert(ObjectKey {
        device: scopekit_procfs::maps::Device { major: 0, minor: 1 },
        inode: 1,
    });
    engine.replay_pending_conservative(&mut session, &mut true, &mut PendingViewRetirements::new());
    assert!(!engine.publish.plan.is_active(slot), "premise: the slot retired");
    assert_eq!(engine.coverage_retire_windows().len(), 1);
    assert!(retire_skip_filed(&engine));
}

/// Killing twin for remaining mappers: an exit proof for the module does
/// not exempt a retire whose candidate still plans the module (some
/// mapper remains and can call while the probes are down).
#[test]
fn exit_proof_with_a_remaining_mapper_keeps_the_lossy_window() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut candidate = peer_candidate(&mut engine, &modules);
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    let retired: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    assert!(
        candidate
            .plan
            .modules
            .iter()
            .any(|module| retired.contains(&module.id)),
        "premise: the candidate still plans the retired module"
    );
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    engine
        .apply_candidate_with_ended(
            &mut session,
            candidate,
            &mut true,
            false,
            &[],
            None,
            Some(&retired),
        )
        .unwrap();
    assert_eq!(engine.coverage_retire_windows().len(), 1);
    assert!(engine.coverage_retire_parked().is_empty());
    assert!(retire_skip_filed(&engine));
}

/// F2 through the real apply path: repeated lossy retire/re-attach
/// cycles of one provider keep at most the per-module cap of windows and
/// count the provider's one endpoint once.
#[test]
fn repeated_retire_cycles_stay_bounded_with_an_exact_slot_count() {
    use crate::discovery::coverage_retire::MAX_COVERAGE_RETIRE_WINDOWS_PER_MODULE;
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut session = ScriptedSession::default();
    let peer = peer_candidate(&mut engine, &modules);
    engine
        .apply_candidate(&mut session, peer, &mut true, false, &[])
        .unwrap();
    let module = engine.publish.plan.slots[0].module_ids[0];
    assert!(
        published_retire_folded(&engine, module)
            .iter()
            .all(Option::is_none),
        "no retire window yet, so no folded key"
    );
    let cycles = MAX_COVERAGE_RETIRE_WINDOWS_PER_MODULE + 4;
    // Pin once against the live child and reuse clones: the view and
    // its modules never change across cycles, and every re-pin is a
    // load race against the child exiting mid-discovery.
    let pinned_once = pin_test_modules(&engine.view_table.views[0], &modules);
    for cycle in 0..cycles {
        let one = engine
            .publish.plan
            .slots
            .iter()
            .find(|slot| engine.publish.plan.is_active(slot.index) && slot.module_ids.contains(&module))
            .cloned()
            .expect("module one has live cover");
        session.scripted_stamps.insert(one.index, 1);
        let mut pins = engine.publish.pinned.clone();
        let skipped = pins.absorb(pinned_once.clone());
        let mut retire = engine
            .live_candidate(pins, modules.to_vec(), skipped)
            .unwrap();
        retire.delta.retire.push(one.clone());
        retire.plan.deactivate(one.index);
        engine
            .apply_candidate(&mut session, retire, &mut true, false, &[])
            .unwrap();
        assert!(!engine.publish.plan.is_active(one.index), "cycle {cycle}: retired");
        let mut pins = engine.publish.pinned.clone();
        let skipped = pins.absorb(pinned_once.clone());
        let revive = engine
            .live_candidate(pins, modules.to_vec(), skipped)
            .unwrap();
        assert!(
            !revive.delta.new.is_empty(),
            "cycle {cycle}: re-attach planned"
        );
        engine
            .apply_candidate(&mut session, revive, &mut true, false, &[])
            .unwrap();
        // The typed JSON count: present from the first window, 0 until
        // the cap is reached, then one per retire folded past it.
        let folded = (cycle + 1).saturating_sub(MAX_COVERAGE_RETIRE_WINDOWS_PER_MODULE) as u64;
        for published in published_retire_folded(&engine, module) {
            assert_eq!(
                published,
                Some(serde_json::json!(folded)),
                "cycle {cycle}: published folded count"
            );
        }
    }
    let windows = engine.coverage_retire_windows();
    assert_eq!(windows.len(), MAX_COVERAGE_RETIRE_WINDOWS_PER_MODULE);
    assert_eq!(
        engine.retire.coverage_retire.folded_for(module),
        (cycles - MAX_COVERAGE_RETIRE_WINDOWS_PER_MODULE) as u64
    );
    assert!(windows.iter().all(|window| window.end_ns.is_some()));
    assert_eq!(
        engine.coverage_retired_slots(),
        1,
        "one endpoint retired {cycles} times counts once"
    );
    assert_eq!(
        record_retire_windows(&engine, module).len(),
        MAX_COVERAGE_RETIRE_WINDOWS_PER_MODULE
    );
    // 12 cycles, cap 8: the literal pins the cap and the fold together.
    assert_eq!(
        published_retire_folded(&engine, module),
        vec![Some(serde_json::json!(4))]
    );
}

/// The pending (async worker) open point, which the live `--system`
/// path takes: a proof-backed zero-mapper retire parks there too, and the
/// pending ticket (whose plan still lists the module while the exited
/// view's row lingers) never promotes it.
#[test]
fn system_pending_zero_mapper_retire_parks_without_a_window() {
    let mut case = Case::new();
    let slot = case.engine.publish.plan.slots[0].index;
    let retired: std::collections::BTreeSet<crate::plan::ModuleId> = case.engine.publish.plan.slots[0]
        .module_ids
        .iter()
        .copied()
        .collect();
    case.session.scripted_stamps.insert(slot, 1);
    case.child.inner_mut().kill().unwrap();
    case.child.inner_mut().wait().unwrap();
    let view = case.engine.view_table.views.remove(0).id();
    case.engine.retire.exit_proven_views.insert(view);
    case.engine.retire.pending_retirements.insert(view);
    let outcome = case.engine.replay_pending_conservative(
        &mut case.session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    assert_eq!(
        outcome.disposition,
        ApplyDisposition::Deferred,
        "premise: the retire pends on the async worker"
    );
    assert!(case.engine.retire.pending_global_retirement.is_some());
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        case.engine.coverage_retire_windows().is_empty(),
        "the pending zero-mapper retire opens no window: {:?}",
        case.engine.coverage_retire_windows()
    );
    assert_eq!(case.engine.coverage_retired_slots(), 0);
    assert!(!retire_skip_filed(&case.engine));
    assert_eq!(case.engine.coverage_retire_parked(), retired);
    case.release();
    let Case {
        ref mut engine,
        ref mut session,
        ..
    } = case;
    wait_for(|| {
        engine.service_backlog_quantum(session).unwrap();
        engine.retire.pending_global_retirement.is_none()
    });
    assert!(engine.coverage_retire_windows().is_empty());
    assert!(!retire_skip_filed(engine));
}

/// Killing twin for the unproven-mapper subtraction: two processes map
/// the provider; one exits with a pin-proven exit, the other retires
/// without one (still live). The object keeps an unproven mapper, so the
/// retire stays lossy.
#[test]
fn shared_object_with_an_unproven_retiring_mapper_keeps_the_lossy_window() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let second = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let view = ProcessView::open(ProcessViewId::for_test(5), second.pid()).unwrap();
    let modules2 = child_provider_modules(&view);
    engine.view_table.ids.set_next(engine.view_table.ids.next().max(6));
    engine.view_table.views.push(view);
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[1], &modules2[..1]));
    let both = engine
        .live_candidate(pins, vec![modules[0].clone(), modules2[0].clone()], skipped)
        .unwrap();
    let mut session = ScriptedSession::default();
    engine
        .apply_candidate(&mut session, both, &mut true, false, &[])
        .unwrap();
    let live: Vec<_> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| engine.publish.plan.is_active(slot.index))
        .map(|slot| slot.index)
        .collect();
    assert!(!live.is_empty(), "premise: the shared provider is attached");
    for index in &live {
        session.scripted_stamps.insert(*index, 1);
    }
    child.close();
    let first = engine.view_table.views.remove(0).id();
    let other = engine.view_table.views[0].id();
    engine.retire.exit_proven_views.insert(first);
    engine.retire.pending_retirements.insert(first);
    engine.retire.pending_retirements.insert(other);
    engine.replay_pending_conservative(&mut session, &mut true, &mut PendingViewRetirements::new());
    assert!(
        live.iter().all(|index| !engine.publish.plan.is_active(*index)),
        "premise: both retirements retire the shared cover"
    );
    assert!(
        !engine.coverage_retire_windows().is_empty(),
        "an unproven mapper keeps the retire lossy"
    );
    assert!(engine.coverage_retire_parked().is_empty());
    assert!(retire_skip_filed(&engine));
    second.close();
}

/// A reallocated view id names a new generation: an earlier exit proof
/// recorded under that id must not vouch for it.
#[test]
fn reallocated_view_id_drops_its_exit_proof() {
    let mut engine = Engine::empty();
    engine.view_table.ids.set_next(8);
    engine.view_table.ids.retire_rowless(ProcessViewId::for_test(3));
    engine.retire.exit_proven_views.insert(ProcessViewId::for_test(3));
    engine.retire.exit_proven_views.insert(ProcessViewId::for_test(4));
    let id = engine.allocate_view_id().unwrap();
    assert_eq!(id, ProcessViewId::for_test(3), "premise: the free id is reused");
    assert!(!engine.retire.exit_proven_views.contains(&id));
    assert!(
        engine.retire.exit_proven_views.contains(&ProcessViewId::for_test(4)),
        "other proofs stay"
    );
}

/// The `observed-profile/v3-metrics` evidence an engine state projects:
/// the engine's retired-slot count and its skip rows, through the public
/// skip projection and the shared verdict, into the metrics document.
fn metrics_evidence(engine: &Engine) -> serde_json::Value {
    let mut ev = crate::render::tests::evidence();
    ev.coverage_retired_slots = engine.coverage_retired_slots();
    ev.skipped = engine
        .publish.counters
        .object_skips
        .iter()
        .map(crate::render::capture_skipped_out)
        .collect();
    ev.verdict();
    let capture = crate::render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: crate::attach::CapturePolicy::Allowlisted,
        scope: "system",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let document = crate::render::json(&[], &ev, &capture, false);
    assert_eq!(
        document["schema"], "p11scope/observed-profile/v3-metrics",
        "premise: the metrics schema"
    );
    document["evidence"].clone()
}

/// F1 twin (a) in metrics mode (addendum G1): the state a proof-backed
/// zero-mapper exit leaves projects a v3-metrics `evidence.completeness`
/// of COMPLETE with zero retired slots; the unproven twin (the same
/// removal without the exit proof) projects PARTIAL with the counted
/// cause, so the typed field decides, not log text.
#[test]
fn system_zero_mapper_exit_keeps_metrics_completeness_complete() {
    let (engine, _session, _modules, _retired) = system_zero_mapper_exit();
    let evidence = metrics_evidence(&engine);
    assert_eq!(evidence["completeness"], "COMPLETE", "{evidence}");
    assert_eq!(evidence["coverage_retired_slots"], 0);
    assert!(
        !evidence["gap_classes"]["observation"]["causes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cause| cause == "coverage_retired_slots"),
        "{evidence}"
    );

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let slot = engine.publish.plan.slots[0].index;
    let mut session = ScriptedSession::default();
    session.scripted_stamps.insert(slot, 1);
    child.close();
    let view = engine.view_table.views.remove(0).id();
    engine.retire.pending_retirements.insert(view);
    engine.replay_pending_conservative(&mut session, &mut true, &mut PendingViewRetirements::new());
    assert!(!engine.publish.plan.is_active(slot), "premise: the slot retired");
    let evidence = metrics_evidence(&engine);
    assert_eq!(evidence["completeness"], "PARTIAL", "{evidence}");
    assert_eq!(evidence["coverage_retired_slots"], 1);
    assert!(
        evidence["gap_classes"]["observation"]["causes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cause| cause == "coverage_retired_slots"),
        "{evidence}"
    );
}

/// The inventory-refresh route (live `--cgroup`/`--system` path, audit
/// H1b): the provider's only mapper leaves an authoritative membership
/// walk; the refresh queues it as a ready expected removal, whose
/// pin-proven exit the conservative replay retires with zero mappers.
/// `listed` keeps the reaped pid in `cgroup.procs`: a listed pid with no
/// live process is not a member either (the walk keeps live user
/// processes only), so it departs the same way.
fn cgroup_refresh_retire(
    listed: bool,
) -> (Engine, std::collections::BTreeSet<crate::plan::ModuleId>) {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let pid = child.pid();
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), format!("{pid}\n")).expect("a cgroup.procs");
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    engine.turnover.max_scan_pids = 1024;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let slot = engine.publish.plan.slots[0].index;
    let retired: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    assert!(!retired.is_empty(), "premise: the slot names its module");
    child.close();
    let listing = if listed {
        format!("{pid}\n")
    } else {
        String::new()
    };
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let mut session = ScriptedSession::with_records([], 0);
    session.scripted_stamps.insert(slot, 1);
    refresh_inventory_with(&mut engine, &mut session);
    assert!(
        engine.view_table.views.is_empty(),
        "premise: the refresh retired the only view: {:?}",
        engine
            .view_table.views
            .iter()
            .map(ProcessView::pid)
            .collect::<Vec<_>>()
    );
    assert!(
        !engine.publish.plan.is_active(slot),
        "premise: the refresh retired the provider's live slot"
    );
    drop(dir);
    (engine, retired)
}

#[test]
fn cgroup_refresh_departure_with_zero_mappers_opens_no_coverage_window() {
    let (engine, retired) = cgroup_refresh_retire(false);
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "no window: {:?}",
        engine.coverage_retire_windows()
    );
    assert_eq!(engine.coverage_retired_slots(), 0);
    assert!(
        !retire_skip_filed(&engine),
        "no coverage-retired row: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(engine.coverage_retire_parked(), retired);
    let evidence = metrics_evidence(&engine);
    assert_eq!(evidence["coverage_retired_slots"], 0, "{evidence}");
}
