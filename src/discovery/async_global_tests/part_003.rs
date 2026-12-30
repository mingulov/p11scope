
/// Retiring plan-active cover the session never attached opens no
/// coverage window: probes that never installed observed no calls,
/// so the detach loses nothing (a rejected key's slots, a
/// conservative replay of an unattached plan). Only session-proven
/// attach-complete stamps count.
#[test]
fn async_global_unattached_retire_opens_no_coverage_window() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut candidate = peer_candidate(&mut engine, &modules);
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    assert!(
        engine.publish.plan.is_active(engine.publish.plan.slots[0].index),
        "premise: the retired slot is plan-active"
    );
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "a never-attached retire files no window"
    );
    assert_eq!(engine.coverage_retired_slots(), 0);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT }),
        "a never-attached retire files no gap row: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Retiring only a later committed slot snapshots that slot's committed
/// endpoint by index: the window attributes to the retired slot's
/// modules with a one-slot count, never to the surviving prefix.
/// (Guards the dense index-position lookup in the retire snapshot.)
#[test]
fn async_global_retire_of_later_slot_snapshots_that_slot_by_index() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let peer = peer_candidate(&mut engine, &modules);
    let mut additions = true;
    engine
        .apply_candidate(
            &mut ScriptedSession::default(),
            peer,
            &mut additions,
            false,
            &[],
        )
        .unwrap();
    assert_eq!(
        engine.publish.plan.slots.len(),
        2,
        "premise: both providers hold a slot"
    );
    let first = engine.publish.plan.slots[0].index;
    let second = engine.publish.plan.slots[1].index;
    assert_ne!(first, second, "premise: distinct slot indices");
    let kept_modules: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[1].module_ids.iter().copied().collect();
    assert_ne!(
        kept_modules, retired_modules,
        "premise: the retired slot's owner differs from the survivor's"
    );
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules));
    let mut retire = engine
        .live_candidate(pins, modules.to_vec(), skipped)
        .expect("the intact pins offer a candidate");
    assert!(
        retire.delta.new.is_empty() && retire.delta.replace.is_empty(),
        "premise: the retire is pure (no same-apply reattach)"
    );
    retire.delta.retire.push(engine.publish.plan.slots[1].clone());
    retire.plan.deactivate(second);
    let mut session = ScriptedSession::default();
    session.scripted_stamps.insert(second, 1);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, retire, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert!(
        session
            .detached_slot_indices
            .iter()
            .any(|slots| slots == &vec![second]),
        "premise: only the later slot detached: {:?}",
        session.detached_slot_indices
    );
    assert_eq!(
        engine.coverage_retire_windows().len(),
        1,
        "the retired later slot files its window"
    );
    let windows_view = engine.coverage_retire_windows();
    let window = &windows_view[0];
    assert_eq!(window.modules, retired_modules);
    assert_eq!(window.slots, 1);
    assert_eq!(window.end_ns, None, "nothing revived it yet");
    assert_eq!(engine.coverage_retired_slots(), 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT
                && skip.reason == crate::report_reasons::COVERAGE_RETIRED_REASON
        }),
        "the paired finite gap row files: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Retiring a dead owner's slots (ended-PID path) opens no coverage
/// window: the dead process can run no calls, so there is no gap.
#[test]
fn async_global_ended_pid_retire_opens_no_coverage_window() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .group_all();
    let slots = engine.publish.plan.slots.clone();
    assert!(
        slots.len() >= 2,
        "the route needs a kept and a retired slot"
    );
    let retired = slots[1..].to_vec();
    for slot in &retired {
        session.scripted_stamps.insert(slot.index, 1);
    }
    assert!(
        retired
            .iter()
            .all(|slot| session.slot_attached_at(slot.index).is_some()),
        "premise: every retired slot is session-proven attached, so only the ended exclusion can silence the window"
    );
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let owner = engine.view_table.views.remove(0);
    let proof = session
        .prepare_ended_pid_retirement(&owner, &slots)
        .unwrap();
    let ended = PendingEndedPidRetirement { owner, proof };
    let mut plan = engine.publish.plan.clone();
    for slot in &retired {
        plan.deactivate(slot.index);
    }
    let candidate = LiveCandidate {
        pinned: engine.publish.pinned.clone(),
        modules: Vec::new(),
        plan,
        delta: crate::plan::AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: retired,
        },
        views: std::collections::BTreeSet::new(),
        corroboration: Vec::new(),
        manifest_fallbacks: Vec::new(),
        selection_claims: std::collections::BTreeMap::new(),
        selection_tables: engine.selection.selection_tables.clone(),
        selection_admission: None,
        manifest_selection_admissions: Vec::new(),
        manifest_inventory_slots: std::collections::BTreeMap::new(),
        loader_plan_proof: None,
        exec_preservations: Vec::new(),
        exec_completions: Vec::new(),
        asked_getters: BTreeSet::new(),
        built_by_full_rebuild: false,
        left_out: false,
        modules_unchanged: false,
    };
    let outcome = engine
        .apply_candidate_with_ended(
            &mut session,
            candidate,
            &mut true,
            true,
            &[],
            Some(&ended),
            None,
        )
        .unwrap();
    assert!(!outcome.detach_failed, "premise: the ended detach commits");
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "a dead owner's retire files no window"
    );
    assert_eq!(engine.coverage_retired_slots(), 0);
}

/// A running owned child that maps the provider itself loses live calls
/// when its cover retires with no same-apply reattach, exactly like an
/// unowned retire: the pure owned retire files the counted window, not
/// silence. (In `run -- app` where app maps the provider, every slot is
/// owned; a blanket ownership cut-out would hide the whole loss.)
#[test]
fn async_global_running_owned_pure_retire_opens_a_counted_coverage_window() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    engine.owned_run.owned_run_pid = Some(child.pid());
    assert!(
        !engine.owned_run.pause_owned_batch,
        "premise: the owned child runs (no pause held)"
    );
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules[..1]));
    let mut candidate = engine
        .live_candidate(pins, vec![modules[0].clone()], skipped)
        .expect("the intact pins offer a candidate");
    assert!(
        candidate.delta.new.is_empty() && candidate.delta.replace.is_empty(),
        "premise: the retire is pure (no same-apply reattach)"
    );
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert!(
        engine.retire.pending_global_retirement.is_none(),
        "premise: the owned retire detaches synchronously"
    );
    assert_eq!(
        engine.coverage_retire_windows().len(),
        1,
        "a running-owned pure retire files its window"
    );
    let windows_view = engine.coverage_retire_windows();
    let window = &windows_view[0];
    assert_eq!(window.modules, retired_modules);
    assert_eq!(window.slots, 1);
    assert_eq!(engine.coverage_retired_slots(), 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT
                && skip.reason == crate::report_reasons::COVERAGE_RETIRED_REASON
        }),
        "the paired finite gap row files: {:?}",
        engine.publish.counters.object_skips
    );
}

/// An owned retire composed with same-apply reattach stays silent: the
/// paused ExecRefresh/static-to-exact generation turnover retires the old
/// generation's slots while the reattach carries the new one, so no
/// window is owed.
#[test]
fn async_global_owned_retire_with_reattach_stays_silent() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    engine.owned_run.owned_run_pid = Some(child.pid());
    let mut candidate = peer_candidate(&mut engine, &modules);
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    assert!(
        !candidate.delta.new.is_empty() || !candidate.delta.replace.is_empty(),
        "premise: the turnover carries same-apply reattach"
    );
    engine.set_pause_owned_batch(true);
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "an owned turnover retire files no window"
    );
    assert_eq!(engine.coverage_retired_slots(), 0);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT }),
        "an owned turnover retire files no gap row: {:?}",
        engine.publish.counters.object_skips
    );
}

/// A paused owned-generation turnover stays silent: the old generation's
/// endpoint retires while the renewed cover for the same provider (same
/// module, a distinct endpoint) attaches in the same apply and the
/// reattach actually runs. Silence is justified by the pause — the owned
/// child is stopped, so no calls are lost in the gap — not by endpoint
/// cover: the same shape unowned files (the mixed-retire twin), which is
/// what proves the owned exclusion. The implemented exclusion is
/// apply-wide (any same-apply reattach silences, even unrelated);
/// narrowing to the turnover awaits an owner ruling.
#[test]
fn async_global_paused_owned_generation_turnover_with_running_reattach_stays_silent() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    engine.owned_run.owned_run_pid = Some(child.pid());
    engine.set_pause_owned_batch(true);
    assert!(
        engine.owned_run.pause_owned_batch,
        "premise: the turnover runs under pause"
    );
    assert_eq!(
        engine.view_table.views[0].pid(),
        child.pid(),
        "premise: the provider cover maps the owned child"
    );
    let mut second = modules[0].clone();
    second.tables[0].entries.push(ScannedEntry {
        name: "C_GetSlotList",
        object: second.key,
        object_path: second.path.clone(),
        file_offset: 0x2000,
    });
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(
        &engine.view_table.views[0],
        std::slice::from_ref(&second),
    ));
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&second));
    let mut candidate = engine
        .live_candidate(pins, vec![second], skipped)
        .expect("the renewed endpoint offers a candidate");
    assert_eq!(
        candidate.delta.new.len(),
        1,
        "premise: the renewed cover allocates exactly one slot"
    );
    assert!(
        candidate.delta.replace.is_empty(),
        "premise: nothing replaces"
    );
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    let retired_key = crate::plan::AttachKey::of(&engine.publish.plan.slots[0]);
    let fresh_key = crate::plan::AttachKey::of(&candidate.delta.new[0]);
    assert_ne!(retired_key, fresh_key, "premise: distinct endpoints");
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    assert_eq!(
        candidate.delta.new[0]
            .module_ids
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        retired_modules,
        "premise: the renewed cover shares the retired slot's module"
    );
    let fresh_index = candidate.delta.new[0].index;
    let retired_index = engine.publish.plan.slots[0].index;
    let fresh_slot = candidate.delta.new[0].clone();
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    // Fresh attaches stamp + link like the real session's per-slot
    // completion (2 keeps the fresh stamp distinct from the old one).
    session.stamp_attached_slots = Some(2);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert!(
        engine.publish.plan.is_active(fresh_index),
        "premise: the renewed endpoint re-attached"
    );
    assert!(
        session
            .detached_slot_indices
            .iter()
            .any(|slots| slots == &vec![retired_index]),
        "premise: the old slot detached exactly: {:?}",
        session.detached_slot_indices
    );
    assert_eq!(
        session.attached_requests,
        vec![vec![(
            fresh_slot.index,
            fresh_slot.object,
            fresh_slot.file_offset
        )]],
        "premise: the fresh attachment was submitted exactly once"
    );
    assert!(
        session.slot_attached_at(fresh_index).is_some(),
        "premise: the fresh attach completed with a Session stamp"
    );
    assert!(
        session.has_slot_link(fresh_index),
        "premise: the fresh attach installed a Session link"
    );
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "a paused owned turnover files no window"
    );
    assert_eq!(engine.coverage_retired_slots(), 0);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT }),
        "a paused owned turnover files no gap row: {:?}",
        engine.publish.counters.object_skips
    );
}

/// The owned-leader-maps-provider capture with a descendant view present:
/// every slot is owned, so a mid-capture pure retire of attached cover
/// still files its counted window. (At the witness seam the trigger — a
/// descendant worker's pin refusal nuking the shared key — is visible
/// only as the resulting pure owned retire; the nuke mechanics are
/// trigger scope.)
#[test]
fn async_global_owned_leader_with_descendant_pure_retire_opens_a_counted_coverage_window() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    engine.owned_run.owned_run_pid = Some(child.pid());
    let peers = e06_spawn_sleeps(1);
    let descendant_view = ProcessView::open(ProcessViewId::for_test(4), peers[0].pid()).unwrap();
    engine.view_table.views.push(descendant_view);
    engine.view_table.ids.set_next(5);
    let peer = peer_candidate(&mut engine, &modules);
    let mut additions = true;
    engine
        .apply_candidate(
            &mut ScriptedSession::default(),
            peer,
            &mut additions,
            false,
            &[],
        )
        .unwrap();
    assert_eq!(
        engine.publish.plan.slots.len(),
        2,
        "premise: both providers hold a slot"
    );
    let first = engine.publish.plan.slots[0].index;
    let second = engine.publish.plan.slots[1].index;
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules));
    let mut retire = engine
        .live_candidate(pins, modules.to_vec(), skipped)
        .expect("the intact pins offer a candidate");
    assert!(
        retire.delta.new.is_empty() && retire.delta.replace.is_empty(),
        "premise: the retire is pure (no same-apply reattach)"
    );
    retire.delta.retire.push(engine.publish.plan.slots[0].clone());
    retire.delta.retire.push(engine.publish.plan.slots[1].clone());
    retire.plan.deactivate(first);
    retire.plan.deactivate(second);
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> = engine
        .publish.plan
        .slots
        .iter()
        .flat_map(|slot| slot.module_ids.iter().copied())
        .collect();
    let mut session = ScriptedSession::default();
    session.scripted_stamps.insert(first, 1);
    session.scripted_stamps.insert(second, 1);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, retire, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    // Per-module windows (retire-window lane, F2): one open window per
    // retired module, together covering exactly the retired set, and the
    // slot count names the two distinct retired endpoints.
    let windows_view = engine.coverage_retire_windows();
    assert_eq!(
        windows_view.len(),
        retired_modules.len(),
        "an all-owned pure retire files one window per retired module"
    );
    let covered: std::collections::BTreeSet<_> = windows_view
        .iter()
        .flat_map(|window| window.modules.iter().copied())
        .collect();
    assert_eq!(covered, retired_modules);
    assert!(
        windows_view
            .iter()
            .all(|window| window.modules.len() == 1 && window.end_ns.is_none())
    );
    assert_eq!(engine.coverage_retired_slots(), 2);
}

/// An owned capture with a true descendant view present still files its
/// pure retire: the descendant (a live child of the owned leader, with
/// parentage pinned via `/proc/<pid>/status`) does not silence the
/// window. The refused-source-to-pure-retire handoff — the descendant
/// worker's pin refusal nuking the shared key, then retiring pure — is
/// not driven here (the refusal mechanics are trigger scope); this twin
/// pins the narrower witness seam (a manually assembled pure owned retire
/// with a true descendant present) pending an owner ruling on whether a
/// handoff-driving fixture is required.
#[test]
fn async_global_owned_with_true_descendant_pure_retire_opens_a_counted_coverage_window() {
    let owned = std::process::id();
    let owned_view = ProcessView::open(ProcessViewId::for_test(3), owned).unwrap();
    let modules = snapshot_two_provider_modules(&owned_view);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(owned);
    engine.view_table.ids.set_next(4);
    engine.view_table.views.push(owned_view);
    engine.owned_run.owned_run_pid = Some(owned);
    let pins = pin_test_modules(&engine.view_table.views[0], &modules[..1]);
    let candidate = engine
        .live_candidate(pins, vec![modules[0].clone()], Vec::new())
        .unwrap();
    assert_eq!(
        candidate.delta.new.len(),
        1,
        "premise: the owned cover allocates exactly one slot"
    );
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(
        outcome.accepted(),
        "premise: the first candidate is accepted whole"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        1,
        "premise: the owned cover holds one slot"
    );
    let guards = e06_spawn_sleeps(1);
    let descendant_pid = guards[0].pid();
    let status = std::fs::read_to_string(format!("/proc/{descendant_pid}/status")).unwrap();
    let ppid = status
        .lines()
        .find_map(|line| {
            line.strip_prefix("PPid:")
                .and_then(|ppid| ppid.trim().parse::<u32>().ok())
        })
        .unwrap();
    assert_eq!(
        ppid, owned,
        "premise: the added view is a true descendant of the owned leader"
    );
    let descendant_view = ProcessView::open(ProcessViewId::for_test(4), descendant_pid).unwrap();
    engine.view_table.views.push(descendant_view);
    engine.view_table.ids.set_next(5);
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules[..1]));
    let mut retire = engine
        .live_candidate(pins, vec![modules[0].clone()], skipped)
        .expect("the intact pins offer a candidate");
    assert!(
        retire.delta.new.is_empty() && retire.delta.replace.is_empty(),
        "premise: the retire is pure (no same-apply reattach)"
    );
    retire.delta.retire.push(engine.publish.plan.slots[0].clone());
    retire.plan.deactivate(0);
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, retire, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert_eq!(
        engine.coverage_retire_windows().len(),
        1,
        "a pure owned retire with a descendant present files its window"
    );
    let windows_view = engine.coverage_retire_windows();
    let window = &windows_view[0];
    assert_eq!(window.modules, retired_modules);
    assert_eq!(window.slots, 1);
    assert_eq!(engine.coverage_retired_slots(), 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT
                && skip.reason == crate::report_reasons::COVERAGE_RETIRED_REASON
        }),
        "the paired finite gap row files: {:?}",
        engine.publish.counters.object_skips
    );
    let facts = engine.capture_facts();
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
        "the retired owner's record carries the window: {record:?}"
    );
}

/// A same-module mixed retire discloses the darkened endpoint: S1 of M
/// retires with no cover while S2 of the same M re-attaches in the same
/// apply. Exclusion is per endpoint ({object, offset}), not per module,
/// so S1's key files its window + count + row. (The module-granular
/// close still ends the window in the same apply — S2 keeps M
/// plan-active — so the tail rides the count and the row, not the
/// interval.)
#[test]
fn async_global_same_module_mixed_retire_discloses_the_dark_endpoint() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut second = modules[0].clone();
    second.tables[0].entries.push(ScannedEntry {
        name: "C_GetSlotList",
        object: second.key,
        object_path: second.path.clone(),
        file_offset: 0x2000,
    });
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(
        &engine.view_table.views[0],
        std::slice::from_ref(&second),
    ));
    // Absorb drops incoming entry proofs (fail-closed): re-prove the grown
    // module's entries on the merged set so the strict bind keeps the new
    // endpoint.
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&second));
    let mut candidate = engine
        .live_candidate(pins, vec![second], skipped)
        .expect("the new endpoint offers a candidate");
    assert_eq!(
        candidate.delta.new.len(),
        1,
        "premise: the second endpoint allocates exactly one slot"
    );
    assert!(
        candidate.delta.replace.is_empty(),
        "premise: nothing replaces"
    );
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    let retired_key = crate::plan::AttachKey::of(&engine.publish.plan.slots[0]);
    let fresh_key = crate::plan::AttachKey::of(&candidate.delta.new[0]);
    assert_ne!(retired_key, fresh_key, "premise: distinct endpoints");
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    assert_eq!(
        candidate.delta.new[0]
            .module_ids
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        retired_modules,
        "premise: the reattach shares the retired slot's module"
    );
    let fresh_index = candidate.delta.new[0].index;
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert!(
        engine.publish.plan.is_active(fresh_index),
        "premise: the sibling endpoint re-attached"
    );
    assert_eq!(
        engine.coverage_retire_windows().len(),
        1,
        "the dark endpoint files its window"
    );
    let windows_view = engine.coverage_retire_windows();
    let window = &windows_view[0];
    assert_eq!(window.modules, retired_modules);
    assert_eq!(window.slots, 1);
    assert_eq!(engine.coverage_retired_slots(), 1);
    let end = window
        .end_ns
        .expect("the module-active sibling closes it in the same apply");
    assert!(
        end >= window.start_ns,
        "the closed window keeps sane bounds"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT
                && skip.reason == crate::report_reasons::COVERAGE_RETIRED_REASON
        }),
        "the paired finite gap row files: {:?}",
        engine.publish.counters.object_skips
    );
}

/// A replacement the precheck skips leaves its endpoint stranded: the old
/// links detached with `selected`, nothing replaced them, and the slot
/// deactivates. Intent (the planned reattach) excluded the early window,
/// so the outcome — a deactivated replace slot with no cover — files the
/// follow-up window + count + row for the stranded key. The replacement
/// is a rival owner (same index and endpoint, a different stable module
/// id, as `extend_exact_replaces_a_getter_claimed_by_a_rival_manifest_owner`
/// produces): the window must attribute to the committed owner, not the
/// proposal.
#[test]
fn async_global_precheck_failed_replacement_discloses_the_stranded_endpoint() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules[..1]));
    let mut candidate = engine
        .live_candidate(pins, vec![modules[0].clone()], skipped)
        .expect("the intact pins offer a candidate");
    assert!(
        candidate.delta.new.is_empty() && candidate.delta.replace.is_empty(),
        "premise: nothing is left to attach"
    );
    let mut replacement = engine.publish.plan.slots[0].clone();
    replacement.module_ids = vec![crate::plan::ModuleId(1)];
    assert_ne!(
        replacement.module_ids, engine.publish.plan.slots[0].module_ids,
        "premise: the proposal names a rival owner for the same endpoint"
    );
    assert_eq!(
        crate::plan::AttachKey::of(&replacement),
        crate::plan::AttachKey::of(&engine.publish.plan.slots[0]),
        "premise: the rival reuses the same endpoint and index"
    );
    candidate.delta.replace.push(replacement);
    let retired_index = engine.publish.plan.slots[0].index;
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    let mut session = ScriptedSession::default();
    session.scripted_stamps.insert(retired_index, 1);
    // The child exits inside the apply's second detach — after the
    // new-target attach, before the replacement precheck — so the
    // precheck finds its generation gone and skips the replacement.
    session.lose_generations_at_detach([None, Some(child.pid())]);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert!(
        session
            .detached_slot_indices
            .iter()
            .any(|slots| slots.contains(&retired_index)),
        "premise: the old links detached with selected"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery replacement"
                && skip.reason
                    == "a process generation changed before downgraded exact targets were replaced; they were deactivated"
        }),
        "premise: the precheck skipped the replacement: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine.publish.plan.is_active(retired_index),
        "premise: the stranded slot deactivates"
    );
    assert_eq!(
        engine.coverage_retire_windows().len(),
        1,
        "the stranded endpoint files its window"
    );
    let windows_view = engine.coverage_retire_windows();
    let window = &windows_view[0];
    assert_eq!(window.modules, retired_modules);
    assert_eq!(window.slots, 1);
    assert_eq!(window.end_ns, None, "nothing revived it yet");
    assert_eq!(engine.coverage_retired_slots(), 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT
                && skip.reason == crate::report_reasons::COVERAGE_RETIRED_REASON
        }),
        "the paired finite gap row files: {:?}",
        engine.publish.counters.object_skips
    );
    let facts = engine.capture_facts();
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
