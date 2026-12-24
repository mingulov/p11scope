
/// Twin 11 (projection rejoin): same, with the rejoin observed by a
/// projection merge instead of a live candidate.
#[test]
fn pin_omission_projection_rejoin_survives_later_pin_drop() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish_current_capture_facts().unwrap();
    let restored = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.id == victim.id)
        .expect("restored row")
        .object;
    engine.publish.pinned.remove_pin_for_test(restored);
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &victim.path).is_empty(),
        "gap withdrawn"
    );
    assert_eq!(
        engine.settled_pin_omission_notes().len(),
        1,
        "one proof note"
    );
}

/// Twin U1 (Devin F1 probe): a healing pin that exists only in an
/// uncommitted candidate's store is recorded by no sweep; the candidate
/// refused at preflight leaves canonical pins/plan/links unchanged, so
/// the gap stands and no note publishes.
#[test]
fn pin_omission_uncommitted_rejoin_candidate_does_not_settle() {
    let (mut engine, victim) = omitted_victim_engine();
    // The healing pin lands only in the candidate store: committed
    // stays pinless for the victim key.
    let mut candidate_pins = engine.publish.pinned.clone();
    let fresh = overlay_pins(&[(victim.key, OVERLAY_SHA, 1)]);
    assert!(candidate_pins.absorb(fresh).is_empty());
    assert!(
        engine
            .publish.pinned
            .pinned()
            .all(|summary| summary.key != victim.key),
        "victim still pinless in canonical pins"
    );
    let raw_b = overlay_module(overlay_key(87));
    let candidate = engine
        .live_candidate(candidate_pins, vec![raw_b], Vec::new())
        .expect("construction admits the healing candidate");
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_none(),
        "construction records no rejoin"
    );
    let mut session = ScriptedSession::refusing_preflight();
    let mut additions = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .expect("apply returns normally on refusal");
    // Canonical-state assertions: the victim is still pinless and its
    // row is still omitted — the candidate never committed.
    assert!(
        engine
            .publish.pinned
            .pinned()
            .all(|summary| summary.key != victim.key),
        "victim still pinless after refusal"
    );
    assert!(
        !engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.id == victim.id),
        "victim row still omitted after refusal"
    );
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "an uncommitted candidate rejoin never settles the gap"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin U2 (stop/defer gate): the same uncommitted shape refused at the
/// stop gate instead of preflight. The provider is already known (no
/// newcomer views), so the refusal files no newcomer-loss mark — the
/// pin gap stands on its own with no note.
#[test]
fn pin_omission_uncommitted_rejoin_stop_gate_does_not_settle() {
    let (mut engine, victim) = omitted_victim_engine();
    let mut candidate_pins = engine.publish.pinned.clone();
    let fresh = overlay_pins(&[(victim.key, OVERLAY_SHA, 1)]);
    assert!(candidate_pins.absorb(fresh).is_empty());
    let raw_b = overlay_module(overlay_key(87));
    let candidate = engine
        .live_candidate(candidate_pins, vec![raw_b], Vec::new())
        .expect("construction admits the healing candidate");
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_none(),
        "construction records no rejoin"
    );
    // The stop/defer gate: same gate condition and refusal body as a
    // stopped session (`continuity_deferred` disjunct), with no
    // newcomer views to mark.
    engine.intake.continuity_deferred = true;
    let mut session = ScriptedSession::default();
    let mut additions = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .expect("apply returns normally on refusal");
    assert!(
        engine
            .publish.pinned
            .pinned()
            .all(|summary| summary.key != victim.key),
        "victim still pinless after refusal"
    );
    assert!(
        !engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.reason.contains("after the capture began stopping")),
        "no newcomer-loss mark for an already-known provider"
    );
    // The refusal already happened; settle judges normally.
    engine.intake.continuity_deferred = false;
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "a stop-gate-dropped rejoin never settles the gap"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin 4f (identity unproven): the healed pin carries no content hash,
/// so it binds to stat only, never to bytes.
#[test]
fn pin_omission_with_unhashed_pin_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    restore_victim_row(&mut engine, &victim);
    let unhashed = overlay_pins(&[(victim.key, "", 1)]);
    assert!(engine.publish.pinned.absorb(unhashed).is_empty());
    let rebound = engine
        .publish.pinned
        .pinned()
        .find(|summary| summary.key == victim.key)
        .map(|summary| summary.id)
        .expect("the unhashed pin resolves");
    engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .object = rebound;
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin 4g (same key, different hash): the file is rewritten in place
/// while unpinned (same device/inode, different bytes), so the re-pin
/// never equals the baseline and the skip stands. Kills key-only
/// settlement.
#[test]
fn pin_omission_with_same_key_different_hash_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    restore_victim_row(&mut engine, &victim);
    let changed = overlay_pins(&[(victim.key, "changed1", 1)]);
    assert!(engine.publish.pinned.absorb(changed).is_empty());
    let rebound = engine
        .publish.pinned
        .pinned()
        .find(|summary| summary.key == victim.key)
        .map(|summary| summary.id)
        .expect("the changed pin resolves");
    engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .object = rebound;
    engine.settle_terminal_drain();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_none(),
        "no rejoin on a different identity"
    );
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin 4h (rejoin then diverge): the pin heals identically (rejoin
/// recorded), then the file's bytes change under the same key before
/// settle: the recorded rejoin is stale, the divergence latch fires,
/// and the skip stands.
#[test]
fn pin_omission_rejoin_then_diverge_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish_current_capture_facts().unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_some(),
        "the identical heal records a rejoin"
    );
    // Same device/inode, different bytes after the rejoin.
    let healed_object = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .object;
    engine.publish.pinned.remove_pin_for_test(healed_object);
    let changed = overlay_pins(&[(victim.key, "changed1", 1)]);
    assert!(engine.publish.pinned.absorb(changed).is_empty());
    engine.settle_terminal_drain();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0].identity_diverged,
        "the sweep latches the divergence"
    );
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin 4j (proof distrusts the sweep): a recorded rejoin naming a
/// different file than the baseline keeps the skip at proof time, even
/// though the sweep only records matches. White-box (re-stamps the
/// recorded rejoin with a real foreign timing): kills guard-removal in
/// the proof.
#[test]
fn pin_omission_mismatched_rejoin_record_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish_current_capture_facts().unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_some(),
        "the identical heal records a rejoin"
    );
    // Re-stamp the recorded rejoin with the healthy file's timing: a
    // real opened identity, but not the baseline file's (different key,
    // so no divergence latch fires either).
    let healthy_timing = engine
        .publish.pinned
        .pinned()
        .find_map(|summary| {
            (summary.key != victim.key).then(|| {
                engine
                    .publish.pinned
                    .owned_timing_key(summary.id)
                    .expect("healthy pin timed")
            })
        })
        .expect("healthy pin present");
    engine.publish.capture_facts.pin_omission_windows[0]
        .rejoined
        .as_mut()
        .expect("rejoin recorded")
        .timing = healthy_timing;
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin 4i (touch): the file is touched (same bytes, new ctime) while
/// unpinned, so the re-pin is not the identical opened file and the
/// skip stands, consistent with the provider-changed latch.
#[test]
fn pin_omission_with_touched_file_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    restore_victim_row(&mut engine, &victim);
    let touched = overlay_pins(&[(victim.key, OVERLAY_SHA, 2)]);
    assert!(engine.publish.pinned.absorb(touched).is_empty());
    let rebound = engine
        .publish.pinned
        .pinned()
        .find(|summary| summary.key == victim.key)
        .map(|summary| summary.id)
        .expect("the touched pin resolves");
    engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .object = rebound;
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Mechanism twin for the startup admission race (directly injected
/// unarmed newcomer, no arm phase ran): its initial export attach
/// retries instead of filing a stale no-context gap, and the queued
/// refresh re-drives it on the first live tick.
#[test]
fn initial_exports_for_newcomer_admitted_during_arming_retries_without_a_stale_gap() {
    let (parent, mut engine, _modules) = engine_with_one_accepted_provider();
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let child_view = ProcessViewId::for_test(4);
    engine.view_table.ids.set_next(5);
    engine
        .view_table.views
        .push(ProcessView::open(child_view, child.pid()).unwrap());
    let mut child_module = engine.publish.modules[0].clone();
    child_module.scanned.view = child_view;
    child_module.scanned.exports = vec!["C_GetFunctionList".into()];
    engine.publish.modules.push(child_module);
    // The accepted view carries no exports (a getter-only subject): its
    // attach early-returns, so the stamp owes it neither mark nor refresh.
    for module in engine
        .publish.modules
        .iter_mut()
        .filter(|module| module.scanned.view != child_view)
    {
        module.scanned.exports.clear();
    }
    assert!(engine.loader_registry.ids_for_view(child_view).is_empty());
    let mut session = ScriptedSession::default();
    let mut pending_views = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    engine.attach_initial_exports(&mut session, &mut true, &mut pending_views, &mut closure);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "no stale export gap for the unarmed newcomer: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .refresh_queue
            .get(&child.pid())
            .is_some_and(|request| request.deferred_rearm == Some(child_view)),
        "the skipped startup arm owes its typed mark"
    );
    assert!(
        engine.refresh_queue.get(&parent.pid()).is_none(),
        "an export-less view queues no refresh: {:?}",
        engine.refresh_queue.get(&parent.pid())
    );
    parent.close();
    child.close();
}

/// Fail-closed twin under closed additions: two attached contexts are
/// ambiguous even when the tick skipped its arms — the count wins, the
/// gap still files. Closed additions alone never retries; only the
/// typed mark on an empty registry does.
#[test]
fn export_attach_with_two_attached_contexts_under_closed_additions_still_files_the_gap() {
    use scopekit_elf::SymbolFact;

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    for hook in [0x2100u64, 0x2200u64] {
        let spec = LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: Some(MapEntry {
                start: 0x4000,
                end: 0x5000,
                file_offset: 0x2000,
                permissions: *b"r-xp",
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: 7,
                raw_path: Some(b"/lib/ld.so".to_vec()),
            }),
            hook: SymbolFact {
                virtual_address: hook,
                file_offset: hook,
            },
            state_address: None,
        };
        let prepared = engine.loader_registry.preflight(spec).unwrap();
        let context = engine.loader_registry.prepare(prepared).unwrap();
        engine.loader_registry.mark_attached(context).unwrap();
    }
    assert_eq!(engine.loader_registry.ids_for_view(view).len(), 2);
    let outcome =
        engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut false);
    child.close();
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Fail-closed twin under closed additions: a prepared-but-unattached
/// registry is not an empty one, so the gap still files even when the
/// tick skipped its arms.
#[test]
fn export_attach_with_unattached_contexts_under_closed_additions_still_files_the_gap() {
    use scopekit_elf::SymbolFact;

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let _context = engine.loader_registry.prepare(prepared).unwrap();
    assert_eq!(engine.loader_registry.ids_for_view(view).len(), 1);
    let outcome =
        engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut false);
    child.close();
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Attempted arms keep their honest gap: an initial view presented to
/// the arm phase whose arm failed ordinarily is in the attempt set, so
/// the startup stamp leaves it alone and its export attach files
/// instead of retrying. Killing twin for the typed-attempt rule: a
/// stamp inferred from the empty registry alone would mark this view.
#[test]
fn initial_exports_attempted_arm_keeps_its_gap_without_a_mark() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    engine.loader.fail_next_loader_locate_for_test = true;
    let mut session = ScriptedSession::default();
    let mut pending = PendingViewRetirements::new();
    let mut additions = true;
    let (fatal, _) =
        engine.arm_initial_views(&mut session, &mut additions, &mut pending, &|| false);
    assert!(fatal.is_none());
    assert!(
        engine.getter.startup_arms_attempted.contains(&view),
        "the failed arm was still presented"
    );
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "premise: the failed arm bound no context"
    );
    let mut closure = PauseClosure::new(true);
    engine.attach_initial_exports(&mut session, &mut true, &mut pending, &mut closure);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "an attempted arm files, never retries: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_none_or(|request| request.deferred_rearm != Some(view)),
        "no mark for an attempted arm"
    );
    child.close();
}

/// Stride boundary (INV-2): 65 stamp candidates spend exactly 64
/// units and 64 probes, and defer the 65th with its refresh queued
/// and no mark. The last view owns a distinct pid so its deferred
/// re-drive is observable (not shared with stamped views).
#[test]
fn skipped_arm_stride_caps_probes_at_graph_stride() {
    assert_eq!(
        crate::discovery::engine::GRAPH_STRIDE,
        64,
        "INV-2 quantum, never raised"
    );
    let me_pid = std::process::id();
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let first_pid = child.pid();
    let last_child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(last_child.pid());
    let last_pid = last_child.pid();
    let mut candidates = vec![(
        engine.view_table.views[0].id(),
        first_pid,
        engine.view_table.views[0].uses_pidfd_pin(),
    )];
    for index in 0..63u32 {
        let view = ProcessViewId::for_test(4 + index);
        engine.view_table.views.push(ProcessView::open(view, me_pid).unwrap());
        let mut module = engine.publish.modules[0].clone();
        module.scanned.view = view;
        engine.publish.modules.push(module);
        let pidfd = engine
            .view_table.views
            .iter()
            .find(|candidate| candidate.id() == view)
            .expect("just pushed")
            .uses_pidfd_pin();
        candidates.push((view, me_pid, pidfd));
    }
    let last = ProcessViewId::for_test(67);
    engine
        .view_table.views
        .push(ProcessView::open(last, last_pid).unwrap());
    let mut last_module = engine.publish.modules[0].clone();
    last_module.scanned.view = last;
    engine.publish.modules.push(last_module);
    let last_pidfd = engine
        .view_table.views
        .iter()
        .find(|candidate| candidate.id() == last)
        .expect("just pushed")
        .uses_pidfd_pin();
    candidates.push((last, last_pid, last_pidfd));
    engine.view_table.ids.set_next(68);
    assert_eq!(candidates.len(), 65);
    assert!(
        candidates.iter().all(|(_, _, pidfd)| *pidfd),
        "premise: the test host grants pidfds for every view"
    );
    // Pre-queue every pid (as admission does): queue costs drop to zero
    // so the stride prices pure examination, one unit per candidate.
    for pid in [first_pid, me_pid, last_pid] {
        assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    }
    let probes_before = crate::process::generation_probe_test::count();
    let deferred =
        engine.stamp_skipped_arm_marks(&candidates, crate::discovery::engine::GRAPH_STRIDE);
    assert_eq!(
        engine.getter.stamp_units_spent_for_test, 64,
        "one unit per examined candidate, none past the stride"
    );
    assert_eq!(
        crate::process::generation_probe_test::count() - probes_before,
        64,
        "one issued probe per examined candidate"
    );
    assert_eq!(deferred, BTreeSet::from([last]), "only the 65th defers");
    assert!(
        engine
            .refresh_queue
            .get(&first_pid)
            .is_some_and(|request| request.deferred_rearm == Some(candidates[0].0)),
        "examined views stamp"
    );
    let deferred_entry = engine
        .refresh_queue
        .get(&last_pid)
        .expect("the deferred view is still re-driven");
    assert_eq!(
        deferred_entry.deferred_rearm, None,
        "deferral carries no mark"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "stamping never files: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
    last_child.close();
}

/// Stride deferral resumes next pass with no lost view: with a bound
/// of one, the first candidate stamps and the rest defer with
/// refreshes queued and no marks; restamping the deferred set marks
/// them, and every view's attach then retries instead of filing.
#[test]
fn skipped_arm_stride_deferral_resumes_without_loss() {
    let (child_a, mut engine, _modules) = engine_with_one_accepted_provider();
    let child_b = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child_b.pid());
    let child_c = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child_c.pid());
    let view_a = engine.view_table.views[0].id();
    for (view, child) in [(ProcessViewId::for_test(4), &child_b), (ProcessViewId::for_test(5), &child_c)] {
        engine
            .view_table.views
            .push(ProcessView::open(view, child.pid()).unwrap());
        let mut module = engine.publish.modules[0].clone();
        module.scanned.view = view;
        engine.publish.modules.push(module);
    }
    engine.view_table.ids.set_next(6);
    for pid in [child_a.pid(), child_b.pid(), child_c.pid()] {
        assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    }
    // Pass one with a bound of one: only the first candidate stamps.
    let pass_one: Vec<(ProcessViewId, u32, bool)> = [view_a, ProcessViewId::for_test(4), ProcessViewId::for_test(5)]
        .iter()
        .map(|id| {
            let view = engine
                .view_table.views
                .iter()
                .find(|candidate| candidate.id() == *id)
                .expect("pushed view");
            (view.id(), view.pid(), view.uses_pidfd_pin())
        })
        .collect();
    assert!(
        pass_one.iter().all(|(_, _, pidfd)| *pidfd),
        "premise: pidfd pins price one unit each"
    );
    let deferred = engine.stamp_skipped_arm_marks(&pass_one, 1);
    assert_eq!(
        deferred,
        BTreeSet::from([ProcessViewId::for_test(4), ProcessViewId::for_test(5)])
    );
    assert_eq!(
        engine.getter.stamp_units_spent_for_test, 1,
        "pass one examines only the first candidate under its bound"
    );
    assert!(
        engine
            .refresh_queue
            .get(&child_a.pid())
            .is_some_and(|request| request.deferred_rearm == Some(view_a)),
        "the stamped view holds its mark"
    );
    for (pid, view) in [
        (child_b.pid(), ProcessViewId::for_test(4)),
        (child_c.pid(), ProcessViewId::for_test(5)),
    ] {
        let entry = engine
            .refresh_queue
            .get(&pid)
            .expect("deferred views queue a refresh");
        assert_eq!(
            entry.deferred_rearm, None,
            "deferred views carry no mark yet"
        );
        let _ = view;
    }
    // Pass two re-evaluates the deferred set: both stamp, and every
    // view's attach retries instead of filing.
    let outstanding: Vec<(ProcessViewId, u32, bool)> = deferred
        .iter()
        .map(|id| {
            let view = engine
                .view_table.views
                .iter()
                .find(|candidate| candidate.id() == *id)
                .expect("deferred view survives");
            (view.id(), view.pid(), view.uses_pidfd_pin())
        })
        .collect();
    let redeferred =
        engine.stamp_skipped_arm_marks(&outstanding, crate::discovery::engine::GRAPH_STRIDE);
    assert!(redeferred.is_empty(), "fresh budget stamps the rest");
    assert_eq!(
        engine.getter.stamp_units_spent_for_test, 3,
        "one unit per examined candidate across both passes"
    );
    let mut session = ScriptedSession::default();
    for view in [view_a, ProcessViewId::for_test(4), ProcessViewId::for_test(5)] {
        let outcome = engine.attach_refreshed_exports(view, &mut session, &mut true);
        assert!(
            !outcome.0 && !outcome.1 && outcome.2,
            "marked attach retries: {outcome:?}"
        );
    }
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "no view lost to a stale gap: {:?}",
        engine.publish.counters.object_skips
    );
    child_a.close();
    child_b.close();
    child_c.close();
}

/// Guard matrix for the skipped-arm stamp: only a live view with
/// scanned exports, an empty registry and no exec binding is stamped.
/// A prepared-but-unattached registry skips free (no probe), a dead
/// view skips after its probe, and an export-less view queues nothing;
/// the control stamps. Each guard below is killed by dropping it.
#[test]
fn skipped_arm_stamp_guards_matrix() {
    use scopekit_elf::SymbolFact;

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let me_pid = std::process::id();
    // Control first: it stamps and marks the shared pid entry, so a
    // dropped registry guard (stamping the prepared view after it)
    // observably overwrites the mark.
    let control = ProcessViewId::for_test(4);
    engine
        .view_table.views
        .push(ProcessView::open(control, child.pid()).unwrap());
    let mut control_module = engine.publish.modules[0].clone();
    control_module.scanned.view = control;
    engine.publish.modules.push(control_module);
    // Prepared-but-unattached registry on the fixture view.
    let view = engine.view_table.views[0].id();
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let _context = engine.loader_registry.prepare(prepared).unwrap();
    // Dead view: opened live, then reaped before stamping.
    let dead_child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(dead_child.pid());
    let dead_pid = dead_child.pid();
    let dead = ProcessViewId::for_test(5);
    engine
        .view_table.views
        .push(ProcessView::open(dead, dead_pid).unwrap());
    let mut dead_module = engine.publish.modules[0].clone();
    dead_module.scanned.view = dead;
    engine.publish.modules.push(dead_module);
    dead_child.close();
    assert!(
        !engine
            .view_table.views
            .iter()
            .any(|v| v.id() == dead && v.still_the_same()),
        "premise: the dead view reads dead"
    );
    // Export-less live view on the test's own pid.
    let bare = ProcessViewId::for_test(6);
    engine.view_table.views.push(ProcessView::open(bare, me_pid).unwrap());
    let mut bare_module = engine.publish.modules[0].clone();
    bare_module.scanned.view = bare;
    bare_module.scanned.exports.clear();
    engine.publish.modules.push(bare_module);
    engine.view_table.ids.set_next(7);
    let candidates: Vec<(ProcessViewId, u32, bool)> = [control, view, dead, bare]
        .iter()
        .map(|id| {
            let view = engine
                .view_table.views
                .iter()
                .find(|candidate| candidate.id() == *id)
                .expect("pushed view");
            (view.id(), view.pid(), view.uses_pidfd_pin())
        })
        .collect();
    assert!(
        candidates.iter().all(|(_, _, pidfd)| *pidfd),
        "premise: pidfd pins price one unit each"
    );
    let probes_before = crate::process::generation_probe_test::count();
    let deferred =
        engine.stamp_skipped_arm_marks(&candidates, crate::discovery::engine::GRAPH_STRIDE);
    assert!(deferred.is_empty(), "nothing defers under the stride");
    assert_eq!(
        engine.getter.stamp_units_spent_for_test, 19,
        "pin price plus five per unqueued pid: 6 control + 1 prepared + 6 dead + 6 bare"
    );
    assert_eq!(
        crate::process::generation_probe_test::count() - probes_before,
        4,
        "prepared skips before its probe; dead, bare and control probe once; one request probe"
    );
    assert!(
        engine
            .refresh_queue
            .get(&child.pid())
            .is_some_and(|request| request.deferred_rearm == Some(control)),
        "only the control holds its pid's mark"
    );
    assert!(
        engine.refresh_queue.get(&dead_pid).is_none(),
        "dead views queue nothing"
    );
    assert!(
        engine.refresh_queue.get(&me_pid).is_none(),
        "export-less views queue nothing"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "stamping never files: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}
