
#[test]
fn carried_fix4_deferred_drain_harvests_from_proving_store() {
    // F1 harvest: a deferred proof's decoded tables harvest from the
    // proving scan's pins (absorbed and aliased under the reserved
    // run-learned owner), and its file stages, even when the drain
    // store is empty. Neither half consults the drain store's
    // unrelated ids.
    const PROOFS: usize = super::GRAPH_STRIDE + 1;
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 27,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a watch member");
    let member = child.id();
    let watch_id = engine.allocate_view_id().unwrap();
    let watch_view = ProcessView::open(watch_id, member).expect("the member view opens");
    // One scan store for all proofs; only proof 65 keeps its
    // decoded table, so the drain's harvest is exactly observable.
    let mut pins = PinnedObjects::empty();
    let mut proofs = Vec::with_capacity(PROOFS);
    for index in 0..PROOFS {
        let key = overlay_key(9860 + index as u64);
        let mut module = overlay_module(key);
        module.view = watch_id;
        let mpins = overlay_view_pin(&module, 8300 + index as u64, OVERLAY_SHA, 1, false);
        let skips = pins.absorb(mpins);
        assert!(skips.is_empty(), "{skips:?}");
        let object = pins
            .id_for_scanned(&module, module.key, &module.path)
            .expect("the scan resolves its own module");
        if index + 1 < PROOFS {
            module.tables.clear();
            module.interfaces.clear();
            module.exports.clear();
        }
        proofs.push(OwnedLearnProof {
            view: watch_id,
            path: module.path.clone(),
            object,
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        });
    }
    engine.learn_owned_proofs_with_views(&mut pins, &proofs, &[], Some(&watch_view));
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the paced-out proof queues with its pin"
    );
    child.kill().expect("the member exits");
    child.wait().expect("the member reaps");
    // Cap space for the drain: the batch's single /dev/null staging
    // drops so proof 65's own staging is observable.
    engine.learn.pending_learned.clear();
    let mut scratch = PinnedObjects::empty();
    engine.learn_owned_proofs_with_views(&mut scratch, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain settles the backlog"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        (super::GRAPH_STRIDE + 1) as u64,
        "proof 65 attempts exactly once, on the drain"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "proof 65's file stages from the proving store"
    );
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "proof 65's tables harvest exactly once"
    );
    // The union joins the committed set under the reserved owner with
    // its bindable pins: later applies resolve the same objects.
    let harvested = &proofs[PROOFS - 1].module;
    assert!(
        engine
            .publish.pinned
            .module_aliased_under(harvested, Engine::RUN_LEARNED_VIEW_ID),
        "the harvested tables keep their bindable pins across the proving view's exit"
    );
}

#[test]
fn carried_fix4_staged_key_ignores_store_local_ids() {
    // F1 key: the already-staged proof set keys on stable file
    // identity (digest plus the raw observation), never on a
    // store-local numeric id. The same file re-proven under a
    // different id skips duplicate file work, while a different file
    // under a colliding id never falsely skips.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let backing_f = dir.path().join("libsame.so");
    std::fs::write(&backing_f, "p11scope-fixture:shared-provider-bytes").expect("write backing");
    let backing_d = dir.path().join("libdecoy.so");
    std::fs::write(&backing_d, "p11scope-fixture:decoy-bytes").expect("write backing");
    let backing_g = dir.path().join("libother.so");
    std::fs::write(&backing_g, "p11scope-fixture:other-provider-bytes").expect("write backing");
    let sha_f = "f1".repeat(32);
    let sha_d = "dc".repeat(32);
    let sha_g = "07".repeat(32);
    let mut store_a = real_scan_pin(&backing_f, None, 400, &sha_f);
    let pin_f = store_a.pinned().next().expect("one pin");
    assert_eq!(pin_f.id, PinnedObjectId(0), "store A mints id 0");
    let mut store_b = PinnedObjects::empty();
    assert!(
        store_b
            .absorb(real_scan_pin(&backing_d, None, 400, &sha_d))
            .is_empty()
    );
    assert!(
        store_b
            .absorb(real_scan_pin(&backing_f, None, 400, &sha_f))
            .is_empty()
    );
    let id_f_in_b = store_b
        .pinned()
        .find(|pin| pin.sha256 == sha_f)
        .expect("the same file pins in store B")
        .id;
    assert_eq!(
        id_f_in_b,
        PinnedObjectId(1),
        "store B names the same file id 1"
    );
    let mut store_c = real_scan_pin(&backing_g, None, 400, &sha_g);
    assert_eq!(
        store_c.pinned().next().expect("one pin").id,
        PinnedObjectId(0),
        "store C collides with store A's id 0 for a different file"
    );
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 21,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(424242);
    engine.view_table.ids.set_next(100);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    let mut module = super::owned_proof_module_without_tables(pin_f.key);
    module.view = ProcessViewId::for_test(0);
    // Same file, store A id 0: stages.
    let proof_a = OwnedLearnProof {
        view: ProcessViewId::for_test(0),
        path: backing_f.to_string_lossy().into_owned(),
        object: PinnedObjectId(0),
        loader_exe: None,
        loader_unknown_reason: None,
        module: module.clone(),
    };
    engine.learn_owned_proofs_with_views(&mut store_a, &[proof_a], &[], None);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 1,
        "the first proof attempts"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 1,
        "the first proof reaches its file"
    );
    assert_eq!(engine.learn.pending_learned.len(), 1, "the first proof stages");
    // Same file, same observation, store B id 1: skips before any
    // file work (no duplicate dup/stat across stores).
    let proof_b = OwnedLearnProof {
        view: ProcessViewId::for_test(0),
        path: backing_f.to_string_lossy().into_owned(),
        object: id_f_in_b,
        loader_exe: None,
        loader_unknown_reason: None,
        module: module.clone(),
    };
    engine.learn_owned_proofs_with_views(&mut store_b, &[proof_b], &[], None);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 1,
        "the re-proven file attempts nothing more"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 1,
        "the re-proven file repeats no file work"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the re-proven file stages nothing more"
    );
    // Different file under the colliding id 0 with the same raw
    // observation (the overlay-alias shape): never falsely skips.
    let proof_c = OwnedLearnProof {
        view: ProcessViewId::for_test(0),
        path: backing_g.to_string_lossy().into_owned(),
        object: PinnedObjectId(0),
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    engine.learn_owned_proofs_with_views(&mut store_c, &[proof_c], &[], None);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 2,
        "the colliding different file attempts"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 2,
        "the colliding different file reaches its own file"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        2,
        "the colliding different file stages"
    );
}

#[test]
fn carried_fix4_deferred_drop_uses_proving_generation() {
    // F1 generation: the backlog drain drops a deferred proof as a
    // direct-child proof only when the proving generation was the
    // owned child, never when the proving view's recycled numeric id
    // now names the owned child. The drained proof still names the
    // dead proving generation (finite unknown) through its stashed
    // pin, never the recycled id's new exe.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    const PROOFS: usize = super::GRAPH_STRIDE + 1;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let mut pins = PinnedObjects::empty();
    for index in 0..PROOFS {
        let backing = dir.path().join(format!("libprov{index}.so"));
        std::fs::write(&backing, format!("p11scope-fixture:provider-bytes-{index}"))
            .expect("write backing");
        let sha = format!("{:064x}", 0xd60000u64 + index as u64);
        let skips = pins.absorb(real_scan_pin(&backing, None, 400, &sha));
        assert!(skips.is_empty(), "{skips:?}");
    }
    let objects: Vec<PinnedObjectId> = pins.pinned().map(|pin| pin.id).collect();
    assert_eq!(objects.len(), PROOFS, "every backing file pins distinctly");
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 25,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a watch member");
    let member = child.id();
    let watch_id = engine.allocate_view_id().unwrap();
    let watch_view = ProcessView::open(watch_id, member).expect("the member view opens");
    let mut proofs = Vec::with_capacity(PROOFS);
    for (index, object) in objects.iter().enumerate() {
        let key = overlay_key(9820 + index as u64);
        let mut module = super::owned_proof_module_without_tables(key);
        module.view = watch_id;
        proofs.push(OwnedLearnProof {
            view: watch_id,
            path: dir
                .path()
                .join(format!("libprov{index}.so"))
                .to_string_lossy()
                .into_owned(),
            object: *object,
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        });
    }
    engine.learn_owned_proofs_with_views(&mut pins, &proofs, &[], Some(&watch_view));
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the paced-out proof queues with its pin"
    );
    child.kill().expect("the member exits");
    child.wait().expect("the member reaps");
    // The watch id recycles to the owned child itself before the
    // drain: the numeric id now names the direct child, but the
    // proving generation was the exited member.
    engine.release_view_id(watch_id);
    let reused = engine.allocate_view_id_for_newcomer(me).unwrap();
    assert_eq!(
        reused, watch_id,
        "the freed watch id recycles to the next admission"
    );
    engine
        .view_table.views
        .push(ProcessView::open(reused, me).expect("the owned child view opens"));
    engine.learn.pending_learned.clear();
    engine.learn_owned_proofs_with_views(&mut pins, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain settles the backlog"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        (super::GRAPH_STRIDE + 1) as u64,
        "proof 65 attempts on the drain (a recycled id never drops it)"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "proof 65 stages on the drain"
    );
    let staged = &engine.learn.pending_learned[0];
    assert!(
        staged.loader_exe.is_none() && staged.loader_unknown_reason.is_some(),
        "the drained proof names the dead proving generation, never the recycled id's exe: {:?} {:?}",
        staged.loader_exe,
        staged.loader_unknown_reason,
    );
}

#[test]
fn carried_fix4_deferred_gap_uses_proving_retention() {
    // F1 retention: a deferred proof stages with the proving view's
    // retention taken at defer time (a transient watch view is never
    // retained), never recomputed from the recycled numeric id. A
    // transient prover's staging owes the first-use row even when
    // its id now names a retained live view.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    const PROOFS: usize = super::GRAPH_STRIDE + 1;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let mut pins = PinnedObjects::empty();
    for index in 0..PROOFS {
        let backing = dir.path().join(format!("libprov{index}.so"));
        std::fs::write(&backing, format!("p11scope-fixture:provider-bytes-{index}"))
            .expect("write backing");
        let sha = format!("{:064x}", 0xd70000u64 + index as u64);
        let skips = pins.absorb(real_scan_pin(&backing, None, 400, &sha));
        assert!(skips.is_empty(), "{skips:?}");
    }
    let objects: Vec<PinnedObjectId> = pins.pinned().map(|pin| pin.id).collect();
    assert_eq!(objects.len(), PROOFS, "every backing file pins distinctly");
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 26,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a watch member");
    let member = child.id();
    let watch_id = engine.allocate_view_id().unwrap();
    let watch_view = ProcessView::open(watch_id, member).expect("the member view opens");
    let mut proofs = Vec::with_capacity(PROOFS);
    for (index, object) in objects.iter().enumerate() {
        let key = overlay_key(9830 + index as u64);
        let mut module = super::owned_proof_module_without_tables(key);
        module.view = watch_id;
        proofs.push(OwnedLearnProof {
            view: watch_id,
            path: dir
                .path()
                .join(format!("libprov{index}.so"))
                .to_string_lossy()
                .into_owned(),
            object: *object,
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        });
    }
    engine.learn_owned_proofs_with_views(&mut pins, &proofs, &[], Some(&watch_view));
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the paced-out proof queues with its pin"
    );
    child.kill().expect("the member exits");
    child.wait().expect("the member reaps");
    // The watch id recycles to a live retained view (not the owned
    // child, which would take the direct-child arm instead).
    let mut sleeper = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a live successor");
    let successor = sleeper.id();
    engine.release_view_id(watch_id);
    let reused = engine.allocate_view_id_for_newcomer(successor).unwrap();
    assert_eq!(
        reused, watch_id,
        "the freed watch id recycles to the next admission"
    );
    engine
        .view_table.views
        .push(ProcessView::open(reused, successor).expect("the successor view opens"));
    engine.learn.pending_learned.clear();
    engine.learn_owned_proofs_with_views(&mut pins, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain settles the backlog"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        (super::GRAPH_STRIDE + 1) as u64,
        "proof 65 attempts on the drain"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "proof 65 stages on the drain"
    );
    assert!(
        !engine.learn.pending_learned[0].proving_retained,
        "a transient prover's staging owes the first-use row despite the recycled id"
    );
    sleeper.kill().expect("the successor exits");
    sleeper.wait().expect("the successor reaps");
}

#[test]
fn carried_fix4_stale_newcomer_queues_paced_proofs() {
    // F4 continuation: apply-path proofs whose rows never commit
    // queue with stable custody instead of vanishing. A short-lived
    // newcomer mapping 65 providers exits before its apply commits:
    // the apply goes stale, the 65th proof queues, and a later drain
    // with no scan store at all still settles it.
    const MODULES: usize = super::GRAPH_STRIDE + 1;
    let me = std::process::id();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a short-lived newcomer");
    let newcomer = child.id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 22,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_v = engine.allocate_view_id_for_newcomer(newcomer).unwrap();
    let view_v = ProcessView::open(id_v, newcomer).unwrap();
    let mut modules = Vec::with_capacity(MODULES);
    let mut pins = PinnedObjects::empty();
    for index in 0..MODULES {
        let key = overlay_key(9900 + index as u64);
        let mut module = overlay_module(key);
        module.view = id_v;
        let mpins = overlay_view_pin(&module, 7900 + index as u64, OVERLAY_SHA, 1, false);
        let skips = pins.absorb(mpins);
        assert!(skips.is_empty(), "{skips:?}");
        record_scan_ownership(&mut pins, id_v, key, &module.path);
        pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
        modules.push(module);
    }
    // The newcomer array stays caller-owned so the dead view still
    // borrows for the apply's extra views after the exit.
    let new_views = [(view_v, modules, pins)];
    let candidate = engine
        .inventory_candidate(&empty, &[], &new_views, Vec::new(), &empty)
        .unwrap();
    child.kill().expect("the newcomer exits");
    child.wait().expect("the newcomer reaps");
    let mut additions = true;
    let outcome = engine
        .apply_candidate(
            &mut ScriptedSession::default(),
            candidate,
            &mut additions,
            false,
            &[&new_views[0].0],
        )
        .unwrap();
    assert!(
        outcome.stale_views.contains(&id_v),
        "the exited newcomer makes the apply stale"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != id_v),
        "the stale apply commits no newcomer row"
    );
    assert_eq!(
        engine.owned_watch.owned_learn_proofs_built_for_test, MODULES as u64,
        "the stale apply still builds every eligible shell"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        super::GRAPH_STRIDE as u64,
        "the stale apply attempts one stride"
    );
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the paced-out newcomer proof queues (its rows never commit)"
    );
    // A later drain with no scan store at all still settles it: the
    // queued proof carries its own custody.
    let mut scratch = PinnedObjects::empty();
    engine.learn_owned_proofs_with_views(&mut scratch, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain settles the queued newcomer proof"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        (super::GRAPH_STRIDE + 1) as u64,
        "proof 65 attempts exactly once, on the drain"
    );
}

#[test]
fn carried_fix4_preflight_failure_queues_paced_proofs() {
    // F4 continuation: the same queueing holds when a target
    // preflight (not staleness) refuses the apply after learning
    // paced out: the newcomer rows never commit, so the paced-out
    // proof queues instead of vanishing.
    const MODULES: usize = super::GRAPH_STRIDE + 1;
    let me = std::process::id();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a newcomer");
    let newcomer = child.id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 23,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_v = engine.allocate_view_id_for_newcomer(newcomer).unwrap();
    let view_v = ProcessView::open(id_v, newcomer).unwrap();
    let mut modules = Vec::with_capacity(MODULES);
    let mut pins = PinnedObjects::empty();
    for index in 0..MODULES {
        let key = overlay_key(9950 + index as u64);
        let mut module = overlay_module(key);
        module.view = id_v;
        let mpins = overlay_view_pin(&module, 7950 + index as u64, OVERLAY_SHA, 1, false);
        let skips = pins.absorb(mpins);
        assert!(skips.is_empty(), "{skips:?}");
        record_scan_ownership(&mut pins, id_v, key, &module.path);
        pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
        modules.push(module);
    }
    let new_views = [(view_v, modules, pins)];
    let candidate = engine
        .inventory_candidate(&empty, &[], &new_views, Vec::new(), &empty)
        .unwrap();
    let mut additions = true;
    let outcome = engine
        .apply_candidate(
            &mut ScriptedSession::refusing_preflight(),
            candidate,
            &mut additions,
            false,
            &[&new_views[0].0],
        )
        .unwrap();
    assert!(
        outcome.stale_views.is_empty(),
        "the live newcomer keeps the apply current"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != id_v),
        "the refused apply commits no newcomer row"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        super::GRAPH_STRIDE as u64,
        "the refused apply attempts one stride"
    );
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the paced-out newcomer proof queues (its rows never commit)"
    );
    child.kill().expect("the newcomer exits");
    child.wait().expect("the newcomer reaps");
}

#[test]
fn carried_fix4_paced_proof_without_prover_refuses_loudly() {
    // F4 accounting: a paced-out proof whose proving view is gone
    // from committed and newcomer views (so no pin can carry it)
    // refuses loudly with counted loss and a named gap instead of
    // vanishing silently past the stride.
    const PROOFS: usize = super::GRAPH_STRIDE + 1;
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 28,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    let mut pins = PinnedObjects::empty();
    let mut proofs = Vec::with_capacity(PROOFS);
    for index in 0..PROOFS {
        let key = overlay_key(9870 + index as u64);
        let mut module = overlay_module(key);
        module.view = ProcessViewId::for_test(300 + index as u32);
        let mpins = overlay_view_pin(&module, 8310 + index as u64, OVERLAY_SHA, 1, false);
        let skips = pins.absorb(mpins);
        assert!(skips.is_empty(), "{skips:?}");
        let object = pins
            .id_for_scanned(&module, module.key, &module.path)
            .expect("the scan resolves its own module");
        proofs.push(OwnedLearnProof {
            view: ProcessViewId::for_test(300 + index as u32),
            path: module.path.clone(),
            object,
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        });
    }
    // No committed or newcomer view proves anything: all 65 views
    // are gone, so every proof paces out without custody.
    let loss_before = engine.learned_event_loss_for_test();
    engine.learn_owned_proofs_with_views(&mut pins, &proofs, &[], None);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        super::GRAPH_STRIDE as u64,
        "the batch attempts one stride"
    );
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "a viewless proof queues nowhere"
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        loss_before + 1,
        "the paced-out viewless proof refuses with counted loss"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.reason.contains("proving view is gone") }),
        "the refusal names the gone prover: {:?}",
        engine.publish.counters.object_skips,
    );
}

#[test]
fn carried_fix4_shutdown_drains_owned_backlog() {
    // F4 terminal: capture end settles the watch backlog instead of
    // dropping it silently. Proof 65 (a real provider .so, so the
    // end-of-capture flush stages it for real) queues past the
    // stride, its member exits, and shutdown drains it: the file
    // stages with its honest first-use row.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    const PROOFS: usize = super::GRAPH_STRIDE + 1;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let c = dir.path().join("prompt.c");
    let so = dir.path().join(format!("libprov{}.so", PROOFS - 1));
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .expect("write prompt source");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .expect("run gcc")
            .success(),
        "the prompt fixture must compile"
    );
    let mut pins = PinnedObjects::empty();
    for index in 0..PROOFS {
        let backing = dir.path().join(format!("libprov{index}.so"));
        if index + 1 < PROOFS {
            std::fs::write(&backing, format!("p11scope-fixture:provider-bytes-{index}"))
                .expect("write backing");
        }
        let sha = format!("{:064x}", 0xd80000u64 + index as u64);
        let skips = pins.absorb(real_scan_pin(&backing, None, 400, &sha));
        assert!(skips.is_empty(), "{skips:?}");
    }
    let objects: Vec<PinnedObjectId> = pins.pinned().map(|pin| pin.id).collect();
    assert_eq!(objects.len(), PROOFS, "every backing file pins distinctly");
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 24,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a watch member");
    let member = child.id();
    let watch_id = engine.allocate_view_id().unwrap();
    let watch_view = ProcessView::open(watch_id, member).expect("the member view opens");
    let mut proofs = Vec::with_capacity(PROOFS);
    for (index, object) in objects.iter().enumerate() {
        let key = overlay_key(9980 + index as u64);
        let mut module = super::owned_proof_module_without_tables(key);
        module.view = watch_id;
        proofs.push(OwnedLearnProof {
            view: watch_id,
            path: dir
                .path()
                .join(format!("libprov{index}.so"))
                .to_string_lossy()
                .into_owned(),
            object: *object,
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        });
    }
    engine.learn_owned_proofs_with_views(&mut pins, &proofs, &[], Some(&watch_view));
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the paced-out proof queues with its pin"
    );
    child.kill().expect("the member exits");
    child.wait().expect("the member reaps");
    // The batch's pendings already proved their files; the shutdown
    // drain stages proof 65 into the end-of-capture flush.
    engine.learn.pending_learned.clear();
    engine.shutdown_file_learning();
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "capture end settles the watch backlog"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        (super::GRAPH_STRIDE + 1) as u64,
        "proof 65 attempts exactly once, at capture end"
    );
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "proof 65's provider stages at capture end"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.reason == crate::report_reasons::LEARNED_FIRST_RUN_REASON }),
        "the transient prover's staging files its honest first-use row: {:?}",
        engine.publish.counters.object_skips,
    );
}
