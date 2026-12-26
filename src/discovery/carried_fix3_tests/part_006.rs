
#[test]
fn carried_fix5_unhashed_generations_never_skip_staging() {
    // spark-F2/sr-sr-F3 fail-closed: the already-staged set keys on
    // the proving digest, so an empty digest must bypass the set
    // (consult and record), never share one "" key. Two unhashed
    // generations at one locus (same mount namespace, maps key and
    // path after inode reuse) each attempt their file work; the
    // second never false-skips on the first's key.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let gen1 = dir.path().join("libgen.so.1");
    let gen2 = dir.path().join("libgen.so.2");
    std::fs::write(&gen1, "p11scope-fixture:generation-one-bytes").expect("write gen1");
    std::fs::write(&gen2, "p11scope-fixture:generation-two-bytes").expect("write gen2");
    // Same staged locus (mount namespace, maps key, path), different
    // files, both unhashed: the inode-reuse shape with no digest to
    // tell generations apart. The pins keep their own per-file maps
    // keys (the staged key reads the module's locus, not the pin's).
    let locus = overlay_key(9996);
    let mut store = real_scan_pin(&gen1, None, 400, "");
    let skips = store.absorb(real_scan_pin(&gen2, None, 400, ""));
    assert!(skips.is_empty(), "{skips:?}");
    let ids: Vec<PinnedObjectId> = store.pinned().map(|pin| pin.id).collect();
    assert_eq!(ids.len(), 2, "both generations pin distinctly");
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 39,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    let make_proof = |object: PinnedObjectId| {
        let mut module = super::owned_proof_module_without_tables(locus);
        module.view = ProcessViewId::for_test(0);
        module.path = "/locus/libgen.so".into();
        OwnedLearnProof {
            view: ProcessViewId::for_test(0),
            path: "/locus/libgen.so".into(),
            object,
            loader_exe: None,
            loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
            module,
        }
    };
    let proofs = vec![make_proof(ids[0]), make_proof(ids[1])];
    engine.learn_owned_proofs_with_views(&mut store, &proofs, &[], None);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 2,
        "both unhashed generations attempt (no false skip)"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 2,
        "both unhashed generations reach their file"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        2,
        "both unhashed generations stage (distinct identities)"
    );
    assert!(
        engine
            .learn.owned_learned_staged
            .iter()
            .all(|key| !key.0.is_empty()),
        "no empty-digest key is ever recorded"
    );
}

#[test]
fn carried_fix5_table_coverage_requires_version_and_walk() {
    // hg-6 conjuncts: table cover requires the same version and the
    // same walk, exactly like the offset arm. A version or walk
    // mismatch in either direction keeps the carrier; only an exact
    // match covers.
    let key = overlay_key(968);
    let carrier = fix3_two_table_module(key, Some(0));
    // Version mismatch either way: never covers.
    let mut live_newer = fix3_two_table_module(key, Some(0));
    live_newer.tables[0].version = (2, 41);
    assert!(
        !super::carrier_covered_by_live(&carrier, &[&live_newer]),
        "a live table at a different version never covers"
    );
    let mut carrier_newer = fix3_two_table_module(key, Some(0));
    carrier_newer.tables[0].version = (2, 41);
    let live_stock = fix3_two_table_module(key, Some(0));
    assert!(
        !super::carrier_covered_by_live(&carrier_newer, &[&live_stock]),
        "a carrier version the live table lacks never covers"
    );
    // Walk mismatch either way: never covers.
    let mut live_rescan = fix3_two_table_module(key, Some(0));
    live_rescan.tables[0].walk = "exports-only";
    assert!(
        !super::carrier_covered_by_live(&carrier, &[&live_rescan]),
        "a live table from a different walk never covers"
    );
    let mut carrier_rescan = fix3_two_table_module(key, Some(0));
    carrier_rescan.tables[0].walk = "exports-only";
    assert!(
        !super::carrier_covered_by_live(&carrier_rescan, &[&live_stock]),
        "a carrier walk the live table lacks never covers"
    );
    // Control: the exact table still covers.
    assert!(
        super::carrier_covered_by_live(&carrier, &[&live_stock]),
        "an identical table covers"
    );
}

/// Queues one deferred proof with tables (hg-5 shape): the drain
/// must commit the prepared tables and separately settle the file,
/// so a file failure refuses loudly while the tables still union.
fn fix5_queue_deferred_proof_with_tables(
    engine: &mut Engine,
    view: &ProcessView,
    key_minor: u64,
    mount_id: u64,
) {
    let key = overlay_key(key_minor);
    let mut module = overlay_module(key);
    module.view = view.id();
    assert!(
        !module.tables.is_empty(),
        "the proof carries tables to harvest"
    );
    let source = overlay_view_pin(&module, mount_id, OVERLAY_SHA, 1, false);
    let object = source
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the fixture pin resolves");
    engine.defer_owned_learn_proof(
        &OwnedLearnProof {
            view: view.id(),
            path: OVERLAY_PATH.into(),
            object,
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        },
        view,
        &source,
    );
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the proof queues with its custody"
    );
}

#[test]
fn carried_fix5_clone_failure_refuses_deferred_file() {
    // hg-5 loss accounting: a deferred proof whose held file cannot
    // be duplicated (descriptor pressure) refuses loudly with counted
    // loss and a named gap instead of vanishing silently after its
    // pop. The prepared tables still commit: file and tables are
    // independent outcomes, as on the refused-generation path.
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 40,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(424242);
    engine.view_table.ids.set_next(100);
    let view = ProcessView::open(ProcessViewId::for_test(65), me).expect("own view opens");
    fix5_queue_deferred_proof_with_tables(&mut engine, &view, 9997, 8406);
    engine.learn.fail_learned_stage_clone_for_test = true;
    let loss_before = engine.learned_event_loss_for_test();
    let mut scratch = PinnedObjects::empty();
    engine.learn_owned_proofs_with_views(&mut scratch, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain pops the failed entry"
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        loss_before + 1,
        "the duplicate failure carries counted loss"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "a deferred owned-learn proof's file could not be duplicated; it was refused"
        }),
        "the refusal names the duplicate failure: {:?}",
        engine.publish.counters.object_skips,
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "no file stages without its duplicate"
    );
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "the prepared tables still commit (independent outcome)"
    );
}

#[test]
fn carried_fix5_fresh_failure_retries_silently() {
    // hg-5 caller contract: a fresh proof's duplicate/stat failure
    // is a silent retry, never loss — committed-row proofs rebuild
    // every apply, so the next apply re-attempts. No loss is
    // counted, no gap is filed, and no staged key is recorded.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 43,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(424242);
    let key = overlay_key(9999);
    let mut module = super::owned_proof_module_without_tables(key);
    module.view = ProcessViewId::for_test(67);
    let mut pins = overlay_view_pin(&module, 8408, OVERLAY_SHA, 1, false);
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the fixture pin resolves");
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(67),
        path: OVERLAY_PATH.into(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    };
    engine.learn.fail_learned_stage_clone_for_test = true;
    engine.learn_owned_proofs_with_views(&mut pins, std::slice::from_ref(&proof), &[], None);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 1,
        "the fresh proof attempts"
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        0,
        "a fresh failure counts no loss"
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "no file stages without its duplicate"
    );
    assert!(
        engine.learn.owned_learned_staged.is_empty(),
        "no staged key is recorded, so the next apply re-attempts"
    );
    engine.learn_owned_proofs_with_views(&mut pins, std::slice::from_ref(&proof), &[], None);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 2,
        "the next apply re-attempts the fresh proof"
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        0,
        "still no loss after the retry"
    );
}

#[test]
fn carried_fix5_stat_failure_refuses_deferred_file() {
    // hg-5 loss accounting, stat arm: a deferred proof whose held
    // file cannot be statted refuses loudly with counted loss and a
    // named gap; its prepared tables still commit.
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 41,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(424242);
    engine.view_table.ids.set_next(100);
    let view = ProcessView::open(ProcessViewId::for_test(66), me).expect("own view opens");
    fix5_queue_deferred_proof_with_tables(&mut engine, &view, 9998, 8407);
    engine.learn.fail_learned_stage_stat_for_test = true;
    let loss_before = engine.learned_event_loss_for_test();
    let mut scratch = PinnedObjects::empty();
    engine.learn_owned_proofs_with_views(&mut scratch, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain pops the failed entry"
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        loss_before + 1,
        "the stat failure carries counted loss"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "a deferred owned-learn proof's file metadata could not be read; it was \
                        refused"
        }),
        "the refusal names the stat failure: {:?}",
        engine.publish.counters.object_skips,
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "no file stages without its stat"
    );
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "the prepared tables still commit (independent outcome)"
    );
}

/// A program can load a file that has hooks already without being noticed. When
/// the last known user of the file ends, the hooks wait until everybody was
/// looked at, and a program that maps the file is scanned.
#[test]
fn a_file_keeps_its_hooks_until_nobody_is_found_who_maps_it() {
    let (mut engine, _) = fix3_seed_carrier(930);
    let sleep = std::process::Command::new("sleep").arg("infinity").spawn().unwrap();
    let user = SystemScopeChildGuard::new(sleep);
    // `spawn` returns, and `/proc/PID/exe` names the program, before the kernel
    // has mapped it.
    wait_sleep_child_settled(user.pid());
    let exe = std::fs::metadata(format!("/proc/{}/exe", user.pid())).unwrap();
    let inode = std::os::unix::fs::MetadataExt::ino(&exe);
    let carrier = engine.publish.modules.iter_mut();
    for module in carrier.filter(|it| it.scanned.view == Engine::CARRIED_VIEW_ID) {
        module.scanned.key.inode = inode;
    }
    let view = ProcessView::open(engine.allocate_view_id().unwrap(), user.pid()).unwrap();
    engine.view_table.views.push(view);

    assert!(!engine.carried_rows_would_drop(), "a program maps the file");
    assert!(engine.refresh_queue.contains_key(&user.pid()), "and is to be scanned");

    // The scan ran and did not find that the program uses the provider.
    let asked = engine.refresh_request_snapshot();
    engine.complete_refresh_requests(&asked, &BTreeSet::new());
    assert!(!engine.carried_rows_would_drop(), "a scan that was cut short says nothing");
    engine.carried.note_scanned(engine.view_table.views.last().unwrap());
    assert!(engine.carried_rows_would_drop(), "everybody was looked at");

    // It opens a provider file again: what was seen before is not enough.
    engine.carried.look_again(user.pid());
    assert!(!engine.carried_rows_would_drop());
    assert!(engine.refresh_queue.contains_key(&user.pid()));
}

/// A file with hooks and one known user, and a program that runs beside it.
fn file_with_one_user() -> (Engine, BTreeSet<ProcessViewId>, PinnedObjectId, SystemScopeChildGuard) {
    let (mut engine, module, object, _) = engine_with_overlay(931);
    engine.inputs.scope = Scope::System;
    let sleep = std::process::Command::new("sleep").arg("infinity").spawn().unwrap();
    let other = SystemScopeChildGuard::new(sleep);
    wait_sleep_child_settled(other.pid());
    let view = ProcessView::open(ProcessViewId::for_test(7001), other.pid()).unwrap();
    assert_ne!(view.id(), module.view);
    engine.view_table.views.push(view);
    (engine, BTreeSet::from([module.view]), object, other)
}

/// That a program did not map the file when it was looked at says nothing about
/// a later moment: at the end of the last known user it is looked at again.
#[test]
fn a_program_is_looked_at_again_when_a_file_loses_its_last_user() {
    let (mut engine, ended, object, other) = file_with_one_user();
    assert!(engine.may_have_other_users(&ended).is_empty(), "nobody else maps it");

    // Meanwhile the program maps the file.
    let exe = std::fs::metadata(format!("/proc/{}/exe", other.pid())).unwrap();
    engine.publish.modules[0].scanned.key.inode = std::os::unix::fs::MetadataExt::ino(&exe);
    assert_eq!(engine.may_have_other_users(&ended), BTreeSet::from([object]));
}

/// A new file can have the inode number of the old one, as after a rewrite in a
/// running container. Its user is scanned once, and the plan is asked for before
/// that request is off the list. The old hooks go all the same.
#[test]
fn a_scan_that_finds_no_user_lets_the_hooks_go() {
    let (mut engine, _) = fix3_seed_carrier(932);
    let sleep = std::process::Command::new("sleep").arg("infinity").spawn().unwrap();
    let other = SystemScopeChildGuard::new(sleep);
    wait_sleep_child_settled(other.pid());
    let exe = std::fs::metadata(format!("/proc/{}/exe", other.pid())).unwrap();
    for module in &mut engine.publish.modules {
        module.scanned.key.inode = std::os::unix::fs::MetadataExt::ino(&exe);
    }
    let view = ProcessView::open(engine.allocate_view_id().unwrap(), other.pid()).unwrap();
    engine.view_table.views.push(view);
    assert!(!engine.carried_rows_would_drop(), "it may use the file");

    let asked = engine.refresh_request_snapshot();
    engine.carried.note_scanned(engine.view_table.views.last().unwrap());
    assert!(!engine.carried_rows_would_drop(), "the request is still there");
    engine.complete_refresh_requests(&asked, &BTreeSet::new());
    assert!(engine.carried_rows_would_drop());
    assert!(engine.refresh_queue.is_empty(), "nobody is asked again");
}

/// The look at who still maps a file has a time limit. When it runs out nothing
/// is proven, so the hooks stay, and a later tick looks again.
#[test]
fn a_look_that_runs_out_of_time_keeps_the_hooks_until_the_next_one() {
    use crate::discovery::engine::rewritten_files::maps_time;

    let (mut engine, _) = fix3_seed_carrier(933);
    let me = std::process::id();
    let view = ProcessView::open(engine.allocate_view_id().unwrap(), me).unwrap();
    engine.view_table.views.push(view);

    let time = maps_time::of_this_test();
    maps_time::set(std::time::Duration::ZERO);
    assert!(!engine.carried_rows_would_drop(), "its maps were not read");
    maps_time::set(time);
    assert!(engine.carried_rows_would_drop(), "nobody maps the file");
}
