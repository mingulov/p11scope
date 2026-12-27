
/// A drain-first staging (queued by the fanotify drain before any stop)
/// records its key too: when a member stops on the file later, the
/// intake skips the settled identity without marking it, but the hold
/// it creates still ends refused on the key's rejection.
#[test]
fn member_stop_drain_first_staging_key_refuses_the_later_hold() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    touch_for_test(&library, 1_000_000);
    let pin1 = scopekit_identity::file::change::pin_of(&std::fs::File::open(&library).unwrap()).unwrap();
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    // The drain stages generation 1 before any member stops.
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: None,
            loader_unknown_reason: None,
            loader_pid: None,
            run_learned: false,
            proving_retained: false,
        },
    ))
    .unwrap();
    let _drain_alive = &tx;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "generation 1 stages"
    );
    // A member stops on the settled file: intake creates the hold
    // without queueing or marking.
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    // Churn, then the conflicting observation.
    touch_for_test(&library, 2_000_000);
    let pin2 = scopekit_identity::file::change::pin_of(&std::fs::File::open(&library).unwrap()).unwrap();
    assert_ne!(pin1, pin2, "the churn step moves the pin");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        stamp,
        display_path: library.to_string_lossy().into_owned(),
        changed_copy: false,
        brought_by: None,
        loader_exe: None,
        loader_unknown_reason: None,
        loader_pid: None,
        run_learned: false,
        proving_retained: false,
    });
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(
        !engine.member_stops_held(),
        "a drain-first rejection refuses the hold"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(member_resumed_for_test(pid), "the member runs again");
}

/// A bind that drops a module for a rejected entry while its key stays
/// live refuses nothing: only a rejected key proves the attach
/// impossible.
#[test]
fn member_stop_bind_entry_drop_keeps_the_hold_waiting() {
    let (fixture, _view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    let file = std::fs::File::open(&library).unwrap();
    // One entry under a dead key, beside the live module key.
    let mut module = module;
    assert_eq!(
        module.key, staged_key,
        "the fixture scan names the staged key"
    );
    let entry_key = scopekit_procfs::maps::ObjectKey {
        device: staged_key.device,
        inode: staged_key.inode.wrapping_add(1),
    };
    // One synthesized entry under the dead key, beside the live module
    // key: the bind drops the module for the entry alone.
    module.tables = vec![ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_GetFunctionList",
            object: entry_key,
            object_path: library.to_string_lossy().into_owned(),
            file_offset: 0,
        }],
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0,
        file_offset: None,
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }];
    let mut working = engine.publish.pinned.clone();
    working.reapply_rejected_keys(&std::collections::BTreeSet::from([entry_key]));
    assert!(working.rejects(entry_key), "the entry key rejects");
    assert!(!working.rejects(staged_key), "the module key stays live");
    let _candidate = engine.live_candidate_with_pending(
        working,
        vec![module],
        Vec::new(),
        None,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        None,
    );
    assert!(
        !engine.hold_refused_for_test(crate::fanotify::file_generation(&file).unwrap()),
        "an entry-only drop records no refusal"
    );
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(
        engine.member_stops_held(),
        "the key is live: the hold waits for its attach"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
}

/// A trial-only rejection never refuses a hold: newcomer-isolation
/// trials restore the pending rejected-key set, so a rejection
/// visible only in a trial build leaves a hold with live slots to
/// end attached, never refused (ruled re-pin of the latch shape).
#[test]
fn member_stop_trial_only_rejection_keeps_a_live_hold_attached() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    // Stamps off: the staging applies (slots built) but the hold waits.
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        engine.member_stops_held(),
        "no stamps: the hold waits for its attach"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    assert_eq!(
        module.key, staged_key,
        "the fixture scan names the staged key"
    );
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    assert!(
        !session.attached_requests.is_empty(),
        "the apply attached slots"
    );
    assert!(
        !engine.provider_attached_for_test((dev, ino), &session),
        "no stamps yet: the attach side is down"
    );
    // The attach completes between passes: every attached slot gains
    // its stamp and live link, like the real session's per-slot
    // completion.
    let attached: Vec<u32> = session
        .attached_requests
        .iter()
        .flat_map(|targets| targets.iter().map(|(slot, _, _)| *slot))
        .collect();
    for slot in attached {
        session.scripted_stamps.insert(slot, 5);
        session.scripted_links.insert(slot);
    }
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "stamps landed: the attach side holds"
    );
    // Sanity: the staged key is rejected nowhere durable yet.
    assert!(!engine.publish.pinned.rejects(staged_key), "nothing committed");
    assert!(
        !engine.retire.pending_rejected_keys.contains(&staged_key),
        "nothing pending"
    );
    // The trial: a newcomer whose pins reject the staged key, run
    // through real newcomer isolation (baseline + trial builds).
    let mut trial_pins = engine.publish.pinned.clone();
    trial_pins.reapply_rejected_keys(&std::collections::BTreeSet::from([staged_key]));
    let mut new_views = vec![(view, vec![module], trial_pins)];
    let saved = engine.retire.pending_rejected_keys.clone();
    let calls_before = engine.apply_knobs.inventory_candidate_calls_for_test;
    let mut skipped = Vec::new();
    let mut tick: fn() -> Option<u64> = || None;
    let _isolation = engine.isolate_broken_newcomers(
        &std::collections::BTreeSet::new(),
        &[],
        &mut new_views,
        &mut skipped,
        &std::collections::BTreeSet::new(),
        saved.clone(),
        engine.retire.pending_superseded_keys.clone(),
        &mut tick,
    );
    assert!(
        engine.apply_knobs.inventory_candidate_calls_for_test >= calls_before + 2,
        "the baseline and the trial both ran"
    );
    assert_eq!(
        engine.retire.pending_rejected_keys, saved,
        "the trial leaks no rejection"
    );
    assert!(
        !engine.hold_refused_for_test(crate::fanotify::file_generation(&file).unwrap()),
        "a trial-only rejection records no refusal"
    );
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "the slots stay live"
    );
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(!engine.member_stops_held(), "the hold ends");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        !files_the_first_use_row(&engine),
        "an attached end files no gap row"
    );
}

/// Mixed newcomer isolation clears trial-only rejections before the
/// final rebuild: one healthy newcomer, one broken newcomer whose
/// trial binds a rejected staged key and then fails (post-bind
/// poison, modelling a plan-extension failure after the bind filled
/// the pending set). The pre-rebuild restore drops the broken
/// trial's key and the survivor rebuilds clean, so the live hold
/// ends attached.
#[test]
fn member_stop_trial_mixed_newcomers_clear_trial_keys_before_rebuild() {
    let (fixture1, view1, module1, _pins1) = loaded_seed_provider();
    let pid1 = fixture1.child.id();
    let library1 = fixture1._dir.path().join("seed-provider.so");
    let (fixture2, view2, module2, _pins2) = loaded_seed_provider();
    stop_member_for_test(pid1);
    let key = member_exec_key_for_test(pid1, &library1);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid1, member_stop_row(pid1, &library1, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        engine.member_stops_held(),
        "no stamps: the hold waits for its attach"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    assert_eq!(
        module1.key, staged_key,
        "the fixture scan names the staged key"
    );
    let file = std::fs::File::open(&library1).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let attached: Vec<u32> = session
        .attached_requests
        .iter()
        .flat_map(|targets| targets.iter().map(|(slot, _, _)| *slot))
        .collect();
    assert!(!attached.is_empty(), "the apply attached slots");
    for slot in attached {
        session.scripted_stamps.insert(slot, 5);
        session.scripted_links.insert(slot);
    }
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "stamps landed: the attach side holds"
    );
    assert!(!engine.publish.pinned.rejects(staged_key), "nothing committed");
    assert!(
        !engine.retire.pending_rejected_keys.contains(&staged_key),
        "nothing pending"
    );
    // The mixed trial: A healthy, B binds the rejected staged key and
    // then fails.
    let pins_a = engine.publish.pinned.clone();
    let mut pins_b = engine.publish.pinned.clone();
    pins_b.reapply_rejected_keys(&std::collections::BTreeSet::from([staged_key]));
    engine.apply_knobs.fail_candidate_with_pid_after_bind_for_test = Some(view2.pid());
    let pid_b = view2.pid();
    let mut new_views = vec![
        (view1, vec![module1], pins_a),
        (view2, vec![module2], pins_b),
    ];
    let saved = engine.retire.pending_rejected_keys.clone();
    let calls_before = engine.apply_knobs.inventory_candidate_calls_for_test;
    let mut skipped = Vec::new();
    let mut tick: fn() -> Option<u64> = || None;
    let isolation = engine.isolate_broken_newcomers(
        &std::collections::BTreeSet::new(),
        &[],
        &mut new_views,
        &mut skipped,
        &std::collections::BTreeSet::new(),
        saved.clone(),
        engine.retire.pending_superseded_keys.clone(),
        &mut tick,
    );
    engine.apply_knobs.fail_candidate_with_pid_after_bind_for_test = None;
    let isolation = isolation.expect("mixed newcomers rebuild a final candidate");
    assert_eq!(new_views.len(), 1, "the broken newcomer is excluded");
    assert_eq!(
        isolation.held,
        std::collections::BTreeSet::from([pid_b]),
        "exactly the broken newcomer is held back"
    );
    assert!(
        engine.apply_knobs.inventory_candidate_calls_for_test >= calls_before + 4,
        "baseline, both trials and the final rebuild ran"
    );
    assert_eq!(
        engine.retire.pending_rejected_keys, saved,
        "the pre-rebuild restore clears the trial key"
    );
    assert!(
        !engine.hold_refused_for_test(crate::fanotify::file_generation(&file).unwrap()),
        "a trial-only rejection records no refusal"
    );
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "the slots stay live"
    );
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(!engine.member_stops_held(), "the hold ends");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        !files_the_first_use_row(&engine),
        "an attached end files no gap row"
    );
    let _ = fixture2;
}

/// Recovery through the production refresh path clears a
/// first-build-only rejection: the first candidate build binds a
/// rejected staged key and then fails, the caller passes the
/// pre-first-build snapshot (not the polluted set) into newcomer
/// isolation, and the recovered candidate leaves the live hold
/// attached. A third sleep is the named enumeration target so the
/// admitted newcomer never duplicates the crafted views.
#[test]
fn member_stop_refresh_recovery_clears_first_build_rejection() {
    let (fixture1, view1, module1, _pins1) = loaded_seed_provider();
    let pid1 = fixture1.child.id();
    let library1 = fixture1._dir.path().join("seed-provider.so");
    let (fixture2, view2, module2, _pins2) = loaded_seed_provider();
    let child3 = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid3 = child3.pid();
    stop_member_for_test(pid1);
    let key = member_exec_key_for_test(pid1, &library1);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid1, member_stop_row(pid1, &library1, key));
    // Cgroup scope over exactly the third sleep: the enumeration
    // finds one real newcomer (no host walk), and the crafted views
    // ride along untouched.
    let (mut engine, _scope_dir) = engine_over_cgroup_naming(&[pid3]);
    engine.member_stops.pass_budget = Some(std::time::Duration::from_secs(30));
    engine.member_stops.member_budget = Some(std::time::Duration::from_secs(30));
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        engine.member_stops_held(),
        "no stamps: the hold waits for its attach"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    let file = std::fs::File::open(&library1).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let attached: Vec<u32> = session
        .attached_requests
        .iter()
        .flat_map(|targets| targets.iter().map(|(slot, _, _)| *slot))
        .collect();
    assert!(!attached.is_empty(), "the apply attached slots");
    for slot in attached {
        session.scripted_stamps.insert(slot, 5);
        session.scripted_links.insert(slot);
    }
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "stamps landed: the attach side holds"
    );
    assert!(!engine.publish.pinned.rejects(staged_key), "nothing committed");
    assert!(
        !engine.retire.pending_rejected_keys.contains(&staged_key),
        "nothing pending"
    );
    // Crafted newcomers: A healthy, B binds the rejected staged key
    // and then fails (post-bind poison).
    let pins_a = engine.publish.pinned.clone();
    let mut pins_b = engine.publish.pinned.clone();
    pins_b.reapply_rejected_keys(&std::collections::BTreeSet::from([staged_key]));
    engine.apply_knobs.fail_candidate_with_pid_after_bind_for_test = Some(view2.pid());
    let pid_a = view1.pid();
    let pid_b = view2.pid();
    let mut new_views = vec![
        (view1, vec![module1], pins_a),
        (view2, vec![module2], pins_b),
    ];
    // The enumeration finds the third sleep as a real newcomer, so
    // the pass reaches the first build; the crafted views ride along.
    let mut tick: fn() -> Option<u64> = || None;
    let mut collect = Engine::collect_discovery_records;
    let (mut additions, mut records) = (true, Vec::new());
    let (mut pending_views, mut closure) = (PendingViewRetirements::new(), PauseClosure::new(true));
    let calls_before = engine.apply_knobs.inventory_candidate_calls_for_test;
    let outcome = engine.refresh_inventory_inner(
        &mut session,
        &mut additions,
        &mut records,
        &mut pending_views,
        &mut collect,
        &mut closure,
        &mut new_views,
        &mut tick,
        &mut BTreeSet::new(),
        &mut false,
    );
    engine.apply_knobs.fail_candidate_with_pid_after_bind_for_test = None;
    assert!(outcome.is_ok(), "recovery returns Ok: {outcome:?}");
    assert!(
        engine.apply_knobs.inventory_candidate_calls_for_test >= calls_before + 5,
        "first build, baseline, trials and final rebuild ran"
    );
    // The tail consumes the newcomer vec into admitted views: the
    // survivor commits, the broken newcomer is excluded.
    let admitted: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert!(
        admitted.contains(&pid_a),
        "the healthy newcomer is admitted: {admitted:?}"
    );
    assert!(
        !admitted.contains(&pid_b),
        "the broken newcomer is excluded: {admitted:?}"
    );
    assert!(
        !engine.retire.pending_rejected_keys.contains(&staged_key),
        "the first-build-only rejection is cleared, not baselined"
    );
    assert!(
        !engine.hold_refused_for_test(crate::fanotify::file_generation(&file).unwrap()),
        "a first-build-only rejection records no refusal"
    );
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "the slots stay live"
    );
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(!engine.member_stops_held(), "the hold ends");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        !files_the_first_use_row(&engine),
        "an attached end files no gap row"
    );
    child3.close();
    let _ = fixture2;
}

/// Isolation entry restores the pre-first-build pending set:
/// first-build pollution is discarded before the baseline runs, so a
/// staged key rejected only by the failed first build never refuses
/// a live hold.
#[test]
fn member_stop_trial_entry_discards_first_build_pollution() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        engine.member_stops_held(),
        "no stamps: the hold waits for its attach"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let attached: Vec<u32> = session
        .attached_requests
        .iter()
        .flat_map(|targets| targets.iter().map(|(slot, _, _)| *slot))
        .collect();
    assert!(!attached.is_empty(), "the apply attached slots");
    for slot in attached {
        session.scripted_stamps.insert(slot, 5);
        session.scripted_links.insert(slot);
    }
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "stamps landed: the attach side holds"
    );
    assert!(!engine.publish.pinned.rejects(staged_key), "nothing committed");
    // First-build pollution: the failed first build queued the key;
    // the pre-first-build set is empty.
    engine.retire.pending_rejected_keys.insert(staged_key);
    let mut trial_pins = engine.publish.pinned.clone();
    trial_pins.reapply_rejected_keys(&std::collections::BTreeSet::from([staged_key]));
    let mut new_views = vec![(view, vec![module], trial_pins)];
    let saved = std::collections::BTreeSet::new();
    let mut skipped = Vec::new();
    let mut tick: fn() -> Option<u64> = || None;
    let isolation = engine.isolate_broken_newcomers(
        &std::collections::BTreeSet::new(),
        &[],
        &mut new_views,
        &mut skipped,
        &std::collections::BTreeSet::new(),
        saved.clone(),
        std::collections::BTreeSet::new(),
        &mut tick,
    );
    assert!(
        isolation.is_none(),
        "a clean trial takes the no-broken early return"
    );
    assert_eq!(
        engine.retire.pending_rejected_keys, saved,
        "entry plus restores clear the pollution and the trial key"
    );
    assert!(
        !engine.hold_refused_for_test(crate::fanotify::file_generation(&file).unwrap()),
        "a trial-only rejection records no refusal"
    );
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "the slots stay live"
    );
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(!engine.member_stops_held(), "the hold ends");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        !files_the_first_use_row(&engine),
        "an attached end files no gap row"
    );
}

/// All-broken isolation discards the broken trial's key: a newcomer
/// whose trial binds a rejected staged key and then fails is
/// excluded, the baseline becomes the final candidate, and the
/// baseline-restore drops the trial's key — so the live hold ends
/// attached.
#[test]
fn member_stop_trial_all_broken_discards_the_broken_trial_key() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        engine.member_stops_held(),
        "no stamps: the hold waits for its attach"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let attached: Vec<u32> = session
        .attached_requests
        .iter()
        .flat_map(|targets| targets.iter().map(|(slot, _, _)| *slot))
        .collect();
    assert!(!attached.is_empty(), "the apply attached slots");
    for slot in attached {
        session.scripted_stamps.insert(slot, 5);
        session.scripted_links.insert(slot);
    }
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "stamps landed: the attach side holds"
    );
    assert!(!engine.publish.pinned.rejects(staged_key), "nothing committed");
    assert!(
        !engine.retire.pending_rejected_keys.contains(&staged_key),
        "nothing pending"
    );
    // One newcomer: binds the rejected staged key, then fails.
    let mut trial_pins = engine.publish.pinned.clone();
    trial_pins.reapply_rejected_keys(&std::collections::BTreeSet::from([staged_key]));
    engine.apply_knobs.fail_candidate_with_pid_after_bind_for_test = Some(view.pid());
    let mut new_views = vec![(view, vec![module], trial_pins)];
    let saved = engine.retire.pending_rejected_keys.clone();
    let mut skipped = Vec::new();
    let mut tick: fn() -> Option<u64> = || None;
    let isolation = engine.isolate_broken_newcomers(
        &std::collections::BTreeSet::new(),
        &[],
        &mut new_views,
        &mut skipped,
        &std::collections::BTreeSet::new(),
        saved.clone(),
        engine.retire.pending_superseded_keys.clone(),
        &mut tick,
    );
    engine.apply_knobs.fail_candidate_with_pid_after_bind_for_test = None;
    let isolation = isolation.expect("all-broken isolation reuses the baseline");
    assert!(new_views.is_empty(), "every newcomer is excluded");
    assert_eq!(isolation.held.len(), 1, "one newcomer held back");
    assert_eq!(
        engine.retire.pending_rejected_keys, saved,
        "the baseline restore drops the broken trial key"
    );
    assert!(
        !engine.hold_refused_for_test(crate::fanotify::file_generation(&file).unwrap()),
        "a trial-only rejection records no refusal"
    );
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "the slots stay live"
    );
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(!engine.member_stops_held(), "the hold ends");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        !files_the_first_use_row(&engine),
        "an attached end files no gap row"
    );
}

/// All-broken isolation reinstates the baseline pending set: with
/// every newcomer excluded, the final candidate is the baseline and
/// its pending set stands — so a staged key pending from before the
/// isolation still refuses its hold.
#[test]
fn member_stop_trial_all_broken_keeps_the_baseline_pending() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    assert!(!engine.publish.pinned.rejects(staged_key), "nothing committed");
    // Baseline pending: the key was queued before the isolation.
    engine.retire.pending_rejected_keys.insert(staged_key);
    let saved = engine.retire.pending_rejected_keys.clone();
    // One poisoned newcomer: excluded before its bind.
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(view.pid());
    let mut new_views = vec![(view, vec![module], engine.publish.pinned.clone())];
    let mut skipped = Vec::new();
    let mut tick: fn() -> Option<u64> = || None;
    let isolation = engine.isolate_broken_newcomers(
        &std::collections::BTreeSet::new(),
        &[],
        &mut new_views,
        &mut skipped,
        &std::collections::BTreeSet::new(),
        saved.clone(),
        engine.retire.pending_superseded_keys.clone(),
        &mut tick,
    );
    engine.apply_knobs.fail_candidate_with_pid_for_test = None;
    let isolation = isolation.expect("all-broken isolation reuses the baseline");
    assert!(new_views.is_empty(), "every newcomer is excluded");
    assert_eq!(isolation.held.len(), 1, "one newcomer held back");
    assert_eq!(
        engine.retire.pending_rejected_keys, saved,
        "the baseline pending set stands"
    );
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(!engine.member_stops_held(), "the hold ends");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        files_the_first_use_row(&engine),
        "the refused hold files the first-use row"
    );
}

/// A pending rejection beats live slots: refused takes precedence
/// over attached (deliberate fail-closed over-refusal for a
/// committed or pending rejection that lands after the attach).
#[test]
fn member_stop_pending_rejection_beats_live_slots() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        engine.member_stops_held(),
        "no stamps: the hold waits for its attach"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let attached: Vec<u32> = session
        .attached_requests
        .iter()
        .flat_map(|targets| targets.iter().map(|(slot, _, _)| *slot))
        .collect();
    assert!(!attached.is_empty(), "the apply attached slots");
    for slot in attached {
        session.scripted_stamps.insert(slot, 5);
        session.scripted_links.insert(slot);
    }
    assert!(
        engine.provider_attached_for_test((dev, ino), &session),
        "stamps landed: the attach side holds"
    );
    engine.retire.pending_rejected_keys.insert(staged_key);
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(!engine.member_stops_held(), "the hold ends");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.attached_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        files_the_first_use_row(&engine),
        "the refused hold files the first-use row"
    );
}
