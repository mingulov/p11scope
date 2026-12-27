
/// A harvested proof past the per-module table cap truncates on entry
/// and counts the dropped tables on the engine: the store keeps 64
/// tables and the overflow counts, never silent.
#[test]
fn run_learned_table_merge_cap_overflow_is_counted() {
    use crate::discovery::identity::test_fixture::{module as fixture_module, real_scan_pin};
    let (dir, sleeper, mut engine, _key, _path) = learned_tables_engine_with(None);
    assert_eq!(engine.merge_tables_dropped(), 0);
    let backing = dir.path().join("libtableover.so");
    std::fs::write(&backing, "p11scope-fixture:table-over").expect("write over-cap backing");
    let mut pins = real_scan_pin(&backing, None, 400, &"34".repeat(32));
    let pin = pins.pinned().next().expect("one pin");
    let key = pin.key;
    let object = pin.id;
    let path = backing.to_string_lossy().into_owned();
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(99);
    module.path = path.clone();
    module.tables = (0..MAX_MERGED_TABLES_PER_MODULE as u64 + 6)
        .map(|slot| ScannedTable {
            version: (3, 0),
            walk: "full",
            entries: vec![],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000 + slot,
            file_offset: Some(slot),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(99),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    let stored = engine
        .learn.run_learned_modules
        .iter()
        .find(|module| module.path == path)
        .expect("the over-cap proof still files its module");
    assert_eq!(stored.tables.len(), MAX_MERGED_TABLES_PER_MODULE);
    assert_eq!(engine.merge_tables_dropped(), 6);
    sleeper.close();
}

/// A harvest that changes only union flags (here: the decoder ABI
/// filling in) still owes the expedited frame and the learned
/// apply: counts alone cannot decide "nothing changed".
#[test]
fn run_learned_harvest_dirties_flag_only_union_changes() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let (dir, sleeper, mut engine, key, path) = learned_tables_engine_with(None);
    assert_eq!(engine.learn.run_learned_modules.len(), 1);
    assert_eq!(engine.learn.run_learned_modules[0].decoder_abi, None);
    engine.learn.learned_unapplied = false;
    engine.learn.learned_frame_owed = false;
    engine.publish.plan_rebuild_stable = true;
    let backing = dir.path().join("libgetteronly.so");
    let mut pins = real_scan_pin(&backing, None, 400, &"ef".repeat(32));
    let object = pins.pinned().next().expect("one pin").id;
    let mut module = engine.learn.run_learned_modules[0].clone();
    module.view = ProcessViewId::for_test(11);
    module.decoder_abi = Some(scopekit_elf::ElfAbi::Lp64);
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(11),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.run_learned_modules[0].decoder_abi,
        Some(scopekit_elf::ElfAbi::Lp64),
        "the union fills the ABI in"
    );
    assert!(
        engine.learn.learned_unapplied && engine.learn.learned_frame_owed && !engine.publish.plan_rebuild_stable,
        "a flag-only union change still owes the frame and the apply"
    );
    let _ = key;
    sleeper.close();
}

/// Fresh learned staging owes prompt table-proving scans: every
/// unproven watch member's backoff resets and every retained view
/// gets a refresh queued, instead of waiting for the polling
/// backstop.
#[test]
fn learned_staging_rescans_owned_members_and_views_promptly() {
    let dir = tempfile::tempdir().expect("learned backing dir");
    let c = dir.path().join("prompt.c");
    let so = dir.path().join("libprompt.so");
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
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(8);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    let retained_pid = sleeper.pid();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(5), retained_pid).expect("retained view opens"));
    const WATCH_PID: u32 = 424242;
    engine.owned_watch.owned_watch_members.insert(
        WATCH_PID,
        OwnedWatchEntry {
            scans: 3,
            unproductive: 7,
            next_eligible_ns: u64::MAX,
            image: None,
            settled: None,
        },
    );
    let file = std::fs::File::open(&so).expect("open prompt fixture");
    let stamp = crate::fanotify::file_generation(&file).expect("fixture identity");
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        stamp,
        display_path: so.to_string_lossy().into_owned(),
        changed_copy: false,
        brought_by: None,
        loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
        loader_unknown_reason: None,
        run_learned: true,
        proving_retained: false,
        loader_pid: None,
    });
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the candidate staged (the prompt path runs past fresh == 0)"
    );
    let entry = engine
        .owned_watch.owned_watch_members
        .get(&WATCH_PID)
        .expect("the watch member is still tracked");
    assert_eq!(
        entry.unproductive, 0,
        "fresh staging resets the rescan backoff"
    );
    assert_eq!(
        entry.next_eligible_ns, 0,
        "the member rescans at once, not at its backoff deadline"
    );
    assert!(
        engine.refresh_queue.contains_key(&retained_pid),
        "every retained view owes a prompt refresh: {:?}",
        engine.refresh_queue.keys().collect::<Vec<_>>(),
    );
    sleeper.close();
}

/// A still-live loader is named through the proving view's pidfd
/// bracket: the live twin of the exited case below.
#[test]
fn owned_proof_loader_name_names_the_live_loader_through_its_pidfd() {
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let view = ProcessView::open(ProcessViewId::for_test(7), sleeper.pid()).expect("sleeper view opens");
    let (exe, reason) = loader_name_for_proving_view(&view);
    assert_eq!(reason, None, "a live loader names without a reason");
    assert!(
        exe.as_deref().is_some_and(|exe| exe.ends_with("sleep")),
        "the live sleeper is named: {exe:?}"
    );
    sleeper.close();
}

/// Once the loader exits, the same proving view yields only the
/// finite unknown — an exited (potentially recycled) pid is never
/// named. The live twin above names the same view while it lives.
#[test]
fn owned_proof_loader_name_is_unknown_once_the_loader_exits() {
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let view = ProcessView::open(ProcessViewId::for_test(7), sleeper.pid()).expect("sleeper view opens");
    sleeper.close();

    assert!(
        !view.still_the_same(),
        "the reaped view no longer names its generation"
    );
    let (exe, reason) = loader_name_for_proving_view(&view);
    assert_eq!(exe, None, "an exited loader is never named");
    assert_eq!(
        reason,
        Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        "the exited loader resolves to the finite unknown"
    );
}

#[test]
fn engine_note_run_tree_gap_publishes_under_the_run_tree_subject() {
    let mut engine = Engine::empty();
    assert_eq!(engine.run_tree_handed_back(), 0);
    engine.note_run_tree_gap(crate::render::RUN_TREE_DEGRADED, None);
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
    let skipped = &engine.publish.counters.object_skips[0];
    assert_eq!(skipped.subject, "run process tree");
    assert_eq!(skipped.reason, crate::render::RUN_TREE_DEGRADED);
    assert_eq!(
        engine.run_tree_handed_back(),
        0,
        "a degradation measures no survivors"
    );
    engine.note_run_tree_gap(crate::render::RUN_TREE_DEGRADED, None);
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "an identical gap dedups like every other skip"
    );
    engine.note_run_tree_gap(crate::render::RUN_TREE_SURVIVORS, Some(2));
    assert_eq!(engine.run_tree_handed_back(), 2);
    assert_eq!(engine.publish.counters.object_skips.len(), 2);
}

#[test]
fn engine_note_member_stop_unavailable_files_the_named_row_once() {
    let mut engine = Engine::empty();
    engine.note_member_stop_unavailable();
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
    let skipped = &engine.publish.counters.object_skips[0];
    assert_eq!(skipped.subject, crate::render::MEMBER_STOP_SKIP_SUBJECT);
    assert_eq!(
        skipped.reason,
        crate::render::MEMBER_STOP_UNAVAILABLE_REASON
    );
    engine.note_member_stop_unavailable();
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "repeat filings dedupe to the one row"
    );
}

#[test]
fn engine_note_owned_pause_gap_files_the_arm_failure_row() {
    let mut engine = Engine::empty();
    engine.note_owned_pause_gap(crate::render::PAUSE_ARM_FAILED_REASON);
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
    let skipped = &engine.publish.counters.object_skips[0];
    assert_eq!(skipped.subject, crate::render::PAUSE_SKIP_SUBJECT);
    assert_eq!(skipped.reason, crate::render::PAUSE_ARM_FAILED_REASON);
}

#[test]
fn engine_note_owned_pause_gap_files_the_release_unproven_row_once() {
    let mut engine = Engine::empty();
    engine.note_owned_pause_gap(crate::render::PAUSE_RELEASE_UNPROVEN_REASON);
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
    let skipped = &engine.publish.counters.object_skips[0];
    assert_eq!(skipped.subject, crate::render::PAUSE_SKIP_SUBJECT);
    assert_eq!(skipped.reason, crate::render::PAUSE_RELEASE_UNPROVEN_REASON);
    engine.note_owned_pause_gap(crate::render::PAUSE_RELEASE_UNPROVEN_REASON);
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "repeat filings dedupe to the one row"
    );
}

/// A run cgroup scope missing the held child refuses the prearm by
/// name, never arming blind.
#[test]
fn owned_loader_prearm_refuses_a_run_cgroup_missing_the_child() {
    let (fixture, _, _, _) = loaded_seed_provider();
    let child = OwnedChild::spawn(
        fixture._dir.path().join("seed-runner").into_os_string(),
        vec![
            fixture
                ._dir
                .path()
                .join("seed-provider.so")
                .into_os_string(),
        ],
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "99999999\n").unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = crate::scope::cgroup(dir.path()).unwrap();
    engine.view_table.ids.set_next(1);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap());
    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let error = engine
        .arm_owned_loader_before_release(
            &child,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .expect_err("a cgroup missing the child arms nothing");
    assert!(format!("{error:#}").contains("not a member"), "{error:#}");
}

/// The generic EXEC refresh must not undo the successful owned prearm
/// revalidation. A later ADD still discovers the provider and its next-tick
/// fallback runs once without replaying the hit.
#[test]
fn owned_initial_exec_preserves_the_prearm_until_later_loader_discovery() {
    let (_fixture, _child, mut engine, context, exec, mut session) =
        owned_prearmed_seed_route(true);

    apply_ordinary_batch(&mut engine, &mut session, vec![exec]).unwrap();

    assert!(
        session.detached.is_empty(),
        "the validated prearm must survive its initial exec"
    );
    assert!(engine.loader_registry.context(context).is_some());
    assert_eq!(
        engine.loader.loader_records_accepted, 0,
        "an EXEC is not a loader hit"
    );
    assert_eq!(engine.loader_discovery().initial_set_capture.eligible, 0);
    assert_eq!(engine.loader_discovery().initial_set_capture.none, 1);
    assert_eq!(engine.loader_discovery().initial_set_timing.unproven, 1);
    assert_eq!(engine.loader_discovery().dlopen_timing.unproven, 1);
    let mut add = mapped_loader_record(&mut engine, context);
    add.announced_count = 1;
    session.counters.loader_hits = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![add]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    assert_eq!(engine.loader.loader_memory_scan_attempts, 0);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert_eq!(engine.loader.loader_memory_scan_attempts, 1);
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert!(session.detached.is_empty());
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.path.ends_with("seed-provider.so"))
    );
    assert!(
        session
            .dynamic_attach_calls
            .iter()
            .any(|export| export.abi == HookAbi::FunctionList)
    );
    assert_eq!(engine.capture_facts().discovery_truncated, 0);
    assert!(!engine.retire.retirement_intents.contains_key(&ProcessViewId::for_test(0)));
    assert!(
        !engine
            .refresh_queue
            .contains_key(&((exec.pid_tgid >> 32) as u32))
    );
}

/// OD34: the 257th loader context on the owned pre-exec path is a named,
/// counted gap, not silence: the prearm refuses `Unavailable`, the skip
/// names the 256 capacity, and `discovery_truncated` counts it. The twin
/// is every `owned_prearmed_seed_route` test: the same call arms with room.
#[test]
fn owned_prearm_at_256_contexts_names_the_capacity_gap() {
    let (fixture, _, _, _) = loaded_seed_provider();
    let child = OwnedChild::spawn(
        fixture._dir.path().join("seed-runner").into_os_string(),
        vec![
            fixture
                ._dir
                .path()
                .join("seed-provider.so")
                .into_os_string(),
        ],
    )
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    engine.view_table.ids.set_next(1);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap());
    for _ in 0..crate::discovery::loader::MAX_LOADER_CONTEXTS {
        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view: ProcessViewId::for_test(0),
                loader: crate::discovery::identity::PinnedObjectId(9),
                mapping: None,
                hook: scopekit_elf::SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("envelope fill must preflight below capacity");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("envelope fill must prepare");
    }
    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let outcome = engine
        .arm_owned_loader_before_release(
            &child,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        matches!(outcome, OwnedLoaderPrearmOutcome::Unavailable),
        "a full envelope must refuse the prearm, not arm: {outcome:?}"
    );
    assert_eq!(engine.capture_facts().discovery_truncated, 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "owned initial-set discovery"
                && skip
                    .reason
                    .contains("loader context capacity 256 is exhausted")
        }),
        "the capacity refusal must be a named skip: {:?}",
        engine.publish.counters.object_skips
    );
    // Engine->render seam pin: the skip the engine actually produced must
    // match the render allowlist byte-exactly and project to the named
    // public reason and text line. Wording drift at the producing literal
    // or a formatting change on the prearm path fails here, not silently.
    let found = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| {
            skip.subject == "owned initial-set discovery"
                && skip
                    .reason
                    .contains("loader context capacity 256 is exhausted")
        })
        .expect("the capacity refusal must be a named skip");
    assert_eq!(
        found.reason, "loader context capacity 256 is exhausted",
        "the produced reason matches the render allowlist exactly"
    );
    let projected = render::capture_skipped_out(found);
    assert_eq!(
        projected.name, "discovery subject",
        "the produced skip projects to the discovery name"
    );
    assert_eq!(
        projected.reason, "loader context capacity 256 is exhausted",
        "the produced skip projects to the named reason"
    );
    let mut ev = render::tests::evidence();
    ev.skipped = vec![projected];
    ev.verdict();
    let text = render::scope_summary("pid", &[], &ev);
    assert!(
        text.contains("loader context capacity 256 is exhausted: 1"),
        "the text line names the limit: {text}"
    );
}

#[test]
fn owned_initial_exec_acknowledgment_cannot_cover_a_later_exec() {
    let (_fixture, child, mut engine, context, exec, mut session) = owned_prearmed_seed_route(true);
    apply_ordinary_batch(&mut engine, &mut session, vec![exec]).unwrap();
    assert!(session.detached.is_empty());
    let mut add = mapped_loader_record(&mut engine, context);
    add.announced_count = 1;
    session.counters.loader_hits = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![add]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    // Rechecking the same direct executable cannot create a second token.
    engine
        .revalidate_owned_session_with(&child, &mut session, &mut Engine::collect_discovery_records)
        .unwrap();

    apply_ordinary_batch(
        &mut engine,
        &mut session,
        vec![exec_record_for(child.pid())],
    )
    .unwrap();

    assert_eq!(
        session.detached.iter().filter(|id| **id == context).count(),
        1
    );
    assert_eq!(engine.capture_facts().discovery_truncated, 1);
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert_eq!(engine.loader.loader_memory_scan_attempts, 0);
}

#[test]
fn owned_initial_exec_requires_an_unbroken_discovery_stream() {
    for fault in [
        "ring",
        "malformed",
        "unvalidated",
        "unknown",
        "decrease",
        "read",
        "startup",
    ] {
        let (_fixture, child, mut engine, context, exec, mut session) =
            owned_prearmed_seed_route(true);
        match fault {
            "ring" => session.counters.ring_loss = 1,
            "malformed" => engine.record_malformed_discovery(1),
            "unvalidated" => engine.account_unvalidated_discovery(1),
            "unknown" => {
                let mut unknown = exec;
                unknown.kind = u8::MAX;
                apply_ordinary_batch(&mut engine, &mut session, vec![unknown]).unwrap();
            }
            "decrease" => {
                engine.publish.counter_snapshot.loader_hits = 1;
                apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
            }
            "read" => {
                session.fail_counter_reads([true]);
                assert!(apply_ordinary_batch(&mut engine, &mut session, Vec::new()).is_err());
            }
            "startup" => {
                let snapshot = engine.begin_start_capture_attempt().unwrap();
                assert!(
                    engine
                        .finish_start_capture_attempt::<()>(
                            snapshot,
                            Err(anyhow!("startup failed"))
                        )
                        .is_err()
                );
            }
            _ => unreachable!(),
        }
        // A later successful identity check cannot restore lost stream proof.
        engine
            .revalidate_owned_session_with(
                &child,
                &mut session,
                &mut Engine::collect_discovery_records,
            )
            .unwrap();
        apply_ordinary_batch(&mut engine, &mut session, vec![exec]).unwrap();

        assert!(session.detached.contains(&context), "fault={fault}");
        assert!(
            engine.loader_registry.context(context).is_none(),
            "fault={fault}"
        );
    }
}

#[test]
fn owned_initial_exec_without_revalidation_uses_ordinary_retirement() {
    let (_fixture, _child, mut engine, context, exec, mut session) =
        owned_prearmed_seed_route(false);
    apply_ordinary_batch(&mut engine, &mut session, vec![exec]).unwrap();
    assert!(session.detached.contains(&context));
    assert!(engine.loader_registry.context(context).is_none());
}

#[test]
fn owned_initial_exec_cannot_preserve_a_replacement_context() {
    let (_fixture, child, mut engine, original, exec, mut session) =
        owned_prearmed_seed_route(true);
    engine
        .retire_loader_contexts(
            ProcessViewId::for_test(0),
            &mut TerminalSelectionHandoffs::new(),
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut Engine::collect_discovery_records,
            &mut PauseClosure::new(true),
        )
        .unwrap();
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let replacement = engine.loader_registry.ids_for_view(ProcessViewId::for_test(0))[0];
    assert_ne!(original, replacement);
    engine
        .revalidate_owned_session_with(&child, &mut session, &mut Engine::collect_discovery_records)
        .unwrap();

    apply_ordinary_batch(&mut engine, &mut session, vec![exec]).unwrap();

    assert_eq!(
        session
            .detached
            .iter()
            .filter(|id| **id == replacement)
            .count(),
        1
    );
    assert!(engine.loader_registry.context(replacement).is_none());
}

#[test]
fn exec_refresh_attaches_provider_exports_before_readiness() {
    let (fixture, view, _module, _pins) = loaded_seed_provider();
    let pid = view.pid();
    let view_id = view.id();
    let mut engine = Engine::empty();
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.ids.set_next(1);
    engine.inputs.module_hints = vec![fixture._dir.path().join("seed-provider.so")];
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let retired = engine.loader_registry.ids_for_view(view_id)[0];
    let mut exec: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exec.kind = DISCOVERY_KIND_EXEC;
    exec.pid_tgid = u64::from(pid) << 32;
    exec.hook_ts_ns = engine.view_table.views[0].admitted_ns();

    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![exec]).unwrap();

    assert!(outcome.required_complete);
    let contexts = engine.loader_registry.ids_for_view(view_id);
    assert_eq!(contexts.len(), 1);
    assert_ne!(contexts[0], retired);
    assert_eq!(session.dynamic_attach_calls.len(), 3);
    let context_case_id = (contexts[0].get() - 1) as u8;
    assert_eq!(
        session
            .dynamic_attach_calls
            .iter()
            .filter(|export| export.abi != HookAbi::Interface)
            .map(|export| export.cookie)
            .collect::<BTreeSet<_>>(),
        [
            export_attach_cookie(
                session.dynamic_attach_calls[0].object.0,
                context_case_id,
                engine.inputs.hooks.id("C_GetFunctionList").unwrap(),
            )
            .unwrap(),
            export_attach_cookie(
                session.dynamic_attach_calls[0].object.0,
                context_case_id,
                engine.inputs.hooks.id("C_GetInterfaceList").unwrap(),
            )
            .unwrap(),
        ]
        .into_iter()
        .collect(),
        "readiness requires all configured exports from the refreshed provider"
    );
}

/// A consumed EXEC still publishes genuine overflow, but retiring its old
/// loader must not forget the rescan owed to this retained provider owner.
/// Owned views never use exploratory polling to recover missing loader hooks.
/// Every queued request names a later record in the overflow batch, so the
/// all-blocked head is genuinely unserviceable and the overflow stays visible.
#[test]
fn overflowing_retained_exec_refresh_rearms_after_queue_capacity_returns() {
    let (fixture, mut engine, mut session) = initial_export_route();
    let pid = engine.view_table.views[0].pid();
    let view_id = engine.view_table.views[0].id();
    let retired = engine.loader_registry.ids_for_view(view_id)[0];
    let scope_dir = tempfile::tempdir().unwrap();
    e06_write_listing(scope_dir.path(), &[pid]);
    engine.inputs.scope = crate::scope::cgroup(scope_dir.path()).unwrap();
    engine.seed_initial_cgroup_views();
    engine.inputs.module_hints = vec![fixture._dir.path().join("seed-provider.so")];
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view_id)
    );
    assert!(!engine.exploratory_evictable(view_id));

    // Model earlier in-scope EXEC arrivals whose discovery requests still
    // occupy the queue; those short-lived generations are absent at this tick.
    let mut pending = PendingViewRetirements::new();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        let earlier_pid = FAKE_PID_FLOOR + offset;
        assert_ne!(earlier_pid, pid, "the owned generation is not queued yet");
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(earlier_pid),
            &mut pending,
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert_eq!(engine.intake.discovery_truncated, 0);

    // The overflow batch names every queued request later, so no service pass
    // is safe and the retained head is refused exactly once, as before.
    let mut overflow_batch = vec![exec_record_for(pid)];
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        overflow_batch.push(exec_record_for(FAKE_PID_FLOOR + offset));
    }
    apply_ordinary_batch(&mut engine, &mut session, overflow_batch).unwrap();

    assert_eq!(engine.intake.discovery_truncated, 1);
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 1);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON),
        "the consumed EXEC overflow stays visible"
    );
    assert!(
        engine.loader_registry.context(retired).is_none(),
        "the old loader retired"
    );
    assert!(
        engine
            .view_table.views
            .iter()
            .any(|view| view.id() == view_id && view.pid() == pid)
    );

    // The first inventory pass can settle absent arrivals. Another accepted
    // EXEC burst keeps the next ordinary batch full: retrying the same owed
    // refresh must neither count another lost record nor stall inventory.
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(FAKE_PID_FLOOR + offset),
            &mut pending,
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(
        engine.refresh_queue.len() < MAX_PENDING_REFRESH,
        "inventory must free capacity while the retained refresh waits"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "the full-queue retry counts no further loss"
    );
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 1);

    // Free capacity after the earlier work settles. No fresh lifecycle event
    // rescues the owner: ordinary later batches must service its owed refresh.
    engine
        .refresh_queue
        .retain_for_test(|queued_pid, _| *queued_pid == pid);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    let contexts = engine.loader_registry.ids_for_view(view_id);
    assert_eq!(
        contexts.len(),
        1,
        "the retained owner must regain a loader context"
    );
    assert_ne!(contexts[0], retired);
    assert_eq!(
        session.dynamic_attach_calls.len(),
        3,
        "all provider exports rearm"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "retrying owed work loses no new record"
    );
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 1);
}

/// H6 slice 1 fixture: a live child mapping a provider that publishes a real
/// static 2.40 function table in its data mappings and getter exports. The
/// ordinary initial scan accepts the same getter targets on every pass. Only
/// the EXEC hint and the scripted link failures are synthetic.
struct TabledSeedProvider {
    child: std::process::Child,
    peers: Vec<std::process::Child>,
    dir: tempfile::TempDir,
}

impl Drop for TabledSeedProvider {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for peer in &mut self.peers {
            let _ = peer.kill();
            let _ = peer.wait();
        }
    }
}
