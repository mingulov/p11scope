
/// Scan fatal settles before exit silence (fix6, hg #2): domain before
/// consequence. Phase 1: a resource-fatal scan error with the target
/// reaped mid-scan seals its counters and propagates typed — never
/// the silent ordinary end. Phase 2 (twin): a per-process scan error
/// in the same window stays silent.
#[test]
fn loader_scan_fatal_after_proven_exit_seals_and_propagates() {
    let (mut fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    let pid = engine.view_table.views[0].pid();
    let ms_before = engine.publish.counters.scan_ms;
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 19,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "fatal exit race marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    engine.loader.fail_loader_scan_result_for_test = true;
    engine.loader.fail_loader_scan_result_reason_for_test =
        Some("scan failed: Too many open files (os error 24)");
    engine.loader.kill_pid_before_loader_scan_for_test = Some(pid);
    let error = engine
        .with_live_frame(|engine| {
            engine
                .service_loader_arm_scans(
                    engine.loader.pending_loader_arm_scans.clone(),
                    &mut session,
                    &mut true,
                    &mut PendingViewRetirements::new(),
                    false,
                )
                .map_err(anyhow::Error::from)
        })
        .expect_err("a fatal scan error propagates even on proven exit");
    let _ = fixture.child.wait();
    assert!(
        format!("{error:#}").contains("observer-fatal[classify_loader_step_error]"),
        "the typed fatal names its site: {error:#}"
    );
    assert_eq!(
        engine.publish.counters.scan_ms,
        ms_before.saturating_add(19),
        "sealed telemetry keeps the partial scan"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| { skip.reason == "fatal exit race marker row" })
            .count(),
        1,
        "sealed rows keep the partial scan exactly once"
    );

    // Twin: per-process scan error, same kill window — silent.
    let (mut fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    let pid = engine.view_table.views[0].pid();
    let ms_before = engine.publish.counters.scan_ms;
    engine.loader.fail_loader_scan_result_for_test = true;
    engine.loader.kill_pid_before_loader_scan_for_test = Some(pid);
    let outcome = engine
        .with_live_frame(|engine| {
            engine
                .service_loader_arm_scans(
                    engine.loader.pending_loader_arm_scans.clone(),
                    &mut session,
                    &mut true,
                    &mut PendingViewRetirements::new(),
                    false,
                )
                .map_err(anyhow::Error::from)
        })
        .expect("a per-process scan error on proven exit stays silent");
    let _ = fixture.child.wait();
    assert!(outcome.required_complete());
    assert_eq!(engine.publish.counters.scan_ms, ms_before, "nothing seals");
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.reason == "the one-shot loader-arm catch-up scan did not complete"
            })
            .count(),
        0,
        "no live-loss gap for a proven exit"
    );
}

/// Proven stale settles before deferral (fix6, hg #3): the frame is
/// spent INSIDE the re-proof (entry side effect), so the pre-proof
/// incomplete check passes and only the Proven arm's ordering decides.
/// The stale discard stays silent — no deferral gap, no sealed
/// counters.
#[test]
fn loader_arm_post_scan_stale_beats_spent_frame_deferral() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    let proven = match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Proven(authority) => authority,
        other => panic!("the live fixture proves: {other:?}"),
    };
    let mut fabricated = proven.clone();
    fabricated.loader_key.inode ^= 1;
    engine.loader.authority_entered_for_test = Some(Box::new(|engine: &mut Engine| {
        engine.frame.frame_deadline_ns = Some(0);
    }));
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 23,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "stale deferral marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    let ms_before = engine.publish.counters.scan_ms;
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let outcome = engine
        .with_live_frame(|engine| {
            engine
                .process_validated_loader_scan(
                    position,
                    key.context,
                    None,
                    Some(fabricated),
                    None,
                    &[],
                    LoaderScanMode::Memory,
                    &mut session,
                    &mut additions,
                    &mut pending_views,
                    None,
                )
                .map_err(anyhow::Error::msg)
        })
        .expect("a stale proof discards silently even with a spent frame");
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::applied(false, true),
        "silent ordinary end, not a deferral"
    );
    assert_eq!(engine.publish.counters.scan_ms, ms_before, "nothing seals");
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.reason == "stale deferral marker row"
                    || skip.reason == "the one-shot loader-arm catch-up scan did not complete"
            })
            .count(),
        0,
        "no deferral gap and no sealed rows for a proven stale proof: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Loader arming ignores unrelated changes (fix6, Devin #1): the
/// attach mutation guard is scoped to this view's loader (the locator
/// re-proof covers exe/interpreter identity). A peer arms with an
/// unrelated pinned object changed.
#[test]
fn loader_arm_ignores_unrelated_pinned_object_change() {
    let (mut fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    let (peer_pid, _) = fixture.spawn_peer("tabled-sibling");
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), peer_pid).unwrap());
    let peer_position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == ProcessViewId::for_test(1))
        .expect("peer view index");
    let _changed = change_unrelated_pinned_object(&mut engine);
    engine
        .arm_loader_for_view(
            peer_position,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let peer_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    assert!(
        engine
            .loader_registry
            .context(peer_context)
            .is_some_and(|context| context.was_attached),
        "the peer loader armed and attached"
    );
}

/// Owned prearm ignores unrelated changes (fix6, Devin #1): the
/// prearm mutation guard is scoped to this child's loader (the
/// executable keeps its own unchanged check).
#[test]
fn owned_prearm_ignores_unrelated_pinned_object_change() {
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
    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let _changed = change_unrelated_pinned_object(&mut engine);
    assert!(matches!(
        engine
            .arm_owned_loader_before_release(
                &child,
                &mut session,
                &mut true,
                &mut PendingViewRetirements::new()
            )
            .unwrap(),
        OwnedLoaderPrearmOutcome::Armed
    ));
}

/// Owned initial-exec ack ignores unrelated changes (fix6, Devin #1):
/// the ack's pin condition is scoped to the prearm loader (the
/// capture-pristine counters stay capture-wide by design). Preview
/// and consume agree.
#[test]
fn owned_initial_ack_ignores_unrelated_pinned_object_change() {
    // Real prearm route: the loader is genuinely pinned (the synthetic
    // retiring-context fixture never pins its loader id, which the old
    // whole-set check passed only vacuously).
    let (_fixture, _child, mut engine, _context, _exec, _session) = owned_prearmed_seed_route(true);
    assert!(
        engine.owned_run.owned_initial_exec.is_some(),
        "the revalidated prearm left an initial exec to acknowledge"
    );
    let _changed = change_unrelated_pinned_object(&mut engine);
    assert!(
        engine.owned_initial_exec_would_acknowledge(ProcessViewId::for_test(0)),
        "the preview acknowledges"
    );
    assert!(
        engine.acknowledge_owned_initial_exec(ProcessViewId::for_test(0)),
        "the acknowledgment consumes"
    );
}

#[test]
fn automatic_exec_loader_arm_catchup_changed_provider_keeps_scan_and_export_work() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let object = engine.publish.modules[0].object;
    let before = engine.publish.plan.active_slot_count();
    assert_eq!(before, 3);
    assert!(
        !engine
            .publish.plan
            .provisional_objects()
            .any(|candidate| candidate == object)
    );
    fixture.grow_function_table();
    let retired = session.detached.clone();
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(outcome.required_complete());
    assert!(engine.publish.plan.active_slot_count() >= 4);
    assert!(engine.publish.modules.iter().any(|module| module.object == object));
    assert!(
        engine
            .publish.plan
            .provisional_objects()
            .any(|candidate| candidate == object)
    );
    assert_eq!(engine.loader_registry.ids_for_view(key.view), [key.context]);
    assert_eq!(session.detached, retired);
    assert_eq!(engine.capture_facts().loader_discovery.hits, 0);
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
}

#[test]
fn automatic_exec_loader_arm_catchup_discards_obsolete_identity_without_scanning() {
    for condition in [
        "absent",
        "tombstoned",
        "mismatched",
        "mapping",
        "ended",
        "refresh",
    ] {
        let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
        let before = engine.loader.loader_memory_scan_attempts;
        let losses = engine.intake.discovery_truncated;
        let retired = session.detached.clone();
        match condition {
            "absent" => engine.view_table.views.clear(),
            "tombstoned" => engine.loader_registry.tombstone(key.context).unwrap(),
            "mismatched" => {
                engine.loader.pending_loader_arm_scans.clear();
                engine
                    .loader.pending_loader_arm_scans
                    .insert(PendingLoaderScanKey {
                        view: key.view,
                        context: LoaderContextId::from_case_id(255),
                    });
            }
            "mapping" => {
                let mut spec = engine
                    .loader_registry
                    .context(key.context)
                    .unwrap()
                    .spec
                    .clone();
                spec.mapping.as_mut().unwrap().start += 4096;
                engine.loader_registry.tombstone(key.context).unwrap();
                engine.loader_registry.remove(key.context).unwrap();
                let prepared = engine.loader_registry.preflight(spec).unwrap();
                let context = engine.loader_registry.prepare(prepared).unwrap();
                engine.loader_registry.mark_attached(context).unwrap();
                engine.loader.pending_loader_arm_scans.clear();
                engine
                    .loader.pending_loader_arm_scans
                    .insert(PendingLoaderScanKey {
                        view: key.view,
                        context,
                    });
            }
            "ended" => {
                fixture.child.kill().unwrap();
                fixture.child.wait().unwrap();
            }
            _ => {
                assert!(
                    engine.request_refresh(engine.view_table.views[0].pid(), crate::attach::monotonic_ns())
                );
            }
        }
        let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
        assert!(outcome.required_complete(), "{condition}");
        assert!(engine.loader.pending_loader_arm_scans.is_empty(), "{condition}");
        assert_eq!(engine.loader.loader_memory_scan_attempts, before, "{condition}");
        assert_eq!(engine.intake.discovery_truncated, losses, "{condition}");
        assert_eq!(session.detached, retired, "{condition}");
    }
}

/// A catch-up whose authority re-proof fails (notably a transient
/// interpreter open that exhausted its bounded retries) records a named
/// skip instead of silently dropping the scan.
#[test]
fn automatic_exec_loader_arm_catchup_authority_failure_records_a_named_skip() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    let before = engine.loader.loader_memory_scan_attempts;
    engine.loader.fail_next_loader_arm_authority = true;
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(engine.loader.loader_memory_scan_attempts, before);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "post-arm provider discovery"
                && skip.reason.contains("authority re-proof")
        }),
        "an authority failure records a named skip, not a silent drop: {:?}",
        engine.publish.counters.object_skips
    );
}

/// A catch-up whose retained view is unreadable without proven exit (the
/// view changed generation but the exit probe withholds proof) records a
/// named skip instead of silently dropping the scan. Twin of the
/// authority-failure skip above, covering the `!still_the_same()` branch.
#[test]
fn automatic_exec_loader_arm_catchup_unreadable_view_records_a_named_skip() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let before = engine.loader.loader_memory_scan_attempts;
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .unwrap();
    assert!(
        !engine.view_table.views[position].still_the_same(),
        "precondition: the reaped child reads stale"
    );
    // Exit unproven: the unreadable branch must record loss, never silence.
    engine
        .loader.pin_probe_script
        .borrow_mut()
        .extend([PinProbeAnswer::Exited(Ok(false))]);
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(engine.loader.loader_memory_scan_attempts, before);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "post-arm provider discovery"
                && skip.reason.contains("retained view was unreadable")
        }),
        "an unreadable view records a named skip, not a silent drop: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "the unreadable branch consumed its scripted exit probe: {:?}",
        engine.loader.pin_probe_script.borrow()
    );
}

#[test]
fn automatic_exec_loader_arm_catchup_defers_without_renewing_or_losing_work() {
    for condition in [
        "closed",
        "frame",
        "budget",
        "queued",
        "protected",
        "terminal",
        "stop",
        "cancel",
    ] {
        let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
        let before = engine.loader.loader_memory_scan_attempts;
        let losses = engine.intake.discovery_truncated;
        match condition {
            "frame" => engine.frame.frame_work_budget_ns = 0,
            "budget" => {
                engine.budget.charge(u64::MAX);
            }
            "protected" => engine.pressure.pressure_protection.block_all = true,
            "terminal" => engine.start_cleanup_only_terminal_journal_for_test(key.context),
            "stop" => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .stop_word = p11scope_ebpf_common::STOP_GATE_STOP
            }
            "cancel" => engine.set_cancel_flag(crate::run::mint_test_stop_token(true)),
            _ => {}
        }
        let used = engine.budget.work_units_count();
        let outcome = service_arm_catchup_only(
            &mut engine,
            &mut session,
            condition != "closed",
            condition == "queued",
        );
        assert!(!outcome.required_complete(), "{condition}");
        assert_eq!(
            engine
                .loader.pending_loader_arm_scans
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [key],
            "{condition}"
        );
        assert_eq!(engine.loader.loader_memory_scan_attempts, before, "{condition}");
        assert_eq!(engine.budget.work_units_count(), used, "{condition}");
        assert_eq!(engine.intake.discovery_truncated, losses, "{condition}");
        engine.settle_terminal_drain();
        assert!(engine.loader.pending_loader_arm_scans.is_empty(), "{condition}");
        assert_eq!(engine.intake.discovery_truncated, losses, "{condition}");
    }
}

#[test]
fn automatic_exec_loader_arm_catchup_is_not_backlog_or_terminal_work() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let before = engine.loader.loader_memory_scan_attempts;
    engine.service_backlog_quantum(&mut session).unwrap();
    let mut collect = Engine::collect_discovery_records;
    engine
        .with_live_frame(|engine| {
            engine.apply_discovery_batch_with(
                &mut session,
                Vec::new(),
                0,
                true,
                true,
                &mut collect,
                None,
            )
        })
        .unwrap();
    assert!(engine.loader.pending_loader_arm_scans.contains(&key));
    assert_eq!(engine.loader.loader_memory_scan_attempts, before);
    engine.settle_frame_deferrals_at_capture_end();
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
}

#[test]
fn automatic_exec_loader_arm_catchup_cut_scan_stays_owed_without_a_partial() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let before = engine.loader.loader_memory_scan_attempts;
    let losses = engine.intake.discovery_truncated;
    engine.loader.loader_arm_scan_after_scan = Some(|engine| {
        engine.budget.charge(u64::MAX);
    });
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(!outcome.required_complete());
    assert_eq!(engine.loader.loader_memory_scan_attempts, before + 1);
    assert_eq!(engine.loader.pending_loader_arm_scans.iter().collect::<Vec<_>>(), [&key]);
    assert_eq!(engine.intake.discovery_truncated, losses);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
            .count(),
        0
    );
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert_eq!(engine.loader.loader_memory_scan_attempts, before + 1);
}

#[test]
fn automatic_exec_loader_arm_catchup_revalidates_after_fallible_scan() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let replacement = fixture.replace_mapped_provider();
    engine.inputs.module_hints.push(replacement.clone());
    let native_before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    engine.loader.loader_arm_scan_after_scan = Some(|engine| {
        let context = engine.loader_registry.ids_for_view(engine.view_table.views[0].id())[0];
        engine.loader_registry.tombstone(context).unwrap();
    });
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(outcome.required_complete());
    assert!(engine.loader_registry.is_tombstoned(key.context));
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.path != replacement)
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls,
        native_before
    );
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
}

#[test]
fn automatic_exec_loader_arm_catchup_real_rt_add_owns_the_single_memory_scan() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let mut add = mapped_loader_record(&mut engine, key.context);
    add.announced_count = 1;
    session.counters.loader_hits = 1;
    let before = engine.loader.loader_memory_scan_attempts;
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, vec![add]))
        .unwrap();
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    assert_eq!(engine.loader.loader_memory_scan_attempts, before);
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
        .unwrap();
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert_eq!(engine.loader.loader_memory_scan_attempts, before + 1);
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert_eq!(engine.capture_facts().loader_discovery.hits, 1);
}

#[test]
fn automatic_exec_loader_arm_catchup_is_owed_under_every_scope_but_not_for_a_prearm() {
    for system in [true, false] {
        let (_fixture, mut engine, mut session, _scope) =
            exec_rearm_global_twin_route(system, false);
        let exec = exec_record_for(engine.view_table.views[0].pid());
        engine
            .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, vec![exec]))
            .unwrap();
        let view = engine.view_table.views[0].id();
        let owed: Vec<_> = engine.loader.pending_loader_arm_scans.iter().collect();
        assert_eq!(owed.len(), 1, "system: {system}");
        assert_eq!(engine.loader_registry.ids_for_view(view), [owed[0].context]);
    }
    let (_fixture, _child, engine, _context, _exec, _session) = owned_prearmed_seed_route(true);
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
}

/// The loader route can replace all static pairs while the matched EXEC's
/// inventory request is still pending. Exercise that same ordinary apply
/// transaction, using production sealing and retained files, before the final
/// ordinary-batch refresh: no test receipt or recovery flag is installed.
fn completed_rearm_route(
    class: u8,
) -> (TabledSeedProvider, Engine, ScriptedSession, DiscoveryRecord) {
    let (mut fixture, mut engine, mut session) = continuity_route();
    fixture.reexec(false);
    let record = continuity_exec_class(&engine, &mut session, class);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.dispatch_lifecycle_record(&mut session, &record, &mut PendingViewRetirements::new());
    let bound = engine.refresh_queue[&pid].clone();
    assert!(bound.exec_binding.is_some());
    assert_eq!(bound.owner, Some(view));
    assert_eq!(engine.view_table.exec_rearm_views[&view], Some(bound.serial));
    let mut recovery = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine
                .publish.modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect(),
            Vec::new(),
        )
        .unwrap();
    assert!(recovery.delta.new.is_empty());
    assert!(recovery.delta.retire.is_empty());
    assert!(recovery.delta.replace.is_empty());
    recovery.delta.replace = recovery.plan.slots.clone();
    let outcome = engine
        .apply_candidate(&mut session, recovery, &mut true, false, &[])
        .unwrap();
    assert!(
        outcome.accepted(),
        "ordinary recovery must publish successfully"
    );
    assert!(outcome.static_failures.is_empty());
    assert_eq!(engine.refresh_queue[&pid], bound);
    assert_eq!(engine.view_table.exec_rearm_views[&view], Some(bound.serial));
    assert!(engine.view_table.views[0].still_the_same());
    let mut pairs = session.pid_continuity.as_ref().unwrap().borrow_mut();
    let times = pairs.current_pair_times(&engine.publish.plan.slots, &engine.publish.pinned);
    assert_eq!(times.len(), engine.publish.plan.active_slot_count());
    assert!(!times.is_empty());
    let breaking = pairs.greatest_break_ns();
    if class == DISCOVERY_EXEC_TASK_REPLACED {
        assert_eq!(breaking, Some(record.hook_ts_ns));
    }
    let empty_start = pairs.fresh_empty_started_ns();
    assert!(times.iter().all(|(_, start, end)| {
        record.hook_ts_ns < *start
            && breaking.is_none_or(|cut| cut < *start)
            && *start < *end
            && *end < empty_start
    }));
    drop(pairs);
    (fixture, engine, session, record)
}

#[test]
fn automatic_exec_completed_rearm_same_request_keeps_fresh_pairs() {
    assert_completed_rearm_same_request_keeps_fresh_pairs(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_same_request_keeps_fresh_pairs() {
    assert_completed_rearm_same_request_keeps_fresh_pairs(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_same_request_keeps_fresh_pairs(recovered_class: u8) {
    let (_fixture, mut engine, mut session, _record) = completed_rearm_route(recovered_class);
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let bound = engine.refresh_queue[&pid].clone();
    let candidate = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine
                .publish.modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect(),
            Vec::new(),
        )
        .unwrap();
    assert!(candidate.delta.new.is_empty());
    assert!(candidate.delta.replace.is_empty());
    assert!(candidate.delta.retire.is_empty());
    assert!(
        session
            .prepare_preservation(
                bound.exec_binding.as_ref().unwrap(),
                &engine.view_table.views[0],
                bound.serial,
                &candidate.plan.slots,
                &[],
                &candidate.pinned,
            )
            .is_none(),
        "a completed post-EXEC recovery is not a pre-EXEC preservation"
    );
    let before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    let native_before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    let detach_before = session
        .detached_slot_indices
        .iter()
        .filter(|slots| !slots.is_empty())
        .count();
    let history = engine.publish.capture_facts.history.clone();
    let gap_before = session.physical_gap_summary();
    assert!(gap_before.episodes > 0 && !gap_before.open);
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(outcome.required_complete);
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(!engine.view_table.exec_rearm_views.contains_key(&view));
    assert_eq!(engine.publish.capture_facts.history.modules, history.modules);
    assert_eq!(engine.publish.capture_facts.history.decoded, history.decoded);
    assert_eq!(
        session
            .detached_slot_indices
            .iter()
            .filter(|slots| !slots.is_empty())
            .count(),
        detach_before,
        "the same request must not detach pairs already recovered after its EXEC",
    );
    let pairs = session.pid_continuity.as_ref().unwrap().borrow();
    assert_eq!(pairs.native_attach_calls, native_before);
    assert_eq!(pairs.identities(), before);
    assert_eq!(pairs.gap_summary(), gap_before);
}

fn carried_completed_rearm(engine: &mut Engine, session: &mut ScriptedSession) -> LiveCandidate {
    let mut candidate = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine
                .publish.modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect(),
            Vec::new(),
        )
        .unwrap();
    let view = engine.view_table.views[0].id();
    let serial = engine.refresh_queue[&engine.view_table.views[0].pid()].serial;
    let prepared = engine
        .prepare_exec_rearm(session, view, serial, &candidate)
        .unwrap();
    assert!(prepared.preservation.is_none());
    assert!(
        prepared.completed.is_some(),
        "proof must come from production pair preparation"
    );
    assert!(engine.consume_exec_rearm(&mut candidate, prepared));
    assert_eq!(candidate.exec_completions.len(), 1);
    assert!(candidate.delta.new.is_empty());
    assert!(candidate.delta.replace.is_empty());
    assert!(candidate.delta.retire.is_empty());
    candidate
}

#[test]
fn automatic_exec_completed_rearm_revalidates_after_fallible_preflight() {
    assert_completed_rearm_revalidates_after_fallible_preflight(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_revalidates_after_fallible_preflight() {
    assert_completed_rearm_revalidates_after_fallible_preflight(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_revalidates_after_fallible_preflight(recovered_class: u8) {
    for case in 0..10 {
        let (_fixture, mut engine, mut session, _record) = completed_rearm_route(recovered_class);
        let token = crate::run::mint_test_stop_token(false);
        let cancel = token.clone_inner();
        engine.set_cancel_flag(token);
        let candidate = carried_completed_rearm(&mut engine, &mut session);
        let before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        let calls = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls;
        let request = engine.refresh_queue[&engine.view_table.views[0].pid()].clone();
        let change = match case {
            0 => crate::attach::PreflightChange::Producer,
            1 => crate::attach::PreflightChange::Observation,
            2 => crate::attach::PreflightChange::Health,
            3 => crate::attach::PreflightChange::Registration,
            4 => crate::attach::PreflightChange::Stop,
            5 => crate::attach::PreflightChange::Clock,
            6 => crate::attach::PreflightChange::Terminal,
            7 => crate::attach::PreflightChange::Cancel(cancel),
            8 => crate::attach::PreflightChange::ProducersDetached,
            _ => crate::attach::PreflightChange::Exit(engine.view_table.views[0].pid()),
        };
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow_mut()
            .preflight_change = Some(change);
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .unwrap();
        assert!(outcome.refused(), "case {case}");
        assert_eq!(
            engine.refresh_queue[&engine.view_table.views[0].pid()],
            request,
            "case {case}"
        );
        assert_eq!(
            engine.view_table.exec_rearm_views[&engine.view_table.views[0].id()],
            Some(request.serial)
        );
        let pairs = session.pid_continuity.as_ref().unwrap().borrow();
        assert_eq!(pairs.native_attach_calls, calls, "case {case}");
        assert_eq!(pairs.identities(), before, "case {case}");
    }
}

#[test]
fn automatic_exec_completed_rearm_health_fault_and_missing_identity_refuse() {
    assert_completed_rearm_health_fault_and_missing_identity_refuse(
        DISCOVERY_EXEC_SAME_TASK_CANDIDATE,
    );
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_health_fault_and_missing_identity_refuse() {
    assert_completed_rearm_health_fault_and_missing_identity_refuse(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_health_fault_and_missing_identity_refuse(recovered_class: u8) {
    for case in 0..8 {
        let (_fixture, engine, mut session, _record) = completed_rearm_route(recovered_class);
        let request = &engine.refresh_queue[&engine.view_table.views[0].pid()];
        {
            let mut pairs = session.pid_continuity.as_ref().unwrap().borrow_mut();
            match case {
                0 => pairs.forget_retained_target(engine.publish.plan.slots[0].index),
                1 => pairs.invalidate_generations(),
                2 => pairs.owner = Err(crate::attach::PidContinuityRefusal::Unavailable),
                3 => pairs.loss = Err(crate::attach::PidContinuityRefusal::Loss),
                4 => pairs.loss = Ok(vec![1]),
                5 => pairs.raw_fault(),
                6 => pairs.stop_word = p11scope_ebpf_common::STOP_GATE_STOP | 2,
                _ => pairs.producers_detached = true,
            }
        }
        assert!(
            session
                .prepare_completed_rearm(
                    request.exec_binding.as_ref().unwrap(),
                    &engine.view_table.views[0],
                    request.serial,
                    &engine.publish.plan.slots,
                    &[],
                    &engine.publish.pinned,
                )
                .is_none(),
            "case {case}"
        );
    }
}
