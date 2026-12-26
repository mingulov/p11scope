
/// The publication-deferral equivalence twin. Two identical loader-planning
/// engines — one deferring per-commit publication, one forced onto full
/// publication — run the same adversarial script: stationary hits on a
/// spill-free pair (which defer) and a spilling pair (whose stale cache
/// must publish), fresh-derivation misses with empty and nonempty deltas
/// (which publish their rebuilt fields), loader-pin folds, a retirement,
/// a staged transaction, an unresolvable merge, a scan-gap skip, records
/// queued mid-batch, an answered scan gap in the counters (which publishes
/// via the revision leg), and a
/// selection loss between stationary arms (which publishes the same
/// way). Every step must leave identical published state; merge/project
/// counts pin whether the step's gate fired, so neither a stuck-open nor
/// a stuck-shut gate can pass quietly.
#[test]
fn publish_deferral_matches_full_publication_step_for_step() {
    // Applies one loader candidate per engine, pins both engines' merge
    // and project deltas, and compares outcomes plus full published state.
    // Merge and project deltas split: staged publications merge without
    // projecting.
    let apply_both = |fixture: &LoaderPlanningFixture,
                      deferred: &mut Engine,
                      full: &mut Engine,
                      deferred_counts: &mut (u64, u64),
                      full_counts: &mut (u64, u64),
                      deferred_merge: u64,
                      deferred_project: u64,
                      full_merge: u64,
                      full_project: u64| {
        let (candidate, _) = fixture.candidate(deferred, false);
        let (full_candidate, _) = fixture.candidate(full, false);
        let outcome = apply_loader_planning_candidate(deferred, candidate);
        let full_outcome = apply_loader_planning_candidate(full, full_candidate);
        assert_eq!(outcome.changed, full_outcome.changed);
        assert_eq!(outcome.disposition, full_outcome.disposition);
        assert_publish_deferral_evidence_equal(deferred, full);
        assert_eq!(
            publish_operation_counts(deferred),
            (
                deferred_counts.0 + deferred_merge,
                deferred_counts.1 + deferred_project
            ),
            "deferred-engine merge/project delta"
        );
        assert_eq!(
            publish_operation_counts(full),
            (full_counts.0 + full_merge, full_counts.1 + full_project),
            "full-engine merge/project delta pins the kill switch"
        );
        *deferred_counts = publish_operation_counts(deferred);
        *full_counts = publish_operation_counts(full);
    };
    // Steps 1-2: stationary hits on a spill-free pair. Both defer; the
    // second proves the reseed chain survives deferral.
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    for _ in 0..2 {
        apply_both(
            &fixture,
            &mut deferred,
            &mut full,
            &mut deferred_counts,
            &mut full_counts,
            0,
            0,
            1,
            1,
        );
    }
    // Step 3: a fresh-derivation miss publishes even with an empty delta:
    // the derivation rebuilds synced plan fields that must be re-synced.
    let fixture = LoaderPlanningFixture::new();
    let mut deferred = fixture.cold_engine();
    let mut full = fixture.cold_engine();
    full.set_disable_publish_deferral_for_test(true);
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        1,
        1,
        1,
        1,
    );
    // Step 4: a miss with a nonempty delta carries no proof and refuses
    // identically on both engines before finalizing.
    let fixture = LoaderPlanningFixture::new();
    let mut deferred = fixture.cold_engine();
    let mut full = fixture.cold_engine();
    full.set_disable_publish_deferral_for_test(true);
    // The late module's backing file is written once and its scan pins
    // cloned per engine: a second write would bump ctime and the pins'
    // identity (ino/size/ctime) would genuinely differ between engines.
    let late_path = fixture.dir.path().join("late.so");
    let _late_file = overlay_backing_file(&fixture.dir, "late.so");
    let mut late_module = overlay_module(overlay_key(230));
    late_module.path = late_path.display().to_string();
    late_module.tables[0].entries = overlay_entries(&late_module, first_offsets(3));
    let mut late_pins = crate::discovery::identity::test_fixture::real_scan_pin(
        &late_path,
        Some(late_module.key),
        231,
        OVERLAY_SHA,
    );
    own_all_raws(&mut late_pins);
    for engine in [&mut deferred, &mut full] {
        assert!(engine.publish.pinned.absorb(late_pins.clone()).is_empty());
        let (mut bound, skips) =
            bind_scanned_modules(std::slice::from_ref(&late_module), &mut engine.publish.pinned);
        assert!(skips.is_empty());
        engine.publish.modules.append(&mut bound);
    }
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    // The late module refuses on both engines before finalizing: no proof
    // is attached, and neither side publishes. Pin the gate input plus
    // the identical refusal.
    for full_side in [false, true] {
        let (engine, counts) = if full_side {
            (&mut full, &mut full_counts)
        } else {
            (&mut deferred, &mut deferred_counts)
        };
        let (candidate, _) = fixture.candidate(engine, false);
        assert!(
            candidate.loader_plan_proof.is_none(),
            "a nonempty delta carries no proof (full_side={full_side})"
        );
        let mut additions_allowed = true;
        let outcome = engine
            .apply_candidate(
                &mut ScriptedSession::default(),
                candidate,
                &mut additions_allowed,
                false,
                &[],
            )
            .unwrap();
        assert_eq!(
            outcome.disposition,
            ApplyDisposition::Refused,
            "the unplanned module refuses (full_side={full_side})"
        );
        assert_eq!(
            publish_operation_counts(engine),
            (counts.0, counts.1),
            "a refusal publishes on neither side (full_side={full_side})"
        );
    }
    assert_publish_deferral_evidence_equal(&deferred, &full);
    // Step 5: loader-pin folds take the miss path, so both engines fold
    // identically and publish: only the cached path defers.
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let (base, provider_module, provider, _) = engine_with_overlay(104);
    // The folding loader pins are built once and cloned per engine so both
    // engines fold identical pin stores.
    let mut loader_module = overlay_module(overlay_key(102));
    loader_module.tables.clear();
    loader_module.exports.clear();
    // The loader that is known already, seen from another container.
    let mut base_loader_pins = overlay_view_pin(&loader_module, 999, "ffffffff", 1, true);
    own_all_raws(&mut base_loader_pins);
    let pair = || {
        let mut engine = Engine::empty();
        engine.publish.plan = base.publish.plan.clone();
        engine.publish.pinned = base.publish.pinned.clone();
        engine.publish.modules = base.publish.modules.clone();
        engine
            .view_table.views
            .push(ProcessView::open(provider_module.view, std::process::id()).unwrap());
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        engine.publish_current_capture_facts().unwrap();
        let settled = engine
            .live_candidate(
                engine.publish.pinned.clone(),
                vec![provider_module.clone()],
                Vec::new(),
            )
            .unwrap();
        apply_loader_planning_candidate(&mut engine, settled);
        fixture.warm(&mut engine);
        engine
            .view_table.views
            .push(ProcessView::open(loader_module.view, std::process::id()).unwrap());
        let mut loader_pins = base_loader_pins.clone();
        let (_, skips) =
            bind_scanned_modules(std::slice::from_ref(&loader_module), &mut loader_pins);
        assert!(skips.is_empty());
        let local_loader = loader_pins
            .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
            .unwrap();
        (engine, loader_pins, local_loader)
    };
    let (mut deferred, loader_pins, local_loader) = pair();
    let (mut full, full_loader_pins, full_local_loader) = pair();
    full.set_disable_publish_deferral_for_test(true);
    let deferred_counts = publish_operation_counts(&deferred);
    let full_counts = publish_operation_counts(&full);
    let (candidate, loader) = deferred
        .loader_candidate(
            loader_module.view,
            &loader_module,
            &loader_pins,
            local_loader,
            Vec::new(),
        )
        .unwrap();
    let (full_candidate, full_loader) = full
        .loader_candidate(
            loader_module.view,
            &loader_module,
            &full_loader_pins,
            full_local_loader,
            Vec::new(),
        )
        .unwrap();
    let loader = loader.expect("the miss path restores the exact loader pin");
    let full_loader = full_loader.expect("the full path restores it too");
    assert_ne!(loader, provider);
    assert_ne!(full_loader, provider);
    let outcome = apply_loader_planning_candidate(&mut deferred, candidate);
    let full_outcome = apply_loader_planning_candidate(&mut full, full_candidate);
    assert_eq!(outcome.changed, full_outcome.changed);
    assert_eq!(outcome.disposition, full_outcome.disposition);
    assert_publish_deferral_evidence_equal(&deferred, &full);
    assert_eq!(
        publish_operation_counts(&deferred),
        (deferred_counts.0 + 1, deferred_counts.1 + 1),
        "the folding miss republishes its rebuilt fields"
    );
    assert_eq!(
        publish_operation_counts(&full),
        (full_counts.0 + 1, full_counts.1 + 1),
        "the full engine merges"
    );
    let_kernel_say_for_test(ScriptedAnswer::Apart);
    // Step 5b: a spilling pair's hits publish: the reseeded cache carries
    // the pre-sync plan, so the identity gate holds the merge open.
    let fixture = LoaderPlanningFixture::new();
    let mut deferred = fixture.engine();
    let mut full = fixture.engine();
    full.set_disable_publish_deferral_for_test(true);
    for engine in [&deferred, &full] {
        let cache = engine.publish.loader_plan_cache.as_ref().unwrap();
        assert_eq!(cache.plan.surfaces.len(), 2);
        assert_eq!(engine.publish.plan.surfaces.len(), 3);
    }
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        1,
        1,
        1,
        1,
    );
    // Step 6: an admission-time retirement publishes on neither side:
    // the dead view is stale before mutation, so both engines take the
    // identical early return with no merge. (Finalize-time retirement —
    // a view dying mid-apply — is unreachable in-harness: admission and
    // finalize read the same liveness and admission-stale views are
    // pruned from the candidate before finalize. The gate's stale-view
    // guard still holds the merge open for that production TOCTOU.)
    let fixture = LoaderPlanningFixture::new();
    let mut deferred = fixture.engine();
    let mut full = fixture.engine();
    full.set_disable_publish_deferral_for_test(true);
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    for engine in [&mut deferred, &mut full] {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(100), child.pid()).unwrap());
    }
    child.close();

    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    for full_side in [false, true] {
        let (engine, counts) = if full_side {
            (&mut full, &mut full_counts)
        } else {
            (&mut deferred, &mut deferred_counts)
        };
        let (candidate, _) = engine
            .loader_candidate(
                ProcessViewId::for_test(100),
                &fixture.loader,
                &fixture.loader_pins,
                fixture.local_loader,
                Vec::new(),
            )
            .unwrap();
        let mut additions_allowed = true;
        let outcome = engine
            .apply_candidate(
                &mut ScriptedSession::default(),
                candidate,
                &mut additions_allowed,
                false,
                &[],
            )
            .unwrap();
        assert!(
            !outcome.stale_views.is_empty(),
            "the dead view retires (full_side={full_side})"
        );
        assert_eq!(
            publish_operation_counts(engine),
            (counts.0, counts.1),
            "an admission-time retirement publishes on neither side (full_side={full_side})"
        );
        *counts = publish_operation_counts(engine);
    }
    assert_publish_deferral_evidence_equal(&deferred, &full);
    // Step 7: a staged transaction publishes on both: the merge stages.
    let fixture = LoaderPlanningFixture::new();
    let mut deferred = fixture.engine();
    let mut full = fixture.engine();
    full.set_disable_publish_deferral_for_test(true);
    deferred.publish.capture_facts.begin_stage().unwrap();
    full.publish.capture_facts.begin_stage().unwrap();
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        1,
        0,
        1,
        0,
    );
    for engine in [&deferred, &full] {
        assert!(engine.publish.capture_facts.staged.is_some());
    }
    assert_publish_deferral_history_equal(
        deferred.publish.capture_facts.staged.as_ref().unwrap(),
        full.publish.capture_facts.staged.as_ref().unwrap(),
    );
    deferred.publish.capture_facts.rollback_stage();
    full.publish.capture_facts.rollback_stage();
    assert_publish_deferral_evidence_equal(&deferred, &full);
    // Step 8: unresolvable merge inputs refuse identically on both: the
    // preflight (which runs the same resolve checks as the gate) rejects
    // before mutation, so neither side merges. The gate's own resolve
    // check still holds the merge open past any commit-time input change.
    let fixture = LoaderPlanningFixture::new();
    let mut deferred = fixture.engine();
    let mut full = fixture.engine();
    full.set_disable_publish_deferral_for_test(true);
    deferred.inputs.manifest_ordinals.push(0);
    full.inputs.manifest_ordinals.push(0);
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    for full_side in [false, true] {
        let (engine, counts) = if full_side {
            (&mut full, &mut full_counts)
        } else {
            (&mut deferred, &mut deferred_counts)
        };
        let (candidate, _) = fixture.candidate(engine, false);
        let mut additions_allowed = true;
        let error = engine
            .apply_candidate(
                &mut ScriptedSession::default(),
                candidate,
                &mut additions_allowed,
                false,
                &[],
            )
            .err()
            .expect("unresolvable inputs refuse (full_side={full_side})");
        assert!(
            format!("{error:#}").contains("source ordinals"),
            "identical refusal text (full_side={full_side}): {error:#}"
        );
        assert_eq!(
            publish_operation_counts(engine),
            (counts.0, counts.1),
            "a pre-mutation refusal merges on neither side (full_side={full_side})"
        );
        *counts = publish_operation_counts(engine);
    }
    assert_publish_deferral_evidence_equal(&deferred, &full);
    // Step 9: a scan-gap skip publishes once, then defers: the first
    // arm's recording changes the skip list, the second finds it settled.
    // The pair is spill-free, so the second arm's derivation reproduces
    // the committed plan and defers without a cache hit.
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    for engine in [&mut deferred, &mut full] {
        engine.publish.counters.object_skips.push(Skipped {
            subject: "ghost.so".to_string(),
            reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.to_string(),
        });
    }
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    for (deferred_merge, deferred_project) in [(1, 1), (0, 0)] {
        apply_both(
            &fixture,
            &mut deferred,
            &mut full,
            &mut deferred_counts,
            &mut full_counts,
            deferred_merge,
            deferred_project,
            1,
            1,
        );
    }
    // Step 10: an arm defers first, then records queue and drain on the
    // deferred history: pending records neither disturb the gate nor
    // observe the skipped merge.
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        0,
        0,
        1,
        1,
    );
    // Queued directly: only the batch driver parks into the pending
    // queue, so a direct dispatch would consume instead of queueing.
    for engine in [&mut deferred, &mut full] {
        for offset in 0..4u32 {
            engine
                .intake.pending_discovery_records
                .push(QueuedDiscoveryRecord {
                    record: exec_record_for(FAKE_PID_FLOOR + offset),
                    terminal_owner: None,
                    terminal_exports: Vec::new(),
                });
        }
        assert!(!engine.intake.pending_discovery_records.is_empty());
    }
    assert_publish_deferral_evidence_equal(&deferred, &full);
    for engine in [&mut deferred, &mut full] {
        let mut queued = std::mem::take(&mut engine.intake.pending_discovery_records);
        let mut collect = Engine::collect_discovery_records;
        engine
            .process_discovery_records(
                &mut ScriptedSession::default(),
                &mut queued,
                &mut PendingViewRetirements::new(),
                &mut true,
                &mut collect,
                &mut PauseClosure::new(true),
            )
            .unwrap();
        assert!(queued.is_empty(), "the queued records fully dispatch");
    }
    assert_publish_deferral_evidence_equal(&deferred, &full);
    // Step 11: an answered counter publishes on both via the revision
    // leg: the scan gap names an attached path, so the finalize fold
    // drops it and plan identity holds — but the push dirtied the
    // revision (as production pushes do). Pin the dirty explicitly: a bare
    // counter push without it would be an unfaithful fixture.
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    for engine in [&mut deferred, &mut full] {
        let subject = engine.publish.plan.modules[0].path.clone();
        assert!(
            !engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.subject == subject),
            "the answered gap is a new counter"
        );
        engine.publish.counters.object_skips.push(Skipped {
            subject,
            reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.to_string(),
        });
        engine.note_facts_mutated();
    }
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        1,
        1,
        1,
        1,
    );
    // Step 12: selection recording between stationary arms publishes on
    // both via the revision leg: the loss lands in history without
    // touching the plan, so only the dirty routes around the gate.
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        0,
        0,
        1,
        1,
    );
    for engine in [&mut deferred, &mut full] {
        engine.record_selection_loss("twin selection loss");
    }
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        1,
        1,
        1,
        1,
    );
    // Step 13: a pre-arm watch transition between stationary arms publishes
    // on both. The merge renders watches, and the transition path
    // re-renders discovery directly without dirtying the facts revision,
    // so a deferred commit would leave the stored history watch stale
    // while the full engine merges the ended watch. Watch presence denies
    // the proof; both sides merge.
    use crate::prearm_module::PrearmWatch;
    use crate::render::PrearmWatchEnd;
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    let module = deferred.publish.plan.modules[0].clone();
    assert_eq!(module.object, full.publish.plan.modules[0].object);
    for engine in [&mut deferred, &mut full] {
        engine
            .prearm_watch.prearm
            .install_watch_for_test(module.object, PrearmWatch::new(BTreeSet::new()));
        assert!(engine.has_prearm_watches());
        // Converge both histories on the live watch render first, so the
        // step below twins the transition, not watch creation.
        engine.publish_current_capture_facts().unwrap();
        let live = engine.publish.capture_facts.history.modules[&module.id]
            .watch
            .expect("the merge renders the live watch");
        assert_eq!(live.ended_by, None);
    }
    // The production scope-end driver: ends every watch and re-renders
    // the discovery records. A fixed instant keeps both sides identical.
    for engine in [&mut deferred, &mut full] {
        engine.end_prearm_watches_at(PrearmWatchEnd::ScopeEnd, Some(9_000));
    }
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        1,
        1,
        1,
        1,
    );
    // Non-vacuity: the ended watch actually landed in merged history.
    for engine in [&deferred, &full] {
        let ended = engine.publish.capture_facts.history.modules[&module.id]
            .watch
            .as_ref()
            .expect("history renders the ended watch");
        assert_eq!(ended.ended_by, Some(PrearmWatchEnd::ScopeEnd));
        assert_eq!(ended.until_ns, Some(9_000));
    }
    // Step 14: without the attach mutation the gate's new-targets conjunct
    // denies deferral on both: the cleaned candidate publishes identically.
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    let deferred_counts = publish_operation_counts(&deferred);
    let full_counts = publish_operation_counts(&full);
    let mut outcomes = Vec::new();
    for engine in [&mut deferred, &mut full] {
        let (candidate, _) = fixture.candidate(engine, false);
        assert!(
            candidate.loader_plan_proof.is_some(),
            "stationary inputs still prove without the attach mutation"
        );
        let mut additions_allowed = false;
        outcomes.push(
            engine
                .apply_candidate(
                    &mut ScriptedSession::default(),
                    candidate,
                    &mut additions_allowed,
                    false,
                    &[],
                )
                .unwrap(),
        );
    }
    assert_eq!(outcomes[0].changed, outcomes[1].changed);
    assert_eq!(outcomes[0].disposition, outcomes[1].disposition);
    assert_publish_deferral_evidence_equal(&deferred, &full);
    assert_publish_deferral_cache_equal(&deferred, &full);
    assert_eq!(
        publish_operation_counts(&deferred),
        (deferred_counts.0 + 1, deferred_counts.1 + 1),
    );
    assert_eq!(
        publish_operation_counts(&full),
        (full_counts.0 + 1, full_counts.1 + 1),
    );
    // Step 15: a converged manifest fallback denies the proof on both: the
    // fallback conjunct, not leg 1 (the revision is clean), forces the
    // publish. The proof binds a real plan module with no required tables
    // or targets, so the rebuild preserves it (an unbound proof would be
    // invalidated with its own re-projection instead).
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    for engine in [&mut deferred, &mut full] {
        let module = engine.publish.plan.modules[0].object;
        assert!(
            engine
                .publish.plan
                .modules
                .iter()
                .filter(|m| m.object == module)
                .count()
                == 1,
            "the proof module is unique in the plan"
        );
        engine.publish.counters.manifest_fallbacks.push(ManifestFallback {
            manifest: 0,
            object: 0,
            reason: ManifestStaleReason::IdentityMismatch,
            replacement: engine.publish.modules[0].object,
            proof: BoundFallbackProof {
                module,
                tables: Vec::new(),
                required_targets: BTreeMap::new(),
            },
        });
        engine.publish_current_capture_facts().unwrap();
    }
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        1,
        1,
        1,
        1,
    );
    for engine in [&deferred, &full] {
        assert_eq!(
            engine.publish.counters.manifest_fallbacks.len(),
            1,
            "the bound fallback survives the rebuild (no invalidation path)"
        );
    }
    // Step 16: pressure selection is transparent to the twin: this tree's
    // stationary check has no pressure inputs, so the proof still attaches
    // and both sides defer identically over the selected state.
    let fixture = LoaderPlanningFixture::new();
    let (mut deferred, mut full) = clean_deferral_pair(&fixture);
    for engine in [&mut deferred, &mut full] {
        engine.pressure.pressure_selected = Some(PressureSelection {
            pid: 4242,
            serial: 7,
        });
    }
    let mut deferred_counts = publish_operation_counts(&deferred);
    let mut full_counts = publish_operation_counts(&full);
    apply_both(
        &fixture,
        &mut deferred,
        &mut full,
        &mut deferred_counts,
        &mut full_counts,
        0,
        0,
        1,
        1,
    );
}

#[test]
fn loader_pin_reuse_falls_back_when_old_pin_source_authority_changes() {
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let fixture = LoaderPlanningFixture::new();
    // Minor 6 shares this existing manifest fixture's mount identity 7.
    let (mut engine, raw, provider, _) = engine_with_overlay(6);
    for view in [raw.view, fixture.loader.view] {
        engine
            .view_table.views
            .push(ProcessView::open(view, std::process::id()).unwrap());
    }
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    let settled = engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw.clone()], Vec::new())
        .unwrap();
    apply_loader_planning_candidate(&mut engine, settled);
    fixture.warm(&mut engine);
    let old_plan = engine.publish.plan.clone();
    let held_fd = engine.publish.pinned.file_for(provider).unwrap().as_raw_fd();
    assert_eq!(engine.publish.pinned.sources(provider), ["scan"]);
    let mut incoming = fixture.loader_pins.clone();
    assert!(
        incoming
            .absorb(crate::discovery::identity::test_fixture::manifest_pin(
                raw.key,
                OVERLAY_SHA,
                1,
            ))
            .is_empty()
    );
    let before = loader_planning_operation_counts(&engine);
    let (candidate, loader) = engine
        .loader_candidate(
            fixture.loader.view,
            &fixture.loader,
            &incoming,
            fixture.local_loader,
            Vec::new(),
        )
        .unwrap();
    assert!(loader.is_some());
    assert_eq!(candidate.plan, old_plan);
    assert_eq!(candidate.pinned.sources(provider), ["scan", "manifest"]);
    assert_eq!(
        candidate.pinned.file_for(provider).unwrap().as_raw_fd(),
        held_fd
    );
    apply_loader_planning_candidate(&mut engine, candidate);
    assert_eq!(engine.publish.plan, old_plan);
    assert_eq!(
        engine.publish.discovery.modules[0].objects[0].sources,
        ["scan", "manifest"]
    );
    assert_eq!(
        loader_planning_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
}

#[test]
fn loader_pin_reuse_falls_back_for_unsettled_or_invalid_inputs() {
    let fixture = LoaderPlanningFixture::new();
    for input in [
        "staged",
        "partial",
        "scan",
        "corroboration",
        "fallback",
        "selection",
    ] {
        let mut engine = fixture.engine();
        match input {
            "staged" => engine.publish.capture_facts.begin_stage().unwrap(),
            "partial" => engine.mark_partial("loader reuse control", "unpublished later gap"),
            "scan" => {
                engine.absorb_scan_counters(DiscoveryCounters {
                    scan_ms: 19,
                    ..DiscoveryCounters::default()
                });
            }
            "corroboration" => {
                engine
                    .publish.counters
                    .corroboration
                    .push(([PinnedObjectId(u32::MAX)].into_iter().collect(), "agreed"));
                engine.publish_current_capture_facts().unwrap();
            }
            "fallback" => {
                engine.publish.counters.manifest_fallbacks.push(ManifestFallback {
                    manifest: 0,
                    object: 0,
                    reason: ManifestStaleReason::IdentityMismatch,
                    replacement: engine.publish.modules[0].object,
                    proof: BoundFallbackProof {
                        module: PinnedObjectId(u32::MAX),
                        tables: Vec::new(),
                        required_targets: BTreeMap::new(),
                    },
                });
                engine.publish_current_capture_facts().unwrap();
            }
            "selection" => {
                add_published_loader_planning_state(&mut engine);
                let (mut key, table) = engine.selection.selection_tables.pop_first().unwrap();
                key.view = ProcessViewId::for_test(u32::MAX);
                engine.selection.selection_tables.insert(key, table);
                engine.publish_current_capture_facts().unwrap();
            }
            _ => unreachable!(),
        }
        let before = loader_planning_operation_counts(&engine);
        let (candidate, _) = fixture.candidate(&mut engine, false);
        assert_eq!(
            loader_planning_operation_counts(&engine),
            (before.0 + 1, before.1 + 1),
            "{input}"
        );
        apply_loader_planning_candidate(&mut engine, candidate);
        assert_eq!(engine.publish.plan.active_slot_count(), 6);
        assert_eq!(
            engine.intake.discovery_truncated, 1,
            "only the fixture's historical refusal"
        );
        match input {
            "staged" => {
                assert!(engine.publish.capture_facts.staged.is_some());
                assert!(engine.publish.loader_plan_cache.is_none());
                engine.publish.capture_facts.rollback_stage();
            }
            "partial" => assert!(
                engine
                    .publish.plan
                    .skipped
                    .iter()
                    .any(|skip| skip.reason == "unpublished later gap")
            ),
            "scan" => assert_eq!(engine.publish.discovery.scan_ms, 19),
            "corroboration" => assert!(engine.publish.counters.corroboration.is_empty()),
            "fallback" => assert!(engine.publish.counters.manifest_fallbacks.is_empty()),
            "selection" => assert!(engine.selection.selection_tables.is_empty()),
            _ => unreachable!(),
        }
    }
}
