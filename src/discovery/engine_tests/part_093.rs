
/// Catch-up apply refusal (fix2): the apply stage refuses a live target
/// (forced preflight failure). The service degrades to the counted
/// catch-up gap and returns Ok (never fatal); a later live catch-up
/// still succeeds.
#[test]
fn loader_arm_catchup_apply_refused_is_gap_not_fatal() {
    let (mut fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    engine.apply_knobs.fail_next_apply_for_test = true;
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
        .expect("an apply refusal degrades to a gap, never fatal");
    assert!(!outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
            .count(),
        1,
        "the typed catch-up gap record (exact equality)"
    );
    // Later live catch-up still succeeds (force consumed).
    let (peer_pid, _) = fixture.spawn_peer("tabled-sibling");
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), peer_pid).unwrap());
    let peer_position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == ProcessViewId::for_test(1))
        .expect("peer view index");
    engine
        .arm_loader_for_view(
            peer_position,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let peer_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    let peer_key = PendingLoaderScanKey {
        view: ProcessViewId::for_test(1),
        context: peer_context,
    };
    engine.loader.pending_loader_arm_scans.insert(peer_key);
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
        .unwrap();
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert!(outcome.required_complete());
}

/// Observer-wide injection (fix2): an internal candidate-construction
/// failure inside per-process work stays typed fatal (never degrades to
/// a gap). The site travels in the typed error for triage. Uses an
/// unmarked build error (fail-closed default); marked target failures gap
/// (see the classifier unit tests and the apply-refused test).
#[test]
fn loader_candidate_internal_failure_stays_typed_fatal_with_site() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    engine.publish.fail_next_live_candidate_for_test = true;
    engine.publish.fail_next_live_candidate_reason_for_test =
        Some("admission policy changed during capture");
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
        .expect_err("an internal candidate failure stays fatal");
    assert!(
        format!("{error:#}").contains("observer-fatal[classify_loader_step_error]"),
        "the typed fatal names its site: {error:#}"
    );
    assert!(
        format!("{error:#}").contains("CandidateBuild"),
        "the typed fatal names its helper: {error:#}"
    );
}

/// Catch-up scan error after partial work (fix3, Devin #1): the scan ran
/// (counters collected) then hit a hard per-process error. The partial
/// evidence is kept and recorded (telemetry merged, skip rows filed) and
/// only the rest gaps; the capture continues and a later live catch-up
/// still succeeds.
#[test]
fn loader_catchup_scan_error_keeps_partial_rows_and_gaps_rest() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let ms_before = engine.publish.counters.scan_ms;
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 7,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "test partial skip row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    engine.loader.fail_loader_scan_result_for_test = true;
    engine.loader.fail_loader_scan_result_reason_for_test =
        Some("process generation exited during discovery");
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
        .expect("a mid-scan catch-up error gaps, never fails");
    assert!(!outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    // Kept: the partial scan's telemetry and rows are recorded.
    assert_eq!(
        engine.publish.counters.scan_ms,
        ms_before.saturating_add(7),
        "partial scan telemetry is merged, never dropped"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader memory discovery" && skip.reason == "test partial skip row"
        }),
        "partial skip rows are filed: {:?}",
        engine.publish.counters.object_skips
    );
    // Rest: exactly one catch-up gap.
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
            .count(),
        1,
        "the typed catch-up gap record (exact equality)"
    );
    // Production retires the victim before later work proceeds.
    engine.queue_retirement(
        key.view,
        RetirementCause::ExpectedRemoval,
        &mut PendingViewRetirements::new(),
    );
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    let (peer_pid, _) = fixture.spawn_peer("tabled-sibling");
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), peer_pid).unwrap());
    let peer_position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == ProcessViewId::for_test(1))
        .expect("peer view index");
    engine
        .arm_loader_for_view(
            peer_position,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let peer_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    engine
        .loader.pending_loader_arm_scans
        .insert(PendingLoaderScanKey {
            view: ProcessViewId::for_test(1),
            context: peer_context,
        });
    let gaps_before = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
        .count();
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
        .unwrap();
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
            .count(),
        gaps_before,
        "the later live catch-up files no gap"
    );
    assert!(outcome.required_complete());
}

/// Catch-up scan internal mismatch (fix3, Devin #1): a scan-result error
/// carrying an internal-invariant marker stays a typed fatal with its
/// site — never a per-process gap.
#[test]
fn loader_catchup_scan_internal_mismatch_stays_typed_fatal() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    engine.loader.fail_loader_scan_result_for_test = true;
    engine.loader.fail_loader_scan_result_reason_for_test =
        Some("scan request pid does not match its process view");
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
        .expect_err("an internal scan failure stays fatal");
    assert!(
        format!("{error:#}").contains("observer-fatal[classify_loader_step_error]"),
        "the typed fatal names its site: {error:#}"
    );
    assert!(
        format!("{error:#}").contains("ScanChannel"),
        "the typed fatal names its helper: {error:#}"
    );
}

/// Authority re-proof resource exhaustion (fix3, Devin #2): an
/// observer-resource failure inside re-proof stays a typed fatal — the
/// catch-up service ends the capture instead of gaping it.
#[test]
fn loader_authority_resource_exhaustion_stays_typed_fatal() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    engine.loader.fail_next_loader_arm_authority = true;
    engine.loader.fail_next_loader_arm_authority_reason_for_test =
        Some("open /proc/42/exe: Too many open files (os error 24)");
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
        .expect_err("an authority resource failure stays fatal");
    assert!(
        format!("{error:#}").contains("observer-fatal[classify_loader_step_error]"),
        "the typed fatal names its site: {error:#}"
    );
}

/// Authority re-proof mismatch (fix3, Devin #2): a caller-bug failure
/// inside re-proof stays a typed fatal. (The per-process arm is pinned by
/// `automatic_exec_loader_arm_catchup_authority_failure_records_a_named_skip`.)
#[test]
fn loader_authority_mismatch_stays_typed_fatal() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    engine.loader.fail_next_loader_arm_authority = true;
    engine.loader.fail_next_loader_arm_authority_reason_for_test =
        Some("scan result belongs to a different process view");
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
        .expect_err("an authority mismatch stays fatal");
    assert!(
        format!("{error:#}").contains("observer-fatal[classify_loader_step_error]"),
        "the typed fatal names its site: {error:#}"
    );
}

/// Post-scan authority per-process failure (fix4, Devin #3): the re-proof
/// fails AFTER the pre-scan proof passed (armed via the after-scan hook,
/// so this drives the post-scan re-check, not the pre-scan one). The scan
/// ran, so its counters settle first; the unconfirmed scan gaps via the
/// service and a later live catch-up still succeeds.
#[test]
fn loader_arm_post_scan_authority_failure_gaps_and_continues() {
    fn arm(engine: &mut Engine) {
        engine.loader.fail_next_loader_arm_authority = true;
        engine.loader.fail_next_loader_arm_authority_reason_for_test =
            Some("process generation exited during discovery");
    }
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let attempts_before = engine.loader.loader_memory_scan_attempts;
    engine.loader.loader_arm_scan_after_scan = Some(arm);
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
        .expect("a post-scan authority failure gaps, never fails");
    assert_eq!(
        engine.loader.loader_memory_scan_attempts,
        attempts_before + 1,
        "the scan ran: this is the POST-scan arm, not the pre-scan one"
    );
    assert!(!outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert!(
        engine.loader.loader_memory_scan_attempts > 0,
        "the scan ran before the re-proof failed"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live loader discovery"
                    && skip.reason == "the one-shot loader-arm catch-up scan did not complete"
            })
            .count(),
        1,
        "the typed catch-up gap record (exact subject, reason, and cardinality)"
    );
    engine.queue_retirement(
        key.view,
        RetirementCause::ExpectedRemoval,
        &mut PendingViewRetirements::new(),
    );
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    let (peer_pid, _) = fixture.spawn_peer("tabled-sibling");
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), peer_pid).unwrap());
    let peer_position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == ProcessViewId::for_test(1))
        .expect("peer view index");
    engine
        .arm_loader_for_view(
            peer_position,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let peer_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    engine
        .loader.pending_loader_arm_scans
        .insert(PendingLoaderScanKey {
            view: ProcessViewId::for_test(1),
            context: peer_context,
        });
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
        .unwrap();
    assert!(outcome.required_complete());
}

/// Post-scan authority fatal failure (fix4, Devin #2/#3; fix5
/// seal-at-site): the re-proof fails fatal AFTER the scan ran. The fatal
/// arm files the scan's partial evidence at the site BEFORE propagating
/// bare (no deferred stash, nothing for later work to overwrite). The
/// capture ends, but the evidence survives.
#[test]
fn loader_arm_post_scan_authority_fatal_seals_counters_and_ends() {
    fn arm(engine: &mut Engine) {
        engine.loader.fail_next_loader_arm_authority = true;
        engine.loader.fail_next_loader_arm_authority_reason_for_test =
            Some("open /proc/42/exe: Too many open files (os error 24)");
    }
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    let ms_before = engine.publish.counters.scan_ms;
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 5,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "fatal seal marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    engine.loader.loader_arm_scan_after_scan = Some(arm);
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
        .expect_err("an authority resource failure stays fatal");
    assert!(
        format!("{error:#}").contains("observer-fatal[classify_loader_step_error]"),
        "the typed fatal names its site: {error:#}"
    );
    // Seal-at-site: the partial evidence is already filed when the
    // bare fatal reaches the caller — exactly once, with nothing left
    // for later work to overwrite or strand.
    assert_eq!(
        engine.publish.counters.scan_ms,
        ms_before.saturating_add(5),
        "sealed telemetry keeps the partial scan"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| { skip.reason == "fatal seal marker row" })
            .count(),
        1,
        "sealed rows keep the partial scan exactly once: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Silent discards file nothing (fix4 item 2; fix5 seal-at-site keeps
/// the property without a stash): a silently discarded scan files no
/// rows and no telemetry, so a later fatal seals only its own scan's
/// evidence. Phase 2 (the stash-emptiness half) is gone with the stash:
/// with nowhere to strand rows, staleness is impossible by construction.
#[test]
fn loader_silent_discard_files_nothing() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let pid = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == key.view)
        .expect("key view")
        .pid();
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 3,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "stale victim marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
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
        .expect("a pre-scan death stays silent");
    let _ = fixture.child.wait();
    assert!(outcome.required_complete());
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.reason == "stale victim marker row" }),
        "the silent discard files nothing"
    );
}

/// Authority pin fstat failure (fix4, Devin #1): fstat on a HELD pin
/// cannot fail from target behavior, so it is an explicit typed fatal —
/// never a silent mismatch.
#[test]
fn loader_authority_pins_fstat_failure_is_typed_fatal() {
    let (_fixture, mut engine, _session, key) = loader_arm_catchup_route();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    engine.loader.fail_authority_pins_for_test = true;
    match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Failed(LoaderStepError::Fatal(fatal)) => {
            let text = format!("{fatal}");
            assert!(
                text.contains("observer-fatal[loader_arm_scan_authority]"),
                "the typed fatal names its site: {text}"
            );
            assert!(
                text.contains("fstat failed on held pin")
                    && !text.contains("internal invariant breach"),
                "an operational held-fd failure, not an invariant breach: {text}"
            );
        }
        other => panic!("fstat failure must be typed fatal, got {other:?}"),
    }
}

/// Authority snapshot-read failure (fix4, Devin #1): same held-descriptor
/// rule as the pin check — an explicit typed fatal, never a mismatch.
#[test]
fn loader_authority_snapshot_failure_is_typed_fatal() {
    let (_fixture, mut engine, _session, key) = loader_arm_catchup_route();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    engine.loader.fail_authority_snapshot_for_test = true;
    match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Failed(LoaderStepError::Fatal(fatal)) => {
            let text = format!("{fatal}");
            assert!(
                text.contains("observer-fatal[loader_arm_scan_authority]"),
                "the typed fatal names its site: {text}"
            );
            assert!(
                text.contains("snapshot read failed on held file")
                    && !text.contains("internal invariant breach"),
                "an operational held-fd failure, not an invariant breach: {text}"
            );
        }
        other => panic!("snapshot failure must be typed fatal, got {other:?}"),
    }
}

/// Authority mismatch proof (fix4 item 1): a tombstoned context proves a
/// NAMED mismatch (never Failed, never silent-without-proof).
#[test]
fn loader_authority_tombstoned_context_proves_named_mismatch() {
    let (_fixture, mut engine, _session, key) = loader_arm_catchup_route();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    engine.tombstone_loader_context_for_test(key.context);
    match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Mismatch(AuthorityMismatch::Tombstoned) => {}
        other => panic!("tombstoned context must prove Tombstoned, got {other:?}"),
    }
}

/// Authority gap despite a spent budget (fix4, hy4f F1): the proof settles
/// BEFORE the deferral break, so a failed proof files its gap even when
/// the budget stopped during re-proof. A reordered (break-first) mutant
/// silently defers instead: no gap, key retained.
#[test]
fn loader_arm_authority_gap_files_despite_spent_budget() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    engine.budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
        per_object_bytes: 0,
        total_bytes: 0,
    });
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
        .expect("a failed proof gaps, never silently defers");
    assert!(
        outcome.required_complete(),
        "a settled gap completes (like the named-skip path)"
    );
    assert!(
        !engine.loader.pending_loader_arm_scans.contains(&key),
        "the failed key settles (not retained for retry)"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "post-arm provider discovery"
                    && skip.reason.starts_with(
                        "the one-shot loader-arm catch-up scan was skipped during authority re-proof: ",
                    )
            })
            .count(),
        1,
        "the named authority gap is filed exactly once (exact subject and template): {:?}",
        engine.publish.counters.object_skips
    );
}

/// Probe-split mapping (fix5, hg #1): a split rendering matches only the
/// retained pin key; any other split or an agreement mismatches (the
/// caller probes only when the keys already differ); an inconclusive
/// probe is unknown, never a mismatch. The pin/loader roles ride here so
/// a swap fails loudly instead of silently rematching.
#[test]
fn resolve_probe_split_maps_answers_against_the_pin() {
    let pin = ObjectKey {
        device: Device { major: 1, minor: 2 },
        inode: 3,
    };
    let other = ObjectKey {
        device: Device { major: 4, minor: 5 },
        inode: 6,
    };
    assert_eq!(
        resolve_probe_split(pin, SelfMappedFallback::Split(pin)),
        ProbeSplit::Match
    );
    assert_eq!(
        resolve_probe_split(pin, SelfMappedFallback::Split(other)),
        ProbeSplit::Mismatch
    );
    assert_eq!(
        resolve_probe_split(pin, SelfMappedFallback::Agrees),
        ProbeSplit::Mismatch
    );
    assert_eq!(
        resolve_probe_split(pin, SelfMappedFallback::Inconclusive),
        ProbeSplit::Unknown
    );
}

/// Dispatch lift contract (fix5, Devin #1): a typed fatal rides through
/// as the OUTER `ObserverFatal` (the settlement re-raises it, never a
/// record gap); a per-process failure rides as the typed step message
/// (step/helper/detail survive for diagnostics and the settlement gap).
#[test]
fn lift_dispatch_outcome_preserves_typed_fatal_as_outer() {
    let fatal = ObserverFatal::for_test("lift probe".to_string());
    let lifted = Engine::lift_dispatch_outcome(Err(LoaderStepError::Fatal(fatal)));
    let error = lifted.expect_err("a fatal lifts to an error");
    assert!(
        error.is::<ObserverFatal>(),
        "the outer error stays typed: {error:#}"
    );
    assert!(
        format!("{error:#}").contains("lift probe"),
        "the site detail survives the lift: {error:#}"
    );
    let gap = match classify_loader_step_error(
        LoaderStep::Candidate,
        LoaderHelper::CandidateBuild,
        "test-forced live candidate failure".to_string(),
    ) {
        LoaderStepError::PerProcess(gap) => gap,
        LoaderStepError::Fatal(fatal) => panic!("a marked build failure gaps: {fatal}"),
    };
    let lifted = Engine::lift_dispatch_outcome(Ok(DiscoveryRecordOutcome::applied(false, true)));
    assert!(lifted.is_ok());
    let lifted = Engine::lift_dispatch_outcome(Err(LoaderStepError::PerProcess(gap)));
    let error = lifted.expect_err("a gap lifts to an error");
    assert!(
        !error.is::<ObserverFatal>(),
        "a gap never lifts to a fatal: {error:#}"
    );
    let text = format!("{error:#}");
    assert!(
        text.contains("Candidate")
            && text.contains("CandidateBuild")
            && text.contains("test-forced live candidate failure"),
        "step, helper and detail survive the lift: {text}"
    );
}

/// Authority generation through production pins (fix6, hg #4): a
/// reaped pidfd-pinned target reads `Ended` through the REAL
/// `life` call — the named mismatch, never a failure.
/// Removing the production call (or defaulting it) fails here.
#[test]
fn loader_authority_changed_generation_mismatches_via_production_pin() {
    let (mut fixture, mut engine, _session, key) = loader_arm_catchup_route();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    fixture.child.kill().unwrap();
    let _ = fixture.child.wait();
    match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Mismatch(AuthorityMismatch::GenerationChanged) => {}
        other => panic!("a reaped pidfd generation must mismatch as changed, got {other:?}"),
    }
}

/// Authority unproven generation (fix5, hg #1; fix6 production seam): a
/// target that no pin can vouch for reads `Unknown` through the REAL `life`
/// call — per-process failure, never a `GenerationChanged` mismatch. A
/// target pinned by its start time that is collected before the proof has
/// ended, and mismatches like one under a pidfd.
#[test]
fn loader_authority_unproven_generation_fails_per_process() {
    let (mut fixture, mut engine, _session, key) = loader_arm_catchup_route();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    let pid = engine.view_table.views[position].pid();
    engine.view_table.views[position] = crate::process::start_time_pinned_process_view_for_test(key.view, pid)
        .expect("fallback view over the live child");
    fixture.child.kill().unwrap();
    let _ = fixture.child.wait();
    assert!(matches!(
        engine.loader_arm_scan_authority(position, key),
        AuthorityOutcome::Mismatch(AuthorityMismatch::GenerationChanged)
    ));
    engine.view_table.views[position] =
        crate::process::unprovable_process_view_for_test(key.view, std::process::id()).unwrap();
    match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Failed(LoaderStepError::PerProcess(gap)) => {
            assert_eq!(gap.step(), LoaderStep::Pin);
            assert_eq!(gap.helper(), LoaderHelper::PinRevalidate);
            assert!(
                gap.detail().contains("generation proof unavailable"),
                "the detail names the unproven check: {}",
                gap.detail()
            );
        }
        other => panic!("an unproven generation must fail per-process, got {other:?}"),
    }
}

/// Authority missing loader pin (fix5, hg #1/#2): a loader object the
/// set no longer holds fails per-process (pins legitimately prune and
/// retire between arm and proof) — never a silent mismatch, never an
/// observer fatal.
#[test]
fn loader_authority_missing_loader_pin_fails_per_process() {
    let (_fixture, mut engine, _session, key) = loader_arm_catchup_route();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    let loader = engine
        .loader_registry
        .context(key.context)
        .expect("armed context")
        .spec
        .loader;
    engine.publish.pinned.remove_pin_for_test(loader);
    match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Failed(LoaderStepError::PerProcess(gap)) => {
            assert_eq!(gap.step(), LoaderStep::Pin);
            assert_eq!(gap.helper(), LoaderHelper::PinRevalidate);
            assert!(
                gap.detail().contains("is not pinned"),
                "the detail names the absent pin: {}",
                gap.detail()
            );
        }
        other => panic!("a missing loader pin must fail per-process, got {other:?}"),
    }
}
