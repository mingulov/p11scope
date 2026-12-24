
// Authority inconclusive probe (fix5, hg #1/hy4f F4; fix6 hg #4): a
// probe that cannot decide (failed reads or spent budget) fails
// per-process — never a `PinMismatch`. Split-key divergence is
// unproducible on the test filesystems (equal keys never consult the
// probe), so no behavioral test can reach the consult: the mapping is
// unit-tested (`resolve_probe_split_…`) and the consult + routing are
// pinned mechanically in `typed_per_process_boundary_is_mechanical`
// (gate order, detailed call, Unknown→Failed windows). The previous
// consequence-hook test was removed: it forced the outcome without
// the production consult ever running (a false green).

/// Authority ignores unrelated pinned-object changes (fix5, hg #2): a
/// provider rewrite in the set cancels NEITHER sibling's live loader
/// catch-up. The whole-set verdict WOULD mismatch (control); the
/// loader-scoped proof stays proven for both views.
#[test]
fn loader_authority_ignores_unrelated_pinned_object_change() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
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
    let loaders = [
        engine
            .loader_registry
            .context(key.context)
            .expect("armed context")
            .spec
            .loader,
        engine
            .loader_registry
            .context(peer_context)
            .expect("armed peer context")
            .spec
            .loader,
    ];
    // A pinned file under the fixture dir that is NEITHER view's loader.
    let target = engine
        .publish.pinned
        .sweep_match_keys()
        .values()
        .find_map(|id| {
            if loaders.contains(id) {
                return None;
            }
            let summary = engine.publish.pinned.summary(*id)?;
            PathBuf::from(summary.path)
                .starts_with(fixture.dir.path())
                .then(|| PathBuf::from(summary.path))
        })
        .expect("the fixture pins a rewritable non-loader file");
    assert_eq!(
        engine.publish.pinned.check_unchanged(),
        Ok(true),
        "clean start: nothing changed yet"
    );
    // Append-only: beyond every mapping, so the parked children can never
    // execute the new bytes; the size trip is deterministic (no timestamp
    // granularity risk).
    std::fs::OpenOptions::new()
        .append(true)
        .open(&target)
        .unwrap()
        .write_all(b"fix5 sibling-change marker")
        .unwrap();
    assert_eq!(
        engine.publish.pinned.check_unchanged(),
        Ok(false),
        "the old whole-set verdict would mismatch here"
    );
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Proven(_) => {}
        other => panic!("an unrelated change must not cancel this catch-up, got {other:?}"),
    }
    match engine.loader_arm_scan_authority(peer_position, peer_key) {
        AuthorityOutcome::Proven(_) => {}
        other => {
            panic!("an unrelated change must not cancel the sibling catch-up, got {other:?}")
        }
    }
}

/// Post-scan stale authority (fix5, hy4f F4): the re-proof succeeds but
/// disagrees with the pre-scan proof (the fabricated `expected` stands in
/// for a proof computed against an older target state — the binding moved
/// mid-scan). The scan observed the superseded generation: silent
/// discard, counters dropped (filing would misattribute to the new
/// binding), no candidate built.
#[test]
fn loader_arm_post_scan_stale_authority_discards_silently() {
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
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 11,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "stale marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    let modules_before = engine.publish.modules.len();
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
        .expect("a stale proof discards silently");
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::applied(false, true),
        "silent ordinary end"
    );
    assert_eq!(
        engine.publish.counters.scan_ms, ms_before,
        "the superseded scan's telemetry drops"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.reason == "stale marker row" }),
        "the superseded scan's rows drop: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.publish.modules.len(),
        modules_before,
        "no candidate built from a superseded scan"
    );
}

/// Catch-up pre-scan authority failure after a proven exit (fix5, Devin
/// #2/hg #3): exit proof wins — the key evaporates silently (no
/// "skipped during authority re-proof" gap), exactly like the
/// generation-mismatch arm for an exited process. The scripted exit
/// stands in for the race (death between the pre-check gate and the
/// settle); no scan runs (pre-scan arm, not post-scan).
#[test]
fn loader_arm_prescan_authority_failure_after_proven_exit_is_silent() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    let attempts_before = engine.loader.loader_memory_scan_attempts;
    engine.loader.fail_next_loader_arm_authority = true;
    engine
        .loader.pin_probe_script
        .borrow_mut()
        .extend([PinProbeAnswer::Exited(Ok(true))]);
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(
        engine.loader.loader_memory_scan_attempts, attempts_before,
        "no scan ran: this is the PRE-scan arm"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason.contains("authority re-proof"))
            .count(),
        0,
        "no re-proof gap for a proven exit"
    );
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "exactly the settle arm probed exit"
    );
}

/// Catch-up candidate failure without exit proof (fix5, Devin #2 twin):
/// the failure still files the counted live catch-up gap — exit-wins
/// fires only on proof. The target stays live throughout.
#[test]
fn loader_arm_catchup_candidate_failure_without_exit_proof_gaps() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    engine.publish.fail_next_live_candidate_for_test = true;
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(!outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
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
}

/// Failed-scan fatal seals at the site (fix5, Devin #3/hy4f F1): a scan
/// error classifying fatal (observer resource exhaustion) files the
/// already-collected counters BEFORE propagating bare — exactly once,
/// with nothing left for later work to overwrite or strand.
#[test]
fn loader_scan_resource_failure_seals_counters_and_stays_fatal() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    let ms_before = engine.publish.counters.scan_ms;
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 7,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "settle fatal marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    engine.loader.fail_loader_scan_result_for_test = true;
    engine.loader.fail_loader_scan_result_reason_for_test =
        Some("scan failed: Too many open files (os error 24)");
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
        .expect_err("resource exhaustion stays fatal");
    assert!(
        format!("{error:#}").contains("observer-fatal[classify_loader_step_error]"),
        "the typed fatal names its site: {error:#}"
    );
    assert_eq!(
        engine.publish.counters.scan_ms,
        ms_before.saturating_add(7),
        "sealed telemetry keeps the partial scan"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| { skip.reason == "settle fatal marker row" })
            .count(),
        1,
        "sealed rows keep the partial scan exactly once: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Sibling-change control (fix6, Devin #1): pin one unrelated temp file
/// into the capture-wide set, prove the whole set clean, then change
/// the file (append: size+ctime trip, deterministic) so the whole-set
/// verdict WOULD fail. Scoped per-process authority must be unaffected.
/// Returns the temp dir (keep alive for the test's duration).
fn change_unrelated_pinned_object(engine: &mut Engine) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unrelated.so");
    std::fs::write(&path, b"unrelated pinned bytes").unwrap();
    let extra = overlay_real_scan_pin(&path, None, 1, OVERLAY_SHA);
    let skips = engine.publish.pinned.absorb(extra);
    assert!(skips.is_empty(), "the unrelated pin absorbs: {skips:?}");
    assert_eq!(
        engine.publish.pinned.check_unchanged(),
        Ok(true),
        "clean start: nothing changed yet"
    );
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"changed")
        .unwrap();
    assert_eq!(
        engine.publish.pinned.check_unchanged(),
        Ok(false),
        "the whole-set verdict would fail here"
    );
    dir
}

/// Selection-record route that reaches candidate construction (fix5,
/// Devin #1): the record names the provider mapping (so the assessment
/// bracket resolves live) while the scripted session serves a well-formed
/// selection table (the seed's static table is an opaque version by
/// design, so a live decode cannot reach claims). Driven with a live
/// transaction, the route decodes, proposes, and builds a candidate.
fn selection_candidate_route() -> (
    LoadedSeedProvider,
    Engine,
    ScriptedSession,
    QueuedDiscoveryRecord,
) {
    let (fixture, engine, mut session, binding) = attached_selection_route();
    session.dynamic_attach_reports_added = true;
    let provider = engine.publish.pinned.summary(binding.object).unwrap().key;
    let mapping =
        parse_maps(&std::fs::read(format!("/proc/{}/maps", engine.view_table.views[0].pid())).unwrap())
            .unwrap()
            .into_iter()
            .find(|mapping| ObjectKey::of(mapping) == provider)
            .unwrap();
    let table_ptr = mapping.start;
    session.selection_table_read = Some((
        mapping,
        selection_only_table(
            &engine,
            binding,
            0x20,
            &[("C_Initialize", 0x100)],
            Vec::new(),
        ),
    ));
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.table_ptr = table_ptr;
    record.binding_id = binding.id;
    let queued = QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    };
    (fixture, engine, session, queued)
}

/// The selection route reaches candidate construction: with a live
/// transaction the provider table decodes, proposes claims, builds a
/// candidate, and applies it successfully (authorized claim). Guards the
/// killing tests below against fixture drift.
#[test]
fn selection_record_route_reaches_candidate_construction() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let session_ref: &mut dyn EngineSession = &mut session;
    let outcome = engine
        .process_selection_record_inner(
            &queued,
            Some((session_ref, &mut additions, &mut pending_views)),
        )
        .expect("the route authorizes without a forced failure");
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::applied(true, true),
        "the claim authorizes"
    );
    assert!(
        engine
            .publish.capture_facts
            .history
            .selections
            .iter()
            .any(|tuple| { tuple.authority == SelectionAuthority::SelectionCountOnly }),
        "the authorized claim is recorded: {:?}",
        engine.publish.capture_facts.history.selections
    );
}

/// Selection candidate target failure (fix5, Devin #1): a marked
/// build failure surfaces typed (Candidate/CandidateBuild with detail)
/// — never an untyped anyhow, never a silent drop.
#[test]
fn selection_candidate_target_failure_gaps_typed() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    engine.publish.fail_next_live_candidate_for_test = true;
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let session_ref: &mut dyn EngineSession = &mut session;
    match engine.process_selection_record_inner(
        &queued,
        Some((session_ref, &mut additions, &mut pending_views)),
    ) {
        Err(LoaderStepError::PerProcess(gap)) => {
            assert_eq!(gap.step(), LoaderStep::Candidate);
            assert_eq!(gap.helper(), LoaderHelper::CandidateBuild);
            assert_eq!(gap.detail(), "test-forced live candidate failure");
        }
        other => panic!("a marked build failure must gap typed, got {other:?}"),
    }
}

/// Selection candidate internal failure (fix5, Devin #1): an unmarked
/// build failure stays typed fatal (fail-closed: it may hide an
/// observer-backend error) — never a record gap.
#[test]
fn selection_candidate_internal_failure_stays_typed_fatal() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    engine.publish.fail_next_live_candidate_for_test = true;
    engine.publish.fail_next_live_candidate_reason_for_test =
        Some("admission policy changed during capture");
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let session_ref: &mut dyn EngineSession = &mut session;
    match engine.process_selection_record_inner(
        &queued,
        Some((session_ref, &mut additions, &mut pending_views)),
    ) {
        Err(LoaderStepError::Fatal(fatal)) => {
            assert!(
                format!("{fatal}").contains("observer-fatal[classify_loader_step_error]"),
                "the typed fatal names its site: {fatal}"
            );
        }
        other => panic!("an unmarked build failure must stay fatal, got {other:?}"),
    }
}

/// Selection apply target failure (fix5, Devin #1): a marked apply
/// failure surfaces typed (Apply/CandidateApply with detail).
#[test]
fn selection_apply_target_failure_gaps_typed() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    engine.apply_knobs.fail_next_apply_for_test = true;
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let session_ref: &mut dyn EngineSession = &mut session;
    match engine.process_selection_record_inner(
        &queued,
        Some((session_ref, &mut additions, &mut pending_views)),
    ) {
        Err(LoaderStepError::PerProcess(gap)) => {
            assert_eq!(gap.step(), LoaderStep::Apply);
            assert_eq!(gap.helper(), LoaderHelper::CandidateApply);
            assert_eq!(gap.detail(), "test-forced apply failure");
        }
        other => panic!("a marked apply failure must gap typed, got {other:?}"),
    }
}

/// Selection apply internal failure (fix5, Devin #1): an unmarked apply
/// failure stays typed fatal — never a record gap.
#[test]
fn selection_apply_internal_failure_stays_typed_fatal() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    engine.apply_knobs.fail_next_apply_for_test = true;
    engine.apply_knobs.fail_next_apply_reason_for_test = Some("admission policy changed during capture");
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let session_ref: &mut dyn EngineSession = &mut session;
    match engine.process_selection_record_inner(
        &queued,
        Some((session_ref, &mut additions, &mut pending_views)),
    ) {
        Err(LoaderStepError::Fatal(fatal)) => {
            assert!(
                format!("{fatal}").contains("observer-fatal[classify_loader_step_error]"),
                "the typed fatal names its site: {fatal}"
            );
        }
        other => panic!("an unmarked apply failure must stay fatal, got {other:?}"),
    }
}

/// Selection dispatch settlement (fix5, Devin #1): a typed per-process
/// failure settles as the counted generic record gap (the generation is
/// live, so silence is wrong) and the dispatch succeeds.
#[test]
fn selection_dispatch_gaps_typed_per_process_failure() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    engine.publish.fail_next_live_candidate_for_test = true;
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut exec_refresh = BTreeSet::new();
    let mut deferred = Vec::new();
    let mut handoffs = TerminalSelectionHandoffs::new();
    let mut closure = PauseClosure::new(false);
    let mut changed = false;
    let session_ref: &mut dyn EngineSession = &mut session;
    let outcome = engine
        .dispatch_one_queued_record(
            queued,
            session_ref,
            &mut additions,
            &mut pending_views,
            &mut exec_refresh,
            &mut deferred,
            &mut handoffs,
            &mut closure,
            &mut changed,
        )
        .expect("a typed gap settles inside the dispatch");
    assert!(
        outcome.is_none(),
        "the failed record is consumed, not restored"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live discovery record"
                    && skip.reason
                        == "a structurally valid private record failed exact live resolution"
            })
            .count(),
        1,
        "the counted generic record gap (exact subject and reason)"
    );
}

/// Selection dispatch fatal (fix5, Devin #1): a typed fatal re-raises as
/// the OUTER `ObserverFatal` (never a record gap) so the batch aborts
/// and the capture ends loudly.
#[test]
fn selection_dispatch_reraises_typed_fatal() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    engine.publish.fail_next_live_candidate_for_test = true;
    engine.publish.fail_next_live_candidate_reason_for_test =
        Some("admission policy changed during capture");
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut exec_refresh = BTreeSet::new();
    let mut deferred = Vec::new();
    let mut handoffs = TerminalSelectionHandoffs::new();
    let mut closure = PauseClosure::new(false);
    let mut changed = false;
    let session_ref: &mut dyn EngineSession = &mut session;
    match engine.dispatch_one_queued_record(
        queued,
        session_ref,
        &mut additions,
        &mut pending_views,
        &mut exec_refresh,
        &mut deferred,
        &mut handoffs,
        &mut closure,
        &mut changed,
    ) {
        Err(error) => {
            assert!(
                error.is::<ObserverFatal>(),
                "the outer error stays typed: {error:#}"
            );
            assert!(
                !engine.publish.counters.object_skips.iter().any(|skip| {
                    skip.reason
                        == "a structurally valid private record failed exact live resolution"
                }),
                "no record gap for a fatal: {:?}",
                engine.publish.counters.object_skips
            );
        }
        Ok(_) => panic!("a typed fatal aborts the dispatch"),
    }
}

/// Terminal scan fatal (fix5, Devin #4/hy4f F1/hg #4b): a fatal scan
/// inside the terminal drain seals its evidence at the site and re-raises
/// as the OUTER `ObserverFatal` — never degraded to a terminal record
/// gap. The capture ends loudly instead of completing from partial state
/// with a zero exit.
#[test]
fn terminal_scan_fatal_seals_and_reraises_typed() {
    let (_fixture, mut engine, context, record, mut session) = armed_seed_route(1);
    let ms_before = engine.publish.counters.scan_ms;
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 13,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "terminal fatal marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    engine.loader.fail_loader_scan_result_for_test = true;
    engine.loader.fail_loader_scan_result_reason_for_test =
        Some("scan failed: Too many open files (os error 24)");
    engine
        .begin_terminal_drain(context, Vec::new(), || Ok::<(), anyhow::Error>(()))
        .unwrap()
        .unwrap();
    engine
        .retain_terminal_batch([record, record], true, 0)
        .unwrap();
    let mut collect = Engine::collect_discovery_records;
    let error = engine
        .apply_discovery_batch_with(&mut session, Vec::new(), 0, true, true, &mut collect, None)
        .expect_err("a terminal fatal ends loudly");
    assert!(
        error.is::<ObserverFatal>(),
        "the outer error stays typed: {error:#}"
    );
    assert_eq!(
        engine.publish.counters.scan_ms,
        ms_before.saturating_add(13),
        "sealed telemetry keeps the partial scan"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| { skip.reason == "terminal fatal marker row" })
            .count(),
        1,
        "sealed rows keep the partial scan exactly once: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "a structurally valid private terminal record failed exact live resolution"
        }),
        "no terminal record gap for a fatal: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.terminal.terminal_batch.as_ref().map(|batch| batch.len()),
        Some(1),
        "the undispatched suffix is restored, never silently dropped"
    );
}

/// Metadata re-pin failure seals its rows (fix5, hg #4a): the absorbed
/// rows file before the re-pin error propagates, on the metadata
/// reconcile path too. Cleared retained modules force the reconcile
/// branch (the fresh scan cannot revalidate against nothing); the kill
/// hook then meets the reaped pid at re-pin.
#[test]
fn loader_metadata_repin_failure_files_absorbed_rows() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let pid = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == key.view)
        .expect("key view")
        .pid();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == key.view)
        .expect("key view index");
    let authority = match engine.loader_arm_scan_authority(position, key) {
        AuthorityOutcome::Proven(authority) => authority,
        other => panic!("the live fixture proves: {other:?}"),
    };
    engine.publish.modules.clear();
    engine.loader.kill_pid_between_revalidate_and_repin_for_test = Some(pid);
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 17,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "metadata repin marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    let ms_before = engine.publish.counters.scan_ms;
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let error = engine
        .with_live_frame(|engine| {
            engine
                .process_validated_loader_scan(
                    position,
                    key.context,
                    None,
                    Some(authority),
                    None,
                    &[],
                    LoaderScanMode::MetadataOnly,
                    &mut session,
                    &mut additions,
                    &mut pending_views,
                    None,
                )
                .map_err(anyhow::Error::msg)
        })
        .expect_err("the re-pin meets the reaped pid");
    let _ = fixture.child.wait();
    assert!(
        format!("{error:#}").contains("Pin/PinRevalidate"),
        "the re-pin error stays a typed pin gap: {error:#}"
    );
    assert_eq!(
        engine.publish.counters.scan_ms,
        ms_before.saturating_add(17),
        "sealed telemetry keeps the partial scan"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| { skip.reason == "metadata repin marker row" })
            .count(),
        1,
        "sealed rows keep the partial scan exactly once: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Selection authority ignores unrelated changes (fix6, Devin #1): the
/// assessment, mapping bracket, and table decode brackets are scoped to
/// the binding's provider. With an unrelated pinned object changed
/// (whole-set verdict would fail), the record still authorizes.
#[test]
fn selection_record_ignores_unrelated_pinned_object_change() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    let _changed = change_unrelated_pinned_object(&mut engine);
    let mut additions = true;
    let mut pending_views = PendingViewRetirements::new();
    let session_ref: &mut dyn EngineSession = &mut session;
    let outcome = engine
        .process_selection_record_inner(
            &queued,
            Some((session_ref, &mut additions, &mut pending_views)),
        )
        .expect("an unrelated change must not fail this selection");
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::applied(true, true),
        "the claim still authorizes"
    );
    assert!(
        engine
            .publish.capture_facts
            .history
            .selections
            .iter()
            .any(|tuple| tuple.authority == SelectionAuthority::SelectionCountOnly)
    );
}

/// Selection heap-publication ownership ignores unrelated changes
/// (fix6, Devin #1): the Unowned-table ownership filter is scoped to
/// the binding owner. A heap record (table_ptr=1: no exact table)
/// still admits its publication module with an unrelated object
/// changed.
#[test]
fn selection_heap_publication_ignores_unrelated_pinned_object_change() {
    let (_fixture, mut engine, mut session, mut queued) = selection_candidate_route();
    queued.record.table_ptr = 1;
    let _changed = change_unrelated_pinned_object(&mut engine);
    let outcome = Engine::lift_dispatch_outcome(engine.process_selection_lowering(
        &queued.record,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    ))
    .expect("heap lowering succeeds");
    assert_eq!(outcome, DiscoveryRecordOutcome::applied(true, true));
    assert!(
        engine
            .publish.modules
            .iter()
            .flat_map(|module| &module.scanned.tables)
            .any(|table| table.address == 1 && table.live_return),
        "the heap publication module is admitted"
    );
}

/// Loader-record dispatch ignores unrelated changes (fix6, Devin #1):
/// record validation is scoped to the record's loader. With an
/// unrelated pinned object changed, the announced record is accepted
/// (no pinned-identity reject) and its deferred scan is owed.
#[test]
fn loader_record_ignores_unrelated_pinned_object_change() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(2);
    record.announced_count = 1;
    let _changed = change_unrelated_pinned_object(&mut engine);
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 1, "the record is accepted");
    assert_eq!(
        engine.loader.pending_loader_scans.len(),
        1,
        "its deferred scan is owed"
    );
}
