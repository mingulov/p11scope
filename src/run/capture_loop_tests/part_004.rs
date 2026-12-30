struct ProfileDrive {
    state: semantics::State,
    malformed: u64,
}

/// The real profile capture -> reduce path, fed whole sentinel records.
fn drive_profile_capture(record: &[u8]) -> ProfileDrive {
    let plan = open_plan();
    let mut state = semantics::State::new(&plan);
    let mut tracker = tracker();
    let mut malformed_records = 0;
    let mut context = context(plan, []);
    context.drain =
        EventDrain::over_test_domain(ScriptedRecords::records([record.to_vec()], usize::MAX), 1);
    let mut scheduling = SchedulingAccumulator::default();
    {
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: None,
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        capture_tick_with(
            &mut context,
            &mut consumers,
            |context: &mut TickContext, _| Ok((true, true, &context.plan)),
            |_| Ok(None),
            |context, consumers| {
                drain_tick(context, consumers).map_err(ObserverFatal::lift_test)?;
                Ok(None)
            },
            |_, consumers| Ok(consumers.state.sessions().opened),
            |_| Ok(()),
        )
        .unwrap();
    }
    ProfileDrive {
        state,
        malformed: malformed_records,
    }
}

/// One aggregate row matching the reduced call, so the JSON/profile/live
/// renderers emit a non-trivial `functions` section. Aggregate rows come
/// from the BPF count maps, not from EVENTS records, so this fixture only
/// supplies output shape; the reduced semantic state is the real input
/// under test.
fn canary_reports() -> Vec<crate::metrics::SlotReport> {
    vec![crate::metrics::SlotReport {
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantic_authorized: true,
        argument_reads: crate::metrics::ArgumentReads::Always,
        module: Some(crate::plan::ModuleId(0)),
        module_ambiguous: false,
        module_unresolved: false,
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls: 1,
        errors: 0,
        in_flight: 0,
        total_ns: 10,
        max_ns: 10,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: std::collections::BTreeMap::from([(0u64, 1u64)]),
        file_offset: 0x10,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        internal_calls: 0,
    }]
}

fn canary_capture() -> crate::render::CaptureMeta<'static> {
    crate::render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: crate::attach::CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    }
}

/// A small but non-trivial inventory presentation: one caller, one
/// module, one counted edge and one gap. Inventory renderers consume
/// `Presentation`, which carries no continuity field — the EVENTS tail
/// cannot reach them by construction — and these surfaces are scanned to
/// prove the fact on representative bytes.
fn canary_presentation() -> crate::inventory_present::Presentation {
    use crate::discovery::caller_registry::{
        AdmissionState, CallerId, CallerLifecycle, ExeIdentity, ImageAuthority, LauncherOrigin,
        MappingEvidence, MappingState, ModuleId, ModuleLifecycle, UseCoverage,
    };
    use crate::inventory_present::{
        Activity, BudgetView, CallerView, Capture, EdgeSemanticsView, EdgeView, GapView,
        ModuleView, Presence, Presentation,
    };
    Presentation {
        caller_metadata: crate::caller_metadata::runtime::MetadataFrame::default(),
        scope_label: "pid 4242".into(),
        started_ns: 1_000,
        ended_ns: 2_000,
        counting_ended_ns: None,
        counted_until_ns: None,
        passes: 1,
        usage_feed: true,
        semantic_capture: crate::inventory_semantics::SemanticCaptureSummary::default(),
        native_witnesses: crate::discovery::native_binding::BindingCensus {
            rows: 0,
            bound: 0,
            unbound: std::collections::BTreeMap::new(),
            pending: 0,
            integrity: 0,
        },
        witness_placement: crate::discovery::caller_registry::WitnessPlacement {
            edge: 0,
            module: 0,
            ambiguous: 0,
            unresolved: 0,
        },
        unbound_images: 0,
        unbound_images_saturated: false,
        identity_unavailable_refused: 0,
        identity_budget_exhausted: false,
        unbound_exe_groups: Vec::new(),
        unbound_oldest_pids: Vec::new(),
        unbound_fold_overflow_images: 0,
        unbound_fold_overflow_calls: 0,
        unbound_pids_dropped: 0,
        callers: vec![CallerView {
            id: CallerId(0),
            pid: 4242,
            start_time: Some(700),
            incarnation: 0,
            exe: Some(ExeIdentity {
                dev: 8,
                ino: 90_001,
                mtime_secs: 11,
                mtime_nanos: 22,
                path: Some("/usr/bin/canary-app".into()),
            }),
            app_hint: None,
            launched_by: Vec::new(),
            launcher_gap: None,
            launched_by_origin: LauncherOrigin::Chain,
            launched_by_unit: None,
            exec_observed: false,
            authority: ImageAuthority::ScanPinned,
            lifecycle: CallerLifecycle::Mapped,
            lifecycle_reason: None,
            first_seen_ns: 1000,
            last_seen_ns: 2000,
            retired: false,
        }],
        modules: vec![ModuleView {
            id: ModuleId(0),
            paths: vec!["/opt/canary-provider.so".into()],
            identity: Some(
                crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 100_001),
            ),
            sha256: Some("ab".repeat(32)),
            build_id: Some("ccdd".into()),
            identity_source: Some("scan".into()),
            admission: AdmissionState::Admitted,
            admission_class: None,
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
            admission_history: Vec::new(),
            hooks: None,
            lifecycle: ModuleLifecycle::Mapped,
            unloaded_observed: false,
            unbound_use: None,
            departed_use: None,
            init: crate::inventory_present::ModuleInitView {
                calls: 0,
                ok: 0,
                already_initialized: 0,
                last_error_rv: None,
                status: "unknown",
                detail: "semantic lane unavailable".into(),
            },
            provider_info: None,
        }],
        edges: vec![EdgeView {
            caller: CallerId(0),
            module: ModuleId(0),
            mapping: MappingState::Mapped,
            mapping_reason: None,
            mapping_evidence: MappingEvidence::DeepScan,
            mapping_first_seen_ns: 1000,
            mapping_last_seen_ns: 2000,
            mapping_interruptions: 0,
            entry_count: 4,
            entry_saturated: false,
            entry_first_seen_ns: Some(1100),
            entry_last_seen_ns: Some(1900),
            entry_observation: "observed",
            earlier_calls: None,
            counted_until_ns: None,
            coverage: UseCoverage::Counted {
                since_ns: 1000,
                lossy: false,
                pid_exit: false,
            },
            presence: Presence::Mapped,
            capture: Capture::Armed,
            activity: Activity::RecentlyObserved,
            semantics: EdgeSemanticsView {
                label: crate::discovery::caller_registry::SEMANTIC_UNKNOWN,
                mechanisms: Vec::new(),
                operations: None,
            },
        }],
        gaps: vec![GapView {
            caller: Some(CallerId(0)),
            module: None,
            pid: Some(4242),
            subject: "canary gap".into(),
            reason: "coverage demonstration gap".into(),
            budget: None,
            repeats: 1,
        }],
        instances: Vec::new(),
        semantic_edges: Vec::new(),
        instance_reload_not_excluded: None,
        render_index: Default::default(),
        gaps_suppressed: 0,
        pending_aggregate_loss: 0,
        notes: Vec::new(),
        notes_suppressed: 0,
        hooks_set: 0,
        unclaimed_hooks_waiting: 0,
        excluded_modules: Vec::new(),
        unmatched_excludes: Vec::new(),
        unmatched_modules: Vec::new(),
        unused_module_notes: Vec::new(),
        child_programs_not_included: None,
        object_observations: crate::key_operation_projection::ObjectObservations::unavailable(
            1,
            "bootstrap_unavailable",
        ),
        prearm: Vec::new(),
        key_operations_requested: false,
        key_sizes_requested: false,
        provider_info_requested: false,
        manifests_present: false,
        joint_audit_subjects: None,
        provider_observations: None,
        budgets: BudgetView {
            callers_limit: 8,
            callers_occupied: 1,
            callers_refused: 0,
            callers_retired: 0,
            callers_retired_with_calls: 0,
            callers_late_refused: 0,
            modules_limit: 8,
            modules_occupied: 1,
            modules_refused: 0,
            edges_limit: 16,
            edges_occupied: 1,
            edges_refused: 0,
            edges_folded: 0,
            edges_folded_entries: 0,
            departed_mech_overflow: 0,
            departed_identities_dropped: 0,
            endpoints_limit: 32,
            endpoints_occupied: 2,
            endpoints_refused: 0,
            inventory_endpoints_limit: 32,
            inventory_endpoints_occupied: 2,
            inventory_endpoints_refused: 0,
            inventory_modules_limit: 8,
            inventory_modules_occupied: 1,
            inventory_modules_refused: 0,
            counters_observed: 1,
            counters_saturated: 0,
            semantic_limit: 4,
            semantic_occupied: 0,
            semantic_unknown_edges: 1,
            semantic_refused: 0,
            semantic_folded_claims: false,
            instances_limit: 4096,
            instances_occupied: 0,
            instances_refused: 0,
            instances_folded: 0,
            instance_semantic_occupied: 0,
            instance_semantic_unknown_edges: 0,
            instance_semantic_refused: 0,
            instance_negative_limit: 4096,
            instance_negative_occupied: 0,
            instance_negative_refused: 0,
            instance_negative_exhausted: false,
            instance_semantic_resources: Default::default(),
            retained_limit: 16,
            retained: 1,
            retained_suppressed: 0,
            preadmission: None,
            native_pair_dropped_rows: 0,
            native_pair_dropped_base: 0,
            native_pair_prune_overflow: 0,
            native_pair_fold_memory_overflow: 0,
            native_exec_prune_overflow: 0,
        },
    }
}

struct RenderedSurfaces {
    surfaces: Vec<(String, Vec<u8>)>,
    trace_sessions_opened: u64,
    trace_rendered_call: bool,
    profile_sessions_opened: u64,
}

/// Renders every public output surface the addendum names — JSON, JSONL,
/// trace, profile, dashboard, logs, errors — from state reduced from
/// whole sentinel records through the real capture path.
fn render_all_surfaces() -> RenderedSurfaces {
    let record = crate::events::record_bytes(&canary_record());
    let trace = drive_trace_capture(&record);
    let profile = drive_profile_capture(&record);
    assert_eq!(trace.malformed, 0, "sentinel records decode");
    assert_eq!(profile.malformed, 0, "sentinel records decode");

    let reports = canary_reports();
    let capture = canary_capture();
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    let policy = crate::attach::CapturePolicy::Allowlisted;

    let mut surfaces: Vec<(String, Vec<u8>)> = Vec::new();
    let mut push = |surface: &str, output: Vec<u8>| {
        surfaces.push((surface.to_string(), output));
    };

    // Trace surfaces, straight from the driven capture.
    let trace_rendered_call = String::from_utf8_lossy(&trace.stdout)
        .to_ascii_lowercase()
        .contains(" c_opensession ");
    push("trace stdout", trace.stdout.clone());
    push("trace file", trace.out_file.clone());

    // Profile/metrics JSON and the live display, rendered from the
    // reduced semantic state.
    let profile_doc = crate::render::profile_json(
        &reports,
        crate::render::VersionedEvidence::wrap(&evidence),
        &profile.state,
        &capture,
        false,
    );
    push(
        "profile json",
        serde_json::to_string(&profile_doc).unwrap().into_bytes(),
    );
    let metrics_doc = crate::render::json(&reports, &evidence, &capture, false);
    push(
        "metrics json",
        serde_json::to_string(&metrics_doc).unwrap().into_bytes(),
    );
    push(
        "profile live display",
        crate::render::live(
            &reports,
            &evidence,
            std::time::Duration::from_secs(3),
            "canary-provider",
            "profile",
            policy,
        )
        .into_bytes(),
    );

    // Trace terminal/log lines.
    push(
        "trace evidence line",
        crate::trace::evidence_line(&evidence, policy).into_bytes(),
    );
    push(
        "trace count line",
        crate::trace::count_evidence_line(&reports, trace.raw_calls).into_bytes(),
    );
    push(
        "trace capture line",
        crate::trace::capture_line(policy).into_bytes(),
    );
    push(
        "trace truncated line",
        crate::trace::truncated_line(1000, true).into_bytes(),
    );
    push(
        "longrun log line",
        trace.scheduling.longrun_line(false).into_bytes(),
    );

    // Inventory surfaces: JSON, JSONL, dashboard frame, pager snapshot.
    let presentation = canary_presentation();
    let inventory_doc = crate::inventory::render_json_from_presentation(&presentation);
    push(
        "inventory json",
        serde_json::to_string(&inventory_doc).unwrap().into_bytes(),
    );
    let dir = tempfile::tempdir().unwrap();
    // The event writer only publishes under owner-writable ancestors;
    // `tempfile` honors the process umask, so pin the mode explicitly
    // and pass under any umask the gates run with.
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = dir.path().join("events.jsonl");
    let mut writer = crate::inventory_events::EventWriter::create(&path, 1 << 20, 5).unwrap();
    crate::inventory_events::emit_snapshot_as_events(&mut writer, &presentation, 1).unwrap();
    drop(writer);
    push("inventory jsonl", std::fs::read(&path).unwrap());
    let frame = crate::inventory_dashboard::DisplayFrame {
        presentation: std::sync::Arc::new(presentation.clone()),
        log: crate::inventory_dashboard::LogTail::bounded().snapshot(),
    };
    push(
        "inventory dashboard frame",
        crate::inventory_dashboard::render_frame(
            &frame,
            crate::inventory_dashboard::Viewport {
                width: 100,
                height: 30,
            },
            &crate::inventory_dashboard::DashboardState::new(),
        ),
    );
    push(
        "inventory pager snapshot",
        crate::inventory_present::render_snapshot(&presentation).into_bytes(),
    );

    // Error surfaces, produced with sentinel records in flight.
    push(
        "drain write error",
        failing_drain_error(&record).into_bytes(),
    );
    push(
        "bounded-drain error",
        crate::events::BoundedDrainError::UngatedWriterBeforeQ {
            consumer: 8,
            stop: 16,
        }
        .to_string()
        .into_bytes(),
    );
    push(
        "malformed lost line",
        malformed_lost_line(&record).into_bytes(),
    );

    RenderedSurfaces {
        surfaces,
        trace_sessions_opened: trace.state.sessions().opened,
        trace_rendered_call,
        profile_sessions_opened: profile.state.sessions().opened,
    }
}

/// A REAL error from the trace drain path with a sentinel record in
/// flight: the stdout writer fails, so the drain returns the write
/// error instead of rendering.
fn failing_drain_error(record: &[u8]) -> String {
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::records([record.to_vec()], usize::MAX), 1);
    let plan = open_plan();
    let mut state = semantics::State::new(&plan);
    let mut tracker = tracker();
    let mut tracer = canary_tracer(&plan);
    let mut writer = TerminalWriter {
        fail: true,
        bytes: Vec::new(),
    };
    let mut open = true;
    let mut remaining: Option<u64> = None;
    let mut out_file: Option<TerminalWriter> = None;
    let error = drain_trace_events_from(
        &mut drain,
        &mut remaining,
        &mut state,
        &mut tracker,
        &Scope::Pid(std::process::id()),
        &mut tracer,
        &mut writer,
        &mut open,
        &mut out_file,
        Some(LIVE_POLL_QUANTUM),
    )
    .unwrap_err();
    let rendered = format!("{error:?}");
    assert!(
        rendered.contains("writing stdout"),
        "the error is the real write path: {rendered}"
    );
    rendered
}

/// A truncated sentinel record (its tail cut short) decodes to nothing:
/// the malformed path emits a count, never bytes. Returns the resulting
/// `LOST` line.
fn malformed_lost_line(record: &[u8]) -> String {
    let truncated = record[..record.len() - 8].to_vec();
    assert!(
        crate::events::decode(&truncated).is_none(),
        "a cut tail never decodes"
    );
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::records([truncated], usize::MAX), 1);
    let plan = open_plan();
    let mut state = semantics::State::new(&plan);
    let mut tracker = tracker();
    let (malformed, _) = drain_profile_events(
        &mut drain,
        &mut state,
        &mut tracker,
        &Scope::Pid(std::process::id()),
        Some(LIVE_POLL_QUANTUM),
    )
    .unwrap();
    assert_eq!(malformed, 1, "the cut record counts as malformed");
    crate::trace::lost_line(malformed).expect("loss always gets a line")
}

/// Must-detect positive controls (R2): every surface is clean first (so
/// the controls are non-vacuous), then every needle — plus its
/// uppercase form for text needles — is planted into every surface and
/// must flag. The planted path is test-only string/byte splicing.
fn assert_must_detect(canary: &ContinuityCanary, surfaces: &[(String, Vec<u8>)]) {
    for (surface, output) in surfaces {
        assert!(
            canary.hits_in(output).is_empty(),
            "clean {surface} must pass before planting"
        );
        for needle in canary.needles() {
            let mut forms = vec![needle.bytes.clone()];
            if needle.is_text {
                let upper = needle.bytes.to_ascii_uppercase();
                if upper != needle.bytes {
                    forms.push(upper);
                }
            }
            for form in forms {
                let mut dirty = output.clone();
                let at = dirty.len() / 2;
                dirty.splice(at..at, form.iter().cloned());
                let hits = canary.hits_in(&dirty);
                assert!(
                    hits.contains(&needle.description),
                    "planted {} in {surface} was NOT flagged",
                    needle.description
                );
            }
        }
    }
}

#[test]
fn continuity_canary_public_metadata_is_deterministic() {
    let record = canary_record();
    assert_eq!(
        record.event.pid_tgid,
        4242u64 << 32,
        "a canary fixture must not depend on the ambient observer PID"
    );
    assert_eq!(record.event.ts_ns, 1100);
    let driven = drive_trace_capture(&crate::events::record_bytes(&record));
    assert!(
        driven.stdout.starts_with(
            b"00:00:00.000000 Unknown executable (PID 4242, TID 0) sess#1 C_OpenSession "
        ),
        "the actual capture/render path must use fixed canary clock and PID metadata: {}",
        String::from_utf8_lossy(&driven.stdout),
    );
    assert_eq!(driven.stdout, driven.out_file);
    let repeated = drive_trace_capture(&crate::events::record_bytes(&record));
    assert_eq!(driven.stdout, repeated.stdout, "fresh canary drives agree");
}

/// R1+R2, EVENTS-tail layout: the scanner covers every needle form, and
/// every planted control flags on every public surface.
#[test]
fn continuity_canary_flags_every_planted_form_on_every_surface() {
    let canary = ContinuityCanary::from_continuity(&canary_continuity());
    assert_eq!(
        canary.needles().len(),
        48,
        "needle coverage contract: 13 words x 3 rendered forms (minus 3 \
         flag-value dedups) + 12 raw sequences"
    );
    let rendered = render_all_surfaces();
    assert_eq!(
        rendered.surfaces.len(),
        17,
        "surface coverage contract: trace stdout/file, profile/metrics \
         json, live display, 5 trace/log lines, inventory json/jsonl/\
         dashboard/pager, 3 error surfaces"
    );
    assert_must_detect(&canary, &rendered.surfaces);
}

/// R1+R2, INSTANCE_START layout: the entry IP plus its single stamp get
/// the same must-detect treatment on every surface.
#[test]
fn instance_start_entry_canary_flags_planted_controls() {
    let entry = p11scope_ebpf_common::InstanceEntry {
        entry_ip: CANARY_IP,
        entry_stamp: canary_entry_stamp(),
    };
    let canary = ContinuityCanary::from_entry(&entry);
    assert_eq!(
        canary.needles().len(),
        32,
        "needle coverage contract: 8 words x 3 rendered forms + 8 raw sequences"
    );
    let rendered = render_all_surfaces();
    assert_must_detect(&canary, &rendered.surfaces);
}

/// R3 sentinel regression: recognizable sentinel continuity through the
/// real capture -> reduce -> render path reaches NO renderer. The
/// decoder proof pins the drop point (`decode` hands renderers a bare
/// `Event`); the end-to-end proof scans every rendered surface.
#[test]
fn instance_continuity_tail_never_reaches_any_renderer() {
    let continuity = canary_continuity();
    let canary = ContinuityCanary::from_continuity(&continuity);
    let record = p11scope_ebpf_common::EventRecord {
        event: canary_event(),
        continuity,
    };
    let bytes = crate::events::record_bytes(&record);

    // The drop point: what renderers decode carries no tail bytes.
    let event = crate::events::decode(&bytes).expect("sentinel record decodes");
    canary.assert_clean(&struct_bytes(&event), "renderer-facing bare Event");
    // Non-vacuous: the router-facing decoder sees the planted tail.
    let whole = crate::events::decode_record(&bytes).expect("whole record decodes");
    assert_eq!(whole.continuity.entry_ip, CANARY_IP, "the tail was planted");
    assert_eq!(
        whole.continuity.entry_stamp.epoch,
        canary_entry_stamp().epoch
    );
    assert_eq!(
        whole.continuity.return_stamp.epoch,
        canary_return_stamp().epoch
    );

    // End-to-end: the call was reduced and rendered, and every surface
    // rendered from it is clean.
    let rendered = render_all_surfaces();
    assert_eq!(
        rendered.trace_sessions_opened, 1,
        "trace reduced the sentinel call"
    );
    assert!(
        rendered.trace_rendered_call,
        "trace rendered the sentinel call"
    );
    assert_eq!(
        rendered.profile_sessions_opened, 1,
        "profile reduced the sentinel call"
    );
    for (surface, output) in &rendered.surfaces {
        canary.assert_clean(output, surface);
    }
}

/// Data always, generic seal order: a capture loop failure still seals
/// the report (gap, settle as an error end, publish, then detach) and the
/// error stays the outer error. `finish_capture_with` takes no pause
/// policy, so this pins the order once; the real pause paths behind the
/// loop error — the `auto` hand-back and the `always` refusal — are pinned
/// by the held-child tests in `run.rs`, and both `always_wrap` texts by
/// its wrap unit tests. The signalled wrap is asserted here once to pin
/// the seal-plus-wrap composition: the interruption is named rather than
/// claimed as a success.
#[test]
fn failed_capture_loop_still_seals_the_report_in_order() {
    let mut phases = Vec::new();
    let result = finish_capture_with(
        &mut phases,
        Err(ObserverFatal::for_test(
            "pause: pause coordination cancelled".to_string(),
        )),
        |phases| phases.push("gap"),
        |phases, result| {
            phases.push("finish");
            assert_eq!(result.as_ref().ok(), Some(&CaptureEnd::Error));
            result.map_err(anyhow::Error::from)
        },
        |phases| {
            phases.push("detach");
            Ok(())
        },
        |phases, end, _detached| {
            assert_eq!(end, CaptureEnd::Error);
            phases.push("terminal");
            Ok(())
        },
    );
    assert_eq!(phases, ["gap", "finish", "terminal", "detach"]);
    let error = result.expect_err("the failed run still fails");
    let signals = SignalState::new();
    signals.observe(libc::SIGINT);
    let text = format!("{:#}", always_wrap(&signals, error));
    assert!(
        text.contains("pause coordination cancelled"),
        "the sealed error still names the cancellation: {text}"
    );
    assert!(
        text.contains("interrupted by SIGINT"),
        "a signalled run names the interruption, never a refusal: {text}"
    );
}

/// v070: a settled finish still seals (healthy twin for the settlement-
/// unknown path). The terminal runs before detach and the evidence is
/// returned.
#[test]
fn settlement_success_still_seals_the_report() {
    let mut phases = Vec::new();
    let mut observed = None;
    let result = finish_capture_with(
        &mut phases,
        Ok(CaptureEnd::DurationExpired),
        |phases| phases.push("gap"),
        |phases, result| {
            phases.push("finish");
            result.map_err(anyhow::Error::from)
        },
        |phases| {
            phases.push("detach");
            Ok(())
        },
        |phases, end, detached| {
            phases.push("terminal");
            observed = Some((end, detached));
            Ok(17)
        },
    );
    assert_eq!(result.unwrap(), 17);
    assert_eq!(observed, Some((CaptureEnd::DurationExpired, false)));
    assert_eq!(phases, ["finish", "terminal", "detach"]);
}

/// v070 RED: a finish (settlement) failure after capture must still seal
/// the report with child status unknown, then detach, then return the
/// error. The terminal runs even though the child disposition is unknown.
#[test]
fn settlement_failure_still_seals_the_report_with_unknown_child() {
    for loop_failed in [false, true] {
        let mut phases = Vec::new();
        let mut observed = None;
        let loop_result: Result<CaptureEnd, ObserverFatal> = if loop_failed {
            Err(ObserverFatal::for_test("loop failure".to_string()))
        } else {
            Ok(CaptureEnd::DurationExpired)
        };
        let result = finish_capture_with(
            &mut phases,
            loop_result,
            |phases| phases.push("gap"),
            |phases, result| {
                phases.push("finish");
                let _ = result?;
                anyhow::bail!("finish failure");
            },
            |phases| {
                phases.push("detach");
                Ok(())
            },
            |phases, end, detached| {
                phases.push("terminal");
                observed = Some((end, detached));
                Ok(17)
            },
        );
        let message = format!("{:#}", result.unwrap_err());
        assert!(
            message.contains("finish failure"),
            "loop_failed={loop_failed}: settlement error dropped: {message}"
        );
        if loop_failed {
            assert!(
                message.contains("loop failure"),
                "loop error dropped: {message}"
            );
            assert_eq!(observed, Some((CaptureEnd::Error, false)));
            assert_eq!(phases, ["gap", "finish", "terminal", "detach"]);
        } else {
            assert_eq!(observed, Some((CaptureEnd::DurationExpired, false)));
            assert_eq!(phases, ["finish", "terminal", "detach"]);
        }
    }
}

/// v070 RED: a quiesce-block settlement failure must still publish (with
/// unknown child) before detach, keeping every error.
#[test]
fn quiesce_settlement_failure_still_publishes_with_unknown_child() {
    let mut phases = Vec::new();
    let error = finish_quiesce_error(
        anyhow::anyhow!("quiesce failure"),
        Ok(CaptureEnd::DurationExpired),
        &mut phases,
        |phases| phases.push("gap"),
        |phases, _| {
            phases.push("settle");
            anyhow::bail!("settle failure");
        },
        |phases| {
            phases.push("publish");
            Ok(())
        },
        |phases| {
            phases.push("detach");
            Ok(())
        },
    );
    assert_eq!(phases, ["settle", "publish", "detach"]);
    let message = format!("{error:#}");
    assert!(
        message.contains("quiesce failure") && message.contains("settle failure"),
        "an error was dropped: {message}"
    );
}

/// v070: a clean terminal read seals fresh (healthy twin for the snapshot
/// fallback). No diagnostic, no error.
#[test]
fn terminal_snapshot_success_seals_fresh_with_no_gap() {
    let diagnosed = std::cell::Cell::new(false);
    let (value, error) = seal_terminal_or_last_good(Some(&5u64), Ok(8u64), |_| diagnosed.set(true))
        .expect("a clean read seals");
    assert_eq!(value, 8);
    assert!(error.is_none());
    assert!(!diagnosed.get(), "a clean read names no failure");
}

/// v070: a failed terminal read with a last good value seals from it with
/// a diagnostic and the error, so the caller files its named gap and
/// still exits nonzero.
#[test]
fn terminal_snapshot_failure_seals_from_last_good_with_gap() {
    let diagnosed = std::cell::Cell::new(false);
    let (value, error) =
        seal_terminal_or_last_good(Some(&5u64), Err(anyhow::anyhow!("STATS map gone")), |_| {
            diagnosed.set(true)
        })
        .expect("a last good value always seals");
    assert_eq!(value, 5);
    let message = format!("{:#}", error.expect("the failure stays an error"));
    assert!(message.contains("STATS map gone"), "{message}");
    assert!(diagnosed.get(), "the fallback must name the failure");
}

/// v070: a failed terminal read with no last good value has nothing to
/// seal from and returns the error.
#[test]
fn terminal_snapshot_failure_without_last_good_returns_the_error() {
    let diagnosed = std::cell::Cell::new(false);
    let result: Result<(u64, Option<anyhow::Error>)> =
        seal_terminal_or_last_good(None, Err(anyhow::anyhow!("STATS map gone")), |_| {
            diagnosed.set(true)
        });
    let message = format!("{:#}", result.unwrap_err());
    assert!(message.contains("STATS map gone"), "{message}");
    assert!(
        !diagnosed.get(),
        "with nothing to seal from there is no fallback to name"
    );
}
