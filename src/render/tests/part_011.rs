#[test]
fn unproven_terminal_drain_forces_partial_without_fabricating_a_gap() {
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    ev.mark_terminal_drain_unproven();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.in_flight_at_end, 0);
    assert_eq!(ev.event_loss, 0);
    assert_eq!(ev.malformed_records, 0);
    let value = serde_json::to_value(&ev).unwrap();
    assert!(value.get("terminal_drain_unproven").is_none());
}

/// Slow-sink drops lose data only when stdout carried the data (trace
/// without `-o`); a profile/metrics/`-o` stdout carries display frames,
/// so there the drops are stated but are no observation gap.
#[test]
fn sink_drops_force_partial_only_when_stdout_is_the_data_sink() {
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    ev.scheduling.sink_dropped_bytes = 1024;
    ev.scheduling.sink_timeouts = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE", "display-only drops");
    assert_eq!(ev.scheduling.sink_dropped_bytes, 1024);
    assert_eq!(ev.scheduling.sink_timeouts, 1);
    ev.stdout_data_sink = true;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
    assert_eq!(
        ev.gap_classes.observation.causes,
        ["scheduling.sink_dropped_bytes"]
    );
}

#[test]
fn terminal_drain_truncation_forces_partial() {
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    ev.scheduling.terminal_drain_truncated = true;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
}

/// F4: frame-budget deferrals are scheduling evidence, never an
/// observation loss — a document with deferrals and no skips stays
/// exact, whatever the count.
#[test]
fn discovery_deferrals_are_scheduling_evidence_never_a_loss() {
    let mut ev = evidence();
    ev.scheduling.discovery_deferrals = 3;
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    assert!(ev.gap_classes.observation.causes.is_empty());
    let value = serde_json::to_value(&ev).unwrap();
    assert_eq!(value["scheduling"]["discovery_deferrals"], 3);
}

#[test]
fn scheduling_evidence_serializes_with_declared_policy() {
    let value = serde_json::to_value(evidence()).unwrap();
    let scheduling = value
        .get("scheduling")
        .expect("scheduling evidence is serialized");
    assert_eq!(scheduling["sink_policy"], "bounded-wait-drop");
    for key in [
        "drain_repolls",
        "drain_budget_exhaustions",
        "capture_event_loss",
        "detach_event_loss",
        "capture_discovery_loss",
        "detach_discovery_loss",
        "terminal_drain_bound",
        "terminal_drain_truncated",
        "sink_policy",
        "sink_stall_ms",
        "sink_timeouts",
        "sink_dropped_bytes",
        "phase_ms",
        "phase_mono_ns",
        "max_inter_drain_gap_ms",
        "discovery_deferrals",
        "stage_ms",
        "stage_invocations",
        "stage_unknown_clock",
        "longest_op",
        "inter_drain_gap",
        "newcomer_queue",
        "resource",
        "tail_publishes",
        "tail_skips",
    ] {
        assert!(
            scheduling.get(key).is_some(),
            "scheduling evidence lacks {key}"
        );
    }
    for key in ["discovery", "drain", "maps", "render", "detach"] {
        assert!(
            scheduling["phase_ms"].get(key).is_some(),
            "phase timers lack {key}"
        );
    }
}

#[test]
fn phase_mono_ns_serializes_with_nulls_and_closed_reason() {
    let value = serde_json::to_value(evidence()).unwrap();
    let phase = &value["scheduling"]["phase_mono_ns"];
    for key in [
        "attach_mono_ns",
        "loop_start_mono_ns",
        "loop_end_mono_ns",
        "loop_end_reason",
    ] {
        assert!(phase.get(key).is_some(), "phase stamps lack {key}");
    }
    assert!(phase["attach_mono_ns"].is_null());
    assert!(phase["loop_start_mono_ns"].is_null());
    assert!(phase["loop_end_mono_ns"].is_null());
    assert_eq!(phase["loop_end_reason"], LOOP_END_UNSTARTED);
    let stamped = PhaseMonoNs {
        attach_mono_ns: Some(100),
        loop_start_mono_ns: Some(200),
        loop_end_mono_ns: Some(300),
        loop_end_reason: LOOP_END_EXPIRY,
    };
    let value = serde_json::to_value(stamped).unwrap();
    assert_eq!(value["attach_mono_ns"], 100);
    assert_eq!(value["loop_start_mono_ns"], 200);
    assert_eq!(value["loop_end_mono_ns"], 300);
    assert_eq!(value["loop_end_reason"], "expiry");
}

#[test]
fn history_loss_reaches_profile_json_trace_and_stderr_with_zero_pending() {
    let mut state = crate::semantics::State::new(&init_plan());
    state.reject_history(&init_event(0, 1, 0, 0, 0, 0));
    let mut ev = evidence();
    ev.semantic_history_drops = state.semantic_evidence().semantic_history_drops;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(state.pending_at_end(), 0);
    let capture = CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let value = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);
    assert_eq!(value["evidence"]["semantic_history_drops"], 1);
    assert_eq!(value["evidence"]["completeness"], "PARTIAL");
    assert!(
        crate::trace::evidence_line(&ev, CapturePolicy::Allowlisted)
            .contains("\"semantic_history_drops\":1")
    );
    assert!(
        live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        )
        .contains("semantic_history_drops=1")
    );
    let text = value.to_string();
    assert!(!text.contains("task_cookie"));
    assert!(!text.contains("exec_id"));
    ev.semantic_history_drops = u64::MAX;
    let _ = live(
        &[],
        &ev,
        Duration::ZERO,
        "/x.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
}

#[test]
fn any_gap_forces_partial() {
    for mutate in [
        (|e: &mut Evidence| e.attach_failures.push("boom".into())) as fn(&mut Evidence),
        // A NULL-pointer skip is not a gap (it cannot be called);
        // any other entry skip is.
        |e: &mut Evidence| {
            e.skipped.push(SkippedOut {
                name: "C_X".into(),
                reason: ENTRY_UNAVAILABLE.into(),
            })
        },
        |e: &mut Evidence| e.aliased.push(vec!["C_A".into(), "C_B".into()]),
        |e: &mut Evidence| e.in_flight_at_end = 1,
        |e: &mut Evidence| e.surfaces[0].walk = "known_prefix".into(),
        |e: &mut Evidence| e.surfaces[0].acquisition = "error: boom".into(),
        |e: &mut Evidence| e.vendor_interfaces = 1,
        |e: &mut Evidence| e.interface_list = "error: boom".into(),
        |e: &mut Evidence| e.event_loss = 1,
        |e: &mut Evidence| e.start_insert_failures = 1,
        |e: &mut Evidence| e.unmatched_returns = 1,
        |e: &mut Evidence| e.rv_update_failures = 1,
        |e: &mut Evidence| e.cgroup_scope_failures = 1,
        |e: &mut Evidence| e.abi_refusals = 1,
        |e: &mut Evidence| e.semantic_capture_failures = 1,
        |e: &mut Evidence| e.unregistered_mechanisms = 1,
        |e: &mut Evidence| e.template_tail_failures = 1,
        |e: &mut Evidence| e.process_tracking_failures = 1,
        |e: &mut Evidence| e.process_tracking_evictions = 1,
        |e: &mut Evidence| e.state_reconciliations = 1,
        |e: &mut Evidence| e.session_cancel_ambiguities = 1,
        |e: &mut Evidence| e.session_cancel_unknown_flags = 1,
        |e: &mut Evidence| e.operation_state_imports = 1,
        |e: &mut Evidence| e.auth_state_ambiguities = 1,
        |e: &mut Evidence| e.async_target_failures = 1,
        |e: &mut Evidence| e.async_orphans = 1,
        |e: &mut Evidence| e.async_duplicates = 1,
        |e: &mut Evidence| e.async_evictions = 1,
        |e: &mut Evidence| e.fork_state_ambiguities = 1,
        |e: &mut Evidence| e.semantic_state_drops = 1,
        |e: &mut Evidence| e.semantic_history_drops = 1,
        |e: &mut Evidence| e.pending_at_end = 1,
        |e: &mut Evidence| e.malformed_records = 1,
        |e: &mut Evidence| e.templates_truncated = true,
        |e: &mut Evidence| e.shape_decode_total_failures = 1,
    ] {
        let mut ev = evidence();
        mutate(&mut ev);
        ev.verdict();
        assert_eq!(
            ev.completeness, "PARTIAL",
            "a gap must never read as COMPLETE"
        );
    }
}

#[test]
fn orphan_ops_and_unmatched_closes_do_not_affect_completeness() {
    // Informational evidence fields, not attach/loss gaps: a capture
    // that started mid-operation is still COMPLETE for what it saw.
    let mut ev = evidence();
    ev.orphan_ops = 3;
    ev.unmatched_closes = 2;
    ev.process_tracking_fallbacks = 4;
    ev.shape_decode_failures = 4;
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
}

#[test]
fn live_view_shows_inflight_rows_and_marks_aliases() {
    let mut ev = evidence();
    ev.verdict();
    let out = live(
        &[
            report("C_Sign", 10, 0, false),
            report("C_WaitForSlotEvent", 0, 1, true),
        ],
        &ev,
        Duration::from_secs(65),
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    assert!(out.contains("C_Sign"));
    // Zero-call rows still appear when a call is in flight.
    assert!(out.contains("C_WaitForSlotEvent (aliased)"));
    assert!(out.contains("up 00:01:05"));
    assert!(out.contains("mode profile"));
    assert!(out.contains("approximation"));
}
fn mech_stat(calls: u64, errors: u64) -> crate::semantics::MechStat {
    crate::semantics::MechStat {
        calls,
        errors,
        ..Default::default()
    }
}

/// Demo journey 2: the human `profile` text names the mechanisms the
/// capture observed, under the function table — the same ids the JSON
/// `mechanisms[]` carries, with calls/errors and no parameters.
#[test]
fn live_view_lists_mechanisms_under_the_function_table() {
    let mut ev = evidence();
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
        [(0x250, mech_stat(8, 1)), (0x9999, mech_stat(2, 0))]
            .into_iter()
            .collect();
    let out = live_scoped_with_verbosity(
        &[report("C_Sign", 10, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("MECHANISM"), "{out}");
    assert!(out.contains("CKM_SHA256"), "{out}");
    assert!(out.contains("0x9999"), "{out}");
    let function = out.find("FUNCTION").expect("function table");
    let mechanism = out.find("MECHANISM").expect("mechanism table");
    let evidence = out.find("Evidence:").expect("evidence line");
    assert!(
        function < mechanism && mechanism < evidence,
        "mechanisms render under the function table: {out}"
    );
}

#[test]
fn live_view_names_listed_vendor_id() {
    let mut ev = evidence();
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
        [(0xCE53_4351, mech_stat(5, 0))].into_iter().collect();
    let out = live_scoped_with_verbosity(
        &[report("C_GenerateKeyPair", 5, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("CKM_NSS_AES_KEY_WRAP"), "{out}");
}

#[test]
fn live_view_shows_unnamed_vendor_id_by_number() {
    let mut ev = evidence();
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
        [(0xCE53_43A9, mech_stat(5, 0))].into_iter().collect();
    let out = live_scoped_with_verbosity(
        &[report("C_GenerateKeyPair", 5, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("vendor-defined 0xce5343a9"), "{out}");
}

#[test]
fn live_view_shows_unknown_standard_id_by_number() {
    let mut ev = evidence();
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
        [(0x0000_FFFF, mech_stat(3, 1))].into_iter().collect();
    let out = live_scoped_with_verbosity(
        &[report("C_SignInit", 3, 1, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("unknown 0xffff"), "{out}");
}

#[test]
fn live_view_notes_mechanism_table_overflow() {
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
        [(0x250, mech_stat(8, 1))].into_iter().collect();
    let render = |overflow: u64| {
        let mut ev = evidence();
        ev.mechanism_id_overflow = overflow;
        ev.verdict();
        live_scoped_with_verbosity(
            &[report("C_Sign", 8, 1, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        )
    };
    let out = render(3);
    assert!(
        out.contains("plus 3 further mechanism observations beyond the 256-id table"),
        "{out}"
    );
    let one = render(1);
    assert!(
        one.contains("plus 1 further mechanism observation beyond the 256-id table"),
        "{one}"
    );
    let clean = render(0);
    assert!(!clean.contains("beyond the 256-id table"), "{clean}");
}

#[test]
fn live_view_without_mechanisms_shows_no_table() {
    let mut ev = evidence();
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[report("C_Sign", 10, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    assert!(!out.contains("MECHANISM"), "{out}");
}

/// Live rows at a forwarding layer carry the `(forwarding layer)`
/// marker; provider rows do not. The table holds two `C_Sign` rows,
/// exactly one marked.
#[test]
fn live_table_marks_forwarding_layer_rows() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[outer, inner],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    assert!(out.contains("C_Sign (forwarding layer)"), "{out}");
    assert_eq!(out.matches("C_Sign").count(), 2, "{out}");
    assert_eq!(out.matches("(forwarding layer)").count(), 1, "{out}");
}

/// A marked long-name row stays inside the name field: its CALLS
/// value aligns with the header's CALLS column instead of pushing
/// the row's columns right.
#[test]
fn live_table_forwarding_marker_keeps_column_alignment() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_GetAttributeValue", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[outer, inner],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    let header = out
        .lines()
        .find(|line| line.starts_with("FUNCTION"))
        .expect("function table header");
    let calls_col = header.find("CALLS").expect("CALLS column");
    let marked = out
        .lines()
        .find(|line| line.contains("C_GetAttributeValue (forwarding layer)"))
        .expect("marked long-name row");
    assert_eq!(
        &marked[calls_col..calls_col + 5],
        "  500",
        "marked row CALLS aligns with the header: {out}"
    );
    let plain = out
        .lines()
        .find(|line| line.starts_with("C_Sign "))
        .expect("unmarked row");
    assert_eq!(
        &plain[calls_col..calls_col + 5],
        "  744",
        "unmarked row CALLS aligns with the header: {out}"
    );
}

/// The live name field sizes to the longest rendered name (min 28),
/// not a fixed width: short frames stay compact, long marked rows expand.
#[test]
fn live_table_name_field_sizes_to_longest_rendered_name() {
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.path = "/opt/libbackend.so".into();
    let mut row = report("C_Sign", 10, 0, false);
    row.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![backend];
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[row],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    let header = out
        .lines()
        .find(|line| line.starts_with("FUNCTION"))
        .expect("function table header");
    let calls_col = header.find("CALLS").expect("CALLS column");
    // Name width + gap + PROVIDER column + gap + CALLS right-offset.
    assert_eq!(
        calls_col,
        28 + 1 + 16 + 1 + 3,
        "a short frame uses the min width 28: {out}"
    );
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.path = "/opt/libforward.so".into();
    let mut backend2 = discovered_fixture();
    backend2.id = ModuleId(8);
    backend2.admission_class = Some("corroborated");
    backend2.path = "/opt/libbackend.so".into();
    let mut outer = report("C_GetAttributeValue", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev2 = evidence();
    ev2.discovery.modules = vec![layer, backend2];
    ev2.verdict();
    let out2 = live_scoped(
        &[outer, inner],
        &ev2,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    let header2 = out2
        .lines()
        .find(|line| line.starts_with("FUNCTION"))
        .expect("function table header");
    let calls_col2 = header2.find("CALLS").expect("CALLS column");
    // Name width + gap + PROVIDER column + gap + CALLS right-offset.
    assert_eq!(
        calls_col2,
        38 + 1 + 16 + 1 + 3,
        "a long marked row expands the field to its rendered name: {out2}"
    );
}

/// Demo journey 2, empty side: with observed mechanism-carrying
/// calls on layout-unproven slots but no attributed mechanisms, the
/// human view says so in one plain line naming the count-only gap
/// and how to get mechanisms, instead of omitting the section. The
/// line sits under the function table, above Evidence.
#[test]
fn live_view_without_mechanisms_names_the_attribution_gap() {
    let mut ev = evidence();
    ev.semantic_unverified_slots = 212;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped_with_verbosity(
        &[unverified_report("C_SignInit", 2)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        out.contains(
            "Mechanisms: none attributed - 212 functions named from the standard table, \
             unconfirmed; add --manifest for provider files with unverified tables to confirm their layouts (see Coverage)."
        ),
        "{out}"
    );
    let function = out.find("FUNCTION").expect("function table");
    let note = out
        .find("Mechanisms: none attributed")
        .expect("mechanisms note");
    let evidence = out.find("Evidence:").expect("evidence line");
    assert!(
        function < note && note < evidence,
        "mechanisms note renders under the function table: {out}"
    );
}

/// Concise keeps one manifest remedy (coverage); verbose keeps every
/// hint the observed calls could use. Three identical nags in one
/// concise report bury the result, and nags for calls a manifest
/// could not attribute bury it in verbose too.
#[test]
fn concise_frame_mentions_manifest_once() {
    let mut unattested = discovered_fixture();
    unattested.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![unattested];
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let row = report("C_Sign", 2, 0, false);
    let concise = live_scoped_with_verbosity(
        std::slice::from_ref(&row),
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Concise,
    );
    assert_eq!(
        concise.matches("--manifest").count(),
        1,
        "concise keeps one manifest hint: {concise}"
    );
    // Verbose repeats every hint only for calls a manifest could
    // attribute: mechanism-carrying calls on unproven slots.
    let verbose = live_scoped_with_verbosity(
        &[unverified_report("C_SignInit", 2)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose.matches("--manifest").count() >= 3,
        "verbose keeps every hint: {verbose}"
    );
}

/// Unverified slots with every mapped provider attested (partial
/// manifest coverage, e.g. a manifest/scan conflict): the manifest
/// remedy would mislead, so the note records the bare fact.
#[test]
fn live_view_without_mechanisms_on_partial_coverage_says_none_recorded() {
    let mut attested = discovered_fixture();
    attested.sources = vec!["scan", "manifest"];
    let mut ev = evidence();
    ev.discovery.modules = vec![attested];
    ev.semantic_unverified_slots = 106;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[report("C_SignInit", 6, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    assert!(
        out.contains("Mechanisms: none recorded for the observed calls."),
        "{out}"
    );
    // The note itself offers no manifest remedy; the coverage line
    // above it still names the unconfirmed names.
    let note = out
        .lines()
        .find(|line| line.starts_with("Mechanisms:"))
        .expect("mechanisms note: {out}");
    assert!(!note.contains("--manifest"), "{out}");
}

/// Empty mechanisms with fully attested slots: the observed
/// mechanism-carrying calls produced no attributed mechanism, so
/// the note says exactly that and offers no manifest remedy.
#[test]
fn live_view_without_mechanisms_on_verified_slots_says_none_recorded() {
    let mut ev = evidence();
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[report("C_SignInit", 1, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    assert!(
        out.contains("Mechanisms: none recorded for the observed calls."),
        "{out}"
    );
    assert!(!out.contains("--manifest"), "{out}");
}

/// Owner window (2026-11-13): every observed call is on a proven
/// slot and none carries a mechanism, while unrelated idle modules
/// stay unverified. The note says plainly that no
/// mechanism-carrying call was seen instead of blaming the layout
/// and prescribing --manifest. Concise and verbose agree.
#[test]
fn live_view_without_mechanism_carrying_calls_says_so_plainly() {
    let mut unattested = discovered_fixture();
    unattested.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![unattested];
    ev.semantic_unverified_slots = 136;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let reports = [
        "C_DestroyObject",
        "C_GenerateRandom",
        "C_CloseSession",
        "C_DecryptMessage",
        "C_EncryptMessage",
    ]
    .map(|name| report(name, 6, 0, false));
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let out = live_scoped_with_verbosity(
            &reports,
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            verbosity,
        );
        let note = out
            .lines()
            .find(|line| line.starts_with("Mechanisms:"))
            .expect("mechanisms note: {out}");
        assert_eq!(
            note, "Mechanisms: no calls that carry a mechanism were seen.",
            "{out}"
        );
    }
}

/// Same plain note with nothing unverified at all: a fully proven
/// capture whose calls carry no mechanism explains itself the
/// same way.
#[test]
fn live_view_without_mechanism_carrying_calls_says_so_when_verified() {
    let mut ev = evidence();
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[report("C_GetInfo", 1, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    let note = out
        .lines()
        .find(|line| line.starts_with("Mechanisms:"))
        .expect("mechanisms note: {out}");
    assert_eq!(
        note, "Mechanisms: no calls that carry a mechanism were seen.",
        "{out}"
    );
}

/// Mechanism-carrying calls on proven slots but nothing attributed
/// (every value outside the registry, for example): the note
/// records the bare fact. Idle unverified modules elsewhere must
/// not pull a --manifest remedy into this window's note.
#[test]
fn live_view_with_carrying_calls_on_verified_slots_says_none_recorded() {
    let mut unattested = discovered_fixture();
    unattested.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![unattested];
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped_with_verbosity(
        &[report("C_SignInit", 2, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    let note = out
        .lines()
        .find(|line| line.starts_with("Mechanisms:"))
        .expect("mechanisms note: {out}");
    assert_eq!(
        note, "Mechanisms: none recorded for the observed calls.",
        "{out}"
    );
}

/// Named but layout-unproven slots (an exports-only proof) whose
/// observed calls carry no mechanism: --manifest could not
/// attribute anything for this window, so the note stays plain.
#[test]
fn live_view_with_noncarrying_calls_on_unverified_slots_says_so_plainly() {
    let mut unattested = discovered_fixture();
    unattested.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![unattested];
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped_with_verbosity(
        &[unverified_report("C_CloseSession", 3)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    let note = out
        .lines()
        .find(|line| line.starts_with("Mechanisms:"))
        .expect("mechanisms note: {out}");
    assert_eq!(
        note, "Mechanisms: no calls that carry a mechanism were seen.",
        "{out}"
    );
}
