// 614b P2#5: the shares-unchanged twin over a nonzero observed
// call/attribution surface. Both sides observe the same calls
// through the semantic state machine and render the same slot
// aggregates; only the hint evidence differs, so every rendered
// call, mechanism, cgroup-attribution, verdict and completeness
// surface must be identical.
#[test]
fn profile_v3_gap_exe_hints_do_not_move_call_or_attribution_surfaces() {
    use p11scope_ebpf_common::shape;
    let observed_state = || {
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        let mut event = init_event(0, 0x0D, shape::NONE, 0, 0, 0);
        event.cgroup_id = 111;
        state.observe(&event);
        state.observe(&event);
        state.observe(&event);
        state
    };
    let reports = || {
        let mut sign = report("C_Sign", 25, 2, false);
        sign.module = Some(crate::plan::ModuleId(0));
        sign.errors = 3;
        sign.total_ns = 2_500;
        sign.max_ns = 100;
        sign.rv_counts.insert(0, 22);
        sign.rv_counts.insert(5, 3);
        let mut encrypt = report("C_Encrypt", 7, 0, false);
        encrypt.module = Some(crate::plan::ModuleId(0));
        encrypt.rv_counts.insert(0, 7);
        vec![sign, encrypt]
    };
    let mut plain_ev = evidence();
    plain_ev.pid_descendant_gaps = 2;
    let mut armed_ev = evidence();
    armed_ev.pid_descendant_gaps = 2;
    armed_ev.gap_exe_hints = Some(GapExeHints {
        links_provider: 1,
        links_pkcs11_loader: 0,
        no_static_link_within_scope: 0,
        unknown: 1,
    });
    let plain = profile_json(
        &reports(),
        VersionedEvidence::wrap(&plain_ev),
        &observed_state(),
        &capture_fixture(),
        false,
    );
    let mut armed = profile_json(
        &reports(),
        VersionedEvidence::wrap(&armed_ev),
        &observed_state(),
        &capture_fixture(),
        false,
    );
    // Both controls really carry calls and attribution, and only
    // the armed side carries a nonzero hint split.
    let total_calls: u64 = plain["functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|function| function["calls"].as_u64().unwrap())
        .sum();
    assert_eq!(total_calls, 32, "twin must observe nonzero calls");
    assert_eq!(plain["mechanisms"][0]["calls"], 3);
    assert_eq!(plain["cgroups"][0]["calls"], 3);
    assert_eq!(plain["cgroups"][0]["mechanisms"][0]["calls"], 3);
    assert!(plain["evidence"].get("gap_exe_hints").is_none());
    assert_eq!(armed["evidence"]["gap_exe_hints"]["links_provider"], 1);
    assert_eq!(armed["evidence"]["gap_exe_hints"]["unknown"], 1);
    // Call/attribution surfaces match exactly, field by field.
    for surface in ["functions", "mechanisms", "sessions", "logins", "cgroups"] {
        assert_eq!(armed[surface], plain[surface], "{surface} must not move");
    }
    assert_eq!(
        armed["evidence"]["completeness"], plain["evidence"]["completeness"],
        "completeness must not move"
    );
    assert_eq!(
        armed["evidence"]["verdict_detail"], plain["evidence"]["verdict_detail"],
        "verdict must not move"
    );
    assert_eq!(
        armed["evidence"]["pid_descendant_gaps"],
        plain["evidence"]["pid_descendant_gaps"]
    );
    // With the hint split removed, the whole documents are equal:
    // the hint evidence is the only difference anywhere.
    armed["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("gap_exe_hints");
    assert_eq!(armed, plain);
}
#[test]
fn profile_v3_gap_exit_mappings_split_is_exact_when_armed() {
    let mut ev = evidence();
    ev.discovery.gap_exit_mappings = Some(GapExitMappings {
        mapped: 2,
        unknown: 3,
    });
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        profile["evidence"]["gap_exit_mappings"],
        serde_json::json!({"mapped": 2, "unknown": 3})
    );
    // 7.10b: the metrics lane hoists the armed split with the
    // same closed shape the profile lane publishes.
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert_eq!(
        metrics["evidence"]["gap_exit_mappings"],
        profile["evidence"]["gap_exit_mappings"]
    );
}
#[test]
fn profile_v3_gap_exit_mappings_absent_unless_armed() {
    let ev = evidence();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert!(profile["evidence"].get("gap_exit_mappings").is_none());
}
// The trace lane renders through the shared `versioned_evidence`
// hoist, so an armed `Evidence` publishes the split key in a
// trace terminal record too; 7.10b arms trace captures, so real
// armed traces carry it.
#[test]
fn trace_evidence_line_hoists_armed_gap_exit_mappings() {
    let line_for = |ev: &Evidence| {
        let line = crate::trace::evidence_line(ev, crate::attach::CapturePolicy::Allowlisted);
        serde_json::from_str::<serde_json::Value>(line.strip_prefix("EVIDENCE ").unwrap())
            .unwrap()
    };
    let mut armed = evidence();
    armed.discovery.gap_exit_mappings = Some(GapExitMappings {
        mapped: 1,
        unknown: 2,
    });
    assert_eq!(
        line_for(&armed)["gap_exit_mappings"],
        serde_json::json!({"mapped": 1, "unknown": 2})
    );
    assert!(
        line_for(&evidence()).get("gap_exit_mappings").is_none(),
        "unarmed evidence omits the key in trace too"
    );
}
// The exit-mapping split is informational, never a call, share,
// verdict, or completeness input: armed and plain renders of one
// observed surface differ only in the split key itself.
#[test]
fn profile_v3_gap_exit_mappings_do_not_move_call_or_attribution_surfaces() {
    use p11scope_ebpf_common::shape;
    let observed_state = || {
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        let mut event = init_event(0, 0x0D, shape::NONE, 0, 0, 0);
        event.cgroup_id = 111;
        state.observe(&event);
        state.observe(&event);
        state.observe(&event);
        state
    };
    let reports = || {
        let mut sign = report("C_Sign", 25, 2, false);
        sign.module = Some(crate::plan::ModuleId(0));
        sign.errors = 3;
        sign.total_ns = 2_500;
        sign.max_ns = 100;
        sign.rv_counts.insert(0, 22);
        sign.rv_counts.insert(5, 3);
        let mut encrypt = report("C_Encrypt", 7, 0, false);
        encrypt.module = Some(crate::plan::ModuleId(0));
        encrypt.rv_counts.insert(0, 7);
        vec![sign, encrypt]
    };
    let mut plain_ev = evidence();
    plain_ev.pid_descendant_gaps = 2;
    let mut armed_ev = evidence();
    armed_ev.pid_descendant_gaps = 2;
    armed_ev.discovery.gap_exit_mappings = Some(GapExitMappings {
        mapped: 1,
        unknown: 1,
    });
    let plain = profile_json(
        &reports(),
        VersionedEvidence::wrap(&plain_ev),
        &observed_state(),
        &capture_fixture(),
        false,
    );
    let mut armed = profile_json(
        &reports(),
        VersionedEvidence::wrap(&armed_ev),
        &observed_state(),
        &capture_fixture(),
        false,
    );
    let total_calls: u64 = plain["functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|function| function["calls"].as_u64().unwrap())
        .sum();
    assert_eq!(total_calls, 32, "twin must observe nonzero calls");
    assert!(plain["evidence"].get("gap_exit_mappings").is_none());
    assert_eq!(armed["evidence"]["gap_exit_mappings"]["mapped"], 1);
    assert_eq!(armed["evidence"]["gap_exit_mappings"]["unknown"], 1);
    for surface in ["functions", "mechanisms", "sessions", "logins", "cgroups"] {
        assert_eq!(armed[surface], plain[surface], "{surface} must not move");
    }
    assert_eq!(
        armed["evidence"]["completeness"], plain["evidence"]["completeness"],
        "completeness must not move"
    );
    assert_eq!(
        armed["evidence"]["verdict_detail"], plain["evidence"]["verdict_detail"],
        "verdict must not move"
    );
    assert_eq!(
        armed["evidence"]["pid_descendant_gaps"],
        plain["evidence"]["pid_descendant_gaps"]
    );
    armed["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("gap_exit_mappings");
    assert_eq!(armed, plain);
}
// 7.10b: the metrics lane carries both armed gap splits in its
// evidence object, with the same closed shapes the profile lane
// publishes.
#[test]
fn metrics_json_carries_armed_gap_splits() {
    let mut ev = evidence();
    ev.gap_exe_hints = Some(GapExeHints {
        links_provider: 2,
        links_pkcs11_loader: 1,
        no_static_link_within_scope: 4,
        unknown: 3,
    });
    ev.discovery.gap_exit_mappings = Some(GapExitMappings {
        mapped: 5,
        unknown: 6,
    });
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert_eq!(
        metrics["evidence"]["gap_exe_hints"],
        serde_json::json!({
            "label": "STATIC HINT",
            "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
            "links_provider": 2,
            "links_pkcs11_loader": 1,
            "no_static_link_within_scope": 4,
            "unknown": 3,
        })
    );
    assert_eq!(
        metrics["evidence"]["gap_exit_mappings"],
        serde_json::json!({"mapped": 5, "unknown": 6})
    );
    // Disarmed: both keys absent, never null.
    let plain = json(&reports_fixture(), &evidence(), &capture_fixture(), false);
    assert!(plain["evidence"].get("gap_exe_hints").is_none());
    assert!(plain["evidence"].get("gap_exit_mappings").is_none());
}
// 7.10b: the profile lane carries the armed target-exec split
// with the same STATIC HINT shape as the gap split.
#[test]
fn profile_json_carries_armed_target_exec_hints() {
    let mut ev = evidence();
    ev.target_exec_hints = Some(GapExeHints {
        links_provider: 1,
        links_pkcs11_loader: 0,
        no_static_link_within_scope: 2,
        unknown: 0,
    });
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        profile["evidence"]["target_exec_hints"],
        serde_json::json!({
            "label": "STATIC HINT",
            "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
            "links_provider": 1,
            "links_pkcs11_loader": 0,
            "no_static_link_within_scope": 2,
            "unknown": 0,
        })
    );
    // The gap keys stay independent: arming the PID consumer
    // publishes no gap split.
    assert!(profile["evidence"].get("gap_exe_hints").is_none());
    assert!(profile["evidence"].get("gap_exit_mappings").is_none());
    // Disarmed: the key absent, never null.
    let plain = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&evidence()),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert!(plain["evidence"].get("target_exec_hints").is_none());
}
// 7.10b: the metrics lane carries the armed target-exec split,
// with the same closed shape as the profile lane.
#[test]
fn metrics_json_carries_armed_target_exec_hints() {
    let mut ev = evidence();
    ev.target_exec_hints = Some(GapExeHints {
        links_provider: 0,
        links_pkcs11_loader: 1,
        no_static_link_within_scope: 0,
        unknown: 2,
    });
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert_eq!(
        metrics["evidence"]["target_exec_hints"],
        serde_json::json!({
            "label": "STATIC HINT",
            "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
            "links_provider": 0,
            "links_pkcs11_loader": 1,
            "no_static_link_within_scope": 0,
            "unknown": 2,
        })
    );
    let plain = json(&reports_fixture(), &evidence(), &capture_fixture(), false);
    assert!(plain["evidence"].get("target_exec_hints").is_none());
}
// 7.10b: the trace lane renders through the shared
// `versioned_evidence` hoist, so an armed `Evidence` publishes
// the target key in a trace terminal record too.
#[test]
fn trace_evidence_line_hoists_armed_target_exec_hints() {
    let line_for = |ev: &Evidence| {
        let line = crate::trace::evidence_line(ev, crate::attach::CapturePolicy::Allowlisted);
        serde_json::from_str::<serde_json::Value>(line.strip_prefix("EVIDENCE ").unwrap())
            .unwrap()
    };
    let mut armed = evidence();
    armed.target_exec_hints = Some(GapExeHints {
        links_provider: 1,
        links_pkcs11_loader: 1,
        no_static_link_within_scope: 1,
        unknown: 1,
    });
    assert_eq!(
        line_for(&armed)["target_exec_hints"],
        serde_json::json!({
            "label": "STATIC HINT",
            "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
            "links_provider": 1,
            "links_pkcs11_loader": 1,
            "no_static_link_within_scope": 1,
            "unknown": 1,
        })
    );
    assert!(
        line_for(&evidence()).get("target_exec_hints").is_none(),
        "unarmed evidence omits the key in trace too"
    );
}
// 7.10b twin: arming the gap splits in metrics never moves the
// call or layer surfaces. The armed side must carry the keys
// first (otherwise this passes by missing the feature), then
// every other surface must match the plain twin exactly.
#[test]
fn metrics_armed_gap_splits_do_not_move_call_or_layer_surfaces() {
    let reports = || {
        let mut sign = report("C_Sign", 25, 2, false);
        sign.module = Some(crate::plan::ModuleId(0));
        sign.errors = 3;
        sign.total_ns = 2_500;
        sign.max_ns = 100;
        sign.rv_counts.insert(0, 22);
        sign.rv_counts.insert(5, 3);
        vec![sign]
    };
    let mut plain_ev = evidence();
    plain_ev.pid_descendant_gaps = 2;
    let mut armed_ev = evidence();
    armed_ev.pid_descendant_gaps = 2;
    armed_ev.gap_exe_hints = Some(GapExeHints {
        links_provider: 1,
        links_pkcs11_loader: 0,
        no_static_link_within_scope: 0,
        unknown: 1,
    });
    armed_ev.discovery.gap_exit_mappings = Some(GapExitMappings {
        mapped: 1,
        unknown: 1,
    });
    let plain = json(&reports(), &plain_ev, &capture_fixture(), false);
    let mut armed = json(&reports(), &armed_ev, &capture_fixture(), false);
    // Both controls carry calls, and only the armed side carries
    // the splits.
    assert_eq!(plain["functions"][0]["calls"], 25);
    assert_eq!(armed["evidence"]["gap_exe_hints"]["links_provider"], 1);
    assert_eq!(armed["evidence"]["gap_exit_mappings"]["mapped"], 1);
    assert!(plain["evidence"].get("gap_exe_hints").is_none());
    assert!(plain["evidence"].get("gap_exit_mappings").is_none());
    for surface in ["functions", "layer_totals"] {
        assert_eq!(armed[surface], plain[surface], "{surface} must not move");
    }
    assert_eq!(
        armed["evidence"]["completeness"], plain["evidence"]["completeness"],
        "completeness must not move"
    );
    armed["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("gap_exe_hints");
    armed["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("gap_exit_mappings");
    assert_eq!(armed, plain);
}
// 7.10b twin: arming the target-exec split in profile never moves
// the call or attribution surfaces. The armed side must carry the
// key first, then every other surface must match exactly.
#[test]
fn profile_target_exec_hints_do_not_move_call_or_attribution_surfaces() {
    use p11scope_ebpf_common::shape;
    let observed_state = || {
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        let mut event = init_event(0, 0x0D, shape::NONE, 0, 0, 0);
        event.cgroup_id = 111;
        state.observe(&event);
        state.observe(&event);
        state.observe(&event);
        state
    };
    let reports = || {
        let mut sign = report("C_Sign", 25, 2, false);
        sign.module = Some(crate::plan::ModuleId(0));
        sign.errors = 3;
        sign.total_ns = 2_500;
        sign.max_ns = 100;
        sign.rv_counts.insert(0, 22);
        sign.rv_counts.insert(5, 3);
        vec![sign]
    };
    let plain_ev = evidence();
    let mut armed_ev = evidence();
    armed_ev.target_exec_hints = Some(GapExeHints {
        links_provider: 1,
        links_pkcs11_loader: 0,
        no_static_link_within_scope: 0,
        unknown: 0,
    });
    let plain = profile_json(
        &reports(),
        VersionedEvidence::wrap(&plain_ev),
        &observed_state(),
        &capture_fixture(),
        false,
    );
    let mut armed = profile_json(
        &reports(),
        VersionedEvidence::wrap(&armed_ev),
        &observed_state(),
        &capture_fixture(),
        false,
    );
    assert_eq!(plain["functions"][0]["calls"], 25);
    assert_eq!(armed["evidence"]["target_exec_hints"]["links_provider"], 1);
    assert!(plain["evidence"].get("target_exec_hints").is_none());
    for surface in ["functions", "mechanisms", "sessions", "logins", "cgroups"] {
        assert_eq!(armed[surface], plain[surface], "{surface} must not move");
    }
    assert_eq!(
        armed["evidence"]["completeness"], plain["evidence"]["completeness"],
        "completeness must not move"
    );
    assert_eq!(
        armed["evidence"]["verdict_detail"], plain["evidence"]["verdict_detail"],
        "verdict must not move"
    );
    armed["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("target_exec_hints");
    assert_eq!(armed, plain);
}
// B17 W2 RED: the v3 profile lane renders the ruled per-identity
// disclosure key with the exact closed shape, without moving the
// verdict: the disclosure is informational, never a PARTIAL cause.
// The metrics lane stays blind to it (profile-only, like the hint
// split above).
#[test]
fn profile_v3_reload_disclosure_renders_exact_shape_and_holds_complete() {
    use crate::semantic_capture::ReloadNotExcludedIdentity;
    let mut ev = evidence();
    ev.drain_proven = true;
    ev.instance_reload_not_excluded = Some(InstanceReloadNotExcluded {
        continued_across_global: 1,
        joined_across_global: 1,
        identities: vec![ReloadNotExcludedIdentity {
            file_slot: 0,
            ids: vec![1],
        }],
    });
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    assert_eq!(ev.verdict_detail, VERDICT_CLEAN_PROVEN);
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        profile["evidence"]["instance_reload_not_excluded"],
        serde_json::json!({
            "continued_across_global": 1,
            "joined_across_global": 1,
            "identities": [{"file_slot": 0, "ids": [1]}],
        })
    );
    assert_eq!(profile["evidence"]["completeness"], "COMPLETE");
    assert_eq!(profile["evidence"]["verdict_detail"], "clean_proven");
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert!(
        metrics["evidence"]
            .get("instance_reload_not_excluded")
            .is_none()
    );
}
// Settled transient pin omissions publish as notes with their proof
// (identity, window, loss counts at both ends) without moving the
// verdict in either lane; the key is absent when none settled.
#[test]
fn pin_omission_notes_render_exact_shape_and_hold_complete() {
    let mut ev = evidence();
    ev.drain_proven = true;
    ev.pin_omission_notes = vec![PinOmissionNote {
        kind: PIN_OMISSION_NOTE_KIND,
        path: "/opt/p11.so".into(),
        dev: (0, 37),
        ino: 150603,
        sha256: "611254bf118e3c4ef0f3ef3dd25667d984202ef10055b7d6d5da20d60898c5a5".into(),
        omitted_ns: 100,
        rejoined_ns: 150,
        settled_ns: 200,
        duration_ns: 50,
        module_entries_skipped_at_omission: 0,
        module_entries_skipped_at_settle: 0,
        module_history_skips_at_omission: 0,
        module_history_skips_at_settle: 0,
        module_refused_at_omission: false,
        module_refused_at_settle: false,
        module_lowered_at_omission: false,
        module_lowered_at_settle: false,
    }];
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    assert_eq!(ev.verdict_detail, VERDICT_CLEAN_PROVEN);
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        profile["evidence"]["pin_omission_notes"],
        serde_json::json!([{
            "kind": "transient_pin_omission",
            "path": "/opt/p11.so",
            "dev": [0, 37],
            "ino": 150603,
            "sha256": "611254bf118e3c4ef0f3ef3dd25667d984202ef10055b7d6d5da20d60898c5a5",
            "omitted_ns": 100,
            "rejoined_ns": 150,
            "settled_ns": 200,
            "duration_ns": 50,
            "module_entries_skipped_at_omission": 0,
            "module_entries_skipped_at_settle": 0,
            "module_history_skips_at_omission": 0,
            "module_history_skips_at_settle": 0,
            "module_refused_at_omission": false,
            "module_refused_at_settle": false,
            "module_lowered_at_omission": false,
            "module_lowered_at_settle": false,
        }])
    );
    assert_eq!(profile["evidence"]["completeness"], "COMPLETE");
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert_eq!(
        metrics["evidence"]["pin_omission_notes"][0]["kind"], "transient_pin_omission",
        "metrics carries the settled note too"
    );
    assert_eq!(metrics["evidence"]["completeness"], "COMPLETE");
    let clean = evidence();
    let clean_profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&clean),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert!(
        clean_profile["evidence"]
            .get("pin_omission_notes")
            .is_none(),
        "absent when none settled"
    );
}
// B17 W2 control twin: without a producer the key is absent, never
// zero or null.
#[test]
fn profile_v3_reload_disclosure_absent_without_producer() {
    let ev = evidence();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert!(
        profile["evidence"]
            .get("instance_reload_not_excluded")
            .is_none()
    );
}
#[test]
fn metrics_serializes_actual_attach_backend_metadata() {
    let pid_fallback = crate::attach::select_session_backend(
        crate::attach::BackendSelection::Auto,
        true,
        || panic!("PID scope must use the PID-filter probe"),
        || Err("not supported".to_owned()),
    )
    .unwrap();
    assert_eq!(pid_fallback.backend, crate::attach::AttachBackend::Singles);
    for (scope, selection, fallback, scope_filter, expected) in [
        (
            "pid",
            "singles",
            None,
            Some("perf-task+bpf"),
            serde_json::json!({"selection": "singles", "fallback": null, "scope_filter": "perf-task+bpf"}),
        ),
        (
            "pid",
            "multi",
            None,
            Some("kernel-pid+bpf"),
            serde_json::json!({"selection": "multi", "fallback": null, "scope_filter": "kernel-pid+bpf"}),
        ),
        (
            "pid",
            "auto",
            pid_fallback.fallback.as_deref(),
            Some("perf-task+bpf"),
            serde_json::json!({"selection": "auto", "fallback": "uprobe-multi under --pid needs a proven kernel pid filter: not supported", "scope_filter": "perf-task+bpf"}),
        ),
        (
            "system",
            "multi",
            None,
            None,
            serde_json::json!({"selection": "multi", "fallback": null, "scope_filter": null}),
        ),
        (
            "cgroup",
            "singles",
            None,
            None,
            serde_json::json!({"selection": "singles", "fallback": null, "scope_filter": null}),
        ),
    ] {
        let mut ev = evidence();
        ev.attach_backend = AttachBackendEvidence {
            selection,
            fallback: fallback.map(str::to_owned),
            scope_filter,
        };
        let capture = CaptureMeta {
            scope,
            caller: None,
            ..capture_fixture()
        };
        let document = json(&reports_fixture(), &ev, &capture, false);
        assert_eq!(document["evidence"]["attach_backend"], expected);
    }
}

/// P0-only ship vehicle: the build flavor maps to a structured
/// availability status, both directions. Stubbed builds disclaim
/// attribute coverage with the finite `not_enabled` reason; FULL
/// builds report available with no reason.
#[test]
fn object_capture_status_for_build_both_directions() {
    let stubbed = ObjectCaptureEvidence::for_build(true);
    assert!(!stubbed.available);
    assert_eq!(stubbed.reason, Some("not_enabled"));
    let wired = ObjectCaptureEvidence::for_build(false);
    assert!(wired.available);
    assert_eq!(wired.reason, None);
}

/// The profile document carries object-capture status as structured
/// evidence, both directions; the production builder wires the
/// session source (pinned alongside, since fixtures pin FULL).
#[test]
fn profile_carries_object_capture_status() {
    for stubbed in [false, true] {
        let mut ev = evidence();
        ev.object_capture = ObjectCaptureEvidence::for_build(stubbed);
        let document = json(&reports_fixture(), &ev, &capture_fixture(), false);
        let expected = if stubbed {
            serde_json::json!({"available": false, "reason": "not_enabled"})
        } else {
            serde_json::json!({"available": true, "reason": null})
        };
        assert_eq!(document["evidence"]["object_capture"], expected);
    }
    use crate::test_support::split_sources as ss;
    let profile = crate::test_support::capture_text::body("fn capture_profile");
    let trace = crate::test_support::capture_text::body("fn capture_trace");
    let document = ss::item_body("src/run/root_fence_runtime.rs", "fn document");
    assert!(
        profile.contains("session.object_capture_evidence()")
            && profile.contains("context.1.object_capture_evidence()")
            && trace.contains("context.1.object_capture_evidence()")
            && document.contains("session.object_capture_evidence()"),
        "evidence_for must wire the session status"
    );
    ss::assert_absent_in_run(
        "Session::object_capture_evidence()",
        "output evidence never re-reads the global cache",
    );
    let fence = ss::read("src/run/root_fence_runtime.rs");
    assert!(
        !fence.contains("Session::object_capture_evidence()"),
        "output evidence never re-reads the global cache"
    );
}
