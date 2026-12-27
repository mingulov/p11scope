
fn base_event() -> Event {
    Event {
        ts_ns: 0,
        duration_ns: 18_000,
        pid_tgid: (12345u64 << 32) | 12401,
        cgroup_id: 0,
        session: SESSION_NONE,
        mechanism: MECH_NONE,
        rv: 0,
        p0: 0,
        p1: 0,
        p2: 0,
        slot: 0,
        user_type: USER_TYPE_NONE,
        shape: shape::NONE,
        attr_types: [0; 8],
        attr_count: 0,
        attr_total: 0,
        attr_bools: 0,
        attr_bools_seen: 0,
        ..Event::default()
    }
}

#[test]
fn known_event_renders_the_documented_line_shape() {
    let mut ev = base_event();
    ev.mechanism = pkcs11_types::CkMechanismType::RSA_PKCS_PSS.0;
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::RSA_PKCS_PSS;
    ev.p0 = 0x0000_0250; // CKM_SHA256
    ev.p1 = 0x2; // CKG_MGF1_SHA256
    ev.p2 = 32;

    // Wall time 12:00:01.123456 UTC.
    let wall_ns = 12u128 * 3_600_000_000_000 + 1_123_456_000;
    let line = format_line(&ev, wall_ns, "C_SignInit", Some(7));

    // Duration formatting is reused verbatim from `render::fmt_ns`
    // (one decimal place at µs scale) rather than a second formatter
    // — "18.0µs", not the spec prose's illustrative "18µs".
    assert_eq!(
        line,
        "12:00:01.123456 Unknown executable (PID 12345, TID 12401) sess#7 C_SignInit \
             CKM_RSA_PKCS_PSS(hash=SHA256 mgf=MGF1_SHA256 salt=32) -> CKR_OK 18.0us"
    );
}

#[test]
fn vendor_mechanism_renders_as_hex() {
    let mut ev = base_event();
    ev.mechanism = 0x8000_1042;
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::NONE;

    let line = format_line(&ev, 0, "C_EncryptInit", None);
    assert!(line.contains("0x80001042"), "line: {line}");
    assert!(
        !line.contains("sess#"),
        "no session pseudonym must appear when none resolved"
    );
}

#[test]
fn tagged_maximum_mechanism_id_renders_as_hex() {
    let ev = Event {
        mechanism: u64::MAX,
        capture: capture::MECHANISM_VALUE,
        ..base_event()
    };

    let line = format_line(&ev, 0, "C_EncryptInit", None);
    assert!(
        line.contains(" C_EncryptInit 0xffffffffffffffff -> CKR_OK"),
        "line: {line}"
    );
}

#[test]
fn known_mechanism_id_with_no_decoded_shape_still_renders_by_name_only() {
    let mut ev = base_event();
    ev.mechanism = pkcs11_types::CkMechanismType::AES_GCM.0;
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::NONE; // e.g. decode failed this call

    let line = format_line(&ev, 0, "C_EncryptInit", None);
    assert!(line.contains("CKM_AES_GCM"), "line: {line}");
    assert!(
        !line.contains("CKM_AES_GCM("),
        "no parameters rendered without a decoded shape: {line}"
    );
}

#[test]
fn des3_mechanism_renders_by_shared_table_name_not_hex() {
    // v081-trace-names: trace resolves through the shared
    // `mechanism_names` registry, so a standard id outside the
    // old two-name copy (DES3 = 0x132) renders by name.
    let mut ev = base_event();
    ev.mechanism = 0x0000_0132; // CKM_DES3_ECB
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::NONE;

    let line = format_line(&ev, 0, "C_EncryptInit", None);
    assert_eq!(
        line,
        "00:00:00.000000 Unknown executable (PID 12345, TID 12401) C_EncryptInit \
             CKM_DES3_ECB -> CKR_OK 18.0us"
    );
}

#[test]
fn unregistered_standard_mechanism_stays_bare_hex() {
    // Unknown values stay hex: no `unknown 0x…` profile prefix,
    // no guessed name.
    let mut ev = base_event();
    ev.mechanism = 0x0000_FFFF;
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::NONE;

    let line = format_line(&ev, 0, "C_EncryptInit", None);
    assert_eq!(
        line,
        "00:00:00.000000 Unknown executable (PID 12345, TID 12401) C_EncryptInit \
             0xffff -> CKR_OK 18.0us"
    );
}

#[test]
fn listed_vendor_mechanism_renders_by_shared_table_name() {
    // The shared registry's display-only vendor fallthrough
    // applies to trace too: a listed NSS id renders by name,
    // exactly as profile text renders it.
    let mut ev = base_event();
    ev.mechanism = 0xCE53_4351; // CKM_NSS_AES_KEY_WRAP
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::NONE;

    let line = format_line(&ev, 0, "C_WrapKey", None);
    assert!(
        line.contains(" C_WrapKey CKM_NSS_AES_KEY_WRAP -> CKR_OK"),
        "line: {line}"
    );
}

#[test]
fn trace_labels_match_the_shared_registry_or_bare_hex() {
    // No-copy parity: every sampled id renders the shared
    // registry's exact name (standard and listed-vendor alike)
    // or the bare hex fallback — a second table here, or a
    // renamed copy, fails this test.
    for (id, want) in [
        (0x0000_000D, "CKM_RSA_PKCS_PSS"),
        (0x0000_1087, "CKM_AES_GCM"),
        (0x0000_0132, "CKM_DES3_ECB"),
        (0x0000_1041, "CKM_ECDSA"),
        (0xCE53_4351, "CKM_NSS_AES_KEY_WRAP"),
        (0x0000_FFFF, "0xffff"),
        (0x8000_1042, "0x80001042"),
        (u64::MAX, "0xffffffffffffffff"),
    ] {
        assert_eq!(
            crate::mechanism_names::mechanism_name(id),
            if want.starts_with("0x") {
                None
            } else {
                Some(want)
            },
            "shared registry spelling for 0x{id:x}"
        );
        assert_eq!(mechanism_label(id), want, "id 0x{id:x}");
    }
}

#[test]
fn errored_call_shows_its_ck_rv() {
    let mut ev = base_event();
    ev.rv = 0x60; // CKR_KEY_HANDLE_INVALID
    let line = format_line(&ev, 0, "C_Sign", Some(3));
    assert!(line.contains("CKR_KEY_HANDLE_INVALID"), "line: {line}");
    assert!(!line.contains("CKR_OK"));
}

#[test]
fn failed_init_with_present_mechanism_prints_its_name() {
    // The render path names any mechanism id the event carries,
    // whatever the return code: a failed init whose id is present
    // (unsafe diagnostic builds capture failing-call args; the
    // allowlisted kernel gate only reads after OK/PENDING) prints
    // the name beside the failure, never a nameless line.
    let mut ev = base_event();
    ev.mechanism = 0x0000_0132; // CKM_DES3_ECB
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::NONE;
    ev.rv = 0x07; // CKR_ARGUMENTS_BAD
    let line = format_line(&ev, 0, "C_EncryptInit", None);
    assert_eq!(
        line,
        "00:00:00.000000 Unknown executable (PID 12345, TID 12401) C_EncryptInit \
             CKM_DES3_ECB -> CKR_ARGUMENTS_BAD 18.0us"
    );
}

#[test]
fn owned_failed_init_with_present_mechanism_prints_its_name() {
    // The owned-command builder shares the one line tail: a failed
    // init whose id is present prints the name here too, never a
    // nameless line. Twin of the executable-path pin above — one
    // pin per builder call site.
    let mut ev = base_event();
    ev.mechanism = 0x0000_0132; // CKM_DES3_ECB
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::NONE;
    ev.rv = 0x07; // CKR_ARGUMENTS_BAD
    let line = format_line_at_path(&ev, 0, "C_EncryptInit", None, Some("/owned/cmd"));
    assert_eq!(
        line,
        "00:00:00.000000 \"cmd\" (PID 12345, TID 12401) exe=\"/owned/cmd\" C_EncryptInit \
             CKM_DES3_ECB -> CKR_ARGUMENTS_BAD 18.0us"
    );
}

/// Two different vendor error codes must stay two different texts.
#[test]
fn a_return_code_without_a_name_is_shown_as_its_number() {
    let mut ev = base_event();
    ev.rv = 0x8000_0001; // CKR_VENDOR_DEFINED + 1, unregistered
    let line = format_line(&ev, 0, "C_Sign", Some(3));
    assert!(line.contains("-> 0x80000001 "), "line: {line}");
}

#[test]
fn a_known_hash_mechanism_is_named_in_the_parameters() {
    let mut ev = base_event();
    ev.mechanism = pkcs11_types::CkMechanismType::RSA_PKCS_PSS.0;
    ev.capture = capture::MECHANISM_VALUE;
    ev.shape = shape::RSA_PKCS_PSS;
    ev.p0 = 0x0000_02B0; // CKM_SHA3_256
    ev.p1 = 0x2;
    ev.p2 = 32;
    let line = format_line(&ev, 0, "C_SignInit", Some(3));
    assert!(line.contains("hash=SHA3_256 "), "line: {line}");
}

#[test]
fn target_controlled_function_name_controls_are_escaped_like_inspect() {
    // Slot labels come from the target's own tables: a hostile name
    // must not reach the terminal raw.
    let ev = base_event();
    let line = format_line(&ev, 0, "C_Sign\x1b[2J\n evil", None);
    assert!(!line.contains('\x1b'), "raw escape: {line:?}");
    assert!(!line.contains('\n'), "raw newline: {line:?}");
    assert!(line.contains(r"C_Sign\u{1b}[2J\n evil"), "line: {line:?}");
}

#[test]
fn no_session_pseudonym_omits_the_sess_token() {
    let ev = base_event(); // session == SESSION_NONE
    let line = format_line(&ev, 0, "C_Login", None);
    assert!(!line.contains("sess#"), "line: {line}");
}

#[test]
fn lost_line_is_none_when_nothing_was_lost() {
    assert_eq!(lost_line(0), None);
}

#[test]
fn nonzero_loss_counter_produces_the_lost_line() {
    assert_eq!(lost_line(1), Some("LOST 1 events".to_string()));
    assert_eq!(lost_line(42), Some("LOST 42 events".to_string()));
}

#[test]
fn count_evidence_line_has_exact_fields_and_derives_entered_calls() {
    let line = count_evidence_line(&[slot_report(3, 2), slot_report(4, 1)], 9);
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("COUNT_EVIDENCE ").unwrap()).unwrap();

    assert_eq!(value.as_object().unwrap().len(), 3);
    assert_eq!(value["stats_entered"], 10);
    assert_eq!(value["stats_returned"], 7);
    assert_eq!(value["raw_calls"], 9);
}

#[test]
fn count_evidence_line_saturates_each_aggregate() {
    let line = count_evidence_line(&[slot_report(u64::MAX, 1)], u64::MAX);
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("COUNT_EVIDENCE ").unwrap()).unwrap();

    assert_eq!(value["stats_entered"], u64::MAX);
    assert_eq!(value["stats_returned"], u64::MAX);
    assert_eq!(value["raw_calls"], u64::MAX);
}

/// The terminal EVIDENCE record names every refused or partially covered
/// module with its reason.
#[test]
fn evidence_line_names_refused_and_partially_covered_modules() {
    let mut ev = empty_evidence();
    ev.discovery.modules_skipped = vec![
        render::SkippedOut {
            name: "/opt/p11-kit-trust.so".into(),
            reason: "module needs 68 more; only 512 attach slots are available".into(),
        },
        render::SkippedOut {
            name: "/opt/libp11-kit.so".into(),
            reason: "admitted module needs 6120 more; only 512 attach slots are available"
                .into(),
        },
    ];
    let line = evidence_line(&ev, crate::attach::CapturePolicy::Allowlisted);
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert_eq!(value["modules_skipped"][0]["name"], "/opt/p11-kit-trust.so");
    assert!(
        value["modules_skipped"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("module needs 68 more"),
        "{value}"
    );
    assert_eq!(value["modules_skipped"][1]["name"], "/opt/libp11-kit.so");
    assert!(
        value["modules_skipped"][1]["reason"]
            .as_str()
            .unwrap()
            .contains("admitted module needs 6120 more"),
        "{value}"
    );
}

fn empty_evidence() -> render::Evidence {
    render::Evidence {
        discovery: render::DiscoveryEvidence::default(),
        table_entries: 0,
        slots: 0,
        active_slots: 0,
        attached_probes: 0,
        attach_failures: vec![],
        kept_hooks: vec![],
        aliased: vec![],
        skipped: vec![],
        discovery_retry_classes: BTreeMap::new(),
        pin_omission_notes: vec![],
        semantic_unverified_slots: 0,
        in_flight_at_end: 0,
        surfaces: vec![],
        vendor_interfaces: 0,
        interface_list: "absent".into(),
        event_loss: 0,
        coverage_retired_slots: 0,
        start_insert_failures: 0,
        unmatched_returns: 0,
        rv_update_failures: 0,
        cgroup_scope_failures: 0,
        abi_refusals: 0,
        nest_suppressed: 0,
        nest_untracked: 0,
        semantic_capture_failures: 0,
        unregistered_mechanisms: 0,
        unpublished_mechanisms: 0,
        template_tail_failures: 0,
        process_tracking_fallbacks: 0,
        process_tracking_failures: 0,
        process_tracking_evictions: 0,
        state_reconciliations: 0,
        session_cancel_ambiguities: 0,
        session_cancel_unknown_flags: 0,
        operation_state_imports: 0,
        auth_state_ambiguities: 0,
        async_target_failures: 0,
        async_orphans: 0,
        async_duplicates: 0,
        async_evictions: 0,
        fork_state_ambiguities: 0,
        semantic_key_budget: crate::semantics::MAX_STATE_KEYS,
        semantic_state_drops: 0,
        mechanism_id_overflow: 0,
        unregistered_standard_layout_mechanisms: 0,
        standard_layout_slots: 0,
        standard_layout_evidence: Vec::new(),
        semantic_history_drops: 0,
        pending_at_end: 0,
        malformed_records: 0,
        orphan_ops: 0,
        unmatched_closes: 0,
        shape_decode_failures: 0,
        shape_decode_total_failures: 0,
        templates_truncated: false,
        attach_gap_ms: None,
        pause: "none",
        pause_attempts: 0,
        pause_confirmed: 0,
        pause_partial: 0,
        pause_unavailable: 0,
        pause_engine_incomplete_retirements: 0,
        pause_refused: None,
        snapshot_failure: None,
        child_still_running: None,
        run_tree_handed_back: None,
        ring_accounting: render::RingAccountingEvidence::unknown(),
        discovery_ring_loss: 0,
        discovery_state_failures: 0,
        discovery_read_failures: 0,
        discovery_truncated: 0,
        task_uprobe_link_losses: 0,
        kernel_control: Default::default(),
        loader_discovery: render::LoaderDiscovery::default(),
        interface_selection: render::InterfaceSelection::default(),
        attach_mechanisms: vec![],
        attach_backend: Default::default(),
        object_capture: render::ObjectCaptureEvidence::for_build(false),
        exit_rescans: Default::default(),
        pid_descendant_gaps: 0,
        watched_late: Vec::new(),
        counted_until_ns: None,
        sealed_ns: None,
        pid_descendant_gaps_admitted: 0,
        member_stop_attached: 0,
        member_stop_unattached: 0,
        multi_rebuild_gaps: 0,
        learned_staged_files: 0,
        learned_event_loss: 0,
        learned_cap_skipped: 0,
        learned_proof_gaps: 0,
        gap_exe_hints: None,
        target_exec_hints: None,
        unprotected_live_windows: 0,
        module_unresolved_slots: 0,
        module_unresolved_counted_slots: None,
        provider_changed: false,
        scheduling: render::SchedulingEvidence::default(),
        stop_quiescence: Default::default(),
        drain_proven: false,
        verdict_detail: render::VerdictWord::forced(render::VERDICT_CONCRETE_GAP),
        gap_classes: render::GapClasses::default(),
        stdout_data_sink: false,
        trace_truncated: false,
        uretprobe_override: None,
        handoff_child_pid: None,
        pid_namespace: crate::pidns::PidNamespaceEvidence::of(
            &crate::pidns::PidNumbering::agreeing(),
        ),
        container_only_view: false,
        p11scope_env: vec![],
        completeness: render::VerdictWord::forced("COMPLETE"),
        facts: Default::default(),
    }
}

#[test]
fn final_evidence_line_is_machine_readable_and_never_claims_a_proven_drain() {
    let evidence = empty_evidence();
    let line = evidence_line(&evidence, crate::attach::CapturePolicy::Allowlisted);
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert_eq!(value["semantic_state_drops"], 0);
    assert_eq!(value["completeness"], "PARTIAL");
    assert_eq!(value["privacy_mode"], "allowlisted");
    assert_eq!(value["capture_aborted"], serde_json::Value::Null);
    assert_eq!(value["final_drain"], false);
    assert_eq!(value["counters_available"], true);
    // A trace's terminal record is the same evidence contract as the
    // profile document, discovery included — one flattened struct, so the
    // two can never carry different fields.
    assert_eq!(value["authority"], "hash-pinned");
    assert_eq!(value["discovery"], serde_json::json!([]));
    for counter in [
        "discovery_conflicts",
        "discovery_uncorroborated",
        "module_ambiguous",
        "scan_ms",
    ] {
        assert_eq!(value[counter], 0, "{counter}");
    }
    assert_eq!(value["modules_skipped"], serde_json::json!([]));
    assert_eq!(value["scan_unavailable"], serde_json::Value::Null);
    assert_eq!(
        value["interface_selection"]["tuples"],
        serde_json::json!([])
    );
}

// SG-T7B (owner ruling B): the trace terminal record carries the sealed
// verdict. A proven stop-gate drain is COMPLETE with `final_drain:
// true`; anything less stays PARTIAL with `final_drain: false`.
#[test]
#[cfg(target_arch = "x86_64")] // the drain proof applies on x86_64 only
fn final_evidence_line_carries_a_proven_drain_and_its_sealed_verdict() {
    use crate::render::{QuiescenceState, StopQuiescence};
    let line_for = |stop: StopQuiescence| {
        let mut evidence = crate::render::tests::evidence();
        evidence.apply_stop_quiescence(stop);
        evidence.settle_terminal();
        let line = evidence_line(&evidence, CapturePolicy::Allowlisted);
        serde_json::from_str::<serde_json::Value>(line.strip_prefix("EVIDENCE ").unwrap())
            .unwrap()
    };
    let proven = line_for(StopQuiescence {
        state: QuiescenceState::Proven,
        ..Default::default()
    });
    assert_eq!(proven["completeness"], "COMPLETE");
    assert_eq!(proven["final_drain"], true);
    assert_eq!(proven["drain_proven"], true);
    assert_eq!(proven["verdict_detail"], "clean_proven");
    assert_eq!(proven["stop_quiescence"]["state"], "proven");
    let post_q = line_for(StopQuiescence {
        state: QuiescenceState::Proven,
        post_q_events: true,
        post_q_discovery: false,
    });
    assert_eq!(post_q["completeness"], "PARTIAL");
    assert_eq!(post_q["final_drain"], false);
    assert_eq!(post_q["verdict_detail"], "clean_but_unproven");
    assert_eq!(post_q["stop_quiescence"]["post_q_events"], true);
}

// DR-RETRO-C6-1: truncation forces PARTIAL even behind a proven drain
// (observed-profile-v3, "Any truncation … forces PARTIAL"). The
// unproven fixture above cannot show this: it is PARTIAL anyway. The
// cause is in the sealed classes too, so `verdict_detail` agrees with
// `completeness` and a consumer of either sees the gap.
#[test]
#[cfg(target_arch = "x86_64")] // the drain proof applies on x86_64 only
fn a_truncated_trace_with_a_proven_drain_is_partial() {
    use crate::render::{QuiescenceState, StopQuiescence};
    let mut evidence = crate::render::tests::evidence();
    evidence.trace_truncated = true;
    evidence.apply_stop_quiescence(StopQuiescence {
        state: QuiescenceState::Proven,
        ..Default::default()
    });
    evidence.settle_terminal();
    let line = evidence_line(&evidence, CapturePolicy::Allowlisted);
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert_eq!(value["trace_truncated"], true);
    assert_eq!(value["final_drain"], true);
    assert_eq!(value["drain_proven"], true);
    assert_eq!(value["completeness"], "PARTIAL");
    assert_eq!(value["verdict_detail"], "concrete_gap");
    assert_eq!(
        value["gap_classes"]["observation"],
        serde_json::json!({"status": "lossy", "causes": ["trace_truncated"]})
    );
    assert_eq!(evidence.completeness, "PARTIAL");
}

// The record re-gates on truncation itself, like it re-gates on the
// latch: an unsealed snapshot that still reads COMPLETE never prints it.
#[test]
fn an_unsealed_truncated_snapshot_never_prints_complete() {
    let mut evidence = empty_evidence();
    evidence.drain_proven = true;
    evidence.completeness = crate::render::VerdictWord::forced("COMPLETE");
    evidence.trace_truncated = true;
    let line = evidence_line(&evidence, CapturePolicy::Allowlisted);
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert_eq!(value["completeness"], "PARTIAL");
    evidence.trace_truncated = false;
    let line = evidence_line(&evidence, CapturePolicy::Allowlisted);
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert_eq!(value["completeness"], "COMPLETE", "the control");
    assert_eq!(value["trace_truncated"], false);
}

#[test]
fn selection_evidence_is_terminal_only() {
    for line in [
        capture_line(CapturePolicy::Allowlisted),
        lost_line(1).unwrap(),
        truncated_line(1, true),
    ] {
        assert!(!line.contains("interface_selection"));
        assert!(!line.contains("selection_truncated"));
    }
    assert!(
        evidence_line(&empty_evidence(), CapturePolicy::Allowlisted)
            .contains("\"interface_selection\"")
    );
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    let event = tracer.on_event(&open_event(100, 7), &mut state);
    assert!(!event.contains("selection"));
    assert!(!event.contains("interface"));
}

#[test]
fn a_truncated_trace_says_so_in_its_terminal_record() {
    assert_eq!(
        truncated_line(1, true),
        "TRUNCATED at 1 events (--max-events 1)"
    );
    assert_eq!(
        truncated_line(1, false),
        "TRUNCATED at 1 events (default cap; pass --max-events <n> to change it)"
    );
    let mut evidence = empty_evidence();
    evidence.trace_truncated = true;
    evidence.settle_terminal();
    let line = evidence_line(&evidence, crate::attach::CapturePolicy::Allowlisted);
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert_eq!(value["trace_truncated"], true);
    assert_eq!(value["completeness"], "PARTIAL");
    assert!(
        value["gap_classes"]["observation"]["causes"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("trace_truncated"))
    );
}

#[test]
fn policy_output_capture_header_uses_the_selected_policy() {
    assert_eq!(
        capture_line(crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata),
        "CAPTURE privacy=unsafe-unvalidated-metadata"
    );
}

fn test_plan() -> AttachPlan {
    let mut plan = AttachPlan::from_slots(vec![
        crate::plan::Slot {
            index: 0,
            descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
            names: vec!["C_OpenSession".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        },
        crate::plan::Slot {
            index: 1,
            descriptor_index: crate::kinds::function_id("C_CloseSession").unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x20,
            names: vec!["C_CloseSession".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_CloseSession").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        },
    ]);
    plan.entries_seen = 2;
    plan
}

fn open_event(pid: u32, session: u64) -> Event {
    let mut ev = base_event();
    ev.pid_tgid = (u64::from(pid) << 32) | 1;
    ev.session = session;
    ev.slot = 0;
    ev
}

fn close_event(pid: u32, session: u64) -> Event {
    let mut ev = base_event();
    ev.pid_tgid = (u64::from(pid) << 32) | 1;
    ev.session = session;
    ev.slot = 1;
    ev
}

fn call_event(pid: u32, slot: u32, rv: u64) -> Event {
    let mut ev = base_event();
    ev.pid_tgid = (u64::from(pid) << 32) | 1;
    ev.slot = slot;
    ev.rv = rv;
    ev
}

fn complete_evidence() -> render::Evidence {
    let mut ev = crate::render::tests::evidence();
    ev.completeness = crate::render::VerdictWord::forced("COMPLETE");
    ev
}

#[test]
fn tracer_resolves_session_pseudonyms_never_raw_handles() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);

    let open_line = tracer.on_event(&open_event(100, 0xDEAD_BEEF), &mut state);
    assert!(open_line.contains("sess#1"), "line: {open_line}");
    assert!(
        !open_line.contains("deadbeef"),
        "raw handle must never appear: {open_line}"
    );

    // The closing call must still show the pseudonym, even though
    // `State::observe` retires the mapping as part of processing it.
    let close_line = tracer.on_event(&close_event(100, 0xDEAD_BEEF), &mut state);
    assert!(close_line.contains("sess#1"), "line: {close_line}");
    assert!(
        state.session_pseudonym(100, 0, 0xDEAD_BEEF).is_none(),
        "mapping retired after close"
    );
}

#[test]
fn unverified_slot_is_explicit_and_semantically_empty() {
    let mut plan = test_plan();
    plan.slots.truncate(1);
    plan.slots[0].semantic_authorized = false;
    plan.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
    plan.slots[0].descriptor_index = 0;
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.anchor = Some((0, 0));
    let mut event = open_event(100, 0xdead_beef);
    event.capture = capture::MECHANISM_VALUE;
    event.mechanism = pkcs11_types::CkMechanismType::AES_GCM.0;
    event.shape = shape::GCM;
    event.p0 = 0xa11c_e000_0000_0001;
    event.p1 = 0xa11c_e000_0000_0002;
    event.p2 = 0xa11c_e000_0000_0003;
    event.user_type = 0xa11c_e004;
    event.attr_types = [0xa11c_e005; 8];
    event.attr_count = 8;
    event.attr_total = 9;
    event.attr_bools = 0xff;
    event.attr_bools_seen = 0xff;

    let line = tracer.on_event(&event, &mut state);

    assert_eq!(
        line,
        "00:00:00.000000 Unknown executable (PID 100, TID 1) C_OpenSession -> CKR_OK 18.0us"
    );
    for forbidden in [
        "sess#",
        "CKM_",
        "deadbeef",
        "a11ce00000000001",
        "a11ce00000000002",
        "a11ce00000000003",
        "a11ce004",
        "a11ce005",
        "/opt/",
    ] {
        assert!(!line.contains(forbidden), "leaked {forbidden}: {line}");
    }
    assert!(state.mechanisms().is_empty());
    assert_eq!(state.sessions().opened, 0);
    assert!(state.logins().is_empty());
    assert!(state.templates().is_empty());
    assert_eq!(state.pending_at_end(), 0);
}

#[test]
fn tracer_wall_clock_tracks_kernel_monotonic_deltas() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);

    let mut first = open_event(100, 1);
    first.ts_ns = 1_000_000_000;
    let first_line = tracer.on_event(&first, &mut state);

    let mut second = open_event(100, 2);
    second.ts_ns = first.ts_ns + 500_000_000; // 500ms later, kernel time
    let second_line = tracer.on_event(&second, &mut state);

    let first_ts = &first_line[..15];
    let second_ts = &second_line[..15];
    assert_ne!(
        first_ts, second_ts,
        "distinct kernel timestamps must render distinct wall times"
    );
}

#[test]
fn sync_plan_resolves_new_slots_and_keeps_unknown_slots_count_only() {
    let mut plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.anchor = Some((0, 0));

    let mut added = plan.slots[0].clone();
    added.index = 2;
    added.names = vec!["C_Sign".into()];
    added.descriptor_index = crate::kinds::function_id("C_Sign").unwrap() + 1;
    added.semantics = crate::kinds::descriptor("C_Sign").unwrap();
    plan.slots.push(added);
    tracer.sync_plan(&plan);
    state.sync_plan(&plan);

    let mut dynamic = open_event(100, 7);
    dynamic.slot = 2;
    dynamic.capture = capture::MECHANISM_VALUE;
    dynamic.mechanism = pkcs11_types::CkMechanismType::AES_GCM.0;
    let dynamic_line = tracer.on_event(&dynamic, &mut state);
    assert!(
        dynamic_line.contains(" C_Sign CKM_AES_GCM"),
        "{dynamic_line}"
    );

    let mut unknown = dynamic;
    unknown.slot = 99;
    let unknown_line = tracer.on_event(&unknown, &mut state);
    assert!(unknown_line.contains(" slot#99 ->"), "{unknown_line}");
    assert!(!unknown_line.contains("CKM_"), "{unknown_line}");
}

#[test]
fn sync_plan_keeps_frozen_decode_metadata_for_a_retired_slot() {
    let mut plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.anchor = Some((0, 0));

    plan.deactivate(0);
    state.sync_plan(&plan);
    tracer.sync_plan(&plan);

    let line = tracer.on_event(&open_event(100, 0xdead_beef), &mut state);

    assert!(line.contains(" sess#1 C_OpenSession "), "{line}");
    assert!(!line.contains("slot#0"), "{line}");
    assert_eq!(state.sessions().opened, 1);
    assert_eq!(state.semantic_evidence().state_reconciliations, 0);
}

#[test]
fn sync_plan_treats_sticky_module_ambiguity_as_count_only() {
    let mut plan = test_plan();
    let descriptor = plan.slots[0].descriptor_index;
    let mut tracer = Tracer::new(&plan);
    let mut state = State::new(&plan);
    tracer.anchor = Some((0, 0));

    let mut shared = plan.slots.clone();
    shared[0].module_ids.push(crate::plan::ModuleId(1));
    let candidate = AttachPlan::from_slots(shared);
    assert!(plan.latch_ambiguity_from(&candidate));
    tracer.sync_plan(&plan);
    state.sync_plan(&plan);

    let line = tracer.on_event(&open_event(100, 0xdead_beef), &mut state);
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert_eq!(
        tracer.slots[0].as_ref().unwrap().semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
    );
    assert!(!line.contains("sess#"), "{line}");
    assert!(!state.pid_has_process_state(100));
}

// SYSPLAN residual F-17 (GREEN): the TRUNCATED message cites the effective
// cap instead of blaming a flag the operator never passed.
#[test]
fn truncated_message_cites_effective_default_cap() {
    let msg = truncated_line(10_000_000, false);
    assert!(
        msg.contains("default"),
        "default-cap truncation must say so: {msg:?}"
    );
    assert!(
        !msg.contains("--max-events 10000000"),
        "must not blame an unpassed flag value: {msg:?}"
    );
    let explicit = truncated_line(5, true);
    assert!(
        explicit.contains("--max-events 5"),
        "explicit cap must cite the flag: {explicit:?}"
    );
}

/// CLI text: an owned run names its command on lines the identity
/// proof cannot resolve, with the resolved spawn path; any other
/// process stays unknown rather than mislabeled.
#[test]
fn owned_command_names_unknown_executable_lines() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.anchor = Some((0, 0));
    tracer.set_owned_command(100, "/usr/bin/pkcs11-tool".to_string());
    let line = tracer.on_event(&open_event(100, 0xdead_beef), &mut state);
    assert!(
        line.contains("\"pkcs11-tool\" (PID 100, TID 1) exe=\"/usr/bin/pkcs11-tool\""),
        "{line}"
    );
    assert!(!line.contains("Unknown executable"), "{line}");
    let foreign = tracer.on_event(&open_event(200, 0xdead_beef), &mut state);
    assert!(foreign.contains("Unknown executable"), "{foreign}");
}
