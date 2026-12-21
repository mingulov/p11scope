
#[test]
fn reconcile_caller_exec_ignores_a_rename_without_an_exec() {
    // F1: renaming the running executable changes the exe link text
    // but keeps the executable file identity — the same program keeps
    // running, so no transition is claimed and the attach-time name
    // stays.
    let attach = CaptureCaller {
        exe: Some("/tmp/rename-A".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/tmp/rename-B".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe.as_deref(), Some("/tmp/rename-A"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn reconcile_caller_exec_ignores_an_unlink_without_an_exec() {
    // F1: unlinking the running executable appends " (deleted)" to the
    // exe link text, but the file identity is unchanged — no exec
    // happened, so no transition is claimed.
    let attach = CaptureCaller {
        exe: Some("/tmp/rename-A".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/tmp/rename-B (deleted)".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe.as_deref(), Some("/tmp/rename-A"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn reconcile_caller_exec_claims_no_exec_without_exe_identity() {
    // A pathname change alone is not exec evidence: when either
    // identity read failed, nothing proves a second program ran, so
    // the attach-time name stays and no transition is claimed.
    let attach = CaptureCaller {
        exe: Some("/usr/bin/bash".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/usr/bin/pkcs11-tool".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/bash"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn reconcile_caller_exec_claims_an_exec_when_the_exe_identity_changed() {
    // Healthy twin: two different known programs for one pinned
    // process, with the executable file identity changed between the
    // reads — a proven exec keeps the attach-time exe and discloses
    // the end-of-capture one.
    let attach = CaptureCaller {
        exe: Some("/usr/bin/wrapper".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/usr/bin/gated".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 12)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/wrapper"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe.as_deref(), Some("/usr/bin/gated"));
}

#[test]
fn reconcile_caller_exec_keeps_a_same_path_re_exec_invisible() {
    // A re-exec of the same path stays invisible: the name is
    // unchanged, so no transition is claimed even though the file
    // identity changed underneath.
    let attach = CaptureCaller {
        exe: Some("/usr/bin/tool".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/usr/bin/tool".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 12)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/tool"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn pid_capture_json_rename_without_exec_keeps_exactly_its_two_keys() {
    // F1 in both JSON lanes: a mid-capture rename is not an exec, so
    // the caller keeps exactly `{exe, exe_unknown_reason}` — no
    // `exec_to_exe` key — in profile and metrics alike.
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let attach = CaptureCaller {
        exe: Some("/tmp/rename-A".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/tmp/rename-B".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let capture = CaptureMeta {
        caller: Some(reconcile_caller_exec(&attach, end)),
        ..capture_fixture()
    };
    assert_eq!(capture.scope, "pid");
    for document in [
        profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false),
        json(&[], &ev, &capture, false),
    ] {
        let caller = &document["capture"]["caller"];
        assert_eq!(
            caller,
            &serde_json::json!({
                "exe": "/tmp/rename-A",
                "exe_unknown_reason": null,
            }),
            "a rename is not an exec, so the caller shape is unchanged: {caller}"
        );
    }
}

#[test]
fn pid_profile_text_ignores_a_rename_without_an_exec() {
    // F1 on stdout: after a mid-capture rename the caller line names
    // the attach-time program plainly, with no exec transition — both
    // from the line function and through the frame builder.
    let attach = CaptureCaller {
        exe: Some("/tmp/rename-A".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/tmp/rename-B".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(
        caller_text_line(Some(&reconciled)).as_deref(),
        Some("caller: /tmp/rename-A")
    );
    let mut ev = evidence();
    ev.verdict();
    let out = live_scoped_with_caller(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        Some(&reconciled),
        crate::cli::TextVerbosity::Concise,
        &crate::semantics::SessionStats::default(),
        &BTreeMap::new(),
    );
    assert!(
        out.contains("caller: /tmp/rename-A"),
        "the frame names the attach-time program: {out}"
    );
    assert!(
        !out.contains("exec'd to"),
        "a rename claims no exec transition: {out}"
    );
}

#[test]
fn profile_and_metrics_pid_capture_without_caller_omit_the_key() {
    // A pid scope that resolved nothing emits no caller key —
    // absent, never null — in both lanes.
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let capture = CaptureMeta {
        caller: None,
        ..capture_fixture()
    };
    assert_eq!(capture.scope, "pid");
    for document in [
        profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false),
        json(&[], &ev, &capture, false),
    ] {
        assert!(
            document["capture"].get("caller").is_none(),
            "{}",
            document["capture"]
        );
    }
}

#[test]
fn cap_skip_forces_partial_in_profile_and_metrics() {
    // A scan-cap skip alone flips a clean evidence to PARTIAL. The
    // public reason names the limit but stays count-free: no pid,
    // path, or digits; the counts ride in
    // `evidence.deep_scan_selection`, never in the reason.
    let mut ev = evidence();
    ev.skipped = vec![capture_skipped_out(&Skipped {
        subject: "system".into(),
        reason: "3 processes in scope; discovery selected 1 for deep scanning by provider rarity (limit 1); unselected processes may contain undiscovered providers".into(),
    })];
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let expected = serde_json::json!({
        "name": "discovery subject",
        "reason": "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers",
    });
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(profile["evidence"]["completeness"], "PARTIAL");
    assert_eq!(profile["evidence"]["skipped"][0], expected);
    assert!(
        !profile["evidence"]["skipped"][0]
            .to_string()
            .contains("processes in scope")
    );
    assert!(
        !profile["evidence"]["skipped"][0]["reason"]
            .as_str()
            .unwrap()
            .bytes()
            .any(|byte| byte.is_ascii_digit()),
        "counts ride separately, never in the reason"
    );
    let metrics = json(&[], &ev, &capture_fixture(), false);
    assert_eq!(metrics["evidence"]["completeness"], "PARTIAL");
    assert_eq!(metrics["evidence"]["skipped"][0], expected);
}

#[test]
fn metrics_json_capture_discloses_ring_bytes_and_drain_interval() {
    let mut ev = evidence();
    ev.verdict();
    let capture = CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: crate::attach::CapturePolicy::AggregateOnly,
        scope: "pid",
        caller: None,
        ring_bytes: 262_144,
        drain_interval_ms: 200,
    };
    let v = json(&[], &ev, &capture, false);
    assert_eq!(v["capture"]["ring_bytes"], 262_144);
    assert_eq!(v["capture"]["drain_interval_ms"], 200);
}

#[test]
fn policy_output_safe_params_are_disabled_and_maximum_id_renders() {
    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let mut event = init_event(0, u64::MAX, shape::NONE, 0, 0, 0);
    event.capture = p11scope_ebpf_common::capture::MECHANISM_VALUE;
    state.observe(&event);
    state.set_mech_shapes(std::collections::BTreeMap::from([(
        u64::MAX,
        shape::RSA_PKCS_PSS,
    )]));
    let mut ev = evidence();
    ev.verdict();
    let capture = capture_fixture();
    let value = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);
    assert_eq!(value["mechanisms"][0]["mechanism"], u64::MAX);
    assert_eq!(
        value["mechanisms"][0]["mechanism_hex"],
        "0xffffffffffffffff"
    );
    assert_eq!(value["mechanisms"][0]["params"], serde_json::Value::Null);
    // F-21: the null names its cause, so it never reads as "nothing
    // observed".
    assert_eq!(value["mechanisms"][0]["params_omitted"], "policy");
    assert!(
        value["mechanisms"][0]["note"]
            .as_str()
            .unwrap()
            .contains("disabled by allowlisted")
    );
    assert_eq!(value["evidence"]["shape_decode_total_failures"], 0);
    assert_eq!(value["evidence"]["completeness"], "COMPLETE");
}

/// Unassigned vendor-block gap (`0xCE53_43A9`), the codebase's
/// unknown-vendor sentinel: exact registry membership never admits
/// it, and the display-only vendor table lists no name for it, so
/// it always publishes by number with a null name.
const UNREGISTERED_SENTINEL: u64 = 0xCE53_43A9;
fn profile_mechanisms(state: &crate::semantics::State) -> serde_json::Value {
    let mut ev = evidence();
    ev.verdict();
    let capture = capture_fixture();
    profile_json(&[], VersionedEvidence::wrap(&ev), state, &capture, false)["mechanisms"]
        .clone()
}

#[test]
fn profile_json_lists_unregistered_mechanism_id_with_registered_false() {
    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let mut first = init_event(0, UNREGISTERED_SENTINEL, shape::NONE, 0, 0, 0);
    first.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
    let mut second = first;
    second.duration_ns = 200;
    state.observe(&first);
    state.observe(&second);
    let mechanisms = profile_mechanisms(&state);
    assert_eq!(mechanisms.as_array().unwrap().len(), 1);
    let row = &mechanisms[0];
    assert_eq!(row["mechanism"], UNREGISTERED_SENTINEL);
    assert_eq!(row["mechanism_hex"], "0xce5343a9");
    assert_eq!(row["calls"], 2);
    assert_eq!(row["errors"], 0);
    assert_eq!(row["registered"], false);
}

#[test]
fn profile_json_lists_registered_mechanism_id_with_registered_true() {
    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    state.observe(&init_event(0, 0x0D, shape::NONE, 0, 0, 0));
    let mechanisms = profile_mechanisms(&state);
    assert_eq!(mechanisms.as_array().unwrap().len(), 1);
    let row = &mechanisms[0];
    assert_eq!(row["mechanism"], 0x0D);
    assert_eq!(row["calls"], 1);
    assert_eq!(row["registered"], true);
}

#[test]
fn profile_json_carries_numeric_id_and_name_for_every_row() {
    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
    let mut vendor = init_event(0, 0xCE53_4351, shape::NONE, 0, 0, 0);
    vendor.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
    state.observe(&vendor);
    let mut unknown = init_event(0, 0xFFFF, shape::NONE, 0, 0, 0);
    unknown.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
    state.observe(&unknown);
    let mechanisms = profile_mechanisms(&state);
    let rows = mechanisms.as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let by_id = |id: u64| rows.iter().find(|row| row["mechanism"] == id).unwrap();
    assert_eq!(by_id(0x1087)["mechanism"], 0x1087);
    assert_eq!(by_id(0x1087)["name"], "CKM_AES_GCM");
    // `.get`: a missing key must fail, never read as null by indexing.
    assert_eq!(by_id(0xCE53_4351)["name"], "CKM_NSS_AES_KEY_WRAP");
    assert_eq!(by_id(0xFFFF).get("name"), Some(&serde_json::Value::Null));
}

#[test]
fn profile_json_counts_and_ids_survive_name_table_removal() {
    // The vendor table is a display-only layer: the same capture
    // rendered with and without it must carry identical counts and
    // ids, differing only in the displayed name. Counts and ids
    // come from the semantic state, which never consults the table;
    // the table-free lookup resolves no name for the listed vendor
    // ids, so without the table these rows would render `name: null`
    // with the same counts and ids.
    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let flagged = |slot: u32, id: u64| {
        let mut ev = init_event(slot, id, shape::NONE, 0, 0, 0);
        ev.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
        ev
    };
    state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
    state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
    state.observe(&flagged(0, 0xCE53_4351));
    state.observe(&flagged(0, 0x8000_0001));
    state.observe(&flagged(0, UNREGISTERED_SENTINEL));
    let mechanisms = profile_mechanisms(&state);
    let rows = mechanisms.as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let by_id = |id: u64| rows.iter().find(|row| row["mechanism"] == id).unwrap();
    // Every row's counts and ids equal the semantic state, with or
    // without names.
    for (id, calls) in [(0x1087u64, 2u64), (0xCE53_4351, 1), (0x8000_0001, 1)] {
        let row = by_id(id);
        let stat = &state.mechanisms()[&id];
        assert_eq!(row["mechanism"], id);
        assert_eq!(row["mechanism_hex"], format!("0x{id:x}"));
        assert_eq!(row["calls"], calls);
        assert_eq!(row["calls"], stat.calls);
        assert_eq!(row["errors"], stat.errors);
    }
    let sentinel_row = by_id(UNREGISTERED_SENTINEL);
    assert_eq!(sentinel_row["calls"], 1);
    // The table-free lookup names none of the vendor ids.
    for id in [0xCE53_4351, 0x8000_0001, UNREGISTERED_SENTINEL] {
        assert_eq!(
            crate::mechanism_names::official_mechanism_name(id),
            None,
            "id 0x{id:x}"
        );
    }
    // With the table, the listed ids carry names and the unlisted
    // gap stays null — counts and ids above are unchanged.
    assert_eq!(by_id(0x1087)["name"], "CKM_AES_GCM");
    assert_eq!(by_id(0xCE53_4351)["name"], "CKM_NSS_AES_KEY_WRAP");
    assert_eq!(
        by_id(0x8000_0001)["name"],
        "CKM_CLOUDHSM_SP800_108_COUNTER_KDF"
    );
    assert_eq!(
        by_id(UNREGISTERED_SENTINEL).get("name"),
        Some(&serde_json::Value::Null)
    );
}

/// Two slots on module 0: `C_SignInit` (index 0) binds a mechanism
/// id, `C_Sign` (index 1) attributes to that binding.
fn init_sign_plan() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(vec![
        crate::plan::Slot {
            index: 0,
            descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
            names: vec!["C_SignInit".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        },
        crate::plan::Slot {
            index: 1,
            descriptor_index: crate::kinds::function_id("C_Sign").unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x20,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_Sign").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        },
    ])
}

/// An operational `C_Sign` call on slot 1 of [`init_sign_plan`]: no
/// mechanism of its own, attributed through the session binding.
fn sign_op_event() -> p11scope_ebpf_common::Event {
    let mut op = init_event(1, p11scope_ebpf_common::MECH_NONE, shape::NONE, 0, 0, 0);
    op.capture = p11scope_ebpf_common::capture::MECHANISM_NONE;
    op
}

/// Two providers sharing one process: slots 0/2 (`C_SignInit`/`C_Sign`)
/// on module 0, slots 1/3 on module 1, each pair on its own pinned
/// object — the seam per-provider mechanism attribution renders.
fn two_module_sign_plan() -> crate::plan::AttachPlan {
    let slot = |index: u32, name: &str, module: u32, object: u32, file_offset: u64| {
        crate::plan::Slot {
            index,
            descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
            object: crate::discovery::identity::PinnedObjectId(object),
            object_path: format!("/opt/p{module}.so"),
            file_offset,
            names: vec![name.into()],
            aliased: false,
            semantics: crate::kinds::descriptor(name).unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(module)],
        }
    };
    crate::plan::AttachPlan::from_slots(vec![
        slot(0, "C_SignInit", 0, 42, 0x10),
        slot(1, "C_SignInit", 1, 43, 0x10),
        slot(2, "C_Sign", 0, 42, 0x20),
        slot(3, "C_Sign", 1, 43, 0x20),
    ])
}

/// An operational `C_Sign` call on an explicit slot of
/// [`two_module_sign_plan`] with an explicit return code.
fn sign_op_event_at(slot: u32, rv: u64) -> p11scope_ebpf_common::Event {
    let mut op = init_event(
        slot,
        p11scope_ebpf_common::MECH_NONE,
        p11scope_ebpf_common::shape::NONE,
        0,
        0,
        0,
    );
    op.capture = p11scope_ebpf_common::capture::MECHANISM_NONE;
    op.rv = rv;
    op
}

/// Every mechanism row splits its calls/errors by provider module:
/// one `by_module` entry per sole-owner module, each with the same
/// `{dev, ino, sha256}` reference `functions[].module` uses. The
/// entries partition the row: their sums equal the row totals.
#[test]
fn profile_json_mechanism_rows_split_calls_and_errors_by_module() {
    let mut state = crate::semantics::State::with_policy(
        &two_module_sign_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let shape_none = p11scope_ebpf_common::shape::NONE;
    // Same session handle on both providers: sessions are
    // module-scoped, so each Init binds its own provider. Every
    // single-part `C_Sign` consumes its binding, so each op gets a
    // fresh Init first.
    state.observe(&init_event(0, 0x1087, shape_none, 0, 0, 0));
    state.observe(&sign_op_event_at(2, 0));
    state.observe(&init_event(0, 0x1087, shape_none, 0, 0, 0));
    state.observe(&sign_op_event_at(2, 0x5));
    state.observe(&init_event(1, 0x1087, shape_none, 0, 0, 0));
    state.observe(&sign_op_event_at(3, 0));
    state.observe(&init_event(1, 0x1087, shape_none, 0, 0, 0));
    state.observe(&sign_op_event_at(3, 0));
    state.observe(&init_event(1, 0x1087, shape_none, 0, 0, 0));
    state.observe(&sign_op_event_at(3, 0));
    let mut mod1 = discovered_fixture();
    mod1.id = crate::plan::ModuleId(1);
    mod1.dev = (8, 2);
    mod1.ino = 22;
    mod1.sha256 = Some("22".repeat(32));
    mod1.path = "/opt/p1.so".into();
    let mut ev = evidence();
    ev.discovery.modules = vec![discovered_fixture(), mod1];
    ev.verdict();
    let capture = capture_fixture();
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);

    assert_eq!(v["mechanisms"].as_array().unwrap().len(), 1);
    let row = &v["mechanisms"][0];
    assert_eq!(row["mechanism"], 0x1087);
    assert_eq!(row["calls"], 10);
    assert_eq!(row["errors"], 1);
    assert_eq!(
        row["by_module"],
        serde_json::json!([
            {
                "module": {"dev": [8, 1], "ino": 11, "sha256": "11".repeat(32)},
                "calls": 4,
                "errors": 1,
            },
            {
                "module": {"dev": [8, 2], "ino": 22, "sha256": "22".repeat(32)},
                "calls": 6,
                "errors": 0,
            },
        ]),
        "per-provider partition of the row: {row}"
    );
}

/// A `by_module` entry whose module the document's discovery list
/// does not name is skipped, never fabricated: the row totals stay
/// authoritative and the breakdown degrades to the attributed subset.
#[test]
fn profile_json_by_module_skips_modules_missing_from_discovery() {
    let mut state = crate::semantics::State::with_policy(
        &two_module_sign_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let shape_none = p11scope_ebpf_common::shape::NONE;
    state.observe(&init_event(0, 0x1087, shape_none, 0, 0, 0));
    state.observe(&init_event(1, 0x1087, shape_none, 0, 0, 0));

    let mut ev = evidence();
    ev.discovery.modules = vec![discovered_fixture()];
    ev.verdict();
    let capture = capture_fixture();
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);

    let row = &v["mechanisms"][0];
    assert_eq!(row["calls"], 2);
    assert_eq!(
        row["by_module"].as_array().map(|rows| rows.len()),
        Some(1),
        "only the discovered module renders: {row}"
    );
    assert_eq!(row["by_module"][0]["module"]["ino"], 11);
    assert_eq!(row["by_module"][0]["calls"], 1);
}

#[test]
fn profile_json_operation_attributed_call_keeps_unregistered_flag() {
    // The Init binds the unregistered id, the operational call
    // attributes to that binding. Both land on one row that stays
    // unregistered.
    let mut state = crate::semantics::State::with_policy(
        &init_sign_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let mut init = init_event(0, UNREGISTERED_SENTINEL, shape::NONE, 0, 0, 0);
    init.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
    state.observe(&init);
    state.observe(&sign_op_event());

    let mechanisms = profile_mechanisms(&state);
    assert_eq!(mechanisms.as_array().unwrap().len(), 1);
    assert_eq!(mechanisms[0]["mechanism"], UNREGISTERED_SENTINEL);
    assert_eq!(mechanisms[0]["calls"], 2);
    assert_eq!(mechanisms[0]["registered"], false);
}

#[test]
fn profile_json_binding_recreated_row_stays_unregistered_after_purge() {
    // `purge_modules` clears mechanism rows capture-wide but keeps
    // another module's bindings: the next attributed call recreates
    // the row from the binding, which must carry the flag along.
    let mut state = crate::semantics::State::with_policy(
        &init_sign_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let mut init = init_event(0, UNREGISTERED_SENTINEL, shape::NONE, 0, 0, 0);
    init.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
    state.observe(&init);
    let mut modules = std::collections::BTreeSet::new();
    modules.insert(crate::plan::ModuleId(99));
    state.purge_modules(&modules);
    assert!(state.mechanisms().is_empty());
    state.observe(&sign_op_event());

    let mechanisms = profile_mechanisms(&state);
    assert_eq!(mechanisms.as_array().unwrap().len(), 1);
    assert_eq!(mechanisms[0]["mechanism"], UNREGISTERED_SENTINEL);
    assert_eq!(mechanisms[0]["calls"], 1);
    assert_eq!(mechanisms[0]["registered"], false);
}

#[test]
fn profile_json_mechanisms_carry_verbatim_id_hex_ops_and_null_params() {
    use p11scope_ebpf_common::{Event, USER_TYPE_NONE};

    let plan = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    let mut state = crate::semantics::State::new(&plan);
    let vendor_id: u64 = 0x8000_1042;
    state.observe(&Event {
        ts_ns: 0,
        duration_ns: 1_000,
        pid_tgid: (100u64 << 32) | 1,
        cgroup_id: 0,
        session: 7,
        mechanism: vendor_id,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE,
        rv: 0,
        p0: 0,
        p1: 0,
        p2: 0,
        slot: 0,
        user_type: USER_TYPE_NONE,
        shape: 0,
        attr_types: [0; 8],
        attr_count: 0,
        attr_total: 0,
        attr_bools: 0,
        attr_bools_seen: 0,
        ..Event::default()
    });

    let mut ev = evidence();
    ev.verdict();
    let capture = capture_fixture();
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);

    let mech = &v["mechanisms"][0];
    assert_eq!(mech["mechanism"], vendor_id);
    assert_eq!(mech["mechanism_hex"], "0x80001042");
    assert_eq!(mech["ops"], serde_json::json!(["sign"]));
    assert_eq!(mech["params"], serde_json::Value::Null);
    assert_eq!(mech["calls"], 1);
    // The identity of what was observed now lives in `capture.modules[]`,
    // one entry per discovered module.
    assert_eq!(v["capture"]["modules"][0]["build_id"], "aabb");
    assert_eq!(v["capture"]["modules"][0]["ino"], 11);
}

fn init_event(
    slot: u32,
    mechanism: u64,
    shape_code: u32,
    p0: u64,
    p1: u64,
    p2: u64,
) -> p11scope_ebpf_common::Event {
    use p11scope_ebpf_common::{Event, USER_TYPE_NONE};
    Event {
        ts_ns: 0,
        duration_ns: 100,
        pid_tgid: (100u64 << 32) | 1,
        cgroup_id: 0,
        session: 7,
        mechanism,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE,
        rv: 0,
        p0,
        p1,
        p2,
        slot,
        user_type: USER_TYPE_NONE,
        shape: shape_code,
        attr_types: [0; 8],
        attr_count: 0,
        attr_total: 0,
        attr_bools: 0,
        attr_bools_seen: 0,
        ..Event::default()
    }
}

fn init_plan() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![crate::plan::ModuleId(0)],
    }])
}

#[test]
fn profile_json_renders_pss_params_as_a_shape_tagged_object_with_count() {
    use p11scope_ebpf_common::shape;

    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        CapturePolicy::UnsafeUnvalidatedMetadata,
    );
    // Same mechanism, same combo, twice — must collapse into one
    // entry with count 2, not two entries.
    state.observe(&init_event(0, 0x0D, shape::RSA_PKCS_PSS, 0x270, 1, 32));
    state.observe(&init_event(0, 0x0D, shape::RSA_PKCS_PSS, 0x270, 1, 32));

    let mut ev = evidence();
    ev.verdict();
    let capture = CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: CapturePolicy::UnsafeUnvalidatedMetadata,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);

    assert_eq!(v["capture"]["privacy_mode"], "unsafe-unvalidated-metadata");
    let params = &v["mechanisms"][0]["params"];
    assert_eq!(params.as_array().unwrap().len(), 1, "one distinct combo");
    let combo = &params[0];
    assert_eq!(combo["shape"], "rsa_pkcs_pss");
    assert_eq!(combo["hash_alg"], 0x270);
    assert_eq!(combo["hash_alg_hex"], "0x270");
    assert_eq!(combo["mgf"], 1);
    assert_eq!(combo["salt_len"], 32);
    assert_eq!(combo["count"], 2);
    assert!(
        v["mechanisms"][0].get("params_omitted").is_none(),
        "decoded params carry no omission marker: {}",
        v["mechanisms"][0]
    );
}
