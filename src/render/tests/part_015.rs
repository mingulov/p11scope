
#[test]
fn profile_json_renders_gcm_params_as_a_shape_tagged_object_with_its_layout() {
    use p11scope_ebpf_common::shape;

    // Both `CK_GCM_PARAMS` layouts can appear in the same capture (a
    // provider using the legacy v2.20 struct, another using the
    // current v2.40 one) — they must render as two distinct combos,
    // each tagged with the layout that produced it, never merged and
    // never mislabeled as the other's fields.
    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        CapturePolicy::UnsafeUnvalidatedMetadata,
    );
    state.observe(&init_event(0, 0x1087, shape::GCM_V220, 12, 0, 128));
    state.observe(&init_event(0, 0x1087, shape::GCM_V240, 12, 16, 128));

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

    let combos = v["mechanisms"][0]["params"].as_array().unwrap();
    assert_eq!(combos.len(), 2, "two distinct layouts, not merged");

    let v220 = combos
        .iter()
        .find(|c| c["layout"] == "v2.20")
        .expect("v2.20 combo present");
    assert_eq!(v220["shape"], "gcm");
    assert_eq!(v220["iv_len"], 12);
    assert_eq!(v220["aad_len"], 0);
    assert_eq!(v220["tag_bits"], 128);
    assert_eq!(v220["count"], 1);

    let v240 = combos
        .iter()
        .find(|c| c["layout"] == "v2.40")
        .expect("v2.40 combo present");
    assert_eq!(v240["shape"], "gcm");
    assert_eq!(v240["iv_len"], 12);
    assert_eq!(v240["aad_len"], 16);
    assert_eq!(v240["tag_bits"], 128);
    assert_eq!(v240["count"], 1);
}

#[test]
fn profile_json_multiple_distinct_combos_get_separate_entries() {
    use p11scope_ebpf_common::shape;

    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        CapturePolicy::UnsafeUnvalidatedMetadata,
    );
    state.observe(&init_event(0, 0x0D, shape::RSA_PKCS_PSS, 0x270, 1, 32));
    state.observe(&init_event(0, 0x0D, shape::RSA_PKCS_PSS, 0x270, 1, 64));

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

    assert_eq!(
        v["mechanisms"][0]["params"].as_array().unwrap().len(),
        2,
        "distinct salt lengths must not collapse into one combo"
    );
}

#[test]
fn profile_json_unknown_shape_still_yields_null_params() {
    // shape::NONE — no decode ever applied for this mechanism.
    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        CapturePolicy::UnsafeUnvalidatedMetadata,
    );
    state.observe(&init_event(0, 0x0999, 0, 0, 0, 0));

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

    assert_eq!(v["mechanisms"][0]["params"], serde_json::Value::Null);
    assert_eq!(v["mechanisms"][0]["params_omitted"], "no_shape");
}

#[test]
fn total_decode_failure_forces_partial_with_an_honest_note() {
    use p11scope_ebpf_common::shape;

    // Mechanism has a published GCM shape, but every observed *Init
    // fails to decode (shape::NONE on both calls).
    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        CapturePolicy::UnsafeUnvalidatedMetadata,
    );
    state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
    state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
    state.set_mech_shapes(std::collections::BTreeMap::from([(0x1087, shape::GCM)]));

    let mut ev = evidence();
    ev.shape_decode_failures = state.shape_decode_failures();
    ev.shape_decode_total_failures = state.total_shape_decode_failures();
    ev.verdict();
    assert_eq!(ev.shape_decode_total_failures, 1);
    assert_eq!(
        ev.completeness, "PARTIAL",
        "a total decode failure must force PARTIAL"
    );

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
    assert_eq!(v["mechanisms"][0]["params"], serde_json::Value::Null);
    assert_eq!(v["mechanisms"][0]["params_omitted"], "decode_failed");
    let note = v["mechanisms"][0]["note"].as_str().unwrap();
    assert!(
        !note.contains("not attempted here"),
        "a total decode failure must never read as decoding not having been attempted: {note}"
    );
    assert!(note.contains("every decode attempt failed"), "note: {note}");
    assert_eq!(v["evidence"]["shape_decode_total_failures"], 1);
    assert_eq!(v["evidence"]["completeness"], "PARTIAL");
}

#[test]
fn mechanism_with_no_published_shape_keeps_the_not_attempted_note_and_stays_complete() {
    use p11scope_ebpf_common::shape;

    let mut state = crate::semantics::State::with_policy(
        &init_plan(),
        CapturePolicy::UnsafeUnvalidatedMetadata,
    );
    state.observe(&init_event(0, 0x0999, shape::NONE, 0, 0, 0));
    // A different mechanism id is published — 0x0999 itself is not.
    state.set_mech_shapes(std::collections::BTreeMap::from([(0x1087, shape::GCM)]));

    let mut ev = evidence();
    ev.shape_decode_failures = state.shape_decode_failures();
    ev.shape_decode_total_failures = state.total_shape_decode_failures();
    ev.verdict();
    assert_eq!(ev.shape_decode_failures, 0);
    assert_eq!(ev.shape_decode_total_failures, 0);
    assert_eq!(
        ev.completeness, "COMPLETE",
        "an ordinary id-only mechanism is not a gap"
    );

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
    assert_eq!(v["mechanisms"][0]["params"], serde_json::Value::Null);
    assert_eq!(
        v["mechanisms"][0]["note"],
        "this mechanism has no published diagnostic parameter shape; unvalidated \
         pointer-derived decoding was not attempted, never a partial decode"
    );
    assert_eq!(v["evidence"]["completeness"], "COMPLETE");
}

fn template_plan() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_FindObjectsInit").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x20,
        names: vec!["C_FindObjectsInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_FindObjectsInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![crate::plan::ModuleId(0)],
    }])
}

fn template_event(
    attr_types: &[u64],
    attr_total: u32,
    attr_bools: u32,
    attr_bools_seen: u32,
) -> p11scope_ebpf_common::Event {
    use p11scope_ebpf_common::{Event, USER_TYPE_NONE};
    let mut types = [0u64; 8];
    for (i, &t) in attr_types.iter().enumerate() {
        types[i] = t;
    }
    Event {
        ts_ns: 0,
        duration_ns: 10,
        pid_tgid: (100u64 << 32) | 1,
        cgroup_id: 0,
        session: 7,
        mechanism: p11scope_ebpf_common::MECH_NONE,
        rv: 0,
        p0: 0,
        p1: 0,
        p2: 0,
        slot: 0,
        user_type: USER_TYPE_NONE,
        shape: 0,
        attr_types: types,
        attr_count: attr_types.len() as u32,
        attr_total,
        attr_bools,
        attr_bools_seen,
        ..Event::default()
    }
}

#[test]
fn profile_json_templates_render_requested_types_and_tristate_booleans() {
    use p11scope_ebpf_common::attr_bool;

    let mut state = crate::semantics::State::with_policy(
        &template_plan(),
        CapturePolicy::UnsafeUnvalidatedMetadata,
    );
    // CKA_TOKEN (0x01) true, CKA_PRIVATE (0x02) present-but-false,
    // CKA_SIGN (0x108) never appears.
    state.observe(&template_event(
        &[0x01, 0x02],
        2,
        attr_bool::TOKEN,
        attr_bool::TOKEN | attr_bool::PRIVATE,
    ));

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

    let op = &v["templates"]["operations"][0];
    assert_eq!(op["names"], serde_json::json!(["C_FindObjectsInit"]));
    assert_eq!(
        op["requested"], true,
        "must be an explicit, unambiguous marker"
    );
    assert_eq!(op["truncated"], false);
    let types: Vec<u64> = op["attr_types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["attr_type"].as_u64().unwrap())
        .collect();
    assert_eq!(types, vec![0x01, 0x02]);
    assert_eq!(op["attr_types"][0]["attr_type_hex"], "0x1");

    let true_names: Vec<&str> = op["policy_booleans"]["observed_true"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let false_names: Vec<&str> = op["policy_booleans"]["observed_false"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(true_names, vec!["CKA_TOKEN"]);
    assert_eq!(false_names, vec!["CKA_PRIVATE"]);
    assert!(
        !true_names.contains(&"CKA_SIGN"),
        "never present - not true"
    );
    assert!(
        !false_names.contains(&"CKA_SIGN"),
        "never present - not false either"
    );
}

#[test]
fn profile_json_template_truncation_forces_partial_and_evidence_field() {
    let mut state = crate::semantics::State::with_policy(
        &template_plan(),
        CapturePolicy::UnsafeUnvalidatedMetadata,
    );
    state.observe(&template_event(&[0x01; 8], 10, 0, 0)); // attr_total(10) > attr_count(8)

    let mut ev = evidence();
    ev.templates_truncated = state.templates_truncated();
    ev.verdict();
    assert!(
        ev.templates_truncated,
        "the aggregate accessor must see the truncation"
    );
    assert_eq!(ev.completeness, "PARTIAL");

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
    assert_eq!(v["templates"]["operations"][0]["truncated"], true);
    assert_eq!(v["evidence"]["templates_truncated"], true);
    assert_eq!(v["evidence"]["completeness"], "PARTIAL");
}

#[test]
fn profile_json_cgroups_split_one_attach_into_two_container_entries() {
    // Two containers/pods sharing one node-wide attach (Phase 4's
    // Knative row: one overlay2 inode observed by a single attach) —
    // the whole point of the breakdown is that this splits back out.
    let mut state = crate::semantics::State::new(&init_plan());
    let mut ev_a = init_event(0, 0x0D, 0, 0, 0, 0);
    ev_a.cgroup_id = 111;
    state.observe(&ev_a);
    let mut ev_b = init_event(0, 0x0D, 0, 0, 0, 0);
    ev_b.cgroup_id = 222;
    ev_b.rv = 7;
    state.observe(&ev_b);

    let mut ev = evidence();
    ev.verdict();
    let capture = capture_fixture();
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);

    let cgroups = v["cgroups"].as_array().unwrap();
    assert_eq!(cgroups.len(), 2, "two distinct cgroup ids, two entries");
    let cg111 = cgroups
        .iter()
        .find(|c| c["cgroup_id"] == 111)
        .expect("cgroup 111 present");
    assert_eq!(cg111["calls"], 1);
    assert_eq!(cg111["errors"], 0);
    assert_eq!(cg111["mechanisms"][0]["mechanism"], 0x0D);
    assert_eq!(cg111["mechanisms"][0]["mechanism_hex"], "0xd");
    assert_eq!(cg111["mechanisms"][0]["calls"], 1);
    assert_eq!(cg111["mechanisms"][0]["errors"], 0);
    // No real /sys/fs/cgroup directory has this synthetic inode —
    // label resolution must degrade to null, never a guess.
    assert_eq!(cg111["label"], serde_json::Value::Null);

    let cg222 = cgroups
        .iter()
        .find(|c| c["cgroup_id"] == 222)
        .expect("cgroup 222 present");
    assert_eq!(cg222["calls"], 1);
    assert_eq!(
        cg222["errors"], 1,
        "the failed call counts as an error at the cgroup level too"
    );
    assert_eq!(
        cg222["mechanisms"],
        serde_json::json!([]),
        "allowlisted capture must not attribute a rejected init as a mechanism request"
    );
}

#[test]
fn profile_json_cgroup_mechanism_rows_carry_name() {
    let mut state = crate::semantics::State::new(&init_plan());
    let mut known = init_event(0, 0x0D, 0, 0, 0, 0);
    known.cgroup_id = 111;
    state.observe(&known);
    let mut vendor = init_event(0, 0xCE53_4351, 0, 0, 0, 0);
    vendor.cgroup_id = 111;
    vendor.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
    state.observe(&vendor);

    let mut ev = evidence();
    ev.verdict();
    let capture = capture_fixture();
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);
    let cg111 = v["cgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cgroup_id"] == 111)
        .expect("cgroup 111 present");
    let rows = cg111["mechanisms"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let by_id = |id: u64| rows.iter().find(|row| row["mechanism"] == id).unwrap();
    assert_eq!(by_id(0x0D)["name"], "CKM_RSA_PKCS_PSS");
    assert_eq!(by_id(0xCE53_4351)["name"], "CKM_NSS_AES_KEY_WRAP");
}

#[test]
fn profile_json_cgroup_mechanism_rows_carry_registered_flag() {
    // The cgroup breakdown names the same registry membership as
    // the top-level rows: system scope is the main surface, and an
    // unregistered id there used to render with no flag at all. A
    // later observation without the bit must not clear it —
    // membership is fixed per capture, so the flag is sticky.
    let mut state = crate::semantics::State::new(&init_plan());
    let mut flagged = init_event(0, UNREGISTERED_SENTINEL, 0, 0, 0, 0);
    flagged.cgroup_id = 111;
    flagged.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
    state.observe(&flagged);
    let mut plain = init_event(0, UNREGISTERED_SENTINEL, 0, 0, 0, 0);
    plain.cgroup_id = 111;
    state.observe(&plain);
    let mut registered = init_event(0, 0x0D, 0, 0, 0, 0);
    registered.cgroup_id = 111;
    state.observe(&registered);

    let mut ev = evidence();
    ev.verdict();
    let capture = capture_fixture();
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);

    let cgroups = v["cgroups"].as_array().unwrap();
    assert_eq!(cgroups.len(), 1);
    let rows = cgroups[0]["mechanisms"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let unreg = rows
        .iter()
        .find(|row| row["mechanism"] == UNREGISTERED_SENTINEL)
        .expect("unregistered cgroup row present");
    assert_eq!(unreg["mechanism_hex"], "0xce5343a9");
    assert_eq!(unreg["calls"], 2);
    assert_eq!(unreg["registered"], false);
    let reg = rows
        .iter()
        .find(|row| row["mechanism"] == 0x0D)
        .expect("registered cgroup row present");
    assert_eq!(reg["calls"], 1);
    assert_eq!(reg["registered"], true);
}

#[test]
fn profile_json_cgroup_mechanism_rows_carry_attribution_basis() {
    // Per-cgroup rows disclose the same attribution basis as the
    // root rows, from that cgroup's own observations: a consumer
    // splitting by cgroup must not have to borrow the merged
    // root authority. This plan's slot is confirmed, so both
    // levels read "manifest".
    let mut state = crate::semantics::State::new(&init_plan());
    let mut event = init_event(0, 0x0D, 0, 0, 0, 0);
    event.cgroup_id = 111;
    state.observe(&event);

    let mut ev = evidence();
    ev.verdict();
    let capture = capture_fixture();
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);
    assert_eq!(v["mechanisms"][0]["attribution_basis"], "manifest");
    let rows = v["cgroups"][0]["mechanisms"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["attribution_basis"], "manifest");
}

#[test]
fn profile_json_cgroup_rows_carry_workload_labels() {
    use std::os::unix::fs::MetadataExt as _;
    // Churn twin at the JSON seam: the pod's cgroup existed at
    // first sighting and was removed before the report; the row
    // still names the pod UID and container ID.
    let uid = "12345678-1234-abcd-9876-1234567890ab";
    let systemd_uid = uid.replace('-', "_");
    let id = "c".repeat(64);
    let root = tempfile::tempdir().unwrap();
    let dir = root
        .path()
        .join("kubepods.slice")
        .join("kubepods-burstable.slice")
        .join(format!("kubepods-burstable-pod{systemd_uid}.slice"))
        .join(format!("cri-containerd-{id}.scope"));
    std::fs::create_dir_all(&dir).unwrap();
    let cgroup = std::fs::metadata(&dir).unwrap().ino();
    let mut state =
        crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    state.set_cgroup_label_root(root.path().to_path_buf());
    let mut ev = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
    ev.cgroup_id = cgroup;
    state.observe(&ev);
    std::fs::remove_dir_all(root.path().join("kubepods.slice")).unwrap();
    let rows = cgroups_out_with_live_root(&state, root.path());
    assert_eq!(rows.len(), 1);
    let row = serde_json::to_value(&rows[0]).unwrap();
    assert_eq!(row["cgroup_id"], cgroup);
    assert_eq!(row["workload"], format!("pod {uid} / container {id}"));
}

#[test]
fn profile_json_cgroup_rows_carry_unadmitted_counts() {
    let mut state =
        crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    let mut missed = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
    missed.event_type = p11scope_ebpf_common::event_type::CALL;
    missed.cgroup_id = 9911;
    state.reject_unadmitted(&missed);
    let mut found = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
    found.cgroup_id = 9912;
    state.observe(&found);
    let root = tempfile::tempdir().unwrap();
    let rows = cgroups_out_with_live_root(&state, root.path());
    assert_eq!(rows.len(), 2);
    let by_id = |id: u64| {
        serde_json::to_value(rows.iter().find(|row| row.cgroup_id == id).unwrap()).unwrap()
    };
    assert_eq!(by_id(9911)["calls"], 1);
    assert_eq!(by_id(9911)["unadmitted"], 1);
    assert_eq!(by_id(9912)["calls"], 1);
    assert_eq!(by_id(9912)["unadmitted"], 0);
}

#[test]
fn profile_json_cgroup_live_label_wins_over_retained() {
    use std::os::unix::fs::MetadataExt as _;
    // Rename twin: same inode, new path — the live path is
    // current truth, the retained path is fallback only.
    let root = tempfile::tempdir().unwrap();
    let old = root.path().join("system.slice").join("old.service");
    std::fs::create_dir_all(&old).unwrap();
    let cgroup = std::fs::metadata(&old).unwrap().ino();
    let mut state =
        crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    state.set_cgroup_label_root(root.path().to_path_buf());
    let mut ev = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
    ev.cgroup_id = cgroup;
    state.observe(&ev);
    assert_eq!(
        state.retained_cgroup_path(cgroup).as_deref(),
        Some("system.slice/old.service")
    );
    std::fs::rename(&old, root.path().join("system.slice").join("new.service")).unwrap();
    let rows = cgroups_out_with_live_root(&state, root.path());
    assert_eq!(rows.len(), 1);
    let row = serde_json::to_value(&rows[0]).unwrap();
    assert_eq!(row["label"], "system.slice/new.service");
    assert_eq!(row["workload"], "new.service");
}

#[test]
fn profile_json_cgroup_purge_retires_retained_paths() {
    use std::os::unix::fs::MetadataExt as _;
    // Purge twin: rows are invalidated, the same cgroup is
    // renamed and observed fresh, then removed; the fresh
    // sighting — not the purged one — must name the row.
    let root = tempfile::tempdir().unwrap();
    let slice = root.path().join("system.slice");
    let old = slice.join("old.service");
    std::fs::create_dir_all(&old).unwrap();
    let cgroup = std::fs::metadata(&old).unwrap().ino();
    let mut state =
        crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    state.set_cgroup_label_root(root.path().to_path_buf());
    let mut ev = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
    ev.cgroup_id = cgroup;
    state.observe(&ev);
    assert_eq!(
        state.retained_cgroup_path(cgroup).as_deref(),
        Some("system.slice/old.service")
    );
    state.purge_modules(&std::collections::BTreeSet::from([crate::plan::ModuleId(
        0,
    )]));
    assert!(state.cgroups().is_empty());
    // The retained map must not outlive the rows it names.
    assert_eq!(state.retained_cgroup_path(cgroup), None);
    // Same cgroup, new path: renamed while unobserved, then a
    // fresh call starts a new row lifetime.
    std::fs::rename(&old, slice.join("new.service")).unwrap();
    state.observe(&ev);
    // The cgroup is removed before the report; only the fresh
    // sighting may serve as fallback.
    std::fs::remove_dir_all(&slice).unwrap();
    let rows = cgroups_out_with_live_root(&state, root.path());
    assert_eq!(rows.len(), 1);
    let row = serde_json::to_value(&rows[0]).unwrap();
    assert_eq!(row["label"], "system.slice/new.service");
    assert_eq!(row["workload"], "new.service");
    assert_eq!(row["calls"], 1);
}

#[test]
fn cgroup_verbose_section_lists_labeled_rows_per_pod() {
    use std::os::unix::fs::MetadataExt as _;
    // -v text names each pod with its counts.
    let uid = "12345678-1234-abcd-9876-1234567890ab";
    let systemd_uid = uid.replace('-', "_");
    let id = "d".repeat(64);
    let root = tempfile::tempdir().unwrap();
    let dir = root
        .path()
        .join("kubepods.slice")
        .join(format!("kubepods-pod{systemd_uid}.slice"))
        .join(format!("crio-{id}.scope"));
    std::fs::create_dir_all(&dir).unwrap();
    let cgroup = std::fs::metadata(&dir).unwrap().ino();
    let mut state =
        crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    state.set_cgroup_label_root(root.path().to_path_buf());
    let mut ev = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
    ev.cgroup_id = cgroup;
    state.observe(&ev);
    let text = cgroup_verbose_section_with_live_root(&state, &evidence(), None, root.path());
    assert!(
        text.contains(&format!("pod {uid} / container {id}")),
        "{text}"
    );
    assert!(text.contains("1 calls"), "{text}");
}

#[test]
fn cgroup_verbose_section_marks_unknown_paths_and_unadmitted() {
    // Unknown cgroups degrade to their numeric id, never vanish;
    // unadmitted calls show per row; kernel-dropped completions
    // are named as unattributable, never grouped. The empty
    // fixture root keeps the id unknown without touching the
    // host, where that inode might name a live cgroup.
    let mut state =
        crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    let mut missed = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
    missed.event_type = p11scope_ebpf_common::event_type::CALL;
    missed.cgroup_id = 555121;
    state.reject_unadmitted(&missed);
    let mut ev = evidence();
    ev.semantic_capture_failures = 862455;
    let root = tempfile::tempdir().unwrap();
    let text = cgroup_verbose_section_with_live_root(&state, &ev, None, root.path());
    assert!(text.contains("cgroup 555121"), "{text}");
    assert!(text.contains("unadmitted"), "{text}");
    assert!(text.contains("862455"), "{text}");
}

#[test]
fn cgroup_verbose_section_empty_without_rows() {
    // Twin: no cgroup rows, no section — quiet stays quiet.
    let state = crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    assert_eq!(cgroup_verbose_section(&state, &evidence(), None), "");
}

// ---- Slice 1b-2 public evidence contract (design §5.5–§5.7, §9) -------
//
// These freeze the exact published vocabulary. Every key below is named by
// the approved design; nothing here may be widened, renamed, or derived a
// second time from another counter.

/// The fields §9.1 adds to profile, metrics, and the final trace evidence
/// object. `child_still_running` is deliberately not here: it is the one
/// run-only field and must be absent from an ordinary capture.
const LIVE_EVIDENCE_FIELDS: [&str; 11] = [
    "attach_gap_ms",
    "pause",
    "pause_attempts",
    "pause_confirmed",
    "pause_partial",
    "discovery_ring_loss",
    "discovery_state_failures",
    "discovery_read_failures",
    "discovery_truncated",
    "task_uprobe_link_losses",
    "loader_discovery",
];

fn trace_evidence_object(ev: &Evidence) -> serde_json::Value {
    let line = crate::trace::evidence_line(ev, CapturePolicy::Allowlisted);
    serde_json::from_str(line.strip_prefix("EVIDENCE ").expect("EVIDENCE prefix"))
        .expect("the final trace evidence record is one JSON object")
}

#[test]
fn every_capture_document_publishes_the_live_discovery_evidence_fields() {
    let mut ev = evidence();
    ev.verdict();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    for document in [
        &profile["evidence"],
        &metrics["evidence"],
        &trace_evidence_object(&ev),
    ] {
        for field in LIVE_EVIDENCE_FIELDS {
            assert!(document.get(field).is_some(), "{field} is missing");
        }
        // Nothing this observer did not start can be a running child.
        assert!(
            document.get("child_still_running").is_none(),
            "child_still_running is a run-only field"
        );
        // Nothing this observer did not start can hand back a tree.
        assert!(
            document.get("run_tree_handed_back").is_none(),
            "run_tree_handed_back is a run-only field"
        );
        // A gap that was never measured is null, never an invented zero.
        assert!(document["attach_gap_ms"].is_null());
        assert_eq!(document["pause"], "none");
        for counter in ["pause_attempts", "pause_confirmed", "pause_partial"] {
            assert_eq!(document[counter], 0, "{counter}");
        }
    }
    // The run-only fields appear exactly when the observer owned the child.
    ev.child_still_running = Some(true);
    ev.run_tree_handed_back = Some(2);
    let owned = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert_eq!(owned["evidence"]["child_still_running"], true);
    assert_eq!(owned["evidence"]["run_tree_handed_back"], 2);
}

#[test]
fn refused_pause_annotation_rides_all_three_document_lanes() {
    let mut ev = evidence();
    ev.pause = "partial";
    ev.pause_attempts = 1;
    ev.pause_partial = 1;
    ev.pause_refused = Some("interrupted");
    ev.verdict();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    for document in [
        &profile["evidence"],
        &metrics["evidence"],
        &trace_evidence_object(&ev),
    ] {
        assert_eq!(document["pause_refused"], "interrupted");
    }
    let mut clean = evidence();
    clean.verdict();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&clean),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let metrics = json(&reports_fixture(), &clean, &capture_fixture(), false);
    for document in [
        &profile["evidence"],
        &metrics["evidence"],
        &trace_evidence_object(&clean),
    ] {
        assert!(
            document.get("pause_refused").is_none(),
            "absent, never null"
        );
    }
}

#[test]
fn every_loader_discovery_key_is_always_present_and_an_unsigned_count() {
    let mut ev = evidence();
    ev.verdict();
    let document = json(&reports_fixture(), &ev, &capture_fixture(), false);
    let aggregate = &document["evidence"]["loader_discovery"];
    for (group, keys) in [
        (
            "strategies",
            vec!["debug_state_every_hit", "dlopen_return", "unavailable"],
        ),
        (
            "dlopen_timing",
            vec![
                "qualified_pre_constructor",
                "known_pre_relocation",
                "unproven",
                "none",
                "pause_protected",
            ],
        ),
        (
            "initial_set_timing",
            vec![
                "qualified_pre_constructor",
                "known_pre_relocation",
                "unproven",
                "none",
                "pause_protected",
            ],
        ),
        (
            "initial_set_capture",
            vec!["eligible", "none", "pause_protected"],
        ),
    ] {
        let object = aggregate[group]
            .as_object()
            .unwrap_or_else(|| panic!("{group} is missing"));
        // The plan freezes the key *set*; `serde_json` is built without
        // `preserve_order`, so its object is a `BTreeMap` and JSON key
        // order is alphabetical rather than declaration order. Compare
        // sorted: no key may go missing and no key may be added.
        let present: Vec<&str> = object.keys().map(String::as_str).collect();
        let mut wanted = keys.clone();
        wanted.sort_unstable();
        assert_eq!(present, wanted, "{group} key set drifted");
        for key in keys {
            assert!(object[key].is_u64(), "{group}.{key} is not a u64 count");
        }
    }
    for key in ["hits", "benign_hits", "state_read_failures"] {
        assert!(aggregate[key].is_u64(), "{key} is not a u64 count");
    }
    assert_eq!(
        aggregate.as_object().unwrap().len(),
        7,
        "loader_discovery grew a key: {aggregate}"
    );
    // No second public copy of an internal counter, no proof/identity, no
    // per-loader list: the aggregate is the whole public surface.
    let text = serde_json::to_string(&document).unwrap();
    for forbidden in [
        "loader_state_read_failures",
        "proof_id",
        "loader_identity",
        "r_debug",
        "hook_vaddr",
        "context_id",
        "delta",
    ] {
        assert!(
            !text.contains(forbidden),
            "{forbidden} reached public output"
        );
    }
}
