
#[test]
fn fedora_shape_with_an_unpinned_entry_stays_lossy() {
    use crate::discovery::scan::Skipped;
    // A stripped-provider shape: one entry could not be pinned (its
    // target lies in an object reconciliation could not open), so it
    // moved to `unpinned` under its ordinal label while the witness
    // lacks that name. Every pinned entry agrees; only the unpinned
    // record refuses the proof.
    let mut table = decode_fedora_table(&fedora_shaped_snapshot());
    let moved = table.entries.pop().expect("68 decoded entries");
    table.unpinned.push(Skipped {
        subject: moved.name.to_string(),
        reason: "/lib/dep.so could not be reconciled to a comparable pinned object; \
                 entry was not attached"
            .into(),
    });
    assert_eq!(table.decoded_slot_count(), 68);
    let mut names: Vec<(String, u64)> = fedora_exports_without_interface_getters().to_vec();
    names.retain(|(name, _)| *name != moved.name);
    assert_eq!(names.len(), 67);
    let classes = observation_for_table(
        table,
        names.into(),
        vec!["C_GetFunctionList".into()],
        "known_prefix",
        false,
        false,
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "an unpinned entry keeps the surface unproven: {:?}",
        classes.observation.causes
    );
}

#[test]
fn fedora_shape_with_a_fileless_table_stays_lossy() {
    // An anonymous/heap table has no file owner, so export agreement
    // cannot authorize it: a missing file offset refuses the proof.
    let mut table = decode_fedora_table(&fedora_shaped_snapshot());
    table.file_offset = None;
    let classes = observation_for_table(
        table,
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "known_prefix",
        false,
        false,
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "a fileless table keeps the surface unproven: {:?}",
        classes.observation.causes
    );
}

#[test]
fn fedora_shape_with_an_ifunc_interface_getter_stays_lossy() {
    // The witness lists definitions only, so an IFUNC (or absolute)
    // getter is absent from `symbols`; the presence bit records it
    // anyway and refuses the proof: a 3.x route may exist.
    let exports = fedora_exports_without_interface_getters();
    assert!(
        !exports
            .iter()
            .any(|(name, _)| name == "C_GetInterface" || name == "C_GetInterfaceList"),
        "an IFUNC getter leaves no definition in the witness"
    );
    let classes = observation_for_table(
        decode_fedora_table(&fedora_shaped_snapshot()),
        exports,
        vec!["C_GetFunctionList".into()],
        "known_prefix",
        true,
        false,
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "a getter in any symbol type keeps a 3.x route reachable: {:?}",
        classes.observation.causes
    );
}

#[test]
fn fedora_shape_with_a_faulted_exports_walk_stays_lossy() {
    // The exports walk skipped a symbol it could not read or
    // translate, so the witness may be incomplete: the sticky fault
    // refuses the proof.
    let classes = observation_for_table(
        decode_fedora_table(&fedora_shaped_snapshot()),
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "known_prefix",
        false,
        true,
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "a faulted walk cannot prove getter absence: {:?}",
        classes.observation.causes
    );
}

#[test]
fn genuine_104_slot_32_table_stays_full() {
    use crate::discovery::identity::{PinnedObjectId, ReconciledModule};
    use crate::discovery::scan::{CaptureWorkBudget, ScannedModule, decode_exact_table};
    use crate::plan::build_from_reconciled_modules;
    use crate::process::{MountNamespaceId, ProcessViewId};
    use p11scope_manifest::elf::ElfAbi;
    use p11scope_manifest::maps::MapIndex;
    let maps = fedora_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for slot in 0..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    let table = decode_exact_table(
        &snapshot,
        0x7000,
        pkcs11_module::LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
        None,
    )
    .expect("budget")
    .expect("a genuine 104-slot table must decode");
    assert_eq!(table.version, (3, 2));
    assert_eq!(table.walk, "full");
    assert_eq!(table.decoded_slot_count(), 104);
    let key = table.entries[0].object;
    let object = PinnedObjectId(0);
    let exports: std::sync::Arc<[(String, u64)]> = (0..104)
        .map(|ordinal| {
            (
                pkcs11_module::function_name(ordinal).unwrap().to_string(),
                0x500,
            )
        })
        .collect();
    let scanned = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view: ProcessViewId(0),
        mount_namespace: MountNamespaceId {
            device: 1,
            inode: 1,
        },
        key,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        path: "/lib/provider.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![table],
        interfaces: vec![],
    };
    let reconciled = ReconciledModule {
        scanned,
        object,
        entry_objects: vec![vec![object; 104]],
        forward_verified: vec![vec![false; 104]],
        exports,
        getter_present: false,
        witness_fault: false,
    };
    let plan = build_from_reconciled_modules(std::slice::from_ref(&reconciled));
    assert_eq!(plan.surfaces.len(), 1);
    assert_eq!(plan.surfaces[0].walk, "full");
    let mut ev = evidence();
    ev.surfaces = plan.surfaces.clone();
    let classes = ev.gap_classes(true);
    assert_eq!(classes.observation.status, "exact");
    assert!(
        !classes.observation.causes.contains(&"surfaces"),
        "a full walk is unchanged: {:?}",
        classes.observation.causes
    );
}

#[test]
fn json_marks_latency_approximate_and_hex_rvs() {
    let mut ev = evidence();
    ev.verdict();
    let mut r = report("C_Sign", 1, 0, false);
    r.rv_counts.insert(0, 1);
    let capture = CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: crate::attach::CapturePolicy::AggregateOnly,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let v = json(&[r], &ev, &capture, false);
    assert_eq!(v["schema"], "p11scope/observed-profile/v3-metrics");
    assert_eq!(v["capture"]["privacy_mode"], "aggregate-only");
    assert_eq!(v["functions"][0]["latency_ns"]["approximate"], true);
    assert_eq!(v["functions"][0]["rv_counts"]["0x0000000000000000"], 1);
    assert_eq!(v["evidence"]["completeness"], "COMPLETE");
}

#[test]
fn policy_output_unregistered_mechanisms_force_partial_and_render_live() {
    let mut ev = evidence();
    ev.unregistered_mechanisms = 2;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let out = live_scoped_with_verbosity(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        crate::attach::CapturePolicy::Allowlisted,
        "selected",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("privacy=allowlisted"), "{out}");
    assert!(out.contains("2 unregistered mechanisms"), "{out}");
}

#[test]
fn policy_output_mechanism_id_overflow_forces_partial_and_renders_live() {
    let mut ev = evidence();
    ev.mechanism_id_overflow = 2;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let out = live_scoped_with_verbosity(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        crate::attach::CapturePolicy::Allowlisted,
        "selected",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("privacy=allowlisted"), "{out}");
    assert!(
        out.contains("2 mechanism observations beyond the 256-id table"),
        "{out}"
    );
}

#[test]
fn live_view_standard_layout_mechanisms_carry_the_ruling_notes() {
    // Ruling 2026-11-11 clauses 2-3: the MECHANISM table shows by
    // default for standard-layout slots, gated values count
    // without their number, and one plain note names the layout
    // evidence instead of suggesting --manifest.
    let mut ev = evidence();
    ev.standard_layout_slots = 68;
    ev.standard_layout_evidence = vec!["sole complete table".to_string()];
    ev.unregistered_standard_layout_mechanisms = 3;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
        [(0x40, mech_stat(2, 0))].into_iter().collect();
    let out = live_scoped_with_verbosity(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        crate::attach::CapturePolicy::Allowlisted,
        "selected",
        &mechanisms,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("CKM_SHA256_RSA_PKCS"), "{out}");
    assert!(
        out.contains("mechanism value not in the registry (names unconfirmed): 3"),
        "{out}"
    );
    assert!(
        out.contains(
            "mechanism names from the standard table (layout evidence: sole complete table)"
        ),
        "{out}"
    );
    assert!(!out.contains("none attributed"), "{out}");
}

#[test]
fn policy_output_live_headers_use_every_selected_policy_label() {
    for (policy, label) in [
        (CapturePolicy::Allowlisted, "allowlisted"),
        (
            CapturePolicy::UnsafeUnvalidatedMetadata,
            "unsafe-unvalidated-metadata",
        ),
        (CapturePolicy::AggregateOnly, "aggregate-only"),
    ] {
        let out = live_scoped_with_verbosity(
            &[],
            &evidence(),
            Duration::ZERO,
            "/opt/p11.so",
            "test",
            policy,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains(&format!("privacy={label}")), "{out}");
    }
}
fn empty_plan() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(vec![])
}

#[test]
fn profile_json_has_every_required_top_level_section() {
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let capture = capture_fixture();
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);
    assert_eq!(v["schema"], "p11scope/observed-profile/v3");
    assert_eq!(v["capture"]["privacy_mode"], "allowlisted");
    for section in [
        "capture",
        "evidence",
        "functions",
        "mechanisms",
        "sessions",
        "logins",
        "templates",
        "cgroups",
    ] {
        assert!(
            v.get(section).is_some(),
            "v2 document missing required section {section}"
        );
    }
    assert_eq!(v["templates"]["operations"], serde_json::json!([]));
    assert!(
        v["templates"]["note"]
            .as_str()
            .unwrap()
            .contains("disabled by allowlisted")
    );
    assert_eq!(v["cgroups"], serde_json::json!([]));
    assert_eq!(v["capture"]["mode"], "profile");
    assert_eq!(v["capture"]["modules"][0]["path"], "/opt/p11.so");
    assert_eq!(v["capture"]["modules"][0]["build_id"], "aabb");
}

#[test]
fn profile_json_capture_discloses_ring_bytes_and_drain_interval() {
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let capture = CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: crate::attach::CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: 4096,
        drain_interval_ms: 1000,
    };
    let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);
    assert_eq!(v["capture"]["ring_bytes"], 4096);
    assert_eq!(v["capture"]["drain_interval_ms"], 1000);
}

#[test]
fn profile_and_metrics_json_disclose_the_scope_kind() {
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    for scope in ["pid", "cgroup", "system"] {
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: crate::attach::CapturePolicy::Allowlisted,
            scope,
            caller: None,
            ring_bytes: 4096,
            drain_interval_ms: 1000,
        };
        let profile = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false);
        assert_eq!(profile["capture"]["scope"], scope);
        let metrics = json(&[], &ev, &capture, false);
        assert_eq!(metrics["capture"]["scope"], scope);
    }
}

#[test]
fn profile_and_metrics_pid_capture_name_the_caller() {
    // A pid-scope capture names its caller — the target exe — or a
    // named unknown reason. Scope-kind alone leaves the caller
    // missing: the target pid and exe appear nowhere.
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let capture = capture_fixture();
    assert_eq!(capture.scope, "pid");
    for document in [
        profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false),
        json(&[], &ev, &capture, false),
    ] {
        let caller = &document["capture"]["caller"];
        let named = caller
            .get("exe")
            .and_then(|exe| exe.as_str())
            .is_some_and(|exe| !exe.is_empty());
        let unknown = caller
            .get("exe_unknown_reason")
            .and_then(|reason| reason.as_str())
            .is_some_and(|reason| !reason.is_empty());
        assert!(
            named || unknown,
            "pid-scope capture names no caller: {}",
            document["capture"]
        );
    }
}

/// Pid-scope profile text names the caller program like JSON
/// `capture.caller` and the stderr target line do, so the demo
/// question answers on stdout. Aggregate scopes name none.
#[test]
fn pid_profile_text_names_the_caller_program() {
    let mut ev = evidence();
    ev.verdict();
    let caller = CaptureCaller {
        exe: Some("/usr/bin/python3.14".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: None,
    };
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let out = live_scoped_with_caller(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            Some(&caller),
            verbosity,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
        );
        assert!(
            out.contains("caller: /usr/bin/python3.14"),
            "{verbosity:?} names the caller program: {out}"
        );
        assert!(
            !out.contains("pid 4242"),
            "{verbosity:?} carries no PID number: {out}"
        );
    }
    // Unknown exe names its reason, never a PID.
    let unknown = CaptureCaller {
        exe: None,
        exe_unknown_reason: Some("exe_unreadable"),
        exe_id: None,
        exec_to_exe: None,
    };
    let out = live_scoped_with_caller(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        Some(&unknown),
        crate::cli::TextVerbosity::Concise,
        &crate::semantics::SessionStats::default(),
        &BTreeMap::new(),
    );
    assert!(
        out.contains("caller unknown: exe_unreadable"),
        "unknown caller names its reason: {out}"
    );
    // No caller (aggregate scopes) renders no caller line.
    let out = live_scoped_with_caller(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "system",
        &BTreeMap::new(),
        None,
        crate::cli::TextVerbosity::Concise,
        &crate::semantics::SessionStats::default(),
        &BTreeMap::new(),
    );
    assert!(
        !out.contains("caller:"),
        "aggregate scopes name no caller: {out}"
    );
    assert!(
        !out.contains("caller unknown:"),
        "aggregate scopes name no caller: {out}"
    );
}

#[test]
fn profile_and_metrics_non_pid_capture_name_no_single_caller() {
    // Aggregate scopes name no single caller by design: counts are
    // not per-application there, so no caller key is emitted even
    // when the fixture carries pid-scope caller identity.
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    for scope in ["cgroup", "system"] {
        let capture = CaptureMeta {
            scope,
            ..capture_fixture()
        };
        for document in [
            profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false),
            json(&[], &ev, &capture, false),
        ] {
            assert!(
                document["capture"].get("caller").is_none(),
                "{scope} capture names a single caller: {}",
                document["capture"]
            );
        }
    }
}

#[test]
fn profile_and_metrics_pid_capture_name_unknown_caller_with_reason() {
    // An unreadable exe is a named unknown, never a silent null or
    // a missing key: exactly one of exe/exe_unknown_reason is set.
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let capture = CaptureMeta {
        caller: Some(CaptureCaller {
            exe: None,
            exe_unknown_reason: Some("target exe link unreadable"),
            exe_id: None,
            exec_to_exe: None,
        }),
        ..capture_fixture()
    };
    for document in [
        profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture, false),
        json(&[], &ev, &capture, false),
    ] {
        let caller = &document["capture"]["caller"];
        assert!(caller["exe"].is_null(), "{caller}");
        assert_eq!(caller["exe_unknown_reason"], "target exe link unreadable");
    }
}

#[test]
fn reconcile_caller_exec_keeps_the_unchanged_exe() {
    // No exec: the end-of-capture re-read names the same program, so
    // the caller is unchanged and carries no transition.
    let attach = CaptureCaller {
        exe: Some("/usr/bin/pkcs11-tool".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, attach.clone());
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn reconcile_caller_exec_keeps_the_attach_exe_and_discloses_the_end_exe() {
    // The target exec'd mid-capture — the file identity changed
    // between the reads — so nothing says which program made which
    // calls: the attach-time exe stays `exe` (calls the first
    // program made are never relabeled) and the end-of-capture exe
    // rides `exec_to_exe` for the transition.
    let attach = CaptureCaller {
        exe: Some("/usr/bin/bash".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/usr/bin/pkcs11-tool".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 12)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/bash"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(
        reconciled.exec_to_exe.as_deref(),
        Some("/usr/bin/pkcs11-tool")
    );
}

#[test]
fn reconcile_caller_exec_keeps_attach_exe_when_the_end_read_is_unknown() {
    // The target exited (or hid its link) before the end-of-capture
    // re-read: the attach-time exe stays — it names the program that
    // made the calls — and no exec is claimed.
    let attach = CaptureCaller {
        exe: Some("/usr/bin/pkcs11-tool".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: None,
        exe_unknown_reason: Some("target exited before its exe link was read"),
        exe_id: None,
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn reconcile_caller_exec_upgrades_an_unknown_attach_to_the_end_exe() {
    // The attach-time read failed but the end read names a program: the
    // known exe wins, with no exec claimed (nothing proves one).
    let attach = CaptureCaller {
        exe: None,
        exe_unknown_reason: Some("target exe link unreadable"),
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
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn reconcile_caller_exec_drops_a_stale_transition_without_a_new_exec() {
    // Defense in depth: a transition rides only the reconcile that
    // proved it from its own two reads. A caller that somehow arrives
    // with a stale `exec_to_exe` and no new exec loses it, while the
    // known exe still wins over the unknown end read.
    let attach = CaptureCaller {
        exe: Some("/usr/bin/pkcs11-tool".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: Some("/usr/bin/stale".into()),
    };
    let end = CaptureCaller {
        exe: None,
        exe_unknown_reason: Some("target exited before its exe link was read"),
        exe_id: None,
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn reconcile_caller_exec_keeps_the_attach_reason_when_both_reads_are_unknown() {
    let attach = CaptureCaller {
        exe: None,
        exe_unknown_reason: Some("target exe link unreadable"),
        exe_id: None,
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: None,
        exe_unknown_reason: Some("target exited before its exe link was read"),
        exe_id: None,
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(reconciled.exe, None);
    assert_eq!(
        reconciled.exe_unknown_reason,
        Some("target exe link unreadable")
    );
    assert_eq!(reconciled.exec_to_exe, None);
}

#[test]
fn pid_profile_text_names_both_programs_after_an_exec() {
    // After a mid-capture exec the stdout caller line names the
    // attach-time program with the end-of-capture one beside it, at
    // every verbosity, without the PID number — matching the JSON
    // caller, which keeps the attach-time exe. The per-verbosity
    // check runs through the real frame builder, not the pure
    // line function, so the loop proves the insertion path.
    let caller = CaptureCaller {
        exe: Some("/usr/bin/bash".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: Some("/usr/bin/pkcs11-tool".into()),
    };
    assert_eq!(
        caller_text_line(Some(&caller)).as_deref(),
        Some("caller: /usr/bin/bash (exec'd to /usr/bin/pkcs11-tool during the capture)")
    );
    let mut ev = evidence();
    ev.verdict();
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let out = live_scoped_with_caller(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            Some(&caller),
            verbosity,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
        );
        assert!(
            out.contains(
                "caller: /usr/bin/bash (exec'd to /usr/bin/pkcs11-tool during the capture)"
            ),
            "{verbosity:?} names both programs: {out}"
        );
        assert!(
            !out.contains("pid 4242"),
            "{verbosity:?} carries no PID number: {out}"
        );
    }
}

#[test]
fn pid_profile_exec_line_escapes_both_exes_controls() {
    // Both exes are target-controlled: control bytes are rewritten at
    // this terminal boundary, never printed raw.
    let caller = CaptureCaller {
        exe: Some("/tmp/old\x07".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: Some("/tmp/new\x1b[1m".into()),
    };
    let line = caller_text_line(Some(&caller)).expect("a known caller renders a line");
    assert!(!line.contains('\x1b'), "{line}");
    assert!(!line.contains('\x07'), "{line}");
    assert!(line.contains("/tmp/new"), "{line}");
    assert!(line.contains("/tmp/old"), "{line}");
}

#[test]
fn pid_capture_json_keeps_the_attach_time_exe_after_an_exec() {
    // B6: a wrapper (A) that makes calls and then execs another
    // tool (B), which makes calls too. JSON must not relabel A's
    // calls as B's: `exe` keeps the attach-time program and the
    // post-exec program rides a separate field, in both lanes.
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let attach = CaptureCaller {
        exe: Some("/usr/bin/wrapper".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = CaptureCaller {
        exe: Some("/usr/bin/pkcs11-tool".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 12)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_caller_exec(&attach, end);
    assert_eq!(
        reconciled.exe.as_deref(),
        Some("/usr/bin/wrapper"),
        "the reconciled caller keeps the attach-time program"
    );
    let capture = CaptureMeta {
        caller: Some(reconciled),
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
                "exe": "/usr/bin/wrapper",
                "exe_unknown_reason": null,
                "exec_to_exe": "/usr/bin/pkcs11-tool",
            }),
            "the caller keeps the attach-time exe and discloses the post-exec one: {caller}"
        );
    }
}

#[test]
fn pid_capture_json_without_exec_keeps_exactly_its_two_keys() {
    // Healthy twin: no exec, so the JSON caller is identical to
    // today — exactly `{exe, exe_unknown_reason}`, no new key.
    let mut ev = evidence();
    ev.verdict();
    let state = crate::semantics::State::with_policy(
        &empty_plan(),
        crate::attach::CapturePolicy::Allowlisted,
    );
    let attach = CaptureCaller {
        exe: Some("/usr/bin/pkcs11-tool".into()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: None,
    };
    let capture = CaptureMeta {
        caller: Some(reconcile_caller_exec(&attach, attach.clone())),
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
                "exe": "/usr/bin/pkcs11-tool",
                "exe_unknown_reason": null,
            }),
            "no exec means the caller shape is unchanged: {caller}"
        );
    }
}
