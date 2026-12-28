#[test]
fn profile_v3_selection_variants_have_exact_inner_shapes() {
    use p11scope_manifest::manifest::{
        SelectionNameClass as Name, SelectionVersionClass as Version,
    };
    use std::collections::BTreeSet;
    let names = [
        Name::Null,
        Name::ExactStandard,
        Name::Other,
        Name::Unreadable,
    ];
    let versions = [
        Version::Null,
        Version::Unreadable,
        Version::V2_40,
        Version::V3_0,
        Version::V3_1,
        Version::V3_2,
        Version::Other,
    ];
    let mut ev = evidence();
    ev.interface_selection.providers = [
        "observed",
        "observed_uncovered",
        "absent_covered",
        "absent_uncovered",
    ]
    .into_iter()
    .enumerate()
    .map(|(module, coverage)| SelectionProvider {
        module: module as u32,
        coverage,
    })
    .collect();
    ev.interface_selection.standard_exports = [
        "present",
        "legacy_absent",
        "outside_module",
        "unresolved",
    ]
    .into_iter()
    .enumerate()
    .map(|(module, status)| StandardExport {
        module: module as u32,
        status,
    })
    .collect();
    ev.interface_selection.inventory_surfaces = vec![
        SelectionSurface {
            module: 0,
            ordinal: 0,
            kind: "legacy",
        },
        SelectionSurface {
            module: 0,
            ordinal: 1,
            kind: "interface",
        },
    ];
    ev.interface_selection.tuples = versions
        .into_iter()
        .enumerate()
        .map(|(index, version)| {
            let request = SelectionRequest {
                name: names[index.min(names.len() - 1)],
                version,
                flags: index as u64,
            };
            SelectionTuple {
                module: 0,
                request,
                rv: if index == 2 { 1 } else { 0 },
                result: (index != 2).then_some(request),
                table_match: false,
                inventory_matches: vec![],
                authority: SelectionAuthority::None,
                count: u64::MAX,
            }
        })
        .collect();
    let exact = SelectionRequest {
        name: Name::ExactStandard,
        version: Version::V3_0,
        flags: 0,
    };
    ev.interface_selection.tuples.extend([
        SelectionTuple {
            module: 0,
            request: exact,
            rv: 0,
            result: Some(exact),
            table_match: true,
            inventory_matches: vec![SelectionMatch {
                surface: 0,
                name_agrees: true,
                version_agrees: true,
            }],
            authority: SelectionAuthority::Inventory,
            count: u64::MAX,
        },
        SelectionTuple {
            module: 0,
            request: exact,
            rv: 0,
            result: Some(exact),
            table_match: false,
            inventory_matches: vec![],
            authority: SelectionAuthority::SelectionCountOnly,
            count: u64::MAX,
        },
    ]);
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let selection = &profile["evidence"]["interface_selection"];
    fn keys(value: &serde_json::Value) -> BTreeSet<&str> {
        value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
    }
    assert_eq!(
        keys(selection),
        BTreeSet::from([
            "inventory_surfaces",
            "providers",
            "selection_truncated",
            "standard_exports",
            "tuples"
        ])
    );
    for provider in selection["providers"].as_array().unwrap() {
        assert_eq!(keys(provider), BTreeSet::from(["coverage", "module"]));
    }
    for export in selection["standard_exports"].as_array().unwrap() {
        assert_eq!(keys(export), BTreeSet::from(["module", "status"]));
    }
    for surface in selection["inventory_surfaces"].as_array().unwrap() {
        assert_eq!(keys(surface), BTreeSet::from(["kind", "module", "ordinal"]));
    }
    for tuple in selection["tuples"].as_array().unwrap() {
        assert_eq!(
            keys(tuple),
            BTreeSet::from([
                "authority",
                "count",
                "inventory_matches",
                "module",
                "request",
                "result",
                "rv",
                "table_match"
            ])
        );
        assert_eq!(
            keys(&tuple["request"]),
            BTreeSet::from(["flags", "name", "version"])
        );
        if !tuple["result"].is_null() {
            assert_eq!(
                keys(&tuple["result"]),
                BTreeSet::from(["flags", "name", "version"])
            );
        }
        let matches = tuple["inventory_matches"].as_array().unwrap();
        assert_eq!(tuple["table_match"], !matches.is_empty());
        assert!(tuple["count"].as_u64().unwrap() >= 1);
        for matched in matches {
            let surface = matched["surface"].as_u64().unwrap() as usize;
            assert!(surface < selection["inventory_surfaces"].as_array().unwrap().len());
            assert_eq!(
                selection["inventory_surfaces"][surface]["module"],
                tuple["module"]
            );
        }
    }
    assert_eq!(
        keys(&selection["tuples"][7]["inventory_matches"][0]),
        BTreeSet::from(["name_agrees", "surface", "version_agrees"])
    );
    assert_eq!(
        selection["providers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["coverage"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "observed",
            "observed_uncovered",
            "absent_covered",
            "absent_uncovered"
        ]
    );
    assert_eq!(
        selection["standard_exports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "present",
            "legacy_absent",
            "outside_module",
            "unresolved"
        ]
    );
    assert_eq!(
        selection["inventory_surfaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["kind"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["legacy", "interface"]
    );
    assert_eq!(
        selection["tuples"].as_array().unwrap()[..4]
            .iter()
            .map(|row| row["request"]["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["null", "exact_standard", "other", "unreadable"]
    );
    assert_eq!(
        selection["tuples"].as_array().unwrap()[..7]
            .iter()
            .map(|row| row["request"]["version"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "null",
            "unreadable",
            "v2_40",
            "v3_0",
            "v3_1",
            "v3_2",
            "other"
        ]
    );
    assert_eq!(selection["tuples"][7]["authority"], "inventory");
    assert_eq!(selection["tuples"][8]["authority"], "selection_count_only");
    assert_eq!(selection["tuples"][2]["result"], serde_json::Value::Null);
    assert_eq!(selection["tuples"][2]["authority"], "none");
    for (index, tuple) in selection["tuples"].as_array().unwrap().iter().enumerate() {
        assert_eq!(tuple["result"].is_null(), tuple["rv"] != 0, "tuple {index}");
    }
    assert_eq!(selection["tuples"][0]["count"], u64::MAX);
    assert_eq!(
        selection,
        &trace_evidence_object(&ev)["interface_selection"],
        "profile and terminal trace must serialize identical selection evidence"
    );
}
#[test]
fn metrics_completeness_ignores_hidden_selection_state() {
    let mut baseline = evidence();
    baseline.facts.counts_only = true;
    baseline.verdict();
    let expected = baseline.completeness;
    let expected_json = json(&reports_fixture(), &baseline, &capture_fixture(), false);
    baseline.interface_selection.selection_truncated = true;
    baseline
        .interface_selection
        .providers
        .push(SelectionProvider {
            module: 0,
            coverage: "absent_uncovered",
        });
    baseline.facts.counts_only = true;
    baseline.verdict();
    assert_eq!(baseline.completeness, expected);
    assert_eq!(
        json(&reports_fixture(), &baseline, &capture_fixture(), false),
        expected_json,
        "selection-only state must not change metrics output or verdict"
    );
    assert!(
        json(&reports_fixture(), &baseline, &capture_fixture(), false)["evidence"]
            .get("interface_selection")
            .is_none()
    );
    baseline.facts.counts_only = false;
    baseline.verdict();
    assert_eq!(baseline.completeness, "PARTIAL");
}
/// v0.7.2 metrics disclosure: a metrics run with short-lived
/// descendant gaps must not read as COMPLETE — the metrics
/// verdict gates on the gap count (selection state stays
/// blind), and the coverage line splits the count. A metrics
/// run with no gaps stays COMPLETE-eligible.
#[test]
fn metrics_verdict_gates_on_descendant_gaps() {
    let mut quiet = evidence();
    quiet.facts.counts_only = true;
    quiet.verdict();
    assert_eq!(quiet.completeness, "COMPLETE");
    assert!(
        !quiet
            .gap_classes
            .observation
            .causes
            .contains(&"pid_descendant_gaps"),
        "{:?}",
        quiet.gap_classes.observation.causes
    );
    let mut gapped = evidence();
    gapped.unseen = p11scope_unseen::Unseen::new(&[], &[], 1);
    gapped.read_late = 1;
    gapped.facts.counts_only = true;
    gapped.verdict();
    assert_eq!(gapped.completeness, "PARTIAL");
    assert!(
        gapped
            .gap_classes
            .observation
            .causes
            .contains(&"pid_descendant_gaps"),
        "{:?}",
        gapped.gap_classes.observation.causes
    );
    let line = coverage_line(&gapped, false);
    assert!(
        line.contains(&gapped.unseen.text().unwrap())
            && line.contains("1 program read only after it started"),
        "{line}"
    );
}
/// v0.7.2 metrics disclosure: the metrics short-lived scope row
/// names itself in the default CLI coverage line with its count,
/// beside the gap split — never silent, never a bare count.
#[test]
fn metrics_short_lived_scope_row_names_itself_in_the_coverage_line() {
    let reason = METRICS_SHORT_LIVED_REASON;
    let mut ev = evidence();
    ev.unseen = p11scope_unseen::Unseen::new(&[], &[], 3);
    ev.skipped = vec![SkippedOut {
        name: METRICS_SHORT_LIVED_SUBJECT.into(),
        reason: reason.into(),
    }];
    ev.facts.counts_only = true;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert!(
        ev.gap_classes.observation.causes.contains(&"skipped"),
        "{:?}",
        ev.gap_classes.observation.causes
    );
    let line = coverage_line(&ev, false);
    assert!(line.contains(reason), "{line}");
    assert!(line.contains("up to 3 programs could not be followed"), "{line}");
    assert!(
        !line.contains("function skipped"),
        "the named row is not a skipped function: {line}"
    );
}
fn discovered_fixture() -> DiscoveredModule {
    let sha = "11".repeat(32);
    DiscoveredModule {
        mapped_at_start: false,
        replaced: false,
        used_before_hooks: false,
        id: ModuleId(0),
        admission_class: None,
        dev: (8, 1),
        ino: 11,
        sha256: Some(sha.clone()),
        path: "/opt/p11.so".into(),
        build_id: Some("aabb".into()),
        layer: None,
        objects: vec![ObjectSummary {
            dev: (8, 1),
            ino: 11,
            sha256: Some(sha),
            path: "/opt/p11.so".into(),
            build_id: Some("aabb".into()),
            identity_source: "mountinfo",
            note: None,
            sources: vec!["scan"],
        }],
        sources: vec!["scan"],
        corroborated: false,
        corroboration: vec!["single_source"],
        watch: None,
        attached_at_ns: None,
        unobserved_windows: None,
        coverage_retired_folded: None,
        first_attached_at_ns: None,
        first_attach_points: None,
        first_loaded_by: None,
        tables: vec![crate::plan::TableSummary {
            version: (2, 40),
            entries: 68,
            source: "scan",
            file_offset: None,
            linkage: "heuristic",
            exports_agreeing: Some(0),
        }],
        interfaces: 1,
        skipped: vec![],
    }
}
/// A learned module carries who loaded it first and how many loads ran
/// before staging: exe path plus the missed-load count, no pid, no
/// address, no file bytes.
#[test]
fn learned_module_carries_first_loader_without_addresses() {
    let mut module = discovered_fixture();
    module.first_loaded_by = Some(FirstLoadedBy {
        exe: Some("/usr/bin/pkcs11-tool".to_string()),
        exe_unknown_reason: None,
        pre_attach_loads: 1,
    });
    let json = serde_json::to_value(&module).unwrap();
    assert_eq!(
        json["first_loaded_by"]["exe"],
        serde_json::json!("/usr/bin/pkcs11-tool")
    );
    assert_eq!(
        json["first_loaded_by"]["pre_attach_loads"],
        serde_json::json!(1)
    );
    assert!(json["first_loaded_by"]["exe_unknown_reason"].is_null());
    let text = serde_json::to_string(&json["first_loaded_by"]).unwrap();
    assert!(!text.contains("pid"), "{text}");
    assert!(!text.contains("0x"), "{text}");
    let mut unknown = discovered_fixture();
    unknown.first_loaded_by = Some(FirstLoadedBy {
        exe: None,
        exe_unknown_reason: Some("loader exe link unreadable"),
        pre_attach_loads: 2,
    });
    let json = serde_json::to_value(&unknown).unwrap();
    assert!(json["first_loaded_by"]["exe"].is_null());
    assert_eq!(
        json["first_loaded_by"]["exe_unknown_reason"],
        serde_json::json!("loader exe link unreadable")
    );
    let plain = discovered_fixture();
    assert!(
        serde_json::to_value(&plain)
            .unwrap()
            .get("first_loaded_by")
            .is_none(),
        "ordinary modules carry no key"
    );
}
/// Learned gaps project under their own subject with their eight
/// finite reasons; anything else under the subject still redacts to
/// the generic discovery pair, and no path, pid, or executable ever
/// reaches output through the row.
#[test]
fn learned_gaps_project_named_without_target_data() {
    for reason in [
        LEARNED_FIRST_RUN_REASON,
        LEARNED_OVERFLOW_REASON,
        LEARNED_CAP_REASON,
        LEARNED_UNAVAILABLE_REASON,
        LEARNED_REPLACED_DELETED_REASON,
        LEARNED_UNNAMED_FILE_REASON,
        LEARNED_DISABLED_REASON,
        LEARNED_MOUNT_NAMESPACE_REASON,
        LEARNED_UNMARKED_REASON,
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: LEARNED_SKIP_SUBJECT.into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, LEARNED_SKIP_SUBJECT);
        assert_eq!(projected.reason, *reason);
    }
    assert!(
        LEARNED_CAP_REASON.contains("32"),
        "the cap names which limit was hit: {LEARNED_CAP_REASON}"
    );
    for reason in [
        "provider /opt/vendor/libx.so was first seen loaded by /usr/bin/pkcs11-tool; its earlier calls were not observed",
        "file learning is unavailable: fanotify_init failed (os error 1)",
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: LEARNED_SKIP_SUBJECT.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{reason}");
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("/opt/vendor/libx.so"), "{json}");
        assert!(!json.contains("pkcs11-tool"), "{json}");
        assert!(!json.contains("os error"), "{json}");
    }
}
/// v0.7.2 metrics disclosure: the metrics short-lived scope row
/// projects under its own subject with its one finite reason;
/// anything else under the subject still redacts to the generic
/// discovery pair, and the finite reason never reaches output
/// under a foreign subject.
#[test]
fn metrics_short_lived_scope_row_projects_named_without_target_data() {
    let subject = METRICS_SHORT_LIVED_SUBJECT;
    let reason = METRICS_SHORT_LIVED_REASON;
    let projected = capture_skipped_out(&Skipped {
        subject: subject.into(),
        reason: reason.into(),
    });
    assert_eq!(projected.name, subject);
    assert_eq!(projected.reason, reason);
    for lookalike in [
        "providers loaded only by short-lived processes are not attached in metrics mode (no file learning): /opt/vendor/libx.so",
        "file learning was unavailable; short-lived first loads of new provider files were not learned",
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: lookalike.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{lookalike}");
        assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{lookalike}");
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("/opt/vendor/libx.so"), "{json}");
    }
    let smuggled = capture_skipped_out(&Skipped {
        subject: "C_Sign".into(),
        reason: reason.into(),
    });
    assert_eq!(smuggled.name, "C_Sign");
    assert_eq!(smuggled.reason, ENTRY_UNAVAILABLE);
}
/// v0.7.2 metrics disclosure: the metrics-lane evidence base
/// carries the in-engine descendant-gap, rebuild-gap,
/// member-stop and learned-file counts, mirroring the profile
/// builder — a metrics run with short-lived gaps publishes the
/// counts instead of dropping them.
#[test]
fn metrics_evidence_base_carries_gap_and_learned_counts() {
    let mut ev = evidence();
    ev.unseen = p11scope_unseen::Unseen::new(&[], &[], 5);
    ev.read_late = 2;
    ev.member_stop_attached = 3;
    ev.member_stop_unattached = 1;
    ev.multi_rebuild_gaps = 5;
    ev.learned_staged_files = 11;
    ev.learned_event_loss = 13;
    ev.learned_cap_skipped = 17;
    ev.learned_proof_gaps = 19;
    let base = metrics_evidence_base_value(&ev);
    for (key, want) in [
        ("pid_descendant_gaps", 7),
        ("pid_descendant_gaps_admitted", 2),
        ("member_stop_attached", 3),
        ("member_stop_unattached", 1),
        ("multi_rebuild_gaps", 5),
        ("learned_staged_files", 11),
        ("learned_event_loss", 13),
        ("learned_cap_skipped", 17),
        ("learned_proof_gaps", 19),
    ] {
        assert_eq!(base[key], want, "{key}");
    }
    assert!(base.get("interface_selection").is_none());
    assert!(base.get("attach_mechanisms").is_none());
}
fn reports_fixture() -> Vec<SlotReport> {
    let mut r = report("C_Sign", 1, 0, false);
    r.module = Some(crate::plan::ModuleId(0));
    vec![r]
}
#[test]
fn functions_out_attributes_a_holey_stable_module_id_to_its_module() {
    let mut b = discovered_fixture();
    b.id = ModuleId(1);
    b.ino = 22;
    b.path = "/opt/b.so".into();
    let mut c = discovered_fixture();
    c.id = ModuleId(2);
    c.ino = 33;
    c.path = "/opt/c.so".into();
    let mut report = report("C_Sign", 1, 0, false);
    report.module = Some(crate::plan::ModuleId(1));
    let out = functions_out(
        &[report],
        &[b, c],
        false,
    );
    assert_eq!(out[0].module.as_ref().unwrap().ino, 22);
}
/// WU-15 round 2: an Initialize row whose completed calls all returned
/// CKR_OK reports `ok` with the potential-provider likelihood.
#[test]
fn initialize_row_with_ok_returns_reports_ok_and_potential_provider() {
    let mut row = report("C_Initialize", 3, 0, false);
    row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 3);
    let ev = evidence();
    let state = state_fixture();
    let profile = profile_json(
        &[row],
        VersionedEvidence::wrap(&ev),
        &state,
        &capture_fixture(),
        false,
    );
    assert_eq!(
        profile["functions"][0]["initialization"],
        serde_json::json!({"outcome": "ok", "potential_provider": true})
    );
}
/// The ALREADY class is its own outcome, and it still evidences a
/// responding Cryptoki: the likelihood is present.
#[test]
fn initialize_row_with_already_returns_reports_already_and_potential_provider() {
    let mut row = report("C_Initialize", 2, 0, false);
    row.rv_counts
        .insert(pkcs11_types::CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 2);
    let ev = evidence();
    let state = state_fixture();
    let profile = profile_json(
        &[row],
        VersionedEvidence::wrap(&ev),
        &state,
        &capture_fixture(),
        false,
    );
    assert_eq!(
        profile["functions"][0]["initialization"],
        serde_json::json!({"outcome": "already_initialized", "potential_provider": true})
    );
}
/// Error-only rows report `error` with no likelihood key: one error RV,
/// two distinct error RVs (still one class, never `mixed`), and a
/// PENDING-only row (a non-success return for a synchronous lifecycle
/// call; the outcome vocabulary has no pending word, and the row
/// evidenced no successful initialization).
#[test]
fn initialize_row_with_errors_only_reports_error_without_potential() {
    use pkcs11_types::CkRv;
    for rvs in [
        vec![(CkRv::GENERAL_ERROR.0, 4)],
        vec![(CkRv::GENERAL_ERROR.0, 2), (CkRv::DEVICE_ERROR.0, 1)],
        vec![(CkRv::PENDING.0, 2)],
    ] {
        let mut row = report("C_Initialize", 4, 0, false);
        row.rv_counts = rvs.into_iter().collect();
        let ev = evidence();
        let state = state_fixture();
        let profile = profile_json(
            &[row],
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
            false,
        );
        assert_eq!(
            profile["functions"][0]["initialization"],
            serde_json::json!({"outcome": "error"}),
        );
    }
}
/// More than one outcome class over the row's completed calls is
/// `mixed`. Every mixed pair contains `ok` or `already_initialized`
/// (a lone `error` class cannot mix with itself), so the likelihood
/// is always present.
#[test]
fn initialize_row_with_mixed_classes_reports_mixed() {
    use pkcs11_types::CkRv;
    for rvs in [
        vec![(CkRv::OK.0, 1), (CkRv::GENERAL_ERROR.0, 1)],
        vec![
            (CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 2),
            (CkRv::GENERAL_ERROR.0, 1),
        ],
        vec![(CkRv::OK.0, 1), (CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 1)],
    ] {
        let mut row = report("C_Initialize", 2, 0, false);
        row.rv_counts = rvs.into_iter().collect();
        let ev = evidence();
        let state = state_fixture();
        let profile = profile_json(
            &[row],
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
            false,
        );
        assert_eq!(
            profile["functions"][0]["initialization"],
            serde_json::json!({"outcome": "mixed", "potential_provider": true}),
        );
    }
}
/// No completed-call evidence, no claim: an idle row, a row whose only
/// RV entry carries a zero count, and a row with lost RV detail
/// (`calls > 0` but empty `rv_counts`) all omit the object. The claim
/// derives only from `rv_counts`, never from `calls`.
#[test]
fn initialize_row_without_completed_calls_omits_initialization() {
    let ev = evidence();
    let state = state_fixture();
    let idle = report("C_Initialize", 0, 0, false);
    let profile = profile_json(
        std::slice::from_ref(&idle),
        VersionedEvidence::wrap(&ev),
        &state,
        &capture_fixture(),
        false,
    );
    assert!(
        profile["functions"][0].get("initialization").is_none(),
        "idle row must omit the claim: {}",
        profile["functions"][0]
    );
    let mut zeroed = report("C_Initialize", 0, 0, false);
    zeroed.rv_counts.insert(pkcs11_types::CkRv::OK.0, 0);
    let metrics = json(
        std::slice::from_ref(&zeroed),
        &ev,
        &capture_fixture(),
        false,
    );
    assert!(
        metrics["functions"][0].get("initialization").is_none(),
        "zero-count RVs assert nothing observed: {}",
        metrics["functions"][0]
    );
    let lost = report("C_Initialize", 3, 0, false);
    let metrics = json(std::slice::from_ref(&lost), &ev, &capture_fixture(), false);
    assert!(
        metrics["functions"][0].get("initialization").is_none(),
        "calls without RV detail stay unknown: {}",
        metrics["functions"][0]
    );
}
/// Only rows that name exactly `C_Initialize` carry the claim, however
/// successful their own calls were.
#[test]
fn non_initialize_row_omits_initialization() {
    let ev = evidence();
    let state = state_fixture();
    for name in ["C_Sign", "unknown", "c_initialize"] {
        let mut row = report(name, 5, 0, false);
        row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 5);
        let profile = profile_json(
            std::slice::from_ref(&row),
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
            false,
        );
        assert!(
            profile["functions"][0].get("initialization").is_none(),
            "{name} must omit the claim: {}",
            profile["functions"][0]
        );
    }
}
/// The claim renders identically in the metrics lane and under every
/// counter mode: one shared row builder feeds both lanes, and the
/// counter mode only selects the timing shape beside it.
#[test]
fn initialization_claim_renders_in_metrics_lane_and_all_counter_modes() {
    let ev = evidence();
    let state = state_fixture();
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let mut row = report("C_Initialize", 2, 0, false);
        row.mode = mode;
        row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 2);
        let wanted = serde_json::json!({"outcome": "ok", "potential_provider": true});
        let metrics = json(std::slice::from_ref(&row), &ev, &capture_fixture(), false);
        assert_eq!(
            metrics["functions"][0]["initialization"], wanted,
            "{mode:?}"
        );
        let profile = profile_json(
            std::slice::from_ref(&row),
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
            false,
        );
        assert_eq!(
            profile["functions"][0]["initialization"], wanted,
            "{mode:?}"
        );
    }
}
/// The claim is row-scoped: an aliased row that names `C_Initialize`
/// among its names reports the row's own outcomes (aliased counts are
/// never split into guessed per-name shares).
#[test]
fn initialize_claim_covers_aliased_rows_by_row_outcomes() {
    let mut row = report("C_Initialize", 2, 0, true);
    row.names.push("C_GetFunctionList".into());
    row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 2);
    let ev = evidence();
    let state = state_fixture();
    let profile = profile_json(
        &[row],
        VersionedEvidence::wrap(&ev),
        &state,
        &capture_fixture(),
        false,
    );
    assert_eq!(
        profile["functions"][0]["initialization"],
        serde_json::json!({"outcome": "ok", "potential_provider": true})
    );
}

/// The live function table marks qualifying Initialize rows with the
/// same outcome and likelihood words the JSON row carries; other rows
/// and rows without completed calls carry no marker.
#[test]
fn live_view_marks_initialize_rows_with_outcome_and_potential() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    use pkcs11_types::CkRv;
    let mut ok = report("C_Initialize", 2, 0, false);
    ok.rv_counts.insert(CkRv::OK.0, 2);
    let mut already = report("C_Initialize", 1, 0, false);
    already
        .rv_counts
        .insert(CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 1);
    let mut error = report("C_Initialize", 1, 0, false);
    error.rv_counts.insert(CkRv::GENERAL_ERROR.0, 1);
    let mut mixed = report("C_Initialize", 2, 0, false);
    mixed.rv_counts.insert(CkRv::OK.0, 1);
    mixed.rv_counts.insert(CkRv::GENERAL_ERROR.0, 1);
    let mut other = report("C_Sign", 5, 0, false);
    other.rv_counts.insert(CkRv::OK.0, 5);
    let uncompleted = report("C_Initialize", 0, 1, false);
    let mut ev = evidence();
    ev.verdict();
    let out = live(
        &[ok, already, error, mixed, other, uncompleted],
        &ev,
        Duration::from_secs(65),
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    let init_lines: Vec<&str> = out
        .lines()
        .filter(|line| line.contains("C_Initialize"))
        .collect();
    assert_eq!(init_lines.len(), 5, "{out}");
    for marker in ["[init: ok]", "[init: already_initialized]", "[init: mixed]"] {
        assert!(
            init_lines.iter().any(|line| line.contains(marker)),
            "missing {marker} in:\n{out}"
        );
    }
    assert!(
        !out.contains("potential provider"),
        "no row claims a provider: {out}"
    );
    let error_line = init_lines
        .iter()
        .find(|line| line.contains("[init: error]"))
        .expect("error row carries [init: error]");
    assert!(
        !error_line.contains("potential provider"),
        "error row must not claim the likelihood: {error_line}"
    );
    let sign_line = out
        .lines()
        .find(|line| line.contains("C_Sign"))
        .expect("C_Sign row renders");
    assert!(
        !sign_line.contains("[init:"),
        "non-Initialize row must carry no marker: {sign_line}"
    );
    let unmarked = init_lines
        .iter()
        .filter(|line| !line.contains("[init:"))
        .count();
    assert_eq!(unmarked, 1, "only the in-flight row lacks a marker:\n{out}");
}
fn state_fixture() -> crate::semantics::State {
    crate::semantics::State::with_policy(&empty_plan(), CapturePolicy::Allowlisted)
}
fn capture_fixture() -> CaptureMeta<'static> {
    CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: Some(CaptureCaller {
            exe: Some("/opt/target/harness".to_string()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: None,
        }),
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    }
}
