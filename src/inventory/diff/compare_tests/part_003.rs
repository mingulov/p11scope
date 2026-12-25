
fn assert_source_population_change(b: &Value, a: &Value, code: &str) -> model::DiffReport {
    // Both fixtures pass the real reader, including its unique ID/pair checks.
    let before = snapshot(b);
    let after = snapshot(a);
    let report = compare(&before, &after);
    validate_references(&report);
    assert_eq!(report.summary.application_groups_compared, 1);
    assert_eq!(report.summary.application_groups_changed, 1);
    assert_eq!(report.application_changes.len(), 1);
    let app = &report.application_changes[0];
    assert_eq!(app.presence, Presence::Both);
    assert_eq!(app_path(&report, app), "/bin/driver");
    assert_eq!(app.key.sha256, before.modules[0].sha256.clone().unwrap());
    assert_eq!(app.changes, vec![code]);
    assert_eq!((app.before.len(), app.after.len()), (4, 4));
    for (s, edges) in [(&report.before, &app.before), (&report.after, &app.after)] {
        assert_eq!(s.evidence.edge_occurrences.len(), 4);
        assert_eq!(
            edges
                .iter()
                .map(|r| edge_fact(s, *r).entries.count)
                .collect::<Vec<_>>(),
            vec![128; 4]
        );
    }
    // Complete fanout-weighted facts are equal despite changed source populations.
    assert_eq!(report.before.evidence.edges, report.after.evidence.edges);
    assert_eq!(
        report.before.evidence.edge_occurrences,
        report.after.evidence.edge_occurrences
    );
    assert!(report.module_contents.iter().all(|r| r.changes.is_empty()));
    assert!(report.module_path_changes.is_empty());
    assert_eq!(
        report.before.evidence.modules,
        report.after.evidence.modules
    );
    assert_eq!(
        report.before.evidence.module_occurrences,
        report.after.evidence.module_occurrences
    );
    assert!(report.unresolved.is_empty());
    assert_eq!(report.comparison.host_relation, "unknown");
    assert_eq!(report.comparison.boot_relation, "unknown");
    assert_eq!(report.comparison.process_continuity, "unknown");
    assert_eq!(report.comparison.physical_continuity, "unknown");
    assert_eq!(
        serde_json::to_vec(&compare(
            &snapshot(&permuted(b.clone())),
            &snapshot(&permuted(a.clone()))
        ))
        .unwrap(),
        serde_json::to_vec(&report).unwrap()
    );
    let time_only = compare(&before, &shifted_population_times(before.clone()));
    assert!(time_only.application_changes.is_empty());
    assert!(
        time_only
            .module_contents
            .iter()
            .all(|r| r.changes.is_empty())
    );
    let changed_times = compare(&before, &shifted_population_times(after));
    assert_eq!(changed_times.summary.application_groups_changed, 1);
    assert_eq!(changed_times.application_changes[0].changes, vec![code]);
    let reverse = compare(&snapshot(a), &before);
    assert_eq!(reverse.summary.application_groups_changed, 1);
    assert_eq!(reverse.application_changes[0].changes, vec![code]);
    report
}

#[test]
fn caller_lifecycle_source_population_changes_despite_equal_edge_multisets() {
    let mut b = document();
    let c = b["callers"][0].clone();
    b["callers"] = Value::Array(
        (0..3)
            .map(|i| {
                let mut c = c.clone();
                c["id"] = json!(format!("c{i}"));
                if i == 2 {
                    c["lifecycle"] = json!("exited");
                    c["lifecycle_reason"] = json!("process exited");
                    c["retired"] = json!(true);
                }
                c
            })
            .collect(),
    );
    let mut m = b["modules"][0].clone();
    m["id"] = json!("m1");
    m["identity"]["inode"] = json!(200000);
    b["modules"].as_array_mut().unwrap().push(m);
    b["gaps"] = json!([]);
    let mut a = b.clone();
    a["callers"][1]["lifecycle"] = json!("exited");
    a["callers"][1]["lifecycle_reason"] = json!("process exited");
    a["callers"][1]["retired"] = json!(true);
    b["edges"] = population_edges(&b, &[(0, 0), (1, 1), (2, 0), (2, 1)]);
    a["edges"] = population_edges(&a, &[(0, 0), (0, 1), (1, 0), (2, 1)]);
    let report = assert_source_population_change(&b, &a, "lifecycle");
    let app = &report.application_changes[0];
    for (s, pop, mapped, exited) in [
        (&report.before, &app.before_population, 2, 1),
        (&report.after, &app.after_population, 1, 2),
    ] {
        assert_eq!((pop.callers.len(), pop.modules.len()), (3, 2));
        let mut states = pop
            .callers
            .iter()
            .map(|r| {
                let c = caller_fact(s, *r);
                assert_eq!((c.pid, c.start_time), (4242, Some(1000)));
                (
                    c.lifecycle.raw.as_str(),
                    c.lifecycle_reason.as_deref(),
                    c.retired,
                )
            })
            .collect::<Vec<_>>();
        states.sort();
        let mut expected = vec![("mapped", None, false); mapped];
        expected.extend(vec![("exited", Some("process exited"), true); exited]);
        expected.sort();
        assert_eq!(states, expected);
        assert_eq!(
            pop.modules
                .iter()
                .map(|r| module_fact(s, *r).identity.inode)
                .collect::<Vec<_>>(),
            vec![100000, 200000]
        );
    }
}

fn module_source_population_change(facet: &str) {
    let mut b = document();
    let mut c = b["callers"][0].clone();
    c["id"] = json!("c1");
    c["pid"] = json!(4243);
    b["callers"].as_array_mut().unwrap().push(c);
    let m = b["modules"][0].clone();
    b["modules"] = Value::Array(
        (0..4)
            .map(|i| {
                let mut m = m.clone();
                m["id"] = json!(format!("m{i}"));
                if i >= 2 {
                    match facet {
                        "admission" => m["admission"]["state"] = json!("refused"),
                        "paths" => m["paths"] = json!(["/other/lib.so"]),
                        "lifecycle" => {
                            m["lifecycle"] = json!("unloaded");
                            m["unloaded_observed"] = json!(true);
                        }
                        _ => unreachable!(),
                    }
                }
                m
            })
            .collect(),
    );
    b["gaps"] = json!([]);
    let mut a = b.clone();
    b["edges"] = population_edges(&b, &[(0, 0), (1, 1), (0, 2), (1, 2)]);
    a["edges"] = population_edges(&a, &[(0, 0), (1, 0), (0, 2), (1, 3)]);
    let report = assert_source_population_change(&b, &a, facet);
    let app = &report.application_changes[0];
    for (s, pop, acount, bcount) in [
        (&report.before, &app.before_population, 2, 1),
        (&report.after, &app.after_population, 1, 2),
    ] {
        assert_eq!((pop.callers.len(), pop.modules.len()), (2, 3));
        assert_eq!(s.evidence.module_occurrences.len(), 4);
        let mut values = pop
            .modules
            .iter()
            .map(|r| {
                let m = module_fact(s, *r);
                assert_eq!(m.identity.inode, 100000);
                match facet {
                    "admission" => m.admission.state.raw.clone(),
                    "paths" => m.paths[0].clone(),
                    "lifecycle" => {
                        assert_eq!(m.unloaded_observed, m.lifecycle.raw == "unloaded");
                        m.lifecycle.raw.clone()
                    }
                    _ => unreachable!(),
                }
            })
            .collect::<Vec<_>>();
        values.sort();
        let (av, bv) = match facet {
            "admission" => ("admitted", "refused"),
            "paths" => ("/scale/m0.so", "/other/lib.so"),
            "lifecycle" => ("mapped", "unloaded"),
            _ => unreachable!(),
        };
        let mut expected = vec![av.to_owned(); acount];
        expected.extend(vec![bv.to_owned(); bcount]);
        expected.sort();
        assert_eq!(values, expected);
        assert_eq!(
            pop.callers
                .iter()
                .map(|r| caller_fact(s, *r).pid)
                .collect::<Vec<_>>(),
            vec![4242, 4243]
        );
    }
}

#[test]
fn module_admission_source_population_changes_with_unchanged_global_facts() {
    module_source_population_change("admission");
}

#[test]
fn module_path_source_population_changes_with_unchanged_global_facts() {
    module_source_population_change("paths");
}

#[test]
fn module_lifecycle_source_population_changes_with_unchanged_global_facts() {
    module_source_population_change("lifecycle");
}

#[test]
fn instance_s1_additive_details_do_not_change_physical_diff() {
    let old = document();
    let mut before = old.clone();
    before["instances"] = json!([{"id":"i0","caller":"c0","module":"m0","state":"observed"}]);
    before["semantic_edges"] = json!([{"instance":"i0","api_returns":{"unit":"api_returns","count":7},"operations":{"completed":1}}]);
    let mut after = before.clone();
    after["instances"][0]["state"] = json!("retired");
    after["semantic_edges"][0]["api_returns"]["count"] = json!(99);
    after["semantic_edges"][0]["operations"]["completed"] = json!(8);
    let baseline = serde_json::to_value(compare(&snapshot(&old), &snapshot(&old))).unwrap();
    for left in [&old, &before, &after] {
        for right in [&old, &before, &after] {
            let report = compare(&snapshot(left), &snapshot(right));
            assert_eq!(serde_json::to_value(&report).unwrap(), baseline);
            assert!(
                report
                    .limitations
                    .contains(&"semantic_details_not_compared".into())
            );
        }
    }
}

#[test]
fn departed_totals_are_shown_but_do_not_mark_the_library() {
    let old = document();
    let before = old.clone();
    let mut after = old.clone();
    after["modules"][0]["departed_use"] = json!({
        "first_ns": 100, "callers": 1, "edges": 1,
        "entries": {
            "count": 9, "saturated": 0, "first_min_ns": 101, "last_max_ns": 102,
            "in_flight": 0, "logical": 9, "forwarding": 0,
            "observation": {"observed": 1},
            "coverage": {
                "counted": 1, "witnessed": 0, "watched_no_use": 0,
                "lossy": 0, "pid_exit": 0, "unknown": {},
                "since_min_ns": 101, "until_max_ns": null, "first_min_ns": null,
            },
        },
        "mapping": {
            "state": {"mapped": 0, "ended": 1, "uncertain": 0},
            "evidence": {"deep_scan": 1, "maps_match": 0},
            "interruptions": 0, "first_min_ns": 101, "last_max_ns": 102,
            "reasons": {}, "reasons_overflow": 0,
        },
        "semantics": {"labels": {"observed": 1}},
        "mechanisms": [], "mechanisms_overflow": {"mechs": 0, "calls": 0, "errors": 0},
        "operations": null,
        "instances": {
            "folded": 0, "observed": 0, "uncertain": 0, "retired": 0,
            "settled_live": 0, "reasons": {}, "null_reasons": 0,
            "first_min_ns": null, "last_max_ns": null, "api_returns": 0,
            "api_returns_saturated_rows": 0, "historical_only_returns": 0,
            "lossy_rows": 0, "loss_reasons": {},
        },
        "identities": [], "identities_saturated": false, "identities_dropped": 0,
    });
    let report = compare(&snapshot(&before), &snapshot(&after));
    let row = &report.module_contents[0];
    assert!(row.changes.is_empty(), "{:?}", row.changes);
    assert!(report.application_changes.is_empty());
    let shown = &module_fact(&report.after, row.after[0]).departed_use;
    assert_eq!(shown.as_ref().unwrap().entries.count, 9);
}

fn departed_identity_json(caller: &str, path: Option<&str>, lifecycle: &str) -> Value {
    json!({
        "caller": caller, "pid": 4242, "start_time": 1000, "incarnation": 0,
        "exe": path.map(|path| json!({"dev": 1, "ino": 100, "path": path})),
        "authority": "scan_pinned", "lifecycle": lifecycle,
        "lifecycle_reason": "process exited (pid names no live process)",
        "exec_observed": true, "metadata_status": "historical",
    })
}

fn departed_use_json(callers: u64, edges: u64, identities: Vec<Value>) -> Value {
    json!({
        "first_ns": 100, "callers": callers, "edges": edges,
        "entries": {
            "count": 9, "saturated": 0, "first_min_ns": 101, "last_max_ns": 102,
            "in_flight": 0, "logical": 9, "forwarding": 0,
            "observation": {"observed": 1},
            "coverage": {
                "counted": 1, "witnessed": 0, "watched_no_use": 0,
                "lossy": 0, "pid_exit": 0, "unknown": {},
                "since_min_ns": 101, "until_max_ns": null, "first_min_ns": null,
            },
        },
        "mapping": {
            "state": {"mapped": 0, "ended": 1, "uncertain": 0},
            "evidence": {"deep_scan": 1, "maps_match": 0},
            "interruptions": 0, "first_min_ns": 101, "last_max_ns": 102,
            "reasons": {}, "reasons_overflow": 0,
        },
        "semantics": {"labels": {"observed": 1}},
        "mechanisms": [], "mechanisms_overflow": {"mechs": 0, "calls": 0, "errors": 0},
        "operations": null,
        "instances": {
            "folded": 0, "observed": 0, "uncertain": 0, "retired": 0,
            "settled_live": 0, "reasons": {}, "null_reasons": 0,
            "first_min_ns": null, "last_max_ns": null, "api_returns": 0,
            "api_returns_saturated_rows": 0, "historical_only_returns": 0,
            "lossy_rows": 0, "loss_reasons": {},
        },
        "identities": identities, "identities_saturated": false, "identities_dropped": 0,
    })
}

/// A live edge folded between snapshots keeps its application
/// group: presence stays `both` (never a false `before_only`) and
/// the fold transition names `departed_use` beside the presence and
/// population changes.
#[test]
fn folded_live_edge_keeps_its_application_group() {
    let before = document();
    let mut after = document();
    after["callers"] = json!([]);
    after["edges"] = json!([]);
    after["gaps"] = json!([]);
    after["modules"][0]["departed_use"] = departed_use_json(
        1,
        1,
        vec![departed_identity_json("c0", Some("/bin/driver"), "exited")],
    );
    let report = compare(&snapshot(&before), &snapshot(&after));
    assert_eq!(report.summary.application_groups_compared, 1);
    assert_eq!(report.application_changes.len(), 1);
    let change = &report.application_changes[0];
    assert_eq!(app_path(&report, change), "/bin/driver");
    assert_eq!(change.presence, Presence::Both);
    assert_eq!(
        change.changes,
        vec![
            "caller_population",
            "content_presence",
            "departed_use"
        ]
    );
}

/// Folded-only identities define application groups: a departed
/// path with no live edge anywhere still counts as a compared
/// group with its own change row.
#[test]
fn departed_only_identities_define_application_groups() {
    let mut before = document();
    before["callers"] = json!([]);
    before["edges"] = json!([]);
    before["gaps"] = json!([]);
    let mut after = before.clone();
    after["modules"][0]["departed_use"] = departed_use_json(
        1,
        1,
        vec![departed_identity_json("c9", Some("/bin/gone"), "exited")],
    );
    let report = compare(&snapshot(&before), &snapshot(&after));
    assert_eq!(report.comparison.application_paths, vec!["/bin/gone"]);
    assert_eq!(report.summary.application_groups_compared, 1);
    assert_eq!(report.application_changes.len(), 1);
    let change = &report.application_changes[0];
    assert_eq!(change.presence, Presence::AfterOnly);
    assert_eq!(change.changes, vec!["content_presence"]);
}

/// Guard: identical folded snapshots report no application change
/// (folded rows compare like live rows, silently when equal).
#[test]
fn identical_folded_snapshots_report_no_application_change() {
    let mut before = document();
    before["callers"] = json!([]);
    before["edges"] = json!([]);
    before["gaps"] = json!([]);
    before["modules"][0]["departed_use"] = departed_use_json(
        1,
        1,
        vec![departed_identity_json("c0", Some("/bin/driver"), "exited")],
    );
    let after = before.clone();
    let report = compare(&snapshot(&before), &snapshot(&after));
    assert_eq!(report.summary.application_groups_compared, 1);
    assert!(
        report.application_changes.is_empty(),
        "equal folded rows stay silent: {:?}",
        report.application_changes
    );
}

/// Changed folded identities report `departed_use` on their application
/// group. Totals of the library alone do not: they name no program.
#[test]
fn changed_folded_use_reports_departed_use() {
    let mut before = document();
    before["callers"] = json!([]);
    before["edges"] = json!([]);
    before["gaps"] = json!([]);
    before["modules"][0]["departed_use"] = departed_use_json(
        1,
        1,
        vec![departed_identity_json("c0", Some("/bin/driver"), "exited")],
    );
    // One more folded identity on the same path.
    let mut added = before.clone();
    added["modules"][0]["departed_use"] = departed_use_json(
        2,
        2,
        vec![
            departed_identity_json("c0", Some("/bin/driver"), "exited"),
            departed_identity_json("c1", Some("/bin/driver"), "exec_retired"),
        ],
    );
    let report = compare(&snapshot(&before), &snapshot(&added));
    assert_eq!(report.application_changes.len(), 1);
    let change = &report.application_changes[0];
    assert_eq!(change.presence, Presence::Both);
    assert_eq!(change.changes, vec!["departed_use"]);
    // Same identities, bumped aggregate counts.
    let mut bumped = before.clone();
    bumped["modules"][0]["departed_use"] = departed_use_json(
        2,
        2,
        vec![departed_identity_json("c0", Some("/bin/driver"), "exited")],
    );
    let report = compare(&snapshot(&before), &snapshot(&bumped));
    assert!(
        report.application_changes.is_empty(),
        "{:?}",
        report.application_changes
    );
}

/// One more run of one ended program leaves the other ended program and
/// the running one of the same library unmarked.
#[test]
fn an_ended_program_does_not_mark_the_other_programs_of_its_library() {
    let one = departed_identity_json("c7", Some("/bin/one"), "exited");
    let two = departed_identity_json("c8", Some("/bin/two"), "exited");
    let mut again = departed_identity_json("c9", Some("/bin/one"), "exited");
    again["pid"] = json!(4343);
    let mut before = document();
    before["modules"][0]["departed_use"] =
        departed_use_json(2, 2, vec![one.clone(), two.clone()]);
    let mut after = document();
    after["modules"][0]["departed_use"] = departed_use_json(3, 3, vec![one, two, again]);
    let report = compare(&snapshot(&before), &snapshot(&after));
    assert_eq!(report.summary.application_groups_compared, 3);
    let changed: Vec<_> = report
        .application_changes
        .iter()
        .map(|change| (app_path(&report, change), change.changes.clone()))
        .collect();
    assert_eq!(changed, vec![("/bin/one", vec!["departed_use"])]);
}

#[test]
fn native_semantic_resource_budgets_do_not_change_physical_diff() {
    let old = document();
    let mut charged = old.clone();
    charged["budgets"]["instance_semantic_resources"] = json!({
        "limit_bytes": 67108864, "charged_bytes": 1074691,
        "peak_charged_bytes": 1074691, "refused": 0,
        "occupancy": {"active_machines": 1, "detached_calls": 1, "mechanisms": 1}
    });
    let mut refused = charged.clone();
    refused["budgets"]["instance_semantic_resources"]["charged_bytes"] = json!(1068880);
    refused["budgets"]["instance_semantic_resources"]["refused"] = json!(7);
    refused["budgets"]["instance_semantic_resources"]["occupancy"]["active_machines"] = json!(0);
    let baseline = serde_json::to_value(compare(&snapshot(&old), &snapshot(&old))).unwrap();
    for left in [&old, &charged, &refused] {
        for right in [&old, &charged, &refused] {
            let report = compare(&snapshot(left), &snapshot(right));
            assert_eq!(serde_json::to_value(&report).unwrap(), baseline);
            assert!(
                report
                    .limitations
                    .contains(&"semantic_details_not_compared".into())
            );
        }
    }
}

/// A pre-fold inventory: the steady caller and the exited churn
/// caller are both live rows on the shared module, with no fold
/// markers anywhere.
fn mixed_version_before() -> Value {
    let mut v = legacy_document();
    assert!(v.pointer("/modules/0/departed_use").is_none());
    assert!(v.pointer("/budgets/callers/retired_with_calls").is_none());
    let mut churn = v["callers"][0].clone();
    churn["id"] = json!("c1");
    churn["pid"] = json!(4300);
    churn["image"]["exe"]["ino"] = json!(101);
    churn["image"]["exe"]["path"] = json!("/bin/churn");
    churn["lifecycle"] = json!("exited");
    churn["lifecycle_reason"] = json!("process exited (pid names no live process)");
    v["callers"].as_array_mut().unwrap().push(churn);
    let mut edge = v["edges"][0].clone();
    edge["caller"] = json!("c1");
    v["edges"].as_array_mut().unwrap().push(edge);
    v["gaps"] = json!([]);
    v
}

/// The same workload folded by a current inventory: the churn caller
/// left live rows for `departed_use`, with the fold markers a
/// current writer always emits.
fn mixed_version_after() -> Value {
    let mut v = mixed_version_before();
    v["callers"] = json!([v["callers"][0].clone()]);
    v["edges"] = json!([v["edges"][0].clone()]);
    v["budgets"]["callers"]["retired_with_calls"] = json!(1);
    v["modules"][0]["departed_use"] = departed_use_json(
        1,
        1,
        vec![departed_identity_json("c1", Some("/bin/churn"), "exited")],
    );
    v
}

/// Real captures: v0.7.1 (official release binary) and current
/// (this tree) inventories. See `tests/fixtures/upgrade/README.md`
/// for provenance and the sanitizer rules.
const UPGRADE_SCAN071: &[u8] =
    include_bytes!("../../../../tests/fixtures/upgrade/v071-inventory-scan.json");
const UPGRADE_NATIVE071: &[u8] =
    include_bytes!("../../../../tests/fixtures/upgrade/v071-inventory-native.json");
const UPGRADE_CHURN071: &[u8] =
    include_bytes!("../../../../tests/fixtures/upgrade/v071-inventory-churn.json");
const UPGRADE_KEYOPS071: &[u8] =
    include_bytes!("../../../../tests/fixtures/upgrade/v071-inventory-keyops.json");
const UPGRADE_CHURN072: &[u8] =
    include_bytes!("../../../../tests/fixtures/upgrade/v072-inventory-churn.json");

fn upgrade_snapshot(bytes: &[u8]) -> Snapshot {
    input::parse_snapshot(bytes).unwrap()
}

/// Real v0.7.1 inventories diffed against themselves report zero
/// changes and no fold limitation (same-version inputs agree).
#[test]
fn real_v071_inventories_self_diff_to_zero() {
    for (name, bytes, pre_fold) in [
        ("scan", UPGRADE_SCAN071, true),
        ("native", UPGRADE_NATIVE071, true),
        ("churn", UPGRADE_CHURN071, true),
        ("keyops", UPGRADE_KEYOPS071, true),
        ("churn072", UPGRADE_CHURN072, false),
    ] {
        let snapshot = upgrade_snapshot(bytes);
        assert_eq!(snapshot.pre_fold_input, pre_fold, "{name} era");
        let report = compare(&snapshot, &snapshot);
        assert!(
            report.summary.application_groups_compared > 0,
            "{name} compares no groups"
        );
        assert!(
            report.application_changes.is_empty(),
            "{name} self-diff changed: {:?}",
            report.application_changes
        );
        assert!(
            report
                .module_contents
                .iter()
                .all(|row| row.changes.is_empty()),
            "{name} module diff changed"
        );
        assert!(
            report.module_path_changes.is_empty(),
            "{name} path diff changed"
        );
        assert!(
            !report
                .limitations
                .iter()
                .any(|code| code == "pre_fold_before" || code == "pre_fold_after"),
            "{name} self-diff names no fold limitation"
        );
    }
}

/// Real mixed-version churn: the v0.7.1 side holds exited signers as
/// live rows, the current side folded them. The comparison carries
/// the fold limitation, the folded group keeps presence `both` with
/// its `departed_use` change, and no group reads added or removed —
/// in both directions.
#[test]
fn real_mixed_churn_keeps_every_group_present() {
    let old = upgrade_snapshot(UPGRADE_CHURN071);
    let new = upgrade_snapshot(UPGRADE_CHURN072);
    assert!(old.pre_fold_input);
    assert!(!new.pre_fold_input);
    assert_eq!(old.gap_links_dropped, 0);
    assert_eq!(
        new.gap_links_dropped, 1,
        "the folded c6 gap link drops and counts"
    );
    for (left, right, code) in [
        (&old, &new, "pre_fold_before"),
        (&new, &old, "pre_fold_after"),
    ] {
        let report = compare(left, right);
        assert!(
            report.limitations.contains(&code.to_owned()),
            "mixed versions name the older side: {:?}",
            report.limitations
        );
        assert_eq!(
            report.comparison.application_paths,
            vec![
                "/work/f2/bin/catalog-driver".to_string(),
                "/work/f2/bin/shortlived-sign".to_string()
            ]
        );
        let by_path = |path: &str| {
            report
                .application_changes
                .iter()
                .find(|row| report.comparison.application_paths[row.key.exe_path_ref.0] == path)
                .unwrap_or_else(|| panic!("{path} has a change row"))
        };
        let churn = by_path("/work/f2/bin/shortlived-sign");
        assert_eq!(churn.presence, Presence::Both);
        assert!(
            churn.changes.contains(&"departed_use"),
            "the folded group names its fold: {:?}",
            churn.changes
        );
        let steady = by_path("/work/f2/bin/catalog-driver");
        assert_eq!(steady.presence, Presence::Both);
        assert!(
            !steady.changes.contains(&"departed_use")
                && !steady.changes.contains(&"content_presence"),
            "the fold leaks no presence change onto the steady group: {:?}",
            steady.changes
        );
        assert!(
            !report
                .application_changes
                .iter()
                .any(|row| row.presence != Presence::Both),
            "no group reads added or removed"
        );
        assert_eq!(report.module_contents.len(), 1);
        assert_eq!(report.module_contents[0].presence, Presence::Both);
    }
}

fn rendered(report: &model::DiffReport) -> Vec<String> {
    let mut verbose = Vec::new();
    render_text(report, &mut verbose).unwrap();
    let mut concise = Vec::new();
    render_concise(report, &mut concise).unwrap();
    vec![
        String::from_utf8(verbose).unwrap(),
        String::from_utf8(concise).unwrap(),
    ]
}

/// A pre-fold input compared against a folded current input names
/// the sided fold limitation, keeps the folded group present
/// on both sides, and leaves the other group on the shared module
/// unchanged — in both directions, with the full Note sentence pinned.
#[test]
fn mixed_version_fold_marks_only_the_folded_group() {
    let before = mixed_version_before();
    let after = mixed_version_after();
    for (left, right, code, note) in [
        (
            &before,
            &after,
            "pre_fold_before",
            "the before input predates the departed-caller fold (v0.7.1 or older): exited callers are live rows in the before input and folded aggregates in the after input; `caller_population`/`content_presence`/`departed_use` changes on the folded group may be format only, and groups may read removed when folded identities were dropped.",
        ),
        (
            &after,
            &before,
            "pre_fold_after",
            "the after input predates the departed-caller fold (v0.7.1 or older): exited callers are live rows in the after input and folded aggregates in the before input; `caller_population`/`content_presence`/`departed_use` changes on the folded group may be format only, and groups may read removed when folded identities were dropped.",
        ),
    ] {
        let report = compare(&snapshot(left), &snapshot(right));
        assert!(
            report.limitations.contains(&code.to_owned()),
            "mixed versions name the older side: {:?}",
            report.limitations
        );
        assert_eq!(report.summary.application_groups_compared, 2);
        assert_eq!(
            report.application_changes.len(),
            1,
            "only the folded group reads changed: {:?}",
            report
                .application_changes
                .iter()
                .map(|row| (
                    &report.comparison.application_paths[row.key.exe_path_ref.0],
                    &row.changes
                ))
                .collect::<Vec<_>>()
        );
        let change = &report.application_changes[0];
        assert_eq!(app_path(&report, change), "/bin/churn");
        assert_eq!(change.presence, Presence::Both);
        assert_eq!(
            change.changes,
            vec!["caller_population", "content_presence", "departed_use"]
        );
        assert!(
            !report
                .application_changes
                .iter()
                .any(|row| row.presence != Presence::Both),
            "no group reads added or removed"
        );
        assert_eq!(report.module_contents.len(), 1);
        assert!(
            report.module_contents[0].changes.is_empty(),
            "the module facet ignores the format-only fold: {:?}",
            report.module_contents[0].changes
        );
        for output in rendered(&report) {
            // The text renderer hard-wraps at 80 columns, mid-word, so
            // both sides drop all whitespace before comparing; any word
            // change still fails.
            let flat: String = output.split_whitespace().collect();
            let want: String = format!("Note: {note}").split_whitespace().collect();
            assert!(
                flat.contains(&want),
                "both renderings carry the full fold note: {output}"
            );
        }
    }
}

/// A dropped gap link is named in the report evidence and in verbose
/// text, not just nulled: the count rides both sides' summaries.
#[test]
fn dropped_gap_links_render_their_count() {
    let mut v = document();
    v["gaps"][0]["caller"] = json!("c99");
    let side = snapshot(&v);
    assert_eq!(side.gap_links_dropped, 1);
    let report = compare(&side, &side);
    assert_eq!(report.before.gap_links_dropped, 1);
    assert_eq!(report.after.gap_links_dropped, 1);
    let wire = serde_json::to_value(&report).unwrap();
    assert_eq!(wire["before"]["gap_links_dropped"], 1);
    assert_eq!(wire["after"]["gap_links_dropped"], 1);
    let outputs = rendered(&report);
    assert!(
        outputs[0].contains("Dropped gap subject links 1"),
        "verbose text names the dropped link: {}",
        outputs[0]
    );
    let clean = snapshot(&document());
    assert_eq!(clean.gap_links_dropped, 0);
    let report = compare(&clean, &clean);
    for output in rendered(&report) {
        assert!(
            !output.contains("Dropped gap subject links"),
            "no dropped-link line at zero: {output}"
        );
    }
}
