use super::{
    compare::compare,
    input::{self, Snapshot},
    model::{self, Presence, Side, UnresolvedKind},
    render::{render_concise, render_text},
};
use serde_json::{Value, json};

fn module_fact(s: &model::SnapshotSummary, r: model::ModuleRef) -> &model::ModuleEvidence {
    &s.evidence.modules[r.0]
}
fn caller_fact(s: &model::SnapshotSummary, r: model::CallerRef) -> &model::CallerEvidence {
    &s.evidence.callers[r.0]
}
fn edge_fact(s: &model::SnapshotSummary, r: model::EdgeRef) -> &model::EdgeEvidence {
    &s.evidence.edges[r.0]
}
fn app_path<'a>(r: &'a model::DiffReport, a: &model::ApplicationChange) -> &'a str {
    &r.comparison.application_paths[a.key.exe_path_ref.0]
}

const FIXTURE: &[u8] = include_bytes!("../../../../tests/fixtures/inventory-diff/scan-current.json");
/// The fixture content declared as a current inventory: a current
/// writer always emits the `departed_use` key (null when nothing
/// folded) and `budgets.callers.fold.retired_with_calls`, so without
/// these markers every same-version test below would read as
/// mixed-version. Mixed-version tests use [`legacy_document`].
fn document() -> Value {
    let mut v: Value = serde_json::from_slice(FIXTURE).unwrap();
    v["budgets"]["callers"]["retired_with_calls"] = json!(0);
    for module in v["modules"].as_array_mut().unwrap() {
        module["departed_use"] = Value::Null;
    }
    v
}
/// The same content in its pre-fold shape: no `departed_use` key on
/// any module and no `budgets.callers.fold.retired_with_calls`, like a
/// v0.7.1 inventory.
fn legacy_document() -> Value {
    serde_json::from_slice(FIXTURE).unwrap()
}
fn snapshot(v: &Value) -> Snapshot {
    input::parse_snapshot(&serde_json::to_vec(v).unwrap()).unwrap()
}
fn base() -> Snapshot {
    snapshot(&document())
}
fn label(raw: &str, known: bool) -> input::Label {
    input::Label {
        raw: raw.to_owned(),
        known,
    }
}
fn empty() -> Snapshot {
    let mut s = base();
    s.callers.clear();
    s.modules.clear();
    s.edges.clear();
    s.gaps.clear();
    s.gaps_suppressed = 0;
    s.budgets.callers.occupied = 0;
    s.budgets.modules.occupied = 0;
    s.budgets.edges.occupied = 0;
    s.budgets.endpoints.occupied = 0;
    s.budgets.semantic_state.unknown_edges = 0;
    s.budgets.retained_history.retained = 0;
    s
}
fn counted(s: &mut Snapshot, count: u64, lossy: bool) {
    s.edges[0].entries.count = count;
    s.edges[0].entries.observation = label("observed", true);
    s.edges[0].coverage = Some(input::Coverage {
        state: label("counted", true),
        since_ns: Some(110),
        until_ns: None,
        first_ns: None,
        lossy: Some(lossy),
        reason: None,
        detail: None,
    });
}

#[test]
fn common_content_with_changed_paths_is_useful() {
    let before = base();
    let mut after = before.clone();
    after.modules[0].paths = vec!["/new/lib.so".into()];
    let report = compare(&before, &after);
    assert_eq!(
        (
            report.summary.content_both,
            report.summary.content_before_only,
            report.summary.content_after_only
        ),
        (1, 0, 0)
    );
    assert_eq!(report.module_contents.len(), 1);
    assert_eq!(report.module_contents[0].presence, Presence::Both);
    assert_eq!(report.module_contents[0].changes, vec!["paths"]);
    assert_eq!(report.application_changes.len(), 1);
    assert_eq!(
        app_path(&report, &report.application_changes[0]),
        "/bin/driver"
    );
    assert_eq!(report.application_changes[0].changes, vec!["paths"]);
    assert_eq!(report.module_path_changes.len(), 2);
    assert_eq!(report.summary.module_paths_changed, 2);
}

#[test]
fn different_digest_at_one_path_has_two_presence_rows_and_one_application() {
    let before = base();
    let mut after = before.clone();
    after.modules[0].sha256 = Some("b".repeat(64));
    let report = compare(&before, &after);
    assert_eq!(
        (
            report.summary.content_both,
            report.summary.content_before_only,
            report.summary.content_after_only
        ),
        (0, 1, 1)
    );
    assert_eq!(
        (
            report.summary.application_groups_compared,
            report.summary.application_groups_changed
        ),
        (1, 1)
    );
    assert_eq!(report.application_changes.len(), 2);
    assert!(
        report
            .application_changes
            .iter()
            .any(|r| r.presence == Presence::BeforeOnly)
    );
    assert!(
        report
            .application_changes
            .iter()
            .any(|r| r.presence == Presence::AfterOnly)
    );
    assert_eq!(report.module_path_changes.len(), 1);
    let row = &report.module_path_changes[0];
    assert_eq!(row.key.path, "/scale/m0.so");
    assert_eq!(row.presence, Presence::Both);
    assert_eq!(row.changes, vec!["content_presence"]);
    assert_eq!(row.before[0].sha256, before.modules[0].sha256);
    assert_eq!(row.after[0].sha256, after.modules[0].sha256);
}

#[test]
fn equal_digest_different_inodes_preserves_physical_records_and_edge_counts() {
    let mut before = base();
    counted(&mut before, 128, false);
    let mut after = before.clone();
    let mut second = after.modules[0].clone();
    second.inode = 200000;
    second.paths = vec!["/copy/lib.so".into()];
    after.modules.push(second);
    after.edges[0].entries.count = 24;
    let mut edge = after.edges[0].clone();
    edge.module = 1;
    edge.entries.count = 16;
    after.edges.push(edge);
    let report = compare(&before, &after);
    let content = &report.module_contents[0];
    assert_eq!(content.presence, Presence::Both);
    assert_eq!(content.before.len(), 1);
    assert_eq!(content.after.len(), 2);
    assert_eq!(
        content
            .after
            .iter()
            .map(|m| module_fact(&report.after, *m).identity.inode)
            .collect::<Vec<_>>(),
        vec![100000, 200000]
    );
    let application = &report.application_changes[0];
    assert_eq!(
        application
            .before
            .iter()
            .map(|e| edge_fact(&report.before, *e).entries.count)
            .collect::<Vec<_>>(),
        vec![128]
    );
    assert_eq!(
        application
            .after
            .iter()
            .map(|e| edge_fact(&report.after, *e).entries.count)
            .collect::<Vec<_>>(),
        vec![24, 16]
    );
    assert!(application.changes.contains(&"physical_records"));
}

#[test]
fn unknown_digest_never_matches_by_path_or_build_id() {
    let mut before = base();
    before.modules[0].sha256 = None;
    before.modules[0].build_id = Some("shared build id".into());
    let after = before.clone();
    let report = compare(&before, &after);
    assert!(report.module_contents.is_empty());
    assert!(report.application_changes.is_empty());
    assert_eq!(report.unresolved.len(), 4);
    assert_eq!(report.summary.unresolved_observations, 4);
    assert_eq!(
        report
            .unresolved
            .iter()
            .filter(|r| r.kind == UnresolvedKind::Module)
            .count(),
        2
    );
    assert_eq!(
        report
            .unresolved
            .iter()
            .filter(|r| r.kind == UnresolvedKind::Edge)
            .count(),
        2
    );
    assert!(
        report
            .unresolved
            .iter()
            .all(|r| r.reasons.contains(&"missing_module_digest"))
    );
    assert!(report.unresolved.iter().any(|r| r.side == Side::Before));
    assert!(report.unresolved.iter().any(|r| r.side == Side::After));
}

#[test]
fn equal_basename_at_different_executable_paths_is_two_groups() {
    let mut v = matrix_document(2, 1, 1);
    v["callers"][0]["image"]["exe"]["path"] = json!("/apps/one/driver");
    v["callers"][1]["image"]["exe"]["path"] = json!("/apps/two/driver");
    let before = snapshot(&v);
    let mut after = before.clone();
    after.edges[0].entries.count = 10;
    after.edges[1].entries.count = 20;
    let report = compare(&before, &after);
    assert_eq!(report.summary.application_groups_compared, 2);
    assert_eq!(report.summary.application_groups_changed, 2);
    assert_eq!(
        report
            .application_changes
            .iter()
            .map(|r| app_path(&report, r))
            .collect::<Vec<_>>(),
        vec!["/apps/one/driver", "/apps/two/driver"]
    );
}

#[test]
fn missing_and_empty_executable_paths_remain_unresolved() {
    for variant in 0..3 {
        let mut before = base();
        match variant {
            0 => before.callers[0].image.exe = None,
            1 => before.callers[0].image.exe.as_mut().unwrap().path = None,
            _ => before.callers[0].image.exe.as_mut().unwrap().path = Some(String::new()),
        };
        let report = compare(&before, &before);
        assert_eq!(report.summary.application_groups_compared, 0);
        assert!(report.application_changes.is_empty());
        assert_eq!(report.unresolved.len(), 2);
        assert!(
            report
                .unresolved
                .iter()
                .all(|r| r.kind == UnresolvedKind::Edge)
        );
        assert!(
            report
                .unresolved
                .iter()
                .all(|r| r.reasons.contains(&"missing_executable_path"))
        );
        assert_eq!(report.module_contents.len(), 1);
    }
}

#[test]
fn callers_without_edges_are_visible_as_unresolved() {
    let mut before = base();
    before.edges.clear();
    let report = compare(&before, &before);
    assert_eq!(report.unresolved.len(), 2);
    assert!(
        report
            .unresolved
            .iter()
            .all(|r| r.kind == UnresolvedKind::Caller)
    );
    assert!(
        report
            .unresolved
            .iter()
            .all(|r| r.reasons.contains(&"no_module_observation"))
    );
}

#[test]
fn identical_numeric_identities_never_establish_continuity() {
    let before = base();
    let report = compare(&before, &before);
    assert_eq!(report.comparison.host_relation, "unknown");
    assert_eq!(report.comparison.boot_relation, "unknown");
    assert_eq!(report.comparison.process_continuity, "unknown");
    assert_eq!(report.comparison.physical_continuity, "unknown");
    assert_eq!(report.comparison.counter_relation, "independent_windows");
    assert_eq!(report.comparison.scope_relation, "same_recorded_label");
    assert!(report.application_changes.is_empty());
    assert!(report.module_path_changes.is_empty());
    assert_eq!(report.module_contents[0].presence, Presence::Both);
}

#[test]
fn equal_and_different_scope_labels_both_keep_completeness_unknown() {
    let before = empty();
    let mut after = before.clone();
    assert_eq!(
        compare(&before, &after).comparison.scope_relation,
        "same_recorded_label"
    );
    after.scope = "system".into();
    let report = compare(&before, &after);
    assert_eq!(
        report.comparison.scope_relation,
        "different_recorded_labels"
    );
    assert_eq!(report.before.scope_completeness, "unknown");
    assert_eq!(report.after.scope_completeness, "unknown");
    assert_eq!(
        (report.before.reported_gaps, report.after.reported_gaps),
        (0, 0)
    );
    assert!(
        report
            .limitations
            .contains(&"scope_completeness_unknown".into())
    );
}

#[test]
fn partial_presence_and_absence_are_only_observations() {
    let before = base();
    let mut after = empty();
    after.scope = "system".into();
    after.gaps_suppressed = 3;
    after.budgets.callers.refused = 2;
    let report = compare(&before, &after);
    assert_eq!(report.module_contents[0].presence, Presence::BeforeOnly);
    assert_eq!(report.application_changes[0].presence, Presence::BeforeOnly);
    assert_eq!(report.after.suppressed_gaps, 3);
    assert_eq!(report.after.refusals.budget_counters["callers"], Some(2));
    assert_eq!(report.after.scope_completeness, "unknown");
    assert!(
        report
            .limitations
            .contains(&"absence_is_not_removal".into())
    );
    let serialized = serde_json::to_value(&report).unwrap();
    assert!(
        serialized["application_changes"][0]
            .get("removed")
            .is_none()
    );
    let reverse = compare(&after, &before);
    assert_eq!(reverse.module_contents[0].presence, Presence::AfterOnly);
}

#[test]
fn independent_counts_are_preserved_without_subtraction() {
    let mut before = base();
    counted(&mut before, 128, false);
    let mut after = before.clone();
    after.edges[0].entries.count = 24;
    let report = compare(&before, &after);
    let row = &report.application_changes[0];
    assert_eq!(row.changes, vec!["entries"]);
    assert_eq!(edge_fact(&report.before, row.before[0]).entries.count, 128);
    assert_eq!(edge_fact(&report.after, row.after[0]).entries.count, 24);
    let raw = serde_json::to_string(&report).unwrap();
    assert!(!raw.contains("delta"));
    assert!(!raw.contains("-104"));
}

#[test]
fn coverage_missing_witnessed_lossy_pending_and_saturation_stay_distinct() {
    let before = base();
    for variant in [
        "missing",
        "witnessed",
        "counted_lossy",
        "pending_first_use",
        "saturated",
        "future_coverage",
        "watched_no_use",
    ] {
        let mut after = before.clone();
        match variant {
            "missing" => after.edges[0].coverage = None,
            "witnessed" => {
                let c = after.edges[0].coverage.as_mut().unwrap();
                c.state = label("witnessed", true);
                c.first_ns = Some(123);
                c.reason = None;
                after.edges[0].entries.observation =
                    label("unknown (count unavailable; use witnessed)", true);
            }
            "counted_lossy" => counted(&mut after, 24, true),
            "pending_first_use" => {
                let c = after.edges[0].coverage.as_mut().unwrap();
                c.reason = Some(label("pending_first_use", true));
            }
            "saturated" => {
                counted(&mut after, u64::MAX, false);
                after.edges[0].entries.saturated = true;
            }
            "future_coverage" => {
                after.edges[0].coverage.as_mut().unwrap().state = label("future_coverage", false);
            }
            _ => {
                let c = after.edges[0].coverage.as_mut().unwrap();
                c.state = label("watched_no_use", true);
                c.since_ns = Some(110);
                c.until_ns = Some(190);
                c.reason = None;
                after.edges[0].entries.observation = label("observed", true);
            }
        }
        let report = compare(&before, &after);
        assert_eq!(report.application_changes.len(), 1, "{variant}");
        let fact = edge_fact(&report.after, report.application_changes[0].after[0]);
        assert!(
            report.application_changes[0].changes.contains(&"coverage"),
            "{variant}"
        );
        assert_eq!(fact.coverage, after.edges[0].coverage);
        assert_eq!(fact.entries, after.edges[0].entries);
    }
}

#[test]
fn root_evidence_is_preserved_and_gap_references_are_resolved() {
    let mut v = document();
    v["gaps"][0]["budget"] =
        json!({"resource":"inventory_endpoints","limit":4096,"requested":4100});
    v["gaps"][0]["repeats"] = json!(9);
    v["gaps_suppressed"] = json!(7);
    v["observation"]["lane"] = json!("native");
    v["observation"]["settlement"] = json!("unsettled");
    v["observation"]["retirement"] = json!("unsettled");
    v["observation"]["lifecycle"] =
        json!({"records":3,"ring_loss":2,"malformed":1,"failed_quanta":1,"recovery_rescans":1});
    v["observation"]["native_witnesses"]["integrity"] = json!(4);
    v["budgets"]["inventory_endpoints"]
        .as_object_mut()
        .unwrap()
        .remove("refused");
    let s = snapshot(&v);
    let report = compare(&s, &s);
    let side = &report.before;
    assert_eq!(side.observation, s.observation);
    assert_eq!(side.budgets, s.budgets);
    assert_eq!(side.pid_namespace, s.pid_namespace);
    assert_eq!(side.clock, s.clock);
    assert_eq!(
        (
            side.reported_gaps,
            side.suppressed_gaps,
            side.refusals.reported_budget_gaps
        ),
        (1, 7, 1)
    );
    assert_eq!(side.refusals.budget_counters["inventory_endpoints"], None);
    assert_eq!(side.loss_evidence.lifecycle.as_ref().unwrap().ring_loss, 2);
    assert_eq!(
        side.loss_evidence
            .native_witnesses
            .as_ref()
            .unwrap()
            .integrity,
        4
    );
    let gap = &side.gaps[0];
    assert_eq!(gap.repeats, 9);
    assert_eq!(caller_fact(side, gap.caller.unwrap()).pid, 4242);
    assert_eq!(
        module_fact(side, gap.module.unwrap()).identity.inode,
        100000
    );
    let json = serde_json::to_value(&report).unwrap();
    let caller_ref = json["before"]["gaps"][0]["caller"].as_u64().unwrap() as usize;
    assert_eq!(
        json["before"]["evidence"]["callers"][caller_ref]["image"]["exe"]["path"],
        "/bin/driver"
    );
    assert!(json["before"]["gaps"][0]["caller"].get("id").is_none());
    assert!(json["before"].get("filename").is_none());
}

#[test]
fn population_duplicates_are_multisets_and_counts_are_not_aggregated() {
    let mut before = base();
    counted(&mut before, 128, false);
    let mut after = before.clone();
    after.callers.push(after.callers[0].clone());
    let mut edge = after.edges[0].clone();
    edge.caller = 1;
    after.edges.push(edge);
    let report = compare(&before, &after);
    let row = &report.application_changes[0];
    assert_eq!(row.before.len(), 1);
    assert_eq!(row.after.len(), 2);
    assert!(row.changes.contains(&"caller_population"));
    assert_eq!(
        row.after
            .iter()
            .map(|e| edge_fact(&report.after, *e).entries.count)
            .collect::<Vec<_>>(),
        vec![128, 128]
    );
}

#[test]
fn swapping_counts_between_known_observations_is_detected() {
    let mut v = matrix_document(2, 2, 1);
    for caller in v["callers"].as_array_mut().unwrap() {
        caller["image"]["exe"]["path"] = json!("/bin/driver");
    }
    let digest = v["modules"][0]["identity"]["sha256"].clone();
    v["modules"][1]["identity"]["sha256"] = digest;
    let mut before = snapshot(&v);
    before.edges[0].entries.count = 128;
    before.edges[1].entries.count = 24;
    let mut after = before.clone();
    after.edges[0].entries.count = 24;
    after.edges[1].entries.count = 128;
    let report = compare(&before, &after);
    assert_eq!(report.application_changes.len(), 1);
    assert!(report.application_changes[0].changes.contains(&"entries"));
    assert_eq!(
        report.application_changes[0]
            .before
            .iter()
            .map(|e| {
                let e = edge_fact(&report.before, *e);
                (caller_fact(&report.before, e.caller).pid, e.entries.count)
            })
            .collect::<Vec<_>>(),
        vec![(5000, 128), (5001, 24)]
    );
}

#[test]
fn changing_only_times_and_local_incarnations_is_not_an_application_change() {
    let mut before = base();
    counted(&mut before, 128, false);
    before.modules[0].admission.history = Some(vec![input::AdmissionChange {
        from: label("refused", true),
        to: label("admitted", true),
        at_ns: 111,
    }]);
    before.modules[0].unbound_use = Some(input::UnboundUse {
        first_ns: 111,
        rows: 2,
        reasons: [("no_live_caller".into(), 2)].into_iter().collect(),
        entries: 0,
        images: 2,
        images_saturated: false,
        pids: [(70, 111), (71, 112)]
            .map(|(pid_host, first_call_ns)| input::UnboundPid {
                pid_host,
                first_call_ns,
            })
            .into(),
        pids_dropped: 0,
        executables: [(70, 111), (71, 112)]
            .map(|(pid_host, first_call_ns)| input::UnboundExe {
                exe: Some("/bin/short".into()),
                dev: 1,
                ino: 5,
                resolution: "exec_record".into(),
                pid_host,
                first_call_ns,
                calls_at_least: 1,
            })
            .into(),
    });
    let mut folded = document();
    folded["modules"][0]["departed_use"] = departed_use_json(
        2,
        2,
        vec![
            departed_identity_json("c8", Some("/bin/one"), "exited"),
            departed_identity_json("c9", Some("/bin/two"), "exited"),
        ],
    );
    before.modules[0].departed_use = snapshot(&folded).modules[0].departed_use.clone();
    let mut after = before.clone();
    after.observation.started_ns = 10000;
    after.observation.ended_ns = 20000;
    after.callers[0].first_seen_ns = 10100;
    after.callers[0].last_seen_ns = 19000;
    after.callers[0].incarnation = 900;
    after.callers[0].image.task_cookie = Some(42);
    after.callers[0].image.exec_id = Some(8);
    after.modules[0].admission.history.as_mut().unwrap()[0].at_ns = 11000;
    let unbound = after.modules[0].unbound_use.as_mut().unwrap();
    unbound.first_ns = 11000;
    for pid in &mut unbound.pids {
        pid.first_call_ns += 1;
    }
    for exe in &mut unbound.executables {
        exe.first_call_ns += 1;
    }
    unbound.pids.reverse();
    unbound.executables.reverse();
    let departed = after.modules[0].departed_use.as_mut().unwrap();
    for identity in &mut departed.identities {
        identity.caller.insert(0, 'x');
    }
    departed.identities.reverse();
    after.edges[0].mapping.first_seen_ns = 10100;
    after.edges[0].mapping.last_seen_ns = 19000;
    after.edges[0].entries.first_seen_ns = Some(11000);
    after.edges[0].entries.last_seen_ns = Some(19000);
    after.edges[0].coverage.as_mut().unwrap().since_ns = Some(10100);
    let report = compare(&before, &after);
    assert!(report.application_changes.is_empty());
    assert!(report.module_contents[0].changes.is_empty());
    assert_eq!(
        module_fact(&report.after, report.module_contents[0].after[0])
            .unbound_use
            .as_ref()
            .unwrap()
            .first_ns,
        11000
    );
    assert_eq!(report.after.observation.started_ns, 10000);
}

#[test]
fn normalized_evidence_fields_produce_sorted_reason_codes() {
    for code in [
        "paths",
        "caller_population",
        "physical_records",
        "admission",
        "mapping",
        "lifecycle",
        "coverage",
        "entries",
        "semantics",
    ] {
        let before = base();
        let mut after = before.clone();
        match code {
            "paths" => after.modules[0].paths.push("/alias/lib.so".into()),
            "caller_population" => after.callers[0].pid = 6000,
            "physical_records" => after.modules[0].inode = 200000,
            "admission" => after.modules[0].admission.state = label("refused", true),
            "mapping" => after.edges[0].mapping.state = label("uncertain", true),
            "lifecycle" => after.callers[0].lifecycle = label("exited", true),
            "coverage" => {
                after.edges[0].coverage.as_mut().unwrap().reason = Some(label("loss", true))
            }
            "entries" => after.edges[0].entries.count = 17,
            _ => after.edges[0].semantics = label("observed", true),
        }
        let report = compare(&before, &after);
        assert_eq!(report.application_changes.len(), 1, "{code}");
        let changes = &report.application_changes[0].changes;
        assert!(changes.contains(&code), "{code}: {changes:?}");
        let mut sorted = changes.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(&sorted, changes);
    }
}

#[test]
fn unanalysed_instance_and_semantic_details_do_not_duplicate_physical_counts() {
    let mut before = document();
    before["edges"][0]["semantics"] = json!("observed");
    before["edges"][0]["entries"]["count"] = json!(128);
    before["edges"][0]["mechanisms"] = json!([{"mechanism":1,"mechanism_hex":"0x1","name":null,"operations":["sign"],"calls":3,"errors":0,"last_seen_ns":190,"evidence":{"functions":["C_Sign"],"returns":[],"truncated":false}}]);
    before["future_instance_records"] = json!([{"load":1},{"load":2}]);
    before["future_semantic_edges"] = json!([{"load":1,"calls":55}]);
    let mut after = before.clone();
    after["edges"][0]["mechanisms"][0]["calls"] = json!(999);
    after["future_instance_records"] = json!([{"load":8}]);
    after["future_semantic_edges"] = json!([{"load":8,"calls":900}]);
    let before = snapshot(&before);
    let after = snapshot(&after);
    let report = compare(&before, &after);
    assert!(report.application_changes.is_empty());
    assert!(
        report
            .limitations
            .contains(&"semantic_details_not_compared".into())
    );
    assert_eq!(report.summary.content_both, 1);
    let mut changed = after;
    changed.edges[0].entries.count = 24;
    let report = compare(&before, &changed);
    assert_eq!(report.application_changes[0].before.len(), 1);
    assert_eq!(
        edge_fact(&report.before, report.application_changes[0].before[0])
            .entries
            .count,
        128
    );
    assert_eq!(
        edge_fact(&report.after, report.application_changes[0].after[0])
            .entries
            .count,
        24
    );
    let raw = serde_json::to_string(&report).unwrap();
    for field in [
        "future_instance_records",
        "future_semantic_edges",
        "mechanisms",
        "operations",
    ] {
        assert!(!raw.contains(field), "{field}");
    }
}

#[test]
fn row_reordering_id_renaming_and_path_set_permutations_are_byte_stable() {
    let mut before = matrix_document(3, 3, 2);
    before["gaps"] = json!([
        {"caller":"c1","module":"m1","pid":5001,"subject":"fixture second","reason":"reason two","budget":null,"repeats":2},
        {"caller":"c0","module":"m0","pid":5000,"subject":"fixture first","reason":"reason one","budget":null,"repeats":1}
    ]);
    let mut after = before.clone();
    after["edges"][0]["entries"]["count"] = json!(42);
    let expected = serde_json::to_vec(&compare(&snapshot(&before), &snapshot(&after))).unwrap();
    let transformed_before = permuted(before);
    let transformed_after = permuted(after);
    assert_eq!(
        serde_json::to_vec(&compare(
            &snapshot(&transformed_before),
            &snapshot(&transformed_after)
        ))
        .unwrap(),
        expected
    );
}

#[test]
fn equivalent_fact_ties_use_full_evidence_and_keep_multiplicity() {
    let mut before = base();
    let mut caller = before.callers[0].clone();
    caller.first_seen_ns = 99;
    before.callers.push(caller);
    let mut edge = before.edges[0].clone();
    edge.caller = 1;
    before.edges.push(edge);
    let mut after = before.clone();
    after.edges[0].entries.count = 42;
    after.edges[1].entries.count = 42;
    let expected = serde_json::to_vec(&compare(&before, &after)).unwrap();
    before.callers.swap(0, 1);
    after.callers.swap(0, 1);
    for s in [&mut before, &mut after] {
        s.edges.reverse();
        for e in &mut s.edges {
            e.caller = 1 - e.caller;
        }
        for g in &mut s.gaps {
            g.caller = g.caller.map(|i| 1 - i);
        }
    }
    let report = compare(&before, &after);
    assert_eq!(serde_json::to_vec(&report).unwrap(), expected);
    assert_eq!(report.application_changes[0].before.len(), 2);
    assert_eq!(report.application_changes[0].after.len(), 2);
}

#[test]
fn public_root_keys_and_mandatory_limitations_are_stable() {
    let report = compare(&empty(), &empty());
    let v = serde_json::to_value(&report).unwrap();
    assert_eq!(v["schema"], "p11scope/inventory-diff/v1");
    assert_eq!(
        v.as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec![
            "after",
            "application_changes",
            "before",
            "comparison",
            "limitations",
            "module_contents",
            "module_path_changes",
            "schema",
            "summary",
            "unresolved"
        ]
    );
    let mut sorted = report.limitations.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, report.limitations);
    assert!(sorted.contains(&"semantic_details_not_compared".to_owned()));
}

fn matrix_document(callers: usize, modules: usize, fanout: usize) -> Value {
    let mut v = document();
    let caller = v["callers"][0].clone();
    let module = v["modules"][0].clone();
    let edge = v["edges"][0].clone();
    v["callers"] = Value::Array(
        (0..callers)
            .map(|i| {
                let mut c = caller.clone();
                c["id"] = json!(format!("c{i}"));
                c["pid"] = json!(5000 + i);
                c["start_time"] = json!(1000 + i);
                c["image"]["exe"]["path"] = json!(format!("/apps/{i}/driver"));
                c
            })
            .collect(),
    );
    v["modules"] = Value::Array(
        (0..modules)
            .map(|i| {
                let mut m = module.clone();
                m["id"] = json!(format!("m{i}"));
                m["identity"]["inode"] = json!(100000 + i);
                m["identity"]["sha256"] = json!(format!("{:064x}", i + 1));
                m["paths"] = json!([format!("/mods/lib{i}.so"), format!("/alias/lib{i}.so")]);
                m
            })
            .collect(),
    );
    let mut edges = Vec::new();
    for c in 0..callers {
        for k in 0..fanout {
            let mut e = edge.clone();
            e["caller"] = json!(format!("c{c}"));
            e["module"] = json!(format!("m{}", (c + k) % modules));
            edges.push(e);
        }
    }
    v["edges"] = Value::Array(edges);
    v["gaps"] = json!([]);
    v["budgets"]["callers"]["occupied"] = json!(callers);
    v["budgets"]["modules"]["occupied"] = json!(modules);
    v["budgets"]["edges"]["occupied"] = json!(callers * fanout);
    v
}
fn permuted(mut v: Value) -> Value {
    for row in v["callers"].as_array_mut().unwrap() {
        let id = row["id"].as_str().unwrap().to_owned();
        row["id"] = json!(format!("renamed-{id}"));
    }
    for row in v["modules"].as_array_mut().unwrap() {
        let id = row["id"].as_str().unwrap().to_owned();
        row["id"] = json!(format!("renamed-{id}"));
        row["paths"].as_array_mut().unwrap().reverse();
    }
    for row in v["edges"].as_array_mut().unwrap() {
        for key in ["caller", "module"] {
            let id = row[key].as_str().unwrap().to_owned();
            row[key] = json!(format!("renamed-{id}"));
        }
    }
    for row in v["gaps"].as_array_mut().unwrap() {
        for key in ["caller", "module"] {
            if let Some(id) = row[key].as_str() {
                row[key] = json!(format!("renamed-{id}"));
            }
        }
    }
    for key in ["callers", "modules", "edges", "gaps"] {
        v[key].as_array_mut().unwrap().reverse();
    }
    v
}
