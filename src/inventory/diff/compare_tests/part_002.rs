
#[test]
fn typed_comparator_10000_callers_10000_modules_50000_edges() {
    use std::time::Instant;
    let started = Instant::now();
    let (before, mut after) = typed_scale();
    after.modules[0].sha256 = Some("f".repeat(64));
    for e in &mut after.edges {
        if e.module == 0 {
            e.entries.count = 24;
        }
    }
    let report = compare(&before, &after);
    assert_eq!(
        (
            report.summary.application_groups_compared,
            report.summary.application_groups_changed
        ),
        (10000, 5)
    );
    assert_eq!(
        (
            report.summary.content_both,
            report.summary.content_before_only,
            report.summary.content_after_only
        ),
        (9999, 1, 1)
    );
    assert_eq!(report.application_changes.len(), 10);
    assert_eq!(report.module_path_changes.len(), 1);
    assert_eq!(
        report
            .application_changes
            .iter()
            .map(|r| r.before.len())
            .sum::<usize>(),
        5
    );
    assert_eq!(
        report
            .application_changes
            .iter()
            .map(|r| r.after.len())
            .sum::<usize>(),
        5
    );
    assert!(
        report
            .application_changes
            .iter()
            .flat_map(|r| &r.before)
            .all(|e| edge_fact(&report.before, *e).entries.count == 128)
    );
    assert!(
        report
            .application_changes
            .iter()
            .flat_map(|r| &r.after)
            .all(|e| edge_fact(&report.after, *e).entries.count == 24)
    );
    eprintln!(
        "comparator-only: callers=10000 modules=10000 edges=50000 changed_apps=5 before_only=1 after_only=1 elapsed_ms={}",
        started.elapsed().as_millis()
    );
}
fn typed_scale() -> (Snapshot, Snapshot) {
    let mut s = base();
    counted(&mut s, 128, false);
    s.edges[0].entries.first_seen_ns = Some(110);
    s.edges[0].entries.last_seen_ns = Some(190);
    let c = s.callers[0].clone();
    let m = s.modules[0].clone();
    let e = s.edges[0].clone();
    s.gaps.clear();
    s.callers = (0..10000)
        .map(|i| {
            let mut c = c.clone();
            c.pid = 5000 + i;
            c.start_time = Some(1000 + u64::from(i));
            c.image.exe.as_mut().unwrap().path = Some(format!("/apps/{i}/driver"));
            c
        })
        .collect();
    s.modules = (0..10000)
        .map(|i| {
            let mut m = m.clone();
            m.inode = 100000 + i;
            m.sha256 = Some(format!("{:064x}", i + 1));
            m.paths = vec![format!("/mods/lib{i}.so")];
            m
        })
        .collect();
    s.edges.clear();
    for c in 0..10000 {
        for k in 0..5 {
            let mut edge = e.clone();
            edge.caller = c;
            edge.module = (c + k) % 10000;
            s.edges.push(edge);
        }
    }
    s.budgets.callers.limit = 10000;
    s.budgets.callers.occupied = 10000;
    s.budgets.modules.limit = 10000;
    s.budgets.modules.occupied = 10000;
    s.budgets.edges.limit = 50000;
    s.budgets.edges.occupied = 50000;
    s.budgets.endpoints.limit = 40000;
    s.budgets.endpoints.occupied = 40000;
    s.budgets.inventory_endpoints.limit = 40000;
    s.budgets.inventory_endpoints.occupied = 40000;
    s.budgets.inventory_attach_modules.limit = 10000;
    s.budgets.inventory_attach_modules.occupied = 10000;
    s.budgets.counters.observed_edges = 50000;
    s.budgets.semantic_state.unknown_edges = 50000;
    s.budgets.retained_history.retained = 0;
    s.observation.usage_feed = true;
    assert_eq!(s.callers.len() + s.modules.len() + s.edges.len(), 70000);
    let after = s.clone();
    (s, after)
}

#[test]
fn reader_admitted_5000_callers_5000_modules_25000_edges_is_useful() {
    let v = matrix_document(5000, 5000, 5);
    let raw = serde_json::to_vec(&v).unwrap();
    drop(v);
    let before = input::parse_snapshot(&raw).unwrap();
    drop(raw);
    let mut after = before.clone();
    after.modules[0].sha256 = Some("f".repeat(64));
    let report = compare(&before, &after);
    assert_eq!(
        (
            report.summary.application_groups_compared,
            report.summary.application_groups_changed
        ),
        (5000, 5)
    );
    assert_eq!(
        (
            report.summary.content_both,
            report.summary.content_before_only,
            report.summary.content_after_only
        ),
        (4999, 1, 1)
    );
    assert_eq!(report.module_path_changes.len(), 2);
}

/// `inventory` writes its report indented, up to its own default limits. The
/// comparison must read what it wrote, also with key details everywhere.
#[test]
fn a_report_as_full_as_inventory_keeps_by_default_is_read() {
    use crate::discovery::caller_registry::{
        DEFAULT_MAX_CALLERS, DEFAULT_MAX_EDGES, DEFAULT_MAX_MODULES,
    };
    let fanout = DEFAULT_MAX_EDGES / DEFAULT_MAX_CALLERS;
    let mut v = matrix_document(DEFAULT_MAX_CALLERS, DEFAULT_MAX_MODULES, fanout);
    let detailed: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/cbom/inventory-with-crypto.json"
    ))
    .unwrap();
    let mut detailed = detailed["edges"].as_array().unwrap().iter().cycle();
    for edge in v["edges"].as_array_mut().unwrap() {
        let mut full = detailed.next().unwrap().clone();
        full["caller"] = edge["caller"].take();
        full["module"] = edge["module"].take();
        *edge = full;
    }
    let raw = serde_json::to_vec_pretty(&v).unwrap();
    drop(v);
    let report = input::parse_snapshot(&raw).unwrap();
    assert_eq!(report.edges.len(), DEFAULT_MAX_EDGES);
}

/// Stops serialization before a regressed inline model could emit gigabytes.
struct CountingSink {
    bytes: usize,
    ceiling: usize,
}
impl std::io::Write for CountingSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.ceiling.saturating_sub(self.bytes) {
            return Err(std::io::Error::other("test compact JSON ceiling exceeded"));
        }
        self.bytes += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn compact_size(report: &model::DiffReport, ceiling: usize) -> usize {
    let mut sink = CountingSink { bytes: 0, ceiling };
    serde_json::to_writer(&mut sink, report).unwrap();
    sink.bytes
}
fn shared_document(callers: usize) -> Value {
    let mut v = matrix_document(callers, 1, 1);
    v["modules"][0]["paths"] = Value::Array(
        (0..512)
            .map(|i| json!(format!("/shared/{i:04}/{}", "x".repeat(8179))))
            .collect(),
    );
    for e in v["edges"].as_array_mut().unwrap() {
        e["entries"]["count"] = json!(128);
    }
    v
}
fn validate_references(report: &model::DiffReport) {
    for s in [&report.before, &report.after] {
        for r in &s.evidence.caller_occurrences {
            assert!(r.0 < s.evidence.callers.len());
        }
        for r in &s.evidence.module_occurrences {
            assert!(r.0 < s.evidence.modules.len());
        }
        for r in &s.evidence.edge_occurrences {
            assert!(r.0 < s.evidence.edges.len());
        }
        for e in &s.evidence.edges {
            assert!(e.caller.0 < s.evidence.callers.len());
            assert!(e.module.0 < s.evidence.modules.len());
        }
        for g in &s.gaps {
            if let Some(r) = g.caller {
                assert!(r.0 < s.evidence.callers.len());
            }
            if let Some(r) = g.module {
                assert!(r.0 < s.evidence.modules.len());
            }
        }
    }
    for c in &report.module_contents {
        for r in &c.before {
            assert!(r.0 < report.before.evidence.modules.len());
        }
        for r in &c.after {
            assert!(r.0 < report.after.evidence.modules.len());
        }
    }
    for a in &report.application_changes {
        assert!(a.key.exe_path_ref.0 < report.comparison.application_paths.len());
        for (s, refs, pop) in [
            (&report.before, &a.before, &a.before_population),
            (&report.after, &a.after, &a.after_population),
        ] {
            for r in refs {
                assert!(r.0 < s.evidence.edges.len());
            }
            for r in &pop.callers {
                assert!(r.0 < s.evidence.callers.len());
            }
            for r in &pop.modules {
                assert!(r.0 < s.evidence.modules.len());
            }
        }
    }
    for u in &report.unresolved {
        let s = match u.side {
            Side::Before => &report.before,
            Side::After => &report.after,
        };
        match u.kind {
            UnresolvedKind::Caller => {
                assert!(u.caller.unwrap().0 < s.evidence.callers.len());
                assert!(u.module.is_none() && u.observation.is_none());
            }
            UnresolvedKind::Module => {
                assert!(u.module.unwrap().0 < s.evidence.modules.len());
                assert!(u.caller.is_none() && u.observation.is_none());
            }
            UnresolvedKind::Edge => {
                assert!(u.observation.unwrap().0 < s.evidence.edges.len());
                assert!(u.caller.is_none() && u.module.is_none());
            }
        }
    }
}

#[test]
fn admitted_shared_payload_fanout_serializes_once_per_side() {
    let mut sizes = Vec::new();
    for fanout in [16, 10000] {
        let v = shared_document(fanout);
        let raw = serde_json::to_vec(&v).unwrap();
        drop(v);
        assert!(raw.len() < input::DEFAULT_INPUT_BYTES);
        let before = input::parse_snapshot(&raw).unwrap();
        drop(raw);
        assert_eq!(
            (
                before.callers.len(),
                before.modules.len(),
                before.edges.len()
            ),
            (fanout, 1, fanout)
        );
        let mut after = before.clone();
        for e in &mut after.edges {
            e.entries.count = 24;
        }
        let report = compare(&before, &after);
        validate_references(&report);
        assert_eq!(report.summary.application_groups_changed, fanout);
        assert_eq!(report.application_changes.len(), fanout);
        assert_eq!(report.before.evidence.modules.len(), 1);
        assert_eq!(report.after.evidence.modules.len(), 1);
        for s in [&report.before, &report.after] {
            let m = &s.evidence.modules[0];
            assert_eq!(m.paths, before.modules[0].paths);
            assert_eq!(m.admission, before.modules[0].admission);
            assert_eq!(s.evidence.caller_occurrences.len(), fanout);
            assert_eq!(s.evidence.edge_occurrences.len(), fanout);
        }
        for a in &report.application_changes {
            assert_eq!(a.before.len(), 1);
            assert_eq!(a.after.len(), 1);
            assert_eq!(edge_fact(&report.before, a.before[0]).entries.count, 128);
            assert_eq!(edge_fact(&report.after, a.after[0]).entries.count, 24);
        }
        let payload = before.modules[0]
            .paths
            .iter()
            .map(String::len)
            .sum::<usize>();
        let bytes = compact_size(&report, 2 * payload + 4096 * fanout + 65536);
        eprintln!(
            "admitted shared payload: callers={fanout} edges={fanout} module_payload_bytes={payload} compact_json_bytes={bytes}"
        );
        sizes.push(bytes);
    }
    assert!(sizes[1] - sizes[0] < 4096 * (10000 - 16));
}

#[test]
fn shared_payload_gap_and_unresolved_fanout_is_compact() {
    for missing_exe in [false, true] {
        let mut v = shared_document(1000);
        if missing_exe {
            for c in v["callers"].as_array_mut().unwrap() {
                c["image"]["exe"]["path"] = Value::Null;
            }
        } else {
            v["modules"][0]["identity"]["sha256"] = Value::Null;
        }
        v["gaps"]=Value::Array((0..1000).map(|i|json!({"caller":format!("c{i}"),"module":"m0","pid":5000+i,"subject":"shared module","reason":"not attributable","budget":null,"repeats":7})).collect());
        let before = snapshot(&v);
        drop(v);
        let report = compare(&before, &before);
        validate_references(&report);
        assert_eq!(
            report.unresolved.len(),
            if missing_exe { 2000 } else { 2002 }
        );
        assert_eq!(report.before.gaps.len(), 1000);
        assert_eq!(report.after.gaps.len(), 1000);
        assert!(report.before.gaps.iter().all(|g| g.repeats == 7));
        for s in [&report.before, &report.after] {
            assert_eq!(s.evidence.modules.len(), 1);
            assert_eq!(s.evidence.modules[0].paths, before.modules[0].paths);
        }
        let payload = before.modules[0]
            .paths
            .iter()
            .map(String::len)
            .sum::<usize>();
        let bytes = compact_size(&report, 2 * payload + 4096 * 1000 + 65536);
        eprintln!(
            "shared gap/unresolved: missing_exe={missing_exe} gaps_per_side=1000 unresolved={} compact_json_bytes={bytes}",
            report.unresolved.len()
        );
    }
}

#[test]
fn long_application_path_is_dictionary_label_not_group_payload() {
    let mut v = matrix_document(1, 500, 500);
    let path = format!("/{}", "p".repeat(16383));
    v["callers"][0]["image"]["exe"]["path"] = json!(path);
    let before = snapshot(&v);
    drop(v);
    let mut after = before.clone();
    for e in &mut after.edges {
        e.entries.count = 24;
    }
    let report = compare(&before, &after);
    validate_references(&report);
    assert_eq!(report.comparison.application_paths, vec![path.clone()]);
    assert_eq!(
        (
            report.summary.application_groups_compared,
            report.summary.application_groups_changed
        ),
        (1, 1)
    );
    assert_eq!(report.application_changes.len(), 500);
    assert!(report.application_changes.iter().all(|a| a.key.exe_path_ref
        == model::ApplicationPathRef(0)
        && app_path(&report, a) == path));
    assert!(
        report
            .application_changes
            .windows(2)
            .all(|a| a[0].key.sha256 < a[1].key.sha256)
    );
    let raw = serde_json::to_value(&report).unwrap();
    assert!(raw["application_changes"][0]["key"]["exe_path_ref"].is_u64());
    assert!(
        raw["application_changes"][0]["key"]
            .get("exe_path")
            .is_none()
    );
    let bytes = compact_size(&report, 3 * 16384 + 4096 * 500 + 65536);
    eprintln!("long label: label_bytes=16384 digest_groups=500 compact_json_bytes={bytes}");
}

#[test]
fn full_fact_pools_keep_source_occurrences_and_unchanged_evidence() {
    let mut before = base();
    counted(&mut before, 128, false);
    before.callers.push(before.callers[0].clone());
    before.callers.push(before.callers[0].clone());
    before.modules.push(before.modules[0].clone());
    let mut e = before.edges[0].clone();
    e.caller = 1;
    e.module = 1;
    before.edges.push(e);
    let mut after = before.clone();
    for e in &mut after.edges {
        e.entries.count = 24;
    }
    let report = compare(&before, &after);
    validate_references(&report);
    for s in [&report.before, &report.after] {
        assert_eq!(
            (
                s.evidence.callers.len(),
                s.evidence.modules.len(),
                s.evidence.edges.len()
            ),
            (1, 1, 1)
        );
        assert_eq!(s.evidence.caller_occurrences, vec![model::CallerRef(0); 3]);
        assert_eq!(s.evidence.module_occurrences, vec![model::ModuleRef(0); 2]);
        assert_eq!(s.evidence.edge_occurrences, vec![model::EdgeRef(0); 2]);
    }
    assert_eq!(
        report.module_contents[0].before,
        vec![model::ModuleRef(0); 2]
    );
    let a = &report.application_changes[0];
    assert_eq!(a.before, vec![model::EdgeRef(0); 2]);
    assert_eq!(a.after, vec![model::EdgeRef(0); 2]);
    assert_eq!(a.before_population.callers, vec![model::CallerRef(0); 2]);
    assert_eq!(a.before_population.modules, vec![model::ModuleRef(0); 2]);
    assert_eq!(
        a.before
            .iter()
            .map(|r| edge_fact(&report.before, *r).entries.count)
            .collect::<Vec<_>>(),
        vec![128, 128]
    );
    assert_eq!(
        a.after
            .iter()
            .map(|r| edge_fact(&report.after, *r).entries.count)
            .collect::<Vec<_>>(),
        vec![24, 24]
    );
    assert_eq!(report.unresolved.len(), 2);
    assert!(
        report
            .unresolved
            .iter()
            .all(|u| u.kind == UnresolvedKind::Caller)
    );
    let unchanged = compare(&before, &before);
    assert!(unchanged.application_changes.is_empty());
    assert_eq!(unchanged.before.evidence.edge_occurrences.len(), 2);
    assert_eq!(unchanged.before.evidence.caller_occurrences.len(), 3);
}

#[test]
fn caller_population_uses_source_rows_before_pooling() {
    let mut before = base();
    before.modules.push(before.modules[0].clone());
    let mut e = before.edges[0].clone();
    e.module = 1;
    before.edges.push(e);
    let mut after = before.clone();
    after.callers.push(after.callers[0].clone());
    after.edges[1].caller = 1;
    let report = compare(&before, &after);
    validate_references(&report);
    let a = &report.application_changes[0];
    assert_eq!(a.before, a.after);
    assert_eq!(a.changes, vec!["caller_population"]);
    assert_eq!(
        (
            a.before_population.callers.len(),
            a.after_population.callers.len()
        ),
        (1, 2)
    );
    assert_eq!(
        (
            a.before_population.modules.len(),
            a.after_population.modules.len()
        ),
        (2, 2)
    );
    let expected = serde_json::to_vec(&report).unwrap();
    before.edges.reverse();
    after.edges.reverse();
    after.callers.reverse();
    for e in &mut after.edges {
        e.caller = 1 - e.caller;
    }
    assert_eq!(
        serde_json::to_vec(&compare(&before, &after)).unwrap(),
        expected
    );
}

#[test]
fn module_population_uses_source_rows_before_pooling() {
    let mut before = base();
    before.callers.push(before.callers[0].clone());
    let mut e = before.edges[0].clone();
    e.caller = 1;
    before.edges.push(e);
    let mut after = before.clone();
    after.modules.push(after.modules[0].clone());
    after.edges[1].module = 1;
    let report = compare(&before, &after);
    validate_references(&report);
    let a = &report.application_changes[0];
    assert_eq!(a.before, a.after);
    assert_eq!(a.changes, vec!["physical_records"]);
    assert_eq!(
        (
            a.before_population.modules.len(),
            a.after_population.modules.len()
        ),
        (1, 2)
    );
    assert_eq!(
        (
            a.before_population.callers.len(),
            a.after_population.callers.len()
        ),
        (2, 2)
    );
    let expected = serde_json::to_vec(&report).unwrap();
    after.modules.reverse();
    for e in &mut after.edges {
        e.module = 1 - e.module;
    }
    before.edges.reverse();
    after.edges.reverse();
    assert_eq!(
        serde_json::to_vec(&compare(&before, &after)).unwrap(),
        expected
    );
}

#[test]
fn shifted_side_pool_indices_do_not_mark_equal_groups_changed() {
    let before = base();
    let mut after = before.clone();
    let mut c = after.callers[0].clone();
    c.pid = 1;
    c.image.exe.as_mut().unwrap().path = Some("/unrelated".into());
    after.callers.push(c);
    let mut m = after.modules[0].clone();
    m.inode = 1;
    m.sha256 = Some("a".repeat(64));
    after.modules.push(m);
    let report = compare(&before, &after);
    validate_references(&report);
    assert!(report.application_changes.is_empty());
    assert_eq!(report.summary.application_groups_changed, 0);
    assert_ne!(
        report.before.evidence.edges[0].caller,
        report.after.evidence.edges[0].caller
    );
    assert_ne!(
        report.before.evidence.edges[0].module,
        report.after.evidence.edges[0].module
    );
}

#[test]
fn nested_reference_schema_and_set_permutations_are_stable() {
    let mut before = matrix_document(2, 2, 1);
    before["modules"][0]["admission"]["reasons"] = json!(["z", "a", "a"]);
    let mut after = before.clone();
    after["edges"][0]["entries"]["count"] = json!(24);
    let report = compare(&snapshot(&before), &snapshot(&after));
    validate_references(&report);
    let v = serde_json::to_value(&report).unwrap();
    assert_eq!(
        v["before"]["evidence"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec![
            "caller_occurrences",
            "callers",
            "edge_occurrences",
            "edges",
            "module_occurrences",
            "modules"
        ]
    );
    assert_eq!(
        v["application_changes"][0]["before_population"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["callers", "modules"]
    );
    assert!(v["before"]["evidence"]["edges"][0]["caller"].is_u64());
    assert!(v["before"]["evidence"]["edges"][0]["module"].is_u64());
    assert!(v["application_changes"][0]["before"][0].is_u64());
    let bytes = serde_json::to_vec(&report).unwrap();
    for v in [&mut before, &mut after] {
        v["modules"][0]["admission"]["reasons"] = json!(["a", "z"]);
    }
    assert_eq!(
        serde_json::to_vec(&compare(
            &snapshot(&permuted(before)),
            &snapshot(&permuted(after))
        ))
        .unwrap(),
        bytes
    );
}

#[test]
fn equal_anchor_joint_correlations_are_compared() {
    let mut before = base();
    before.callers.push(before.callers[0].clone());
    let mut e = before.edges[0].clone();
    e.caller = 1;
    before.edges.push(e);
    before.edges[0].entries.count = 128;
    before.edges[1].entries.count = 24;
    before.edges[1].mapping.state = label("uncertain", true);
    let mut after = before.clone();
    after.edges[0].entries.count = 24;
    after.edges[1].entries.count = 128;
    let report = compare(&before, &after);
    assert_eq!(report.application_changes.len(), 1);
    let a = &report.application_changes[0];
    assert!(a.changes.contains(&"entries"));
    assert!(a.changes.contains(&"mapping"));
    assert_eq!(a.before_population.callers.len(), 2);
    assert_eq!(a.after_population.callers.len(), 2);
}

#[test]
fn higher_order_observation_correlations_are_compared() {
    let mut before = base();
    let c = before.callers[0].clone();
    let e = before.edges[0].clone();
    before.callers = vec![c; 4];
    before.edges = (0..4)
        .map(|i| {
            let mut e = e.clone();
            e.caller = i;
            e
        })
        .collect();
    let mut after = before.clone();
    for (s, patterns) in [(&mut before, [0, 3, 5, 6]), (&mut after, [1, 2, 4, 7])] {
        for (e, bits) in s.edges.iter_mut().zip(patterns) {
            e.mapping.state = label(if bits & 4 == 0 { "mapped" } else { "uncertain" }, true);
            e.entries.count = if bits & 2 == 0 { 128 } else { 24 };
            e.semantics = label(
                if bits & 1 == 0 {
                    "observed"
                } else {
                    "unknown (semantic capture withheld)"
                },
                true,
            );
        }
    }
    let report = compare(&before, &after);
    assert_eq!(report.application_changes.len(), 1);
    assert_eq!(
        report.application_changes[0].changes,
        vec!["entries", "mapping", "semantics"]
    );
}

#[test]
fn joint_changes_without_equal_complements_remain_visible() {
    let mut before = base();
    let c = before.callers[0].clone();
    let e = before.edges[0].clone();
    before.callers = vec![c; 2];
    before.edges = (0..2)
        .map(|i| {
            let mut e = e.clone();
            e.caller = i;
            e
        })
        .collect();
    let mut after = before.clone();
    for (s, patterns) in [(&mut before, [0, 15]), (&mut after, [3, 12])] {
        for (e, bits) in s.edges.iter_mut().zip(patterns) {
            e.mapping.state = label(if bits & 8 == 0 { "mapped" } else { "uncertain" }, true);
            e.entries.count = if bits & 4 == 0 { 128 } else { 24 };
            e.coverage.lossy = Some(bits & 2 != 0);
            e.semantics = label(
                if bits & 1 == 0 {
                    "observed"
                } else {
                    "unknown (semantic capture withheld)"
                },
                true,
            );
        }
    }
    let report = compare(&before, &after);
    assert_eq!(report.application_changes.len(), 1);
    assert_eq!(
        report.application_changes[0].changes,
        vec!["coverage", "entries", "mapping", "semantics"]
    );
}

fn no_edge_modules() -> Snapshot {
    let mut s = base();
    s.callers.clear();
    s.edges.clear();
    s.gaps.clear();
    let mut m = s.modules[0].clone();
    m.inode = 200000;
    s.modules.push(m);
    s
}

#[test]
fn no_edge_content_admission_swap_preserves_inode_association() {
    let mut before = no_edge_modules();
    before.modules[1].admission.state = label("refused", true);
    let mut after = before.clone();
    after.modules[0].admission.state = label("refused", true);
    after.modules[1].admission.state = label("admitted", true);
    let report = compare(&before, &after);
    assert_eq!(report.module_contents.len(), 1);
    assert!(report.application_changes.is_empty());
    assert!(report.module_path_changes.is_empty());
    assert_eq!(report.module_contents[0].changes, vec!["admission"]);
    assert_eq!(
        report.module_contents[0]
            .before
            .iter()
            .map(|r| {
                let m = module_fact(&report.before, *r);
                (m.identity.inode, m.admission.state.raw.as_str())
            })
            .collect::<Vec<_>>(),
        vec![(100000, "admitted"), (200000, "refused")]
    );
    assert_eq!(
        report.module_contents[0]
            .after
            .iter()
            .map(|r| {
                let m = module_fact(&report.after, *r);
                (m.identity.inode, m.admission.state.raw.as_str())
            })
            .collect::<Vec<_>>(),
        vec![(100000, "refused"), (200000, "admitted")]
    );
}

#[test]
fn no_edge_content_path_swap_preserves_inode_association() {
    let mut before = no_edge_modules();
    before.modules[0].paths = vec!["/a/lib.so".into()];
    before.modules[1].paths = vec!["/b/lib.so".into()];
    let mut after = before.clone();
    after.modules[0].paths = vec!["/b/lib.so".into()];
    after.modules[1].paths = vec!["/a/lib.so".into()];
    let report = compare(&before, &after);
    assert_eq!(report.module_contents.len(), 1);
    assert!(report.module_path_changes.is_empty());
    assert!(report.application_changes.is_empty());
    assert_eq!(report.module_contents[0].changes, vec!["paths"]);
}

#[test]
fn no_edge_content_joint_correlations_are_compared() {
    let mut before = no_edge_modules();
    before.modules[1].inode = before.modules[0].inode;
    before.modules[0].paths = vec!["/a/lib.so".into()];
    before.modules[1].paths = vec!["/b/lib.so".into()];
    before.modules[1].admission.state = label("refused", true);
    let mut after = before.clone();
    after.modules[0].admission.state = label("refused", true);
    after.modules[1].admission.state = label("admitted", true);
    let report = compare(&before, &after);
    assert_eq!(report.module_contents.len(), 1);
    assert!(report.application_changes.is_empty());
    assert!(report.module_path_changes.is_empty());
    assert_eq!(
        report.module_contents[0].changes,
        vec!["admission", "paths"]
    );
    assert_eq!(report.module_contents[0].before.len(), 2);
    assert_eq!(report.module_contents[0].after.len(), 2);
    let expected = serde_json::to_vec(&report).unwrap();
    before.modules.reverse();
    after.modules.reverse();
    assert_eq!(
        serde_json::to_vec(&compare(&before, &after)).unwrap(),
        expected
    );
}

fn population_edges(v: &Value, pairs: &[(usize, usize)]) -> Value {
    Value::Array(
        pairs
            .iter()
            .map(|(c, m)| {
                let mut e = v["edges"][0].clone();
                e["caller"] = json!(format!("c{c}"));
                e["module"] = json!(format!("m{m}"));
                e["entries"]["count"] = json!(128);
                e["entries"]["observation"] = json!("observed");
                e["entries"]["coverage"]["state"] = json!("counted");
                e["entries"]["coverage"]["lossy"] = json!(false);
                e["entries"]["coverage"]["reason"] = Value::Null;
                e
            })
            .collect(),
    )
}

fn shifted_population_times(mut s: Snapshot) -> Snapshot {
    s.observation.started_ns += 10000;
    s.observation.ended_ns += 10000;
    for c in &mut s.callers {
        c.first_seen_ns += 10000;
        c.last_seen_ns += 10000;
        c.incarnation = 900;
        c.image.task_cookie = Some(42);
        c.image.exec_id = Some(8);
    }
    for m in &mut s.modules {
        for entry in &mut m.admission.history {
            entry.at_ns += 10000;
        }
        if let Some(u) = &mut m.unbound_use {
            u.first_ns += 10000;
        }
    }
    for e in &mut s.edges {
        e.mapping.first_seen_ns += 10000;
        e.mapping.last_seen_ns += 10000;
        e.entries.first_seen_ns = e.entries.first_seen_ns.map(|t| t + 10000);
        e.entries.last_seen_ns = e.entries.last_seen_ns.map(|t| t + 10000);
        let c = &mut e.coverage;
        c.since_ns = c.since_ns.map(|t| t + 10000);
        c.until_ns = c.until_ns.map(|t| t + 10000);
        c.first_ns = c.first_ns.map(|t| t + 10000);
    }
    s
}
