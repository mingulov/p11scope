
/// JSON vs snapshot vs dashboard vs stream on one capture (F6/C1/D3):
/// every edge's identities, states, and semantic facts in all four —
/// each dashboard edge's facts against its corresponding JSON edge —
/// plus the replay's totals, budgets, and gaps across all outputs.
fn assert_four_way_semantic_agreement(document: &serde_json::Value, presentation: &Presentation) {
    let snapshot = render_snapshot_with_verbosity(presentation, crate::cli::TextVerbosity::Verbose);
    let frame = crate::inventory_dashboard::DisplayFrame {
        presentation: std::sync::Arc::new(presentation.clone()),
        log: crate::inventory_dashboard::LogTail::bounded().snapshot(),
    };
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 200,
            height: presentation
                .edges
                .len()
                .saturating_mul(12)
                .saturating_add(40),
        },
        &DashboardState::new(),
    );
    let dashboard = String::from_utf8_lossy(&bytes);
    let dir = tempfile::tempdir().unwrap();
    // The event writer only publishes under owner-writable ancestors;
    // `tempfile` honors the process umask, so pin the mode explicitly
    // and pass under any umask the gates run with.
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = dir.path().join("s1-events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 30, 5).unwrap();
    emit_snapshot_as_events(&mut writer, presentation, 999).unwrap();
    writer.finish(serde_json::json!({}), 999).unwrap();
    let stream = std::fs::read_to_string(&path).unwrap();
    let events: Vec<serde_json::Value> = stream
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let blocks = dashboard_edge_blocks(&dashboard);
    assert_eq!(
        blocks.len(),
        document["edges"].as_array().unwrap().len(),
        "one dashboard block per JSON edge"
    );
    for edge_json in document["edges"].as_array().unwrap() {
        let caller = edge_json["caller"].as_str().unwrap();
        let module = edge_json["module"].as_str().unwrap();
        let label = edge_json["semantics"].as_str().unwrap();
        let view = presentation
            .edges
            .iter()
            .find(|edge| edge.caller.label() == caller && edge.module.label() == module)
            .unwrap_or_else(|| panic!("missing presentation edge for {caller}->{module}"));
        let snapshot_line = snapshot
            .lines()
            .find(|line| line.starts_with(&format!("edge {caller} -> {module} ")))
            .unwrap_or_else(|| panic!("missing snapshot line for {caller}->{module}"));
        let block = blocks
            .get(&(caller.to_string(), module.to_string()))
            .unwrap_or_else(|| panic!("missing dashboard block for {caller}->{module}"));
        // Identities and states in all four.
        assert!(
            snapshot_line.contains(&format!(
                "mapping {}",
                edge_json["mapping"]["state"].as_str().unwrap()
            )),
            "snapshot mapping for {caller}->{module}: {snapshot_line}"
        );
        assert!(
            snapshot_line.contains(&format!("entries {}", edge_json["entries"]["count"])),
            "snapshot entries for {caller}->{module}: {snapshot_line}"
        );
        assert!(
            snapshot_line.contains(edge_json["entries"]["observation"].as_str().unwrap()),
            "snapshot entry observation for {caller}->{module}: {snapshot_line}"
        );
        // Usage coverage (Task 6 C2): JSON state, snapshot label, and
        // the dashboard's compact entries all derive from one view.
        assert_eq!(
            edge_json["entries"]["coverage"]["state"],
            view.coverage.state(),
            "JSON coverage for {caller}->{module}"
        );
        assert!(
            snapshot_line.contains(&format!(
                "coverage {}",
                crate::inventory_present::coverage_label_at(&view.coverage, None, presentation.ended_ns)
            )),
            "snapshot coverage for {caller}->{module}: {snapshot_line}"
        );
        for (state, name) in [
            (view.presence.label(), "presence"),
            (view.capture.label(), "capture"),
            (view.activity.label(), "activity"),
        ] {
            assert!(
                snapshot_line.contains(&format!("{name} {state}")),
                "snapshot {name} for {caller}->{module}: {snapshot_line}"
            );
            assert!(
                block.contains(&format!("{name} {state}")),
                "dashboard {name} for {caller}->{module}: {block}"
            );
        }
        assert!(
            block.contains(&format!(
                "mapping {}",
                edge_json["mapping"]["state"].as_str().unwrap()
            )),
            "dashboard mapping for {caller}->{module}: {block}"
        );
        assert!(
            block.contains(&format!("entries {}", json_entries_display(edge_json))),
            "dashboard entries for {caller}->{module}: {block}"
        );
        assert!(
            snapshot_line.contains(label),
            "snapshot label for {caller}->{module}: {snapshot_line}"
        );
        assert!(
            block.contains(&format!("semantics {label}")),
            "dashboard label for {caller}->{module}: {block}"
        );
        let streamed = events
            .iter()
            .find(|event| {
                event["kind"] == "edge_observed"
                    && event["event"]["caller"] == caller
                    && event["event"]["module"] == module
            })
            .unwrap_or_else(|| panic!("missing stream event for {caller}->{module}"));
        for key in [
            "caller",
            "module",
            "mapping",
            "entries",
            "semantics",
            "mechanisms",
            "operations",
        ] {
            assert_eq!(
                streamed["event"][key], edge_json[key],
                "stream {key} for {caller}->{module}"
            );
        }
        assert_eq!(streamed["event"]["presence"], view.presence.label());
        assert_eq!(streamed["event"]["capture"], view.capture.label());
        assert_eq!(streamed["event"]["activity"], view.activity.label());
        // Riding gaps (every edge, including unknown ones): the
        // dashboard block shows each gap that names this edge — global
        // gaps ride all blocks, caller gaps their caller's blocks,
        // module-qualified gaps exactly their edge — as the snapshot
        // gap line verbatim. Coverage holes are edge-relevant
        // regardless of semantic state.
        let riding: Vec<&serde_json::Value> = document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|gap| {
                (gap["caller"].is_null() || gap["caller"].as_str() == Some(caller))
                    && (gap["module"].is_null() || gap["module"].as_str() == Some(module))
            })
            .collect();
        for gap in &riding {
            assert!(
                block.contains(&dashboard_gap_line(gap)),
                "dashboard gap [{}] for {caller}->{module}: {block}",
                gap["subject"].as_str().unwrap(),
            );
        }
        assert_eq!(
            block.matches("gap [").count(),
            riding.len(),
            "dashboard gap rows for {caller}->{module}: {block}"
        );
        // Proof viewports are roomy: nothing hides behind a marker.
        assert!(
            !block.contains("hidden"),
            "dashboard full detail for {caller}->{module}: {block}"
        );
        if edge_json["operations"].is_null() {
            // Unknown edge: the bare semantic label everywhere, no
            // semantic detail rows (gaps above are coverage rows, not
            // semantic detail).
            // The bare label, followed only by the coverage field (new
            // fields append at the line end).
            assert!(
                snapshot_line.ends_with(&format!(
                    "semantics {label} coverage {}",
                    crate::inventory_present::coverage_label_at(
                        &view.coverage, None,
                        presentation.ended_ns
                    )
                )),
                "snapshot bare label for {caller}->{module}: {snapshot_line}"
            );
            assert!(
                !block.contains("mechs ")
                    && !block.contains("mech [")
                    && !block.contains("ops ")
                    && !block.contains("active ")
                    && !block.contains("ev ")
                    && !block.contains("hidden"),
                "dashboard bare label for {caller}->{module}: {block}"
            );
            continue;
        }
        // Observed edge: every mechanism row's exact facts — id, name,
        // categories, counts, recency, provenance — in the snapshot
        // segment and the dashboard's own block. (`mechanisms` is null
        // — never `[]` — when operations exist without attributed
        // mechanisms, e.g. unknown-mechanism Inits.)
        let empty;
        let mechs: &[serde_json::Value] = if edge_json["mechanisms"].is_null() {
            empty = Vec::new();
            &empty
        } else {
            edge_json["mechanisms"].as_array().unwrap()
        };
        if mechs.is_empty() {
            assert!(
                snapshot_line.contains("mechs  ops ["),
                "snapshot empty mechs for {caller}->{module}: {snapshot_line}"
            );
            assert!(
                block.contains("mechs 0: none"),
                "dashboard empty mechs for {caller}->{module}: {block}"
            );
        } else {
            assert!(
                block.contains(&format!("mechs {}", mechs.len())),
                "dashboard mech count for {caller}->{module}: {block}"
            );
        }
        for (index, mech) in mechs.iter().enumerate() {
            let id = match mech["name"].as_str() {
                Some(name) => format!("{name}/{}", mech["mechanism_hex"].as_str().unwrap()),
                None => crate::mechanism_names::mechanism_label(mech["mechanism"].as_u64().unwrap()),
            };
            let categories = mech["operations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|category| category.as_str().unwrap())
                .collect::<Vec<_>>()
                .join(",");
            let by = mech["evidence"]["functions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|function| function.as_str().unwrap())
                .collect::<Vec<_>>()
                .join(",");
            let rv = mech["evidence"]["returns"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| crate::semantics_edge::rv_label(row["rv"].as_u64().unwrap()))
                .collect::<Vec<_>>()
                .join(",");
            // Snapshot recency is relative (`last=X ago`); JSON keeps
            // the raw `last_seen_ns`, and the dashboard still shows it
            // raw (the interactive screen is outside the CLI-1 text
            // contract).
            let last_seen_ns = mech["last_seen_ns"].as_u64().unwrap();
            let last =
                crate::render::fmt_ns(Some(presentation.ended_ns.saturating_sub(last_seen_ns)));
            let segment = format!(
                "[{id} {categories} calls={} errors={} last={last} ago by=[{by}] rv=[{rv}]{}]",
                mech["calls"],
                mech["errors"],
                if mech["evidence"]["truncated"].as_bool().unwrap() {
                    " truncated"
                } else {
                    ""
                },
            );
            assert!(
                snapshot_line.contains(&segment),
                "snapshot mech {id} for {caller}->{module}: {snapshot_line}"
            );
            // The dashboard shows the first 8 mechs per edge, then an
            // explicit marker — both pinned against this edge's block.
            // Dashboard recency stays raw (see above).
            if index < crate::inventory_dashboard::DASHBOARD_MAX_MECHS {
                let raw_segment =
                    segment.replace(&format!("last={last} ago"), &format!("last={last_seen_ns}"));
                assert!(
                    block.contains(&format!("mech {raw_segment}")),
                    "dashboard mech {id} for {caller}->{module}: {block}"
                );
            }
        }
        if mechs.len() > crate::inventory_dashboard::DASHBOARD_MAX_MECHS {
            assert!(
                block.contains(&format!(
                    "+{} more mechs",
                    mechs.len() - crate::inventory_dashboard::DASHBOARD_MAX_MECHS
                )),
                "dashboard mech cap marker for {caller}->{module}: {block}"
            );
        }
        // Operation aggregates: every counter plus recency, active
        // machines, and the nine evidence counters — in the snapshot
        // segment and the dashboard's own block.
        let ops = &edge_json["operations"];
        let ops_last = crate::render::fmt_ns(Some(
            presentation
                .ended_ns
                .saturating_sub(ops["last_seen_ns"].as_u64().unwrap()),
        ));
        assert!(
            snapshot_line.contains(&format!(
                "ops [calls={} started={} completed={} cancelled={} failed={} unknown={} orphans={} dropped={} last={ops_last} ago]",
                ops["calls"],
                ops["started"],
                ops["completed"],
                ops["cancelled"],
                ops["failed"],
                ops["unknown"],
                ops["orphans"],
                ops["dropped"],
            )),
            "snapshot ops for {caller}->{module}: {snapshot_line}"
        );
        // Operation aggregates: two whole items with correct labels
        // (each label names its own counter), matched exactly.
        let items = dashboard_items(block);
        for expected in [
            format!(
                "ops calls={} started={} completed={} cancelled={}",
                ops["calls"], ops["started"], ops["completed"], ops["cancelled"],
            ),
            format!(
                "ops failed={} unknown={} orphans={} dropped={} last={}",
                ops["failed"], ops["unknown"], ops["orphans"], ops["dropped"], ops["last_seen_ns"],
            ),
        ] {
            assert!(
                items.iter().any(|item| item == &expected),
                "dashboard {expected} for {caller}->{module}: {block}"
            );
        }
        let active = ops["active"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                format!(
                    "{}:{}x{}",
                    row["category"].as_str().unwrap(),
                    row["state"].as_str().unwrap(),
                    row["count"].as_u64().unwrap(),
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            snapshot_line.contains(&format!("active [{active}]")),
            "snapshot active for {caller}->{module}: {snapshot_line}"
        );
        if active.is_empty() {
            assert!(
                block.contains("active none"),
                "dashboard idle active for {caller}->{module}: {block}"
            );
        } else {
            assert!(
                block.contains(&format!("active {active}")),
                "dashboard active for {caller}->{module}: {block}"
            );
        }
        let evidence = &ops["evidence"];
        assert!(
            snapshot_line.contains(&format!(
                "evidence [state_reconciliations={} session_cancel_ambiguities={} session_cancel_unknown_flags={} operation_state_imports={} auth_state_ambiguities={} semantic_capture_failures={} async_duplicates={} async_evictions={} unmatched_closes={}]",
                evidence["state_reconciliations"],
                evidence["session_cancel_ambiguities"],
                evidence["session_cancel_unknown_flags"],
                evidence["operation_state_imports"],
                evidence["auth_state_ambiguities"],
                evidence["semantic_capture_failures"],
                evidence["async_duplicates"],
                evidence["async_evictions"],
                evidence["unmatched_closes"],
            )),
            "snapshot evidence for {caller}->{module}: {snapshot_line}"
        );
        // Dashboard evidence: the same nine counters as compact `ev`
        // items (full JSON key → short dashboard key), matched whole.
        for (full, short) in EVIDENCE_SHORT_KEYS {
            let expected = format!("ev {short}={}", evidence[full]);
            assert!(
                items.iter().any(|item| item == &expected),
                "dashboard {expected} for {caller}->{module}: {block}"
            );
        }
    }
    // Totals, budgets, and gaps across all outputs.
    let scope = document["scope"].as_str().unwrap();
    let passes = document["observation"]["passes"].as_u64().unwrap();
    let callers = document["callers"].as_array().unwrap().len();
    let modules = document["modules"].as_array().unwrap().len();
    let edges = document["edges"].as_array().unwrap().len();
    let plural = |count: usize, single: &str, plural: &str| {
        if count == 1 {
            format!("1 {single}")
        } else {
            format!("{count} {plural}")
        }
    };
    assert!(
        snapshot.contains(&format!(
            "inventory {} ({} pass{}, {}, {}, {})",
            scope,
            passes,
            if passes == 1 { "" } else { "es" },
            plural(callers, "caller", "callers"),
            plural(modules, "provider file", "provider files"),
            plural(edges, "edge", "edges"),
        )),
        "snapshot totals"
    );
    let budgets = &document["budgets"];
    let row = |resource: &str| {
        format!(
            "{}/{} refused {}",
            budgets[resource]["occupied"], budgets[resource]["limit"], budgets[resource]["refused"],
        )
    };
    assert!(
        snapshot.contains(&format!(
            "budgets: callers {}/{} refused {} retired {} with_calls {} late {} | modules {} | edges {} folded {} entries {} | endpoints {} | counters observed {} saturated {} | semantic_state {} held {}/{} unknown {} refused {} | retained_history {}/{} suppressed {} | inventory_endpoints {} | inventory_attach_modules {} | native_departed pair_rows {} pair_base {} pair_overflow {} exec_overflow {} | departed_use mech_overflow {} identities_dropped {}",
            budgets["callers"]["occupied"],
            budgets["callers"]["limit"],
            budgets["callers"]["refused"],
            budgets["callers"]["retired"],
            budgets["callers"]["retired_with_calls"],
            budgets["callers"]["late_refused"],
            row("modules"),
            row("edges"),
            budgets["edges"]["folded"],
            budgets["edges"]["folded_entries"],
            row("endpoints"),
            budgets["counters"]["observed_edges"],
            budgets["counters"]["saturated_edges"],
            budgets["semantic_state"]["status"].as_str().unwrap(),
            budgets["semantic_state"]["occupied"],
            budgets["semantic_state"]["limit"],
            budgets["semantic_state"]["unknown_edges"],
            budgets["semantic_state"]["refused"],
            budgets["retained_history"]["retained"],
            budgets["retained_history"]["limit"],
            budgets["retained_history"]["suppressed"],
            row("inventory_endpoints"),
            row("inventory_attach_modules"),
            budgets["native_departed"]["pair_dropped_rows"],
            budgets["native_departed"]["pair_dropped_base"],
            budgets["native_departed"]["pair_prune_overflow"],
            budgets["native_departed"]["exec_prune_overflow"],
            budgets["departed_use"]["mech_overflow"],
            budgets["departed_use"]["identities_dropped"],
        )),
        "snapshot budgets"
    );
    assert!(
        dashboard.contains(&format!(
            "p11scope inventory {scope} | {passes} passes | {callers} callers {modules} modules {edges} edges"
        )),
        "dashboard totals"
    );
    let refusals = ["callers", "modules", "edges", "endpoints"]
        .iter()
        .map(|resource| budgets[resource]["refused"].as_u64().unwrap())
        .sum::<u64>();
    let gaps = document["gaps"].as_array().unwrap();
    let suppressed = document["gaps_suppressed"].as_u64().unwrap();
    assert!(
        dashboard.contains(&format!(
            "coverage: {} gaps {} refusals {} suppressed | endpoints {}/{} | attach {}/{} | semantic {} ({} held, {} unknown, {} refused)",
            gaps.len(),
            refusals,
            suppressed,
            budgets["endpoints"]["occupied"],
            budgets["endpoints"]["limit"],
            budgets["inventory_endpoints"]["occupied"],
            budgets["inventory_endpoints"]["limit"],
            budgets["semantic_state"]["status"].as_str().unwrap(),
            budgets["semantic_state"]["occupied"],
            budgets["semantic_state"]["unknown_edges"],
            budgets["semantic_state"]["refused"],
        )),
        "dashboard coverage"
    );
    let budget_dashboard = String::from_utf8(render_frame(
        &frame,
        Viewport {
            width: 1400,
            height: 20,
        },
        &DashboardState::new(),
    ))
    .unwrap();
    let resources = &budgets["instance_semantic_resources"];
    assert!(
        budget_dashboard.contains(&format!(
            "budgets: semantic {}/{}B peak={} refused={}",
            resources["charged_bytes"],
            resources["limit_bytes"],
            resources["peak_charged_bytes"],
            resources["refused"],
        )),
        "dashboard resource charges"
    );
    assert!(
        budget_dashboard.contains(&format!(
            " | callers {} | modules {} | edges {} | counters observed {} saturated {} | retained {}/{} suppressed {}",
            row("callers"),
            row("modules"),
            row("edges"),
            budgets["counters"]["observed_edges"],
            budgets["counters"]["saturated_edges"],
            budgets["retained_history"]["retained"],
            budgets["retained_history"]["limit"],
            budgets["retained_history"]["suppressed"],
        )),
        "dashboard budgets"
    );
    for gap in gaps {
        let mut expected = format!(
            "gap [{}] {}",
            gap["subject"].as_str().unwrap(),
            gap["reason"].as_str().unwrap()
        );
        if !gap["budget"].is_null() {
            expected.push_str(&format!(
                " (budget {}: limit {}, requested {})",
                gap["budget"]["resource"].as_str().unwrap(),
                gap["budget"]["limit"],
                gap["budget"]["requested"],
            ));
        }
        assert!(snapshot.contains(&expected), "snapshot gap: {expected}");
    }
    // Gaps-page ledger completeness: every JSON gap appears once on
    // the dashboard gaps page with its exact attribution head and
    // its whole snapshot line (word-wrapped, never truncated) —
    // including gaps that ride no edge block.
    let gaps_bytes = render_frame(
        &frame,
        Viewport {
            width: 200,
            height: presentation
                .edges
                .len()
                .saturating_mul(12)
                .saturating_add(40),
        },
        &DashboardState {
            scroll: 0,
            detail: DetailPage::Gaps,
            gap_line: 0,
            ..DashboardState::new()
        },
    );
    let gaps_page = String::from_utf8_lossy(&gaps_bytes);
    let ledger = dashboard_gap_blocks(&gaps_page);
    assert_eq!(ledger.len(), gaps.len(), "one gaps-page block per JSON gap");
    for (index, gap) in gaps.iter().enumerate() {
        let head = dashboard_gap_head(index, gaps.len(), gap);
        assert_eq!(
            ledger
                .get(&head)
                .unwrap_or_else(|| panic!("missing gaps-page block {head} in {gaps_page}")),
            &dashboard_gap_line(gap),
            "gaps-page text for {head}"
        );
    }
    if suppressed > 0 {
        assert!(
            snapshot.contains(&format!("more gaps not shown: {suppressed}")),
            "snapshot suppressed gaps"
        );
    } else {
        assert!(
            !snapshot.contains("more gaps not shown:"),
            "snapshot hides a zero suppression count"
        );
    }
    let gap_events: Vec<&serde_json::Value> = events
        .iter()
        .filter(|event| event["kind"] == "gap_recorded")
        .collect();
    assert_eq!(gap_events.len(), gaps.len(), "one stream gap per JSON gap");
    for (position, (event, gap)) in gap_events.iter().zip(gaps.iter()).enumerate() {
        // gap_recorded is identity only; `repeats` rides gap_repeated.
        let mut identity = gap.clone();
        identity.as_object_mut().unwrap().remove("repeats");
        identity["index"] = position.into();
        assert_eq!(event["event"], identity, "stream gap payload");
    }
    let streamed_snapshot = events
        .iter()
        .find(|event| event["kind"] == "snapshot")
        .expect("stream snapshot summary");
    assert_eq!(streamed_snapshot["event"]["scope"], scope);
    assert_eq!(streamed_snapshot["event"]["passes"], passes);
    assert_eq!(streamed_snapshot["event"]["budgets"], *budgets);
    assert_eq!(streamed_snapshot["event"]["gaps_suppressed"], suppressed);
    let caller_events: Vec<&serde_json::Value> = events
        .iter()
        .filter(|event| event["kind"] == "caller_observed")
        .collect();
    let module_events: Vec<&serde_json::Value> = events
        .iter()
        .filter(|event| event["kind"] == "module_observed")
        .collect();
    assert_eq!(
        caller_events.len(),
        callers,
        "one stream caller per JSON caller"
    );
    assert_eq!(
        module_events.len(),
        modules,
        "one stream module per JSON module"
    );
    for (event, row) in caller_events
        .iter()
        .zip(document["callers"].as_array().unwrap().iter())
    {
        assert_eq!(event["event"], *row, "stream caller payload");
    }
    for (event, row) in module_events
        .iter()
        .zip(document["modules"].as_array().unwrap().iter())
    {
        assert_eq!(event["event"], *row, "stream module payload");
    }
    for row in document["callers"].as_array().unwrap() {
        assert!(
            snapshot.contains(&format!(
                "caller {} pid {}",
                row["id"].as_str().unwrap(),
                row["pid"].as_u64().unwrap()
            )),
            "snapshot caller row"
        );
    }
    for row in document["modules"].as_array().unwrap() {
        assert!(
            snapshot.contains(&format!(
                "module {} {}",
                row["id"].as_str().unwrap(),
                row["paths"].as_array().unwrap()[0].as_str().unwrap()
            )),
            "snapshot module row"
        );
    }
}

// ---------------------------------------------------------------------------
// D5: overhead report (not a gate) — matched runs with S1 semantic
// computation on vs the reducer baseline over the same workload.
// ---------------------------------------------------------------------------

#[test]
fn d5_matched_runs_report_identical_totals_with_measured_overhead() {
    let spec = ScaleSpec {
        name: "s1-overhead",
        callers: 16,
        modules: 4,
        edges_per_caller: 4,
        endpoints_per_module: 2,
        first_pid: 20000,
    };
    let run = |semantic: bool| {
        let mut harness = harness();
        harness.stage_scale(&spec);
        harness.commit();
        let now = harness.now_ns();
        let mut fed = 0u64;
        for (index, (caller_index, module_index)) in spec.layout().iter().enumerate() {
            let pid = spec.first_pid + *caller_index as u32;
            let caller = caller_of(&harness, pid);
            let key = scale_key(*module_index);
            harness.coordinator_mut().registry_mut().observe_entries(
                caller,
                &key,
                (index % 5 + 1) as u64,
                now,
            );
            if semantic {
                fed += feed_semantic_script(&mut harness, caller, &key, index);
            }
        }
        let started = std::time::Instant::now();
        harness.commit();
        let document = harness.render();
        (document, started.elapsed(), fed)
    };
    let (base, base_elapsed, _) = run(false);
    let (sem, sem_elapsed, fed) = run(true);
    // The scripted denominator, pinned against the script (F8): 64
    // edges × the 4-class script (2 + 2 + 1 + 1 calls) = 96 fed.
    assert_eq!(spec.layout().len(), 64);
    assert_eq!(fed, 96);
    // Capture totals identical modulo the semantic extension.
    assert_eq!(
        base["callers"].as_array().unwrap().len(),
        sem["callers"].as_array().unwrap().len()
    );
    assert_eq!(
        base["modules"].as_array().unwrap().len(),
        sem["modules"].as_array().unwrap().len()
    );
    assert_eq!(
        base["edges"].as_array().unwrap().len(),
        sem["edges"].as_array().unwrap().len()
    );
    for (base_edge, sem_edge) in base["edges"]
        .as_array()
        .unwrap()
        .iter()
        .zip(sem["edges"].as_array().unwrap().iter())
    {
        assert_eq!(base_edge["caller"], sem_edge["caller"]);
        assert_eq!(base_edge["module"], sem_edge["module"]);
        // States and counts are identical; timestamps ride the real
        // harness clock and legitimately differ between runs.
        assert_eq!(base_edge["mapping"]["state"], sem_edge["mapping"]["state"]);
        assert_eq!(
            base_edge["mapping"]["interruptions"],
            sem_edge["mapping"]["interruptions"]
        );
        assert_eq!(base_edge["entries"]["count"], sem_edge["entries"]["count"]);
        assert_eq!(
            base_edge["entries"]["observation"],
            sem_edge["entries"]["observation"]
        );
    }
    assert_eq!(base["gaps"], sem["gaps"]);
    for row in ["callers", "modules", "edges", "endpoints", "counters"] {
        assert_eq!(base["budgets"][row], sem["budgets"][row], "{row}");
    }
    assert!(
        sem["budgets"]["semantic_state"]["occupied"]
            .as_u64()
            .unwrap()
            > 0
    );
    eprintln!(
        "S1 overhead over {} edges ({} semantic calls fed): baseline {base_elapsed:?}, semantic {sem_elapsed:?}",
        spec.layout().len(),
        fed,
    );
}

/// Deterministic per-edge semantic script (D5): completed signs,
/// in-flight encrypts, failed Inits, and unauthorized feeds. Returns
/// the number of calls fed (2 + 2 + 1 + 1 per 4 edges).
fn feed_semantic_script(
    harness: &mut Harness,
    caller: CallerId,
    key: &ModuleKey,
    index: usize,
) -> u64 {
    let ts = 1000 + index as u64;
    match index % 4 {
        0 => {
            harness.observe_semantic(caller, key, init("C_SignInit", 7, RSA_PSS, ts));
            harness.observe_semantic(caller, key, op("C_Sign", 7, ts + 1));
            2
        }
        1 => {
            harness.observe_semantic(caller, key, init("C_EncryptInit", 7, AES_GCM, ts));
            harness.observe_semantic(caller, key, op("C_EncryptUpdate", 7, ts + 1));
            2
        }
        2 => {
            let failed = SemanticCall {
                rv: CkRv::OPERATION_ACTIVE.0,
                ..init("C_SignInit", 7, RSA_PSS, ts)
            };
            harness.observe_semantic(caller, key, failed);
            1
        }
        _ => {
            let mut unauthorized = init("C_SignInit", 7, RSA_PSS, ts);
            unauthorized.authorized = false;
            harness.observe_semantic(caller, key, unauthorized);
            1
        }
    }
}

/// The dashboard's compact `entries` form, derived from the JSON alone
/// (count plus `entries.coverage`): the number where it is a fact, `+`
/// on a lossy positive count, `?` where the count is unavailable.
fn json_entries_display(edge_json: &serde_json::Value) -> String {
    let count = edge_json["entries"]["count"].as_u64().unwrap();
    let coverage = &edge_json["entries"]["coverage"];
    // `lossy` is a boolean for counted coverage and null otherwise.
    let lossy = coverage["lossy"].as_bool().unwrap_or(false);
    match coverage["state"].as_str().unwrap() {
        "counted" if lossy && count > 0 => format!("{count}+"),
        "counted" if !lossy => count.to_string(),
        "watched_no_use" => count.to_string(),
        _ if count > 0 => count.to_string(),
        _ => "?".to_string(),
    }
}

// H2 reference inputs exercise the sealed registry consumer. They supply no
// evidence that a production adapter can mint these capabilities.
use crate::attach::capture::NativeDomainId;
use crate::discovery::caller_registry::instance_input::{
    self as instance, InstanceKey, InstanceLifecycle, InstanceReason,
};
use crate::discovery::instances::{
    CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route, RouterLimits,
    StableObservation,
};
use p11scope_ebpf_common::{ImageIdentity, InstanceStamp};

fn instance_router_ids(domain: NativeDomainId, count: usize) -> Vec<InstanceId> {
    let mut router = InstanceRouter::new(domain, RouterLimits::default());
    let ranges = (0..count)
        .map(|n| {
            let base = 0x7000_0000 + n as u64 * 0x10000;
            MapRange::new(base, base + 0x3000, 0, true)
        })
        .collect();
    router.observe_legacy(StableObservation {
        file_slot: 0,
        reading: EpochReading {
            cookie: 71,
            local: 1,
            global: 0,
            fault: 0,
            record_flags: 0,
            sticky: 0,
        },
        ranges,
        fence: 0,
    });
    (0..count)
        .map(|n| {
            let stamp = InstanceStamp {
                epoch: 1,
                file_slot_plus1: 1,
                flags: p11scope_ebpf_common::instance::STAMP_VALID,
                ..InstanceStamp::default()
            };
            match router.route(CallFacts {
                token: n as u64 + 1,
                domain,
                image: ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
                entry: stamp,
                ret: stamp,
                ip: EntryIp::new(0x7000_0000 + n as u64 * 0x10000 + 0x1000),
                attached_offset: Some(0x1000),
            }) {
                Route::Joined(id) => id,
                other => panic!("fixture must route a real instance: {other:?}"),
            }
        })
        .collect()
}

fn instance_key(domain: NativeDomainId, router: InstanceId, module: &ModuleKey) -> InstanceKey {
    instance::key(
        domain,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        router,
        module.clone(),
    )
}

fn instance_register(h: &mut Harness, key: &InstanceKey, caller: CallerId, ts: u64) {
    h.coordinator_mut()
        .registry_mut()
        .note_instance(instance::registration(key.clone(), caller, ts, None));
}
