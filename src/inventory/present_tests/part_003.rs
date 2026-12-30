use crate::discovery::caller_registry::EarlierCalls;

/// Calls before 100 are not counted.
const MISSED: EarlierCalls = EarlierCalls::Missing { before_ns: 100 };

/// Item 38: a watched edge whose mapping predates the watch discloses
/// the pre-watch window: calls before the watch started are not
/// counted. A program with nothing missing keeps the plain
/// covered-interval line.
#[test]
fn watched_no_use_with_pre_watch_mapping_discloses_window() {
    for (missing, expected) in [
        (
            true,
            "No entries observed during the covered interval; mapped before the \
             watch started, earlier calls are not counted",
        ),
        (false, "No entries observed during the covered interval"),
    ] {
        let harness = varied_harness();
        let mut presentation = capture_for(&harness, &harness.render());
        presentation.edges.truncate(1);
        let edge = &mut presentation.edges[0];
        edge.entry_count = 0;
        edge.entry_saturated = false;
        edge.coverage = UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: None,
        };
        edge.earlier_calls = missing.then_some(MISSED);
        let label = observation_label_at(&presentation.edges[0], presentation.ended_ns);
        assert_eq!(label, expected, "missing {missing}");
    }
}

/// F4 (11b): the verbose edge names the pre-watch window once, in the
/// observation: the coverage clause does not repeat it. A program with
/// nothing missing keeps the plain "no use" line.
#[test]
fn verbose_edge_names_pre_watch_window_once() {
    for discloses in [true, false] {
        let harness = varied_harness();
        let mut presentation = capture_for(&harness, &harness.render());
        presentation.edges.truncate(1);
        let edge = &mut presentation.edges[0];
        edge.entry_count = 0;
        edge.entry_saturated = false;
        edge.coverage = UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: None,
        };
        edge.earlier_calls = discloses.then_some(MISSED);
        let snapshot =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        let overview = snapshot
            .lines()
            .find(|line| line.starts_with("application "))
            .unwrap_or_else(|| panic!("missing overview:\n{snapshot}"));
        let coverage_part = overview
            .split("; coverage ")
            .nth(1)
            .unwrap_or_else(|| panic!("missing coverage clause:\n{overview}"));
        assert!(
            !coverage_part.contains("mapped before the watch"),
            "the coverage clause never repeats the window:\n{overview}"
        );
        let mentions = overview.matches("mapped before the watch").count();
        assert_eq!(
            mentions,
            usize::from(discloses),
            "the window is named exactly once:\n{overview}"
        );
    }
}

/// F4: concise module status names the pre-watch window, never a
/// bare "no use in the covered interval" when calls before the
/// watch were missed. A program with nothing missing keeps the
/// plain line.
#[test]
fn concise_module_status_names_pre_watch_window() {
    for discloses in [true, false] {
        let harness = varied_harness();
        let mut presentation = capture_for(&harness, &harness.render());
        presentation.edges.truncate(1);
        presentation.started_ns = 5_000_000_000;
        let edge = &mut presentation.edges[0];
        edge.entry_count = 0;
        edge.entry_saturated = false;
        edge.coverage = UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: None,
        };
        edge.earlier_calls = discloses.then_some(EarlierCalls::Missing {
            before_ns: 8_000_000_000,
        });
        let snapshot =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        let line = snapshot
            .lines()
            .find(|line| line.contains("mapped by 1 application"))
            .unwrap_or_else(|| panic!("missing concise module line:\n{snapshot}"));
        if discloses {
            assert!(
                line.contains("mapped before the watch started"),
                "concise names the window:\n{line}"
            );
            assert!(
                line.contains(
                    "earlier calls are not counted (all functions watched from 3.00s after the start)"
                ),
                "concise names the miss and until when:\n{line}"
            );
        } else {
            assert!(
                !line.contains("mapped before the watch"),
                "no window without a pre-watch mapping:\n{line}"
            );
        }
    }
}

/// F4: concise module status counts pre-watch mappings across the
/// group's edges, never a bare "no use in the covered interval" when
/// some mapping predates the watch.
#[test]
fn concise_module_status_counts_pre_watch_mappings_across_edges() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.edges.truncate(2);
    assert_eq!(presentation.edges.len(), 2);
    let module = presentation.edges[0].module;
    for edge in &mut presentation.edges {
        edge.module = module;
        edge.entry_count = 0;
        edge.entry_saturated = false;
        edge.coverage = UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: None,
        };
    }
    presentation.edges[0].earlier_calls = Some(MISSED);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let line = snapshot
        .lines()
        .find(|line| line.contains("predate the watch"))
        .unwrap_or_else(|| panic!("missing multi-edge pre-watch line:\n{snapshot}"));
    assert!(
        line.contains("1 of 2 mappings predate the watch"),
        "concise counts the pre-watch mappings:\n{line}"
    );
    assert!(
        line.contains("earlier calls are not counted"),
        "concise names the miss:\n{line}"
    );
}

/// A counted row names the calls missed before the watch in every text, once,
/// and only when the program was seen with the library before the probes were
/// set: a time before them is no proof, because it is when the pass began.
#[test]
fn counted_rows_name_the_calls_missed_before_the_watch() {
    const MISSING: &str = "mapped before the watch started, earlier calls are not counted";
    const MAYBE: &str = "calls before the watch started may be missing";
    for (earlier, named) in [
        (Some(MISSED), Some(MISSING)),
        (
            Some(EarlierCalls::MayBeMissing { before_ns: 100, in_watch: false }),
            Some(MAYBE),
        ),
        (None, None),
    ] {
        let harness = varied_harness();
        let mut presentation = capture_for(&harness, &harness.render());
        presentation.edges.truncate(1);
        let edge = &mut presentation.edges[0];
        edge.entry_count = 9;
        edge.entry_first_seen_ns = Some(210);
        edge.coverage = UseCoverage::Counted {
            since_ns: 210,
            lossy: false,
            pid_exit: false,
        };
        edge.earlier_calls = earlier;
        let edge = &presentation.edges[0];
        let line_of = |verbosity, start: &str| {
            let text = render_snapshot_with_verbosity(&presentation, verbosity);
            text.lines()
                .find(|line| line.contains(start))
                .unwrap_or_else(|| panic!("no line with {start:?}:\n{text}"))
                .to_string()
        };
        for told in [
            observation_label_at(edge, presentation.ended_ns),
            crate::inventory_dashboard::coverage_item(&presentation, edge),
            line_of(
                crate::cli::TextVerbosity::Concise,
                "mapped by 1 application",
            ),
            line_of(crate::cli::TextVerbosity::Verbose, "application "),
            line_of(crate::cli::TextVerbosity::Verbose, "edge "),
        ] {
            for sentence in [MISSING, MAYBE] {
                assert_eq!(
                    told.matches(sentence).count(),
                    usize::from(named == Some(sentence)),
                    "{earlier:?}: {told}"
                );
            }
            assert_eq!(told.contains("before the watch"), named.is_some(), "{told}");
        }
        let coverage = &crate::inventory::edge_json(edge)["entries"]["coverage"];
        for (field, sentence) in [
            ("uncounted_before_ns", MISSING),
            ("maybe_uncounted_before_ns", MAYBE),
        ] {
            assert_eq!(
                coverage[field].as_u64(),
                (named == Some(sentence)).then_some(100),
                "{field}: {coverage}"
            );
        }
    }
}
#[test]
fn snapshot_and_json_agree_on_identities_states_totals_and_gaps() {
    let harness = varied_harness();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let lines: Vec<&str> = snapshot.lines().collect();

    // Header totals match the document arrays + pass count.
    assert!(
        lines[0].starts_with("inventory workload ("),
        "header: {}",
        lines[0]
    );
    for (label, key) in [
        ("caller", "callers"),
        ("provider file", "modules"),
        ("edge", "edges"),
    ] {
        let count = document[key].as_array().unwrap().len();
        let plural = if count == 1 { "" } else { "s" };
        assert!(
            lines[0].contains(&format!("{count} {label}{plural}")),
            "header {label} count: {}",
            lines[0]
        );
    }
    let passes = document["observation"]["passes"].as_u64().unwrap();
    assert!(lines[0].contains(&format!("{passes} pass")), "{}", lines[0]);

    // Budgets line matches every budget row.
    let budgets = lines
        .iter()
        .find(|line| line.starts_with("budgets: "))
        .unwrap();
    assert!(budgets.starts_with("budgets: "), "{budgets}");
    for row in ["callers", "modules", "edges", "endpoints"] {
        let limit = document["budgets"][row]["limit"].as_u64().unwrap();
        let occupied = document["budgets"][row]["occupied"].as_u64().unwrap();
        let refused = document["budgets"][row]["refused"].as_u64().unwrap();
        assert!(
            budgets.contains(&format!("{row} {occupied}/{limit} refused {refused}")),
            "budgets {row}: {budgets}"
        );
    }
    assert!(
        budgets.contains(&format!(
            " | inventory_endpoints {}/{} refused {} | inventory_attach_modules {}/{} refused {} | ",
            document["budgets"]["inventory_endpoints"]["occupied"],
            document["budgets"]["inventory_endpoints"]["limit"],
            document["budgets"]["inventory_endpoints"]["refused"],
            document["budgets"]["inventory_attach_modules"]["occupied"],
            document["budgets"]["inventory_attach_modules"]["limit"],
            document["budgets"]["inventory_attach_modules"]["refused"],
        )),
        "budgets inventory_endpoints: {budgets}"
    );
    let resources = &document["budgets"]["instance_semantic_resources"];
    assert!(
        budgets.contains(&format!(
            " | semantic {}/{}B peak={} refused={} | open={} active={} pending={} detached={}",
            resources["charged_bytes"],
            resources["limit_bytes"],
            resources["peak_charged_bytes"],
            resources["refused"],
            resources["occupancy"]["open_bindings"],
            resources["occupancy"]["active_machines"],
            resources["occupancy"]["pending_calls"],
            resources["occupancy"]["detached_calls"],
        )),
        "shared semantic resource budget: {budgets}"
    );
    assert!(
        budgets.contains(&format!(
            "counters observed {} saturated {}",
            document["budgets"]["counters"]["observed_edges"],
            document["budgets"]["counters"]["saturated_edges"]
        )),
        "{budgets}"
    );
    assert!(
        budgets.contains(&format!(
            "semantic_state {} held {}/{} unknown {} refused {}",
            document["budgets"]["semantic_state"]["status"]
                .as_str()
                .unwrap(),
            document["budgets"]["semantic_state"]["occupied"],
            document["budgets"]["semantic_state"]["limit"],
            document["budgets"]["semantic_state"]["unknown_edges"],
            document["budgets"]["semantic_state"]["refused"],
        )),
        "{budgets}"
    );
    assert!(
        budgets.contains(&format!(
            "retained_history {}/{} suppressed {}",
            document["budgets"]["retained_history"]["retained"],
            document["budgets"]["retained_history"]["limit"],
            document["budgets"]["retained_history"]["suppressed"]
        )),
        "{budgets}"
    );

    // Caller identities + lifecycles.
    for caller in document["callers"].as_array().unwrap() {
        let id = caller["id"].as_str().unwrap();
        let line = lines
            .iter()
            .find(|line| line.starts_with(&format!("caller {id} ")))
            .unwrap_or_else(|| panic!("missing caller line for {id}:\n{snapshot}"));
        assert!(line.contains(&format!("pid {}", caller["pid"])), "{line}");
        assert!(
            line.contains(&format!("incarnation {}", caller["incarnation"])),
            "{line}"
        );
        assert!(
            line.contains(caller["lifecycle"].as_str().unwrap()),
            "{line}"
        );
    }

    // Module identities + lifecycle + admission.
    for module in document["modules"].as_array().unwrap() {
        let id = module["id"].as_str().unwrap();
        let line = lines
            .iter()
            .find(|line| line.starts_with(&format!("module {id} ")))
            .unwrap_or_else(|| panic!("missing module line for {id}:\n{snapshot}"));
        assert!(
            line.contains(module["lifecycle"].as_str().unwrap()),
            "{line}"
        );
        assert!(
            line.contains(module["admission"]["state"].as_str().unwrap()),
            "{line}"
        );
    }

    // Edge states: mapping, counts, observation, presence, capture,
    // activity, semantics — every edge, both forms.
    for edge_json in document["edges"].as_array().unwrap() {
        let caller = edge_json["caller"].as_str().unwrap();
        let module = edge_json["module"].as_str().unwrap();
        let line = lines
            .iter()
            .find(|line| line.starts_with(&format!("edge {caller} -> {module} ")))
            .unwrap_or_else(|| panic!("missing edge line {caller}->{module}:\n{snapshot}"));
        assert!(
            line.contains(&format!(
                "mapping {}",
                edge_json["mapping"]["state"].as_str().unwrap()
            )),
            "{line}"
        );
        assert!(
            line.contains(&format!("entries {}", edge_json["entries"]["count"])),
            "{line}"
        );
        assert!(
            line.contains(edge_json["entries"]["observation"].as_str().unwrap()),
            "{line}"
        );
        let edge_view = presentation
            .edges
            .iter()
            .find(|edge| edge.caller.label() == caller && edge.module.label() == module)
            .unwrap();
        assert!(
            line.contains(&format!("presence {}", edge_view.presence.label())),
            "{line}"
        );
        assert!(
            line.contains(&format!("capture {}", edge_view.capture.label())),
            "{line}"
        );
        // Coverage: the JSON state and the snapshot label render the
        // same view; the scan lane reads unknown with its reason.
        assert_eq!(
            edge_json["entries"]["coverage"]["state"],
            edge_view.coverage.state(),
            "{line}"
        );
        // New fields append at the line end; older fields keep their
        // positions.
        assert!(
            line.ends_with(&format!(
                " coverage {}",
                coverage_label_at(&edge_view.coverage, None, presentation.ended_ns)
            )),
            "{line}"
        );
        let reason = edge_json["entries"]["coverage"]["reason"].as_str().unwrap();
        assert!(
            reason == "scan_only" || reason == "not_admitted",
            "scan-lane coverage reason: {reason}"
        );
        assert!(
            line.contains(&format!("activity {}", edge_view.activity.label())),
            "{line}"
        );
        assert!(
            line.contains("unknown (semantic capture withheld)"),
            "{line}"
        );
        assert_eq!(
            edge_json["semantics"], "unknown (semantic capture withheld)",
            "JSON semantics for {caller}->{module}"
        );
    }

    // Gaps: same count, subjects, and budget triples.
    let gaps_json = document["gaps"].as_array().unwrap();
    let gap_lines: Vec<&&str> = lines
        .iter()
        .filter(|line| line.starts_with("gap ["))
        .collect();
    assert_eq!(gap_lines.len(), gaps_json.len(), "{snapshot}");
    for gap in gaps_json {
        let subject = gap["subject"].as_str().unwrap();
        let line = gap_lines
            .iter()
            .find(|line| line.contains(&format!("[{subject}]")))
            .unwrap_or_else(|| panic!("missing gap line for {subject}:\n{snapshot}"));
        assert!(line.contains(gap["reason"].as_str().unwrap()), "{line}");
        if gap["budget"].is_null() {
            assert!(!line.contains("(budget "), "{line}");
        } else {
            assert!(
                line.contains(&format!(
                    "(budget {}: limit {}, requested {})",
                    gap["budget"]["resource"].as_str().unwrap(),
                    gap["budget"]["limit"],
                    gap["budget"]["requested"]
                )),
                "{line}"
            );
        }
    }
    assert_eq!(
        document["gaps_suppressed"].as_u64().unwrap(),
        0,
        "varied fixture retains every gap"
    );
    assert!(
        !snapshot.contains("more gaps not shown:"),
        "no suppression marker without suppression:\n{snapshot}"
    );
}

#[test]
fn snapshot_is_deterministic_sorted_and_stable() {
    let harness = varied_harness();
    let document = harness.render();
    let first = render_snapshot(&capture_for(&harness, &document));
    let second = render_snapshot(&capture_for(&harness, &document));
    assert_eq!(first, second, "same fixture renders byte-identical");
    // Sorted identities: callers, modules, edges in label order.
    let caller_ids: Vec<&str> = first
        .lines()
        .filter(|line| line.starts_with("caller "))
        .map(|line| line.split_whitespace().nth(1).unwrap())
        .collect();
    let mut sorted = caller_ids.clone();
    sorted.sort();
    assert_eq!(caller_ids, sorted, "caller lines sorted");
    let module_ids: Vec<&str> = first
        .lines()
        .filter(|line| line.starts_with("module "))
        .map(|line| line.split_whitespace().nth(1).unwrap())
        .collect();
    let mut sorted = module_ids.clone();
    sorted.sort();
    assert_eq!(module_ids, sorted, "module lines sorted");
    // The legacy text entry points render through the same model.
    let legacy = render_text(harness.coordinator(), "workload", 0, harness.now_ns(), 99);
    assert!(
        legacy.starts_with("inventory workload (99 passes,"),
        "{legacy}"
    );
    let legacy_json = render_json(harness.coordinator(), "workload", 0, harness.now_ns(), 99);
    assert_eq!(legacy_json["observation"]["passes"], 99);
}

#[test]
fn mapping_columns_never_report_calls() {
    // A mapped-but-quiet edge is "mapped, quiet" with zero counts and
    // no last-seen — never "active".
    let harness = varied_harness();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let quiet_mapped: Vec<&EdgeView> = presentation
        .edges
        .iter()
        .filter(|edge| {
            edge.presence == Presence::Mapped
                && !matches!(
                    edge.activity,
                    Activity::RecentlyObserved | Activity::InFlight
                )
        })
        .collect();
    assert!(!quiet_mapped.is_empty(), "varied fixture has silent edges");
    for edge in quiet_mapped {
        assert_eq!(edge.entry_count, 0);
        let line = snapshot
            .lines()
            .find(|line| {
                line.starts_with(&format!(
                    "edge {} -> {} ",
                    edge.caller.label(),
                    edge.module.label()
                ))
            })
            .unwrap();
        assert!(!line.contains(", active"), "{line}");
    }
    // Unknown mapping lifecycles are covered by the coordinator's own
    // uncertain-state tests; here every snapshot mapping state is one
    // of the three registry labels.
    for line in snapshot.lines().filter(|line| line.starts_with("edge ")) {
        assert!(
            line.contains("mapping mapped")
                || line.contains("mapping ended")
                || line.contains("mapping uncertain"),
            "{line}"
        );
    }
}

/// One live caller (pid 73_000) mapping `modules` scale modules.
fn single_caller_harness(name: &'static str, modules: usize) -> (Harness, CallerId) {
    let mut harness = harness();
    let spec = ScaleSpec {
        name,
        callers: 1,
        modules,
        edges_per_caller: modules,
        endpoints_per_module: 4,
        first_pid: 73_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = harness.coordinator().adapter().live_id(73_000).unwrap();
    (harness, caller)
}

fn edge_line<'a>(snapshot: &'a str, edge: &EdgeView) -> &'a str {
    snapshot
        .lines()
        .find(|line| {
            line.starts_with(&format!(
                "edge {} -> {} ",
                edge.caller.label(),
                edge.module.label()
            ))
        })
        .unwrap()
}

#[test]
fn a_witnessed_edge_is_never_idle_in_any_output_even_after_exit() {
    let (mut harness, caller) = single_caller_harness("present-witness", 2);
    harness.advance(10_000);
    let now = harness.now_ns();
    harness
        .coordinator_mut()
        .registry_mut()
        .note_bound_witness(caller, vec![scale_key(0).clone()], now);
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let witnessed = &presentation.edges[0];
    assert_eq!(witnessed.coverage.state(), "witnessed");
    // Witnessed use is never quiet: "used (recency unknown)".
    assert_eq!(witnessed.activity, Activity::Used);
    assert_eq!(presentation.edges[1].activity, Activity::Uncovered);
    let entries = &document["edges"][0]["entries"];
    assert_eq!(entries["count"], 0);
    assert_eq!(
        entries["observation"],
        "unknown (count unavailable; use witnessed)"
    );
    assert_eq!(entries["coverage"]["state"], "witnessed");
    assert_eq!(entries["coverage"]["first_ns"], now);
    assert!(entries["coverage"]["since_ns"].is_null());
    assert!(
        entries["last_seen_ns"].is_null(),
        "no recency from a witness"
    );
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let line = edge_line(&snapshot, witnessed);
    assert!(line.contains("activity used (recency unknown)"), "{line}");
    assert!(!line.contains("activity quiet"), "{line}");
    let ago = crate::render::fmt_ns(Some(presentation.ended_ns.saturating_sub(now)));
    assert!(
        line.contains(&format!(
            "coverage used, count unavailable (first use {ago} ago)"
        )),
        "{line}"
    );
    assert_eq!(entries_display(witnessed), "?");
    // The caller exits: the edge ends, the witness stands, and the
    // activity still says used — never quiet, never erased.
    harness.source().kill(73_000);
    harness.advance(10);
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let witnessed = &presentation.edges[0];
    assert_eq!(witnessed.mapping, MappingState::Ended);
    assert_eq!(witnessed.coverage.state(), "witnessed");
    assert_eq!(witnessed.activity, Activity::Used);
    assert_eq!(
        document["edges"][0]["entries"]["coverage"]["state"],
        "witnessed"
    );
    // Exhaustively: whatever the mapping, a witnessed edge renders used
    // unless a counted recency or a live call outranks it.
    for mapping in [
        MappingState::Mapped,
        MappingState::Ended,
        MappingState::Uncertain,
    ] {
        let witnessed = UseCoverage::Witnessed { first_ns: 1 };
        assert_eq!(
            Activity::for_edge(mapping, false, false, &witnessed),
            Activity::Used
        );
    }
}

#[test]
fn partial_attach_renders_no_use_since_and_unknown_side_by_side() {
    let (mut harness, caller) = single_caller_harness("present-partial", 2);
    let now = harness.now_ns();
    let refused = refused_module_info(0);
    let refused_key = refused.key.clone();
    harness
        .coordinator_mut()
        .registry_mut()
        .note_mapping(caller, 73_000, refused, now);
    harness.commit();
    harness.advance(10);
    let since = harness.now_ns();
    {
        let registry = harness.coordinator_mut().registry_mut();
        registry.set_uncovered_reason(UnknownReason::NotAttached);
        registry.note_coverage(
            caller,
            &scale_key(0),
            CoverageNote::Watched { since_ns: since },
        );
        registry.note_coverage(
            caller,
            &refused_key,
            CoverageNote::Watched { since_ns: since },
        );
    }
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let by_path = |path: &str| {
        let module = document["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["paths"][0] == path)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let index = presentation
            .edges
            .iter()
            .position(|edge| edge.module.label() == module)
            .unwrap();
        (index, &presentation.edges[index])
    };
    let (attached_index, attached) = by_path("/scale/m0.so");
    let attached_json = &document["edges"][attached_index]["entries"];
    assert_eq!(attached_json["count"], 0);
    assert_eq!(attached_json["observation"], "observed");
    assert_eq!(attached_json["coverage"]["state"], "watched_no_use");
    assert_eq!(attached_json["coverage"]["since_ns"], since);
    assert!(
        edge_line(&snapshot, attached).contains(&format!(
            "coverage no use for the last {}",
            crate::render::fmt_ns(Some(presentation.ended_ns.saturating_sub(since)))
        )),
        "{snapshot}"
    );
    assert_eq!(entries_display(attached), "0");
    let (refused_index, refused) = by_path("/scale/refused0.so");
    let refused_json = &document["edges"][refused_index]["entries"];
    assert_eq!(refused_json["count"], 0);
    assert_eq!(refused_json["observation"], "unknown (not admitted)");
    assert_eq!(refused_json["coverage"]["state"], "unknown");
    assert_eq!(refused_json["coverage"]["reason"], "not_admitted");
    assert!(
        edge_line(&snapshot, refused).contains("coverage unknown (not admitted)"),
        "{snapshot}"
    );
    assert_eq!(entries_display(refused), "?");
    let (other_index, other) = by_path("/scale/m1.so");
    assert_eq!(
        document["edges"][other_index]["entries"]["coverage"]["reason"],
        "not_attached"
    );
    assert!(
        edge_line(&snapshot, other).contains("coverage unknown (not attached)"),
        "{snapshot}"
    );
    assert_eq!(
        document["observation"]["usage_feed"], true,
        "derived summary"
    );
}

#[test]
fn a_module_admitted_after_a_first_refusal_never_reads_refused() {
    // I2 through the presentation: the first pass refused the module,
    // the attach set admitted it later; every output reads admitted,
    // the capture state is no longer refused, and the change is kept.
    let (mut harness, caller) = single_caller_harness("present-i2", 1);
    let now = harness.now_ns();
    let refused = refused_module_info(5);
    let key = refused.key.clone();
    harness
        .coordinator_mut()
        .registry_mut()
        .note_mapping(caller, 73_000, refused.clone(), now);
    harness.commit();
    let presentation = capture_for(&harness, &harness.render());
    assert!(
        presentation
            .edges
            .iter()
            .any(|edge| edge.capture == Capture::Refused)
    );
    harness.advance(10);
    let later = harness.now_ns();
    let admitted = ModuleInfo {
        admission: AdmissionState::Admitted,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(544),
        admission_reasons: Vec::new(),
        ..refused
    };
    harness
        .coordinator_mut()
        .registry_mut()
        .note_mapping(caller, 73_000, admitted, later);
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let module_id = harness
        .coordinator()
        .registry()
        .module_id_for(&key)
        .unwrap();
    let module_json = document["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["id"] == module_id.label())
        .unwrap();
    assert_eq!(module_json["admission"]["state"], "admitted");
    assert_eq!(module_json["admission"]["endpoints"], 544);
    assert_eq!(
        module_json["admission"]["history"],
        serde_json::json!([{"from": "refused", "to": "admitted", "at_ns": later}])
    );
    assert!(
        presentation
            .edges
            .iter()
            .all(|edge| edge.capture != Capture::Refused),
        "an instrumented module never reads refused"
    );
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let ago = crate::render::fmt_ns(Some(presentation.ended_ns.saturating_sub(later)));
    assert!(
        snapshot.contains(&format!(
            "({}) admission history refused->admitted@{ago} ago",
            "admitted"
        )),
        "{snapshot}"
    );
    assert!(
        document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|gap| gap["subject"] == "module admission changed"),
        "{document}"
    );
}

#[test]
fn budgets_carry_the_inventory_attach_set_endpoints() {
    let harness = varied_harness();
    let document = harness.render();
    let row = &document["budgets"]["inventory_endpoints"];
    assert_eq!(row["limit"], 32768, "the coordinator's Inventory budget");
    assert_eq!(
        row["occupied"],
        harness.coordinator().attach_set().len(),
        "occupancy is the attach set's endpoint count"
    );
    let presentation = capture_for(&harness, &document);
    assert_eq!(presentation.budgets.inventory_endpoints_limit, 32768);
    assert_eq!(document["budgets"]["inventory_endpoints"]["refused"], 0);
    assert_eq!(
        document["budgets"]["inventory_attach_modules"],
        serde_json::json!({"limit": 32768, "occupied": 0, "refused": 0})
    );
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let budgets = snapshot
        .lines()
        .find(|line| line.starts_with("budgets: "))
        .unwrap();
    assert!(
        budgets.contains(
            " | inventory_endpoints 0/32768 refused 0 | inventory_attach_modules 0/32768 refused 0 | "
        ),
        "{budgets}"
    );
    assert!(
        budgets.contains(" | semantic 1048896/167772160B peak=1049056 refused=0 | "),
        "{budgets}"
    );
    assert!(budgets.ends_with(
        "open=0 active=0 pending=0 detached=0 mechanisms=0 categories=0 functions=0 function_bytes=0 function_capacity=0 returns=0 async_bytes=0 async_capacity=0 origins=0 origin_elements=0 origin_capacity=0"
    ), "{budgets}");
}

#[test]
fn snapshot_gap_lines_escape_target_controlled_control_characters() {
    // DR-11: gap subjects and reasons carry target-controlled strings
    // (paths, error text). The pager snapshot escapes them like every
    // other field; the JSON keeps them verbatim.
    let (mut harness, _caller) = single_caller_harness("present-gap-escape", 1);
    let hostile_subject = "/tmp/evil\u{1b}[2J\u{1b}]0;owned\u{7}.so";
    let hostile_reason = "unreadable\r\nfake line\u{9b}31m";
    for budget in [
        None,
        Some(crate::discovery::caller_registry::BudgetRefusal {
            resource: "callers",
            limit: 1,
            requested: 2,
        }),
    ] {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(4242),
                subject: hostile_subject.into(),
                reason: hostile_reason.into(),
                budget,
                units: None,
            });
    }
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for raw in ['\u{1b}', '\u{7}', '\r', '\u{9b}'] {
        assert!(
            !snapshot.contains(raw),
            "raw {raw:?} in snapshot:\n{snapshot:?}"
        );
    }
    let gap_lines: Vec<&str> = snapshot
        .lines()
        .filter(|line| line.starts_with("gap ["))
        .collect();
    assert_eq!(
        gap_lines.len(),
        2,
        "one line per gap, no injected line:\n{snapshot}"
    );
    let subject = crate::render::escape_controls(hostile_subject).into_owned();
    let reason = crate::render::escape_controls(hostile_reason).into_owned();
    assert_eq!(gap_lines[0], format!("gap [{subject}] {reason}"));
    assert_eq!(
        gap_lines[1],
        format!("gap [{subject}] {reason} (budget callers: limit 1, requested 2)")
    );
    assert!(!snapshot.contains("\nfake line"), "{snapshot:?}");
    // JSON is unaffected: the verbatim strings, escaped by JSON itself.
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == hostile_subject && gap["reason"] == hostile_reason)
    );
}

/// The coverage line and the sentence about calls before the hooks, for the two
/// facts: a library mapped before the watch is told and costs nothing, one that
/// a program had before its hooks were set makes the report partial.
#[test]
fn calls_before_the_hooks_reach_the_verdict_and_the_sentence() {
    for (earlier, word, sentence) in [
        (MISSED, "coverage: complete", "Mapped before the watch started"),
        (
            EarlierCalls::BeforeHooks { before_ns: 100 },
            "coverage: partial - a library was used before it was hooked",
            "A program could use this library before all its functions were hooked",
        ),
    ] {
        let harness = varied_harness();
        let mut presentation = capture_for(&harness, &harness.render());
        presentation.gaps.clear();
        presentation.gaps_suppressed = 0;
        presentation.pending_aggregate_loss = 0;
        presentation.provider_observations = None;
        presentation.budgets = Default::default();
        presentation.edges.truncate(1);
        presentation.edges[0].earlier_calls = Some(earlier);
        let text = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        assert!(text.contains(word), "{earlier:?}\n{text}");
        assert!(text.contains(sentence), "{earlier:?}\n{text}");
    }
}
