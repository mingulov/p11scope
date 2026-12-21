
/// Verbose Details renders identical per-object gaps one line each:
/// the size fold is retired with the size wording, so no process count
/// is appended. Pins the real per-object allowance wording. JSON keeps
/// every row.
#[test]
fn verbose_details_renders_identical_size_gaps_unfolded() {
    let (mut harness, _caller) = single_caller_harness("present-size-fold", 1);
    let reason = crate::discovery::scan::PER_OBJECT_ALLOWANCE_REASON;
    for pid in [1001u32, 1002, 1003] {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(pid),
                subject: "/opt/google/chrome/chrome".into(),
                reason: reason.into(),
                budget: None,
                units: None,
            });
    }
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let gap_lines: Vec<&str> = snapshot
        .lines()
        .filter(|line| line.starts_with("gap ["))
        .collect();
    let expected = format!("gap [/opt/google/chrome/chrome] {reason}");
    assert_eq!(
        gap_lines,
        vec![expected.as_str(), expected.as_str(), expected.as_str()],
        "three unfolded lines, never a folded count:\n{snapshot}"
    );
    assert!(!snapshot.contains("processes)"), "{snapshot}");
    // JSON keeps every row.
    assert_eq!(document["gaps"].as_array().unwrap().len(), 3);
}

/// The Details fold is exact: a lone per-object gap renders bare (no
/// count suffix), and identical non-size rows never fold. Pins the real
/// per-object allowance wording for the lone row.
#[test]
fn verbose_details_fold_leaves_lone_and_non_size_gaps_alone() {
    let (mut harness, _caller) = single_caller_harness("present-size-nofold", 1);
    let reason = crate::discovery::scan::PER_OBJECT_ALLOWANCE_REASON;
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(1001),
            subject: "/opt/big.so".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
    for pid in [1002u32, 1003] {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(pid),
                subject: "/opt/other.so".into(),
                reason: "some other refusal".into(),
                budget: None,
                units: None,
            });
    }
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let gap_lines: Vec<&str> = snapshot
        .lines()
        .filter(|line| line.starts_with("gap ["))
        .collect();
    let lone = format!("gap [/opt/big.so] {reason}");
    assert_eq!(
        gap_lines,
        vec![
            lone.as_str(),
            "gap [/opt/other.so] some other refusal",
            "gap [/opt/other.so] some other refusal",
        ],
        "{snapshot}"
    );
}

/// The Details fold skips budget rows: identical per-object gaps carrying
/// a budget refusal render one unfolded line each with the budget suffix,
/// never a folded process count. Pins the real per-object wording.
#[test]
fn verbose_details_fold_leaves_budgeted_size_gaps_unfolded() {
    let (mut harness, _caller) = single_caller_harness("present-size-budget-nofold", 1);
    let reason = crate::discovery::scan::PER_OBJECT_ALLOWANCE_REASON;
    for pid in [1001u32, 1002] {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(pid),
                subject: "/opt/big.so".into(),
                reason: reason.into(),
                budget: Some(crate::discovery::caller_registry::BudgetRefusal {
                    resource: "callers",
                    limit: 1,
                    requested: 2,
                }),
                units: None,
            });
    }
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let gap_lines: Vec<&str> = snapshot
        .lines()
        .filter(|line| line.starts_with("gap ["))
        .collect();
    let expected = format!("gap [/opt/big.so] {reason} (budget callers: limit 1, requested 2)");
    assert_eq!(
        gap_lines,
        vec![expected.as_str(), expected.as_str()],
        "two unfolded budget lines, never a folded count:\n{snapshot}"
    );
    assert!(!snapshot.contains("processes)"), "{snapshot}");
    // JSON keeps every row: the fold exclusion is text-only.
    assert_eq!(document["gaps"].as_array().unwrap().len(), 2);
}

#[test]
fn snapshot_merged_rearm_gap_row_shows_its_repeat_count() {
    // Merged re-arm continuations render once with their count, so
    // text cannot hide N interruptions behind one line; other
    // repeated rows keep their single-line shape.
    let (mut harness, _caller) = single_caller_harness("present-rearm-count", 1);
    let rearm = RegistryGap {
        caller: None,
        module: None,
        pid: None,
        subject: crate::inventory_semantics::RUNNING_REARM_SUBJECT.into(),
        reason: "semantic_unavailable; processes already running keep exact call counts but lose per-key rows for the rest of the run; processes started later are tracked".into(),
        budget: None,
        units: None,
    };
    for _ in 0..5 {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(rearm.clone());
    }
    let other = RegistryGap {
        subject: "fixture repeated row".into(),
        reason: "the same row twice".into(),
        ..rearm.clone()
    };
    for _ in 0..2 {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(other.clone());
    }
    harness.commit();
    let document = harness.render();
    let gaps = document["gaps"].as_array().unwrap();
    let row = gaps
        .iter()
        .find(|gap| gap["subject"] == crate::inventory_semantics::RUNNING_REARM_SUBJECT)
        .expect("the re-arm row publishes");
    assert_eq!(row["repeats"], 5, "JSON carries the merged count");
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let gap_lines: Vec<&str> = snapshot
        .lines()
        .filter(|line| line.starts_with("gap ["))
        .collect();
    assert_eq!(gap_lines.len(), 2, "one line per merged row:\n{snapshot}");
    let rearm_line = gap_lines
        .iter()
        .find(|line| line.contains(crate::inventory_semantics::RUNNING_REARM_SUBJECT))
        .expect("the re-arm row renders");
    assert!(
        rearm_line.ends_with("(5 times)"),
        "the re-arm row shows its count: {rearm_line}"
    );
    let other_line = gap_lines
        .iter()
        .find(|line| line.contains("fixture repeated row"))
        .expect("the other row renders");
    assert!(
        !other_line.contains("times)"),
        "other repeated rows keep their shape: {other_line}"
    );
}

#[test]
fn json_carries_joint_audit_subjects_only_when_observed() {
    // The additive key is omitted when the run observed nothing and
    // carries the four counters otherwise.
    let (mut harness, _caller) = single_caller_harness("present-audit-subjects", 1);
    harness.commit();
    let document = harness.render();
    assert!(
        document.get("joint_audit_subjects").is_none(),
        "omitted when unobserved"
    );
    let mut presentation = capture_for(&harness, &document);
    presentation.joint_audit_subjects = Some(
        crate::discovery::engine::inventory_coordinator::JointAuditSubjectDiagnosis {
            marks: 7,
            audits: 11,
            refusals_before_first_rearm: 3,
            refusals_after_first_rearm: 5,
        },
    );
    let observed = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(
        observed["joint_audit_subjects"],
        serde_json::json!({
            "marks": 7,
            "audits": 11,
            "refusals_before_first_rearm": 3,
            "refusals_after_first_rearm": 5,
        })
    );
}

#[test]
fn uncovered_edges_read_neither_idle_nor_armed() {
    // I3 (review): quiet is a fact only under a loss-free count or a
    // watch; armed only where usage is actually covered. Every other
    // live edge reads an explicit unknown activity and a capture state
    // that says why (scan only, or coverage lost with the reason in
    // `entries.coverage`).
    let (mut harness, caller) = single_caller_harness("present-uncovered", 6);
    harness.advance(10_000_000_000);
    let now = harness.now_ns();
    let refused = refused_module_info(9);
    let refused_key = refused.key.clone();
    {
        let registry = harness.coordinator_mut().registry_mut();
        registry.note_mapping(caller, 73_000, refused, now);
        // m0 scan only (no note). m1 watched. m2 counted, loss-free and
        // old. m3 counted, then lossy. m4 attach failed. m5 witnessed.
        registry.note_coverage(
            caller,
            &scale_key(1),
            CoverageNote::Watched { since_ns: 10 },
        );
        registry.note_coverage(
            caller,
            &scale_key(3),
            CoverageNote::Counted { since_ns: 10 },
        );
        registry.note_coverage(
            caller,
            &scale_key(4),
            CoverageNote::Unknown(UnknownReason::AttachFailed),
        );
        registry.note_witness(caller, &scale_key(5), 30);
    }
    harness.commit();
    harness
        .coordinator_mut()
        .registry_mut()
        .note_capture_loss("EVENTS ring lost 2 records".into());
    harness.commit();
    // m2: a counting feed that started after the loss: loss-free, old.
    {
        let registry = harness.coordinator_mut().registry_mut();
        registry.note_coverage(
            caller,
            &scale_key(2),
            CoverageNote::Counted { since_ns: 10 },
        );
        registry.observe_entries(caller, &scale_key(2), 2, 20);
    }
    harness.commit();
    // One more pass without counts: per-pass activity clears the rise,
    // so the old counted edge reads quiet.
    harness.commit();
    let document = harness.render();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 0, now, 3);
    let view = |key: &ModuleKey| {
        let id = harness.coordinator().registry().module_id_for(key).unwrap();
        presentation
            .edges
            .iter()
            .find(|edge| edge.module == id)
            .unwrap()
            .clone()
    };
    let expect = [
        (scale_key(0), Capture::ScanOnly, Activity::Uncovered),
        (scale_key(1), Capture::Armed, Activity::Quiet),
        (scale_key(2), Capture::Armed, Activity::Quiet),
        (scale_key(3), Capture::Armed, Activity::Lossy),
        (scale_key(4), Capture::CoverageLost, Activity::Uncovered),
        (scale_key(5), Capture::Armed, Activity::Used),
        (refused_key, Capture::Refused, Activity::Uncovered),
    ];
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for (key, capture, activity) in expect {
        let edge = view(&key);
        assert_eq!(
            (edge.capture, edge.activity),
            (capture, activity),
            "{key:?}: {:?}",
            edge.coverage
        );
        let line = edge_line(&snapshot, &edge);
        assert!(
            line.contains(&format!(
                "capture {} activity {} ",
                capture.label(),
                activity.label()
            )),
            "{line}"
        );
    }
    // The attach failure's reason rides in the coverage, in every form.
    let failed = view(&scale_key(4));
    assert!(
        edge_line(&snapshot, &failed).ends_with("coverage unknown (attach failed)"),
        "{snapshot}"
    );
    let failed_json = document["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|edge| edge["module"] == failed.module.label())
        .unwrap();
    assert_eq!(
        failed_json["entries"]["coverage"]["reason"],
        "attach_failed"
    );
    assert!(failed_json["entries"]["coverage"]["lossy"].is_null());
    // `lossy` is a boolean exactly for counted coverage.
    let lossy_json = document["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|edge| edge["module"] == view(&scale_key(3)).module.label())
        .unwrap();
    assert_eq!(lossy_json["entries"]["coverage"]["lossy"], true);
}

// F3-06 doc-accuracy pin (round-2 F2-07): `docs/schema/inventory-events-v1.md`
// states the per-pass `recently observed` precedence exception (an in-flight
// edge, or one with active operations, reads `operation initialized /
// in flight` over a rise — production `Activity::for_edge`) and the
// `last_seen_ns` correction (records and the snapshot DO carry
// `entries.last_seen_ns`, serialized by `edge_json` verbatim into
// `edge_observed` payloads — only the dashboard's trailing 5 s window
// over it is display-only). Either old sentence returning fails the pin.
#[test]
fn event_doc_pins_activity_precedence_and_last_seen_presence() {
    const DOC: &str = include_str!("../../../docs/schema/inventory-events-v1.md");
    let counted = UseCoverage::Counted {
        since_ns: 7,
        lossy: false,
        pid_exit: false,
    };
    assert_eq!(
        Activity::for_edge(MappingState::Mapped, true, true, false, &counted),
        Activity::InFlight,
        "in-flight takes precedence over a rise"
    );
    assert_eq!(
        Activity::for_edge(MappingState::Mapped, false, true, true, &counted),
        Activity::InFlight,
        "active operations take precedence over a rise"
    );
    assert_eq!(Activity::RecentlyObserved.label(), "recently observed");
    assert!(
        DOC.contains("take precedence") && DOC.contains("over a rise"),
        "the precedence exception is stated"
    );
    assert!(
        !DOC.contains("`recently observed` iff"),
        "the old unconditional `iff` must not return"
    );
    assert!(
        DOC.contains("do carry `entries.last_seen_ns`")
            && DOC.contains("display-only, never the recorded signal"),
        "the `last_seen_ns` display-only correction is stated"
    );
    assert!(
        !DOC.contains("never appears in records or the snapshot"),
        "the old `never appears` claim must not return"
    );
}

// v070-event-stdout pins: `docs/schema/inventory-events-v1.md` states the
// `--event-log -` stdout transport (same lines, no rotation, bounded
// shed with counters, summary to stderr) and the additive `totals`
// kind (`--event-interval`) with its `stdout_lost` accounting.
#[test]
fn event_doc_pins_stdout_transport_and_totals_kind() {
    const DOC: &str = include_str!("../../../docs/schema/inventory-events-v1.md");
    assert!(
        DOC.contains("`--event-log -` streams")
            && DOC.contains("never rotated")
            && DOC.contains("shed with counters"),
        "the stdout transport contract is stated"
    );
    assert!(
        DOC.contains("the text summary moves to stderr"),
        "the stdout ownership rule is stated"
    );
    assert!(
        DOC.contains("`totals`")
            && DOC.contains("`--event-interval`")
            && DOC.contains("`stdout_lost`"),
        "the additive totals kind and its loss accounting are stated"
    );
    assert!(
        DOC.contains("phase-locked to actual emissions"),
        "the no-burst cadence rule is stated"
    );
    // A shed that leaves a partial line is repaired with a newline,
    // so the delivered head is a fragment line that does not parse
    // as JSON: consumers must skip such lines.
    assert!(
        DOC.contains("does not parse as JSON")
            && DOC.contains("shed fragment")
            && DOC.contains("skip it"),
        "the shed-fragment skip rule is stated"
    );
    const USAGE: &str = include_str!("../../../docs/usage.md");
    assert!(
        USAGE.contains("does not parse as JSON")
            && USAGE.contains("shed fragment")
            && USAGE.contains("skip it"),
        "usage states the shed-fragment skip rule"
    );
}

#[test]
fn f7_snapshot_baseline_preserves_interleaved_children() {
    // Catch a renderer that attaches children to the wrong physical pair,
    // reorders them, or drops unknown, retired, saturated or loss evidence.
    use crate::discovery::caller_registry::instance_input::{
        InstanceLifecycle, RegistryInstanceId,
    };

    let mut harness = harness();
    harness.stage_scale(&ScaleSpec {
        name: "f7-snapshot-baseline",
        callers: 2,
        modules: 2,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 70_000,
    });
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "f7", 100, 200, 1);
    for (index, caller) in presentation.callers.iter_mut().enumerate() {
        caller.incarnation = 0;
        caller.exe.as_mut().unwrap().path = Some(format!("/usr/bin/f7-app{index}"));
    }
    for module in &mut presentation.modules {
        module.admission_history.clear();
    }
    for (edge, count) in presentation.edges.iter_mut().zip([34, 55]) {
        edge.entry_count = count;
        edge.entry_observation = "observed";
        edge.coverage = UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false,
        };
        edge.capture = Capture::Armed;
        edge.activity = Activity::Used;
    }
    for (id, pair, state, returns, saturated, historical, lossy, reasons) in [
        (
            2,
            0,
            InstanceLifecycle::Observed,
            Some(3),
            false,
            0,
            false,
            vec![],
        ),
        (
            7,
            1,
            InstanceLifecycle::Uncertain,
            None,
            false,
            0,
            true,
            vec!["semantic_loss"],
        ),
        (
            11,
            0,
            InstanceLifecycle::Retired,
            Some(5),
            true,
            1,
            true,
            vec!["instance_retired", "semantic_loss"],
        ),
        (
            4095,
            1,
            InstanceLifecycle::Observed,
            Some(0),
            false,
            0,
            false,
            vec![],
        ),
    ] {
        let edge = &presentation.edges[pair];
        let instance = RegistryInstanceId::from_raw(id);
        presentation.instances.push(InstanceView {
            id: instance,
            caller: edge.caller,
            module: edge.module,
            state,
            reason: None,
            first_seen_ns: 100,
            last_seen_ns: 200,
        });
        presentation.semantic_edges.push(InstanceSemanticView {
            instance,
            caller: edge.caller,
            module: edge.module,
            api_returns: returns,
            saturated,
            historical_only_returns: historical,
            semantics: EdgeSemanticsView {
                label: if returns.is_none() {
                    "unknown (no calls observed)"
                } else {
                    "unknown (no operation evidence)"
                },
                mechanisms: Vec::new(),
                operations: None,
            },
            lossy,
            reasons,
        });
    }
    presentation.gaps = vec![GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "fixture scope".into(),
        reason: "semantic state refused".into(),
        budget: Some(BudgetRefusal {
            resource: "semantic_state",
            limit: 4,
            requested: 5,
        }),
        repeats: 1,
    }];
    // Give this renderer-only fixture explicit small budget inputs, rather
    // than coupling its expected bytes to changing production default limits.
    let budgets = &mut presentation.budgets;
    budgets.callers_limit = 2;
    budgets.modules_limit = 2;
    budgets.edges_limit = 2;
    budgets.endpoints_limit = 8;
    budgets.counters_observed = 2;
    budgets.semantic_limit = 4;
    budgets.semantic_refused = 1;
    budgets.instances_occupied = 4;
    budgets.instance_semantic_unknown_edges = 4;
    budgets.retained_limit = 4;
    budgets.retained = 1;
    budgets.inventory_endpoints_limit = 8;
    budgets.inventory_modules_limit = 2;
    budgets.instance_semantic_resources = SemanticResourceView {
        charges: SemanticResourceSnapshot {
            limit_bytes: 4096,
            charged_bytes: 128,
            peak_charged_bytes: 256,
            refused: 1,
        },
        occupancy: S1Occupancy::default(),
    };

    presentation.render_index =
        PresentationRenderIndex::build(&presentation.instances, &presentation.semantic_edges);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert_eq!(
        snapshot,
        concat!(
            "inventory f7 (1 pass, 2 callers, 2 provider files, 2 edges)\n",
            "coverage: partial - 1 gap\n",
            "key operations: not available - per-key tracking never started, so no key can be named yet (reason: bootstrap_unavailable)\n",
            "application f7-app0 [c0 pid 70000 incarnation 0] -> module /scale/m0.so [m0]: At least 34 entries observed\n",
            "application f7-app1 [c1 pid 70001 incarnation 0] -> module /scale/m1.so [m1]: At least 55 entries observed\n",
            "Details: retained paths, identities, states and coverage follow.\n",
            "budgets: callers 2/2 refused 0 retired 0 with_calls 0 late 0 | modules 2/2 refused 0 | edges 2/2 refused 0 folded 0 entries 0 | endpoints 8/8 refused 0 | counters observed 2 saturated 0 | semantic_state withheld held 0/4 unknown 2 refused 1 | retained_history 1/4 suppressed 0 | inventory_endpoints 0/8 refused 0 | inventory_attach_modules 0/2 refused 0 | native_departed pair_rows 0 pair_base 0 pair_overflow 0 exec_overflow 0 | departed_use mech_overflow 0 identities_dropped 0 | semantic 128/4096B peak=256 refused=1 | open=0 active=0 pending=0 detached=0 mechanisms=0 categories=0 functions=0 function_bytes=0 function_capacity=0 returns=0 async_bytes=0 async_capacity=0 origins=0 origin_elements=0 origin_capacity=0\n",
            "caller c0 pid 70000 incarnation 0 mapped (/usr/bin/f7-app0)\n",
            "caller c1 pid 70001 incarnation 0 mapped (/usr/bin/f7-app1)\n",
            "module m0 /scale/m0.so mapped (admitted)\n",
            "module m1 /scale/m1.so mapped (admitted)\n",
            "edge c0 -> m0 mapping mapped entries 34 (observed) presence mapped capture armed activity used (recency unknown) semantics unknown (semantic capture withheld) coverage counted exactly for the last 100ns\n",
            "  instance i2 observed api_returns=3 historical_only_returns=0 semantics unknown (no operation evidence) coverage lossy=false reasons=[]\n",
            "  instance i11 retired api_returns=5 (saturated) historical_only_returns=1 semantics unknown (no operation evidence) coverage lossy=true reasons=[instance_retired,semantic_loss]\n",
            "edge c1 -> m1 mapping mapped entries 55 (observed) presence mapped capture armed activity used (recency unknown) semantics unknown (semantic capture withheld) coverage counted exactly for the last 100ns\n",
            "  instance i7 uncertain api_returns=unknown historical_only_returns=0 semantics unknown (no calls observed) coverage lossy=true reasons=[semantic_loss]\n",
            "  instance i4095 observed api_returns=0 historical_only_returns=0 semantics unknown (no operation evidence) coverage lossy=false reasons=[]\n",
            "gap [fixture scope] semantic state refused (budget semantic_state: limit 4, requested 5)\n",
        )
    );
    assert_eq!(snapshot.matches("entries 34 (").count(), 1);
    assert_eq!(snapshot.matches("entries 55 (").count(), 1);
}

/// `--quiet` keeps the summary head (header, coverage, key operations,
/// every application edge) and drops the limits line, the hint and
/// everything from `Details:` on.
#[test]
fn quiet_summary_keeps_the_head_and_drops_details() {
    let harness = varied_harness();
    let presentation = capture_for(&harness, &harness.render());
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("Details: retained paths"), "{verbose}");
    assert!(verbose.contains("application "), "{verbose}");
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let summary = render_snapshot_summary(&presentation);
    let head: String = concise
        .lines()
        .take_while(|line| !line.starts_with("limits:"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(summary, head);
    assert!(summary.contains("application "), "{summary}");
}

/// Empty edges under `--quiet`: the absence line stands alone.
#[test]
fn quiet_summary_on_empty_edges_keeps_the_absence_line() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.edges.clear();
    let summary = render_snapshot_summary(&presentation);
    assert!(
        summary.contains("No application/module associations observed"),
        "{summary}"
    );
    assert!(!summary.contains("Details:"), "{summary}");
}

/// Nested-forwarding inventory twin: a closure-array forwarding layer
/// whose entries each contain one provider entry on the same thread.
/// Provider edges are the logical totals; the forwarding layer is
/// stated separately per layer in text, and JSON keeps both layers
/// explicitly labelled with `layer_totals`.
#[test]
fn forwarding_layer_entries_count_separately_with_per_layer_split() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    for module in &mut presentation.modules {
        if module.admission == AdmissionState::Refused {
            module.admission = AdmissionState::Admitted;
        }
    }
    assert!(
        presentation.modules.len() >= 2,
        "the twin needs two modules: {}",
        presentation.modules.len()
    );
    presentation.modules[0].paths = vec!["/opt/libforward.so".into()];
    presentation.modules[0].admission_class = Some("closure_array".into());
    presentation.modules[1].paths = vec!["/opt/libbackend.so".into()];
    presentation.modules[1].admission_class = Some("exact".into());
    let fwd_id = presentation.modules[0].id;
    let prov_id = presentation.modules[1].id;
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id)
        .expect("a forwarding edge")
        .entry_count = 500;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == prov_id)
        .expect("a provider edge")
        .entry_count = 744;
    let summary = render_snapshot_summary(&presentation);
    assert!(
        summary.contains("Forwarding-layer entries counted separately"),
        "forwarding split stated in plain words: {summary}"
    );
    assert!(
        summary.contains("/opt/libforward.so") && summary.contains("500"),
        "forwarding layer shown per layer: {summary}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let modules = document["modules"].as_array().unwrap();
    let fwd_json = modules
        .iter()
        .find(|module| module["id"] == fwd_id.label())
        .expect("forwarding module JSON");
    assert_eq!(fwd_json["admission"]["class"], "closure_array");
    assert_eq!(document["layer_totals"]["logical_entries"], 744);
    assert_eq!(document["layer_totals"]["forwarding_entries"], 500);
    // Negative control: without the closure class the same entries read
    // as logical and the forwarding line is gone.
    presentation.modules[0].admission_class = Some("exact".into());
    let plain = render_snapshot_summary(&presentation);
    assert!(
        !plain.contains("Forwarding-layer entries counted separately"),
        "no forwarding line without a forwarding layer: {plain}"
    );
    let plain_json = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(plain_json["layer_totals"]["logical_entries"], 1244);
    assert_eq!(plain_json["layer_totals"]["forwarding_entries"], 0);
}

/// Declared-forwarding inventory twin: a single-table shim (pkcs11-spy
/// shape — corroborated, never a closure array) the operator named with
/// `--forwarding-module` splits exactly like a closure layer under the
/// same per-caller gates.
#[test]
fn declared_forwarding_edges_count_separately() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    for module in &mut presentation.modules {
        if module.admission == AdmissionState::Refused {
            module.admission = AdmissionState::Admitted;
        }
    }
    assert!(
        presentation.modules.len() >= 2,
        "the twin needs two modules: {}",
        presentation.modules.len()
    );
    presentation.modules[0].paths = vec!["/opt/libshim.so".into()];
    presentation.modules[0].admission_class = Some("exact".into());
    presentation.modules[0].operator_forwarding = true;
    presentation.modules[1].paths = vec!["/opt/libbackend.so".into()];
    presentation.modules[1].admission_class = Some("exact".into());
    let fwd_id = presentation.modules[0].id;
    let prov_id = presentation.modules[1].id;
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id)
        .expect("a forwarding edge")
        .entry_count = 500;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == prov_id)
        .expect("a provider edge")
        .entry_count = 744;
    let summary = render_snapshot_summary(&presentation);
    assert!(
        summary.contains("Forwarding-layer entries counted separately"),
        "forwarding split stated in plain words: {summary}"
    );
    assert!(
        summary.contains("/opt/libshim.so") && summary.contains("500"),
        "declared layer shown per layer: {summary}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(document["layer_totals"]["logical_entries"], 744);
    assert_eq!(document["layer_totals"]["forwarding_entries"], 500);
    // Negative control: without the declaration the same entries read
    // as logical and the forwarding line is gone.
    presentation.modules[0].operator_forwarding = false;
    let plain = render_snapshot_summary(&presentation);
    assert!(
        !plain.contains("Forwarding-layer entries counted separately"),
        "no forwarding line without a declaration: {plain}"
    );
    let plain_json = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(plain_json["layer_totals"]["logical_entries"], 1244);
    assert_eq!(plain_json["layer_totals"]["forwarding_entries"], 0);
}

/// Declared-gate twin: a declared layer beside a refused backend keeps
/// its edges logical for that caller — a disclosed overcount beats
/// hiding the caller's entries.
#[test]
fn declared_layer_with_refused_backend_stays_logical() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.modules[0].paths = vec!["/opt/libshim.so".into()];
    presentation.modules[0].admission_class = Some("exact".into());
    presentation.modules[0].operator_forwarding = true;
    presentation.modules[1].paths = vec!["/opt/libbackend.so".into()];
    presentation.modules[1].admission_class = Some("exact".into());
    presentation.modules[1].admission = AdmissionState::Refused;
    let fwd_id = presentation.modules[0].id;
    let prov_id = presentation.modules[1].id;
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id)
        .expect("a forwarding edge")
        .entry_count = 500;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == prov_id)
        .expect("a provider edge")
        .entry_count = 744;
    let (logical, forwarding) = layer_entry_totals(&presentation);
    assert_eq!(logical, 1244, "a refused backend keeps the layer logical");
    assert_eq!(forwarding, 0);
}

/// Coincidence hint: one caller with exactly equal entries at two
/// attached non-layer modules gets a text hint naming both modules and
/// the `--forwarding-module` remedy. Advisory only — totals never move.
#[test]
fn coincident_entries_suggest_forwarding_flag() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    for module in &mut presentation.modules {
        if module.admission == AdmissionState::Refused {
            module.admission = AdmissionState::Admitted;
        }
    }
    presentation.modules[0].paths = vec!["/opt/libshim.so".into()];
    presentation.modules[0].admission_class = Some("exact".into());
    presentation.modules[1].paths = vec!["/opt/libbackend.so".into()];
    presentation.modules[1].admission_class = Some("exact".into());
    let fwd_id = presentation.modules[0].id;
    let prov_id = presentation.modules[1].id;
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    // One caller with exactly equal entries at both modules.
    let caller = presentation
        .edges
        .iter()
        .filter(|edge| edge.module == fwd_id)
        .map(|edge| edge.caller)
        .find(|caller| {
            presentation
                .edges
                .iter()
                .any(|edge| edge.module == prov_id && edge.caller == *caller)
        })
        .expect("a caller with edges to both modules");
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id && edge.caller == caller)
        .expect("the caller forwarding edge")
        .entry_count = 9;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == prov_id && edge.caller == caller)
        .expect("the caller provider edge")
        .entry_count = 9;
    let summary = render_snapshot_summary(&presentation);
    assert!(
        summary.contains("--forwarding-module"),
        "coincident entries suggest the flag: {summary}"
    );
    assert!(
        summary.contains("/opt/libshim.so") && summary.contains("/opt/libbackend.so"),
        "the hint names both modules: {summary}"
    );
}
