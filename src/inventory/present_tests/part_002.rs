
/// Repeated identical wrappers collapse in -v and JSON; an init-only
/// parent shows its unit in both texts and JSON.
#[test]
fn launcher_chain_collapses_wrappers_and_shows_init_parent_units() {
    use crate::discovery::caller_registry::{LauncherAncestor, LauncherOrigin};
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.callers[0].exe.as_mut().unwrap().path = Some("/usr/bin/pkcs11-tool".into());
    presentation.callers[0].launched_by = vec![
        LauncherAncestor {
            pid: 900,
            start_time: Some(90),
            exe: Some("sh".into()),
            label: None,
            exe_gap: None,
        },
        LauncherAncestor {
            pid: 890,
            start_time: Some(89),
            exe: Some("sh".into()),
            label: None,
            exe_gap: None,
        },
        LauncherAncestor {
            pid: 800,
            start_time: Some(80),
            exe: Some("cron".into()),
            label: None,
            exe_gap: None,
        },
    ];
    presentation.callers[0].launcher_gap = None;
    presentation.callers[0].launched_by_origin = LauncherOrigin::Chain;
    presentation.callers[0].launched_by_unit = None;
    presentation.callers[1].exe.as_mut().unwrap().path = Some("/usr/bin/svc-tool".into());
    presentation.callers[1].launched_by = vec![];
    presentation.callers[1].launcher_gap = None;
    presentation.callers[1].launched_by_origin = LauncherOrigin::InitParent;
    presentation.callers[1].launched_by_unit = Some("backup.service".into());
    let folded = presentation.callers[0].id;
    let unit = presentation.callers[1].id;
    assert_eq!(
        launcher_chain_text(&presentation, folded).as_deref(),
        Some("pkcs11-tool <- sh (x2) <- cron")
    );
    assert_eq!(
        caller_origin_suffix(&presentation, unit).as_deref(),
        Some(" (from backup.service)")
    );
    assert_eq!(
        launcher_chain_text(&presentation, unit).as_deref(),
        Some("svc-tool (from backup.service)")
    );
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let rows = out["callers"].as_array().unwrap();
    let row = rows.iter().find(|row| row["id"] == folded.label()).unwrap();
    assert_eq!(row["launched_by"].as_array().unwrap().len(), 2);
    assert_eq!(row["launched_by"][0]["exe"], "sh");
    assert_eq!(row["launched_by"][0]["folded"], 1);
    assert!(row["launched_by"][1].get("folded").is_none());
    let urow = rows.iter().find(|row| row["id"] == unit.label()).unwrap();
    assert_eq!(urow["launched_by_origin"], "init_parent");
    assert_eq!(urow["launched_by_unit"], "backup.service");
    assert!(urow["launched_by_gap"].is_null());
}

/// A partial chain keeps the gap beside it; an init parent without a
/// unit, a missing chain and a gap-only record print no hop; gap-only
/// detail stays in JSON. An unreadable ancestor exe carries its named
/// gap in JSON while text shows the honest pid.
#[test]
fn launcher_chain_suppresses_roots_and_keeps_partial_gaps() {
    use crate::discovery::caller_registry::{
        LAUNCHER_GAP_EXE_UNREADABLE, LAUNCHER_GAP_EXITED, LAUNCHER_GAP_SUBJECT, LauncherAncestor,
        LauncherGap, LauncherOrigin,
    };
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.callers[0].exe.as_mut().unwrap().path = Some("/usr/bin/pkcs11-tool".into());
    presentation.callers[0].launched_by = vec![LauncherAncestor {
        pid: 900,
        start_time: Some(90),
        exe: None,
        label: None,
        exe_gap: Some(LAUNCHER_GAP_EXE_UNREADABLE),
    }];
    presentation.callers[0].launcher_gap = Some(LauncherGap {
        subject: LAUNCHER_GAP_SUBJECT,
        reason: LAUNCHER_GAP_EXITED.into(),
    });
    presentation.callers[0].launched_by_origin = LauncherOrigin::Chain;
    presentation.callers[0].launched_by_unit = None;
    presentation.callers[1].exe.as_mut().unwrap().path = Some("/usr/bin/other".into());
    presentation.callers[1].launched_by = vec![];
    presentation.callers[1].launcher_gap = None;
    presentation.callers[1].launched_by_origin = LauncherOrigin::InitParent;
    presentation.callers[1].launched_by_unit = None;
    presentation.callers[2].launcher_gap = Some(LauncherGap {
        subject: LAUNCHER_GAP_SUBJECT,
        reason: LAUNCHER_GAP_EXITED.into(),
    });
    presentation.callers[2].launched_by_origin = LauncherOrigin::Gap;
    presentation.callers[2].launched_by_unit = None;
    let partial = presentation.callers[0].id;
    let rooted = presentation.callers[1].id;
    let gap_only = presentation.callers[2].id;
    assert_eq!(
        launcher_chain_text(&presentation, partial).as_deref(),
        Some("pkcs11-tool <- pid 900 <- ? (launcher exited before read)")
    );
    assert_eq!(
        caller_origin_suffix(&presentation, partial),
        None,
        "concise shows named links only; `pid N` stays in -v/JSON"
    );
    assert_eq!(launcher_chain_text(&presentation, gap_only), None);
    assert_eq!(launcher_chain_text(&presentation, rooted), None);
    assert_eq!(caller_origin_suffix(&presentation, rooted), None);
    assert_eq!(caller_origin_suffix(&presentation, gap_only), None);
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let rows = out["callers"].as_array().unwrap();
    let prow = rows
        .iter()
        .find(|row| row["id"] == partial.label())
        .unwrap();
    assert_eq!(
        prow["launched_by"][0]["exe_gap"],
        LAUNCHER_GAP_EXE_UNREADABLE
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("  pkcs11-tool <- pid 900 <- ? (launcher exited before read)\n"),
        "{verbose}"
    );
    assert!(
        !verbose.contains("other <- "),
        "init_parent without a unit shows no chain: {verbose}"
    );
    assert!(
        !verbose.contains("launcher chain unknown"),
        "gap-only detail stays in JSON: {verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(!concise.contains("(from pid 900)"), "{concise}");
    assert!(concise.contains("pkcs11-tool"), "{concise}");
    assert!(concise.contains("other"), "{concise}");
    assert!(
        !concise.contains("(from systemd)"),
        "no hop beside an init-parent caller: {concise}"
    );
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let row = out["callers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == gap_only.label())
        .unwrap();
    assert!(row["launched_by"].as_array().unwrap().is_empty());
    assert_eq!(row["launched_by_gap"]["subject"], LAUNCHER_GAP_SUBJECT);
    assert_eq!(row["launched_by_gap"]["reason"], LAUNCHER_GAP_EXITED);
}

/// Concise shows named links and `.service` units only: nameless
/// links (`pid N`) and scopes/transient units stay in `-v`/JSON.
#[test]
fn launcher_chain_concise_hides_nameless_links_and_non_service_units() {
    use crate::discovery::caller_registry::{
        LAUNCHER_GAP_EXE_UNREADABLE, LauncherAncestor, LauncherOrigin,
    };
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.callers[0].exe.as_mut().unwrap().path = Some("/usr/bin/pkcs11-tool".into());
    presentation.callers[0].launched_by = vec![LauncherAncestor {
        pid: 900,
        start_time: Some(90),
        exe: None,
        label: None,
        exe_gap: Some(LAUNCHER_GAP_EXE_UNREADABLE),
    }];
    presentation.callers[0].launcher_gap = None;
    presentation.callers[0].launched_by_origin = LauncherOrigin::Chain;
    presentation.callers[0].launched_by_unit = None;
    presentation.callers[1].exe.as_mut().unwrap().path = Some("/usr/bin/svc-tool".into());
    presentation.callers[1].launched_by = vec![];
    presentation.callers[1].launcher_gap = None;
    presentation.callers[1].launched_by_origin = LauncherOrigin::InitParent;
    presentation.callers[1].launched_by_unit = Some("session-c2.scope".into());
    presentation.callers[2].exe.as_mut().unwrap().path = Some("/usr/bin/other".into());
    presentation.callers[2].launched_by = vec![];
    presentation.callers[2].launcher_gap = None;
    presentation.callers[2].launched_by_origin = LauncherOrigin::InitParent;
    presentation.callers[2].launched_by_unit = Some("backup.service".into());
    let nameless = presentation.callers[0].id;
    let scoped = presentation.callers[1].id;
    let serviced = presentation.callers[2].id;
    assert_eq!(caller_origin_suffix(&presentation, nameless), None);
    assert_eq!(
        launcher_chain_text(&presentation, nameless).as_deref(),
        Some("pkcs11-tool <- pid 900")
    );
    assert_eq!(caller_origin_suffix(&presentation, scoped), None);
    assert_eq!(
        launcher_chain_text(&presentation, scoped).as_deref(),
        Some("svc-tool (from session-c2.scope)")
    );
    assert_eq!(
        caller_origin_suffix(&presentation, serviced).as_deref(),
        Some(" (from backup.service)")
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(!concise.contains("(from pid 900)"), "{concise}");
    assert!(!concise.contains("(from session-c2.scope)"), "{concise}");
    assert!(concise.contains("other (from backup.service)"), "{concise}");
}

/// Item 24: the inventory coverage line uses the one lowercase
/// format and omits zero counts — `coverage: complete`, or
/// `coverage: partial — 2 gaps, 1 refused, 3 more not shown` with
/// zero segments dropped.
#[test]
fn coverage_line_uses_lowercase_verdict_and_omits_zero_counts() {
    let coverage_of = |gaps: usize, refused: u64, suppressed: u64| {
        let harness = varied_harness();
        let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
        presentation.gaps.clear();
        for index in 0..gaps {
            presentation.gaps.push(GapView {
                caller: None,
                module: None,
                pid: None,
                subject: format!("scope-{index}"),
                reason: "reason".into(),
                budget: None,
                repeats: 1,
            });
        }
        presentation.budgets.callers_refused = 0;
        presentation.budgets.modules_refused = 0;
        presentation.budgets.edges_refused = 0;
        presentation.budgets.endpoints_refused = refused;
        presentation.gaps_suppressed = suppressed;
        let snapshot = render_snapshot(&presentation);
        snapshot.lines().nth(1).unwrap().to_string()
    };
    assert_eq!(coverage_of(0, 0, 0), "coverage: complete");
    // Two looks and a whole report: it says what lies between looks.
    for (passes, refused, told) in [(1, 0, false), (2, 0, true), (2, 1, false)] {
        let harness = varied_harness();
        let mut presentation =
            Presentation::capture(harness.coordinator(), "workload", 1, 2, passes);
        presentation.gaps.clear();
        presentation.budgets.endpoints_refused = refused;
        let snapshot = render_snapshot(&presentation);
        assert_eq!(snapshot.contains("between two looks"), told, "{snapshot}");
    }
    assert_eq!(coverage_of(2, 0, 0), "coverage: partial - 2 gaps");
    assert_eq!(coverage_of(1, 1, 0), "coverage: partial - 1 gap, 1 refused");
    assert_eq!(coverage_of(0, 0, 3), "coverage: partial - 3 more not shown");
    assert_eq!(
        coverage_of(2, 1, 3),
        "coverage: partial - 2 gaps, 1 refused, 3 more not shown"
    );
}

/// Capture a mid-run presentation after accumulating one settled
/// aggregate (never settling): the shared harness for the
/// pending-coverage twins below.
fn pending_presentation(accumulate: impl FnOnce(&mut Harness)) -> Presentation {
    let mut harness = varied_harness();
    accumulate(&mut harness);
    harness.commit();
    Presentation::capture(harness.coordinator(), "workload", 1, 2, 1)
}

/// Zero every coverage input but the pending count, so the twin's
/// line assertion pins exactly the pending segment.
fn isolate_pending_segment(presentation: &mut Presentation) {
    presentation.gaps.clear();
    presentation.budgets.callers_refused = 0;
    presentation.budgets.modules_refused = 0;
    presentation.budgets.edges_refused = 0;
    presentation.budgets.endpoints_refused = 0;
    presentation.gaps_suppressed = 0;
}

/// The concise coverage line of a presentation.
fn coverage_line_of(presentation: &Presentation) -> String {
    render_snapshot(presentation)
        .lines()
        .find(|line| line.starts_with("coverage:"))
        .expect("a coverage line renders")
        .to_string()
}

/// Pending unrouted sheds mark coverage partial without rows: the
/// typed pending count reads 1, the concise line names the
/// pending aggregate, and no unrouted row is retained yet.
#[test]
fn pending_unrouted_marks_coverage_partial_without_rows() {
    let mut presentation = pending_presentation(|harness| {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_aggregated_unrouted(
                "semantic calls unrouted".into(),
                5,
                vec![("NoFile".into(), 5)],
                0,
            );
    });
    assert_eq!(presentation.pending_aggregate_loss, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.subject != "semantic calls unrouted")
    );
    isolate_pending_segment(&mut presentation);
    assert_eq!(
        coverage_line_of(&presentation),
        "coverage: partial - 1 pending aggregate"
    );
}

/// Pending exhaustion filings mark coverage partial without rows.
#[test]
fn pending_exhaustion_marks_coverage_partial_without_rows() {
    let mut presentation = pending_presentation(|harness| {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_aggregated_exhaustion(2, 66_000, 65_536);
    });
    assert_eq!(presentation.pending_aggregate_loss, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.subject != "holder scan pool exhausted")
    );
    isolate_pending_segment(&mut presentation);
    assert_eq!(
        coverage_line_of(&presentation),
        "coverage: partial - 1 pending aggregate"
    );
}

/// Pending demoted placements mark coverage partial without rows.
#[test]
fn pending_demoted_marks_coverage_partial_without_rows() {
    let mut presentation = pending_presentation(|harness| {
        let live = harness.coordinator().adapter().live_id(70_000).unwrap();
        let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 770_001), Some("sha770001".into()));
        harness.coordinator_mut().registry_mut().note_mapping(
            live,
            70_000,
            ModuleInfo {
                path: "/lib/mp.so".into(),
                key: key.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("workload".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(3),
                admission_reasons: Vec::new(),
            },
            10,
        );
        harness
            .coordinator_mut()
            .registry_mut()
            .note_counted_use(None, live, &key, 5, 110, 120, 3);
    });
    assert_eq!(presentation.pending_aggregate_loss, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.subject != crate::discovery::caller_registry::DEMOTED_COUNT_PLACED)
    );
    isolate_pending_segment(&mut presentation);
    assert_eq!(
        coverage_line_of(&presentation),
        "coverage: partial - 1 pending aggregate"
    );
}

/// A pending degraded INFO lane marks coverage partial without rows.
#[test]
fn pending_info_lane_marks_coverage_partial_without_rows() {
    let mut presentation = pending_presentation(|harness| {
        harness
            .coordinator_mut()
            .registry_mut()
            .note_info_lane_receipt(Some("injected".into()), 3);
    });
    assert_eq!(presentation.pending_aggregate_loss, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.subject != "provider info")
    );
    isolate_pending_segment(&mut presentation);
    assert_eq!(
        coverage_line_of(&presentation),
        "coverage: partial - 1 pending aggregate"
    );
}

/// Audit test 2: nonzero `provider_observations.gaps` force PARTIAL and
/// are named in the concise coverage line — never `coverage: complete`
/// while the JSON gaps hold counts.
#[test]
fn coverage_line_counts_provider_info_gaps() {
    use crate::inventory_provider_info::{ProviderGaps, ProviderObservations};
    let coverage_with = |gaps: ProviderGaps| {
        let harness = varied_harness();
        let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
        presentation.gaps.clear();
        presentation.budgets.callers_refused = 0;
        presentation.budgets.modules_refused = 0;
        presentation.budgets.edges_refused = 0;
        presentation.budgets.endpoints_refused = 0;
        presentation.gaps_suppressed = 0;
        presentation.provider_observations = Some(ProviderObservations {
            tokens: Vec::new(),
            mechanisms: Vec::new(),
            gaps,
        });
        let snapshot =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        snapshot.lines().nth(1).unwrap().to_string()
    };
    // Every info endpoint downgraded by the uretprobe safety check.
    assert_eq!(
        coverage_with(ProviderGaps {
            return_refused_hazard: 4,
            ..Default::default()
        }),
        "coverage: partial - provider info: 4 refused"
    );
    // Token and mechanism rows refused at the row caps.
    assert_eq!(
        coverage_with(ProviderGaps {
            mechanism_refused: 1,
            tokens_refused: 2,
            mechanisms_refused: 3,
            ..Default::default()
        }),
        "coverage: partial - provider info: 6 refused"
    );
    // Beside registry loss both read, provider after refused.
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "scope-0".into(),
        reason: "reason".into(),
        budget: None,
        repeats: 1,
    });
    presentation.budgets.callers_refused = 0;
    presentation.budgets.modules_refused = 0;
    presentation.budgets.edges_refused = 0;
    presentation.budgets.endpoints_refused = 1;
    presentation.gaps_suppressed = 0;
    presentation.provider_observations = Some(ProviderObservations {
        tokens: Vec::new(),
        mechanisms: Vec::new(),
        gaps: ProviderGaps {
            caller_unavailable: 2,
            ..Default::default()
        },
    });
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert_eq!(
        snapshot.lines().nth(1).unwrap(),
        "coverage: partial - 1 gap, 1 refused, provider info: 2 refused"
    );
}

/// Audit test 3: `--provider-info` requested but nothing observed reads
/// `provider info: requested, but none observed (<cause>)` in the
/// concise text — naming the scan fallback or the missing C_GetInfo.
/// Unrequested runs stay silent.
#[test]
fn requested_provider_info_without_observations_names_its_cause() {
    use crate::inventory_provider_info::{ProviderGaps, ProviderObservations};
    let render_with = |requested: bool, fallback: bool, gaps_only: bool| {
        let harness = varied_harness();
        let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
        presentation.provider_info_requested = requested;
        presentation.gaps.clear();
        presentation.budgets.callers_refused = 0;
        presentation.budgets.modules_refused = 0;
        presentation.budgets.edges_refused = 0;
        presentation.budgets.endpoints_refused = 0;
        presentation.gaps_suppressed = 0;
        assert!(presentation.provider_observations.is_none());
        assert!(
            presentation
                .modules
                .iter()
                .all(|module| module.provider_info.is_none())
        );
        if gaps_only {
            presentation.provider_observations = Some(ProviderObservations {
                tokens: Vec::new(),
                mechanisms: Vec::new(),
                gaps: ProviderGaps {
                    return_refused_hazard: 2,
                    ..Default::default()
                },
            });
        }
        if fallback {
            presentation.gaps.push(GapView {
                caller: None,
                module: None,
                pid: None,
                subject: "native usage feed unavailable".into(),
                reason: "live capture refused (no BPF)".into(),
                budget: None,
                repeats: 1,
            });
        }
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise)
    };
    let scan = render_with(true, true, false);
    assert!(
        scan.contains(
            "provider info: requested, but none observed (auto capture fell back to scan)"
        ),
        "{scan}"
    );
    let native = render_with(true, false, false);
    assert!(
        native.contains(
            "provider info: requested, but none observed (no provider completed C_GetInfo)"
        ),
        "{native}"
    );
    // Gaps without rows are still none observed — and force PARTIAL.
    let refused = render_with(true, false, true);
    assert!(
        refused.contains(
            "provider info: requested, but none observed (no provider completed C_GetInfo)"
        ),
        "{refused}"
    );
    assert!(
        refused.contains("coverage: partial - provider info: 2 refused"),
        "{refused}"
    );
    let quiet = render_with(false, true, false);
    assert!(!quiet.contains("provider info: requested"), "{quiet}");
}

#[test]
fn retained_labels_preserve_unknown_deleted_and_incarnation() {
    // A live-PID lookup would overwrite a retired incarnation's name; an
    // unescaped retained path could inject terminal control sequences.
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let caller0 = presentation.callers[0].id;
    let caller1 = presentation.callers[1].id;
    let module = presentation.modules[0].id;
    presentation.callers[0].pid = 4242;
    presentation.callers[0].incarnation = 0;
    presentation.callers[0].lifecycle = CallerLifecycle::ExecRetired;
    presentation.callers[0].exe.as_mut().unwrap().path = Some("/opt/a/python3".into());
    presentation.callers[1].pid = 4242;
    presentation.callers[1].incarnation = 1;
    presentation.callers[1].lifecycle = CallerLifecycle::Exited;
    presentation.callers[1].exe.as_mut().unwrap().path = Some("/opt/firefox (deleted)".into());
    presentation.modules[0].paths = vec!["/opt/provider.so".into()];
    let template = presentation.edges[0].clone();
    presentation.edges = [caller0, caller1]
        .into_iter()
        .map(|caller| EdgeView {
            caller,
            module,
            ..template.clone()
        })
        .collect();
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        snapshot.contains(&format!(
            "application python3 [{} pid 4242 incarnation 0]",
            caller0.label()
        )),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(&format!(
            "application firefox (deleted) [{} pid 4242 incarnation 1]",
            caller1.label()
        )),
        "{snapshot}"
    );
    assert!(snapshot.contains("Application executed a new image"));
    assert!(snapshot.contains("Process exited"));
    assert!(snapshot.contains("(/opt/firefox (deleted))"));
    assert_eq!(
        application_label(&presentation, caller1),
        "firefox (deleted)"
    );
    assert_eq!(
        caller_lifecycle_label(&presentation.callers[0]),
        Some("Application executed a new image")
    );
    assert_eq!(
        caller_lifecycle_label(&presentation.callers[1]),
        Some("Process exited")
    );
    presentation.callers[0].lifecycle = CallerLifecycle::Mapped;
    assert_eq!(caller_lifecycle_label(&presentation.callers[0]), None);
    for (path, label) in [
        ("/opt/a/python3///", "python3"),
        ("////", "Unknown executable"),
        (" (deleted)", "Unknown executable"),
        ("/opt/app (deleted elsewhere)", "app (deleted elsewhere)"),
    ] {
        presentation.callers[0].exe.as_mut().unwrap().path = Some(path.into());
        assert_eq!(application_label(&presentation, caller0), label);
    }

    presentation.edges.truncate(1);
    for exe in [
        None,
        Some(ExeIdentity {
            path: None,
            ..presentation.callers[0].exe.clone().unwrap()
        }),
        Some(ExeIdentity {
            path: Some(String::new()),
            ..presentation.callers[0].exe.clone().unwrap()
        }),
    ] {
        presentation.callers[0].exe = exe;
        let snapshot =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        assert!(
            snapshot.contains(&format!(
                "application Unknown executable [{} pid 4242 incarnation 0]",
                caller0.label()
            )),
            "{snapshot}"
        );
    }
    for paths in [vec![], vec![String::new()]] {
        presentation.modules[0].paths = paths;
        let snapshot =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        assert!(
            snapshot.contains(&format!("-> module Unknown module [{}]:", module.label())),
            "{snapshot}"
        );
    }
    presentation.callers[0].exe = Some(ExeIdentity {
        dev: 1,
        ino: 1,
        mtime_secs: 0,
        mtime_nanos: 0,
        path: Some("/opt/日本語\u{1b}[31m\u{7}\u{9b}\u{7f}".into()),
    });
    presentation.callers[0].lifecycle = CallerLifecycle::Unknown;
    assert_eq!(
        caller_lifecycle_label(&presentation.callers[0]),
        Some("Process state unknown")
    );
    presentation.modules[0].paths = vec!["/opt/provider\u{1b}[2J\u{7}\u{9b}\u{7f}.so".into()];
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        snapshot.contains("application 日本語\\u{1b}[31m\\u{7}\\u{9b}\\u{7f}"),
        "{snapshot}"
    );
    assert!(snapshot.contains("Process state unknown"));
    for control in ['\u{1b}', '\u{7}', '\u{9b}', '\u{7f}'] {
        assert!(!snapshot.contains(control), "{snapshot:?}");
    }
    presentation.edges[0].caller = CallerId(u32::MAX);
    presentation.edges[0].module = ModuleId(u32::MAX);
    assert_eq!(
        application_label(&presentation, CallerId(u32::MAX)),
        "Unknown executable"
    );
    assert_eq!(
        module_label(&presentation, ModuleId(u32::MAX)),
        "Unknown module"
    );
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let overview = snapshot
        .lines()
        .find(|line| line.starts_with("application "))
        .unwrap();
    assert!(
        overview.starts_with(
            "application Unknown executable [c4294967295] -> module Unknown module [m4294967295]:"
        ),
        "{overview}"
    );
    assert!(!overview.contains("pid "), "{overview}");
}

#[test]
fn overview_observations_preserve_evidence_meaning() {
    // Erasing positive history on retirement, interpreting an unknown as
    // zero, or dropping a frozen watch interval would misstate evidence.
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.edges.truncate(1);
    let counted = |lossy| UseCoverage::Counted {
        since_ns: 10,
        lossy,
        pid_exit: false,
    };
    let ended = presentation.ended_ns;
    let ago = |then_ns: u64| crate::render::fmt_ns(Some(ended.saturating_sub(then_ns)));
    let cases = [
        (
            128,
            false,
            counted(false),
            MappingState::Ended,
            "At least 128 entries observed",
            None,
        ),
        (
            128,
            false,
            counted(true),
            MappingState::Uncertain,
            "At least 128 entries observed (capture incomplete)",
            None,
        ),
        (
            128,
            true,
            counted(true),
            MappingState::Ended,
            "At least 128 entries observed (counter saturated) (capture incomplete)",
            None,
        ),
        (
            128,
            true,
            UseCoverage::Unknown(UnknownReason::RetiredBeforeCoverage),
            MappingState::Ended,
            "At least 128 entries observed (counter saturated)",
            Some("unknown (retired before coverage)".to_string()),
        ),
        (
            0,
            false,
            UseCoverage::Witnessed { first_ns: 10 },
            MappingState::Ended,
            "Use observed; count unavailable",
            None,
        ),
        (
            0,
            false,
            counted(false),
            MappingState::Mapped,
            "No entries observed in counted interval",
            Some(format!("counted exactly for the last {}", ago(10))),
        ),
        (
            0,
            false,
            counted(true),
            MappingState::Mapped,
            "Activity unknown; capture incomplete",
            Some(format!(
                "counted for the last {} (lossy: some records dropped)",
                ago(10)
            )),
        ),
        (
            0,
            false,
            UseCoverage::WatchedNoUse {
                since_ns: 10,
                until_ns: None,
            },
            MappingState::Mapped,
            "No entries observed during the covered interval",
            Some(format!("no use for the last {}", ago(10))),
        ),
        (
            0,
            false,
            UseCoverage::WatchedNoUse {
                since_ns: 10,
                until_ns: Some(20),
            },
            MappingState::Ended,
            "No entries observed during the covered interval",
            Some(format!("no use for 10ns (watch ended {} ago)", ago(20))),
        ),
        (
            0,
            false,
            UseCoverage::Unknown(UnknownReason::PendingFirstUse),
            MappingState::Mapped,
            "Observation pending",
            Some("unknown (first use undecided)".to_string()),
        ),
        (
            0,
            false,
            UseCoverage::Unknown(UnknownReason::ScanOnly),
            MappingState::Mapped,
            "Module mapped; activity not captured",
            Some("unknown (scan only)".to_string()),
        ),
        (
            0,
            false,
            UseCoverage::Unknown(UnknownReason::ScanOnly),
            MappingState::Ended,
            "Activity not captured",
            Some("unknown (scan only)".to_string()),
        ),
        (
            0,
            false,
            UseCoverage::Unknown(UnknownReason::Loss("bad\u{1b}[2J\u{7}\u{9b}\u{7f}".into())),
            MappingState::Mapped,
            "Activity unknown",
            Some("unknown (loss: bad\\u{1b}[2J\\u{7}\\u{9b}\\u{7f})".to_string()),
        ),
    ];
    for (count, saturated, coverage, mapping, explanation, interval) in cases {
        let edge = &mut presentation.edges[0];
        edge.entry_count = count;
        edge.entry_saturated = saturated;
        edge.coverage = coverage;
        edge.mapping = mapping;
        let before = serde_json::to_vec(&crate::inventory::render_json_from_presentation(
            &presentation,
        ))
        .unwrap();
        let label = observation_label_at(&presentation.edges[0], presentation.ended_ns);
        if matches!(
            presentation.edges[0].coverage,
            UseCoverage::Unknown(UnknownReason::Loss(_))
        ) {
            assert_eq!(
                label,
                "Activity unknown; unknown (loss: bad\\u{1b}[2J\\u{7}\\u{9b}\\u{7f})"
            );
        } else {
            assert_eq!(label, explanation);
        }
        let snapshot =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        let overview = snapshot
            .lines()
            .find(|line| line.starts_with("application "))
            .unwrap_or_else(|| panic!("missing overview:\n{snapshot}"));
        assert!(
            overview.contains(&format!("]: {explanation}")),
            "{overview}"
        );
        if let Some(interval) = interval {
            assert!(overview.contains(interval.as_str()), "{overview}");
        }
        if explanation == "Observation pending"
            || explanation.starts_with("Activity unknown")
            || explanation.ends_with("not captured")
        {
            assert!(
                !overview.contains("No entries") && !overview.contains("0 entries"),
                "{overview}"
            );
        }
        assert!(!overview.chars().any(char::is_control), "{overview:?}");
        assert_eq!(
            before,
            serde_json::to_vec(&crate::inventory::render_json_from_presentation(
                &presentation
            ))
            .unwrap()
        );
    }
}
