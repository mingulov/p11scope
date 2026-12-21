use crate::discovery::caller_registry::{
    AdmissionChange, AdmissionState, CallerId, CallerLifecycle, CoverageNote, DepartedIdentity,
    DepartedUse, ExeIdentity, ExeResolution, ImageAuthority, ModuleInfo, ModuleKey, RegistryGap,
    RegistryLimits, UnboundExe, UnboundExeGroup, UnboundExeGroupKey, UnboundPid, UnknownReason,
    UseCoverage,
};
use crate::discovery::inventory_workload::{Harness, ScaleSpec};
use crate::inventory::{render_json, render_text};
use std::collections::BTreeSet;

fn harness() -> Harness {
    Harness::new(RegistryLimits::default_limits()).unwrap()
}

fn refused_module_info(index: usize) -> ModuleInfo {
    let path = format!("/scale/refused{index}.so");
    ModuleInfo {
        path: path.clone(),
        key: ModuleKey::physical(
            8,
            1,
            200_000 + index as u64,
            Some(format!("rsha{index:06}")),
            &path,
        ),
        double_loaded: false,
        build_id: None,
        identity_source: Some("workload".into()),
        admission: AdmissionState::Refused,
        admission_class: Some("refused".into()),
        admission_endpoints: None,
        admission_reasons: vec!["fixture refusal".into()],
    }
}

fn scale_key(index: usize) -> ModuleKey {
    let path = format!("/scale/m{index}.so");
    ModuleKey::physical(
        8,
        1,
        100_000 + index as u64,
        Some(format!("sha{index:06}")),
        &path,
    )
}

/// A workload with state variety: admitted + refused modules, a live
/// caller, an exited caller, and an exec turnover.
fn varied_harness() -> Harness {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-varied",
        callers: 3,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 70_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    harness.advance(10);
    let now = harness.now_ns();
    // A refused module on the first live caller.
    let live = harness.coordinator().adapter().live_id(70_000).unwrap();
    harness.coordinator_mut().registry_mut().note_mapping(
        live,
        70_000,
        refused_module_info(0),
        now,
    );
    harness.commit();
    harness.advance(10);
    // The second caller exits; the third execs.
    harness.source().kill(70_001);
    harness.source().exec(70_002, 4242, "/bin/driver-v2");
    let observed: BTreeSet<u32> = [70_000, 70_002].into_iter().collect();
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    harness
}

fn capture_for(harness: &Harness, document: &serde_json::Value) -> Presentation {
    let started = document["observation"]["started_ns"].as_u64().unwrap();
    let ended = document["observation"]["ended_ns"].as_u64().unwrap();
    let passes = document["observation"]["passes"].as_u64().unwrap();
    Presentation::capture(harness.coordinator(), "workload", started, ended, passes)
}

#[test]
fn state_vocab_is_the_plans_exact_wording() {
    assert_eq!(Presence::Mapped.label(), "mapped");
    assert_eq!(Presence::Unloaded.label(), "unloaded");
    assert_eq!(Presence::ProcessExited.label(), "process exited");
    assert_eq!(Presence::Unknown.label(), "unknown");
    assert_eq!(Capture::Armed.label(), "armed");
    assert_eq!(Capture::ScanOnly.label(), "scan only");
    assert_eq!(Capture::Refused.label(), "refused");
    assert_eq!(Capture::Retired.label(), "retired");
    assert_eq!(Capture::CoverageLost.label(), "coverage lost");
    assert_eq!(Capture::WatchEnded.label(), "watch ended");
    assert_eq!(Activity::RecentlyObserved.label(), "recently observed");
    assert_eq!(
        Activity::InFlight.label(),
        "operation initialized / in flight"
    );
    assert_eq!(Activity::Used.label(), "used (recency unknown)");
    assert_eq!(Activity::Quiet.label(), "quiet");
    assert_eq!(Activity::Lossy.label(), "unknown (lossy)");
    assert_eq!(Activity::Uncovered.label(), "not covered");
    assert_eq!(Activity::Unknown.label(), "unknown");
}

#[test]
fn a_pending_first_use_renders_unknown_not_quiet_or_not_covered() {
    // DR-LIVE-LABEL-LAG: the edge is watched, so "not covered" would lie,
    // and the use may already have happened, so quiet would lie.
    let pending = UseCoverage::Unknown(UnknownReason::PendingFirstUse);
    assert_eq!(
        Activity::for_edge(MappingState::Mapped, false, false, false, &pending),
        Activity::Unknown
    );
    assert_eq!(
        coverage_label_at(&pending, 2),
        "unknown (first use undecided)"
    );
    assert_eq!(pending.state(), "unknown");
    assert_eq!(UnknownReason::PendingFirstUse.code(), "pending_first_use");
}

#[test]
fn refused_but_quiet_renders_both_states_not_one_merged_label() {
    let harness = varied_harness();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let refused: Vec<&EdgeView> = presentation
        .edges
        .iter()
        .filter(|edge| edge.capture == Capture::Refused)
        .collect();
    assert_eq!(refused.len(), 1, "exactly the refused edge");
    let edge = refused[0];
    // Capture refusal is not application inactivity: the refused edge
    // is mapped, refused, and its activity is unknown (nothing covers
    // its usage) — never quiet.
    assert_eq!(edge.presence, Presence::Mapped);
    assert_eq!(edge.capture, Capture::Refused);
    assert_eq!(edge.activity, Activity::Uncovered);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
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
    assert!(line.contains("presence mapped"), "{line}");
    assert!(line.contains("capture refused"), "{line}");
    assert!(line.contains("activity not covered"), "{line}");
    // The JSON agrees the module refused while the mapping stayed live.
    let edge_json = document["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["caller"] == edge.caller.label() && item["module"] == edge.module.label())
        .unwrap();
    assert_eq!(edge_json["mapping"]["state"], "mapped");
    assert_eq!(
        edge_json["entries"]["observation"],
        "unknown (not admitted)"
    );
}

/// The snapshot and JSON list `--exclude-module` files as "excluded by
/// you" with path, identity, and process count, plus unmatched inputs.
#[test]
fn snapshot_and_json_list_excluded_modules_and_unmatched_inputs() {
    let harness = varied_harness();
    let document = harness.render();
    let mut presentation = capture_for(&harness, &document);
    presentation.excluded_modules = vec![crate::render::ExcludedOut {
        path: "/opt/libp11-kit.so.0.4.8".into(),
        dev: 42,
        ino: 1001,
        processes: 3,
    }];
    presentation.unmatched_excludes = vec!["nope.so".into()];
    let snapshot = render_snapshot(&presentation);
    assert!(snapshot.contains("Excluded by you (1 file):"), "{snapshot}");
    assert!(
        snapshot.contains("/opt/libp11-kit.so.0.4.8: excluded by you (device 42 inode 1001, 3 processes mapped it)"),
        "{snapshot}"
    );
    assert!(
        snapshot.contains("Unmatched exclusions (1): nope.so"),
        "{snapshot}"
    );
    let out = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(
        out["excluded_modules"][0]["path"],
        "/opt/libp11-kit.so.0.4.8"
    );
    assert_eq!(out["excluded_modules"][0]["processes"], 3);
    assert_eq!(out["unmatched_excludes"][0], "nope.so");
}

/// O9b: the inventory exclusion row pluralizes its mapping count —
/// "1 process mapped it", never "1 processes mapped it".
#[test]
fn snapshot_exclusion_row_uses_singular_process_for_one_mapping() {
    let harness = varied_harness();
    let document = harness.render();
    let mut presentation = capture_for(&harness, &document);
    presentation.excluded_modules = vec![crate::render::ExcludedOut {
        path: "/opt/libp11-kit.so.0.4.8".into(),
        dev: 42,
        ino: 1001,
        processes: 1,
    }];
    let snapshot = render_snapshot(&presentation);
    assert!(
        snapshot.contains(
            "/opt/libp11-kit.so.0.4.8: excluded by you (device 42 inode 1001, 1 process mapped it)"
        ),
        "{snapshot}"
    );
}

/// O-Module: a `--module` input that matched nothing is named in the
/// snapshot and JSON, like an unmatched exclusion — never a silent
/// empty capture.
#[test]
fn snapshot_and_json_name_module_inputs_that_matched_nothing() {
    let harness = varied_harness();
    let document = harness.render();
    let mut presentation = capture_for(&harness, &document);
    presentation.unmatched_modules = vec!["/nonexistent/pkcs11.so".into()];
    let snapshot = render_snapshot(&presentation);
    assert!(
        snapshot.contains("Unmatched --module inputs (1): /nonexistent/pkcs11.so"),
        "{snapshot}"
    );
    let out = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(out["unmatched_modules"][0], "/nonexistent/pkcs11.so");
}

fn presentation_with_recorded_paths(
    paths: &[&str],
    inode: u64,
    module_inputs: Vec<std::path::PathBuf>,
    forwarding_inputs: Vec<std::path::PathBuf>,
) -> Presentation {
    use crate::attach::Scope;
    use crate::discovery::hooks::HookRegistry;
    use crate::discovery::inventory_workload::ScriptedSource;
    let source = ScriptedSource::default();
    let observed: BTreeSet<u32> = paths
        .iter()
        .enumerate()
        .map(|(index, _)| 80_000 + index as u32)
        .collect();
    for pid in &observed {
        source.spawn(*pid, 1_000 + u64::from(*pid));
    }
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        module_inputs,
        Vec::new(),
        source,
        RegistryLimits::default_limits(),
    )
    .expect("scripted coordinator");
    let events =
        coordinator
            .adapter_mut()
            .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, 10);
    coordinator.apply_reconcile_events(&events, 10);
    let key = ModuleKey::physical(8, 1, inode, Some("sha-alias".into()), paths[0]);
    for (index, path) in paths.iter().enumerate() {
        let pid = 80_000 + index as u32;
        let caller = coordinator.adapter().live_id(pid).expect("admitted caller");
        coordinator.registry_mut().note_mapping(
            caller,
            pid,
            ModuleInfo {
                path: (*path).to_string(),
                key: key.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("workload".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(4),
                admission_reasons: Vec::new(),
            },
            20,
        );
    }
    coordinator.set_forwarding(forwarding_inputs);
    coordinator
        .commit_batch(false)
        .expect("scripted batch commits");
    Presentation::capture(&coordinator, "workload", 0, 30, 1)
}

#[test]
fn module_input_matching_a_non_first_recorded_path_is_not_unmatched() {
    let presentation = presentation_with_recorded_paths(
        &[
            "/a-host/libprovider.so",
            "/nonexistent/root/usr/lib/libprovider.so",
        ],
        100_000,
        vec![std::path::PathBuf::from(
            "/nonexistent/root/usr/lib/libprovider.so",
        )],
        Vec::new(),
    );
    assert!(
        presentation.unmatched_modules.is_empty(),
        "{:?}",
        presentation.unmatched_modules
    );
}

#[test]
fn module_input_outside_every_recorded_path_stays_unmatched() {
    let presentation = presentation_with_recorded_paths(
        &[
            "/a-host/libprovider.so",
            "/nonexistent/root/usr/lib/libprovider.so",
        ],
        100_000,
        vec![std::path::PathBuf::from("/a-host/libother.so")],
        Vec::new(),
    );
    assert_eq!(
        presentation.unmatched_modules,
        vec!["/a-host/libother.so".to_string()]
    );
}

#[test]
fn forwarding_input_matching_a_non_first_recorded_path_is_applied() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("z-target.so");
    std::fs::write(&target, b"forwarder").unwrap();
    let alias = dir.path().join("a-alias.so");
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    let inode = std::fs::metadata(&target).unwrap().ino();
    let presentation = presentation_with_recorded_paths(
        &[alias.to_str().unwrap(), target.to_str().unwrap()],
        inode,
        Vec::new(),
        vec![target.clone(), std::path::PathBuf::from("z-target.so")],
    );
    assert!(
        presentation.unmatched_forwarding.is_empty(),
        "{:?}",
        presentation.unmatched_forwarding
    );
    assert!(
        presentation
            .modules
            .iter()
            .any(|module| module.operator_forwarding),
        "the declaration marks the module"
    );
}

#[test]
fn forwarding_input_outside_every_recorded_path_stays_unmatched() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("z-target.so");
    std::fs::write(&target, b"forwarder").unwrap();
    let alias = dir.path().join("a-alias.so");
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    let other = dir.path().join("z-other.so");
    std::fs::write(&other, b"other").unwrap();
    let inode = std::fs::metadata(&target).unwrap().ino();
    let presentation = presentation_with_recorded_paths(
        &[alias.to_str().unwrap(), target.to_str().unwrap()],
        inode,
        Vec::new(),
        vec![other.clone()],
    );
    assert_eq!(
        presentation.unmatched_forwarding,
        vec![other.display().to_string()]
    );
    assert!(
        presentation
            .modules
            .iter()
            .all(|module| !module.operator_forwarding),
        "no declaration matched"
    );
}

/// The snapshot names a refused module with its admission reason in plain
/// words, on the module's own detail line.
#[test]
fn snapshot_names_a_refused_module_with_its_admission_reason() {
    let harness = varied_harness();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let lines: Vec<&str> = snapshot.lines().collect();
    let position = lines
        .iter()
        .position(|line| line.contains("/scale/refused0.so") && line.contains("(refused)"))
        .expect("the refused module line");
    assert!(
        lines[position + 1].contains("fixture refusal"),
        "{snapshot}"
    );
    // Admitted modules carry no admission detail line.
    let admitted = lines
        .iter()
        .position(|line| line.contains("/scale/m0.so") && line.contains("(admitted)"))
        .expect("an admitted module line");
    assert!(
        !lines[admitted + 1].trim_start().starts_with("admission:"),
        "{snapshot}"
    );
}

#[test]
fn quiet_is_not_unloaded() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-unload",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 71_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    // Baseline: mapped, watched, and quiet.
    let watcher = harness.coordinator().adapter().live_id(71_000).unwrap();
    let since = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_coverage(
        watcher,
        &scale_key(0),
        CoverageNote::Watched { since_ns: since },
    );
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    assert_eq!(presentation.edges[0].presence, Presence::Mapped);
    assert_eq!(presentation.edges[0].activity, Activity::Quiet);
    // A complete rescan proves the module gone.
    let now = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(71_000).unwrap();
    let module = harness
        .coordinator()
        .registry()
        .module_id_for(&scale_key(0))
        .unwrap();
    harness
        .coordinator_mut()
        .registry_mut()
        .note_module_absent(caller, module, true, now);
    harness.commit();
    let document = harness.render();
    assert_eq!(document["modules"][0]["lifecycle"], "unloaded");
    assert_eq!(document["modules"][0]["unloaded_observed"], true);
    let presentation = capture_for(&harness, &document);
    assert_eq!(presentation.edges[0].presence, Presence::Unloaded);
    // Unloaded edges never read as quiet: no live mapping, unknown
    // activity — the quiet/unloaded distinction.
    assert_eq!(presentation.edges[0].activity, Activity::Unknown);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(snapshot.contains("presence unloaded"), "{snapshot}");
    assert!(!snapshot.contains("activity quiet"), "{snapshot}");
}

#[test]
fn a_frozen_watch_renders_watch_ended_never_armed_or_quiet() {
    // C5.2 M-2 and review fix 2: a frozen watch (capture stop, or a custody
    // loss before it) is a fact about `since..until` only: never armed,
    // never quiet now, and its zero is no current fact. The interval
    // survives in the coverage label.
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-frozen",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 72_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let watcher = harness.coordinator().adapter().live_id(72_000).unwrap();
    let since = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_coverage(
        watcher,
        &scale_key(0),
        CoverageNote::Watched { since_ns: since },
    );
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    assert_eq!(presentation.edges[0].capture, Capture::Armed, "ongoing");
    harness
        .coordinator_mut()
        .registry_mut()
        .note_watch_end("native capture stopped", since + 10);
    harness.commit();
    let document = harness.render();
    assert_eq!(
        document["edges"][0]["entries"]["coverage"]["until_ns"],
        since + 10
    );
    let presentation = capture_for(&harness, &document);
    let edge = &presentation.edges[0];
    assert_eq!(
        edge.coverage,
        UseCoverage::WatchedNoUse {
            since_ns: since,
            until_ns: Some(since + 10)
        }
    );
    assert_eq!(edge.capture, Capture::WatchEnded);
    assert_eq!(edge.activity, Activity::Unknown);
    assert_eq!(entries_display(edge), "?");
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let line = edge_line(&snapshot, edge);
    assert!(
        line.contains("capture watch ended activity unknown "),
        "{line}"
    );
    let ago = crate::render::fmt_ns(Some(presentation.ended_ns.saturating_sub(since + 10)));
    assert!(
        line.contains(&format!("no use for 10ns (watch ended {ago} ago)")),
        "{line}"
    );
}

#[test]
fn exited_exec_and_uncertain_states_map_as_specified() {
    let harness = varied_harness();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let by_caller: std::collections::HashMap<String, &EdgeView> = presentation
        .edges
        .iter()
        .map(|edge| (edge.caller.label(), edge))
        .collect();
    // The exited caller (incarnation 0 of pid 70001): presence
    // "process exited", capture retired, activity unknown.
    let exited_id = document["callers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|caller| caller["pid"] == 70_001)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let exited = by_caller[&exited_id];
    assert_eq!(exited.presence, Presence::ProcessExited);
    assert_eq!(exited.capture, Capture::Retired);
    assert_eq!(exited.activity, Activity::Unknown);
    // The exec-retired incarnation: not exited (the process lives on
    // under a new image), so presence unknown with capture retired.
    let retired: Vec<&EdgeView> = presentation
        .edges
        .iter()
        .filter(|edge| edge.presence == Presence::Unknown && edge.capture == Capture::Retired)
        .collect();
    assert_eq!(
        retired.len(),
        2,
        "the two exec-retired edges read unknown/retired"
    );
}

#[test]
fn activity_splits_in_flight_from_recent_from_quiet() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-activity",
        callers: 3,
        modules: 3,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 72_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    harness.advance(1_000);
    let now = harness.now_ns();
    let c0 = harness.coordinator().adapter().live_id(72_000).unwrap();
    let c1 = harness.coordinator().adapter().live_id(72_001).unwrap();
    // c0: entries observed now (recent). c1: in flight. c2: watched
    // and silent.
    let c2 = harness.coordinator().adapter().live_id(72_002).unwrap();
    harness.coordinator_mut().registry_mut().note_coverage(
        c2,
        &scale_key(2),
        CoverageNote::Watched { since_ns: now },
    );
    harness
        .coordinator_mut()
        .registry_mut()
        .observe_entries(c0, &scale_key(0), 5, now);
    harness
        .coordinator_mut()
        .registry_mut()
        .set_in_flight(c1, &scale_key(1), true);
    harness.commit();
    let document = harness.render();
    assert_eq!(document["edges"][0]["entries"]["count"], 5);
    let presentation = capture_for(&harness, &document);
    let activity = |caller: CallerId| {
        presentation
            .edges
            .iter()
            .find(|edge| edge.caller == caller)
            .unwrap()
            .activity
    };
    assert_eq!(activity(c0), Activity::RecentlyObserved);
    assert_eq!(activity(c1), Activity::InFlight);
    assert_eq!(activity(c2), Activity::Quiet);
    // The dashboard display keeps its window: an old entry outside it
    // reads as quiet, not recent.
    let stale = Presentation::capture_dashboard(
        harness.coordinator(),
        "workload",
        0,
        now,
        1,
        now.saturating_add(1_000_000_000),
        1,
    );
    let stale_activity = stale
        .edges
        .iter()
        .find(|edge| edge.caller == c0)
        .unwrap()
        .activity;
    assert_eq!(stale_activity, Activity::Quiet);
}

#[test]
fn app_first_snapshot_joins_retained_identities_without_merging() {
    // Joining by basename instead of ID would merge these distinct physical
    // modules and caller incarnations, or borrow the wrong retained path.
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.callers[0].exe.as_mut().unwrap().path = Some("/opt/a/python3".into());
    presentation.callers[1].exe.as_mut().unwrap().path = Some("/opt/b/python3".into());
    presentation.modules[0].paths = vec!["/opt/a/provider.so".into()];
    presentation.modules[1].paths = vec!["/opt/b/provider.so".into()];
    presentation.edges[0].entry_count = 128;
    let before = serde_json::to_vec(&crate::inventory::render_json_from_presentation(
        &presentation,
    ))
    .unwrap();
    assert_eq!(
        application_label(&presentation, presentation.callers[0].id),
        "python3"
    );
    assert_eq!(
        application_label(&presentation, presentation.callers[1].id),
        "python3"
    );
    assert_eq!(
        module_label(&presentation, presentation.modules[0].id),
        "/opt/a/provider.so"
    );
    assert_eq!(
        module_label(&presentation, presentation.modules[1].id),
        "/opt/b/provider.so"
    );
    for caller in &presentation.callers {
        let _ = caller_lifecycle_label(caller);
    }
    for edge in &presentation.edges {
        let _ = observation_label_at(edge, presentation.ended_ns);
    }
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let overview: Vec<_> = snapshot
        .lines()
        .filter(|line| line.starts_with("application "))
        .collect();
    assert_eq!(overview.len(), presentation.edges.len(), "{snapshot}");
    for (line, edge) in overview.iter().zip(&presentation.edges) {
        assert!(
            line.contains(&format!("[{} pid ", edge.caller.label())),
            "{line}"
        );
        assert!(
            line.contains(&format!("[{}]: ", edge.module.label())),
            "{line}"
        );
    }
    for caller in &presentation.callers[..2] {
        let rows: Vec<_> = overview
            .iter()
            .filter(|line| line.contains(&format!("[{} pid ", caller.id.label())))
            .collect();
        assert!(!rows.is_empty());
        assert!(
            rows.iter()
                .all(|line| line.starts_with("application python3 ["))
        );
    }
    for (module, path) in presentation.modules[..2]
        .iter()
        .zip(["/opt/a/provider.so", "/opt/b/provider.so"])
    {
        let rows: Vec<_> = overview
            .iter()
            .filter(|line| line.contains(&format!("[{}]: ", module.id.label())))
            .collect();
        assert!(!rows.is_empty());
        assert!(
            rows.iter()
                .all(|line| line.contains(&format!("-> module {path} ["))),
            "{rows:?}"
        );
    }
    for path in [
        "/opt/a/python3",
        "/opt/b/python3",
        "/opt/a/provider.so",
        "/opt/b/provider.so",
    ] {
        assert!(
            snapshot.lines().any(|line| (line.starts_with("caller ")
                || line.starts_with("module "))
                && line.contains(path)),
            "{snapshot}"
        );
    }
    let detail_edges: Vec<_> = snapshot
        .lines()
        .filter(|line| line.starts_with("edge "))
        .collect();
    assert_eq!(detail_edges.len(), presentation.edges.len());
    for (line, edge) in detail_edges.iter().zip(&presentation.edges) {
        assert!(line.starts_with(&format!(
            "edge {} -> {} mapping ",
            edge.caller.label(),
            edge.module.label()
        )));
        assert!(line.contains(&format!("entries {} (", edge.entry_count)));
    }
    assert!(overview[0].contains("At least 128 entries observed"));
    assert_eq!(snapshot.lines().nth(1).unwrap(), "coverage: complete");
    let marker = "Details: retained paths, identities, states and coverage follow.";
    assert!(snapshot.contains(&format!("\n{marker}\nbudgets: ")));
    assert_eq!(
        before,
        serde_json::to_vec(&crate::inventory::render_json_from_presentation(
            &presentation
        ))
        .unwrap()
    );

    presentation.edges.clear();
    let empty = render_snapshot(&presentation);
    assert!(empty.contains("No application/module associations observed; this does not prove that no PKCS#11 activity occurred."));
    assert!(!empty.lines().any(|line| line.starts_with("application ")));
}

/// The `-v` launcher chain names the chain per caller; the concise
/// default shows one hop beside the caller; JSON carries generations.
#[test]
fn launcher_chain_renders_verbose_chain_and_concise_hop() {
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
    let id = presentation.callers[0].id;
    assert_eq!(
        launcher_chain_text(&presentation, id).as_deref(),
        Some("pkcs11-tool <- sh <- cron")
    );
    assert_eq!(
        caller_origin_suffix(&presentation, id).as_deref(),
        Some(" (from sh)")
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("  pkcs11-tool <- sh <- cron\n"),
        "{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(concise.contains("pkcs11-tool (from sh)"), "{concise}");
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let row = out["callers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id.label())
        .unwrap();
    assert_eq!(row["launched_by"][0]["pid"], 900);
    assert_eq!(row["launched_by"][0]["start_time"], 90);
    assert_eq!(row["launched_by"][1]["exe"], "cron");
    assert_eq!(row["launched_by_origin"], "chain");
    assert!(row["launched_by_unit"].is_null());
    assert!(row["launched_by_gap"].is_null());
}
