
/// F10: an enabled frame with labeled rows prints one exact concise
/// scope line per caller with edges, and the verbose Details caller
/// line carries the full-ID suffix. Entry totals are fixed fixture
/// constants (17 and 1), never recomputed with the product's sum, so a
/// wrong per-caller sum fails this test; the forwarding shape itself
/// is pinned by `concise_scope_totals_skip_forwarding_edges`.
#[test]
fn concise_enabled_frame_prints_scope_lines_and_verbose_suffix() {
    use std::collections::BTreeSet;
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let docker = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let pod = scope_metadata_for(&format!(
        "kubepods/burstable/pod{SCOPE_POD_UID}/{SCOPE_DOCKER_ID}"
    ));
    let with_edges: BTreeSet<CallerId> =
        presentation.edges.iter().map(|edge| edge.caller).collect();
    let mut labeled: Vec<(CallerId, &str, u64)> = Vec::new();
    for caller in &presentation.callers {
        if !with_edges.contains(&caller.id) {
            continue;
        }
        let (short, total) = if labeled.is_empty() {
            ("container 0123456789ab (docker, cgroup hint)", 17u64)
        } else {
            ("pod 12345678 / container 0123456789ab (cgroup hint)", 1u64)
        };
        labeled.push((caller.id, short, total));
        if labeled.len() == 2 {
            break;
        }
    }
    assert_eq!(labeled.len(), 2, "fixture must give two callers with edges");
    // Fixed counts: every edge starts at zero, then one edge per labeled
    // caller carries its exact total. No product-sum mirror.
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    for (id, _, total) in &labeled {
        presentation
            .edges
            .iter_mut()
            .find(|edge| edge.caller == *id)
            .expect("a labeled edge")
            .entry_count = *total;
    }
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = labeled
        .iter()
        .enumerate()
        .map(|(index, (id, _, _))| (*id, if index == 0 { docker } else { pod }))
        .collect();
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    assert!(presentation.caller_metadata.summary.enabled);
    let expected: Vec<String> = labeled
        .iter()
        .map(|(id, short, total)| {
            let caller = presentation
                .callers
                .iter()
                .find(|caller| caller.id == *id)
                .unwrap();
            let noun = if *total == 1 { "entry" } else { "entries" };
            format!(
                "caller {} pid {}: {total} {noun} observed, {short}",
                application_label(&presentation, caller.id),
                caller.pid,
            )
        })
        .collect();
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let scope_lines: Vec<&str> = out
        .lines()
        .filter(|line| line.starts_with("caller ") && line.contains(" pid "))
        .collect();
    assert_eq!(scope_lines, expected, "{out}");
    // The concise count line names the labeled rows and the unlabeled
    // callers with edges (pending by default); sampled host rows would
    // stay silent, but this fixture labels the first two and leaves the
    // rest pending.
    let pending = with_edges.len().saturating_sub(labeled.len());
    let expected_context = if pending > 0 {
        format!("caller context: 2 labeled, {pending} pending (-v for details)")
    } else {
        "caller context: 2 labeled (-v for details)".to_string()
    };
    assert!(
        out.lines().any(|line| line == expected_context),
        "missing concise count line {expected_context:?}\n{out}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for caller in &presentation.callers {
        let exe = caller
            .exe
            .as_ref()
            .and_then(|exe| exe.path.as_deref())
            .unwrap_or("?");
        let mut expected_line = format!(
            "caller {} pid {} incarnation {} {} ({})",
            caller.id.label(),
            caller.pid,
            caller.incarnation,
            caller.lifecycle.label(),
            escape_controls(exe),
        );
        if labeled.iter().any(|(id, _, _)| *id == caller.id) {
            let suffix = if caller.id == labeled[0].0 {
                format!("container {SCOPE_DOCKER_ID} (docker, cgroup hint)")
            } else {
                format!("pod {SCOPE_POD_UID} / container {SCOPE_DOCKER_ID} (cgroup hint)")
            };
            expected_line.push_str(", ");
            expected_line.push_str(&suffix);
        }
        assert!(
            verbose.lines().any(|line| line == expected_line),
            "missing Details line {expected_line:?}\n{verbose}"
        );
    }
}

/// F10: the same labeled frame flipped to disabled prints no concise
/// scope lines and no verbose suffix: the opt-in gate guards real rows.
#[test]
fn concise_disabled_frame_with_rows_prints_no_scope_lines() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let docker = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let pod = scope_metadata_for(&format!(
        "kubepods/burstable/pod{SCOPE_POD_UID}/{SCOPE_DOCKER_ID}"
    ));
    let ids: Vec<CallerId> = presentation
        .callers
        .iter()
        .map(|caller| caller.id)
        .collect();
    assert!(ids.len() >= 2, "fixture must give two callers to label");
    let mut frame = crate::caller_metadata::runtime::MetadataFrame::for_test(&[
        (ids[0], docker),
        (ids[1], pod),
    ]);
    frame.summary.enabled = false;
    presentation.caller_metadata = frame;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !out.lines().any(|line| line.starts_with("caller ")),
        "{out}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(!verbose.contains(", container "), "{verbose}");
    assert!(!verbose.contains(", pod "), "{verbose}");
}

/// F10: per-caller scope totals skip forwarding-layer edges. The caller
/// has a 500-entry forwarding edge plus a 744-entry provider edge; the
/// scope line must read 744 (logical), never 1244 (double-count).
#[test]
fn concise_scope_totals_skip_forwarding_edges() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    for module in &mut presentation.modules {
        if module.admission == AdmissionState::Refused {
            module.admission = AdmissionState::Admitted;
        }
    }
    assert!(
        presentation.modules.len() >= 2,
        "the twin needs two modules"
    );
    presentation.modules[0].paths = vec!["/opt/libforward.so".into()];
    presentation.modules[0].admission_class = Some("closure_array".into());
    presentation.modules[1].paths = vec!["/opt/libbackend.so".into()];
    presentation.modules[1].admission_class = Some("exact".into());
    let fwd_id = presentation.modules[0].id;
    let prov_id = presentation.modules[1].id;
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
        .expect("a caller at both layers");
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id && edge.caller == caller)
        .expect("a forwarding edge")
        .entry_count = 500;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == prov_id && edge.caller == caller)
        .expect("a provider edge")
        .entry_count = 744;
    let metadata = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    presentation.caller_metadata =
        crate::caller_metadata::runtime::MetadataFrame::for_test(&[(caller, metadata)]);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let line = out
        .lines()
        .find(|line| line.starts_with("caller "))
        .expect("one scope line for the labeled caller");
    assert!(
        line.contains("744 entries observed"),
        "logical total only: {line}"
    );
    assert!(!line.contains("1244"), "no forwarding double-count: {line}");
    assert!(
        line.contains("container 0123456789ab (docker, cgroup hint)"),
        "hint-marked label: {line}"
    );
}

/// F10: the concise count line names labeled, unknown and pending
/// callers with edges (nonzero parts only); unknown/pending rows print
/// no scope line but never vanish silently.
#[test]
fn concise_count_line_names_unknown_and_pending() {
    use std::collections::BTreeSet;
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let with_edges: BTreeSet<CallerId> =
        presentation.edges.iter().map(|edge| edge.caller).collect();
    assert!(
        with_edges.len() >= 3,
        "fixture must give three callers with edges: {}",
        with_edges.len()
    );
    let ids: Vec<CallerId> = presentation
        .callers
        .iter()
        .map(|caller| caller.id)
        .filter(|id| with_edges.contains(id))
        .collect();
    let labeled = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let unknown = crate::caller_metadata::presentation::CallerMetadata::unknown(
        crate::caller_metadata::presentation::MetadataReason::ReadFailed,
        2,
    );
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&[
        (ids[0], labeled),
        (ids[1], unknown),
    ]);
    // ids[2..] have edges but no row, so they read pending.
    let pending = with_edges.len() - 2;
    assert!(pending >= 1, "fixture must leave a pending caller");
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let scope_lines: Vec<&str> = out
        .lines()
        .filter(|line| line.starts_with("caller ") && line.contains(" pid "))
        .collect();
    assert_eq!(
        scope_lines.len(),
        1,
        "only the labeled caller prints: {out}"
    );
    let expected =
        format!("caller context: 1 labeled, 1 unknown, {pending} pending (-v for details)");
    assert!(
        out.lines().any(|line| line == expected),
        "missing count line {expected:?}\n{out}"
    );
}

/// F10: stale and historical rows keep their hints in concise scope
/// lines but never print as current: stale appends `, stale` and
/// retired rows append `, exited`.
#[test]
fn concise_stale_and_historical_scope_lines_mark_status() {
    use std::collections::BTreeSet;
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let with_edges: BTreeSet<CallerId> =
        presentation.edges.iter().map(|edge| edge.caller).collect();
    let ids: Vec<CallerId> = presentation
        .callers
        .iter()
        .map(|caller| caller.id)
        .filter(|id| with_edges.contains(id))
        .collect();
    assert!(ids.len() >= 2, "fixture must give two callers with edges");
    let healthy = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&[
        (ids[0], healthy.to_stale()),
        (ids[1], healthy.to_historical()),
    ]);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let scope_lines: Vec<&str> = out
        .lines()
        .filter(|line| line.starts_with("caller ") && line.contains(" pid "))
        .collect();
    assert_eq!(scope_lines.len(), 2, "{out}");
    assert!(
        scope_lines[0].contains("(docker, cgroup hint, stale)"),
        "stale marked: {}",
        scope_lines[0]
    );
    assert!(
        scope_lines[1].contains("(docker, cgroup hint, exited)"),
        "retired marked: {}",
        scope_lines[1]
    );
}

/// F10: concise scope lines cap at eight; the overflow names its count
/// while the count line still reports the full labeled total.
#[test]
fn concise_scope_lines_cap_at_eight() {
    let mut harness = harness();
    harness.stage_scale(&ScaleSpec {
        name: "f10-cap",
        callers: 10,
        modules: 2,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 80_000,
    });
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "f10-cap", 1, 2, 1);
    assert_eq!(presentation.edges.len(), 10, "one edge per caller");
    let metadata = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = presentation
        .callers
        .iter()
        .map(|caller| (caller.id, metadata))
        .collect();
    assert_eq!(rows.len(), 10, "ten callers to label");
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let scope_lines: Vec<&str> = out
        .lines()
        .filter(|line| line.starts_with("caller ") && line.contains(" pid "))
        .collect();
    assert_eq!(scope_lines.len(), 8, "eight printed scope lines: {out}");
    assert!(
        out.lines()
            .any(|line| line == "and 2 more labeled callers (-v or --json)"),
        "overflow line names its count: {out}"
    );
    assert!(
        out.lines()
            .any(|line| line == "caller context: 10 labeled (-v for details)"),
        "count line reports the full total: {out}"
    );
}

/// F10: quiet output with labeled rows prints no scope lines and no
/// caller-context count line: concise-only content stays out of quiet.
#[test]
fn quiet_with_labeled_rows_prints_no_scope_lines() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let metadata = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = presentation
        .callers
        .iter()
        .map(|caller| (caller.id, metadata))
        .collect();
    assert!(!rows.is_empty(), "fixture must give callers to label");
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    assert!(presentation.caller_metadata.summary.enabled);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Quiet);
    assert!(
        !out.lines().any(|line| line.starts_with("caller ")),
        "quiet carries no scope lines: {out}"
    );
    assert!(
        !out.lines().any(|line| line.starts_with("caller context:")),
        "quiet carries no count line: {out}"
    );
    assert!(
        !out.lines().any(|line| line.starts_with("and ")),
        "quiet carries no overflow line: {out}"
    );
}

/// F10: a labeled caller without edges prints no scope line; the view
/// degrades to the provider lines plus the labeled count of zero.
#[test]
fn concise_edge_less_labeled_caller_prints_no_scope_line() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.edges.clear();
    let metadata = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let ids: Vec<CallerId> = presentation
        .callers
        .iter()
        .map(|caller| caller.id)
        .collect();
    assert!(!ids.is_empty(), "fixture must give callers to label");
    presentation.caller_metadata =
        crate::caller_metadata::runtime::MetadataFrame::for_test(&[(ids[0], metadata)]);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !out.lines().any(|line| line.starts_with("caller ")),
        "edge-less labeled caller stays silent: {out}"
    );
    assert!(
        !out.lines().any(|line| line.starts_with("caller context:")),
        "no callers with edges means no count line: {out}"
    );
}

/// Sampled host rows stay silent when they age or retire: a host
/// cgroup matched no container pattern, so it carries no scope line,
/// and its sampled/stale/historical rows with edges contribute no
/// `caller context:` part. Only never-sampled or refused rows count
/// as unknown.
#[test]
fn concise_sampled_host_rows_stay_silent_when_stale_or_historical() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let with_edges: BTreeSet<CallerId> =
        presentation.edges.iter().map(|edge| edge.caller).collect();
    assert!(
        with_edges.len() >= 3,
        "fixture must give three callers with edges: {}",
        with_edges.len()
    );
    let ids: Vec<CallerId> = presentation
        .callers
        .iter()
        .map(|caller| caller.id)
        .filter(|id| with_edges.contains(id))
        .collect();
    let host = scope_metadata_for("user.slice/user-1000.slice/session-2.scope");
    assert!(host.validity.is_some(), "host fixture must be sampled");
    assert_eq!(
        crate::caller_metadata::presentation::concise_scope_label(&host, false),
        None,
        "host must carry no scope label"
    );
    let stale = host.to_stale();
    let historical = host.to_historical();
    assert!(stale.validity.is_some());
    assert!(historical.validity.is_some());
    assert_eq!(
        crate::caller_metadata::presentation::concise_scope_label(&stale, false),
        None
    );
    assert_eq!(
        crate::caller_metadata::presentation::concise_scope_label(&historical, false),
        None
    );
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = ids
        .iter()
        .enumerate()
        .map(|(index, id)| {
            let metadata = match index % 3 {
                0 => host,
                1 => stale,
                _ => historical,
            };
            (*id, metadata)
        })
        .collect();
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !out.lines()
            .any(|line| line.starts_with("caller ") && line.contains(" pid ")),
        "host rows print no scope lines: {out}"
    );
    assert!(
        !out.lines().any(|line| line.starts_with("caller context:")),
        "sampled host rows stay silent: {out}"
    );
}

/// A retired caller that was never sampled carries no validity and
/// counts as unknown, not silent: it matched nothing because it was
/// never observed, not because it matched no container pattern.
#[test]
fn concise_never_sampled_historical_counts_unknown() {
    let mut harness = harness();
    harness.stage_scale(&ScaleSpec {
        name: "host-historical-unknown",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 81_000,
    });
    harness.commit();
    let mut presentation =
        Presentation::capture(harness.coordinator(), "host-historical-unknown", 1, 2, 1);
    assert_eq!(presentation.edges.len(), 1, "one edge for one caller");
    let id = presentation.edges[0].caller;
    let never_sampled =
        crate::caller_metadata::presentation::CallerMetadata::pending().to_historical();
    assert!(never_sampled.validity.is_none());
    assert_eq!(
        crate::caller_metadata::presentation::concise_scope_label(&never_sampled, false),
        None
    );
    presentation.caller_metadata =
        crate::caller_metadata::runtime::MetadataFrame::for_test(&[(id, never_sampled)]);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !out.lines()
            .any(|line| line.starts_with("caller ") && line.contains(" pid ")),
        "never-sampled row prints no scope line: {out}"
    );
    assert!(
        out.lines()
            .any(|line| line == "caller context: 1 unknown (-v for details)"),
        "never-sampled historical counts unknown: {out}"
    );
}

fn ambiguous_exe(shown: &str, candidates: &[&str]) -> UnboundExe {
    UnboundExe {
        dev: 35,
        ino: 99,
        path: Some(shown.to_string()),
        resolution: ExeResolution::ScanLearned,
        identity_candidates: candidates.iter().map(|path| path.to_string()).collect(),
    }
}

fn unbound_image(pid_host: u32, first_call_ns: u64, calls: u64, exe: UnboundExe) -> UnboundPid {
    UnboundPid {
        pid_host,
        first_call_ns,
        calls_at_least: calls,
        exe,
    }
}

/// The executable name stays visible first: the concise marker
/// lists the candidates' full paths beside the kept name, and
/// counts never change.
#[test]
fn concise_ambiguous_marker_lists_candidate_paths_beside_the_name() {
    let exe = ambiguous_exe("/snap/a/tool", &["/snap/a/tool", "/snap/b/tool"]);
    let line =
        render_unidentified_executables(&[unbound_image(9, 210, 1, exe)], 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: tool (ambiguous: /snap/a/tool, /snap/b/tool) (1 call, host pid 9)"
    );
}

/// Past two candidates the concise marker keeps the first two
/// (sorted) and counts the rest; the name still leads.
#[test]
fn concise_ambiguous_marker_counts_candidates_past_two() {
    let exe = ambiguous_exe(
        "/snap/a/tool",
        &[
            "/snap/a/tool",
            "/snap/b/tool",
            "/snap/c/tool",
            "/snap/d/tool",
        ],
    );
    let line =
        render_unidentified_executables(&[unbound_image(9, 210, 3, exe)], 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: tool (ambiguous: /snap/a/tool, /snap/b/tool (+2 more)) (3 calls, host pid 9)"
    );
}

/// Control characters in candidate paths escape exactly like the
/// group name; the marker never leaks a raw control.
#[test]
fn concise_ambiguous_marker_escapes_controls_in_candidates() {
    let exe = ambiguous_exe("/snap/a/tool", &["/snap/a/tool", "/snap/b\x01tool"]);
    let line =
        render_unidentified_executables(&[unbound_image(9, 210, 1, exe)], 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: tool (ambiguous: /snap/a/tool, /snap/b\\u{1}tool) (1 call, host pid 9)"
    );
}

/// Members that disagree keep the richest candidate list beside
/// the shared name; folded counts still read exactly.
#[test]
fn concise_ambiguous_marker_uses_richest_member_when_members_disagree() {
    let thin = ambiguous_exe("/snap/a/tool", &["/snap/a/tool", "/snap/b/tool"]);
    let rich = ambiguous_exe(
        "/snap/a/tool",
        &["/snap/a/tool", "/snap/b/tool", "/snap/c/tool"],
    );
    let line = render_unidentified_executables(
        &[
            unbound_image(9, 210, 1, thin),
            unbound_image(10, 220, 2, rich),
        ],
        0,
    )
    .expect("one group");
    assert_eq!(
        line,
        "unidentified executables: tool (ambiguous: /snap/a/tool, /snap/b/tool (+1 more)) (3 calls, host pids 9, 10)"
    );
}

fn resolved_exe(path: &str) -> UnboundExe {
    UnboundExe {
        dev: 8,
        ino: 99,
        path: Some(path.to_string()),
        resolution: ExeResolution::SystemIndex,
        identity_candidates: vec![path.to_string()],
    }
}

fn exe_group(
    path: &str,
    images: u64,
    calls: u64,
    first_ns: u64,
    sample: Vec<UnboundPid>,
    ambiguous: Option<Vec<String>>,
) -> UnboundExeGroup {
    UnboundExeGroup {
        key: UnboundExeGroupKey::Path(path.to_string()),
        exe: resolved_exe(path),
        images,
        calls,
        first_ns,
        sample,
        ambiguous,
    }
}

/// The merged line ranks busiest first with exact per-group and
/// hidden counts: singular/plural pid nouns, per-group more-counts,
/// and hidden-plus-dropped in the trailing more.
#[test]
fn merged_exe_groups_rank_busiest_first_with_exact_more_counts() {
    let groups = vec![
        exe_group(
            "/bin/a",
            10,
            100,
            1000,
            (1..=5)
                .map(|pid| unbound_image(pid, 1000 + pid as u64, 20, resolved_exe("/bin/a")))
                .collect(),
            None,
        ),
        exe_group(
            "/bin/b",
            3,
            90,
            900,
            [6, 7, 8]
                .into_iter()
                .map(|pid| unbound_image(pid, 900 + pid as u64, 30, resolved_exe("/bin/b")))
                .collect(),
            None,
        ),
        exe_group(
            "/bin/c",
            1,
            80,
            800,
            vec![unbound_image(9, 800, 80, resolved_exe("/bin/c"))],
            None,
        ),
        exe_group(
            "/bin/d",
            2,
            70,
            700,
            [10, 11]
                .into_iter()
                .map(|pid| unbound_image(pid, 700 + pid as u64, 35, resolved_exe("/bin/d")))
                .collect(),
            None,
        ),
        exe_group(
            "/bin/e",
            6,
            60,
            600,
            (12..=16)
                .map(|pid| unbound_image(pid, 600 + pid as u64, 10, resolved_exe("/bin/e")))
                .collect(),
            None,
        ),
        exe_group(
            "/bin/f",
            2,
            50,
            500,
            [17, 18]
                .into_iter()
                .map(|pid| unbound_image(pid, 500 + pid as u64, 25, resolved_exe("/bin/f")))
                .collect(),
            None,
        ),
    ];
    let line = render_merged_exe_groups(&groups, 0, 0, 1).expect("six groups");
    assert_eq!(
        line,
        "unidentified executables: a (100 calls, host pids 1, 2, 3, 4, 5 (+5 more)); b (90 calls, host pids 6, 7, 8); c (80 calls, host pid 9); d (70 calls, host pids 10, 11); e (60 calls, host pids 12, 13, 14, 15, 16 (+1 more)) (+3 more)"
    );
}

/// Folded images past the group bound read as a named trailing row
/// with their call bound — counted, never silent and never folded
/// into the hidden more-count.
#[test]
fn merged_exe_groups_name_the_group_bound_overflow() {
    let groups = vec![exe_group(
        "/bin/a",
        2,
        4,
        1000,
        [1, 2]
            .into_iter()
            .map(|pid| unbound_image(pid, 1000 + pid as u64, 2, resolved_exe("/bin/a")))
            .collect(),
        None,
    )];
    let line = render_merged_exe_groups(&groups, 3, 7, 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: a (4 calls, host pids 1, 2); 3 more images past the exe-group bound (7 calls)"
    );
}

/// No fold overflow reads as no trailing row: a (0, 0) overflow
/// adds no segment to the merged line.
#[test]
fn merged_exe_groups_omit_the_overflow_row_without_overflow() {
    let groups = vec![exe_group(
        "/bin/a",
        2,
        4,
        1000,
        [1, 2]
            .into_iter()
            .map(|pid| unbound_image(pid, 1000 + pid as u64, 2, resolved_exe("/bin/a")))
            .collect(),
        None,
    )];
    let line = render_merged_exe_groups(&groups, 0, 0, 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: a (4 calls, host pids 1, 2)"
    );
}

/// One folded image past the group bound reads singular with its
/// call bound — the (1, N) shape, exact nouns.
#[test]
fn merged_exe_groups_name_one_image_overflow_singular() {
    let groups = vec![exe_group(
        "/bin/a",
        2,
        4,
        1000,
        [1, 2]
            .into_iter()
            .map(|pid| unbound_image(pid, 1000 + pid as u64, 2, resolved_exe("/bin/a")))
            .collect(),
        None,
    )];
    let line = render_merged_exe_groups(&groups, 1, 2, 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: a (4 calls, host pids 1, 2); 1 more image past the exe-group bound (2 calls)"
    );
}

/// Folded images with no new calls still name the images: the
/// (N, 0) shape keeps the image row with its zero call bound.
#[test]
fn merged_exe_groups_name_image_overflow_with_zero_calls() {
    let groups = vec![exe_group(
        "/bin/a",
        2,
        4,
        1000,
        [1, 2]
            .into_iter()
            .map(|pid| unbound_image(pid, 1000 + pid as u64, 2, resolved_exe("/bin/a")))
            .collect(),
        None,
    )];
    let line = render_merged_exe_groups(&groups, 3, 0, 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: a (4 calls, host pids 1, 2); 3 more images past the exe-group bound (0 calls)"
    );
}

/// A calls-only fold overflow (a re-witnessed folded image past
/// the re-witness window adds calls with no new image) reads as a
/// named trailing row — never dropped, never silent.
#[test]
fn merged_exe_groups_name_the_calls_only_overflow() {
    let groups = vec![exe_group(
        "/bin/a",
        2,
        4,
        1000,
        [1, 2]
            .into_iter()
            .map(|pid| unbound_image(pid, 1000 + pid as u64, 2, resolved_exe("/bin/a")))
            .collect(),
        None,
    )];
    let line = render_merged_exe_groups(&groups, 0, 7, 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: a (4 calls, host pids 1, 2); 7 more calls past the exe-group bound (refreshes of folded images)"
    );
}

/// One calls-only overflow call reads singular — the (0, 1)
/// shape, exact nouns.
#[test]
fn merged_exe_groups_name_one_calls_only_overflow_call() {
    let groups = vec![exe_group(
        "/bin/a",
        2,
        4,
        1000,
        [1, 2]
            .into_iter()
            .map(|pid| unbound_image(pid, 1000 + pid as u64, 2, resolved_exe("/bin/a")))
            .collect(),
        None,
    )];
    let line = render_merged_exe_groups(&groups, 0, 1, 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: a (4 calls, host pids 1, 2); 1 more call past the exe-group bound (refresh of folded images)"
    );
}

/// The merged line keeps the ambiguity marker: the richest
/// candidate list beside the kept name, byte-identical to the
/// pid-slice line.
#[test]
fn merged_exe_groups_keep_the_ambiguity_marker() {
    let exe = ambiguous_exe("/snap/a/tool", &["/snap/a/tool", "/snap/b/tool"]);
    let group = UnboundExeGroup {
        key: UnboundExeGroupKey::Path("/snap/a/tool".to_string()),
        exe: exe.clone(),
        images: 1,
        calls: 1,
        first_ns: 210,
        sample: vec![unbound_image(9, 210, 1, exe)],
        ambiguous: Some(vec!["/snap/a/tool".to_string(), "/snap/b/tool".to_string()]),
    };
    let line = render_merged_exe_groups(&[group], 0, 0, 0).expect("one group");
    assert_eq!(
        line,
        "unidentified executables: tool (ambiguous: /snap/a/tool, /snap/b/tool) (1 call, host pid 9)"
    );
}
