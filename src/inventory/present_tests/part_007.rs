/// F1+F3: the concise gap summary uses plain words for the Joint
/// seal/fallback/void/deferral gaps, never the raw `S1` / `joint_*`
/// tokens. The journal gap reads on the key-operations line instead
/// of here, so concise states "per-key tracking is off" once;
/// verbose keeps its plain words with the machine tokens beside
/// them. Capture-wide void gaps read "for tracked processes" (no
/// caller), while per-call retained-S1 claim gaps read "for this
/// process"; the deferral reads paused, never unstarted.
#[test]
fn concise_gap_summary_uses_plain_words_for_joint_gaps() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for reason in [
        "joint_seal_h3_loss_history_loss",
        "joint_fallback_staging_full",
        "joint_journal_unavailable",
        "joint_void_fault_changed_history_loss",
        "joint_void_ingest_break_loss_history_loss",
        "joint_unretained_claim_history_loss",
        "joint_unclaimable_claim_history_loss",
        "joint_resume_deferred_below_fence",
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: if reason == "joint_journal_unavailable" {
                "per-key tracking is off; this capture keeps S1 mechanisms and API results".into()
            } else {
                "Joint key operations unavailable; retained S1".into()
            },
            reason: reason.into(),
            budget: None,
            repeats: 1,
        });
    }
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    // Plain reasons stay intact on their group lines.
    for plain in [
        "per-key tracking ended early",
        "per-key tracking fell back to plain counts",
        "per-key tracking lost part of its history",
        "per-key tracking waits to restart after lost history",
    ] {
        assert!(out.contains(plain), "{plain} missing: {out}");
    }
    // The journal gap is not a group here: the key-operations line
    // states it, so concise shows it once.
    assert!(
        !out.contains("per-key tracking is off in this run"),
        "the journal gap reads on the key-operations line, not here: {out}"
    );
    // Long plain subjects truncate (marked) to hold the 100-char cap;
    // verbose and JSON keep them whole.
    assert!(
        out.contains("Per-key tracking did not start"),
        "seal subject stem missing: {out}"
    );
    // The void and deferral rows never claim a per-process
    // non-start: each group line carrying the new plain reason must
    // not contain the old sentence. (The long reasons truncate the
    // subjects in concise; the full subjects are pinned in verbose
    // below.)
    for reason in [
        "per-key tracking lost part of its history",
        "per-key tracking waits to restart after lost history",
    ] {
        let line = out
            .lines()
            .find(|line| line.contains(reason))
            .unwrap_or_else(|| panic!("{reason} missing: {out}"));
        assert!(
            !line.contains("did not start"),
            "void/deferral row claims a non-start: {line:?}:\n{out}"
        );
    }
    let lines: Vec<&str> = out.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == "gaps: 8")
        .expect("gaps header");
    for line in &lines[start..] {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{out}"
        );
    }
    for machine in [
        "joint_seal_",
        "joint_fallback_",
        "joint_journal_unavailable",
        "joint_void_",
        "joint_unretained_",
        "joint_unclaimable_",
        "joint_resume_",
        "keeps S1",
    ] {
        assert!(!out.contains(machine), "{machine} leaked: {out}");
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for full in [
        "Per-key tracking did not start for this process; function counts above are unaffected",
        "per-key tracking is off; function and mechanism counts are unaffected",
        "Per-key tracking lost history for this process; function counts above are unaffected",
        "Per-key tracking lost history for tracked processes; function counts above are unaffected",
        "Per-key tracking paused for this process; function counts above are unaffected",
    ] {
        assert!(verbose.contains(full), "{full} missing: {verbose}");
    }
    // A capture-wide void names tracked processes, never this one; a
    // per-call retained-S1 claim names the one process it degraded.
    for (token, expected) in [
        (
            "(joint_void_fault_changed_history_loss)",
            "Per-key tracking lost history for tracked processes",
        ),
        (
            "(joint_unclaimable_claim_history_loss)",
            "Per-key tracking lost history for this process",
        ),
    ] {
        let line = verbose
            .lines()
            .find(|line| line.contains(token))
            .unwrap_or_else(|| panic!("{token} missing: {verbose}"));
        assert!(
            line.contains(expected),
            "{token} must read {expected:?}: {line:?}"
        );
    }
    // Verbose keeps each new machine token beside its plain words.
    for token in [
        "(joint_void_fault_changed_history_loss)",
        "(joint_void_ingest_break_loss_history_loss)",
        "(joint_unretained_claim_history_loss)",
        "(joint_unclaimable_claim_history_loss)",
        "(joint_resume_deferred_below_fence)",
    ] {
        assert!(verbose.contains(token), "{token} missing: {verbose}");
    }
}

/// Retained-S1 gaps merge per caller and cause, so their `repeats`
/// stand for lost calls: verbose text shows the count instead of
/// hiding several calls behind one row. A single call reads without
/// a count.
#[test]
fn verbose_retained_s1_gap_shows_its_call_count() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "Joint key operations unavailable; retained S1".into(),
        reason: "joint_unclaimable_claim_history_loss".into(),
        budget: None,
        repeats: 3,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        out.contains("(3 times)"),
        "three calls need their count: {out}"
    );
    presentation.gaps[0].repeats = 1;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        !out.contains("times"),
        "one call reads without a count: {out}"
    );
}

/// Concise gaps use plain words for the semantic-tracking tokens, never
/// the machine names: the pre-registration boundary, the Joint birth
/// registration refusal, and the deferred admission note. Verbose keeps
/// each token beside its plain words; JSON keeps the stored reason.
#[test]
fn concise_gap_summary_uses_plain_words_for_semantic_tracking_tokens() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for (subject, reason) in [
        (
            "physical provider use preceded first observed semantic registration",
            "before_semantic_boundary",
        ),
        (
            JOINT_BIRTH_UNAVAILABLE_SUBJECT,
            "joint_birth_registration_Capacity",
        ),
        (
            "semantic admission deferred",
            "semantic_unavailable:no_receipt",
        ),
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: subject.into(),
            reason: reason.into(),
            budget: None,
            repeats: 1,
        });
    }
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    for plain in [
        "earlier calls not counted",
        "per-key tracking hit its capacity",
        "will retry on the next scan; no calls lost",
    ] {
        assert!(out.contains(plain), "{plain} missing: {out}");
    }
    for machine in [
        "before_semantic_boundary",
        "joint_birth_registration_Capacity",
        "semantic_unavailable:no_receipt",
    ] {
        assert!(!out.contains(machine), "{machine} leaked to concise: {out}");
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for (plain, machine) in [
        ("earlier calls not counted", "before_semantic_boundary"),
        (
            "per-key tracking hit its capacity",
            "joint_birth_registration_Capacity",
        ),
        (
            "will retry on the next scan; no calls lost",
            "semantic_unavailable:no_receipt",
        ),
    ] {
        assert!(verbose.contains(plain), "{plain} missing in -v: {verbose}");
        assert!(
            verbose.contains(&format!("{plain} ({machine})")),
            "{machine} not paired in -v: {verbose}"
        );
    }
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let text = serde_json::to_string(&document).unwrap();
    for machine in [
        "before_semantic_boundary",
        "joint_birth_registration_Capacity",
        "semantic_unavailable:no_receipt",
    ] {
        assert!(text.contains(machine), "{machine} missing in JSON: {text}");
    }
}

/// F1: the readable gaps block lists every group on its own indented
/// line under `gaps: N` while the group count stays within the fold
/// boundary (twenty; beyond that the block folds, pinned by
/// `gaps_block_folds_beyond_twenty_groups`).
#[test]
fn concise_gap_summary_lists_small_groups_without_fold() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for (subject, reason) in [
        ("scope-a", "reason-a"),
        ("scope-b", "reason-b"),
        ("scope-c", "reason-c"),
        ("scope-d", "reason-d"),
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: subject.into(),
            reason: reason.into(),
            budget: None,
            repeats: 1,
        });
    }
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let lines: Vec<&str> = out.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == "gaps: 4")
        .expect("gaps header");
    let block = &lines[start..start + 5];
    assert_eq!(
        block,
        &[
            "gaps: 4",
            "  1 x scope-a - reason-a",
            "  1 x scope-b - reason-b",
            "  1 x scope-c - reason-c",
            "  1 x scope-d - reason-d",
        ],
        "{out}"
    );
    assert!(
        !block.iter().any(|line| line.contains("more")),
        "nothing folds: {block:?}"
    );
    assert!(!out.contains("gap ["), "{out}");
}

/// CLI-1: the concise limits line uses singular nouns for counts of
/// one (a 1×1×1 capture reads "1 caller", never "1 callers").
#[test]
fn concise_limits_line_uses_singular_nouns_for_one() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-limits-singular",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 73_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 1, 1);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let limits = out
        .lines()
        .find(|line| line.starts_with("limits:"))
        .unwrap_or_else(|| panic!("no limits line: {out}"));
    assert!(
        limits.starts_with("limits: 1 caller, 1 provider file, 1 edge (0 refused);"),
        "{limits}"
    );
    assert!(limits.contains("function"), "{limits}");
    assert!(!limits.contains("callers"), "{limits}");
    assert!(!limits.contains("files"), "{limits}");
    assert!(!limits.contains("edges"), "{limits}");
}

/// A scan-only inventory (kept first pass, scan fallback) records
/// endpoints without attaching any: the limits line says recorded
/// with 0 attached, never "watched".
#[test]
fn concise_limits_line_says_recorded_when_no_endpoint_attached() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-limits-scan-only",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 74_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 1, 1);
    presentation.usage_feed = false;
    presentation.budgets.endpoints_occupied = 0;
    presentation.budgets.inventory_endpoints_occupied = 213;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let limits = out
        .lines()
        .find(|line| line.starts_with("limits:"))
        .unwrap_or_else(|| panic!("no limits line: {out}"));
    assert!(
        limits.contains("213 functions recorded, 0 attached"),
        "{limits}"
    );
    assert!(!limits.contains("watched"), "{limits}");
}

/// A live `--cgroup` capture attaches probes but stages every edge
/// unknown with membership unproven: the limits line keeps the
/// "watched" wording, never "recorded, 0 attached".
#[test]
fn concise_limits_line_says_watched_when_membership_unproven() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-limits-unproven",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 75_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 1, 1);
    assert!(!presentation.edges.is_empty(), "fixture needs edges");
    for edge in &mut presentation.edges {
        edge.coverage = UseCoverage::Unknown(UnknownReason::ScopeMembershipUnproven);
    }
    presentation.budgets.endpoints_occupied = 0;
    presentation.budgets.inventory_endpoints_occupied = 213;
    presentation.hooks_set = 213;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let limits = out
        .lines()
        .find(|line| line.starts_with("limits:"))
        .unwrap_or_else(|| panic!("no limits line: {out}"));
    assert!(limits.contains("213 functions watched"), "{limits}");
    assert!(!limits.contains("recorded, 0 attached"), "{limits}");
}

/// A live capture whose every edge is unknown for a non-scan reason
/// (an uncounted feed here) still ran a producer: "watched" stays.
#[test]
fn concise_limits_line_says_watched_when_every_edge_is_uncounted() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-limits-uncounted",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 76_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 1, 1);
    assert!(!presentation.edges.is_empty(), "fixture needs edges");
    for edge in &mut presentation.edges {
        edge.coverage = UseCoverage::Unknown(UnknownReason::Uncounted(
            "fixture pair insert failed".into(),
        ));
    }
    presentation.budgets.endpoints_occupied = 0;
    presentation.budgets.inventory_endpoints_occupied = 213;
    presentation.hooks_set = 213;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let limits = out
        .lines()
        .find(|line| line.starts_with("limits:"))
        .unwrap_or_else(|| panic!("no limits line: {out}"));
    assert!(limits.contains("213 functions watched"), "{limits}");
    assert!(!limits.contains("recorded, 0 attached"), "{limits}");
}

/// Guard twin: a capture with a counted edge keeps "watched" — the
/// scan-only wording must never leak onto a producing capture.
#[test]
fn concise_limits_line_keeps_watched_when_an_edge_is_counted() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "present-limits-counted",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 77_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 1, 1);
    assert!(!presentation.edges.is_empty(), "fixture needs edges");
    presentation.edges[0].coverage = UseCoverage::Counted {
        since_ns: 1,
        lossy: false,
        pid_exit: false,
    };
    presentation.usage_feed = true;
    presentation.budgets.endpoints_occupied = 0;
    presentation.budgets.inventory_endpoints_occupied = 213;
    presentation.hooks_set = 213;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let limits = out
        .lines()
        .find(|line| line.starts_with("limits:"))
        .unwrap_or_else(|| panic!("no limits line: {out}"));
    assert!(limits.contains("213 functions watched"), "{limits}");
    assert!(!limits.contains("recorded, 0 attached"), "{limits}");
}

/// The hooks were set and counted, but the capture ended before a scan saw a
/// program that uses them, so there is no row.
#[test]
fn concise_limits_line_says_watched_when_no_program_was_seen() {
    let mut harness = harness();
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 1, 1);
    assert!(presentation.edges.is_empty());
    presentation.budgets.inventory_endpoints_occupied = 32;
    presentation.hooks_set = 32;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(out.contains("32 functions watched"), "{out}");
}

/// CLI-1: the verbose snapshot keeps the full `Details:` tail and no hint.
#[test]
fn verbose_snapshot_keeps_details_without_hint() {
    let harness = varied_harness();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(out.contains("Details:"), "{out}");
    assert!(out.contains("budgets:"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// CLI-1: the quiet snapshot is the summary head, identical to the
/// `--quiet` direct entry, with no hint.
#[test]
fn quiet_snapshot_matches_summary_head_without_hint() {
    let harness = varied_harness();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Quiet);
    assert_eq!(out, render_snapshot_summary(&presentation));
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// CLI-1/STAT-1: the coverage line carries a COMPLETE verdict when
/// nothing is lost and a PARTIAL verdict with counts otherwise.
#[test]
fn coverage_line_carries_a_complete_or_partial_verdict() {
    let harness = varied_harness();
    let mut clean = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    clean.gaps.clear();
    clean.gaps_suppressed = 0;
    clean.budgets.callers_refused = 0;
    clean.budgets.modules_refused = 0;
    clean.budgets.edges_refused = 0;
    clean.budgets.endpoints_refused = 0;
    let out = render_snapshot_with_verbosity(&clean, crate::cli::TextVerbosity::Concise);
    assert!(out.contains("coverage: complete"), "{out}");
    let varied = varied_harness();
    let mut presentation = Presentation::capture(varied.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "fixture gap".into(),
        reason: "fixture reason".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(out.contains("coverage: partial"), "{out}");
    assert!(!out.contains("suppressed"), "{out}");
}

/// Item 13: the scan-identity gap reads in plain words in concise and
/// verbose text; JSON keeps the stored subject/reason.
#[test]
fn concise_gap_summary_uses_plain_words_for_scan_identity_gap() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "exact image authority unavailable".into(),
        reason: "no BPF image identity; scan-lane incarnations by pidfd/start-time with exe-identity exec detection".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    // The long plain subject truncates (marked) to hold the 100-char
    // cap; the reason stays intact and verbose keeps the full subject.
    assert!(out.contains("process identity checked from /proc"), "{out}");
    assert!(
        out.contains("some processes were identified from /proc only"),
        "{out}"
    );
    let lines: Vec<&str> = out.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == "gaps: 1")
        .expect("gaps header");
    for line in &lines[start..start + 2] {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{out}"
        );
    }
    assert!(!out.contains("exact image authority unavailable"), "{out}");
    assert!(!out.contains("pidfd/start-time"), "{out}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains(
            "process identity checked from /proc (PID and start time), not by the kernel"
        ),
        "{verbose}"
    );
}

/// Item 16: the concise limits line counts watched functions against the
/// real inventory endpoint budget, never the registry ceiling.
#[test]
fn concise_limits_line_uses_real_inventory_endpoint_budget() {
    let harness = varied_harness();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let limits = out
        .lines()
        .find(|line| line.starts_with("limits:"))
        .unwrap_or_else(|| panic!("no limits line: {out}"));
    let budget = presentation.budgets.inventory_endpoints_limit;
    assert!(
        limits.contains(&format!("of {budget}")),
        "limits line must use the inventory budget {budget}: {limits}"
    );
    assert!(!limits.contains("of 1048576"), "{limits}");
}

/// Item 15: concise groups application edges per provider without
/// internal ids; verbose keeps one line per edge with ids.
#[test]
fn concise_groups_edges_per_provider_without_ids() {
    let harness = varied_harness();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert!(presentation.edges.len() > 1, "fixture needs several edges");
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(!out.contains("[c"), "{out}");
    assert!(!out.contains("[m"), "{out}");
    assert!(!out.contains("incarnation"), "{out}");
    assert!(!out.contains(" -> module "), "{out}");
    assert!(
        !out.lines().any(|line| line.starts_with("application ")),
        "{out}"
    );
    for module in &presentation.modules {
        let name = module
            .paths
            .first()
            .map(|p| p.rsplit('/').next().unwrap_or(p))
            .unwrap_or("?");
        assert!(out.contains(name), "provider {name} missing: {out}");
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("application "), "{verbose}");
    assert!(verbose.contains("incarnation"), "{verbose}");
}

/// Item 31: the limits line counts edges, like the header and JSON —
/// never "links".
#[test]
fn concise_limits_line_counts_edges_not_links() {
    let harness = varied_harness();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let limits = out
        .lines()
        .find(|line| line.starts_with("limits:"))
        .unwrap_or_else(|| panic!("no limits line: {out}"));
    assert!(limits.contains("edge"), "{limits}");
    assert!(!limits.contains("link"), "{limits}");
}

/// Item 37, re-pinned per owner rule 2026-11-09 (data-always):
/// replaced providers read as gaps — the gaps block names each
/// running copy and coverage counts them; verbose keeps each record.
#[test]
fn concise_replaced_providers_read_as_gaps() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.budgets.callers_refused = 0;
    presentation.budgets.modules_refused = 0;
    presentation.budgets.edges_refused = 0;
    presentation.budgets.endpoints_refused = 0;
    for (pid, subject) in [
        (11, "/usr/lib/libsoftokn3.so (deleted)"),
        (12, "/usr/lib/p11-kit-trust.so (deleted)"),
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(pid),
            subject: subject.into(),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats: 1,
        });
    }
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "fixture scope".into(),
        reason: "fixture reason".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.lines().any(|line| line == "coverage: partial - 3 gaps"),
        "replaced providers count as gaps: {out}"
    );
    let lines: Vec<&str> = out.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == "gaps: 3")
        .expect("gaps header");
    let block = &lines[start + 1..start + 4];
    assert!(
        block.contains(&"  1 x fixture scope - fixture reason"),
        "the gaps block holds the fixture gap: {out}"
    );
    for fragment in ["libsoftokn3", "11-kit-trust.so (deleted)"] {
        assert!(
            block.iter().any(|line| line.contains(fragment)
                && line.ends_with(
                    " - replaced on disk while running; not examined, calls not counted"
                )),
            "the gaps block names the {fragment} running copy with its loss: {out}"
        );
    }
    assert!(
        !out.lines().any(|line| line.starts_with("notes:")),
        "no not-loss note for replaced providers: {out}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("libsoftokn3.so (deleted)"), "{verbose}");
}

/// Item 37, re-pinned per owner rule 2026-11-09 (data-always): a
/// replaced provider alone forces PARTIAL — the gaps block names the
/// running copy and no notes line prints.
#[test]
fn replaced_only_gaps_force_partial_with_gaps_block() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.budgets.callers_refused = 0;
    presentation.budgets.modules_refused = 0;
    presentation.budgets.edges_refused = 0;
    presentation.budgets.endpoints_refused = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: Some(11),
        subject: "/usr/lib/libsoftokn3.so (deleted)".into(),
        reason: "replaced on disk while running; not examined, calls not counted".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.lines().any(|line| line == "coverage: partial - 1 gap"),
        "a replaced provider alone forces PARTIAL: {out}"
    );
    assert!(
        out.lines().any(|line| line == "gaps: 1"),
        "the gaps block names the running copy: {out}"
    );
    assert!(
        !out.lines().any(|line| line.starts_with("notes:")),
        "no not-loss note for a replaced provider: {out}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("libsoftokn3.so (deleted)"), "{verbose}");
}

/// Audit P0-1: a replaced-provider gap forces PARTIAL coverage — the
/// gaps block names the running copy, never a "not loss" note.
#[test]
fn replaced_provider_gap_forces_partial_coverage() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.budgets.callers_refused = 0;
    presentation.budgets.modules_refused = 0;
    presentation.budgets.edges_refused = 0;
    presentation.budgets.endpoints_refused = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: Some(11),
        subject: "/usr/lib/libsoftokn3.so (deleted)".into(),
        reason: "replaced on disk while running; not examined, calls not counted".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.lines().any(|line| line == "coverage: partial - 1 gap"),
        "a replaced-provider gap forces PARTIAL: {out}"
    );
    assert!(
        out.lines().any(|line| line == "gaps: 1"),
        "the gaps block names the replaced provider: {out}"
    );
    assert!(
        out.contains("replaced on disk while running; not examined, calls not counted"),
        "the named gap surfaces verbatim: {out}"
    );
    assert!(
        !out.lines().any(|line| line.starts_with("notes:")),
        "no not-loss note for a replaced provider: {out}"
    );
}

const SCOPE_DOCKER_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SCOPE_POD_UID: &str = "12345678-1234-abcd-9876-1234567890ab";

fn scope_metadata_for(path: &str) -> crate::caller_metadata::presentation::CallerMetadata {
    let bytes = format!("0::/{path}\n").into_bytes();
    let membership = crate::caller_metadata::parse_cgroup_membership(&bytes);
    let now = std::time::Instant::now();
    let sample = scopekit_cgroup::acquire::UncommittedSample {
        membership,
        validity: scopekit_cgroup::acquire::SampleValidity::EndpointSampleOnly,
        numeric: scopekit_cgroup::acquire::NumericAbsence::NamespaceUnresolved,
        started: now,
        ended: now,
    };
    crate::caller_metadata::presentation::CallerMetadata::sampled(1, 10, 20, &sample)
}

/// F10: the concise per-caller scope line names a Docker container with
/// its 12-hex prefix and per-caller entry total, marked as a hint.
#[test]
fn concise_caller_scope_line_names_docker_container() {
    let metadata = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    assert_eq!(
        concise_caller_scope_line("pkcs11-tool", 4242, 17, Some(metadata)).as_deref(),
        Some(
            "caller pkcs11-tool pid 4242: 17 entries observed, container 0123456789ab (docker, cgroup hint)"
        )
    );
}

/// F10: the concise per-caller scope line names a Kubernetes pod with
/// 8-hex pod and 12-hex container prefixes, marked as a hint.
#[test]
fn concise_caller_scope_line_names_pod_and_container() {
    let metadata = scope_metadata_for(&format!(
        "kubepods/burstable/pod{SCOPE_POD_UID}/{SCOPE_DOCKER_ID}"
    ));
    assert_eq!(
        concise_caller_scope_line("gated", 7, 1, Some(metadata)).as_deref(),
        Some(
            "caller gated pid 7: 1 entry observed, pod 12345678 / container 0123456789ab (cgroup hint)"
        )
    );
}

/// F10: host callers and missing metadata print no scope line.
#[test]
fn concise_caller_scope_line_silent_without_label() {
    let host = scope_metadata_for("user.slice/user-1000.slice/session-2.scope");
    assert_eq!(concise_caller_scope_line("tool", 1, 5, Some(host)), None);
    assert_eq!(concise_caller_scope_line("tool", 1, 5, None), None);
}

/// F10: with the opt-in off, concise prints no caller scope lines and
/// verbose caller lines carry no scope suffix.
#[test]
fn concise_opt_off_prints_no_scope_lines() {
    let harness = varied_harness();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert!(
        !presentation.caller_metadata.summary.enabled,
        "fixture must be opt-off"
    );
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !out.lines().any(|line| line.starts_with("caller ")),
        "{out}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(!verbose.contains(", container "), "{verbose}");
    assert!(!verbose.contains(", pod "), "{verbose}");
}

/// F10: an enabled-but-unavailable metadata frame degrades to no scope
/// lines; the view continues, and the count line names every caller
/// with edges as unknown instead of vanishing silently.
#[test]
fn concise_unavailable_metadata_prints_no_scope_lines() {
    use std::collections::BTreeSet;
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::unavailable(
        crate::caller_metadata::presentation::MetadataReason::LookupLimit,
    );
    assert!(presentation.caller_metadata.summary.enabled);
    let with_edges: BTreeSet<CallerId> =
        presentation.edges.iter().map(|edge| edge.caller).collect();
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !out.lines()
            .any(|line| line.starts_with("caller ") && line.contains(" pid ")),
        "{out}"
    );
    let expected = format!(
        "caller context: {} unknown (-v for details)",
        with_edges.len()
    );
    assert!(
        out.lines().any(|line| line == expected),
        "missing unknown count line {expected:?}\n{out}"
    );
    assert!(out.contains("inventory "), "{out}");
}
