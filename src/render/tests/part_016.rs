
/// `module`, `module_ambiguous`, and `module_unresolved` are exclusive:
/// nonnull/false/false, null/true/false, or null/false/true. An unowned
/// cell is never relabelled as two-module ambiguity.
#[test]
fn module_ownership_is_an_exact_exclusive_relation() {
    let owned = {
        let mut r = report("C_Sign", 1, 0, false);
        r.module = Some(crate::plan::ModuleId(0));
        r
    };
    let ambiguous = {
        let mut r = report("C_Sign", 2, 0, false);
        r.module = None;
        r.module_ambiguous = true;
        r
    };
    let unresolved = {
        let mut r = report("C_Sign", 3, 0, false);
        r.module = None;
        r.module_unresolved = true;
        r
    };
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE", "baseline must start clean");

    let out = profile_json(
        &[owned, ambiguous, unresolved],
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let rows = out["functions"].as_array().unwrap();
    assert!(!rows[0]["module"].is_null());
    assert_eq!(rows[0]["module_ambiguous"], false);
    assert_eq!(rows[0]["module_unresolved"], false);
    assert!(rows[1]["module"].is_null());
    assert_eq!(rows[1]["module_ambiguous"], true);
    assert_eq!(rows[1]["module_unresolved"], false);
    assert!(rows[2]["module"].is_null());
    assert_eq!(
        rows[2]["module_ambiguous"], false,
        "an unowned cell is not two-module ambiguity"
    );
    assert_eq!(rows[2]["module_unresolved"], true);
    // The counts are real either way; only the owner is unknown.
    assert_eq!(rows[2]["calls"], 3);
}

#[test]
fn an_unresolved_owner_forces_partial() {
    let mut ev = evidence();
    ev.module_unresolved_slots = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(
        ev.discovery.module_ambiguous, 0,
        "an unresolved owner must not be counted as ambiguity"
    );
}

/// OD34: a spent 16,384 image budget on a Detailed capture is a named,
/// counted gap: identity refusals plus the budget-exhausted flag force
/// PARTIAL with the `kernel_control` cause, and the JSON keeps the
/// exact counts. The twin pins that a clean control stays silent.
#[test]
fn kernel_control_identity_refusals_force_partial_with_counts() {
    let mut clean = evidence();
    clean.verdict();
    assert!(clean.gap_classes.observation.causes.is_empty());
    let mut ev = evidence();
    ev.kernel_control.identity_unavailable = 7;
    ev.kernel_control.identity_budget_exhausted = true;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.gap_classes.observation.causes, ["kernel_control"]);
    assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
    let json = serde_json::to_value(&ev).unwrap();
    assert_eq!(json["kernel_control"]["identity_unavailable"], 7);
    assert_eq!(json["kernel_control"]["identity_budget_exhausted"], true);
}

// Identity budget (RED): the concise coverage line names the
// spent budget with the refusal count in plain words; verbose
// pairs the machine cause name beside it.
#[test]
fn coverage_line_names_spent_identity_budget_with_counts() {
    let mut ev = evidence();
    ev.kernel_control.identity_unavailable = 7;
    ev.kernel_control.identity_budget_exhausted = true;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let line = coverage_line(&ev, false);
    assert!(line.contains("7 process identity refusals"), "{line}");
    assert!(line.contains("262144"), "{line}");
    assert!(!line.contains("other gap"), "{line}");
    let verbose = coverage_line(&ev, true);
    assert!(verbose.contains("kernel_control"), "{verbose}");
    assert!(verbose.contains("262144"), "{verbose}");
}

// Semantic key budget (RED): verbose names the spent per-capture
// key budget beside the refusal count; concise stays quiet.
#[test]
fn coverage_line_verbose_names_spent_semantic_key_budget() {
    let mut ev = evidence();
    ev.semantic_state_drops = 3;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let verbose = coverage_line(&ev, true);
    assert!(verbose.contains("3 session-tracking gaps"), "{verbose}");
    assert!(verbose.contains("semantic_state_drops"), "{verbose}");
    assert!(verbose.contains("262144"), "{verbose}");
    let line = coverage_line(&ev, false);
    assert!(line.contains("3 session-tracking gaps"), "{line}");
    assert!(!line.contains("262144"), "{line}");
}

// Retry counts: concise names one total, verbose names every
// nonzero class with its count, and the concise default stays one
// line with it.
#[test]
fn coverage_line_names_retry_total_in_concise_breakdown_in_verbose() {
    let mut ev = evidence();
    ev.skipped = vec![
        SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        },
        SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        },
    ];
    ev.discovery_retry_classes = BTreeMap::from([
        ("process-view".to_string(), 19861),
        ("process-ended".to_string(), 341),
        ("other".to_string(), 300),
    ]);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let verbose = coverage_line(&ev, true);
    assert!(
        verbose.contains("discovery subject (discovery unavailable) x2"),
        "{verbose}"
    );
    // Tier-3 review M2: the breakdown is its own fragment, and the
    // user-facing fragment says "process view", not the internal
    // accumulator label "process-view".
    assert!(
        verbose
            .contains("discovery retries: other x300, process-ended x341, process view x19861"),
        "{verbose}"
    );
    assert!(
        !verbose.contains("process-view"),
        "the breakdown uses user words, not the accumulator label: {verbose}"
    );
    // Structural: the breakdown is its own fragment element, not
    // an item inside the "skipped: ..." list element (fragments
    // within a group join with ", ", so the joined line alone cannot
    // tell the two apart).
    let fragments = cause_fragments(&ev, &["skipped"], true);
    assert!(
        fragments
            .iter()
            .any(|fragment| fragment.starts_with("discovery retries: ")),
        "the breakdown is its own fragment: {fragments:?}"
    );
    assert!(
        fragments
            .iter()
            .filter(|fragment| fragment.starts_with("skipped: "))
            .all(|fragment| !fragment.contains("discovery retries")),
        "the skipped list carries no breakdown item: {fragments:?}"
    );
    let line = coverage_line(&ev, false);
    assert!(line.contains("discovery retries: 20502"), "{line}");
    assert!(!line.contains("other x300"), "{line}");
    assert!(!line.contains('\n'), "{line}");
}

// Retry breakdown: classes list alphabetically by label, zero
// The default coverage line keeps one retry total while -v
// keeps the per-class breakdown (owner rule: details under -v).
// The total equals the JSON breakdown sum.
#[test]
fn concise_retry_total_matches_json_breakdown_sum() {
    let mut ev = evidence();
    ev.skipped = vec![SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    }];
    ev.discovery_retry_classes = BTreeMap::from([
        ("process-view".to_string(), 72),
        ("other".to_string(), 15),
        ("maps-snapshot".to_string(), 0),
    ]);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let line = coverage_line(&ev, false);
    assert!(line.contains("discovery retries: 87"), "{line}");
    assert!(!line.contains("other x15"), "{line}");
    assert!(!line.contains("process view x72"), "{line}");
    let verbose = coverage_line(&ev, true);
    assert!(
        verbose.contains("discovery retries: other x15, process view x72"),
        "{verbose}"
    );
    let json = serde_json::to_value(&ev).unwrap();
    let sum: u64 = json["discovery_retry_classes"]
        .as_object()
        .unwrap()
        .values()
        .map(|value| value.as_u64().unwrap())
        .sum();
    assert_eq!(sum, 87);
}

// counts never render, and an all-zero map renders no fragment
// in either text.
#[test]
fn retry_breakdown_lists_classes_alphabetically_and_skips_zeros() {
    let mut ev = evidence();
    ev.skipped = vec![
        SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        },
        SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        },
    ];
    ev.discovery_retry_classes = BTreeMap::from([
        ("maps-snapshot".to_string(), 0),
        ("process-ended".to_string(), 5),
        ("other".to_string(), 5),
    ]);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let line = coverage_line(&ev, false);
    assert!(line.contains("discovery retries: 10"), "concise: {line}");
    assert!(!line.contains("other x5"), "concise: {line}");
    assert!(!line.contains("maps-snapshot"), "concise: {line}");
    let line = coverage_line(&ev, true);
    assert!(
        line.contains("discovery retries: other x5, process-ended x5"),
        "verbose: {line}"
    );
    assert!(!line.contains("maps-snapshot"), "verbose: {line}");
    // All six labels list alphabetically with user words.
    ev.discovery_retry_classes = BTreeMap::from([
        ("maps-snapshot".to_string(), 7),
        ("object-missing".to_string(), 7),
        ("other".to_string(), 7),
        ("process-ended".to_string(), 7),
        ("process-view".to_string(), 7),
        ("stale-view".to_string(), 7),
    ]);
    let verbose = coverage_line(&ev, true);
    assert!(
        verbose.contains(
            "discovery retries: maps-snapshot x7, object-missing x7, other x7, \
             process-ended x7, process view x7, stale-view x7"
        ),
        "{verbose}"
    );
    // An all-zero map renders no breakdown at all.
    ev.discovery_retry_classes =
        BTreeMap::from([("maps-snapshot".to_string(), 0), ("other".to_string(), 0)]);
    for verbosity in [false, true] {
        let line = coverage_line(&ev, verbosity);
        assert!(!line.contains("discovery retries"), "{verbosity}: {line}");
    }
}

// The JSON evidence carries the complete per-class retry breakdown,
// and omits the key — never null — when discovery never retried.
#[test]
fn json_reports_the_complete_retry_breakdown_and_omits_it_when_empty() {
    let mut ev = evidence();
    ev.discovery_retry_classes = BTreeMap::from([
        ("process-view".to_string(), 19861),
        ("process-ended".to_string(), 341),
        ("other".to_string(), 300),
    ]);
    let json = serde_json::to_value(&ev).unwrap();
    assert_eq!(json["discovery_retry_classes"]["process-view"], 19861);
    assert_eq!(json["discovery_retry_classes"]["process-ended"], 341);
    assert_eq!(json["discovery_retry_classes"]["other"], 300);
    assert_eq!(
        json["discovery_retry_classes"].as_object().unwrap().len(),
        3
    );
    let clean = evidence();
    let json = serde_json::to_value(&clean).unwrap();
    assert!(
        json.get("discovery_retry_classes").is_none(),
        "an empty breakdown omits the key: {json}"
    );
}

// Semantic key budget (RED): the JSON evidence names the enforced
// per-capture key limit, so a report states its own budget.
#[test]
fn versioned_evidence_names_the_semantic_key_budget() {
    let mut ev = evidence();
    ev.semantic_state_drops = 3;
    ev.verdict();
    let json = versioned_evidence(&ev);
    assert_eq!(json["semantic_key_budget"], 262144);
}

// Identity budget (RED): refusals without a spent budget name
// the count and stay silent about the budget.
#[test]
fn coverage_line_names_identity_refusals_without_spent_budget() {
    let mut ev = evidence();
    ev.kernel_control.identity_unavailable = 3;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let line = coverage_line(&ev, false);
    assert!(line.contains("3 process identity refusals"), "{line}");
    assert!(!line.contains("262144"), "{line}");
}

// Identity budget (RED): a halted kernel and root-affiliation
// failures surface by name beside the identity fragment.
#[test]
fn coverage_line_names_kernel_halt_and_root_failures() {
    let mut ev = evidence();
    ev.kernel_control.capture_halted = true;
    ev.kernel_control.owner_poison = vec!["bad_control"];
    ev.kernel_control.owner_admission_failures = 2;
    ev.kernel_control.root_affiliation_failures = vec!["capacity"];
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let line = coverage_line(&ev, false);
    assert!(line.contains("halted"), "{line}");
    assert!(line.contains("bad_control"), "{line}");
    assert!(line.contains("capacity"), "{line}");
    assert!(line.contains('2'), "{line}");
}

// Identity budget (RED twin): a complete kernel control keeps
// the coverage line silent about identity.
#[test]
fn coverage_line_kernel_control_quiet_twin() {
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(
        coverage_line(&ev, false),
        "coverage: complete since the probes attached"
    );
    assert!(!coverage_line(&ev, false).contains("identity"));
}

// Identity refusals (RED): the counter counts refusal attempts —
// including repeats for one leader — not distinct processes, so
// the fragment says refusals in both numbers.
#[test]
fn coverage_line_counts_identity_refusal_attempts() {
    let mut ev = evidence();
    ev.kernel_control.identity_unavailable = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let line = coverage_line(&ev, false);
    assert!(line.contains("1 process identity refusal"), "{line}");
    assert!(!line.contains("refusals"), "{line}");
}

// Identity budget (RED): the missed-provider-load shortcut keeps
// its pause remedy but still names active identity refusals at
// default verbosity instead of hiding the spent budget.
#[test]
fn identity_refusals_survive_the_missed_provider_summary() {
    let subject = || SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    };
    let mut ev = evidence();
    ev.discovery.modules.clear();
    ev.slots = 0;
    ev.active_slots = 0;
    ev.child_still_running = Some(false);
    ev.unprotected_live_windows = 1;
    ev.discovery_truncated = 1;
    ev.skipped = vec![subject(), subject()];
    ev.kernel_control.identity_unavailable = 7;
    ev.kernel_control.identity_budget_exhausted = true;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let line = coverage_line(&ev, false);
    assert!(line.contains("rerun with --pause auto"), "{line}");
    assert!(line.contains("7 process identity refusals"), "{line}");
    assert!(line.contains("262144"), "{line}");
}

/// OD34/E1: the 256 process-view limit is named in the user's report.
/// The exact view-capacity skip projects to a finite named reason (not
/// the redacted pair), forces PARTIAL with the `skipped` cause, and the
/// text names the limit with its count. The twin pins that a clean
/// control stays silent.
#[test]
fn view_capacity_skip_names_the_limit_in_text_and_json() {
    use crate::discovery::scan::Skipped;
    let mut clean = evidence();
    clean.verdict();
    assert!(clean.gap_classes.observation.causes.is_empty());
    let internal = Skipped {
        subject: "process view".into(),
        reason: "capture process-view capacity 256 was exhausted; remaining generations were not scanned".into(),
    };
    let mut ev = evidence();
    ev.skipped = vec![capture_skipped_out(&internal)];
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.gap_classes.observation.causes, ["skipped"]);
    assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
    for document in [
        profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
            false,
        ),
        json(&reports_fixture(), &ev, &capture_fixture(), false),
    ] {
        assert_eq!(document["evidence"]["completeness"], "PARTIAL");
        assert_eq!(
            document["evidence"]["skipped"],
            serde_json::json!([{
                "name": "discovery subject",
                "reason": "capture process-view capacity was exhausted; remaining generations were not scanned",
            }])
        );
    }
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(text.contains("1 discovery step unavailable"), "{text}");
    assert!(
        text.contains(
            "capture process-view capacity was exhausted; remaining generations were not scanned: 1"
        ),
        "{text}"
    );
    assert!(
        verdict_reasons(&ev, false).contains(
            "capture process-view capacity was exhausted; remaining generations were not scanned: 1"
        ),
        "{text}"
    );
}

/// An owned run's reserve refusal keeps its own finite reason in the
/// public projection: it is not the total-exhaustion sentence, and it
/// passes through the closed vocabulary unredacted.
#[test]
fn loader_child_reserve_refusal_projects_its_own_reason() {
    let reason = crate::discovery::loader::LOADER_CHILD_RESERVE_REASON;
    let live = format!("{:#}", anyhow::anyhow!(reason));
    assert_eq!(
        limit_skip_reason("live loader arming", &live),
        Some(LOADER_CONTEXT_CHILD_RESERVE)
    );
    assert_eq!(LOADER_CONTEXT_CHILD_RESERVE, reason);
    assert_ne!(
        LOADER_CONTEXT_CHILD_RESERVE,
        LOADER_CONTEXT_CAPACITY_EXHAUSTED
    );
    assert_eq!(limit_skip_reason("some other subject", &live), None);
}

/// The fixed loader-limit skips name their limit too: both 256-context
/// arm paths share the capacity reason, and the two bounded-ledger
/// losses keep their fixed sentences. Every pair projects to its named
/// reason; PARTIAL with the count in text and JSON.
#[test]
fn loader_limit_skips_name_the_limit_for_every_arm_path() {
    use crate::discovery::scan::Skipped;
    // L1 formats the preflight refusal through `{error:#}` (the live
    // arm path); a single-message error renders verbatim.
    let live_reason = format!(
        "{:#}",
        anyhow::anyhow!("loader context capacity 256 is exhausted")
    );
    let internals: [(&str, &str, &str); 4] = [
        (
            "live loader arming",
            &live_reason,
            "loader context capacity 256 is exhausted",
        ),
        (
            "owned initial-set discovery",
            "loader context capacity 256 is exhausted",
            "loader context capacity 256 is exhausted",
        ),
        (
            "live loader memory discovery",
            "a deferred loader memory scan exceeded the bounded loader-context ledger",
            "a deferred loader memory scan exceeded the bounded loader-context ledger",
        ),
        (
            "post-arm provider discovery",
            "the bounded loader-arm catch-up ledger was full",
            "the bounded loader-arm catch-up ledger was full",
        ),
    ];
    for (subject, reason, public) in &internals {
        let projected = capture_skipped_out(&Skipped {
            subject: (*subject).into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(projected.reason, *public, "{subject} {reason}");
    }
    let mut ev = evidence();
    ev.skipped = internals
        .iter()
        .map(|(subject, reason, _)| {
            capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            })
        })
        .collect();
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.gap_classes.observation.causes, ["skipped"]);
    let document = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        document["evidence"]["skipped"],
        serde_json::json!([
            {"name": "discovery subject", "reason": "loader context capacity 256 is exhausted"},
            {"name": "discovery subject", "reason": "loader context capacity 256 is exhausted"},
            {"name": "discovery subject", "reason": "a deferred loader memory scan exceeded the bounded loader-context ledger"},
            {"name": "discovery subject", "reason": "the bounded loader-arm catch-up ledger was full"},
        ])
    );
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(text.contains("4 discovery steps unavailable"), "{text}");
    for fragment in [
        "loader context capacity 256 is exhausted: 2",
        "a deferred loader memory scan exceeded the bounded loader-context ledger: 1",
        "the bounded loader-arm catch-up ledger was full: 1",
    ] {
        assert!(text.contains(fragment), "{text}");
    }
}

/// The renewing work-ceiling gap names its limit: the exact static
/// producer pair projects to the finite public work-ceiling reason
/// (a published schema enum), one named row with PARTIAL and its
/// text count — never the generic discovery pair. The input pair
/// is read off the engine's own constants, so an internal reword
/// fails here instead of drifting public output silently.
#[test]
fn work_ceiling_gap_names_the_limit_with_a_single_deduped_row() {
    use crate::discovery::engine::{WORK_INTERVAL_GAP_REASON, WORK_INTERVAL_GAP_SUBJECT};
    use crate::discovery::scan::Skipped;
    let internal = Skipped {
        subject: WORK_INTERVAL_GAP_SUBJECT.into(),
        reason: WORK_INTERVAL_GAP_REASON.into(),
    };
    let projected = capture_skipped_out(&internal);
    assert_eq!(projected.name, "discovery subject");
    assert_eq!(projected.reason, DISCOVERY_WORK_CEILING_DEFERRED);
    assert!(
        !projected.reason.contains('/'),
        "no path can hide in the finite reason: {:?}",
        projected.reason
    );
    let enums = schema_skip_reason_enums();
    assert!(!enums.is_empty(), "the schema names its skip reasons");
    for allowed in &enums {
        assert!(
            allowed.contains(&projected.reason),
            "{:?} is not a schema skip reason",
            projected.reason
        );
    }
    let mut ev = evidence();
    ev.skipped = vec![projected.clone()];
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.gap_classes.observation.causes, ["skipped"]);
    let document = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        document["evidence"]["skipped"],
        serde_json::json!([
            {"name": "discovery subject", "reason": DISCOVERY_WORK_CEILING_DEFERRED},
        ])
    );
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(text.contains("1 discovery step unavailable"), "{text}");
    assert!(
        text.contains(&format!("{DISCOVERY_WORK_CEILING_DEFERRED}: 1")),
        "{text}"
    );
}

/// Twins: the same work-budget subject with target-derived reasons,
/// and the ceiling sentence under any other subject, stay redacted
/// — the allowlist matches the exact static pair only.
#[test]
fn work_ceiling_lookalikes_stay_redacted() {
    use crate::discovery::engine::{WORK_INTERVAL_GAP_REASON, WORK_INTERVAL_GAP_SUBJECT};
    use crate::discovery::scan::Skipped;
    let internals = [
        (
            WORK_INTERVAL_GAP_SUBJECT,
            "capture discovery work ceiling reached for /private/PATH_BUDGET: budget spent",
        ),
        (
            WORK_INTERVAL_GAP_SUBJECT,
            "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval (pid /private/X)",
        ),
        ("live discovery drain", WORK_INTERVAL_GAP_REASON),
        ("discovery subject", WORK_INTERVAL_GAP_REASON),
    ];
    for (subject, reason) in &internals {
        let projected = capture_skipped_out(&Skipped {
            subject: (*subject).into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(
            projected.reason, "discovery unavailable",
            "{subject} {reason}"
        );
    }
    let mut ev = evidence();
    ev.skipped = internals
        .iter()
        .map(|(subject, reason)| {
            capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            })
        })
        .collect();
    ev.verdict();
    let document = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let rendered = document.to_string();
    assert!(!rendered.contains("PRIVATE_"), "{rendered}");
    assert!(!rendered.contains("/private/"), "{rendered}");
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(!text.contains("PRIVATE_"), "{text}");
    assert!(text.contains("4 discovery steps unavailable"), "{text}");
}

/// Twins: the same subjects with target-derived reasons stay redacted —
/// subject-only matching would leak paths through the allowlisted names,
/// so the allowlist matches exact (subject, reason) pairs.
#[test]
fn path_carrying_skip_reasons_stay_redacted() {
    use crate::discovery::scan::Skipped;
    let internals = [
        (
            "process view",
            "member /private/PATH_VIEW could not be scanned: ESRCH",
        ),
        (
            "live loader arming",
            "arm failed for /private/PATH_ARM: no such process",
        ),
        (
            "live loader memory discovery",
            "scan of /private/PATH_SCAN unresolved: /proc/9999 gone",
        ),
        (
            "owned initial-set discovery",
            "preflight refused: mapping /private/PATH_OWNED changed",
        ),
        (
            "post-arm provider discovery",
            "catch-up for /private/PATH_CATCHUP skipped: budget spent",
        ),
    ];
    for (subject, reason) in &internals {
        let projected = capture_skipped_out(&Skipped {
            subject: (*subject).into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(
            projected.reason, "discovery unavailable",
            "{subject} {reason}"
        );
    }
    let mut ev = evidence();
    ev.skipped = internals
        .iter()
        .map(|(subject, reason)| {
            capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            })
        })
        .collect();
    ev.verdict();
    for document in [
        profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
            false,
        ),
        json(&reports_fixture(), &ev, &capture_fixture(), false),
    ] {
        let rendered = document.to_string();
        assert!(!rendered.contains("PRIVATE_"), "{rendered}");
        assert!(!rendered.contains("/private/"), "{rendered}");
    }
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(!text.contains("PRIVATE_"), "{text}");
    assert!(text.contains("5 discovery steps unavailable"), "{text}");
}

/// Twins: reasons that merely start with an allowlisted sentence but
/// carry more (a path, a detail suffix, wrong case or spacing) stay
/// redacted — the allowlist is exact, never prefix or substring. The
/// normalized view sentence without a value is not an engine form and
/// stays redacted too.
#[test]
fn allowlisted_prefix_plus_detail_stays_redacted() {
    use crate::discovery::scan::Skipped;
    let internals = [
        (
            "process view",
            "capture process-view capacity 256 was exhausted; remaining generations were not scanned; extra /private/PATH_SUFFIX",
        ),
        (
            "process view",
            "capture process-view capacity 256 was exhausted",
        ),
        (
            "process view",
            "capture process-view capacity was exhausted; remaining generations were not scanned",
        ),
        (
            "process view",
            "capture process-view capacity many was exhausted; remaining generations were not scanned",
        ),
        (
            "process view",
            " capture process-view capacity 256 was exhausted; remaining generations were not scanned",
        ),
        (
            "process view",
            "Capture process-view capacity 256 was exhausted; remaining generations were not scanned",
        ),
        (
            "live loader arming",
            "loader context capacity 256 is exhausted: /private/PATH_DETAIL",
        ),
        (
            "live loader arming",
            "loader context capacity 256 is exhausted ",
        ),
        (
            "live loader memory discovery",
            "a deferred loader memory scan exceeded the bounded loader-context ledger (pid /private/X)",
        ),
        (
            "post-arm provider discovery",
            "the bounded loader-arm catch-up ledger was full; see /private/Y",
        ),
    ];
    for (subject, reason) in &internals {
        let projected = capture_skipped_out(&Skipped {
            subject: (*subject).into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(
            projected.reason, "discovery unavailable",
            "{subject} {reason}"
        );
    }
    let mut ev = evidence();
    ev.skipped = internals
        .iter()
        .map(|(subject, reason)| {
            capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            })
        })
        .collect();
    ev.verdict();
    let document = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let rendered = document.to_string();
    assert!(!rendered.contains("PRIVATE_"), "{rendered}");
    assert!(!rendered.contains("/private/"), "{rendered}");
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(!text.contains("PRIVATE_"), "{text}");
    assert!(text.contains("10 discovery steps unavailable"), "{text}");
}

/// Gap-noise fold: the six mid-flight generation pairs project to
/// one public reason. Folding renames, never drops: JSON keeps one
/// row per underlying record, and the text names the folded row
/// with its count instead of the generic bucket.
#[test]
fn mid_flight_generation_pairs_project_to_one_public_reason() {
    use crate::discovery::scan::Skipped;
    let internals = [
        (
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
        ),
        (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during inventory preflight",
        ),
        (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during post-retirement preflight",
        ),
        (
            "live discovery generation",
            "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
        ),
        (
            "live discovery record",
            "a structurally valid private terminal record failed exact live resolution",
        ),
        (
            "process view",
            "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered",
        ),
    ];
    for (subject, reason) in &internals {
        let projected = capture_skipped_out(&Skipped {
            subject: (*subject).into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(
            projected.reason, "process exited mid-flight",
            "{subject} {reason}"
        );
    }
    let mut ev = evidence();
    ev.skipped = internals
        .iter()
        .map(|(subject, reason)| {
            capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            })
        })
        .collect();
    ev.verdict();
    // One JSON row per underlying record: folding renames, never drops.
    assert_eq!(ev.skipped.len(), 6);
    let document = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(document["evidence"]["skipped"].as_array().unwrap().len(), 6);
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(text.contains("process exited mid-flight: 6"), "{text}");
    assert!(!text.contains("discovery steps unavailable"), "{text}");
    assert!(!text.contains("discovery step unavailable"), "{text}");
}
