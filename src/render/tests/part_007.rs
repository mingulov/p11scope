
/// CLI text: the default text keeps one discovery retry total
/// while -v keeps the per-class event counts, so a folded row
/// count no longer hides its multiplicity either way. Empty maps
/// render nothing, and retries without a skipped row stay quiet.
#[test]
fn retry_total_in_default_text_breakdown_under_verbose() {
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
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("discovery retries: 87"), "{out}");
    assert!(!out.contains("other x15"), "{out}");
    assert!(!out.contains("process view x72"), "{out}");
    assert!(!out.contains("maps-snapshot"), "{out}");
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        out.contains("discovery retries: other x15, process view x72"),
        "{out}"
    );
    assert!(!out.contains("maps-snapshot"), "{out}");
    // Empty maps render no fragment.
    let mut ev = evidence();
    ev.skipped = vec![SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    }];
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(!out.contains("discovery retries"), "{out}");
    // Retries without a skipped row stay quiet: the fragment
    // belongs to the skipped cause.
    let mut ev = evidence();
    ev.pause = "partial";
    ev.pause_attempts = 1;
    ev.pause_partial = 1;
    ev.discovery_retry_classes = BTreeMap::from([("other".to_string(), 9)]);
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("1 load only partly paused"), "{out}");
    assert!(!out.contains("discovery retries"), "{out}");
}

/// CLI text: the verbose dominant-class fragment is gone,
/// subsumed by the retry total in the default text and the full
/// breakdown under -v.
#[test]
fn verbose_drops_the_dominant_class_fragment() {
    let mut ev = evidence();
    ev.skipped = vec![SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    }];
    ev.discovery_retry_classes = BTreeMap::from([
        ("process-view".to_string(), 19861),
        ("process-ended".to_string(), 341),
        ("other".to_string(), 300),
    ]);
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(!out.contains("dominant retry class"), "{out}");
    assert!(out.contains("discovery retries: 20502"), "{out}");
    assert!(!out.contains("other x300"), "{out}");
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(!out.contains("dominant retry class"), "{out}");
    assert!(
        out.contains("discovery retries: other x300, process-ended x341, process view x19861"),
        "{out}"
    );
}

/// CLI text: the descendant-gap row splits, in plain words, into
/// members seen after start versus never seen (run-path R6: no
/// internal "admitted/scanned" wording). The total still gates the verdict, and
/// a corrupt split (admitted above the total) clamps instead of
/// rendering a negative remainder.
#[test]
fn descendant_gap_split_names_seen_after_start_and_never_seen() {
    let mut ev = evidence();
    ev.pid_descendant_gaps = 32;
    ev.pid_descendant_gaps_admitted = 5;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
        assert!(
            out.contains("32 short-lived process gaps (5 seen after start, 27 never seen)"),
            "{verbosity:?}: {out}"
        );
        assert!(!out.contains("admitted/scanned"), "{verbosity:?}: {out}");
    }
    // Nothing admitted: the whole count was never observed.
    let mut ev = evidence();
    ev.pid_descendant_gaps = 19;
    ev.pid_descendant_gaps_admitted = 0;
    ev.verdict();
    let out = scope_summary("pid", &reports_fixture(), &ev);
    assert!(
        out.contains("19 short-lived process gaps (0 seen after start, 19 never seen)"),
        "{out}"
    );
    // Singular stays singular.
    let mut ev = evidence();
    ev.pid_descendant_gaps = 1;
    ev.pid_descendant_gaps_admitted = 1;
    ev.verdict();
    let out = scope_summary("pid", &reports_fixture(), &ev);
    assert!(
        out.contains("1 short-lived process gap (1 seen after start, 0 never seen)"),
        "{out}"
    );
    // A corrupt split clamps: admitted never renders above total.
    let mut ev = evidence();
    ev.pid_descendant_gaps = 2;
    ev.pid_descendant_gaps_admitted = 9;
    ev.verdict();
    let out = scope_summary("pid", &reports_fixture(), &ev);
    assert!(
        out.contains("2 short-lived process gaps (2 seen after start, 0 never seen)"),
        "{out}"
    );
}

/// The versioned evidence publishes the new gap keys as u64
/// counts beside the existing gap counts.
#[test]
fn versioned_evidence_publishes_the_new_gap_keys() {
    let mut ev = evidence();
    ev.pid_descendant_gaps = 32;
    ev.pid_descendant_gaps_admitted = 5;
    ev.member_stop_attached = 1;
    ev.member_stop_unattached = 0;
    ev.verdict();
    let document = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let evidence = &document["evidence"];
    assert_eq!(evidence["pid_descendant_gaps_admitted"], 5);
    assert!(evidence["pid_descendant_gaps_admitted"].is_u64());
    assert_eq!(evidence["member_stop_attached"], 1);
    assert!(evidence["member_stop_attached"].is_u64());
    assert_eq!(evidence["member_stop_unattached"], 0);
    assert!(evidence["member_stop_unattached"].is_u64());
}

/// CLI text: when names are the only gap, counts are complete and
/// the names follow the standard table unconfirmed — never
/// "withheld" above a table that names them.
#[test]
fn attribution_only_coverage_names_unconfirmed_standard_names() {
    let mut ev = evidence();
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    assert_eq!(ev.verdict_detail, VERDICT_ATTRIBUTION_ONLY);
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        out.contains(
            "coverage: partial - counts complete since probes attached; function names follow the standard PKCS#11 table \
             but their layout was not verified from scan (add --manifest to confirm positions for mechanism decoding)"
        ),
        "{out}"
    );
    assert!(!out.contains("names withheld"), "{out}");
    assert!(!out.contains("counted but not named"), "{out}");
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("coverage: partial - counts complete since probes attached"),
        "{out}");
    assert!(out.contains("semantic_unverified_slots"), "{out}");
    assert!(out.contains("68"), "{out}");
    // Beside a concrete gap the group keeps its label, reworded.
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("names unconfirmed"), "{out}");
    assert!(!out.contains("names withheld"), "{out}");
}

/// F2: attribution-only text must state the same PARTIAL verdict as
/// JSON (`evidence.completeness: PARTIAL`, `attribution_only`), in
/// plain words: partial, with counts complete and names unconfirmed.
/// Never `coverage: counts complete` without the partial verdict.
#[test]
fn attribution_only_coverage_states_partial_with_counts_complete() {
    let mut ev = evidence();
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.verdict_detail, VERDICT_ATTRIBUTION_ONLY);
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
        assert!(
            out.contains("coverage: partial"),
            "{verbosity:?} states partial like JSON: {out}"
        );
        assert!(
            out.contains("coverage: partial - counts complete since probes attached"),
            "{verbosity:?} never claims calls before the probes: {out}"
        );
        assert!(
            !out.contains("coverage: counts complete"),
            "{verbosity:?} never contradicts JSON with a complete verdict: {out}"
        );
    }
}

/// CLI text: the frame header states the scope once, and the
/// privacy mode only under -v.
#[test]
fn frame_header_states_scope_once_without_default_privacy() {
    let mut ev = evidence();
    ev.verdict();
    let frame = |verbosity| {
        live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            verbosity,
        )
    };
    let out = frame(crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("p11scope - PID scope - up 00:00:00 - mode profile - /opt/p11.so\n"),
        "{out}"
    );
    assert!(!out.contains("privacy="), "{out}");
    assert!(!out.contains("Scope: PID scope"), "{out}");
    let out = frame(crate::cli::TextVerbosity::Verbose);
    assert!(out.contains("privacy=allowlisted"), "{out}");
    assert!(!out.contains("Scope: PID scope"), "{out}");
    let out = frame(crate::cli::TextVerbosity::Quiet);
    assert!(!out.contains("privacy="), "{out}");
}

/// CLI text: an owned run that never paused while its command ran
/// ahead names the missed load and the `--pause auto` remedy; a
/// command with no missed load keeps the generic reasons.
#[test]
fn owned_run_without_pause_names_the_missed_provider_load() {
    const REMEDY: &str = "the command loaded its provider before probes attached; \
                          rerun with --pause auto";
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
    ev.verdict();
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let out = scope_summary_with_verbosity("pid", &[], &ev, verbosity);
        assert!(
            out.contains(&format!("coverage: partial - {REMEDY}")),
            "{verbosity:?}: {out}"
        );
        assert!(
            !out.contains("no provider files found"),
            "{verbosity:?}: {out}"
        );
    }
    let out = scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Verbose);
    assert!(out.contains(REMEDY), "{out}");
    assert!(out.contains("unprotected_live_windows"), "{out}");
    // No missed load: a bare command keeps the generic reasons.
    let mut ev = evidence();
    ev.discovery.modules.clear();
    ev.slots = 0;
    ev.active_slots = 0;
    ev.child_still_running = Some(false);
    ev.unprotected_live_windows = 1;
    ev.skipped = vec![subject()];
    ev.verdict();
    let out = scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Concise);
    assert!(!out.contains(REMEDY), "{out}");
    assert!(out.contains("no provider files found"), "{out}");
    // Pause protection was used: no remedy either.
    let mut ev = evidence();
    ev.discovery.modules.clear();
    ev.slots = 0;
    ev.active_slots = 0;
    ev.child_still_running = Some(false);
    ev.pause = "sigstop";
    ev.pause_attempts = 1;
    ev.pause_confirmed = 1;
    ev.unprotected_live_windows = 1;
    ev.discovery_truncated = 1;
    ev.verdict();
    let out = scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Concise);
    assert!(!out.contains(REMEDY), "{out}");
    // Not an owned run: no remedy.
    let mut ev = evidence();
    ev.discovery.modules.clear();
    ev.slots = 0;
    ev.active_slots = 0;
    ev.unprotected_live_windows = 1;
    ev.discovery_truncated = 1;
    ev.verdict();
    let out = scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Concise);
    assert!(!out.contains(REMEDY), "{out}");
}

/// CLI text: one latency legend, and no function table at all
/// when nothing was called.
#[test]
fn empty_capture_omits_table_and_keeps_one_legend() {
    let mut ev = evidence();
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(!out.contains("FUNCTION"), "{out}");
    assert!(!out.contains("CALLS = completed calls"), "{out}");
    assert!(!out.contains("Latency units"), "{out}");
    assert!(!out.contains("log2-bucket approximation"), "{out}");
    let out = live_scoped_with_verbosity(
        &reports_fixture(),
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("FUNCTION"), "{out}");
    assert_eq!(
        out.matches("log2-bucket approximation, lower bound")
            .count(),
        1,
        "{out}"
    );
}

/// CLI text: a refused pause prints one plain line saying why, at
/// every verbosity, and nothing when the pause was not refused.
#[test]
fn refused_pause_prints_one_plain_line() {
    use crate::cli::TextVerbosity;
    for (refused, line) in [
        ("interrupted", "pause refused: interrupted by operator stop"),
        (
            "refused",
            "pause refused: protection could not be completed",
        ),
    ] {
        let mut ev = evidence();
        ev.pause = "partial";
        ev.pause_attempts = 1;
        ev.pause_partial = 1;
        ev.pause_refused = Some(refused);
        ev.verdict();
        for verbosity in [
            TextVerbosity::Concise,
            TextVerbosity::Verbose,
            TextVerbosity::Quiet,
        ] {
            let out = live_scoped_with_verbosity(
                &[],
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "pid",
                &BTreeMap::new(),
                verbosity,
            );
            assert!(out.contains(line), "{out}");
            assert_eq!(
                out.matches("pause refused:").count(),
                1,
                "exactly one refusal line: {out}"
            );
        }
    }
    let mut ev = evidence();
    ev.pause = "partial";
    ev.pause_attempts = 1;
    ev.pause_partial = 1;
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        TextVerbosity::Concise,
    );
    assert!(!out.contains("pause refused:"), "{out}");
}

/// A zero-snapshot terminal names the failed read in coverage and in
/// JSON: PARTIAL with the `snapshot_failure` cause beside the field.
#[test]
fn snapshot_failure_names_the_failed_read_in_text_and_json() {
    let degraded = crate::metrics::CaptureSnapshot::degraded_counter(
        "read_rvs",
        crate::metrics::KernelEvidence::default(),
        "counter collection unavailable (read_rvs)".to_string(),
    );
    let mut ev = evidence();
    apply_snapshot_failure(&mut ev, &degraded);
    assert_eq!(ev.snapshot_failure, Some("read_rvs"));
    assert_eq!(ev.completeness, "PARTIAL");
    let out = live_scoped_with_verbosity(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        out.contains("aggregate snapshot unavailable (read_rvs): function counts unknown"),
        "{out}"
    );
    let document = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert_eq!(document["evidence"]["snapshot_failure"], "read_rvs");
    let causes = document["evidence"]["gap_classes"]["observation"]["causes"]
        .as_array()
        .expect("observation causes");
    assert!(
        causes.iter().any(|cause| cause == "snapshot_failure"),
        "{causes:?}"
    );
}

/// CLI text: the function table names each row's provider file, so
/// identical function names from two providers stay distinct;
/// shared and unknown rows say so instead of guessing.
#[test]
fn function_table_names_each_rows_provider() {
    fn module(id: u32, path: &str) -> DiscoveredModule {
        let mut module = discovered_fixture();
        module.id = crate::plan::ModuleId(id);
        module.path = path.into();
        module
    }
    let mut ev = evidence();
    ev.discovery.modules = vec![module(0, "/opt/a.so"), module(1, "/opt/b.so")];
    ev.verdict();
    let mut first = report("C_Initialize", 188, 0, false);
    first.module = Some(crate::plan::ModuleId(0));
    let mut second = report("C_Initialize", 2, 0, false);
    second.module = Some(crate::plan::ModuleId(1));
    let mut shared = report("C_Sign", 30, 0, false);
    shared.module_ambiguous = true;
    let unknown = report("C_Digest", 4001, 0, false);
    let out = live_scoped_with_verbosity(
        &[first, second, shared, unknown],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "system",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("PROVIDER"), "{out}");
    let line_for = |text: &str| {
        out.lines()
            .find(|line| line.contains(text))
            .unwrap_or_else(|| panic!("missing {text} in:\n{out}"))
            .to_string()
    };
    assert!(line_for("188").contains("a.so"), "{out}");
    assert!(line_for("C_Sign").contains("two providers"), "{out}");
    assert!(line_for("C_Digest").contains("unknown"), "{out}");
    let twins: Vec<String> = out
        .lines()
        .filter(|line| line.contains("C_Initialize"))
        .map(str::to_string)
        .collect();
    assert_eq!(twins.len(), 2, "{out}");
    assert!(twins.iter().any(|line| line.contains("a.so")), "{out}");
    assert!(twins.iter().any(|line| line.contains("b.so")), "{out}");
}

/// CLI text: the Initialize marker reports the outcome only; the
/// provider column beside it names the file.
#[test]
fn initialization_suffix_never_claims_a_provider() {
    let mut ok = report("C_Initialize", 2, 0, false);
    ok.rv_counts.insert(pkcs11_types::CkRv::OK.0, 2);
    let mut ev = evidence();
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[ok],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("[init: ok]"), "{out}");
    assert!(!out.contains("potential provider"), "{out}");
}

/// v070-ckr-reasons: concise profile text names each function's
/// failure reasons (`CKR_*` with counts), not just error counts.
/// Successes are never listed as reasons.
#[test]
fn concise_text_names_per_function_ckr_reasons() {
    let mut row = report("C_Login", 5, 0, false);
    row.errors = 4;
    row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 1);
    row.rv_counts.insert(pkcs11_types::CkRv::PIN_INCORRECT.0, 3);
    row.rv_counts
        .insert(pkcs11_types::CkRv::USER_NOT_LOGGED_IN.0, 1);
    let mut ev = evidence();
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[row],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("ERROR REASONS:"), "{out}");
    assert!(
        out.contains("C_Login: CKR_PIN_INCORRECT x3, CKR_USER_NOT_LOGGED_IN x1"),
        "{out}"
    );
    assert!(!out.contains("CKR_OK"), "{out}");
}

/// v070-ckr-reasons: concise text bounds each function to its top
/// three reasons plus an `and N more` tail.
#[test]
fn concise_text_bounds_reasons_to_top_three_with_and_more() {
    let mut row = report("C_Sign", 15, 0, false);
    row.errors = 15;
    for (rv, count) in [
        (pkcs11_types::CkRv::GENERAL_ERROR.0, 5),
        (pkcs11_types::CkRv::DEVICE_ERROR.0, 4),
        (pkcs11_types::CkRv::KEY_HANDLE_INVALID.0, 3),
        (pkcs11_types::CkRv::SESSION_HANDLE_INVALID.0, 2),
        (pkcs11_types::CkRv::OPERATION_NOT_INITIALIZED.0, 1),
    ] {
        row.rv_counts.insert(rv, count);
    }
    let mut ev = evidence();
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[row],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        out.contains(
            "C_Sign: CKR_GENERAL_ERROR x5, CKR_DEVICE_ERROR x4, \
             CKR_KEY_HANDLE_INVALID x3, and 2 more"
        ),
        "{out}"
    );
    assert!(!out.contains("CKR_SESSION_HANDLE_INVALID"), "{out}");
    assert!(!out.contains("CKR_OPERATION_NOT_INITIALIZED"), "{out}");
}

/// v070-ckr-reasons: verbose text lists every distinct failure
/// reason per function, with no truncation tail.
#[test]
fn verbose_text_lists_every_distinct_ckr_reason() {
    let mut row = report("C_Sign", 15, 0, false);
    row.errors = 15;
    for (rv, count) in [
        (pkcs11_types::CkRv::GENERAL_ERROR.0, 5),
        (pkcs11_types::CkRv::DEVICE_ERROR.0, 4),
        (pkcs11_types::CkRv::KEY_HANDLE_INVALID.0, 3),
        (pkcs11_types::CkRv::SESSION_HANDLE_INVALID.0, 2),
        (pkcs11_types::CkRv::OPERATION_NOT_INITIALIZED.0, 1),
    ] {
        row.rv_counts.insert(rv, count);
    }
    let mut ev = evidence();
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[row],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Verbose,
    );
    for name in [
        "CKR_GENERAL_ERROR x5",
        "CKR_DEVICE_ERROR x4",
        "CKR_KEY_HANDLE_INVALID x3",
        "CKR_SESSION_HANDLE_INVALID x2",
        "CKR_OPERATION_NOT_INITIALIZED x1",
    ] {
        assert!(out.contains(name), "{out}");
    }
    assert!(!out.contains("and 2 more"), "{out}");
}

/// v070-ckr-reasons: unregistered (vendor) return codes render as
/// verbatim hex, never as a guessed name.
#[test]
fn text_reasons_render_vendor_codes_as_hex() {
    let mut row = report("C_Login", 3, 0, false);
    row.errors = 3;
    row.rv_counts.insert(0x8000_0001, 2);
    row.rv_counts.insert(pkcs11_types::CkRv::PIN_INCORRECT.0, 1);
    let mut ev = evidence();
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[row],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("0x80000001 x2"), "{out}");
    assert!(!out.contains("CKR_UNKNOWN"), "{out}");
}

/// v070-ckr-reasons: a function with errors but no error breakdown
/// in `rv_counts` (the return-value table read failed) degrades to
/// a named gap instead of stopping the view.
#[test]
fn text_reasons_degrade_when_the_breakdown_is_unavailable() {
    let mut row = report("C_Sign", 3, 0, false);
    row.errors = 3;
    let mut ev = evidence();
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[row],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("FUNCTION"), "{out}");
    assert!(
        out.contains("C_Sign: 3 errors (return-code breakdown unavailable)"),
        "{out}"
    );
}

/// v070-ckr-reasons: a clean capture renders no reasons section at
/// all — the addition is invisible without failures.
#[test]
fn clean_capture_text_has_no_error_reasons_section() {
    let mut row = report("C_Sign", 3, 0, false);
    row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 3);
    let mut ev = evidence();
    ev.verdict();
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let out = live_scoped_with_verbosity(
            &[row.clone()],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            verbosity,
        );
        assert!(!out.contains("ERROR REASONS"), "{verbosity:?}: {out}");
    }
}

/// v070-ckr-reasons: profile JSON carries `rv_names` beside the
/// existing hex-keyed `rv_counts`: every registered code maps to
/// its `CKR_*` name, unregistered codes stay hex-only.
#[test]
fn profile_json_carries_rv_names_next_to_rv_counts() {
    let mut row = report("C_Login", 6, 0, false);
    row.errors = 5;
    row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 1);
    row.rv_counts.insert(pkcs11_types::CkRv::PIN_INCORRECT.0, 3);
    row.rv_counts.insert(0x8000_0001, 2);
    let ev = evidence();
    let state = state_fixture();
    let capture = CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "6.8.0",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let profile = profile_json(
        &[row],
        VersionedEvidence::wrap(&ev),
        &state,
        &capture,
        false,
    );
    let function = &profile["functions"][0];
    assert_eq!(
        function["rv_counts"],
        serde_json::json!({
            "0x0000000000000000": 1,
            "0x00000000000000a0": 3,
            "0x0000000080000001": 2,
        }),
        "{profile}"
    );
    assert_eq!(
        function["rv_names"],
        serde_json::json!({
            "0x0000000000000000": "CKR_OK",
            "0x00000000000000a0": "CKR_PIN_INCORRECT",
        }),
        "{profile}"
    );
}

/// v070-ckr-reasons: the metrics lane shares the same renderer, so
/// its rows carry `rv_names` too.
#[test]
fn metrics_json_carries_rv_names_next_to_rv_counts() {
    let mut row = report("C_Login", 4, 0, false);
    row.errors = 3;
    row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 1);
    row.rv_counts.insert(pkcs11_types::CkRv::PIN_INCORRECT.0, 3);
    let ev = evidence();
    let document = json(
        &[row],
        &ev,
        &CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::AggregateOnly,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        },
        false,
    );
    assert_eq!(
        document["functions"][0]["rv_names"],
        serde_json::json!({
            "0x0000000000000000": "CKR_OK",
            "0x00000000000000a0": "CKR_PIN_INCORRECT",
        }),
        "{document}"
    );
}

/// F2: with lost events, concise and verbose show coverage once —
/// the `call records lost` fragment — without the duplicate
/// `Coverage partial: event detail was lost` sentence.
#[test]
fn profile_summary_shows_coverage_once_with_event_loss() {
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.verdict();
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
        assert!(out.contains("12 call records lost"), "{verbosity:?}: {out}");
        assert!(
            !out.contains("event detail was lost"),
            "{verbosity:?} duplicates coverage: {out}"
        );
        assert!(
            !out.contains("Aggregate counts use the counter maps"),
            "{verbosity:?} duplicates coverage: {out}"
        );
        // One coverage verdict, not two worded differently.
        let coverage_lines = out
            .lines()
            .filter(|line| line.to_lowercase().starts_with("coverage:"))
            .count();
        assert_eq!(coverage_lines, 1, "{verbosity:?}: {out}");
    }
}

/// The JSON says up to when the counts go. The coverage line says it only when
/// the report was sealed a second or more later, and always with `-v`: calls
/// made between the two are not in it.
#[test]
fn the_report_says_up_to_when_it_counted_its_calls() {
    let mut ev = evidence();
    ev.verdict();
    assert!(!coverage_line(&ev, false).contains("counted up to"));
    assert!(serde_json::to_value(&ev).unwrap().get("counted_until_ns").is_none());
    ev.scheduling.phase_mono_ns.attach_mono_ns = Some(7_000_000_000);
    let plain = [coverage_line(&ev, false), coverage_line(&ev, true)];
    ev.counted_until_ns = Some(123_999_999_999);
    let note = "; counted up to 116.9 s after the probes attached";
    ev.sealed_ns = Some(123_999_999_999 + 900_000_000);
    assert_eq!(coverage_line(&ev, false), plain[0]);
    assert_eq!(coverage_line(&ev, true), format!("{}{note}", plain[1]));
    ev.sealed_ns = Some(123_999_999_999 + 1_000_000_000);
    assert_eq!(coverage_line(&ev, false), format!("{}{note}", plain[0]));
    assert_eq!(coverage_line(&ev, true), format!("{}{note}", plain[1]));
    assert_eq!(
        serde_json::to_value(&ev).unwrap()["counted_until_ns"],
        123_999_999_999u64
    );
}
