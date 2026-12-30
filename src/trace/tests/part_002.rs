
/// CLI text: no per-line semantics marker; the header note says
/// once that unverified calls are not decoded.
#[test]
fn trace_lines_carry_no_per_line_semantics_marker() {
    let mut plan = test_plan();
    plan.slots[0].semantic_authorized = false;
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.anchor = Some((0, 0));
    let line = tracer.on_event(&open_event(100, 0xdead_beef), &mut state);
    assert!(line.contains("C_OpenSession"), "{line}");
    assert!(!line.contains("[semantics unverified]"), "{line}");
    assert!(
        unverified_note().contains("not decoded"),
        "{}",
        unverified_note()
    );
    assert!(watches_unverified(&plan));
    assert!(!watches_unverified(&test_plan()));
    assert!(watches_unverified(&AttachPlan::from_slots(vec![])));
}

/// A sum whose calls name no second provider.
fn one(calls: u64, errors: u64, open: u64) -> crate::provider_sum::ProviderSum {
    let mut sum = crate::provider_sum::ProviderSum::default();
    sum.add(Some(crate::plan::ModuleId(0)), calls, errors, open);
    sum
}

/// Two providers: the tail's total is over both, and the passing-on
/// sentence stands between the total and the coverage line.
#[test]
fn terminal_summary_over_two_providers_says_a_passed_on_call_counts_twice() {
    let mut sum = one(49, 1, 0);
    sum.add(Some(crate::plan::ModuleId(1)), 54, 0, 1);
    let callers = CallerReasons::default();
    let tail = terminal_summary(
        &sum,
        &complete_evidence(),
        crate::cli::TextVerbosity::Quiet,
        &callers,
    );
    assert_eq!(
        tail[..3],
        [
            "103 completed calls; 1 returned error; 1 entry without an observed return."
                .to_string(),
            crate::provider_sum::PASSED_ON_CALLS.to_string(),
            "coverage: complete since the probes attached".to_string(),
        ]
    );
}

/// A library that was mapped before its probes were set stands right after
/// the coverage line, also when that line names another loss.
#[test]
fn terminal_summary_names_a_library_mapped_before_the_watch() {
    let mut ev = crate::render::tests::evidence();
    ev.event_loss = 1;
    let module = &mut ev.discovery.modules[0];
    module.path = "/opt/p11.so".into();
    module.early_use = crate::render::EarlyUse::BeforeWatch;
    module.unobserved_windows = Some(vec![crate::render::UnobservedWindow {
        start_ns: 50,
        end_ns: 900,
        reason: crate::render::UnobservedReason::PreAttach,
    }]);
    ev.verdict();
    let tail =
        |verbosity| terminal_summary(&one(19, 0, 0), &ev, verbosity, &CallerReasons::default());
    let line = "Mapped before the watch started, earlier calls are not counted: /opt/p11.so.";
    assert_eq!(tail(crate::cli::TextVerbosity::Concise)[2], line);
    assert_eq!(tail(crate::cli::TextVerbosity::Verbose)[2], line);
    let quiet = tail(crate::cli::TextVerbosity::Quiet);
    assert!(!quiet.iter().any(|told| told == line), "{quiet:?}");
}

/// One counter that cannot be read keeps the totals of the others, is named
/// in the text and in the record, and makes the trace PARTIAL.
#[test]
fn an_unread_counter_is_named_beside_the_totals_of_the_others() {
    use crate::metrics::PrearmFault::{Kernel, Stats};
    for (fault, totals, named) in [
        (Kernel, "3 completed calls", "nest_untracked"),
        (Stats, "At least 3 completed calls", "function calls (1)"),
    ] {
        let snapshot = crate::metrics::ConsumerFixture::new().quiet_legacy(Some(fault));
        let mut ev = complete_evidence();
        ev.note_snapshot(&snapshot);
        let quiet = crate::cli::TextVerbosity::Quiet;
        let tail = terminal_summary(&one(3, 0, 0), &ev, quiet, &CallerReasons::default());
        assert!(tail[0].starts_with(totals), "{tail:?}");
        assert!(tail[1].starts_with("coverage: partial"), "{tail:?}");
        assert!(tail[1].contains("counters not read, so unknown: "), "{tail:?}");
        assert!(tail[1].contains(named), "{tail:?}");
        let line = evidence_line(&ev, crate::attach::CapturePolicy::Allowlisted);
        let record: serde_json::Value =
            serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
        assert_eq!(record["completeness"], "PARTIAL");
        assert_eq!(
            Some(&record["legacy_collection"]),
            snapshot.legacy_collection().as_ref()
        );
    }
}

/// A withheld mechanism number must not look like "no mechanism".
#[test]
fn terminal_summary_counts_the_withheld_mechanism_numbers() {
    let mut ev = complete_evidence();
    ev.unregistered_standard_layout_mechanisms = 3;
    let tail = terminal_summary(
        &one(3, 0, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        &CallerReasons::default(),
    );
    let line = "mechanism value not in the registry (names unconfirmed): 3";
    assert!(tail.iter().any(|told| told == line), "{tail:?}");
}

/// CLI text: the trace tail reports totals, one coverage line, and
/// the `-v` hint in default text; verbose pairs machine names and
/// drops the hint, quiet drops the hint.
#[test]
fn terminal_summary_reports_totals_coverage_and_hint() {
    let mut ev = crate::render::tests::evidence();
    ev.event_loss = 1;
    ev.verdict();
    let callers = CallerReasons::default();
    let concise = terminal_summary(&one(19, 0, 0), &ev, crate::cli::TextVerbosity::Concise, &callers);
    assert_eq!(
        concise,
        vec![
            "19 completed calls; 0 returned errors; 0 entries without an observed return."
                .to_string(),
            "coverage: partial - calls may be missing (1 call record lost)".to_string(),
            crate::cli::VERBOSE_HINT.to_string(),
        ]
    );
    let verbose = terminal_summary(&one(19, 0, 0), &ev, crate::cli::TextVerbosity::Verbose, &callers);
    assert_eq!(verbose.len(), 2);
    assert!(verbose[1].contains("(event_loss)"), "{verbose:?}");
    assert!(
        !verbose.iter().any(|line| line.contains("-v")),
        "{verbose:?}"
    );
    let quiet = terminal_summary(&one(19, 0, 0), &ev, crate::cli::TextVerbosity::Quiet, &callers);
    assert_eq!(quiet.len(), 2);
    assert!(!quiet[1].contains("event_loss"), "{quiet:?}");
}

/// CLI text: the trace header labels the event clock. Trace
/// stamps are UTC wall time anchored to the kernel monotonic
/// clock, so the header says so once, after the identity note and
/// before the unverified note.
#[test]
fn trace_header_labels_utc_after_identity() {
    let plan = test_plan();
    assert_eq!(
        header(CapturePolicy::Allowlisted, &plan),
        "CAPTURE privacy=allowlisted\nTrace - completed call events in arrival order\nExecutable \
             labels use verified observed paths; event PID/TID remain diagnostic \
             identifiers.\nTrace times are UTC."
    );
    let unwatched = AttachPlan::from_slots(vec![]);
    assert!(
        header(CapturePolicy::Allowlisted, &unwatched).ends_with(
            "\nTrace times are UTC.\nCalls on unverified functions are not decoded (names only)."
        ),
        "the zone note precedes the unverified note"
    );
}

/// The trace tail attributes failures per caller: one row per failing
/// (caller, function) pair with its `CKR_*` reasons, named callers under
/// their owned-or-verified label, the rest under `Unknown executable`.
#[test]
fn caller_reasons_roll_up_per_caller_function_and_rv() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.set_owned_command(100, "/usr/bin/firefox".to_string());
    let pin = pkcs11_types::CkRv::PIN_INCORRECT.0;
    let general = pkcs11_types::CkRv::GENERAL_ERROR.0;
    let device = pkcs11_types::CkRv::DEVICE_ERROR.0;
    tracer.on_event(&call_event(100, 0, pin), &mut state);
    tracer.on_event(&call_event(100, 0, pin), &mut state);
    tracer.on_event(&call_event(100, 0, pkcs11_types::CkRv::OK.0), &mut state);
    tracer.on_event(&call_event(100, 1, general), &mut state);
    tracer.on_event(&call_event(200, 0, device), &mut state);
    let ev = complete_evidence();
    let tail = terminal_summary(
        &one(5, 4, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        tail,
        vec![
            "5 completed calls; 4 returned errors; 0 entries without an observed return."
                .to_string(),
            "coverage: complete since the probes attached".to_string(),
            "CALLER ERROR REASONS:".to_string(),
            "\"firefox\" (PID 100) exe=\"/usr/bin/firefox\": C_OpenSession: CKR_PIN_INCORRECT x2"
                .to_string(),
            "\"firefox\" (PID 100) exe=\"/usr/bin/firefox\": C_CloseSession: CKR_GENERAL_ERROR x1"
                .to_string(),
            "Unknown executable (PID 200): C_OpenSession: CKR_DEVICE_ERROR x1".to_string(),
            crate::cli::VERBOSE_HINT.to_string(),
        ]
    );
    let verbose = terminal_summary(
        &one(5, 4, 0),
        &ev,
        crate::cli::TextVerbosity::Verbose,
        tracer.caller_reasons(),
    );
    assert_eq!(verbose.len(), 6);
    assert_eq!(&verbose[2..6], &tail[2..6]);
}

/// One row's reason list is bounded in concise text (top three plus an
/// `and N more` tail) and complete under `-v`, like the profile view.
#[test]
fn caller_reasons_concise_bounds_reasons_and_verbose_lists_all() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    for (rv, n) in [
        (pkcs11_types::CkRv::GENERAL_ERROR.0, 5),
        (pkcs11_types::CkRv::DEVICE_ERROR.0, 4),
        (pkcs11_types::CkRv::PIN_INCORRECT.0, 3),
        (pkcs11_types::CkRv::CANCEL.0, 2),
        (pkcs11_types::CkRv::BUFFER_TOO_SMALL.0, 1),
    ] {
        for _ in 0..n {
            tracer.on_event(&call_event(50, 0, rv), &mut state);
        }
    }
    let ev = complete_evidence();
    let concise = terminal_summary(
        &one(15, 15, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        concise[3],
        "Unknown executable (PID 50): C_OpenSession: CKR_GENERAL_ERROR x5, \
             CKR_DEVICE_ERROR x4, CKR_PIN_INCORRECT x3, and 2 more"
    );
    let verbose = terminal_summary(
        &one(15, 15, 0),
        &ev,
        crate::cli::TextVerbosity::Verbose,
        tracer.caller_reasons(),
    );
    assert_eq!(
        verbose[3],
        "Unknown executable (PID 50): C_OpenSession: CKR_GENERAL_ERROR x5, \
             CKR_DEVICE_ERROR x4, CKR_PIN_INCORRECT x3, CKR_CANCEL x2, \
             CKR_BUFFER_TOO_SMALL x1"
    );
}

/// Success and pending returns are never reasons, and a trace whose
/// rendered lines hold no failures carries no section at any level.
#[test]
fn caller_reasons_exclude_ok_and_pending_and_clean_traces_have_no_section() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    let ok = pkcs11_types::CkRv::OK.0;
    tracer.on_event(&call_event(60, 0, ok), &mut state);
    tracer.on_event(&call_event(60, 0, ok), &mut state);
    tracer.on_event(
        &call_event(60, 0, pkcs11_types::CkRv::PENDING.0),
        &mut state,
    );
    tracer.on_event(
        &call_event(60, 0, pkcs11_types::CkRv::DEVICE_ERROR.0),
        &mut state,
    );
    let ev = complete_evidence();
    let tail = terminal_summary(
        &one(4, 1, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        tail[3],
        "Unknown executable (PID 60): C_OpenSession: CKR_DEVICE_ERROR x1"
    );

    let mut clean_state = State::new(&plan);
    let mut clean = Tracer::new(&plan);
    clean.on_event(&call_event(60, 0, ok), &mut clean_state);
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let tail = terminal_summary(&one(1, 0, 0), &ev, verbosity, clean.caller_reasons());
        assert!(
            !tail
                .iter()
                .any(|line| line.contains("CALLER ERROR REASONS")),
            "{tail:?}"
        );
        assert!(!tail.iter().any(|line| line.contains("PID 60")), "{tail:?}");
    }
    assert_eq!(
        terminal_summary(
            &one(1, 0, 0),
            &ev,
            crate::cli::TextVerbosity::Concise,
            clean.caller_reasons()
        )
        .len(),
        3
    );
}

/// Counted errors with no failure reasons among the rendered lines —
/// the failures never reached the stream — name that gap instead of
/// printing an empty section.
#[test]
fn caller_reasons_name_the_gap_when_errors_leave_no_rendered_failures() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.on_event(&call_event(60, 0, pkcs11_types::CkRv::OK.0), &mut state);
    let ev = complete_evidence();
    let tail = terminal_summary(
        &one(4, 3, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(tail[2], "CALLER ERROR REASONS:");
    assert_eq!(
        tail[3],
        "(3 errors counted; no failure reasons among rendered lines)"
    );
    let one = terminal_summary(
        &one(2, 1, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        one[3],
        "(1 error counted; no failure reasons among rendered lines)"
    );
}

/// A truncated stream's roll-up covers the rendered lines only, and
/// says so; an untruncated one carries no such note.
#[test]
fn caller_reasons_cover_rendered_lines_only_when_truncated() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.on_event(
        &call_event(70, 0, pkcs11_types::CkRv::DEVICE_ERROR.0),
        &mut state,
    );
    let mut ev = complete_evidence();
    ev.trace_truncated = true;
    let tail = terminal_summary(
        &one(1, 1, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        tail[tail.len() - 2],
        "(caller reasons cover rendered lines only; trace truncated)"
    );
    ev.trace_truncated = false;
    let whole = terminal_summary(
        &one(1, 1, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert!(
        !whole
            .iter()
            .any(|line| line.contains("rendered lines only")),
        "{whole:?}"
    );
}

/// A roll-up row names its caller exactly as the lines do, hostile
/// bytes quoted the same way — never a second spelling.
#[test]
fn caller_reasons_quote_hostile_caller_names_like_lines() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.set_owned_command(100, "/x/a\"b".to_string());
    let line = tracer.on_event(
        &call_event(100, 0, pkcs11_types::CkRv::DEVICE_ERROR.0),
        &mut state,
    );
    assert!(
        line.contains("\"a\\\"b\" (PID 100, TID 1) exe=\"/x/a\\\"b\""),
        "{line}"
    );
    let ev = complete_evidence();
    let tail = terminal_summary(
        &one(1, 1, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        tail[3],
        "\"a\\\"b\" (PID 100) exe=\"/x/a\\\"b\": C_OpenSession: CKR_DEVICE_ERROR x1"
    );
}

/// Rows read worst-first: callers by failure count, then pid; functions
/// within a caller by failure count, then name.
#[test]
fn caller_reasons_sort_by_failures_then_identity() {
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.on_event(
        &call_event(300, 0, pkcs11_types::CkRv::DEVICE_ERROR.0),
        &mut state,
    );
    tracer.on_event(
        &call_event(100, 0, pkcs11_types::CkRv::PIN_INCORRECT.0),
        &mut state,
    );
    tracer.on_event(
        &call_event(100, 1, pkcs11_types::CkRv::GENERAL_ERROR.0),
        &mut state,
    );
    tracer.on_event(
        &call_event(200, 0, pkcs11_types::CkRv::CANCEL.0),
        &mut state,
    );
    tracer.on_event(
        &call_event(200, 0, pkcs11_types::CkRv::CANCEL.0),
        &mut state,
    );
    let ev = complete_evidence();
    let tail = terminal_summary(
        &one(5, 5, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        &tail[2..7],
        &[
            "CALLER ERROR REASONS:".to_string(),
            "Unknown executable (PID 100): C_CloseSession: CKR_GENERAL_ERROR x1".to_string(),
            "Unknown executable (PID 100): C_OpenSession: CKR_PIN_INCORRECT x1".to_string(),
            "Unknown executable (PID 200): C_OpenSession: CKR_CANCEL x2".to_string(),
            "Unknown executable (PID 300): C_OpenSession: CKR_DEVICE_ERROR x1".to_string(),
        ]
    );
}

/// The verified executable label wins over the owned command's spawn
/// path in the roll-up, exactly as on the line itself.
#[test]
fn caller_reasons_use_the_verified_executable_label() {
    use crate::discovery::engine::tests::detailed_proof_driver::verified_fixture_with_link;
    use crate::trace_identity::TraceIdentityStore;
    let (proof, receipt) = verified_fixture_with_link(b"/usr/bin/firefox");
    let key = receipt.key();
    let mut store = TraceIdentityStore::new(proof);
    store.admit(receipt).unwrap();
    let plan = test_plan();
    let mut state = State::new(&plan);
    let mut tracer = Tracer::new(&plan);
    tracer.set_owned_command(key.pid, "/other/binary".to_string());
    let mut ev = call_event(key.pid, 0, pkcs11_types::CkRv::DEVICE_ERROR.0);
    ev.ts_ns = 20;
    let (line, _) =
        tracer.on_event_process_with_executable(&ev, key, &mut state, store.lookup(key, 20));
    assert!(line.contains("exe=\"/usr/bin/firefox\""), "{line}");
    assert!(!line.contains("other"), "{line}");
    let evidence = complete_evidence();
    let tail = terminal_summary(
        &one(1, 1, 0),
        &evidence,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        tail[3],
        format!(
            "\"firefox\" (PID {}) exe=\"/usr/bin/firefox\": C_OpenSession: CKR_DEVICE_ERROR x1",
            key.pid
        )
    );
}

/// Lines rendered without admitted history still join the roll-up
/// under the caller identity they show.
#[test]
fn rejected_history_lines_join_the_caller_rollup() {
    let plan = test_plan();
    let mut tracer = Tracer::new(&plan);
    let bad = pkcs11_types::CkRv::SESSION_HANDLE_INVALID.0;
    tracer.on_rejected_history(&call_event(400, 1, bad));
    let ev = complete_evidence();
    let tail = terminal_summary(
        &one(1, 1, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        tracer.caller_reasons(),
    );
    assert_eq!(
        tail[3],
        "Unknown executable (PID 400): C_CloseSession: CKR_SESSION_HANDLE_INVALID x1"
    );

    let mut owned = Tracer::new(&plan);
    owned.set_owned_command(400, "/sbin/cryptsetup".to_string());
    owned.on_rejected_history(&call_event(400, 1, bad));
    let tail = terminal_summary(
        &one(1, 1, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        owned.caller_reasons(),
    );
    assert_eq!(
        tail[3],
        "\"cryptsetup\" (PID 400) exe=\"/sbin/cryptsetup\": C_CloseSession: \
             CKR_SESSION_HANDLE_INVALID x1"
    );
}

/// B0 sizes: `note()` records failing lines only — OK/PENDING never
/// occupy the roll-up, so a clean caller leaves no entry at all.
#[test]
fn caller_reasons_note_skips_ok_and_pending() {
    let ok = pkcs11_types::CkRv::OK.0;
    let pending = pkcs11_types::CkRv::PENDING.0;
    let device = pkcs11_types::CkRv::DEVICE_ERROR.0;
    let mut reasons = CallerReasons::default();
    for _ in 0..3 {
        reasons.note(60, None, "C_OpenSession", ok);
    }
    for _ in 0..2 {
        reasons.note(60, None, "C_OpenSession", pending);
    }
    assert_eq!(reasons.caller_entries(), 0);
    assert_eq!(reasons.row_entries(), 0);
    assert!(!reasons.overflowed());
    assert_eq!(reasons.folded_lines(), 0);
    reasons.note(60, None, "C_OpenSession", device);
    assert_eq!(reasons.caller_entries(), 1);
    assert_eq!(reasons.row_entries(), 1);
}

/// B0 cap: the roll-up retains at most 4096 failing callers; further
/// distinct callers fold into one bounded "(other callers)" row per
/// (function, rv), rendered after the retained callers.
#[test]
fn caller_reasons_fold_overflow_callers_past_4096() {
    let device = pkcs11_types::CkRv::DEVICE_ERROR.0;
    let mut reasons = CallerReasons::default();
    for pid in 0..4096u32 {
        reasons.note(pid, None, "C_OpenSession", device);
    }
    assert_eq!(reasons.caller_entries(), MAX_CALLER_REASONS_CALLERS);
    assert!(!reasons.overflowed());
    for pid in 4096..4099u32 {
        reasons.note(pid, None, "C_OpenSession", device);
    }
    assert_eq!(reasons.caller_entries(), MAX_CALLER_REASONS_CALLERS);
    assert!(reasons.overflowed());
    assert_eq!(reasons.folded_lines(), 3);
    // A retained caller still counts exactly past the cap.
    reasons.note(7, None, "C_OpenSession", device);
    assert_eq!(reasons.folded_lines(), 3);
    assert_eq!(reasons.caller_entries(), MAX_CALLER_REASONS_CALLERS);
    let ev = complete_evidence();
    let tail = terminal_summary(
        &one(4100, 4100, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        &reasons,
    );
    let folded = tail
        .iter()
        .rposition(|line| line.contains("(other callers)"))
        .expect("the fold renders plainly");
    assert_eq!(
        tail[folded],
        "(other callers): C_OpenSession: CKR_DEVICE_ERROR x3"
    );
    assert!(
        tail[..folded]
            .iter()
            .all(|line| !line.contains("(other callers)")),
        "the fold renders after every retained caller"
    );
    assert!(
        tail[..folded]
            .iter()
            .any(|line| line.contains("PID 7") && line.contains("CKR_DEVICE_ERROR x2")),
        "retained callers keep exact counts past the cap"
    );
}

/// B0 EVIDENCE: `caller_reasons_overflow` is absent under the cap and
/// a counted gap past it.
#[test]
fn caller_reasons_overflow_evidence_field_counts_the_fold() {
    let device = pkcs11_types::CkRv::DEVICE_ERROR.0;
    let ev = empty_evidence();
    let mut under = CallerReasons::default();
    under.note(1, None, "C_OpenSession", device);
    let line = evidence_line_with_caller_overflow(
        &ev,
        crate::attach::CapturePolicy::Allowlisted,
        &under,
    );
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert!(value.get("caller_reasons_overflow").is_none(), "{value}");
    let mut over = CallerReasons::default();
    for pid in 0..4097u32 {
        over.note(pid, None, "C_OpenSession", device);
    }
    let line = evidence_line_with_caller_overflow(
        &ev,
        crate::attach::CapturePolicy::Allowlisted,
        &over,
    );
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert_eq!(
        value["caller_reasons_overflow"],
        serde_json::json!({"folded_lines": 1, "folded_rows": 1})
    );
    // The legacy entry point never carries the field.
    let legacy = evidence_line(&ev, crate::attach::CapturePolicy::Allowlisted);
    let legacy_value: serde_json::Value =
        serde_json::from_str(legacy.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert!(legacy_value.get("caller_reasons_overflow").is_none());
}

/// B0 fold shape: overflow groups by function, not by pair — one
/// rendered line per function with worst-first reasons — while
/// `folded_rows` counts the folded (function, rv) pairs.
#[test]
fn caller_reasons_fold_groups_overflow_by_function_worst_first() {
    let device = pkcs11_types::CkRv::DEVICE_ERROR.0;
    let general = pkcs11_types::CkRv::GENERAL_ERROR.0;
    let mut reasons = CallerReasons::default();
    for pid in 0..4096u32 {
        reasons.note(pid, None, "C_OpenSession", device);
    }
    assert!(!reasons.overflowed());
    let mut pid = 4096u32;
    for (function, rv, n) in [
        ("C_Login", device, 5),
        ("C_Login", general, 3),
        ("C_OpenSession", general, 2),
    ] {
        for _ in 0..n {
            reasons.note(pid, None, function, rv);
            pid += 1;
        }
    }
    assert!(reasons.overflowed());
    assert_eq!(reasons.folded_lines(), 10);
    assert_eq!(reasons.folded_rows(), 3);
    let ev = complete_evidence();
    let tail = terminal_summary(
        &one(4106, 4106, 0),
        &ev,
        crate::cli::TextVerbosity::Concise,
        &reasons,
    );
    let folded: Vec<&str> = tail
        .iter()
        .filter(|line| line.contains("(other callers)"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        folded,
        [
            "(other callers): C_Login: CKR_DEVICE_ERROR x5, CKR_GENERAL_ERROR x3",
            "(other callers): C_OpenSession: CKR_GENERAL_ERROR x2",
        ]
    );
    // The verbose fold shows the same grouped lines: two reasons need
    // no concise bounding, so both views agree exactly.
    let verbose = terminal_summary(
        &one(4106, 4106, 0),
        &ev,
        crate::cli::TextVerbosity::Verbose,
        &reasons,
    );
    let folded_verbose: Vec<&str> = verbose
        .iter()
        .filter(|line| line.contains("(other callers)"))
        .map(String::as_str)
        .collect();
    assert_eq!(folded_verbose, folded);
    // The EVIDENCE gap conserves the fold: ten folded lines over three
    // folded pairs, matching the rendered rows above.
    let line = evidence_line_with_caller_overflow(
        &empty_evidence(),
        crate::attach::CapturePolicy::Allowlisted,
        &reasons,
    );
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("EVIDENCE ").unwrap()).unwrap();
    assert_eq!(
        value["caller_reasons_overflow"],
        serde_json::json!({"folded_lines": 10, "folded_rows": 3})
    );
}
