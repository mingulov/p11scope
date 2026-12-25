
/// A provider as the report names it.
fn provider(id: u32, class: &'static str, path: &str) -> DiscoveredModule {
    let mut module = discovered_fixture();
    module.id = ModuleId(id);
    module.admission_class = Some(class);
    module.dev = (8, 1);
    module.ino = u64::from(id) * 10 + 1;
    module.path = path.into();
    module
}

/// A row of provider `id` with returned errors.
fn provider_row(id: u32, calls: u64, errors: u64, open: u64) -> SlotReport {
    let mut row = report("C_Sign", calls, open, false);
    row.module = Some(ModuleId(id));
    row.errors = errors;
    row
}

/// Every text and JSON report of a capture, for each command that reads
/// report rows: `profile` and `metrics` JSON, the summary under `run` and
/// `profile`, and the live frame.
fn assert_total_is_the_sum(rows: &[SlotReport], ev: &Evidence, several: bool) {
    let sum = |field: fn(&SlotReport) -> u64| rows.iter().map(field).sum::<u64>();
    let (calls, errors, open) = (
        sum(|row| row.calls),
        sum(|row| row.errors),
        sum(|row| row.in_flight),
    );
    let line = totals_line(calls, errors, open);
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let texts = [
        scope_summary_with_verbosity("pid", rows, ev, crate::cli::TextVerbosity::Concise),
        scope_summary_with_verbosity("system", rows, ev, crate::cli::TextVerbosity::Verbose),
        scope_summary_with_verbosity("cgroup", rows, ev, crate::cli::TextVerbosity::Quiet),
        live_scoped(
            rows,
            ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        ),
    ];
    for text in texts {
        assert!(text.contains(&line), "{line}: {text}");
        assert_eq!(
            text.matches(crate::provider_sum::PASSED_ON_CALLS).count(),
            usize::from(several),
            "{text}"
        );
        assert!(!text.contains("forwarding layer)"), "{text}");
    }
    let documents = [
        json(rows, ev, &capture_fixture(), false),
        profile_json(
            rows,
            VersionedEvidence::wrap(ev),
            &state_fixture(),
            &capture_fixture(),
            false,
        ),
    ];
    for document in documents {
        let totals = &document["layer_totals"];
        assert_eq!(totals["logical"]["calls"], calls, "{totals}");
        assert_eq!(totals["logical"]["errors"], errors, "{totals}");
        assert_eq!(totals["logical"]["in_flight"], open, "{totals}");
        assert_eq!(
            totals["forwarding"],
            serde_json::json!({"calls": 0, "errors": 0, "in_flight": 0})
        );
        assert_eq!(totals["made_by_recorded"], false);
        let functions = document["functions"].as_array().unwrap();
        assert_eq!(functions.len(), rows.len());
        assert!(
            functions.iter().all(|row| row["forwarding_layer"] == false),
            "{document}"
        );
    }
}

/// A proxy closure array keeps its calls beside the provider behind it:
/// the kind of file takes nothing out of the total.
#[test]
fn two_providers_add_up_and_say_a_passed_on_call_counts_at_each() {
    let mut ev = evidence();
    ev.discovery.modules = vec![
        provider(7, "closure_array", "/opt/libforward.so"),
        provider(8, "corroborated", "/opt/libbackend.so"),
    ];
    ev.verdict();
    let rows = [provider_row(7, 55, 1, 0), provider_row(8, 56, 0, 2)];
    assert_total_is_the_sum(&rows, &ev, true);
}

#[test]
fn three_providers_of_a_chain_add_up() {
    let mut ev = evidence();
    ev.discovery.modules = vec![
        provider(7, "closure_array", "/opt/libproxy.so"),
        provider(8, "corroborated", "/opt/libspy.so"),
        provider(9, "corroborated", "/opt/libbackend.so"),
    ];
    ev.verdict();
    let rows = [
        provider_row(7, 49, 0, 0),
        provider_row(8, 54, 3, 0),
        provider_row(9, 54, 3, 1),
    ];
    assert_total_is_the_sum(&rows, &ev, true);
}

/// One provider with calls reads as before, whatever else is mapped or
/// refused beside it.
#[test]
fn one_provider_with_calls_adds_no_sentence() {
    let mut ev = evidence();
    ev.discovery.modules = vec![
        provider(7, "closure_array", "/opt/libforward.so"),
        provider(8, "corroborated", "/opt/libbackend.so"),
    ];
    ev.verdict();
    let rows = [provider_row(7, 695, 0, 0), provider_row(8, 0, 0, 0)];
    assert_total_is_the_sum(&rows, &ev, false);
}

/// Returned errors or an open entry alone make a second provider.
#[test]
fn errors_or_an_open_entry_alone_count_as_a_second_provider() {
    let mut ev = evidence();
    ev.discovery.modules = vec![
        provider(7, "closure_array", "/opt/libforward.so"),
        provider(8, "corroborated", "/opt/libbackend.so"),
    ];
    ev.verdict();
    for second in [provider_row(8, 0, 3, 0), provider_row(8, 0, 0, 2)] {
        assert_total_is_the_sum(&[provider_row(7, 500, 0, 0), second], &ev, true);
    }
}

/// A proxy refused at first and hooked afterwards has counted rows: the
/// line about its file must not say that calls to it are not counted.
#[test]
fn a_refused_file_beside_counted_rows_says_the_hooks_were_set_late() {
    const REFUSED: &str = "a proxy closure array in a detailed capture attaches only its \
                           published tables (a proxy closure array is admitted whole)";
    let mut ev = evidence();
    ev.discovery.modules = vec![
        provider(7, "closure_array", "/opt/libforward.so"),
        provider(8, "corroborated", "/opt/libbackend.so"),
    ];
    ev.discovery.modules_skipped = vec![SkippedOut {
        name: "/opt/libforward.so".into(),
        reason: REFUSED.into(),
    }];
    ev.verdict();
    let rows = [provider_row(7, 48, 0, 0), provider_row(8, 49, 0, 0)];
    for (verbosity, late) in [
        (
            crate::cli::TextVerbosity::Concise,
            "  /opt/libforward.so: hooks were set late; earlier calls may be missing\n",
        ),
        (
            crate::cli::TextVerbosity::Verbose,
            "  /opt/libforward.so: hooks were set late; earlier calls may be missing (at first: ",
        ),
    ] {
        ev.watched_late = watched_late(&ev, &rows);
        let text = scope_summary_with_verbosity("system", &rows, &ev, verbosity);
        assert!(text.contains(late), "{text}");
        assert!(!text.contains("calls made to it are not counted"), "{text}");
        assert!(text.contains("1 provider file watched late"), "{text}");
        assert!(!text.contains("provider file not watched"), "{text}");
        // Without a counted row at the file the refusal stands as it is.
        ev.watched_late = watched_late(&ev, &rows[1..]);
        let text = scope_summary_with_verbosity("system", &rows[1..], &ev, verbosity);
        assert!(text.contains("calls made to it are not counted"), "{text}");
        assert!(text.contains("1 provider file not watched"), "{text}");
        assert!(!text.contains("hooks were set late"), "{text}");
        assert!(!text.contains("watched late"), "{text}");
    }
}

/// Programs that ran before the hooks may have called, whatever the scope.
#[test]
fn a_complete_capture_is_complete_since_the_probes_attached() {
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    for scope in ["system", "cgroup", "pid"] {
        let text = scope_summary(scope, &[], &ev);
        assert!(
            text.contains("coverage: complete since the probes attached\n"),
            "{text}"
        );
    }
}

/// The mechanism and session counts of two providers carry the sentence.
#[test]
fn mechanism_and_session_counts_of_two_providers_carry_the_sentence() {
    let ev = evidence();
    let rows = [provider_row(7, 49, 0, 0), provider_row(8, 49, 0, 0)];
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
        [(1, Default::default())].into_iter().collect();
    for (rows, several) in [(&rows[..], true), (&rows[..1], false)] {
        let text = live_scoped(
            rows,
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "system",
            &mechanisms,
        );
        let table = &text[text.find("MECHANISM").expect("mechanism table")..];
        assert_eq!(
            table.contains(crate::provider_sum::PASSED_ON_CALLS),
            several,
            "{text}"
        );
    }
}

/// A row without a sole owner is in the total; it is its file's provider's
/// for telling one provider from two.
#[test]
fn an_unowned_row_counts_for_the_provider_of_its_file() {
    let mut ev = evidence();
    ev.discovery.modules = vec![
        provider(7, "closure_array", "/opt/libforward.so"),
        provider(8, "corroborated", "/opt/libbackend.so"),
    ];
    ev.verdict();
    let mut stray = report("unknown#3", 500, 0, false);
    stray.module_unresolved = true;
    stray.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 81,
        sha256: None,
    });
    assert_total_is_the_sum(&[provider_row(7, 744, 0, 0), stray.clone()], &ev, true);
    assert_total_is_the_sum(&[provider_row(8, 744, 0, 0), stray], &ev, false);
}

/// A `--module` input that matched no mapped file is named in text —
/// a typo'd provider path must never print as a silent empty capture.
#[test]
fn unmatched_module_inputs_are_named() {
    let mut ev = evidence();
    ev.discovery.modules = Vec::new();
    ev.discovery.unmatched_modules = vec!["/nonexistent/pkcs11.so".into()];
    ev.verdict();
    let text = scope_summary("pid", &[], &ev);
    assert!(
        text.contains("/nonexistent/pkcs11.so") && text.contains("Unmatched --module inputs"),
        "unmatched --module inputs are named: {text}"
    );
}

/// The JSON twin of the unmatched-modules text line: an input that
/// matched nothing is machine-readable, omitted when empty.
#[test]
fn unmatched_module_inputs_are_serialized() {
    let mut ev = evidence();
    ev.discovery.unmatched_modules = vec!["/nonexistent/pkcs11.so".into()];
    ev.verdict();
    let json = serde_json::to_value(&ev).unwrap();
    assert_eq!(json["unmatched_modules"][0], "/nonexistent/pkcs11.so");
    let mut empty = evidence();
    empty.verdict();
    let empty_json = serde_json::to_value(&empty).unwrap();
    assert!(
        empty_json.get("unmatched_modules").is_none(),
        "empty unmatched_modules is omitted"
    );
}

/// A library that the first scan found in a program was used before its
/// probes were set, for all anyone knows: `profile` says so in one line. The
/// twins say nothing: a library found later (`run` hooks it before its first
/// call, with the same kind of window), a proof that nothing was missed, and
/// a `--module` file, which is hooked whether or not a program maps it.
#[test]
fn a_library_mapped_before_its_probes_were_set_is_named_once() {
    let window = |reason| UnobservedWindow {
        start_ns: 50,
        end_ns: 900,
        reason,
    };
    let summary = |sources: &[&'static str], windows: &[UnobservedWindow], count: u32| {
        let mut ev = evidence();
        ev.discovery.modules = (1..=count)
            .map(|id| {
                let mut module = provider(id, "scan", &format!("/opt/lib{id}.so"));
                module.sources = sources.to_vec();
                module.unobserved_windows = Some(windows.to_vec());
                module
            })
            .collect();
        ev.verdict();
        [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
            crate::cli::TextVerbosity::Quiet,
        ]
        .map(|verbosity| scope_summary_with_verbosity("system", &[], &ev, verbosity))
    };
    const LINE: &str = "Mapped before the watch started, earlier calls are not counted: ";
    let early = [window(UnobservedReason::PreAttach)];
    let [concise, verbose, quiet] = summary(&["scan"], &early, 1);
    for text in [concise, verbose] {
        assert_eq!(text.matches(LINE).count(), 1, "{text}");
        assert!(text.contains(&format!("{LINE}/opt/lib1.so.\n")), "{text}");
    }
    assert!(!quiet.contains(LINE), "{quiet}");
    let [several, ..] = summary(&["scan"], &early, 5);
    assert!(
        several.contains(&format!(
            "{LINE}/opt/lib1.so, /opt/lib2.so, /opt/lib3.so, and 2 more.\n"
        )),
        "{several}"
    );
    for (sources, windows) in [
        (
            &["scan"][..],
            &[window(UnobservedReason::LateDiscovery)][..],
        ),
        (&["scan"], &[]),
        (&["prearm", "scan"], &early),
        (&["manifest"], &early),
    ] {
        for text in summary(sources, windows, 1) {
            assert!(!text.contains(LINE), "{sources:?} {windows:?}: {text}");
        }
    }
}
