/// A row of a function that was only counted.
fn counted_row(name: &str, calls: u64) -> SlotReport {
    let mut row = report(name, calls, 0, false);
    row.argument_reads = crate::metrics::ArgumentReads::Never;
    row
}

fn judged(ev: &mut Evidence, rows: &[SlotReport]) -> (bool, String) {
    ev.calls_behind_doubts = Some(completeness::RowDoubts::of(rows));
    ev.verdict();
    let text = scope_summary_with_verbosity("pid", rows, ev, crate::cli::TextVerbosity::Concise);
    let trace = crate::trace::terminal_summary(
        &crate::provider_sum::ProviderSum::of_rows(rows, &[]),
        ev,
        crate::cli::TextVerbosity::Concise,
        &Default::default(),
    )
    .join("\n");
    // `profile`, `run` and `trace` say the same word and the same notes.
    let said = |all: &str| {
        all.lines()
            .filter(|line| line.starts_with("coverage:") || line.starts_with("note:"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(said(&text), said(&trace));
    (ev.completeness == "PARTIAL", text)
}

/// A cause costs data only when such a function was called; else it is a note.
#[test]
fn a_doubt_is_partial_only_when_it_can_cost_data() {
    type Setup = fn(&mut Evidence);
    type Row = fn(u64) -> SlotReport;
    let unverified: Setup = |ev| ev.semantic_unverified_slots = 1;
    let sign: Row = |calls| counted_row("C_SignInit", calls);
    let aliased: Setup = |ev| ev.aliased = vec![vec!["C_A".into(), "C_B".into()]];
    let shared_address: Row = |calls| {
        let mut row = report("C_GetSlotList", calls, 0, true);
        row.argument_reads = crate::metrics::ArgumentReads::Never;
        row
    };
    let two_files: Setup = |ev| ev.discovery.module_ambiguous = 1;
    let claimed: Row = |calls| {
        let mut row = report("C_GetSlotList", calls, 0, false);
        row.module_ambiguous = true;
        row
    };
    for (label, setup, row, note) in [
        ("unverified", unverified, sign, "names are unconfirmed"),
        (
            "shared address",
            aliased,
            shared_address,
            "none of these was called",
        ),
        ("two files", two_files, claimed, "none of these was called"),
    ] {
        for (calls, partial) in [(0, false), (3, true)] {
            let mut ev = evidence();
            setup(&mut ev);
            let (is_partial, text) = judged(&mut ev, &[row(calls)]);
            assert_eq!(is_partial, partial, "{label} {calls}: {text}");
            if !partial {
                assert!(text.contains(note), "{label} {calls}: {text}");
            }
        }
    }

    // A function without arguments to show loses nothing when only counted.
    let mut ev = evidence();
    ev.semantic_unverified_slots = 1;
    let (partial, text) = judged(&mut ev, &[counted_row("C_GetSlotList", 9)]);
    assert!(!partial, "{text}");
    // `--mode metrics` asks for no argument.
    let mut ev = evidence();
    ev.semantic_unverified_slots = 1;
    ev.facts.counts_only = true;
    let (partial, text) = judged(&mut ev, &[sign(9)]);
    assert!(!partial, "{text}");
    // A function with no name may have anything to show.
    let mut ev = evidence();
    ev.semantic_unverified_slots = 1;
    assert!(judged(&mut ev, &[counted_row("unknown", 1)]).0);
    // Read arguments are not missing.
    let mut ev = evidence();
    ev.semantic_unverified_slots = 1;
    assert!(!judged(&mut ev, &[report("C_SignInit", 9, 0, false)]).0);
}

#[test]
fn child_programs_of_a_pid_scope_are_a_note() {
    for (seen, said) in [
        (Some(1), "note: 1 child program of the observed process"),
        (Some(3), "note: 3 child programs of the observed process"),
        (
            None,
            "note: child programs of the observed process are not included",
        ),
    ] {
        let mut ev = evidence();
        ev.child_programs_not_included = Some(seen);
        let (partial, text) = judged(&mut ev, &[]);
        assert!(!partial, "{text}");
        assert!(text.contains(said), "{text}");
    }
    let (_, text) = judged(&mut evidence(), &[]);
    assert!(!text.contains("child program"), "{text}");
}

/// `inventory` uses the same rule over its own store.
#[test]
fn each_inventory_loss_alone_is_partial() {
    use completeness::{Cause, report_is_partial};
    assert!(!report_is_partial(&[], false));
    assert!(report_is_partial(&[], true));
    for cause in [
        Cause::Gaps(1),
        Cause::Refused(1),
        Cause::ProviderInfoRefused(1),
        Cause::PendingAggregates(1),
        Cause::GapsNotShown(1),
        Cause::UsedBeforeHooks(vec!["/x.so".into()]),
    ] {
        assert!(report_is_partial(std::slice::from_ref(&cause), false), "{cause:?}");
        assert!(cause.inventory_reason().is_some(), "{cause:?}");
    }
    let mapped = Cause::MappedBeforeWatch(vec!["/x.so".into()]);
    assert!(!report_is_partial(std::slice::from_ref(&mapped), false));
}

#[test]
fn the_sentence_about_early_calls_has_one_maker() {
    use completeness::{Cause, early_calls_sentence};
    assert_eq!(early_calls_sentence(&[Cause::Gaps(1)]), None);
    assert_eq!(
        early_calls_sentence(&[Cause::MappedBeforeWatch(
            vec!["/b.so".into(), "/a.so".into()]
        )])
        .as_deref(),
        Some("Mapped before the watch started, earlier calls are not counted: /a.so, /b.so.")
    );
    let late = early_calls_sentence(&[Cause::UsedBeforeHooks(vec!["/a.so".into()])]).unwrap();
    assert!(late.starts_with("A program could use this library before"), "{late}");
}

/// The one rule over the times, for every command. The report begins at 100.
#[test]
fn calls_are_missing_only_when_the_hooks_came_after_the_beginning_and_the_first_use() {
    use completeness::{EarlyUse::*, FirstUse, LibraryTimes};
    for (first_use, by_then, later) in [
        (FirstUse::NotBeforeHooks, Nothing, Nothing),
        (FirstUse::BeforeBeginning, BeforeWatch, BeforeHooks),
        (FirstUse::AfterBeginning, Nothing, BeforeHooks),
        (FirstUse::Unknown, MaybeBeforeWatch, BeforeHooks),
    ] {
        for (begins_ns, hooked_ns, wanted) in [
            (Some(100), Some(90), by_then),
            (Some(100), Some(100), by_then),
            (Some(100), Some(101), later),
            // A time that is not known proves nothing.
            (Some(100), None, later),
            (None, Some(90), later),
        ] {
            let times = LibraryTimes {
                begins_ns,
                hooked_ns,
                first_use,
            };
            assert_eq!(times.early_use(), wanted, "{times:?}");
        }
    }
}

/// `run`, `profile`, `trace` and `metrics`: calls missing since the beginning
/// are a loss, calls before it are only told.
#[test]
fn a_library_used_before_its_hooks_is_partial_and_one_mapped_before_is_not() {
    for (early_use, partial, said) in [
        (EarlyUse::BeforeHooks, true, "before all its functions were hooked"),
        (EarlyUse::BeforeWatch, false, "Mapped before the watch started"),
        (EarlyUse::MaybeBeforeWatch, false, "may have used this library then"),
        (EarlyUse::Nothing, false, ""),
    ] {
        for counts_only in [false, true] {
            let mut library = discovered_fixture();
            library.early_use = early_use;
            let mut ev = evidence();
            ev.facts.counts_only = counts_only;
            ev.discovery.modules = vec![library];
            let (got, text) = judged(&mut ev, &[]);
            let case = format!("{early_use:?} {counts_only}\n{text}");
            assert_eq!(got, partial, "{case}");
            assert!(text.contains(said), "{case}");
            assert_eq!(!said.is_empty(), early_calls_line(&ev).is_some(), "{case}");
        }
    }
}

/// A called function without a name is a loss in every command; one that was
/// not called, or whose name is only unconfirmed, is told and no more.
#[test]
fn a_called_function_without_a_name_is_partial_in_every_command() {
    for counts_only in [false, true] {
        for (name, calls, partial) in [
            (crate::plan::UNKNOWN_FUNCTION_NAME, 9, true),
            (crate::plan::UNKNOWN_FUNCTION_NAME, 0, false),
            ("C_GetSlotList", 9, false),
        ] {
            let mut ev = evidence();
            ev.facts.counts_only = counts_only;
            let (got, text) = judged(&mut ev, &[counted_row(name, calls)]);
            let case = format!("{counts_only} {name} {calls}\n{text}");
            assert_eq!(got, partial, "{case}");
            assert_eq!(text.contains("have no name"), partial, "{case}");
        }
    }
}

/// An end that nothing proves is named beside every other reason, and no text
/// claims whole counts then.
#[test]
fn an_unproven_end_is_named_and_no_text_claims_whole_counts() {
    for proven in [true, false] {
        let mut ev = evidence();
        ev.settle_terminal();
        ev.drain_proven = proven;
        ev.discovery.module_ambiguous = 1;
        let mut row = report("C_GetSlotList", 3, 0, false);
        row.module_ambiguous = true;
        let (partial, text) = judged(&mut ev, &[row]);
        assert!(partial, "{text}");
        assert_eq!(text.contains("counts complete"), proven, "{text}");
        ev.discovery.module_ambiguous = 1;
        let quiet = report("C_GetSlotList", 0, 0, false);
        let (_, text) = judged(&mut ev, &[quiet]);
        assert_eq!(text.contains("coverage incomplete"), !proven, "{text}");
        assert_eq!(text.contains("end of capture not fully confirmed"), !proven, "{text}");
    }
}
