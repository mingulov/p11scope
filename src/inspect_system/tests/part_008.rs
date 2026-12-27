
/// Item 10: unexamined-maps skips with different counts fold to one
/// plain concise line; verbose lists each pid record.
#[test]
fn concise_folds_unexamined_maps_gaps_to_one_plain_line() {
    let mut catalog = catalog_with(Vec::new());
    for (pid, count) in [(11u32, 13usize), (12, 14), (13, 9)] {
        catalog.skipped.push(unexamined_maps_gap(pid, count));
    }
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains(
            "3 processes map libraries that were not deep-scanned (may hide providers)"
        ),
        "{concise}"
    );
    assert_eq!(
        concise
            .lines()
            .filter(|line| line.starts_with("skipped"))
            .count(),
        1,
        "{concise}"
    );
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("maps 13 shared objects"), "{verbose}");
    assert!(verbose.contains("maps 14 shared objects"), "{verbose}");
}

/// Item 10 retired: over-capacity file skips no longer fold by
/// cap — the size wording is retired, so each record renders on
/// its own concise line like any other reason. Verbose lists each
/// record, as before.
#[test]
fn concise_lists_size_gaps_per_row_without_a_cap_fold() {
    let mut catalog = catalog_with(Vec::new());
    for (pid, size) in [(21u32, 619346888u64), (22, 600000000)] {
        catalog.skipped.push(PidGap::member(
            pid,
            Skipped {
                subject: format!("/proc/{pid}/root/usr/lib/big.so"),
                reason: format!("too_large ({size} bytes; per-object cap is 536870912)"),
            },
        ));
    }
    catalog.skipped.push(PidGap::member(
        23,
        Skipped {
            subject: "/proc/23/root/usr/lib/huge.so".into(),
            reason: "object is 607976096 bytes; limit is 536870912".into(),
        },
    ));
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(!concise.contains("MiB not read"), "{concise}");
    assert_eq!(
        concise
            .lines()
            .filter(|line| line.starts_with("skipped"))
            .count(),
        3,
        "{concise}"
    );
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("too_large (619346888 bytes"), "{verbose}");
    assert!(
        verbose.contains("object is 607976096 bytes; limit is 536870912"),
        "{verbose}"
    );
}

/// A too-large object in a foreign-root view keeps its own
/// concise record: the size-cap reason renders per-row beside —
/// never inside — the foreign-root fold, and JSON keeps every
/// object.
#[test]
fn foreign_view_size_gap_renders_beside_the_foreign_fold() {
    let mut catalog = catalog_with(Vec::new());
    let foreign = "opening object within retained target root: No such file or directory (os error 2) (target root /etc/avahi differs from the observer root)";
    for (pid, subject) in [(31u32, "/lib/a.so"), (31, "/lib/b.so")] {
        catalog.skipped.push(PidGap::member(
            pid,
            Skipped {
                subject: subject.into(),
                reason: foreign.into(),
            },
        ));
    }
    catalog.skipped.push(PidGap::member(
        31,
        Skipped {
            subject: "/lib/big.so".into(),
            reason: "object is 578755480 bytes; limit is 536870912".into(),
        },
    ));
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains(
            "skipped: pid 31 /lib/big.so - object is 578755480 bytes; limit is 536870912"
        ),
        "the size-cap refusal renders per-row: {concise}"
    );
    assert!(
        concise.contains("/etc/avahi"),
        "the foreign reasons fold with their root beside it: {concise}"
    );
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("/lib/a.so"), "{verbose}");
    assert!(verbose.contains("/lib/b.so"), "{verbose}");
    assert!(verbose.contains("/lib/big.so"), "{verbose}");
    let document = render_json(&catalog);
    assert_eq!(
        document["skipped"].as_array().map(Vec::len),
        Some(3),
        "{document}"
    );
}

/// Twenty identical pin-loss skips across two processes fold to one
/// counted line in text; JSON still lists every record.
#[test]
fn text_folds_repeated_skipped_gaps_to_one_counted_line() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut catalog = catalog_with(Vec::new());
    for pid in [639, 640] {
        for index in 0..10 {
            catalog.skipped.push(PidGap::member(
                pid,
                Skipped {
                    subject: format!("/proc/{pid}/root/usr/lib/object{index}.so"),
                    reason: "opening object within retained target root: No such file or \
                         directory (os error 2)"
                        .into(),
                },
            ));
        }
    }
    let text = render_text(&catalog);
    assert!(
        text.contains(
            "skipped (20 gaps in 2 processes): opening object within retained target \
             root: No such file or directory (os error 2) (--json lists each)"
        ),
        "{text}"
    );
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("skipped"))
            .count(),
        1,
        "{text}"
    );
    let document = render_json(&catalog);
    assert_eq!(
        document["skipped"].as_array().map(Vec::len),
        Some(20),
        "{document}"
    );
}

/// Verbose lists every skipped record: `-v` is the full per-gap
/// detail, never a fold.
#[test]
fn text_lists_every_skipped_gap_in_verbose() {
    let mut catalog = catalog_with(Vec::new());
    for pid in [639, 640] {
        for index in 0..10 {
            catalog.skipped.push(PidGap::member(
                pid,
                Skipped {
                    subject: format!("/proc/{pid}/root/usr/lib/object{index}.so"),
                    reason: "opening object within retained target root: No such file or \\
                         directory (os error 2)"
                        .into(),
                },
            ));
        }
    }
    let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("skipped: pid"))
            .count(),
        20,
        "{text}"
    );
    assert!(
        !text.lines().any(|line| line.starts_with("skipped (")),
        "verbose never folds: {text}"
    );
}

/// Repeated per-pid notes fold to one counted line in concise
/// text, like skipped gaps; JSON still lists every record.
#[test]
fn text_folds_repeated_notes_to_one_counted_line() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut catalog = catalog_with(Vec::new());
    for pid in [639, 640] {
        for index in 0..5 {
            catalog.notes.push(PidGap::member(
                pid,
                Skipped {
                    subject: format!("/usr/lib/object{index}.so (deleted)"),
                    reason: "deleted mapping".into(),
                },
            ));
        }
    }
    let text = render_text(&catalog);
    assert!(
        text.contains("notes (10 gaps in 2 processes): deleted mapping (--json lists each)"),
        "{text}"
    );
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("notes"))
            .count(),
        1,
        "{text}"
    );
    let document = render_json(&catalog);
    assert_eq!(
        document["notes"].as_array().map(Vec::len),
        Some(10),
        "{document}"
    );
}

/// CLI-1: concise system inspect keeps the plain header, one
/// short block per provider, the folded lines, coverage and the
/// `-v` hint; per-table observations are verbose-only.
#[test]
fn concise_system_inspect_keeps_providers_coverage_and_hint() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: "module needs 388 more".into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
    )]);
    let out = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(out.contains("1 provider file"), "{out}");
    assert!(out.contains("/opt/provider.so"), "{out}");
    assert!(out.contains("coverage: complete"), "{out}");
    assert!(!out.contains("observed   pid"), "{out}");
    assert!(!out.contains("PKCS 11"), "{out}");
    assert!(!out.contains("closure_array"), "{out}");
    assert!(!out.contains("uncorroborated"), "{out}");
    assert!(out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// F7: concise system inspect omits internal `(view N)` ids from
/// the mapped-by lines (first-timers need names, not view ids);
/// verbose keeps them beside the names, JSON keeps every process.
#[test]
fn concise_system_inspect_omits_view_ids_verbose_keeps_them() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: "module needs 388 more".into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
    )]);
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("Unknown executable (PID 100)"),
        "{concise}"
    );
    assert!(
        !concise.contains("(view "),
        "concise leaks view ids: {concise}"
    );
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("Unknown executable (PID 100) (view 0)"),
        "{verbose}"
    );
}

/// CLI-1: verbose system inspect pairs machine names with the plain
/// words and keeps the per-table observations.
#[test]
fn verbose_system_inspect_pairs_machine_names_with_plain_words() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: "module needs 388 more".into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
    )]);
    let out = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(out.contains("observed   pid"), "{out}");
    assert!(out.contains("PKCS 11"), "{out}");
    assert!(out.contains("closure_array"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// CLI-1: quiet system inspect is the header and coverage only.
#[test]
fn quiet_system_inspect_keeps_header_and_coverage_only() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: "module needs 388 more".into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
    )]);
    let out = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Quiet);
    assert!(out.contains("1 provider file"), "{out}");
    assert!(out.contains("coverage: complete"), "{out}");
    assert!(!out.contains("/opt/provider.so"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// A lone skip keeps its pid and subject: there is nothing to fold.
#[test]
fn text_keeps_a_single_skipped_gap_verbatim() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut catalog = catalog_with(Vec::new());
    catalog.skipped.push(PidGap::member(
        7,
        Skipped {
            subject: "/opt/a.so".into(),
            reason: "identity_mismatch: mapping (8:1, 5) != opened (8:1, 6)".into(),
        },
    ));
    let text = render_text(&catalog);
    assert!(
        text.contains(
            "skipped: pid 7 /opt/a.so - identity_mismatch: mapping (8:1, 5) != opened (8:1, 6)"
        ),
        "{text}"
    );
}

/// A proxy such as p11-kit carries dozens of identical closure tables:
/// the text names each consecutive run once with its count, in the
/// original order, while JSON keeps every table.
#[test]
fn text_collapses_consecutive_identical_tables_and_json_keeps_each() {
    let mut proxy = object(
        "/opt/proxy.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: "module needs 6734 more".into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
    );
    let mut prefix = table((3, 2), 68);
    prefix.walk = "known_prefix";
    let mut tables = vec![prefix.clone()];
    tables.extend(std::iter::repeat_n(table((3, 2), 104), 65));
    tables.extend([prefix.clone(), prefix]);
    proxy.observations[0].tables = tables;
    let catalog = catalog_with(vec![proxy]);

    let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.trim_start().starts_with("table "))
        .collect();
    assert_eq!(
        lines,
        [
            "    table      3.2, 68 known functions (newer functions unknown)",
            "    table      3.2, 104 functions (fully walked)  (x65 identical)",
            "    table      3.2, 68 known functions (newer functions unknown)  (x2 identical)",
        ],
        "{text}"
    );
    let document = render_json(&catalog);
    assert_eq!(
        document["objects"][0]["observations"][0]["tables"]
            .as_array()
            .map(Vec::len),
        Some(68),
        "{document}"
    );
}

/// Kernel threads and other processes that map no provider are counted
/// on the summary line; the text lists only processes that map an
/// object, carry a reason, or carry their own gap record (skipped or
/// note). JSON still lists every process.
#[test]
fn text_lists_only_processes_with_objects_or_reasons() {
    let mut catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Admitted {
            class: "corroborated",
            endpoints: 68,
        },
    )]);
    let plain = |pid: u32, status: MemberStatus| ProcessRecord {
        application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
        complete_scan: None,
        hints_examined: false,
        pid,
        status,
        work_disposition: MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: Vec::new(),
        generation: None,
    };
    catalog.skipped.push(PidGap::member(
        700,
        Skipped {
            subject: "/opt/lib.so".into(),
            reason: "opening object within retained target root: No such process".into(),
        },
    ));
    catalog.notes.push(PidGap::member(
        800,
        Skipped {
            subject: "/opt/lib.so".into(),
            reason: "deleted mapping".into(),
        },
    ));
    catalog.processes.extend([
        plain(700, MemberStatus::Scanned),
        plain(800, MemberStatus::Scanned),
        plain(300, MemberStatus::NotSelected { loss: None }),
        plain(400, MemberStatus::Exited),
        plain(
            500,
            MemberStatus::Unreadable {
                reason: "permission denied".into(),
            },
        ),
        plain(
            600,
            MemberStatus::NotSelected {
                loss: Some("maps changed".into()),
            },
        ),
    ]);

    let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(
        text.contains("Unknown executable (PID 100) - scanned"),
        "{text}"
    );
    for hidden in [200, 300, 400] {
        assert!(
            !text.contains(&format!("(PID {hidden}) -")),
            "pid {hidden} maps nothing and has no reason: {text}"
        );
    }
    assert!(text.contains("(PID 500) - unreadable"), "{text}");
    assert!(text.contains("permission denied"), "{text}");
    assert!(text.contains("(PID 600) - not_selected"), "{text}");
    assert!(
        text.contains("(PID 700) - scanned"),
        "a process with its own skipped record stays listed: {text}"
    );
    assert!(
        text.contains("(PID 800) - scanned"),
        "a process with only a per-pid note stays listed: {text}"
    );
    assert!(text.contains("maps changed"), "{text}");
    assert!(
        text.contains(
            "  3 other processes are not listed: no PKCS#11 object found or attributed \
             (1 checked in detail, 1 past the scan cap, 1 exited); --json lists every process"
        ),
        "{text}"
    );
    let document = render_json(&catalog);
    assert_eq!(
        document["processes"].as_array().map(Vec::len),
        Some(8),
        "{document}"
    );
}

/// The fold line keeps singular grammar for one hidden process and
/// still names all three buckets, so a zero bucket reads as counted
/// rather than forgotten.
#[test]
fn fold_line_counts_one_hidden_process_by_status() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Admitted {
            class: "corroborated",
            endpoints: 68,
        },
    )]);
    let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(
        text.contains(
            "  1 other process is not listed: no PKCS#11 object found or attributed \
             (1 checked in detail, 0 past the scan cap, 0 exited); --json lists every process"
        ),
        "{text}"
    );
}

#[test]
fn deep_scan_progress_keeps_every_line_for_small_selections() {
    for len in [0, 1, 2, 64, 128] {
        for index in 0..len {
            assert!(
                super::deep_scan_progress_visible(index, len),
                "index {index} of {len}"
            );
        }
        assert_eq!(
            super::deep_scan_progress_summary(len),
            None,
            "no summary for {len}"
        );
    }
}

#[test]
fn deep_scan_progress_samples_large_selections_with_first_and_last() {
    let len = 205;
    let visible: Vec<usize> = (0..len)
        .filter(|index| super::deep_scan_progress_visible(*index, len))
        .collect();
    assert_eq!(visible.first(), Some(&0), "first stays: {visible:?}");
    assert_eq!(visible.last(), Some(&(len - 1)), "last stays: {visible:?}");
    // Stride ceil(205/16) = 13: positions 1, 13, 26, ..., 195, 205.
    assert_eq!(visible.len(), 17, "{visible:?}");
    assert!(super::deep_scan_progress_visible(12, len), "13th stays");
    assert!(!super::deep_scan_progress_visible(1, len), "2nd drops");
    assert!(!super::deep_scan_progress_visible(13, len), "14th drops");
    assert_eq!(
        super::deep_scan_progress_summary(len).as_deref(),
        Some("p11scope: deep-scanned 205 processes (progress sampled)"),
    );
}

#[test]
fn deep_scan_progress_summary_starts_past_full_detail() {
    assert_eq!(super::deep_scan_progress_summary(128), None);
    assert!(super::deep_scan_progress_summary(129).is_some());
    assert!(!super::deep_scan_progress_visible(1, 129));
    assert!(super::deep_scan_progress_visible(0, 129));
}

/// A library walked only in part reads "partial" in system
/// inspect too, like pid inspect does, even with no skips.
#[test]
fn system_inspect_partial_walk_downgrades_coverage_to_partial() {
    let mut catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Admitted {
            class: "corroborated",
            endpoints: 68,
        },
    )]);
    catalog.objects[0].observations[0].tables[0].walk = "known_prefix";
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let out = render_text_with_verbosity(&catalog, verbosity);
        assert!(
            out.contains("coverage: partial"),
            "{verbosity:?} hides a partial walk: {out}"
        );
        assert!(
            out.contains("only partly walked"),
            "{verbosity:?} names no walk reason: {out}"
        );
        assert!(!out.contains("coverage: complete"), "{verbosity:?}: {out}");
    }
}
