/// No unfinished deferral rows, no note: a finished-late module
/// attached everything by stop, so there is nothing still deferred.
#[test]
fn concise_inventory_omits_deferred_note_when_nothing_still_deferred() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT.into(),
        reason: "attach finished late: 153 endpoint(s) deferred over 1 pass (all attached by \
                 stop); counted uses are lower bounds"
            .into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !out.contains("still deferred at stop"),
        "no unfinished deferral, no note: {out}"
    );
}

/// One still-deferred endpoint reads singular.
#[test]
fn concise_deferred_note_singularizes_one_endpoint() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.unclaimed_hooks_waiting = 1;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("note: 1 endpoint still deferred at stop; counted uses are lower bounds."),
        "{out}"
    );
}

/// Concise gap lines keep path tails and short names whole: distinct
/// files must not collapse to one identical truncated prefix.
#[test]
fn concise_gap_lines_keep_path_tails_and_short_subjects_whole() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for path in [
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libm.so.6",
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: (*path).into(),
            reason: "opening object within retained target root: No such file or directory".into(),
            budget: None,
            repeats: 1,
        });
    }
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "native endpoint attach failed".into(),
        reason: "native deficit detail line one with enough words to force truncation now".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(out.contains("libc.so.6"), "libc basename visible: {out}");
    assert!(out.contains("libm.so.6"), "libm basename visible: {out}");
    assert!(
        out.contains("native endpoint attach failed"),
        "short subject kept whole: {out}"
    );
}

/// Exited-process races on present system files read as the race,
/// not as a missing library: calm plain words in both modes, with
/// verbose keeping the machine error beside them.
#[test]
fn gap_reason_words_exited_process_races_calmly() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for reason in [
        "opening object within retained target root: No such file or directory (os error 2)",
        "opening object within retained target root: No such process (os error 3)",
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: "/usr/lib64/libc.so.6".into(),
            reason: (*reason).into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    for line in [
        "  1 x /usr/lib64/libc.so.6 - process exited during scan (file gone before it could be read)",
        "  1 x /usr/lib64/libc.so.6 - file gone before it could be read (the process may have exited)",
    ] {
        assert!(
            concise.lines().any(|shown| shown == line),
            "concise words the race calmly: {concise}"
        );
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("process exited during scan"),
        "verbose leads with calm words: {verbose}"
    );
    assert!(
        verbose.contains("opening object within retained target root"),
        "verbose keeps the machine error beside them: {verbose}"
    );
}

/// A chrooted-target failure that attempted the gated host-root
/// fallback names a live process whose object missed (or was refused)
/// under both roots — never an exit race, even when the target half
/// reads ENOENT. Concise names the fallback instead of claiming the
/// process exited; verbose keeps the machine reason beside the words.
#[test]
fn gap_reason_names_the_host_root_fallback_when_attempted() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for reason in [
        "opening object within retained target root: No such file or directory (os error 2) (host-root fallback: open failed: No such file or directory (os error 2))",
        "opening object within retained target root: No such file or directory (os error 2) (host-root fallback: object is 578755480 bytes; limit is 536870912)",
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: "/usr/lib64/libc.so.6".into(),
            reason: (*reason).into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !concise.contains("process exited during scan"),
        "a fallback-attempted failure is not an exit race: {concise}"
    );
    assert!(
        concise.contains("object unavailable from the process's root or the host-root fallback"),
        "concise names the attempted fallback: {concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("object unavailable from the process's root or the host-root fallback"),
        "verbose leads with the fallback wording: {verbose}"
    );
    assert!(
        verbose.contains("opening object within retained target root"),
        "verbose keeps the machine error beside it: {verbose}"
    );
}

/// Foreign-root failures fold in concise only: three identical
/// retained-root reasons with their target-root suffix become one
/// counted line naming the root — never an exit race — while a
/// size-cap refusal and a precondition refusal keep their own lines.
/// Verbose lists every gap with its machine reason; JSON keeps every
/// record verbatim.
#[test]
fn concise_folds_foreign_root_gaps_by_reason_and_keeps_json_complete() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    let foreign = "opening object within retained target root: No such file or directory (os error 2) (target root /etc/avahi differs from the observer root)";
    for subject in ["/lib/a.so", "/lib/b.so", "/bin/daemon"] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: (*subject).into(),
            reason: (*foreign).into(),
            budget: None,
            repeats: 1,
        });
    }
    for (subject, reason) in [
        (
            "/lib/big.so",
            "object is 578755480 bytes; limit is 536870912",
        ),
        (
            "relative/path.so",
            "target-root object requires an absolute path without parent traversal",
        ),
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: (*subject).into(),
            reason: (*reason).into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !concise.contains("process exited during scan"),
        "a foreign-root failure is not an exit race: {concise}"
    );
    assert!(
        concise.contains("3 x")
            && concise.contains("/etc/avahi")
            && concise.contains("--json lists each"),
        "concise folds the three identical foreign reasons into one counted line: {concise}"
    );
    assert!(
        concise.contains("/lib/big.so") && concise.contains("relative/path.so"),
        "size-cap and precondition refusals keep their own lines: {concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for subject in ["/lib/a.so", "/lib/b.so", "/bin/daemon"] {
        assert!(
            verbose.contains(subject),
            "verbose keeps every object: {verbose}"
        );
    }
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let gaps = document["gaps"]
        .as_array()
        .expect("JSON keeps a gaps array");
    assert_eq!(gaps.len(), 5, "JSON keeps every record: {document}");
}

/// A pin fallback failure appends ` (map_files fallback: …)` after
/// the foreign-root suffix; concise must still fold it to one
/// counted `in root` line naming the fallback outcome, while JSON
/// keeps the full stored reason.
#[test]
fn concise_folds_map_files_fallback_foreign_root_gaps() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    let suffixed = "opening object within retained target root: No such file or directory (os error 2) (target root /etc/avahi differs from the observer root) (map_files fallback: unproven)";
    for subject in ["/lib/a.so", "/lib/b.so"] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: (*subject).into(),
            reason: (*suffixed).into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("2 x")
            && concise.contains("in root /etc/avahi")
            && concise.contains("map_files fallback")
            && concise.contains("--json lists each"),
        "concise folds the fallback-suffixed foreign reasons into one counted line: {concise}"
    );
    assert!(
        !concise.contains("differs from the observer root) (map_files fallback"),
        "concise never shows the unfolded stored reason: {concise}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let gaps = document["gaps"]
        .as_array()
        .expect("JSON keeps a gaps array");
    assert_eq!(gaps.len(), 2, "JSON keeps every record: {document}");
    assert!(
        gaps.iter()
            .all(|gap| gap["reason"].as_str() == Some(suffixed)),
        "JSON keeps the full stored reason: {document}"
    );
}

/// Unreachable-process family fold (system demo): ESRCH
/// retained-root opens across two foreign roots become ONE concise
/// line naming the outcome with exact object and process counts —
/// never one machine-token line per root — while verbose keeps
/// every object row and JSON keeps every record. ESRCH under a
/// foreign root means the process ended mid-scan or its foreign
/// root became unusable (a sandbox jail dangling through a dead
/// pid reads exactly this way on alive processes); the line hedges
/// honestly instead of claiming every process exited. One row
/// carries repeats 3: the fold counts rows, like the header.
#[test]
fn concise_folds_unreachable_process_races_into_one_counted_line() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    let root_a = "opening object within retained target root: No such process (os error 3) (target root /proc/2431044/fdinfo differs from the observer root)";
    let root_b = "opening object within retained target root: No such process (os error 3) (target root /proc/2431006/fdinfo differs from the observer root)";
    let rows = [
        (2431043u32, root_a, "/snap/firefox/a.so", 1u64),
        (2431043u32, root_a, "/snap/firefox/b.so", 3u64),
        (2431043u32, root_a, "/snap/firefox/c.so", 1u64),
        (2431005u32, root_b, "/snap/firefox/d.so", 1u64),
        (2431005u32, root_b, "/snap/firefox/e.so", 1u64),
    ];
    for (pid, reason, subject, repeats) in rows {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(pid),
            subject: (*subject).into(),
            reason: (*reason).into(),
            budget: None,
            repeats,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("gaps: 5"),
        "header counts every retained row: {concise}"
    );
    assert!(
        concise.contains(
            "5 x mapped objects not examined - in 2 processes ended or unreachable (--json lists each)"
        ),
        "one family line carries exact object and process counts: {concise}"
    );
    assert!(
        !concise.contains("No such process"),
        "no machine errno in concise: {concise}"
    );
    assert!(
        !concise.contains("os error 3"),
        "no raw errno in concise: {concise}"
    );
    assert!(
        !concise.contains("fdinfo"),
        "no raw target-root path in concise: {concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for subject in [
        "/snap/firefox/a.so",
        "/snap/firefox/b.so",
        "/snap/firefox/c.so",
        "/snap/firefox/d.so",
        "/snap/firefox/e.so",
    ] {
        assert!(
            verbose.contains(subject),
            "verbose keeps every object row: {verbose}"
        );
    }
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let gaps = document["gaps"]
        .as_array()
        .expect("JSON keeps a gaps array");
    assert_eq!(gaps.len(), 5, "JSON keeps every record: {document}");
}

/// Healthy twin: rows outside the unreachable-process family never
/// join its line — foreign ENOENT keeps its per-root fold, the
/// fallback keeps its fallback words, size-cap and precondition
/// keep their own lines, and same-root ESRCH/ENOENT keep their
/// per-object lines (their reasons still word the race calmly,
/// pinned above).
#[test]
fn concise_keeps_other_object_failures_out_of_the_unreachable_line() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    let foreign_enoent = "opening object within retained target root: No such file or directory (os error 2) (target root /etc/avahi differs from the observer root)";
    for subject in ["/lib/a.so", "/lib/b.so"] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(4242),
            subject: (*subject).into(),
            reason: (*foreign_enoent).into(),
            budget: None,
            repeats: 1,
        });
    }
    for (subject, reason) in [
        (
            "/lib/c.so",
            "opening object within retained target root: No such file or directory (os error 2) (host-root fallback: open failed: No such file or directory (os error 2))",
        ),
        (
            "/lib/f.so",
            "opening object within retained target root: No such process (os error 3) (host-root fallback: open failed: No such file or directory (os error 2)) (target root /etc/avahi differs from the observer root)",
        ),
        (
            "/lib/big.so",
            "object is 578755480 bytes; limit is 536870912",
        ),
        (
            "relative/path.so",
            "target-root object requires an absolute path without parent traversal",
        ),
        (
            "/lib/d.so",
            "opening object within retained target root: No such file or directory (os error 2)",
        ),
        (
            "/lib/e.so",
            "opening object within retained target root: No such process (os error 3)",
        ),
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(4243),
            subject: (*subject).into(),
            reason: (*reason).into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("gaps: 8"),
        "header counts every retained row: {concise}"
    );
    assert!(
        concise.contains("host-root fallback") && concise.contains("/etc/avahi"),
        "an ESRCH row with a fallback attempt keeps the foreign fold: {concise}"
    );
    assert!(
        concise.contains("2 x")
            && concise.contains("/etc/avahi")
            && concise.contains("--json lists each"),
        "foreign ENOENT keeps its per-root fold: {concise}"
    );
    assert!(
        concise.contains("object unavailable from the process's root or the host-root fallback"),
        "fallback keeps its fallback words: {concise}"
    );
    assert!(
        concise.contains("/lib/big.so") && concise.contains("relative/path.so"),
        "size-cap and precondition refusals keep their own lines: {concise}"
    );
    assert!(
        concise.contains("/lib/e.so") && concise.contains("process exited during scan"),
        "same-root ESRCH keeps its per-object line with calm words: {concise}"
    );
    assert!(
        !concise.contains("mapped objects not examined"),
        "no family line without a foreign-ESRCH row: {concise}"
    );
}

/// Family line boundaries: a single foreign-ESRCH row still reads
/// as one counted line (never a bare object row), and rows without
/// a pid read as unreachable objects rather than counting zero
/// processes.
#[test]
fn concise_unreachable_line_handles_single_and_pidless_rows() {
    let harness = varied_harness();
    let foreign_esrch = "opening object within retained target root: No such process (os error 3) (target root /srv/jail differs from the observer root)";
    let mut single = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    single.gaps.clear();
    single.gaps_suppressed = 0;
    single.gaps.push(GapView {
        caller: None,
        module: None,
        pid: Some(4242),
        subject: "/lib/only.so".into(),
        reason: (*foreign_esrch).into(),
        budget: None,
        repeats: 1,
    });
    let concise = render_snapshot_with_verbosity(&single, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains(
            "1 x mapped objects not examined - in 1 process ended or unreachable (--json lists each)"
        ),
        "a single race reads as one counted line: {concise}"
    );
    let mut pidless = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    pidless.gaps.clear();
    pidless.gaps_suppressed = 0;
    for subject in ["/lib/x.so", "/lib/y.so"] {
        pidless.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: (*subject).into(),
            reason: (*foreign_esrch).into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&pidless, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains(
            "2 x mapped objects not examined - 2 mapped objects unreachable (--json lists each)"
        ),
        "pidless rows read as unreachable objects: {concise}"
    );
}

/// Busy-host folds: replaced-file rows across many files become ONE
/// concise line with exact row and file counts (a small family keeps
/// its per-file lines, pinned below and by
/// `concise_replaced_providers_read_as_gaps`); verbose and JSON keep
/// every row. One row carries repeats 2: the fold counts rows.
#[test]
fn concise_folds_many_replaced_files_into_one_counted_line() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    let rows = [
        (11u32, "/usr/lib/libpcre2-8.so.0.14.0 (deleted)", 2u64),
        (12u32, "/usr/lib/libpcre2-8.so.0.14.0 (deleted)", 1u64),
        (11u32, "/usr/lib/gvfs/libgvfscommon.so (deleted)", 1u64),
        (13u32, "/usr/lib/gio/modules/libgvfsdbus.so (deleted)", 1u64),
        (13u32, "/usr/lib/libsoup-3.0.so.0.7.4 (deleted)", 1u64),
    ];
    for (pid, subject, repeats) in rows {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(pid),
            subject: (*subject).into(),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(concise.contains("gaps: 5"), "header counts rows: {concise}");
    assert!(
        concise.contains(
            "5 x replaced files not examined - 4 files replaced while running (--json lists each)"
        ),
        "one family line carries exact row and file counts: {concise}"
    );
    assert!(
        !concise.contains("libpcre2"),
        "no per-file flood in concise: {concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("libpcre2-8.so.0.14.0 (deleted)"),
        "{verbose}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(
        document["gaps"].as_array().expect("gaps array").len(),
        5,
        "JSON keeps every record: {document}"
    );
}

/// Flood twin: a replaced file that is or was an admitted provider
/// keeps its own named concise row even when unrelated replaced
/// files fold (a provider must never hide in a count); the fold then
/// counts only the rest. Verbose and JSON keep every row.
#[test]
fn concise_keeps_replaced_admitted_providers_named_in_a_flood() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    // An admitted provider plus a was-admitted one (refused now, with
    // an admission in its history); the replaced copy lives under a
    // different directory than the admitted path, so only the file
    // name matches.
    let admitted = presentation
        .modules
        .iter_mut()
        .find(|module| module.admission == AdmissionState::Admitted)
        .expect("varied harness admits a module");
    admitted
        .paths
        .push("/usr/lib/x86_64-linux-gnu/libsoftokn3.so".to_string());
    let retired = presentation
        .modules
        .iter_mut()
        .find(|module| module.admission != AdmissionState::Admitted)
        .expect("varied harness refuses a module");
    retired.paths.push("/usr/lib/ykcs11.so".to_string());
    retired.admission_history.push(AdmissionChange {
        from: AdmissionState::Unresolved,
        to: AdmissionState::Admitted,
        at_ns: 1,
    });
    for (pid, subject) in [
        (21u32, "/usr/lib/firefox/libsoftokn3.so (deleted)"),
        (22u32, "/usr/lib/ykcs11.so (deleted)"),
        (23u32, "/usr/lib/libpcre2-8.so.0.14.0 (deleted)"),
        (24u32, "/usr/lib/gvfs/libgvfscommon.so (deleted)"),
        (25u32, "/usr/lib/libsoup-3.0.so.0.7.4 (deleted)"),
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(pid),
            subject: (*subject).into(),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(concise.contains("gaps: 5"), "header counts rows: {concise}");
    assert!(
        concise.contains(
            "3 x replaced files not examined - 3 files replaced while running (--json lists each)"
        ),
        "the fold counts only the non-provider rest: {concise}"
    );
    assert!(
        concise.contains("libsoftokn3.so (deleted)"),
        "an admitted provider keeps its named gap row: {concise}"
    );
    assert!(
        concise.contains("ykcs11.so (deleted)"),
        "a was-admitted provider keeps its named gap row: {concise}"
    );
    assert!(
        !concise.contains("libpcre2")
            && !concise.contains("libgvfscommon")
            && !concise.contains("libsoup"),
        "no per-file flood in concise: {concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("libpcre2-8.so.0.14.0 (deleted)"),
        "{verbose}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(
        document["gaps"].as_array().expect("gaps array").len(),
        5,
        "JSON keeps every record: {document}"
    );
}

/// Healthy twin: a two-file replaced family keeps its named per-file
/// lines (the fold serves floods, not small named losses), and a
/// maps-attribution lookalike with an unparsable reason stays out of
/// the maps family.
#[test]
fn concise_keeps_small_replaced_and_unparsable_maps_rows_named() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for (pid, subject) in [
        (11u32, "/usr/lib/libsoftokn3.so (deleted)"),
        (12u32, "/usr/lib/p11-kit-trust.so (deleted)"),
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(pid),
            subject: (*subject).into(),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats: 1,
        });
    }
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: Some(14),
        subject: "maps attribution".into(),
        reason: "maps snapshots unavailable for this process".into(),
        budget: None,
        repeats: 1,
    });
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(concise.contains("gaps: 3"), "header counts rows: {concise}");
    assert!(
        concise.contains("libsoftokn3") && concise.contains("11-kit-trust.so (deleted)"),
        "small replaced families stay named per file: {concise}"
    );
    assert!(
        !concise.contains("replaced files not examined"),
        "no family line for a two-file family: {concise}"
    );
    assert!(
        concise.contains("maps snapshots unavailable"),
        "an unparsable maps reason keeps its own line: {concise}"
    );
}

/// Maps-attribution rows (one per pid per pass, each naming how many
/// shared objects no deep scan examined) fold into ONE concise line
/// with the exact row and process counts and the mapping counts
/// summed over passes (never a distinct-object count: the same
/// objects recur across passes and processes); verbose and JSON keep
/// every row.
#[test]
fn concise_folds_maps_attribution_into_one_counted_line() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    let rows = [
        (
            21u32,
            "maps 1 shared object no deep scan examined this pass; it may be an undiscovered provider",
        ),
        (
            22u32,
            "maps 2 shared objects no deep scan examined this pass; each may be an undiscovered provider",
        ),
        (
            23u32,
            "maps 4 shared objects no deep scan examined this pass; each may be an undiscovered provider",
        ),
        (
            21u32,
            "maps 1 shared object no deep scan examined this pass; it may be an undiscovered provider",
        ),
    ];
    for (pid, reason) in rows {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(pid),
            subject: "maps attribution".into(),
            reason: (*reason).into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(concise.contains("gaps: 4"), "header counts rows: {concise}");
    assert!(
        concise.contains(
            "4 x maps attribution - 3 processes; 8 mappings summed over passes (--json lists each)"
        ),
        "one family line carries exact row and process counts with the summed mappings: {concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("maps 4 shared objects"), "{verbose}");
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(
        document["gaps"].as_array().expect("gaps array").len(),
        4,
        "JSON keeps every record: {document}"
    );
}

/// Twin: marker text without the retained-root prefix is not a
/// foreign-root failure — it passes through verbatim instead of
/// borrowing the foreign plain words. (A real foreign reason keeps its
/// plain words, pinned by
/// `concise_folds_foreign_root_gaps_by_reason_and_keeps_json_complete`.)
#[test]
fn gap_plain_reason_keeps_unprefixed_marker_text_verbatim() {
    for reason in [
        "lane noted (target root /etc/avahi) mid-text",
        "lane noted (host-root fallback: refused) mid-text",
    ] {
        assert_eq!(gap_plain_reason("/lib/live.so", reason), reason);
    }
    // Healthy halves: the real foreign forms keep their plain words.
    assert_eq!(
        gap_plain_reason(
            "/lib/live.so",
            "opening object within retained target root: No such file or directory (os error 2) (target root /etc/avahi differs from the observer root)"
        ),
        "object unavailable in foreign target root"
    );
    assert_eq!(
        gap_plain_reason(
            "/lib/live.so",
            "opening object within retained target root: No such file or directory (os error 2) (host-root fallback: open failed: No such file or directory (os error 2)) (target root /etc/avahi differs from the observer root)"
        ),
        "object unavailable from the process's root or the host-root fallback"
    );
}

/// The one refused call a run of p11-kit-like programs leaves says what
/// happened, with the machine tokens beside the words.
#[test]
fn a_refused_call_gap_reads_in_plain_words() {
    assert_eq!(
        gap_plain_subject("semantic input refused", "slot"),
        "A call was left out of the key details"
    );
    assert_eq!(
        gap_plain_reason("semantic input refused", "slot"),
        "the function it called gives no key details (C_GetFunctionList is one)"
    );
    for code in ["custody", "module", "coverage", "position", "domain"] {
        assert_ne!(gap_plain_reason("semantic input refused", code), code);
    }
    // The same codes under another subject are not these.
    assert_eq!(gap_plain_reason("/lib/live.so", "module"), "module");
}

/// A typed unproven site keeps the bare code's concise plain words for
/// every site; a malformed suffix passes through verbatim.
#[test]
fn gap_plain_reason_folds_every_unproven_site() {
    use crate::inventory_semantics::{SemanticRefusal, UnprovenSite};
    for site in [
        UnprovenSite::SealPinsChanged,
        UnprovenSite::SealWatchedMissing,
        UnprovenSite::SealTargetMismatch,
        UnprovenSite::AdmissionValidation,
        UnprovenSite::AdmissionSubject,
        UnprovenSite::AdmissionNoModule,
    ] {
        let reason = SemanticRefusal::ProviderInstanceUnproven(site).to_string();
        assert_eq!(
            gap_plain_reason("semantic admission refused", &reason),
            "provider instance not proven",
            "{reason}"
        );
    }
    assert_eq!(
        gap_plain_reason("semantic admission refused", "provider_instance_unproven"),
        "provider instance not proven"
    );
    for verbatim in [
        "provider_instance_unproven:",
        "provider_instance_unproven: x y",
    ] {
        assert_eq!(
            gap_plain_reason("semantic admission refused", verbatim),
            verbatim
        );
    }
}

/// Twin of `gap_plain_reason_keeps_unprefixed_marker_text_verbatim` for
/// the `map_files` fallback: marker text without the retained-root
/// prefix stays verbatim, while a real annotated foreign reason names
/// both attempts in plain words.
#[test]
fn gap_plain_reason_names_the_map_files_fallback_attempt() {
    assert_eq!(
        gap_plain_reason(
            "/lib/live.so",
            "lane noted (map_files fallback: refused) mid-text"
        ),
        "lane noted (map_files fallback: refused) mid-text"
    );
    assert_eq!(
        gap_plain_reason(
            "/lib/live.so",
            "opening object within retained target root: No such process (os error 3) (map_files fallback: Operation not permitted (os error 1)) (target root /proc/99999/fdinfo differs from the observer root)"
        ),
        "object unavailable from the process's root or the map_files fallback"
    );
}

/// A replaced file's pin failure names its unlinked path: the plain
/// words name the replaced cause with the uncounted consequence —
/// never the exit race, which would blame a live process.
#[test]
fn gap_plain_reason_names_replaced_pinning_failure_for_deleted_subject() {
    assert_eq!(
        gap_plain_reason(
            "/usr/lib/libreplaced.so (deleted)",
            "opening object within retained target root: No such file or directory (os error 2)"
        ),
        "replaced file unavailable for pinning; calls not counted"
    );
    // A missing file at a live path does not say that a process ended.
    assert_eq!(
        gap_plain_reason(
            "/usr/lib/liblive.so",
            "opening object within retained target root: No such file or directory (os error 2)"
        ),
        "file gone before it could be read (the process may have exited)"
    );
}

/// Why the kernel side put a birth off is not known to be a busy host.
#[test]
fn gap_plain_reason_names_a_deferred_birth_without_a_cause() {
    assert_eq!(
        gap_plain_reason(
            "per-key tracking",
            "joint_birth_deferred_native_TakeDeadline"
        ),
        "per-key tracking for this process was deferred"
    );
}
