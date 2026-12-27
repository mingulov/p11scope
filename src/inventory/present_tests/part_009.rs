
/// Past the exe-group bound (R2 twin F2): the oldest pids sit in a
/// drained quiet group, but the concise callers line still names the
/// global oldest pid — not just the oldest of the kept groups.
#[test]
fn concise_oldest_pids_survive_the_exe_group_bound() {
    let harness = varied_harness();
    let document = harness.render();
    let mut presentation = capture_for(&harness, &document);
    // 1024 kept groups, all newer than the drained oldest pid 1000.
    presentation.unbound_exe_groups = (0..1024u64)
        .map(|index| {
            let path = format!("/bin/kept{index}");
            exe_group(
                &path,
                1,
                90,
                3000 + index,
                vec![unbound_image(
                    2000 + index as u32,
                    3000 + index,
                    90,
                    resolved_exe(&path),
                )],
                None,
            )
        })
        .collect();
    presentation.unbound_images = 1025;
    presentation.unbound_images_saturated = false;
    // The drained quiet group contributes the global oldest pid, as
    // the registry's pre-drain carrier does at capture time.
    presentation.unbound_oldest_pids = vec![unbound_image(
        1000,
        1000,
        1,
        UnboundExe {
            id: scopekit_identity::KernelExeId::from_record(0, 0),
            path: None,
            resolution: ExeResolution::NoExecRecord,
            identity_candidates: Vec::new(),
        },
    )];
    presentation.unbound_fold_overflow_images = 1;
    presentation.unbound_fold_overflow_calls = 1;
    presentation.unbound_pids_dropped = 0;
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let callers = concise
        .lines()
        .find(|line| line.starts_with("unidentified callers:"))
        .expect("the callers line renders past the group bound");
    assert!(
        callers.contains("1000"),
        "the callers line names the drained oldest pid: {callers}"
    );
}

#[test]
fn app_hint_appends_a_bracketed_label_and_json_value() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let caller = presentation.callers[0].id;
    presentation.callers[0].exe.as_mut().unwrap().path = Some("/usr/bin/python3".into());
    presentation.callers[0].app_hint = Some(crate::app_hint::AppHint {
        value: "pkcs11-check".into(),
        source: crate::app_hint::AppHintSource::Argv,
    });
    assert_eq!(
        application_label(&presentation, caller),
        "python3 [pkcs11-check]"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let rendered = document["callers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == caller.label())
        .unwrap();
    assert_eq!(rendered["app_hint"]["value"], "pkcs11-check");
    assert_eq!(rendered["app_hint"]["source"], "argv");
}

#[test]
fn app_hint_source_shows_in_verbose_only() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.callers[0].exe.as_mut().unwrap().path = Some("/usr/bin/python3".into());
    presentation.callers[0].app_hint = Some(crate::app_hint::AppHint {
        value: "pkcs11-check".into(),
        source: crate::app_hint::AppHintSource::Argv,
    });
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("app hint \"pkcs11-check\" via argv"),
        "{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("python3 [pkcs11-check]") && !concise.contains("via argv"),
        "{concise}"
    );
}

#[test]
fn missing_app_hint_renders_no_brackets_and_no_key() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let caller = presentation.callers[0].id;
    presentation.callers[0].exe.as_mut().unwrap().path = Some("/usr/bin/python3".into());
    assert_eq!(application_label(&presentation, caller), "python3");
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let rendered = document["callers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == caller.label())
        .unwrap();
    assert!(
        rendered.get("app_hint").is_none(),
        "absent hint stays absent: {rendered}"
    );
}

#[test]
fn app_hints_change_labels_only_never_counts_or_identity() {
    // Twin: the same presentation rendered with hints on every caller
    // versus no hints. Labels must differ (the toggle really applied);
    // the JSON documents must then agree exactly once the display-only
    // `app_hint` keys are removed — same ids, joins, counts, edges.
    let harness = varied_harness();
    let document = harness.render();
    let plain = capture_for(&harness, &document);
    let mut hinted = capture_for(&harness, &document);
    assert!(!hinted.callers.is_empty(), "the twin needs callers");
    for caller in &mut hinted.callers {
        caller.app_hint = Some(crate::app_hint::AppHint {
            value: "hint-probe".into(),
            source: crate::app_hint::AppHintSource::Unit,
        });
    }
    let plain_labels: Vec<String> = plain
        .callers
        .iter()
        .map(|caller| application_label(&plain, caller.id))
        .collect();
    let hinted_labels: Vec<String> = hinted
        .callers
        .iter()
        .map(|caller| application_label(&hinted, caller.id))
        .collect();
    assert_ne!(
        plain_labels, hinted_labels,
        "the hint toggle must show in labels"
    );
    for (base, labeled) in plain_labels.iter().zip(hinted_labels.iter()) {
        assert_eq!(labeled, &format!("{base} [hint-probe]"), "label twin");
    }
    let plain_doc = crate::inventory::render_json_from_presentation(&plain);
    let mut hinted_doc = crate::inventory::render_json_from_presentation(&hinted);
    assert!(
        plain_doc["callers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row.get("app_hint").is_none()),
        "plain twin carries no hint keys"
    );
    for row in hinted_doc["callers"].as_array_mut().unwrap() {
        assert!(
            row.get("app_hint").is_some(),
            "hinted twin carries the key: {row}"
        );
        row.as_object_mut().unwrap().remove("app_hint");
    }
    assert_eq!(
        plain_doc, hinted_doc,
        "counts, edges, joins and ids are identical ± hints"
    );
}

/// I1: a long replaced-file path keeps its END (the file name) on the
/// concise gap line, not its start.
#[test]
fn gap_group_line_keeps_path_tail() {
    let line = gap_group_line(
        1,
        "/var/tmp/p11scope-ws-tmp/replaced-holder/prov/libsofthsm2.so (deleted)",
        "replaced on disk while running; not examined, calls not counted",
    );
    assert!(
        line.starts_with("  1 x ..."),
        "the line keeps the path tail: {line}"
    );
    assert!(
        line.contains("libsofthsm2.so (deleted)"),
        "the line names the file: {line}"
    );
    assert!(
        !line.contains("/var/tmp"),
        "the line drops the path head: {line}"
    );
    assert!(line.chars().count() <= 100, "over 100 chars: {line}");
}

/// I1 twin: a prose subject still keeps its START on the concise gap
/// line; only paths keep the tail. The subject is longer than the
/// short-subject keep (short machine names stay whole and the reason
/// gives way instead, pinned in the key-ops twin). The head cuts on a
/// word boundary, never mid-word.
#[test]
fn gap_group_line_keeps_prose_head() {
    let line = gap_group_line(
        1,
        "native usage feed unavailable for this capture window",
        "live capture refused (missing capabilities); run 'p11scope doctor'",
    );
    assert_eq!(
        line,
        "  1 x native usage feed... - live capture refused (missing capabilities); run \
         'p11scope doctor'"
    );
}

/// Concise gap lines cut prose subjects on a word boundary, never
/// mid-word, so titles read whole.
#[test]
fn gap_group_line_cuts_prose_on_word_boundary() {
    let line = gap_group_line(
        1,
        "native usage feed unavailable for this capture window",
        "live capture refused (missing capabilities); run 'p11scope doctor'",
    );
    assert!(
        line.contains("native usage feed..."),
        "cuts on a word boundary: {line}"
    );
    assert!(!line.contains("unavai..."), "never cuts mid-word: {line}");
    assert!(line.chars().count() <= 100, "over 100 chars: {line}");
}
/// F1: an empty inventory with replaced-file gaps names the loss:
/// "No counted associations; N programs run files replaced on disk
/// (below)" plus one not-counted line per program/file with restart
/// advice. Text only; JSON unchanged.
#[test]
fn empty_inventory_with_replaced_files_names_not_counted() {
    let harness = varied_harness();
    let caller = harness.coordinator().adapter().live_id(70_000).unwrap();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.edges.clear();
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.budgets.callers_refused = 0;
    presentation.budgets.modules_refused = 0;
    presentation.budgets.edges_refused = 0;
    presentation.budgets.endpoints_refused = 0;
    presentation.gaps.push(GapView {
        caller: Some(caller),
        module: None,
        pid: Some(70_000),
        subject: "/var/tmp/p11scope-ws-tmp/replaced-holder/prov/libsofthsm2.so (deleted)".into(),
        reason: "replaced on disk while running; not examined, calls not counted".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("No counted associations; 1 program runs files replaced on disk (below)."),
        "the absence line names the replaced-file loss: {out}"
    );
    assert!(
        !out.contains("No application/module associations observed"),
        "the bare absence line is gone: {out}"
    );
    assert!(
        out.contains(
            "not counted: driver (PID 70000) runs \
             /var/tmp/p11scope-ws-tmp/replaced-holder/prov/libsofthsm2.so (deleted), a file \
             replaced on disk while it runs; restart it to count its calls"
        ),
        "the not-counted line names program, pid and file: {out}"
    );
    let quiet = render_snapshot_summary(&presentation);
    assert!(
        quiet.contains("No counted associations; 1 program"),
        "{quiet}"
    );
    assert!(quiet.contains("not counted: driver (PID 70000)"), "{quiet}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("No counted associations; 1 program"),
        "{verbose}"
    );
    assert!(
        verbose.contains("not counted: driver (PID 70000)"),
        "{verbose}"
    );
    // JSON unchanged: the gap row keeps caller/pid/subject/reason
    // verbatim, and no new text leaks in.
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let text = serde_json::to_string(&document).unwrap();
    assert!(
        !text.contains("not counted:"),
        "text-only line leaked to JSON: {text}"
    );
    assert!(
        !text.contains("No counted associations"),
        "text-only line leaked to JSON: {text}"
    );
    assert!(
        text.contains("replaced on disk while running; not examined, calls not counted"),
        "the JSON gap keeps the verbatim reason: {text}"
    );
}

/// F1 plural: two programs with replaced files count as two.
#[test]
fn empty_inventory_with_two_replaced_programs_counts_two() {
    let harness = varied_harness();
    let caller = harness.coordinator().adapter().live_id(70_000).unwrap();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.edges.clear();
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for (caller, pid, subject) in [
        (
            Some(caller),
            Some(70_000),
            "/prov/a/libsofthsm2.so (deleted)",
        ),
        (None, Some(70_001), "/prov/b/libpcre2-8.so.0 (deleted)"),
    ] {
        presentation.gaps.push(GapView {
            caller,
            module: None,
            pid,
            subject: subject.into(),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats: 1,
        });
    }
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("No counted associations; 2 programs run files replaced on disk (below)."),
        "the absence line counts both programs: {out}"
    );
    assert!(
        out.contains("not counted: driver (PID 70000) runs /prov/a/libsofthsm2.so (deleted)"),
        "the known caller is named: {out}"
    );
    assert!(
        out.contains("not counted: PID 70001 runs /prov/b/libpcre2-8.so.0 (deleted)"),
        "the caller-less gap falls back to its pid: {out}"
    );
}

/// F1 guard: an empty inventory without replaced files keeps the bare
/// absence line.
#[test]
fn empty_inventory_without_replaced_files_keeps_bare_absence_line() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.edges.clear();
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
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
        out.contains(
            "No application/module associations observed; this does not prove that no PKCS#11 activity occurred."
        ),
        "the bare absence line stays without replaced files: {out}"
    );
    assert!(
        !out.contains("No counted associations"),
        "no replaced-file line without replaced files: {out}"
    );
}

/// F1 guard: the notices belong to the empty view only; a capture
/// with edges keeps the gaps block as the replaced-file disclosure.
#[test]
fn nonempty_inventory_with_replaced_files_adds_no_not_counted_lines() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert!(!presentation.edges.is_empty(), "the twin needs edges");
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: Some(70_000),
        subject: "/prov/libsofthsm2.so (deleted)".into(),
        reason: "replaced on disk while running; not examined, calls not counted".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !out.contains("No counted associations"),
        "no absence line with edges: {out}"
    );
    assert!(
        !out.contains("not counted:"),
        "no not-counted lines with edges: {out}"
    );
}

/// F1: the notices fold past twenty entries; `--json` keeps every item.
#[test]
fn replaced_notices_fold_beyond_twenty() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.edges.clear();
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for index in 0..21 {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(80_000 + index),
            subject: format!("/prov/file{index}.so (deleted)"),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats: 1,
        });
    }
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("No counted associations; 21 programs run files replaced on disk (below)."),
        "the absence line counts every program: {out}"
    );
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("not counted:"))
            .count(),
        20,
        "twenty notices print: {out}"
    );
    assert!(
        out.contains("  and 1 more replaced file (--json has every item)"),
        "the remainder folds: {out}"
    );
}

/// F2: twenty-two notices fold with the plural remainder line.
#[test]
fn replaced_notices_fold_uses_plural_beyond_twenty_one() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.edges.clear();
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for index in 0..22 {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(80_000 + index),
            subject: format!("/prov/file{index}.so (deleted)"),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats: 1,
        });
    }
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("No counted associations; 22 programs run files replaced on disk (below)."),
        "the absence line counts every program: {out}"
    );
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("not counted:"))
            .count(),
        20,
        "twenty notices print: {out}"
    );
    assert!(
        out.contains("  and 2 more replaced files (--json has every item)"),
        "the remainder folds with the plural line: {out}"
    );
    assert!(
        !out.contains("1 more replaced file ("),
        "the singular line stays away from a plural remainder: {out}"
    );
}

/// F2: two gaps with the same (program, file) pair print one notice.
#[test]
fn replaced_notices_deduplicate_same_program_and_file() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.edges.clear();
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for _ in 0..2 {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: Some(80_000),
            subject: "/prov/dup.so (deleted)".into(),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats: 1,
        });
    }
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: Some(80_001),
        subject: "/prov/other.so (deleted)".into(),
        reason: "replaced on disk while running; not examined, calls not counted".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("No counted associations; 2 programs run files replaced on disk (below)."),
        "the absence line counts both programs: {out}"
    );
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("not counted:"))
            .count(),
        2,
        "the duplicated pair prints once, the distinct pair prints too: {out}"
    );
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("not counted:") && line.contains("/prov/dup.so"))
            .count(),
        1,
        "the duplicated pair names one notice line: {out}"
    );
}

/// F2: a replaced gap without caller or pid names an unknown executable,
/// while a caller without a pid keeps its retained pid.
#[test]
fn replaced_notices_name_unknown_program_and_retained_pid() {
    let harness = varied_harness();
    let caller = harness.coordinator().adapter().live_id(70_000).unwrap();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.edges.clear();
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "/prov/ghost.so (deleted)".into(),
        reason: "replaced on disk while running; not examined, calls not counted".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: Some(caller),
        module: None,
        pid: None,
        subject: "/prov/retained.so (deleted)".into(),
        reason: "replaced on disk while running; not examined, calls not counted".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("No counted associations; 2 programs run files replaced on disk (below)."),
        "the absence line counts both programs: {out}"
    );
    assert!(
        out.contains("not counted: Unknown executable runs /prov/ghost.so (deleted)"),
        "the caller-less pid-less gap names an unknown executable: {out}"
    );
    assert!(
        out.contains("not counted: driver (PID 70000) runs /prov/retained.so (deleted)"),
        "the caller without a pid keeps its retained pid: {out}"
    );
}

/// v0.7.0 demo: the per-pass kernel-thread absence notes (rc-11 showed
/// five lines for 108/109/121/122/123) fold into one concise line that
/// carries the summed examination total, never a max. The header still
/// counts every retained row; verbose keeps every row; JSON keeps every
/// record.
#[test]
fn concise_gap_summary_folds_kernel_thread_notes_with_summed_total() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for absences in [108u64, 109, 121, 122, 123] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: "kernel threads".into(),
            reason: format!(
                "{absences} processes examined are kernel threads with no user memory to scan"
            ),
            budget: None,
            repeats: 1,
        });
    }
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "short-lived processes never scanned".into(),
        reason: "179 short-lived process(es) started and exited before a completed pass".into(),
        budget: None,
        repeats: 1,
    });
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains(
            "  5 x kernel threads - 583 process examinations found kernel threads with no user memory to scan"
        ),
        "one folded line carries the summed total:\n{concise}"
    );
    for count in [108u64, 109, 121, 122, 123] {
        assert!(
            !concise.contains(&format!("{count} processes examined")),
            "pass count {count} folds away:\n{concise}"
        );
    }
    assert!(
        concise.lines().any(|line| line == "gaps: 6"),
        "the header still counts every retained row:\n{concise}"
    );
    assert!(
        concise.contains("179 short-lived process(es) started and exited before a completed pass"),
        "other subjects keep their own lines:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for count in [108u64, 109, 121, 122, 123] {
        assert!(
            verbose.contains(&format!("{count} processes examined")),
            "verbose keeps the pass row {count}:\n{verbose}"
        );
    }
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let gaps = document["gaps"]
        .as_array()
        .expect("JSON keeps a gaps array");
    assert_eq!(gaps.len(), 6, "JSON keeps every record: {document}");
}

/// The kernel-thread fold multiplies by `repeats` (an identical row
/// recorded twice examined twice its count) and folds the singular
/// producer template with the plural one.
#[test]
fn concise_kernel_thread_fold_sums_repeats_and_singular_template() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "kernel threads".into(),
        reason: "108 processes examined are kernel threads with no user memory to scan".into(),
        budget: None,
        repeats: 2,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "kernel threads".into(),
        reason: "1 process examined is a kernel thread with no user memory to scan".into(),
        budget: None,
        repeats: 1,
    });
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains(
            "  2 x kernel threads - 217 process examinations found kernel threads with no user memory to scan"
        ),
        "two rows fold with repeats multiplied (108x2 + 1):\n{concise}"
    );
}

/// O8: a lone kernel-thread note covers one window, so it keeps the
/// producer's per-window wording — only multi-window sums count
/// repeat examinations.
#[test]
fn concise_kernel_thread_fold_keeps_single_window_wording() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "kernel threads".into(),
        reason: "117 processes examined are kernel threads with no user memory to scan".into(),
        budget: None,
        repeats: 1,
    });
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains(
            "  1 x kernel threads - 117 processes examined are kernel threads with no user memory to scan"
        ),
        "one window keeps per-window wording:\n{concise}"
    );
}

/// The kernel-thread fold is narrow: an unparsable kernel-thread
/// reason, an attributed kernel-thread row, and same-shaped numeric
/// reasons under any other subject all keep their own lines.
#[test]
fn concise_kernel_thread_fold_keeps_other_reasons_separate() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "kernel threads".into(),
        reason: "kthreads seen: many".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: Some(4321),
        subject: "kernel threads".into(),
        reason: "7 processes examined are kernel threads with no user memory to scan".into(),
        budget: None,
        repeats: 1,
    });
    for count in [3u64, 5] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: "widget scans".into(),
            reason: format!("{count} widgets scanned this pass"),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("kthreads seen: many"),
        "an unparsable kernel-thread reason keeps its line:\n{concise}"
    );
    assert!(
        concise.contains("7 processes examined are kernel threads"),
        "an attributed kernel-thread row keeps its line:\n{concise}"
    );
    for count in [3u64, 5] {
        assert!(
            concise.contains(&format!("{count} widgets scanned this pass")),
            "other numeric subjects never fold ({count}):\n{concise}"
        );
    }
    assert!(
        !concise.contains("8 widgets scanned"),
        "no summed line for other subjects:\n{concise}"
    );
}

/// v0.7.0 demo: the concise key-operations line already states that
/// per-key tracking is off, so the concise gaps block shows it once —
/// on that line, never again as a gap. The seal/fallback gaps still
/// show; verbose and JSON keep the journal row.
#[test]
fn concise_gap_summary_shows_per_key_off_once() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.object_observations =
        crate::key_operation_projection::ObjectObservations::unavailable(7, "journal_unavailable");
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "per-key tracking is off; this capture keeps S1 mechanisms and API results".into(),
        reason: "joint_journal_unavailable".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "Joint key operations unavailable; retained S1".into(),
        reason: "joint_seal_h3_loss_history_loss".into(),
        budget: None,
        repeats: 1,
    });
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("key operations: not recorded; add --key-operations"),
        "the key-operations line states it:\n{concise}"
    );
    assert!(
        !concise.contains("per-key tracking is off"),
        "concise does not repeat it as a gap:\n{concise}"
    );
    assert!(
        concise.contains("per-key tracking ended early"),
        "the seal gap still shows:\n{concise}"
    );
    assert!(
        concise.lines().any(|line| line == "gaps: 2"),
        "the header still counts every retained row:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("per-key tracking is off in this run"),
        "verbose keeps the journal row:\n{verbose}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let gaps = document["gaps"]
        .as_array()
        .expect("JSON keeps a gaps array");
    assert_eq!(gaps.len(), 2, "JSON keeps every record: {document}");
}

/// Provider lines name the full retained path, so two same-named files
/// in different directories stay distinguishable in concise text.
#[test]
fn concise_provider_line_names_full_path() {
    let harness = varied_harness();
    let presentation = capture_for(&harness, &harness.render());
    let with_edges: BTreeSet<_> = presentation.edges.iter().map(|edge| edge.module).collect();
    assert!(!with_edges.is_empty(), "fixture must map a module");
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    for module in &presentation.modules {
        if !with_edges.contains(&module.id) {
            continue;
        }
        let path = module.paths.first().expect("fixture paths");
        let line = concise
            .lines()
            .find(|line| line.starts_with(&format!("{path}:")))
            .unwrap_or_else(|| panic!("missing full-path line for {path}:\n{concise}"));
        assert!(line.contains("mapped by"), "{line}");
    }
}

/// A deleted provider keeps its full path plus the retained marker.
#[test]
fn provider_display_name_keeps_deleted_marker() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.modules[0].paths = vec!["/opt/gone/prov.so (deleted)".into()];
    assert_eq!(
        module_display_name(&presentation, presentation.modules[0].id),
        "/opt/gone/prov.so (deleted)"
    );
}

/// A line is cut to what a terminal shows: a wide letter takes two
/// columns, so counting letters would let the line run over.
#[test]
fn gap_lines_with_wide_letters_stay_within_the_columns() {
    use unicode_width::UnicodeWidthStr as _;
    let wide = "\u{5bc6}\u{9470}".repeat(30);
    for subject in [format!("/opt/{wide}/libp11.so"), format!("{wide} {wide}")] {
        let line = gap_group_line(1, &subject, "not examined");
        assert!(line.width() <= 100, "{} columns: {line}", line.width());
    }
}
