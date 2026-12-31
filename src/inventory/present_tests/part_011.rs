
/// The concise cap never hides run-wide or terminal rows: nineteen early
/// per-object groups, one ceiling, then a late run-wide row (the capture
/// failure, or the terminal in-progress row the coordinator names for
/// unfinished cursors) still read under the shared cap, with the
/// remainder count covering what the cap folded. At eighteen early
/// groups everything fits.
#[test]
fn concise_cap_keeps_run_wide_and_terminal_progress_rows() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    use crate::discovery::scan::WORK_CEILING_REASON;
    let unfinished_facts = || {
        let file = std::fs::File::open("/bin/sh").unwrap();
        let key = crate::discovery::scan_pass::DecodeCursorKey {
            pid: 2000,
            start_time: 9,
            file: crate::discovery::scan::InspectedFileKey {
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: 11,
                stamp: scopekit_identity::Stamp::joined(7, scopekit_identity::file::change::pin_of(&file).unwrap(), None),
            },
            exec: None,
        };
        let cursor = crate::discovery::scan_pass::DecodeCursor {
            fingerprint: Vec::new(),
            tables: crate::discovery::scan_pass::SweepFrontier {
                snapshot: 0,
                word: 0,
            },
            interfaces: crate::discovery::scan_pass::SweepFrontier {
                snapshot: 0,
                word: 0,
            },
            tables_reprove_below: None,
            relocations_refused: false,
            anchors: None,
            cached_tables: Vec::new(),
            cached_interfaces: Vec::new(),
            unlinked: Vec::new(),
            targets: Vec::new(),
            complete: false,
            validated: false,
            seq: 0,
        };
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
            .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
        assert!(budget.record_decode_cursor(key, cursor));
        budget.take_retained_file_facts()
    };
    for terminal in ["capture failed", "in progress"] {
        for early in [18usize, 19] {
            let (mut harness, _caller) = single_caller_harness("present-protected-cap", 1);
            for index in 0..early {
                harness
                    .coordinator_mut()
                    .registry_mut()
                    .record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: Some(5000 + u32::try_from(index).unwrap()),
                        subject: format!("obj-{index:02}"),
                        reason: format!("reason {index:02}"),
                        budget: None,
                        units: None,
                    });
            }
            harness
                .coordinator_mut()
                .registry_mut()
                .record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: Some(1000),
                    subject: "libceil.so".into(),
                    reason: WORK_CEILING_REASON.into(),
                    budget: None,
                    units: None,
                });
            let needle = if terminal == "capture failed" {
                harness
                    .coordinator_mut()
                    .registry_mut()
                    .record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "inventory capture failed".into(),
                        reason: "the capture backend failed".into(),
                        budget: None,
                        units: None,
                    });
                "inventory capture failed"
            } else {
                harness
                    .coordinator_mut()
                    .set_cgroup_file_facts_for_test(unfinished_facts());
                "scan in progress: 0 of 1 objects finished"
            };
            harness.commit();
            let document = harness.render();
            let presentation = capture_for(&harness, &document);
            let snapshot = render_snapshot(&presentation);
            let lines: Vec<&str> = snapshot.lines().collect();
            let header = format!("gaps: {}", early + 2);
            let at = lines
                .iter()
                .position(|line| *line == header)
                .unwrap_or_else(|| panic!("{terminal}/{early}: missing {header}: {snapshot}"));
            let block: Vec<&str> = lines[at + 1..]
                .iter()
                .copied()
                .take_while(|line| line.starts_with("  "))
                .collect();
            assert!(
                block.iter().any(|line| line.contains(needle)),
                "{terminal}/{early}: the protected row survives the cap: {snapshot}"
            );
            let remainder = block
                .iter()
                .filter(|line| line.contains("more group"))
                .count();
            if early == 18 {
                assert_eq!(remainder, 0, "{terminal}/{early}: all fit: {snapshot}");
                assert_eq!(block.len(), early + 2, "{terminal}/{early}: {snapshot}");
            } else {
                assert_eq!(
                    block.last().copied(),
                    Some("  and 1 more group (--json has every item)"),
                    "{terminal}/{early}: the cap folds one ordinary unit: {snapshot}"
                );
                assert_eq!(
                    block.len(),
                    21,
                    "{terminal}/{early}: twenty lines plus the remainder"
                );
            }
        }
    }
}

/// The resume-history refusal reads at the cap boundary and in JSON:
/// nineteen early ordinary groups and one ceiling, then the counted
/// refusal row from a production-saturated bundle, which survives the
/// cap in concise text and carries its count in JSON.
#[test]
fn concise_cap_keeps_the_resume_history_refusal() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    use crate::discovery::scan::WORK_CEILING_REASON;
    let (mut harness, _caller) = single_caller_harness("present-history-refusal", 1);
    for index in 0..19u32 {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(5000 + index),
                subject: format!("obj-{index:02}"),
                reason: format!("reason {index:02}"),
                budget: None,
                units: None,
            });
    }
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(1000),
            subject: "libceil.so".into(),
            reason: WORK_CEILING_REASON.into(),
            budget: None,
            units: None,
        });
    harness.coordinator_mut().set_cgroup_file_facts_for_test(
        crate::discovery::scan::RetainedFileFacts::saturated_resume_history_for_test(),
    );
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot = render_snapshot(&presentation);
    assert!(
        snapshot
            .lines()
            .any(|line| line.contains("scan resume history full")
                && line.contains("1 resume record(s) of unfinished work were refused")),
        "the refusal survives the cap with its count: {snapshot}"
    );
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let row = out["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|gap| gap["subject"] == "scan resume history full")
        .unwrap_or_else(|| panic!("missing refusal row: {out}"))
        .clone();
    assert!(
        row["reason"]
            .as_str()
            .unwrap()
            .starts_with("1 resume record(s) of unfinished work were refused"),
        "{row:?}"
    );
}

/// The protected tier outgrows the cap rather than fold: twenty-two
/// distinct run-wide capture failures all read, and only the ordinary
/// group behind them folds into the remainder.
#[test]
fn concise_protected_tier_is_never_capped() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let (mut harness, _caller) = single_caller_harness("present-protected-tier", 1);
    for index in 0..22u32 {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "inventory capture failed".into(),
                reason: format!("backend failure {index:02}"),
                budget: None,
                units: None,
            });
    }
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(5000),
            subject: "obj-ordinary".into(),
            reason: "ordinary reason".into(),
            budget: None,
            units: None,
        });
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let snapshot = render_snapshot(&presentation);
    let lines: Vec<&str> = snapshot.lines().collect();
    let at = lines
        .iter()
        .position(|line| *line == "gaps: 23")
        .unwrap_or_else(|| panic!("missing gaps header: {snapshot}"));
    let block: Vec<&str> = lines[at + 1..]
        .iter()
        .copied()
        .take_while(|line| line.starts_with("  "))
        .collect();
    assert_eq!(
        block
            .iter()
            .filter(|line| line.contains("inventory capture failed"))
            .count(),
        22,
        "every protected group reads: {snapshot}"
    );
    assert_eq!(
        block.last().copied(),
        Some("  and 1 more group (--json has every item)"),
        "only the ordinary group folds: {snapshot}"
    );
}

/// The presentation projection folds the real pin-time work wrapper:
/// the producer's `cannot read pid <pid>'s mount table: <work stop>`
/// row projects to `scan budget exhausted` with its attribution and
/// repeats in JSON, like the bare and scan-refusal shapes. Collection
/// and I/O stops met while pinning stay ordinary rows. The projection
/// is pid-agnostic by contract: a genuine wrapper for another pid on
/// the row still folds (only the member continuation filter binds the
/// member's pid).
#[test]
fn ceiling_projection_folds_the_pin_time_work_wrapper() {
    use crate::discovery::scan::{COLLECTION_STOP_REASON, IO_CEILING_REASON, WORK_CEILING_REASON};
    let pin_stop = |pid: u32, stop: &'static str| {
        let mut stopped = crate::discovery::scan::CaptureWorkBudget::default()
            .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
        stopped.pass_owner().set_scan_stop(stop);
        crate::process::read_view_mountinfo(pid, &mut stopped, || {
            std::fs::File::open("/proc/self/mountinfo")
        })
        .expect_err("a latched stop refuses the mount-table read")
    };
    let (mut harness, _caller) = single_caller_harness("present-pin-wrapper-projection", 1);
    let rows = [
        (
            "/usr/lib/libprovider.so",
            pin_stop(2000, WORK_CEILING_REASON),
            2,
        ),
        (
            "/usr/lib/libcollect.so",
            pin_stop(2000, COLLECTION_STOP_REASON),
            1,
        ),
        ("/usr/lib/libio.so", pin_stop(2000, IO_CEILING_REASON), 1),
        (
            "/usr/lib/libforeign.so",
            pin_stop(2001, WORK_CEILING_REASON),
            1,
        ),
    ];
    for (subject, reason, times) in &rows {
        for _ in 0..*times {
            harness
                .coordinator_mut()
                .registry_mut()
                .record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: Some(2000),
                    subject: (*subject).into(),
                    reason: reason.clone(),
                    budget: None,
                    units: None,
                });
        }
    }
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let gaps = out["gaps"].as_array().unwrap();
    let row = |subject: &str| {
        gaps.iter()
            .find(|gap| gap["subject"] == subject)
            .unwrap_or_else(|| panic!("missing {subject}: {gaps:?}"))
            .clone()
    };
    let own = row("/usr/lib/libprovider.so");
    assert_eq!(own["reason"], "scan budget exhausted", "{own:?}");
    assert_eq!(own["pid"], serde_json::json!(2000), "{own:?}");
    assert_eq!(own["repeats"], serde_json::json!(2), "{own:?}");
    for (subject, reason, _) in &rows[1..3] {
        assert_eq!(
            row(subject)["reason"],
            reason.as_str(),
            "non-work pin stops stay ordinary: {gaps:?}"
        );
    }
    assert_eq!(
        row("/usr/lib/libforeign.so")["reason"],
        "scan budget exhausted",
        "the projection folds any genuine work wrapper: {gaps:?}"
    );
}

/// The member filter drops the pin's own wrapped stops: the real
/// mount-table producer wraps a budget stop met while pinning as
/// `cannot read pid <pid>'s mount table: <stop>`, and that row is a
/// pass-budget stop like the bare and scan-refusal shapes. While the
/// member still scans, both stop values drop and the no-table
/// diagnosis (whose path contains the stop sentence) plus an unrelated
/// control survive; another pid's wrapper is not this member's stop
/// and stays. Without an unfinished cursor every row stays verbatim.
#[test]
fn member_continuation_filter_drops_pin_mount_table_stops() {
    use crate::discovery::scan::{COLLECTION_STOP_REASON, WORK_CEILING_REASON};
    use crate::inspect_system::PidGap;
    let file = std::fs::File::open("/bin/sh").unwrap();
    let key = crate::discovery::scan_pass::DecodeCursorKey {
        pid: 2000,
        start_time: 9,
        file: crate::discovery::scan::InspectedFileKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 11,
            stamp: scopekit_identity::Stamp::joined(7, scopekit_identity::file::change::pin_of(&file).unwrap(), None),
        },
        exec: None,
    };
    let cursor = crate::discovery::scan_pass::DecodeCursor {
        fingerprint: Vec::new(),
        tables: crate::discovery::scan_pass::SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        interfaces: crate::discovery::scan_pass::SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        tables_reprove_below: None,
        relocations_refused: false,
        anchors: None,
        cached_tables: Vec::new(),
        cached_interfaces: Vec::new(),
        unlinked: Vec::new(),
        targets: Vec::new(),
        complete: false,
        validated: false,
        seq: 0,
    };
    let tricky_path = format!("/tmp/evil/{WORK_CEILING_REASON}/libprovider.so");
    let tricky_reason = crate::discovery::scan::no_table_found_reason(&tricky_path, false);
    for stop in [WORK_CEILING_REASON, COLLECTION_STOP_REASON] {
        // The real pin-time producer, met with this stop latched.
        let pin_stop = |pid: u32| {
            let mut stopped = crate::discovery::scan::CaptureWorkBudget::default()
                .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
            stopped.pass_owner().set_scan_stop(stop);
            crate::process::read_view_mountinfo(pid, &mut stopped, || {
                std::fs::File::open("/proc/self/mountinfo")
            })
            .expect_err("a latched stop refuses the mount-table read")
        };
        let own = pin_stop(2000);
        let foreign = pin_stop(2001);
        assert_eq!(own, format!("cannot read pid 2000's mount table: {stop}"));
        let member_gaps = || {
            vec![
                PidGap {
                    pid: Some(2000),
                    subject: "/usr/lib/libprovider.so".into(),
                    reason: own.clone(),
                    generic: false,
                    repeats: 1,
                },
                PidGap {
                    pid: Some(2000),
                    subject: "/usr/lib/libother.so".into(),
                    reason: foreign.clone(),
                    generic: false,
                    repeats: 1,
                },
                PidGap {
                    pid: Some(2000),
                    subject: tricky_path.clone(),
                    reason: tricky_reason.clone(),
                    generic: false,
                    repeats: 1,
                },
                PidGap {
                    pid: Some(2000),
                    subject: "unrelated-a".into(),
                    reason: "unrelated reason a".into(),
                    generic: false,
                    repeats: 1,
                },
            ]
        };
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
            .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
        assert!(budget.record_decode_cursor(key.clone(), cursor.clone()));
        let mut gaps = member_gaps();
        crate::inspect_system::retain_member_gaps_while_unfinished(
            &mut gaps,
            &budget,
            2000,
            Some(9),
        );
        assert_eq!(
            gaps.iter()
                .map(|gap| gap.subject.as_str())
                .collect::<Vec<_>>(),
            vec!["/usr/lib/libother.so", tricky_path.as_str(), "unrelated-a"],
            "{stop}: the pin's own stop drops; the diagnosis, the foreign \
             wrapper and the control stay: {gaps:?}"
        );
        let quiet = crate::discovery::scan::CaptureWorkBudget::default()
            .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
        let mut stalled = member_gaps();
        crate::inspect_system::retain_member_gaps_while_unfinished(
            &mut stalled,
            &quiet,
            2000,
            Some(9),
        );
        assert_eq!(
            stalled,
            member_gaps(),
            "{stop}: a stalled member keeps every row verbatim"
        );
    }
}

/// The ceiling fold maps the exact internal wordings only: the bare
/// work-ceiling sentence and its scan-refusal wrappings fold;
/// near misses (the deadline twin, a bare prefix, unrelated
/// reasons) never fold. A no-table diagnosis whose module path
/// happens to contain the ceiling sentence never folds either:
/// the path is producer-unrelated text, and folding would lose
/// the diagnosis and the discovery command.
#[test]
fn ceiling_fold_maps_exact_wordings_only() {
    use crate::discovery::scan::WORK_CEILING_REASON;
    assert_eq!(
        fold_scan_ceiling_reason(
            "memory scan refused: final mapping validation unavailable: capture discovery work ceiling reached; remaining provider bytes were not scanned"
        ),
        Some("scan budget exhausted")
    );
    assert_eq!(
        fold_scan_ceiling_reason(
            "memory scan refused: process generation changed during acquisition: capture discovery work ceiling reached; remaining provider bytes were not scanned"
        ),
        Some("scan budget exhausted")
    );
    assert_eq!(
        fold_scan_ceiling_reason(
            "memory scan refused: initial mapping validation unavailable: capture discovery work ceiling reached; remaining provider bytes were not scanned"
        ),
        Some("scan budget exhausted")
    );
    assert_eq!(
        fold_scan_ceiling_reason(WORK_CEILING_REASON),
        Some("scan budget exhausted")
    );
    assert_eq!(
        fold_scan_ceiling_reason(
            "capture discovery deadline reached; remaining provider bytes were not scanned"
        ),
        None
    );
    assert_eq!(
        fold_scan_ceiling_reason("capture discovery work ceiling reached"),
        None
    );
    assert_eq!(fold_scan_ceiling_reason("some unrelated reason"), None);
    for hinted in [false, true] {
        let reason = crate::discovery::scan::no_table_found_reason(
            &format!("/tmp/evil/{WORK_CEILING_REASON}/libprovider.so"),
            hinted,
        );
        assert_eq!(
            fold_scan_ceiling_reason(&reason),
            None,
            "producer-unrelated path text must not fold: {reason}"
        );
    }
}

/// A member that still scans drops its republished genuine stops but
/// keeps its no-table diagnosis: the diagnosis's module path contains
/// the stop sentence, which a substring filter mistakes for a budget
/// stop. Driven through the real member filter into the real registry
/// path, so the diagnosis reaches every surface with its discovery
/// command and its pid attribution. A member with no unfinished
/// cursor keeps every gap verbatim, so a stall stays loud.
#[test]
fn member_continuation_filter_keeps_no_table_diagnosis() {
    use crate::discovery::scan::{COLLECTION_STOP_REASON, WORK_CEILING_REASON};
    use crate::inspect_system::PidGap;
    // One unfinished cursor: this member still scans.
    let file = std::fs::File::open("/bin/sh").unwrap();
    let key = crate::discovery::scan_pass::DecodeCursorKey {
        pid: 2000,
        start_time: 9,
        file: crate::discovery::scan::InspectedFileKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 11,
            stamp: scopekit_identity::Stamp::joined(7, scopekit_identity::file::change::pin_of(&file).unwrap(), None),
        },
        exec: None,
    };
    let cursor = crate::discovery::scan_pass::DecodeCursor {
        fingerprint: Vec::new(),
        tables: crate::discovery::scan_pass::SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        interfaces: crate::discovery::scan_pass::SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        tables_reprove_below: None,
        relocations_refused: false,
        anchors: None,
        cached_tables: Vec::new(),
        cached_interfaces: Vec::new(),
        unlinked: Vec::new(),
        targets: Vec::new(),
        complete: false,
        validated: false,
        seq: 0,
    };
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    assert!(budget.record_decode_cursor(key, cursor));
    let tricky_path = format!("/tmp/evil/{WORK_CEILING_REASON}/libprovider.so");
    let tricky_reason = crate::discovery::scan::no_table_found_reason(&tricky_path, false);
    let wrapped_collection = format!(
        "memory scan refused: final mapping validation unavailable: {COLLECTION_STOP_REASON}"
    );
    let member_gaps = || {
        vec![
            PidGap {
                pid: Some(2000),
                subject: "capture discovery".into(),
                reason: WORK_CEILING_REASON.into(),
                generic: false,
                repeats: 1,
            },
            PidGap {
                pid: Some(2000),
                subject: "capture discovery".into(),
                reason: wrapped_collection.clone(),
                generic: false,
                repeats: 1,
            },
            PidGap {
                pid: Some(2000),
                subject: tricky_path.clone(),
                reason: tricky_reason.clone(),
                generic: false,
                repeats: 1,
            },
            PidGap {
                pid: Some(2000),
                subject: "unrelated-a".into(),
                reason: "unrelated reason a".into(),
                generic: false,
                repeats: 1,
            },
        ]
    };
    let mut gaps = member_gaps();
    crate::inspect_system::retain_member_gaps_while_unfinished(&mut gaps, &budget, 2000, Some(9));
    assert_eq!(
        gaps.iter()
            .map(|gap| gap.subject.as_str())
            .collect::<Vec<_>>(),
        vec![tricky_path.as_str(), "unrelated-a"],
        "the genuine stops drop but the diagnosis and the control stay: {gaps:?}"
    );
    let (mut harness, _caller) = single_caller_harness("present-member-continuation", 1);
    for gap in &gaps {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: gap.pid,
                subject: gap.subject.clone(),
                reason: gap.reason.clone(),
                budget: None,
                units: None,
            });
    }
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    assert_eq!(
        presentation.gaps.len(),
        2,
        "both survivors project their rows: {:?}",
        presentation.gaps.len()
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains(&tricky_reason),
        "the diagnosis keeps its reason and discovery command in text: {verbose}"
    );
    assert!(
        !verbose.contains("scan budget exhausted"),
        "no genuine stop survived to fold: {verbose}"
    );
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let kept = out["gaps"].as_array().unwrap();
    assert_eq!(kept.len(), 2, "JSON keeps both survivors: {kept:?}");
    let tricky_json = kept
        .iter()
        .find(|gap| gap["subject"] == tricky_path.as_str())
        .expect("the diagnosis keeps its JSON row");
    assert_eq!(
        tricky_json["reason"],
        tricky_reason.as_str(),
        "JSON keeps the diagnosed reason with its command: {kept:?}"
    );
    assert_eq!(
        tricky_json["pid"],
        serde_json::json!(2000),
        "JSON keeps the member attribution: {kept:?}"
    );
    // Without an unfinished cursor every gap stays verbatim.
    let quiet = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    let mut stalled = member_gaps();
    crate::inspect_system::retain_member_gaps_while_unfinished(&mut stalled, &quiet, 2000, Some(9));
    assert_eq!(
        stalled.len(),
        4,
        "a stalled member keeps its stops verbatim: {stalled:?}"
    );
}
