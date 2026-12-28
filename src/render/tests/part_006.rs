
/// Concise folds identical proxy-closure refusals into one short
/// line per distinct reason: the count, the family, the status,
/// and what is not counted. The long planner reason
/// stays in `-v` (and the JSON keeps every row).
#[test]
fn concise_gaps_fold_identical_closure_refusals_into_one_short_line() {
    const PROXY_AWAITING: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole, as a prefix when named by the operator, or as published tables; an unnamed layer in a detailed capture attaches only its published tables); the providers it forwards to attach when they load";
    let mut ev = evidence();
    for name in [
        "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8",
        "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8",
        "/snap/snapd-desktop-integration/391/gnome-platform/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.5",
    ] {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: name.into(),
            reason: PROXY_AWAITING.into(),
        });
    }
    let out = concise_module_gap_lines(&ev);
    assert!(out.contains("Module gaps (showing 3 of 3):"), "{out}");
    assert!(
        out.contains(
            "3 p11-kit files not attached (no hooks on these files; calls made to them are not counted)"
        ),
        "{out}"
    );
    assert!(!out.contains("lookalike function tables"), "{out}");
    assert!(!out.contains("same-path file"), "{out}");
    // Verbose keeps every row with the long reason.
    let verbose = module_gap_lines(&ev);
    assert!(
        verbose.contains("Module gaps (showing 3 of 3):"),
        "{verbose}"
    );
    assert_eq!(
        verbose.matches("lookalike function tables").count(),
        3,
        "{verbose}"
    );
}

/// The fold keys on the exact reason: distinct closure reasons
/// render one short line each, and a lone closure names its file.
#[test]
fn concise_gaps_fold_keys_on_the_exact_closure_reason() {
    const FIRST: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole)";
    const SECOND: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 12 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole)";
    let mut ev = evidence();
    for name in ["/opt/liba.so", "/opt/liba.so"] {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: name.into(),
            reason: FIRST.into(),
        });
    }
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libb.so".into(),
        reason: SECOND.into(),
    });
    let out = concise_module_gap_lines(&ev);
    assert!(out.contains("Module gaps (showing 3 of 3):"), "{out}");
    assert!(
        out.contains(
            "2 a files not attached (no hooks on these files; calls made to them are not counted)"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "/opt/libb.so: not attached (no hooks on this file; calls made to it are not counted)"
        ),
        "{out}"
    );
    assert!(!out.contains("lookalike function tables"), "{out}");
}

/// Mixed concise rows keep their order and their remedies: the
/// fold covers only identical closure refusals, while a capacity
/// refusal beside it keeps its file and `--module` remedy.
#[test]
fn concise_gaps_fold_leaves_capacity_remedies_in_place() {
    const PROXY_AWAITING: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole)";
    let mut ev = evidence();
    for name in ["/opt/liba.so", "/opt/liba.so"] {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: name.into(),
            reason: PROXY_AWAITING.into(),
        });
    }
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/x.so".into(),
        reason: "capacity".into(),
    });
    let out = concise_module_gap_lines(&ev);
    assert!(out.contains("Module gaps (showing 3 of 3):"), "{out}");
    assert!(
        out.contains(
            "2 a files not attached (no hooks on these files; calls made to them are not counted)"
        ),
        "{out}"
    );
    assert!(
        out.contains("capture it alone with --module /opt/x.so"),
        "{out}"
    );
    // Severity order survives the fold: capacity first.
    let capacity = out.find("/opt/x.so").unwrap();
    let folded = out.find("2 a files").unwrap();
    assert!(capacity < folded, "{out}");
}

/// Members disagreeing on a `lib<stem>.so` family fold into the
/// neutral "provider files" line instead of naming a wrong family.
#[test]
fn concise_gaps_fold_mixed_families_into_provider_files() {
    const PROXY_AWAITING: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole)";
    let mut ev = evidence();
    for name in ["/opt/liba.so", "/opt/libb.so"] {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: name.into(),
            reason: PROXY_AWAITING.into(),
        });
    }
    let out = concise_module_gap_lines(&ev);
    assert!(out.contains("Module gaps (showing 2 of 2):"), "{out}");
    assert!(
        out.contains(
            "2 provider files not attached (no hooks on these files; calls made to them are not counted)"
        ),
        "{out}"
    );
    assert!(!out.contains("2 a files"), "{out}");
    assert!(!out.contains("2 b files"), "{out}");
    assert!(!out.contains("lookalike function tables"), "{out}");
}

/// F2: the concise profile summary names a refused provider with
/// its file and the `--module` remedy (not just the aggregate
/// "1 provider file not watched" fragment).
#[test]
fn concise_profile_summary_names_refused_provider_with_remedy() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/refused.so".into(),
        reason: "capacity".into(),
    });
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("1 provider file not watched"), "{out}");
    assert!(out.contains("/opt/refused.so"), "{out}");
    assert!(
        out.contains("capture it alone with --module /opt/refused.so"),
        "{out}"
    );
}

/// CLI text: one coverage format in capture text — `coverage: partial —
/// <reasons>` and `coverage: complete` — in every verbosity.
#[test]
fn coverage_line_uses_one_lowercase_format() {
    let mut partial = evidence();
    partial.event_loss = 12;
    partial.verdict();
    assert_eq!(partial.completeness, "PARTIAL");
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let out = scope_summary_with_verbosity("pid", &reports_fixture(), &partial, verbosity);
        assert!(out.contains("coverage: partial - "), "{verbosity:?}: {out}");
        assert!(!out.contains("Coverage PARTIAL"), "{verbosity:?}: {out}");
        assert!(!out.contains("Coverage COMPLETE"), "{verbosity:?}: {out}");
    }
    let mut complete = evidence();
    complete.verdict();
    assert_eq!(complete.completeness, "COMPLETE");
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let out = scope_summary_with_verbosity("pid", &reports_fixture(), &complete, verbosity);
        assert!(out.contains("coverage: complete"), "{verbosity:?}: {out}");
        assert!(!out.contains("Coverage COMPLETE"), "{verbosity:?}: {out}");
    }
}

/// CLI text: every counted coverage fragment uses the singular for
/// one and the plural otherwise.
#[test]
fn coverage_counts_use_singular_for_one() {
    fn summary(mutated: fn(&mut Evidence)) -> String {
        let mut ev = evidence();
        // The loader aggregate is complete by default; keep every
        // other gate clean so each arm below pins only its fragment.
        mutated(&mut ev);
        ev.verdict();
        scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        )
    }
    fn bad_surface() -> crate::plan::SurfaceSummary {
        crate::plan::SurfaceSummary {
            source: "legacy_function_list".into(),
            walk: "partial".into(),
            acquisition: "ok".into(),
            functions: 68,
        }
    }
    fn refused(module: &str, reason: &str) -> SkippedOut {
        SkippedOut {
            name: module.into(),
            reason: reason.into(),
        }
    }
    // (mutation for one, mutation for two, singular, plural)
    type CountArm = (
        fn(&mut Evidence),
        fn(&mut Evidence),
        &'static str,
        &'static str,
    );
    let arms: Vec<CountArm> = vec![
        (
            |ev| ev.attach_failures.push("slot 3: EPERM".into()),
            |ev| {
                ev.attach_failures.push("slot 3: EPERM".into());
                ev.attach_failures.push("slot 4: EPERM".into());
            },
            "1 function could not be watched",
            "2 functions could not be watched",
        ),
        (
            |ev| ev.kept_hooks.push("slot 3".into()),
            |ev| ev.kept_hooks = vec!["slot 3".into(), "slot 4".into()],
            "1 function that should have left may still count",
            "2 functions that should have left may still count",
        ),
        (
            |ev| ev.in_flight_at_end = 1,
            |ev| ev.in_flight_at_end = 2,
            "1 call still running at capture end",
            "2 calls still running at capture end",
        ),
        (
            |ev| ev.surfaces = vec![ok_surface(), bad_surface()],
            |ev| ev.surfaces = vec![bad_surface(), bad_surface()],
            "1 provider table incompletely read",
            "2 provider tables incompletely read",
        ),
        (
            |ev| ev.vendor_interfaces = 1,
            |ev| ev.vendor_interfaces = 2,
            "1 vendor-specific interface not decoded",
            "2 vendor-specific interfaces not decoded",
        ),
        (
            |ev| ev.event_loss = 1,
            |ev| ev.event_loss = 2,
            "1 call record lost",
            "2 call records lost",
        ),
        (
            |ev| ev.start_insert_failures = 1,
            |ev| ev.start_insert_failures = 2,
            "1 call start not recorded",
            "2 call starts not recorded",
        ),
        (
            |ev| ev.unmatched_returns = 1,
            |ev| ev.unmatched_returns = 2,
            "1 return without a recorded start",
            "2 returns without a recorded start",
        ),
        (
            |ev| ev.rv_update_failures = 1,
            |ev| ev.rv_update_failures = 2,
            "1 return value not recorded",
            "2 return values not recorded",
        ),
        (
            |ev| ev.cgroup_scope_failures = 1,
            |ev| ev.cgroup_scope_failures = 2,
            "1 cgroup membership check failed",
            "2 cgroup membership checks failed",
        ),
        (
            |ev| ev.abi_refusals = 1,
            |ev| ev.abi_refusals = 2,
            "1 unexpected probe hit refused",
            "2 unexpected probe hits refused",
        ),
        (
            |ev| ev.nest_untracked = 1,
            |ev| ev.nest_untracked = 2,
            "1 untracked nesting gap",
            "2 untracked nesting gaps",
        ),
        (
            |ev| ev.malformed_records = 1,
            |ev| ev.malformed_records = 2,
            "1 unreadable kernel record",
            "2 unreadable kernel records",
        ),
        (
            |ev| ev.discovery_ring_loss = 1,
            |ev| ev.discovery_ring_loss = 2,
            "1 discovery record lost",
            "2 discovery records lost",
        ),
        (
            |ev| ev.discovery_state_failures = 1,
            |ev| ev.discovery_state_failures = 2,
            "1 discovery update failed",
            "2 discovery updates failed",
        ),
        (
            |ev| ev.discovery_read_failures = 1,
            |ev| ev.discovery_read_failures = 2,
            "1 discovery read failed",
            "2 discovery reads failed",
        ),
        (
            |ev| ev.discovery_truncated = 1,
            |ev| ev.discovery_truncated = 2,
            "1 discovery record truncated",
            "2 discovery records truncated",
        ),
        (
            |ev| ev.task_uprobe_link_losses = 1,
            |ev| ev.task_uprobe_link_losses = 2,
            "1 probe link lost",
            "2 probe links lost",
        ),
        (
            |ev| ev.pause_partial = 1,
            |ev| ev.pause_partial = 2,
            "1 load only partly paused",
            "2 loads only partly paused",
        ),
        (
            |ev| ev.pause_unavailable = 1,
            |ev| ev.pause_unavailable = 2,
            "1 load could not be paused (collected unpaused)",
            "2 loads could not be paused (collected unpaused)",
        ),
        (
            |ev| ev.multi_rebuild_gaps = 1,
            |ev| ev.multi_rebuild_gaps = 2,
            "1 probe re-attach gap",
            "2 probe re-attach gaps",
        ),
        (
            |ev| ev.aliased = vec![vec!["C_Sign".into(), "C_Encrypt".into()]],
            |ev| {
                ev.aliased = vec![
                    vec!["C_Sign".into(), "C_Encrypt".into()],
                    vec!["C_Digest".into(), "C_DigestUpdate".into()],
                ];
            },
            "1 function sharing an address",
            "2 functions sharing an address",
        ),
        (
            |ev| ev.discovery.module_ambiguous = 1,
            |ev| ev.discovery.module_ambiguous = 2,
            "1 function claimed by two provider files",
            "2 functions claimed by two provider files",
        ),
        (
            |ev| ev.module_unresolved_slots = 1,
            |ev| ev.module_unresolved_slots = 2,
            "1 function with no proven provider file",
            "2 functions with no proven provider file",
        ),
        (
            |ev| ev.unregistered_mechanisms = 1,
            |ev| ev.unregistered_mechanisms = 2,
            "1 unregistered mechanism",
            "2 unregistered mechanisms",
        ),
        (
            |ev| ev.unpublished_mechanisms = 1,
            |ev| ev.unpublished_mechanisms = 2,
            "1 vendor mechanism not listed by name",
            "2 vendor mechanisms not listed by name",
        ),
        (
            |ev| ev.discovery.uncorroborated = 1,
            |ev| ev.discovery.uncorroborated = 2,
            "1 provider file not confirmed from a second source",
            "2 provider files not confirmed from a second source",
        ),
        (
            |ev| ev.semantic_capture_failures = 1,
            |ev| ev.semantic_capture_failures = 2,
            "1 mechanism detail not recorded",
            "2 mechanism details not recorded",
        ),
        (
            |ev| ev.template_tail_failures = 1,
            |ev| ev.template_tail_failures = 2,
            "1 attribute-list read not recorded",
            "2 attribute-list reads not recorded",
        ),
        (
            |ev| ev.semantic_history_drops = 1,
            |ev| ev.semantic_history_drops = 2,
            "1 mechanism history dropped",
            "2 mechanism histories dropped",
        ),
        (
            |ev| ev.shape_decode_total_failures = 1,
            |ev| ev.shape_decode_total_failures = 2,
            "1 mechanism never decoded",
            "2 mechanisms never decoded",
        ),
        (
            |ev| ev.pending_at_end = 1,
            |ev| ev.pending_at_end = 2,
            "1 session-tracking gap",
            "2 session-tracking gaps",
        ),
        (
            |ev| ev.unseen = p11scope_unseen::Unseen::new(&[], &[], 1),
            |ev| ev.unseen = p11scope_unseen::Unseen::new(&[], &[], 2),
            "up to 1 program could not be followed",
            "up to 2 programs could not be followed",
        ),
        (
            |ev| {
                ev.stdout_data_sink = true;
                ev.scheduling.sink_dropped_bytes = 1;
            },
            |ev| {
                ev.stdout_data_sink = true;
                ev.scheduling.sink_dropped_bytes = 2;
            },
            "1 output byte dropped",
            "2 output bytes dropped",
        ),
        (
            |ev| ev.discovery.modules_skipped = vec![refused("/opt/a.so", "capacity")],
            |ev| {
                ev.discovery.modules_skipped = vec![
                    refused("/opt/a.so", "capacity"),
                    refused("/opt/b.so", "capacity"),
                ];
            },
            "1 provider file not watched",
            "2 provider files not watched",
        ),
        (
            |ev| {
                ev.discovery.modules_skipped =
                    vec![refused("/opt/a.so", "admitted module needs 5 more slots")];
            },
            |ev| {
                ev.discovery.modules_skipped = vec![
                    refused("/opt/a.so", "admitted module needs 5 more slots"),
                    refused("/opt/b.so", "admitted module needs 5 more slots"),
                ];
            },
            "1 provider file partially covered",
            "2 provider files partially covered",
        ),
    ];
    for (one, two, singular, plural) in arms {
        let out = summary(one);
        assert!(out.contains(singular), "missing {singular:?}: {out}");
        let out = summary(two);
        assert!(out.contains(plural), "missing {plural:?}: {out}");
    }
}

/// F2: untracked nesting is an observation gap and forces PARTIAL
/// with the named cause, while suppressed nesting is informational
/// and never gaps on its own.
#[test]
fn untracked_nesting_gaps_but_suppressed_never_does() {
    let mut ev = evidence();
    ev.nest_suppressed = 7;
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE", "suppressed never gaps");
    assert!(
        !ev.gap_classes
            .observation
            .causes
            .contains(&"nest_untracked"),
        "no cause without untracked entries"
    );
    ev.nest_untracked = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL", "untracked forces PARTIAL");
    assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
    assert!(
        ev.gap_classes
            .observation
            .causes
            .contains(&"nest_untracked"),
        "the cause is named: {:?}",
        ev.gap_classes.observation.causes
    );
}

/// CLI text: discovery-subject skips are unavailable discovery
/// steps, not skipped functions; verbose lists each item with its
/// reason.
#[test]
fn skipped_discovery_subjects_render_as_unavailable_steps() {
    let subject = || SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    };
    let function = || SkippedOut {
        name: "C_Sign".into(),
        reason: "function entry unavailable".into(),
    };
    // Subjects alone: no "functions skipped" at all.
    let mut ev = evidence();
    ev.skipped = vec![subject()];
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("1 discovery step unavailable"), "{out}");
    assert!(!out.contains("functions skipped"), "{out}");
    assert!(!out.contains("function skipped"), "{out}");
    // Mixed: both fragments, each counted.
    let mut ev = evidence();
    ev.skipped = vec![subject(), subject(), function()];
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("2 discovery steps unavailable"), "{out}");
    assert!(out.contains("1 function skipped"), "{out}");
    // Verbose lists the items with their reasons.
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("C_Sign (function entry unavailable)"), "{out}");
    assert!(
        out.contains("discovery subject (discovery unavailable)"),
        "{out}"
    );
}

/// CLI text: folded discovery rows leave the generic bucket and
/// render as named histogram lines with their counts. Named
/// product-limit rows keep today's shape (counted in the bucket
/// beside their histogram line).
#[test]
fn folded_rows_leave_the_generic_bucket_with_named_lines() {
    let mut ev = evidence();
    ev.skipped = vec![
        // Two truly generic rows stay in the bucket.
        SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        },
        SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        },
        // One named product-limit row: still bucket-counted (kept).
        SkippedOut {
            name: "discovery subject".into(),
            reason: "loader context capacity 256 is exhausted".into(),
        },
    ];
    for reason in [
        "process exited mid-flight",
        "process exited mid-flight",
        "process exited mid-flight",
        "process exited mid-flight",
        "process exited mid-flight",
        "scan budget exhausted",
        "scan budget exhausted",
        "no unique attached loader context",
    ] {
        ev.skipped.push(SkippedOut {
            name: "discovery subject".into(),
            reason: reason.into(),
        });
    }
    ev.verdict();
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
        assert!(
            out.contains("3 discovery steps unavailable"),
            "{verbosity:?}: {out}"
        );
        for fragment in [
            "loader context capacity 256 is exhausted: 1",
            "process exited mid-flight: 5",
            "scan budget exhausted: 2",
            "no unique attached loader context: 1",
        ] {
            assert!(out.contains(fragment), "{verbosity:?}: {out}");
        }
    }
}

/// CLI text: loader and live-window gaps read as plain words,
/// never as internal mechanism names.
#[test]
fn loader_gaps_use_plain_words() {
    let summary = |mutated: fn(&mut Evidence)| {
        let mut ev = evidence();
        mutated(&mut ev);
        ev.verdict();
        scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        )
    };
    let out = summary(|ev| ev.unprotected_live_windows = 1);
    assert!(
        out.contains("calls made while probes were being attached may be missing"),
        "{out}"
    );
    assert!(!out.contains("unguarded live capture window"), "{out}");
    let out = summary(|ev| ev.loader_discovery.initial_set_capture.none = 1);
    assert!(
        out.contains("library-load tracking could not be confirmed"),
        "{out}"
    );
    assert!(!out.contains("live loader timing unproven"), "{out}");
    let out = summary(|ev| {
        ev.loader_discovery.initial_set_capture.none = 1;
        ev.loader_discovery.strategies.debug_state_every_hit = 2;
    });
    assert!(
        out.contains("library-load tracking missed loads it should have seen"),
        "{out}"
    );
    assert!(!out.contains("uprobe miss suspected"), "{out}");
    let out = summary(|ev| {
        ev.loader_discovery.initial_set_capture.none = 1;
        ev.loader_discovery.strategies.debug_state_every_hit = 1;
    });
    assert!(
        out.contains("library-load tracking received nothing from the kernel"),
        "{out}"
    );
    assert!(!out.contains("delivery failure suspected"), "{out}");
}

/// CLI text: one unconfirmed stop renders two rows (the partly
/// paused load and the unconfirmed loader tracking); when the
/// member-stop backstop covered the same load they fold into one
/// row. Every other shape keeps both rows.
#[test]
fn pause_loader_backstop_fold_renders_one_row() {
    fn backstopped(ev: &mut Evidence) {
        ev.pause = "partial";
        ev.pause_attempts = 4;
        ev.pause_confirmed = 3;
        ev.pause_partial = 1;
        ev.loader_discovery.initial_set_capture.none = 1;
        ev.loader_discovery.initial_set_timing.unproven = 1;
        ev.loader_discovery.strategies.debug_state_every_hit = 2;
        ev.loader_discovery.hits = 4;
        ev.loader_discovery.benign_hits = 4;
        ev.member_stop_attached = 1;
        ev.member_stop_unattached = 0;
    }
    fn concise(ev: &Evidence) -> String {
        scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            ev,
            crate::cli::TextVerbosity::Concise,
        )
    }
    // The fold: one row, in concise and verbose text alike; the
    // verdict stays PARTIAL and JSON keeps both causes.
    let mut ev = evidence();
    backstopped(&mut ev);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert!(
        ev.gap_classes.observation.causes.contains(&"pause_partial"),
        "JSON keeps the pause cause: {:?}",
        ev.gap_classes.observation.causes
    );
    assert!(
        ev.gap_classes
            .observation
            .causes
            .contains(&"loader_discovery"),
        "JSON keeps the loader cause: {:?}",
        ev.gap_classes.observation.causes
    );
    let out = concise(&ev);
    assert!(
        out.contains("1 load held only by the member-stop backstop"),
        "{out}"
    );
    assert!(!out.contains("only partly paused"), "{out}");
    assert!(!out.contains("library-load tracking"), "{out}");
    let verbose = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose.contains(
            "1 load held only by the member-stop backstop (pause_partial, loader_discovery)"
        ),
        "{verbose}"
    );
    // Plural with one proven hold (run-path R5): the row claims only
    // the proven hold out of the partial loads, never all of them.
    let mut ev = evidence();
    backstopped(&mut ev);
    ev.pause_partial = 3;
    ev.pause_attempts = 6;
    ev.verdict();
    let out = concise(&ev);
    assert!(
        out.contains("1 of 3 loads held only by the member-stop backstop"),
        "{out}"
    );
    assert!(
        !out.contains("(3 loads held only by the member-stop backstop"),
        "{out}"
    );
    let verbose = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose.contains(
            "1 of 3 loads held only by the member-stop backstop (pause_partial, loader_discovery)"
        ),
        "{verbose}"
    );
    // Plural with every hold proven: the count rides the folded row.
    let mut ev = evidence();
    backstopped(&mut ev);
    ev.pause_partial = 2;
    ev.pause_attempts = 5;
    ev.member_stop_attached = 2;
    ev.verdict();
    let out = concise(&ev);
    assert!(
        out.contains("2 loads held only by the member-stop backstop"),
        "{out}"
    );
    assert!(!out.contains(" of 2 loads"), "{out}");
    // More proven holds than partial loads still claim only the loads.
    let mut ev = evidence();
    backstopped(&mut ev);
    ev.pause_partial = 2;
    ev.pause_attempts = 5;
    ev.member_stop_attached = 7;
    ev.verdict();
    let out = concise(&ev);
    assert!(
        out.contains("2 loads held only by the member-stop backstop"),
        "{out}"
    );
    assert!(!out.contains(" of 2 loads"), "{out}");
    // Each violated condition unfolds back to the two rows.
    for label in [
        "unbound loader context",
        "loader timing never bound",
        "unaccounted loader hit",
        "no backstop hold",
        "backstop resumed unattached",
        "learned-file row present",
    ] {
        let mut ev = evidence();
        backstopped(&mut ev);
        match label {
            "unbound loader context" => {
                ev.loader_discovery.strategies.unavailable = 1;
                ev.loader_discovery.dlopen_timing.none = 1;
            }
            "loader timing never bound" => {
                ev.loader_discovery.initial_set_timing.none = 1;
                ev.loader_discovery.initial_set_timing.unproven = 0;
            }
            "unaccounted loader hit" => {
                ev.loader_discovery.benign_hits = 3;
            }
            "no backstop hold" => {
                ev.member_stop_attached = 0;
            }
            "backstop resumed unattached" => {
                ev.member_stop_unattached = 1;
            }
            "learned-file row present" => {
                ev.skipped = vec![SkippedOut {
                    name: "learned provider file".into(),
                    reason: LEARNED_FIRST_RUN_REASON.into(),
                }];
            }
            _ => unreachable!("table label {label}"),
        }
        ev.verdict();
        let out = concise(&ev);
        assert!(out.contains("only partly paused"), "{label}: {out}");
        assert!(
            out.contains("library-load tracking could not be confirmed"),
            "{label}: {out}"
        );
        assert!(!out.contains("member-stop backstop"), "{label}: {out}");
    }
    // A single row needs no fold: pause-only and loader-only
    // shapes keep their one row.
    let mut ev = evidence();
    backstopped(&mut ev);
    ev.loader_discovery.initial_set_capture.none = 0;
    ev.loader_discovery.initial_set_timing.unproven = 0;
    ev.verdict();
    let out = concise(&ev);
    assert!(out.contains("1 load only partly paused"), "{out}");
    assert!(!out.contains("library-load tracking"), "{out}");
    assert!(!out.contains("member-stop backstop"), "{out}");
    let mut ev = evidence();
    backstopped(&mut ev);
    ev.pause = "sigstop";
    ev.pause_attempts = 4;
    ev.pause_confirmed = 4;
    ev.pause_partial = 0;
    ev.verdict();
    let out = concise(&ev);
    assert!(!out.contains("only partly paused"), "{out}");
    assert!(
        out.contains("library-load tracking could not be confirmed"),
        "{out}"
    );
    assert!(!out.contains("member-stop backstop"), "{out}");
}

/// A file with no function hooked reads as not watched, one with some as
/// partially covered, and the gap line says what may be lost in the row's own
/// words, never "not attached" or a `--module` remedy.
#[test]
fn a_library_whose_calls_may_be_missing_reads_as_that() {
    let mut ev = evidence();
    for (name, reason) in [
        (
            "/opt/softokn.so",
            "calls may be missing: --module-only does not read its function table, and only the \
             functions that hand the table out are hooked",
        ),
        (
            "/opt/softokn.so",
            crate::discovery::engine::module_only::MODULE_ONLY_UNPROVEN_REASON,
        ),
        (
            "/opt/hsm.so",
            crate::discovery::engine::module_only::MODULE_ONLY_UNPROVEN_REASON,
        ),
    ] {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: name.into(),
            reason: reason.into(),
        });
    }
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "system",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("1 provider file not watched"), "{out}");
    assert!(out.contains("1 provider file partially covered"), "{out}");
    assert!(
        out.contains("  /opt/softokn.so: calls may be missing: --module-only does not read"),
        "{out}"
    );
    assert!(
        out.contains("  /opt/hsm.so: calls may be missing - module-only capture:"),
        "{out}"
    );
    assert!(!out.contains("not attached"), "{out}");
    assert!(!out.contains("same-path file"), "{out}");
    assert!(!out.contains("capture it alone"), "{out}");
}
