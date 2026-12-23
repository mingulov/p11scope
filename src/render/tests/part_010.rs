
/// Ownership-gap lines count every unowned row, at whatever kind of
/// provider file.
#[test]
fn ownership_gap_lines_count_every_unowned_row() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.dev = (8, 1);
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let unowned = |name: &str, calls: u64| {
        let mut row = report(name, calls, 0, false);
        row.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 71,
            sha256: None,
        });
        row
    };
    let mut stray = unowned("unknown#4", 5);
    stray.module_unresolved = true;
    let mut contested = unowned("unknown#5", 7);
    contested.module_ambiguous = true;
    let mut ev = evidence();
    ev.discovery.modules = vec![layer];
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &[stray, contested],
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("12 completed calls;"), "{text}");
    assert!(
        text.contains("\n5 completed calls have unresolved module ownership.\n"),
        "{text}"
    );
    assert!(
        text.contains("\n7 completed calls have ambiguous module ownership.\n"),
        "{text}"
    );
}

/// JK-22a: a prefix-admitted ordinary provider names its attached
/// endpoints as partially covered, counted under "modules partially
/// covered" rather than "modules refused".
#[test]
fn scope_summary_names_a_prefix_admitted_provider() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/mixed.so".into(),
        reason: "100 of 150 endpoints attached; calls through the others are not counted (provider_prefix)"
            .into(),
    });
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("1 provider file partially covered"), "{text}");
    assert!(
        text.contains("/opt/mixed.so: partially covered - "),
        "{text}"
    );
    assert!(text.contains("100 of 150 endpoints attached"), "{text}");
}

/// A function-level partial-admitted provider reads the same way: its
/// attached endpoints as partially covered, counted under "modules
/// partially covered" rather than "modules refused".
#[test]
fn scope_summary_names_a_function_partial_provider() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/trust.so".into(),
        reason: "40 of 68 endpoints attached; calls through the others are not counted (provider_partial)"
            .into(),
    });
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("1 provider file partially covered"), "{text}");
    assert!(
        text.contains("/opt/trust.so: partially covered - "),
        "{text}"
    );
    assert!(text.contains("40 of 68 endpoints attached"), "{text}");
}

/// A whole refusal whose holder path names `(provider_prefix)` still
/// renders as refused, never as partially covered.
#[test]
fn scope_summary_treats_holder_path_naming_provider_prefix_as_whole_refusal() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/crowded.so".into(),
        reason: "module needs 150 more; only 512 attach slots are available; 400 are in use \
             (400 active, 0 retired; held by /opt/(provider_prefix)/lib.so 400) - refusing to attach \
             a prefix; to capture one provider, name it with --module <path>; to free slots, exclude \
             an unneeded module with --exclude-module <name>"
            .into(),
    });
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("1 provider file not watched"), "{text}");
    assert!(!text.contains("partially covered"), "{text}");
    assert!(text.contains("/opt/crowded.so: not attached - "), "{text}");
    assert!(!text.contains("partially covered"), "{text}");
}

/// `--exclude-module` files are listed as "excluded by you" with path,
/// identity, and process count, plus unmatched inputs; a capture whose
/// only skips are excluded stays exact.
#[test]
fn scope_summary_lists_excluded_modules_and_unmatched_inputs() {
    let mut ev = evidence();
    ev.discovery.excluded_modules.push(ExcludedOut {
        path: "/opt/libp11-kit.so.0.4.8".into(),
        dev: 42,
        ino: 1001,
        processes: 3,
    });
    ev.discovery.unmatched_excludes.push("nope.so".into());
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(text.contains("Excluded by you (1 file):"), "{text}");
    assert!(
        text.contains("/opt/libp11-kit.so.0.4.8: excluded by you (device 42 inode 1001, 3 processes mapped it)"),
        "{text}"
    );
    assert!(
        text.contains("calls into this file were not observed"),
        "{text}"
    );
    assert!(text.contains("Unmatched exclusions (1): nope.so"), "{text}");
    let json = serde_json::to_value(&ev).unwrap();
    assert_eq!(
        json["excluded_modules"][0]["path"],
        "/opt/libp11-kit.so.0.4.8"
    );
    assert_eq!(json["excluded_modules"][0]["processes"], 3);
    assert_eq!(json["unmatched_excludes"][0], "nope.so");
}

/// O7: excluding the only provider must not print "no provider
/// files found" — the file was found. The coverage fragment names
/// the exclusion instead.
#[test]
fn scope_summary_coverage_names_operator_exclusions_instead_of_none_found() {
    let mut ev = evidence();
    ev.discovery.modules = Vec::new();
    ev.discovery.excluded_modules.push(ExcludedOut {
        path: "/opt/libonly.so".into(),
        dev: 8,
        ino: 99,
        processes: 1,
    });
    ev.verdict();
    let text = scope_summary("pid", &[], &ev);
    assert!(!text.contains("no provider files found"), "{text}");
    assert!(
        text.contains("no provider files attached (1 excluded by you)"),
        "{text}"
    );
}
#[test]
fn slot_sizing_json_reports_the_downsize_or_stays_absent() {
    // The 512 build never downsizes, so it renders a synthetic
    // downsized sizing; wide renders the real one.
    #[cfg(feature = "wide-detailed-2112")]
    let sizing = crate::capacity::size_detailed_slots(256, 2 * 1024 * 1024 * 1024);
    #[cfg(not(feature = "wide-detailed-2112"))]
    let sizing = crate::capacity::SlotSizing {
        requested_slots: 2_112,
        effective_slots: 662,
        possible_cpus: 256,
        mem_total_bytes: 2 * 1024 * 1024 * 1024,
        budget_bytes: 64 * 1024 * 1024,
        stats_bytes: 67_072_000,
    };
    let mut sized = evidence();
    sized.discovery.slot_sizing = Some(sizing);
    let json = serde_json::to_value(&sized).unwrap();
    assert_eq!(json["slot_sizing"]["requested_slots"], 2112);
    assert_eq!(json["slot_sizing"]["effective_slots"], 662);
    assert_eq!(json["slot_sizing"]["possible_cpus"], 256);
    assert_eq!(
        json["slot_sizing"]["mem_total_bytes"],
        2u64 * 1024 * 1024 * 1024
    );
    assert_eq!(json["slot_sizing"]["budget_bytes"], 64 * 1024 * 1024);
    let mut plain = evidence();
    plain.discovery.slot_sizing = None;
    let json = serde_json::to_value(&plain).unwrap();
    assert!(json.get("slot_sizing").is_none());
}
#[test]
fn aggregate_excluded_groups_by_file_and_names_unmatched_inputs() {
    use crate::discovery::scan::ExcludedRecord;
    use std::path::PathBuf;
    let records = vec![
        ExcludedRecord {
            pid: 10,
            path: "/opt/liba.so".into(),
            dev: 7,
            ino: 100,
            via: PathBuf::from("liba.so"),
        },
        ExcludedRecord {
            pid: 11,
            path: "/opt/liba.so".into(),
            dev: 7,
            ino: 100,
            via: PathBuf::from("liba.so"),
        },
        ExcludedRecord {
            pid: 10,
            path: "/snap/liba.so".into(),
            dev: 8,
            ino: 200,
            via: PathBuf::from("liba.so"),
        },
    ];
    let excludes = vec![PathBuf::from("liba.so"), PathBuf::from("nope.so")];
    let (excluded, unmatched) = aggregate_excluded(&records, &excludes);
    assert_eq!(excluded.len(), 2);
    assert_eq!(excluded[0].path, "/opt/liba.so");
    assert_eq!(excluded[0].processes, 2);
    assert_eq!(excluded[1].path, "/snap/liba.so");
    assert_eq!(excluded[1].processes, 1);
    assert_eq!(unmatched, vec!["nope.so".to_string()]);
}
/// The O-Module case: a typo'd `--module` path matches no mapped file
/// and is reported back verbatim, in operator order.
#[test]
fn module_match_typo_reports_the_input() {
    use std::path::PathBuf;
    let dir = tempfile::tempdir().unwrap();
    let unrelated = dir.path().join("libunrelated.so.1");
    std::fs::write(&unrelated, b"fake-other").unwrap();
    use std::os::unix::fs::MetadataExt as _;
    let other_ino = std::fs::metadata(&unrelated).unwrap().ino();
    let modules = vec![(
        7u32,
        "/opt/libreal.so".to_string(),
        (8, 1),
        other_ino.wrapping_add(1),
    )];
    let unmatched = match_module_inputs(
        &[
            PathBuf::from("/nonexistent/pkcs11.so"),
            PathBuf::from("/opt/libreal.so"),
            unrelated.clone(),
        ],
        &modules,
    );
    assert_eq!(
        unmatched,
        vec![
            "/nonexistent/pkcs11.so".to_string(),
            unrelated.display().to_string()
        ]
    );
}

/// `--module` hints stay usable for
/// container targets the observer cannot open: a verbatim target-view
/// path match counts even when the input resolves to nothing here.
#[test]
fn module_match_verbatim_path_matches_without_observer_open() {
    use std::path::PathBuf;
    let spelling = "/proc/123/root/usr/lib/libcontainer-only.so".to_string();
    assert!(
        std::fs::metadata(&spelling).is_err(),
        "the fixture spelling must stay unopenable"
    );
    let modules = vec![(7u32, spelling.clone(), (8, 1), 100u64)];
    let unmatched = match_module_inputs(&[PathBuf::from(&spelling)], &modules);
    assert!(
        unmatched.is_empty(),
        "verbatim path match counts: {unmatched:?}"
    );
}

/// A `--module` input naming the discovered file through another
/// spelling (versioned `.so` link) matches by inode, like the scan's
/// narrowing.
#[test]
fn module_match_inode_alias_matches() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("libalias.so.1");
    std::fs::write(&target, b"fake-provider").unwrap();
    let link = dir.path().join("libalias.so");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let ino = std::fs::metadata(&target).unwrap().ino();
    let modules = vec![(7u32, target.display().to_string(), (8, 1), ino)];
    let unmatched = match_module_inputs(std::slice::from_ref(&link), &modules);
    assert!(unmatched.is_empty(), "inode alias matches: {unmatched:?}");
}

/// Verbatim spelling wins over a rotated inode: scan-time narrowing
/// admits by target-view path equality, so an input that named the
/// discovered path matched even when the observer's current inode
/// differs (rotation is an identity concern, not a match concern).
#[test]
fn module_match_same_spelling_matches_despite_rotation() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("librotated.so.1");
    std::fs::write(&target, b"fake-new-bytes").unwrap();
    let ino = std::fs::metadata(&target).unwrap().ino();
    let modules = vec![(
        7u32,
        target.display().to_string(),
        (8, 1),
        ino.wrapping_add(1),
    )];
    let unmatched = match_module_inputs(std::slice::from_ref(&target), &modules);
    assert!(
        unmatched.is_empty(),
        "verbatim path match counts: {unmatched:?}"
    );
}
#[test]
fn module_match_nothing_declared_matches_nothing() {
    let modules = vec![(7u32, "/opt/liba.so".to_string(), (8, 1), 100u64)];
    let unmatched = match_module_inputs(&[], &modules);
    assert!(unmatched.is_empty());
}

/// A `--module` hint naming a provider the scan published with the
/// kernel's ` (deleted)` suffix (replaced mid-capture, still-mapped
/// copy admitted) matches at evidence time: the suffix strips on
/// the module side, mirroring the scan's narrowing. The replacement
/// file carries a new inode (the common case), so the stripped
/// path leg alone must match.
#[test]
fn deleted_mapping_module_matches_its_hint() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let hint = dir.path().join("libreplaced.so.1");
    std::fs::write(&hint, b"fake-replacement").unwrap();
    let ino = std::fs::metadata(&hint).unwrap().ino();
    let modules = vec![(
        7u32,
        format!("{} (deleted)", hint.display()),
        (8, 1),
        ino.wrapping_add(1),
    )];
    let unmatched = match_module_inputs(std::slice::from_ref(&hint), &modules);
    assert!(
        unmatched.is_empty(),
        "the scan matched this hint (deleted leg); evidence must agree: {unmatched:?}"
    );
}

/// The strip is module-side and exact: a ` (deleted)` published
/// path for another file never matches this hint.
#[test]
fn deleted_mapping_module_rejects_another_files_hint() {
    use std::path::PathBuf;
    let modules = vec![(
        7u32,
        "/opt/libother.so.1 (deleted)".to_string(),
        (8, 1),
        100u64,
    )];
    let unmatched = match_module_inputs(&[PathBuf::from("/opt/liba.so")], &modules);
    assert_eq!(unmatched, vec!["/opt/liba.so".to_string()]);
}

/// A refused closure array with nothing captured below it says so: its
/// calls are not counted anywhere.
#[test]
fn scope_summary_names_a_refused_closure_array_with_nothing_below_it() {
    let mut ev = evidence();
    ev.discovery.modules.clear();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libp11-kit.so".into(),
        reason: format!(
            "module needs 6530 more; only 512 attach slots are available; 0 are in use \
             (0 active, 0 retired) - refusing to attach a prefix of its 64 lookalike function \
             tables {}",
            crate::plan::CLOSURE_ARRAY_NOTE_DETAILED
        ),
    });
    ev.verdict();
    let text =
        scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Verbose);
    assert!(
        text.contains("/opt/libp11-kit.so: not attached - "),
        "{text}"
    );
    assert!(
        text.contains("; no hooks on this file; calls made to it are not counted"),
        "{text}"
    );
}

/// The named gap list is bounded: at most five lines plus "and K more".
#[test]
fn scope_summary_bounds_the_named_gap_list() {
    let mut ev = evidence();
    for index in 0..7 {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: format!("/opt/refused{index}.so"),
            reason: "module needs 1 more".into(),
        });
    }
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("Module gaps (showing 5 of 7):"), "{text}");
    assert!(text.contains("/opt/refused0.so: not attached - "), "{text}");
    assert!(text.contains("/opt/refused4.so: not attached - "), "{text}");
    assert!(!text.contains("/opt/refused5.so"), "{text}");
    assert!(text.contains("and 2 more"), "{text}");
}

/// A proxy closure refusal must not push whole-refused providers out
/// of the concise list: the plan can order proxies first while the
/// refused files (the ones whose calls are not counted at all) hide
/// behind "and K more". Concise names the refused providers first.
#[test]
fn concise_module_gaps_name_refused_providers_before_proxy_closures() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8".into(),
        reason: format!(
            "a proxy closure array in a detailed capture attaches only its published tables, \
             and none of its 67 lookalike function tables is published yet, so calls through \
             it are not counted {}",
            crate::plan::CLOSURE_ARRAY_NOTE_DETAILED,
        ),
    });
    for (name, need) in [
        (
            "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
            "module needs 68 more; only 512 attach slots are available",
        ),
        (
            "/snap/firefox/9057/usr/lib/firefox/libsoftokn3.so",
            "module needs 212 more; only 512 attach slots are available",
        ),
    ] {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: name.into(),
            reason: need.into(),
        });
    }
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "system",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(text.contains("Module gaps (showing 2 of 3):"), "{text}");
    assert!(text.contains("p11-kit-trust.so"), "{text}");
    assert!(
        text.contains("/snap/firefox/9057/usr/lib/firefox/libsoftokn3.so"),
        "{text}"
    );
    assert!(text.contains("and 1 more"), "{text}");
    assert!(
        !text.contains("/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8"),
        "{text}"
    );
}

/// The verbose list keeps the same severity order: refused providers
/// read before proxy closures there too.
#[test]
fn verbose_module_gaps_name_refused_providers_before_proxy_closures() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/proxy.so".into(),
        reason: format!(
            "a proxy closure array in a detailed capture attaches only its published tables, \
             and none of its 67 lookalike function tables is published yet, so calls through \
             it are not counted {}",
            crate::plan::CLOSURE_ARRAY_NOTE_DETAILED,
        ),
    });
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/refused.so".into(),
        reason: "module needs 68 more; only 512 attach slots are available".into(),
    });
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "system",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("Module gaps (showing 2 of 2):"), "{text}");
    let refused = text.find("/opt/refused.so").expect("refused row");
    let proxy = text.find("/opt/proxy.so").expect("proxy row");
    assert!(refused < proxy, "{text}");
}

/// Two physical files can share one path (two refused rows with
/// the same name but distinct reasons, so no fold): each row then
/// names its occurrence so the reader can tell the lines apart.
/// Identical rows fold instead (see the fold tests above).
#[test]
fn concise_module_gaps_number_same_path_files() {
    let mut ev = evidence();
    for tables in [67, 12] {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8".into(),
            reason: format!(
                "a proxy closure array in a detailed capture attaches only its published \
                 tables, and none of its {tables} lookalike function tables is published yet, so \
                 calls through it are not counted {}",
                crate::plan::CLOSURE_ARRAY_NOTE_DETAILED,
            ),
        });
    }
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "system",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(text.contains("Module gaps (showing 2 of 2):"), "{text}");
    assert!(
        text.contains("libp11-kit.so.0.4.8 (same-path file 1 of 2):"),
        "{text}"
    );
    assert!(
        text.contains("libp11-kit.so.0.4.8 (same-path file 2 of 2):"),
        "{text}"
    );
}

/// Occurrence numbers count against the full list, not the shown
/// subset: with three same-path rows concise shows "1 of 3" and
/// "2 of 3" plus "and 1 more".
#[test]
fn concise_same_path_numbers_count_every_row() {
    let mut ev = evidence();
    for _ in 0..3 {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/dup.so".into(),
            reason: "module needs 68 more; only 512 attach slots are available".into(),
        });
    }
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "system",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(text.contains("Module gaps (showing 2 of 3):"), "{text}");
    assert!(
        text.contains("/opt/dup.so (same-path file 1 of 3):"),
        "{text}"
    );
    assert!(
        text.contains("/opt/dup.so (same-path file 2 of 3):"),
        "{text}"
    );
    assert!(text.contains("and 1 more"), "{text}");
}
#[test]
fn provider_change_forces_partial_and_is_shown_live() {
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    ev.provider_changed = true;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let frame = live(
        &[],
        &ev,
        Duration::from_secs(1),
        "/x.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    assert!(
        frame.contains("provider file changed during capture"),
        "{frame}"
    );
    assert_eq!(
        serde_json::to_value(&ev).unwrap()["provider_changed"],
        serde_json::Value::Bool(true)
    );
}
