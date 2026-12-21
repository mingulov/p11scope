
/// Ownership-gap lines explain headline attribution gaps, so they
/// count logical rows only: unattributed forwarding rows are already
/// stated in the forwarding line, never summed here.
#[test]
fn ownership_gap_lines_count_logical_rows_only() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.dev = (8, 1);
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.dev = (8, 1);
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("unknown#3", 500, 0, false);
    outer.module = None;
    outer.module_unresolved = true;
    outer.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 71,
        sha256: None,
    });
    let mut stray = report("unknown#4", 5, 0, false);
    stray.module = None;
    stray.module_unresolved = true;
    stray.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 82,
        sha256: None,
    });
    let mut contested = report("unknown#5", 7, 0, false);
    contested.module = None;
    contested.module_ambiguous = true;
    contested.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 71,
        sha256: None,
    });
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.verdict();
    let text = scope_summary(
        "pid",
        &[
            outer.clone(),
            stray.clone(),
            contested.clone(),
            inner.clone(),
        ],
        &ev,
    );
    assert!(
        text.contains("749 completed calls;"),
        "headline counts logical rows once: {text}"
    );
    // Owner-gap lines are verbose-only; concise keeps the headline above.
    let verbose_text = scope_summary_with_verbosity(
        "pid",
        &[outer, stray, contested, inner],
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose_text.contains("\n5 completed calls have unresolved module ownership.\n"),
        "unresolved line counts the logical stray only: {verbose_text}"
    );
    assert!(
        !verbose_text.contains("505 completed calls"),
        "forwarding rows are not summed into the unresolved line: {verbose_text}"
    );
    assert!(
        !verbose_text.contains("ambiguous module ownership"),
        "a forwarding-only ambiguity prints no ownership line: {verbose_text}"
    );
}

/// An unattributed forwarding row matched to its layer by attach-target
/// file identity is named in the per-layer line, not hidden behind
/// "an unattributed forwarding target".
#[test]
fn unattributed_forwarding_line_names_the_identity_matched_layer() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.dev = (8, 1);
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("unknown#3", 500, 0, false);
    outer.module = None;
    outer.module_unresolved = true;
    outer.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 71,
        sha256: None,
    });
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.verdict();
    let text = scope_summary("pid", &[outer, inner], &ev);
    assert!(
        text.contains("/opt/libforward.so recorded 500 completed forwarding-layer calls"),
        "the identity-matched layer is named: {text}"
    );
    assert!(
        !text.contains("an unattributed forwarding target"),
        "no unattributed label for a matched layer: {text}"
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
#[test]
fn forwarding_match_path_matches_by_path_and_inode() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("libtarget.so.1");
    std::fs::write(&target, b"fake-a").unwrap();
    let meta = std::fs::metadata(&target).unwrap();
    let modules = vec![(
        ModuleId(3),
        target.display().to_string(),
        (
            u64::from(libc::major(meta.dev())),
            u64::from(libc::minor(meta.dev())),
        ),
        meta.ino(),
    )];
    let (matched, unmatched) = match_forwarding_inputs(&[target], &modules);
    assert_eq!(matched, vec![ModuleId(3)]);
    assert!(
        unmatched.is_empty(),
        "identity match leaves none: {unmatched:?}"
    );
    // A different file never matches by path.
    let other = dir.path().join("libother.so.1");
    std::fs::write(&other, b"fake-b").unwrap();
    let (matched, unmatched) = match_forwarding_inputs(&[other], &modules);
    assert!(matched.is_empty());
    assert_eq!(unmatched.len(), 1);
}
#[test]
fn forwarding_match_path_ignores_maps_device_numbers() {
    // Regression: the module side renders a maps/mountinfo device while
    // the input side is an observer fstat, and the two disagree for
    // the same file (btrfs host: st_dev 37 vs mount 0:35), so only
    // the path and the inode corroborate the match, never the device.
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("libshim.so.1");
    std::fs::write(&target, b"fake-shim").unwrap();
    let meta = std::fs::metadata(&target).unwrap();
    let foreign = (
        u64::from(libc::major(meta.dev())),
        u64::from(libc::minor(meta.dev())).wrapping_add(1),
    );
    let modules = vec![(
        ModuleId(3),
        target.display().to_string(),
        foreign,
        meta.ino(),
    )];
    let (matched, unmatched) = match_forwarding_inputs(&[target], &modules);
    assert_eq!(matched, vec![ModuleId(3)]);
    assert!(
        unmatched.is_empty(),
        "path+inode match leaves none: {unmatched:?}"
    );
}
#[test]
fn forwarding_match_path_rotation_breaks_the_inode_link() {
    // Same path spelling, but the file on disk rotated after
    // discovery: the inode no longer corroborates, so the declaration
    // stays unmatched (named, never applied to the new file).
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("libshim.so.1");
    std::fs::write(&target, b"fake-shim").unwrap();
    let meta = std::fs::metadata(&target).unwrap();
    let modules = vec![(
        ModuleId(3),
        target.display().to_string(),
        (
            u64::from(libc::major(meta.dev())),
            u64::from(libc::minor(meta.dev())),
        ),
        meta.ino().wrapping_add(1),
    )];
    let (matched, unmatched) = match_forwarding_inputs(&[target], &modules);
    assert!(matched.is_empty());
    assert_eq!(unmatched.len(), 1);
}
#[test]
fn forwarding_match_deleted_input_stays_unmatched() {
    // Fail closed: a declared path that no longer resolves at report
    // time matches nothing, even when a mapped module keeps the same
    // spelling and the pre-deletion inode — path spelling alone never
    // corroborates.
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("libshim.so.1");
    std::fs::write(&target, b"fake-shim").unwrap();
    let ino = std::fs::metadata(&target).unwrap().ino();
    let spelling = target.display().to_string();
    std::fs::remove_file(&target).unwrap();
    let modules = vec![(ModuleId(3), spelling.clone(), (8, 1), ino)];
    let (matched, unmatched) = match_forwarding_inputs(&[target], &modules);
    assert!(matched.is_empty(), "deleted input matches nothing");
    assert_eq!(unmatched, vec![spelling]);
}
#[test]
fn forwarding_match_bare_name_matches_every_basename() {
    use std::path::PathBuf;
    let modules = vec![
        (ModuleId(3), "/opt/liba.so".into(), (8, 1), 100),
        (ModuleId(4), "/snap/liba.so".into(), (8, 2), 200),
        (ModuleId(5), "/opt/libb.so".into(), (8, 1), 300),
    ];
    let (matched, unmatched) = match_forwarding_inputs(
        &[PathBuf::from("liba.so"), PathBuf::from("nope.so")],
        &modules,
    );
    assert_eq!(matched, vec![ModuleId(3), ModuleId(4)]);
    assert_eq!(unmatched, vec!["nope.so".to_string()]);
}
#[test]
fn forwarding_match_nothing_declared_matches_nothing() {
    let modules = vec![(ModuleId(3), "/opt/liba.so".into(), (8, 1), 100)];
    let (matched, unmatched) = match_forwarding_inputs(&[], &modules);
    assert!(matched.is_empty());
    assert!(unmatched.is_empty());
}

/// Pacing twin: every declaration costs a planning unit — even a
/// bare name against an empty module table, which otherwise
/// converts and collects unboundedly without a stop check — and
/// every stat, comparison and ordered-output visit counts exactly
/// once through the shared callback.
#[test]
fn forwarding_match_counts_every_declaration_stat_and_comparison() {
    use std::path::PathBuf;
    // A bare-name declaration against zero modules still visits
    // the callback once for its own conversion and bookkeeping.
    let declared = vec![PathBuf::from("no-such-layer.so"); 100];
    let modules: Vec<(ModuleId, String, (u64, u64), u64)> = Vec::new();
    let visits = std::cell::Cell::new(0u64);
    let (matched, unmatched) = match_forwarding_inputs_counted(&declared, &modules, || {
        visits.set(visits.get() + 1);
        false
    })
    .expect("a quiet match completes");
    assert!(matched.is_empty());
    assert_eq!(unmatched.len(), 100);
    assert_eq!(
        visits.get(),
        100,
        "each declaration costs one unit with zero modules"
    );
    // Two paths over three modules: one unit per declaration, one
    // per stat, one per comparison, one per ordered-output visit.
    let modules = vec![
        (ModuleId(3), "/opt/liba.so".into(), (8, 1), 100),
        (ModuleId(4), "/snap/liba.so".into(), (8, 2), 200),
        (ModuleId(5), "/opt/libb.so".into(), (8, 1), 300),
    ];
    let declared = vec![PathBuf::from("/opt/liba.so"), PathBuf::from("/opt/libb.so")];
    let visits = std::cell::Cell::new(0u64);
    let (matched, unmatched) = match_forwarding_inputs_counted(&declared, &modules, || {
        visits.set(visits.get() + 1);
        false
    })
    .expect("a quiet match completes");
    assert!(matched.is_empty(), "unresolvable paths match nothing");
    assert_eq!(unmatched.len(), 2);
    assert_eq!(
        visits.get(),
        2 + 2 + 2 * 3 + 3,
        "declarations, stats, comparisons and ordered visits each count once"
    );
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

/// Unlike forwarding declarations, `--module` hints stay usable for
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
    assert!(text.contains("no provider below it was captured"), "{text}");
    assert!(
        text.contains("Calls the forwarding layer answers itself are not counted"),
        "{text}"
    );
}

/// A refused closure array above attached-but-quiet providers says the
/// providers counted nothing, rather than naming a count.
#[test]
fn scope_summary_names_a_refused_closure_array_above_quiet_providers() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libp11-kit.so".into(),
        reason: format!(
            "module needs 6530 more; only 512 attach slots are available; 68 are in use \
             (68 active, 0 retired) - refusing to attach a prefix of its 64 lookalike function \
             tables {}",
            crate::plan::CLOSURE_ARRAY_NOTE_DETAILED
        ),
    });
    ev.verdict();
    let text =
        scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Verbose);
    assert!(!ev.discovery.modules.is_empty());
    assert!(
        text.contains(
            "no other attached provider counted calls; the layer's own calls stay in the totals"
        ),
        "{text}"
    );
    assert!(
        text.contains("Calls the forwarding layer answers itself are not counted"),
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
