
/// Failure twin: mechanism-carrying calls on layout-unproven slots
/// keep the --manifest remedy (verbose) and the Coverage pointer
/// (concise): a manifest could attribute exactly these calls.
#[test]
fn live_view_with_carrying_calls_on_unverified_slots_keeps_manifest_remedy() {
    let mut unattested = discovered_fixture();
    unattested.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![unattested];
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let verbose = live_scoped_with_verbosity(
        &[unverified_report("C_SignInit", 2)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    let note = verbose
        .lines()
        .find(|line| line.starts_with("Mechanisms:"))
        .expect("mechanisms note: {verbose}");
    assert!(
        note.contains("Mechanisms: none attributed - 68 functions"),
        "{verbose}"
    );
    assert!(note.contains("add --manifest"), "{verbose}");
    let concise = live_scoped_with_verbosity(
        &[unverified_report("C_SignInit", 2)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Concise,
    );
    let note = concise
        .lines()
        .find(|line| line.starts_with("Mechanisms:"))
        .expect("mechanisms note: {concise}");
    assert!(
        note.contains("Mechanisms: none attributed - 68 functions"),
        "{concise}"
    );
    assert!(note.contains("(see Coverage)"), "{concise}");
    assert!(!note.contains("add --manifest"), "{concise}");
}

/// Failure twin: calls on unnamed layout-unproven slots keep the
/// remedy too: nothing rules out a mechanism argument there, and a
/// manifest would name the slots as well as decode them.
#[test]
fn live_view_with_unknown_calls_on_unverified_slots_keeps_manifest_remedy() {
    let mut unattested = discovered_fixture();
    unattested.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![unattested];
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped_with_verbosity(
        &[unverified_report("unknown", 4)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Verbose,
    );
    let note = out
        .lines()
        .find(|line| line.starts_with("Mechanisms:"))
        .expect("mechanisms note: {out}");
    assert!(note.contains("Mechanisms: none attributed"), "{out}");
    assert!(note.contains("add --manifest"), "{out}");
}

/// No completed or in-flight calls: the scope summary already says no
/// calls were observed, so no mechanisms note is added.
#[test]
fn live_view_without_calls_shows_no_mechanism_note() {
    let mut ev = evidence();
    ev.semantic_unverified_slots = 212;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[report("C_Sign", 0, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    assert!(!out.contains("Mechanisms:"), "{out}");
}

/// U-14: the live evidence line must show the plan's currently-active
/// endpoint count next to the ever-growing allocation total, not just
/// the allocation total alone.
#[test]
fn live_view_shows_active_slots_next_to_allocated_slots() {
    let mut ev = evidence();
    ev.slots = 10;
    ev.active_slots = 4;
    ev.attached_probes = 8;
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "selected",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        out.contains("10 slots (4 active)"),
        "must pin the exact format docs/usage.md documents: {out}"
    );
}

#[test]
fn live_view_surfaces_gap_counters_when_nonzero() {
    let mut ev = evidence();
    ev.event_loss = 5;
    ev.malformed_records = 2;
    ev.verdict();
    let out = live(
        &[report("C_Sign", 10, 0, false)],
        &ev,
        Duration::from_secs(10),
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    // Coverage line shows why a PARTIAL verdict was rendered.
    assert!(
        out.contains("5 call records lost"),
        "event_loss must appear in the coverage line"
    );
    assert!(
        out.contains("2 unreadable kernel records"),
        "malformed_records must appear in the coverage line"
    );
    assert!(out.contains("coverage: partial"));
}

#[test]
fn live_view_surfaces_informational_counters_when_nonzero() {
    let mut ev = evidence();
    ev.orphan_ops = 3;
    ev.unmatched_closes = 1;
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[report("C_Sign", 10, 0, false)],
        &ev,
        Duration::from_secs(10),
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "selected",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Verbose,
    );
    // Informational evidence: capture started mid-operation, still marked COMPLETE for its scope.
    assert!(
        out.contains("3 orphan ops"),
        "orphan_ops must appear in evidence line"
    );
    assert!(
        out.contains("1 unmatched closes"),
        "unmatched_closes must appear in evidence line"
    );
    assert!(out.contains("COMPLETE"));
}

#[test]
fn live_view_gap_fragments_render_in_class_order() {
    // MED: the gap block is table-driven; pin the relative order, not
    // exact bytes.
    let mut ev = evidence();
    ev.discovery.conflicts = 1;
    ev.event_loss = 2;
    ev.malformed_records = 3;
    ev.provider_changed = true;
    ev.verdict();
    let out = live(
        &[],
        &ev,
        Duration::ZERO,
        "/x.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    // F-13: fragments group by class — observation, then attribution —
    // each in its gate order.
    let positions = [
        out.find("calls may be missing (").unwrap(),
        out.find("2 call records lost").unwrap(),
        out.find("3 unreadable kernel records").unwrap(),
        out.find("provider file changed during capture").unwrap(),
        out.find("names unconfirmed (").unwrap(),
        out.find("manifest and scan disagree on 1 provider file")
            .unwrap(),
    ];
    assert!(
        positions.windows(2).all(|w| w[0] < w[1]),
        "gap fragments out of order: {out}"
    );
}

#[test]
fn live_view_lone_fallback_fragment_is_single_spaced() {
    // MED: the fallbacks fragment unconditionally prefixed a space, so a
    // lone "process trackers" line rendered "·  ℹ" (double space). The
    // table joins fragments uniformly; pin the single space.
    let mut ev = evidence();
    ev.process_tracking_fallbacks = 1;
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[],
        &ev,
        Duration::ZERO,
        "/x.so",
        "profile",
        CapturePolicy::Allowlisted,
        "selected",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        out.contains(", info 1 process trackers using /proc"),
        "lone fallback fragment must be single-spaced: {out}"
    );
}

#[test]
fn every_gap_counter_opens_the_evidence_gate_alone() {
    // MED: the gate used to re-list every gap condition by hand, so a new
    // fragment without a gate term rendered nothing. The table derives
    // the gate from the same fragments; each counter alone must surface.
    let gap_cases: [(&str, EvidenceMutation); 23] = [
        ("manifest and scan disagree on 1 provider file", |e| {
            e.discovery.conflicts = 1
        }),
        ("1 provider file not confirmed from a second source", |e| {
            e.discovery.uncorroborated = 1;
        }),
        ("1 function claimed by two provider files", |e| {
            e.discovery.module_ambiguous = 1;
        }),
        ("1 provider file not watched", |e| {
            e.discovery.modules_skipped.push(SkippedOut {
                name: "/opt/x.so".into(),
                reason: "capacity".into(),
            });
        }),
        ("1 provider file partially covered", |e| {
            e.discovery.modules_skipped.push(SkippedOut {
                name: "/opt/grown.so".into(),
                reason: GROWTH_OMISSION_RECORD.into(),
            });
        }),
        ("1 provider table incompletely read", |e| {
            e.surfaces[0].walk = "known_prefix".into();
        }),
        ("1 vendor-specific interface not decoded", |e| {
            e.vendor_interfaces = 1
        }),
        ("1 call record lost", |e| e.event_loss = 1),
        ("1 call start not recorded", |e| e.start_insert_failures = 1),
        ("1 return without a recorded start", |e| {
            e.unmatched_returns = 1
        }),
        ("1 return value not recorded", |e| e.rv_update_failures = 1),
        ("1 cgroup membership check failed", |e| {
            e.cgroup_scope_failures = 1
        }),
        ("1 mechanism detail not recorded", |e| {
            e.semantic_capture_failures = 1;
        }),
        ("1 unregistered mechanism", |e| {
            e.unregistered_mechanisms = 1;
        }),
        ("1 attribute-list read not recorded", |e| {
            e.template_tail_failures = 1;
        }),
        (
            "coverage: partial - counts complete since probes attached; function names follow the standard PKCS#11 table",
            |e| {
                e.semantic_unverified_slots = 1;
            },
        ),
        (
            "coverage: partial - counts complete since probes attached; function names follow the standard PKCS#11 table",
            |e| {
                e.semantic_unverified_slots = 2;
            },
        ),
        ("1 unreadable kernel record", |e| e.malformed_records = 1),
        ("attribute lists cut short", |e| {
            e.templates_truncated = true
        }),
        ("1 mechanism never decoded", |e| {
            e.shape_decode_total_failures = 1;
        }),
        ("provider file changed during capture", |e| {
            e.provider_changed = true
        }),
        ("no provider files found", |e| e.discovery.modules.clear()),
        ("memory scan unavailable (ptrace)", |e| {
            e.discovery.scan_unavailable = Some("ptrace".into());
        }),
    ];
    // Every state_gaps summand must feed the aggregate, not just open it.
    let state_cases: [EvidenceMutation; 14] = [
        |e| e.process_tracking_failures = 1,
        |e| e.process_tracking_evictions = 1,
        |e| e.state_reconciliations = 1,
        |e| e.session_cancel_ambiguities = 1,
        |e| e.session_cancel_unknown_flags = 1,
        |e| e.operation_state_imports = 1,
        |e| e.auth_state_ambiguities = 1,
        |e| e.async_target_failures = 1,
        |e| e.async_orphans = 1,
        |e| e.async_duplicates = 1,
        |e| e.async_evictions = 1,
        |e| e.fork_state_ambiguities = 1,
        |e| e.semantic_state_drops = 1,
        |e| e.pending_at_end = 1,
    ];
    let info_cases: [(&str, EvidenceMutation); 4] = [
        ("info 1 orphan ops", |e| e.orphan_ops = 1),
        ("info 1 unmatched closes", |e| e.unmatched_closes = 1),
        ("info 1 shape decode gaps", |e| e.shape_decode_failures = 1),
        ("info 1 process trackers using /proc", |e| {
            e.process_tracking_fallbacks = 1;
        }),
    ];
    for (fragment, mutate) in gap_cases {
        let mut ev = evidence();
        mutate(&mut ev);
        ev.verdict();
        let out = live(
            &[],
            &ev,
            Duration::ZERO,
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(out.contains(fragment), "missing {fragment:?}: {out}");
    }
    for mutate in state_cases {
        let mut ev = evidence();
        mutate(&mut ev);
        ev.verdict();
        let out = live(
            &[],
            &ev,
            Duration::ZERO,
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(
            out.contains("1 session-tracking gap"),
            "state summand lost from the aggregate: {out}"
        );
        assert!(
            !out.contains("1 session-tracking gaps"),
            "singular count must use the singular: {out}"
        );
    }
    for (fragment, mutate) in info_cases {
        let mut ev = evidence();
        mutate(&mut ev);
        ev.verdict();
        // The ℹ fragments ride the Evidence line: verbose-only.
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains(fragment), "missing {fragment:?}: {out}");
    }
}
// Owner-approved 2026-09-27: a scanned [3,9] provider yields a
// `known_prefix` surface — the scan's own `spans_for` label flows
// into the report — and the verdict is PARTIAL with a disclosed
// "surface gaps" cause, never the retired version skip. What a
// `known_prefix` surface means is unchanged; only its source grew.
#[test]
fn scanned_future_minor_prefix_is_a_surface_gap_not_a_version_skip() {
    let (_, spans, walk) =
        crate::discovery::scan::spans_for(0x0903).expect("[3,9] is walked by the scan");
    assert_eq!(walk, "known_prefix");
    let mut ev = evidence();
    ev.surfaces = vec![crate::plan::SurfaceSummary {
        source: "interface".into(),
        walk: walk.into(),
        acquisition: "ok".into(),
        functions: spans.iter().map(|span| span.fields().len()).sum(),
    }];
    assert_eq!(ev.surfaces[0].functions, 104);
    assert!(
        ev.skipped.is_empty(),
        "a walked prefix carries no skip: {:?}",
        ev.skipped
    );
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let out = live(
        &[],
        &ev,
        Duration::ZERO,
        "/x.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    assert!(out.contains("1 provider table incompletely read"), "{out}");
    assert!(!out.contains("unsupported function-table"), "{out}");
}
fn fedora_fixture_maps() -> Vec<scopekit_procfs::maps::MapEntry> {
    scopekit_procfs::maps::parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
          4000-5000 rw-p 00001000 08:01 7 /lib/provider.so\n\
          7000-9000 r--p 00002000 08:01 7 /lib/provider.so\n",
    )
    .unwrap()
}
fn fedora_shaped_snapshot() -> Vec<u8> {
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for slot in 0..69 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    for slot in 69..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
    }
    snapshot
}
fn decode_table_with_maps(
    snapshot: &[u8],
    maps: &[scopekit_procfs::maps::MapEntry],
) -> crate::discovery::scan::ScannedTable {
    use crate::discovery::scan::{CaptureWorkBudget, decode_exact_table};
    use scopekit_procfs::maps::MapIndex;
    let map_index = MapIndex::new(maps).unwrap();
    decode_exact_table(
        snapshot,
        0x7000,
        pkcs11_module::LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
        None,
    )
    .expect("budget must admit the table")
    .expect("the fixture table must decode")
}
fn decode_fedora_table(snapshot: &[u8]) -> crate::discovery::scan::ScannedTable {
    decode_table_with_maps(snapshot, &fedora_fixture_maps())
}

/// The Fedora shape plus the four first-failure kinds: executable
/// anonymous memory, an executable `(deleted)` mapping, writable
/// anonymous data, and unmapped space (no range covers `0xdead000`).
fn structural_failure_maps() -> Vec<scopekit_procfs::maps::MapEntry> {
    scopekit_procfs::maps::parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
          4000-5000 rw-p 00001000 08:01 7 /lib/provider.so\n\
          7000-9000 r--p 00002000 08:01 7 /lib/provider.so\n\
          a000-b000 r-xp 00000000 00:00 0\n\
          c000-d000 r-xp 00000000 08:01 7 /lib/provider.so (deleted)\n\
          e000-f000 rw-p 00000000 00:00 0\n",
    )
    .unwrap()
}
fn shaped_snapshot_with_tail(failure: u64) -> Vec<u8> {
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for slot in 0..69 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    for slot in 69..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&failure.to_le_bytes());
    }
    snapshot
}
fn observation_for_decoded_table(
    snapshot: &[u8],
    exports: std::sync::Arc<[(String, u64)]>,
    hook_exports: Vec<String>,
    expect_walk: &str,
) -> GapClasses {
    let table = decode_fedora_table(snapshot);
    assert_eq!(table.decoded_slot_count(), 68);
    assert_eq!(
        table.walk, "known_prefix",
        "the scan keeps the mislabelling quirk label"
    );
    observation_for_table(table, exports, hook_exports, expect_walk, false, false)
}
fn observation_for_table(
    table: crate::discovery::scan::ScannedTable,
    exports: std::sync::Arc<[(String, u64)]>,
    hook_exports: Vec<String>,
    expect_walk: &str,
    getter_present: bool,
    witness_fault: bool,
) -> GapClasses {
    use crate::discovery::identity::{PinnedObjectId, ReconciledModule};
    use crate::discovery::scan::ScannedModule;
    use crate::plan::build_from_reconciled_modules;
    use crate::process::{MountNamespaceId, ProcessViewId};
    use scopekit_elf::ElfAbi;
    let key = table.entries[0].object;
    let object = PinnedObjectId(0);
    let entry_count = table.entries.len();
    let scanned = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: MountNamespaceId {
            device: 1,
            inode: 1,
        },
        key,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        path: "/lib/provider.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(ElfAbi::Lp64),
        exports: hook_exports,
        tables: vec![table],
        interfaces: vec![],
    };
    let reconciled = ReconciledModule {
        scanned,
        object,
        entry_objects: vec![vec![object; entry_count]],
        forward_verified: vec![vec![false; entry_count]],
        exports,
        getter_present,
        witness_fault,
    };
    let plan = build_from_reconciled_modules(std::slice::from_ref(&reconciled));
    assert_eq!(plan.surfaces.len(), 1);
    assert_eq!(plan.surfaces[0].walk, expect_walk);
    assert_eq!(plan.surfaces[0].acquisition, "ok");
    assert_eq!(plan.surfaces[0].functions, 68);
    let mut ev = evidence();
    ev.surfaces = plan.surfaces.clone();
    ev.gap_classes(true)
}
fn fedora_exports_without_interface_getters() -> std::sync::Arc<[(String, u64)]> {
    (0..68)
        .map(|ordinal| {
            (
                pkcs11_module::function_name(ordinal).unwrap().to_string(),
                0x500,
            )
        })
        .collect()
}

#[test]
fn fedora_shaped_68_slot_prefix_under_32_label_is_exact() {
    let exports = fedora_exports_without_interface_getters();
    assert!(
        !exports
            .iter()
            .any(|(name, _)| name == "C_GetInterface" || name == "C_GetInterfaceList"),
        "the Fedora shape exports no 3.x interface getter"
    );
    let classes = observation_for_decoded_table(
        &fedora_shaped_snapshot(),
        exports,
        vec!["C_GetFunctionList".into()],
        "full",
    );
    assert_eq!(
        classes.observation.status, "exact",
        "a complete 68-slot prefix with an impossible extension and no \
         interface getters is the full reachable surface: {:?}",
        classes.observation.causes
    );
    assert!(
        classes.observation.causes.is_empty(),
        "no observation gap: {:?}",
        classes.observation.causes
    );
}

#[test]
fn fedora_shape_with_an_interface_getter_export_stays_lossy() {
    let mut names: Vec<(String, u64)> = fedora_exports_without_interface_getters().to_vec();
    names.push(("C_GetInterface".into(), 0x600));
    let classes = observation_for_decoded_table(
        &fedora_shaped_snapshot(),
        names.into(),
        vec!["C_GetFunctionList".into(), "C_GetInterface".into()],
        "known_prefix",
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "an exported 3.x getter keeps a 3.x route reachable: {:?}",
        classes.observation.causes
    );
}

#[test]
fn fedora_shape_with_a_truncated_extension_stays_lossy() {
    let mut truncated = fedora_shaped_snapshot();
    truncated.truncate(8 + 68 * 8);
    let classes = observation_for_decoded_table(
        &truncated,
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "known_prefix",
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "an unreadable extension cannot prove completeness: {:?}",
        classes.observation.causes
    );
}

#[test]
fn fedora_shape_with_incomplete_export_evidence_stays_lossy() {
    let mut names: Vec<(String, u64)> = fedora_exports_without_interface_getters().to_vec();
    names.pop();
    assert_eq!(names.len(), 67);
    let classes = observation_for_decoded_table(
        &fedora_shaped_snapshot(),
        names.into(),
        vec!["C_GetFunctionList".into()],
        "known_prefix",
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "export agreement must cover every decoded slot: {:?}",
        classes.observation.causes
    );
}
fn extension_failure_at_92_snapshot() -> Vec<u8> {
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for slot in 0..92 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    for slot in 92..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
    }
    snapshot
}
fn extension_failure_at_68_snapshot() -> Vec<u8> {
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for slot in 0..68 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    for slot in 68..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
    }
    snapshot
}

#[test]
fn extension_failure_past_the_refutation_range_stays_lossy() {
    // Slots 68..91 are real functions, so the table may be a genuine
    // 92-wide 3.0/3.1 table mislabelled 3.2; the failure at 92 refutes
    // nothing and the 68-slot prefix stays unproven.
    let table = decode_fedora_table(&extension_failure_at_92_snapshot());
    assert_eq!(table.decoded_slot_count(), 68);
    assert_eq!(table.walk, "known_prefix");
    assert!(
        !table.extension_impossible,
        "a failure at 92 is outside 68..92 and proves nothing"
    );
    let classes = observation_for_table(
        table,
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "known_prefix",
        false,
        false,
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "an unrefuted 92-wide hypothesis keeps surfaces lossy: {:?}",
        classes.observation.causes
    );
}

#[test]
fn extension_failure_at_the_first_refutation_ordinal_is_exact() {
    // The failure at exactly 68 refutes the 92-wide hypothesis, so the
    // proven prefix reports full: the lower bound of 68..92 is inclusive.
    let table = decode_fedora_table(&extension_failure_at_68_snapshot());
    assert_eq!(table.decoded_slot_count(), 68);
    assert_eq!(table.walk, "known_prefix");
    assert!(
        table.extension_impossible,
        "a failure exactly at 68 is inside 68..92"
    );
    let classes = observation_for_table(
        table,
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "full",
        false,
        false,
    );
    assert_eq!(
        classes.observation.status, "exact",
        "a failure at 68 proves the prefix complete: {:?}",
        classes.observation.causes
    );
    assert!(
        classes.observation.causes.is_empty(),
        "no observation gap: {:?}",
        classes.observation.causes
    );
}

#[test]
fn extension_failure_into_executable_anonymous_memory_stays_lossy() {
    // Executable anonymous memory (JIT, trampolines) may hold a real
    // extension the scanner cannot attach, so the failure refutes
    // nothing and the prefix stays unproven.
    let maps = structural_failure_maps();
    let table = decode_table_with_maps(&shaped_snapshot_with_tail(0xa500), &maps);
    assert_eq!(table.decoded_slot_count(), 68);
    assert_eq!(table.walk, "known_prefix");
    assert!(
        !table.extension_impossible,
        "executable anonymous memory is not a structural refutation"
    );
    let classes = observation_for_table(
        table,
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "known_prefix",
        false,
        false,
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "an attachable-but-unusable extension keeps surfaces lossy: {:?}",
        classes.observation.causes
    );
}

#[test]
fn extension_failure_into_an_executable_deleted_mapping_stays_lossy() {
    // An executable `(deleted)` mapping may hold real code reached
    // through a path the scanner cannot use, so the failure refutes
    // nothing and the prefix stays unproven.
    let maps = structural_failure_maps();
    let table = decode_table_with_maps(&shaped_snapshot_with_tail(0xc500), &maps);
    assert_eq!(table.decoded_slot_count(), 68);
    assert_eq!(table.walk, "known_prefix");
    assert!(
        !table.extension_impossible,
        "an executable unusable path is not a structural refutation"
    );
    let classes = observation_for_table(
        table,
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "known_prefix",
        false,
        false,
    );
    assert_eq!(classes.observation.status, "lossy");
    assert!(
        classes.observation.causes.contains(&"surfaces"),
        "an attachable-but-unusable extension keeps surfaces lossy: {:?}",
        classes.observation.causes
    );
}

#[test]
fn extension_failure_into_writable_anonymous_data_is_exact() {
    // Anonymous memory without execute permission cannot hold the
    // extension, so the failure refutes the wider layouts.
    let maps = structural_failure_maps();
    let table = decode_table_with_maps(&shaped_snapshot_with_tail(0xe500), &maps);
    assert_eq!(table.decoded_slot_count(), 68);
    assert_eq!(table.walk, "known_prefix");
    assert!(
        table.extension_impossible,
        "non-executable anonymous memory refutes the wider layouts"
    );
    let classes = observation_for_table(
        table,
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "full",
        false,
        false,
    );
    assert_eq!(
        classes.observation.status, "exact",
        "a structural failure proves the prefix complete: {:?}",
        classes.observation.causes
    );
    assert!(
        classes.observation.causes.is_empty(),
        "no observation gap: {:?}",
        classes.observation.causes
    );
}

#[test]
fn extension_failure_into_unmapped_space_is_exact() {
    // A slot pointing nowhere cannot be a function, so the failure
    // refutes the wider layouts.
    let maps = structural_failure_maps();
    let table = decode_table_with_maps(&shaped_snapshot_with_tail(0xdead000), &maps);
    assert_eq!(table.decoded_slot_count(), 68);
    assert_eq!(table.walk, "known_prefix");
    assert!(
        table.extension_impossible,
        "unmapped space refutes the wider layouts"
    );
    let classes = observation_for_table(
        table,
        fedora_exports_without_interface_getters(),
        vec!["C_GetFunctionList".into()],
        "full",
        false,
        false,
    );
    assert_eq!(
        classes.observation.status, "exact",
        "a structural failure proves the prefix complete: {:?}",
        classes.observation.causes
    );
    assert!(
        classes.observation.causes.is_empty(),
        "no observation gap: {:?}",
        classes.observation.causes
    );
}
