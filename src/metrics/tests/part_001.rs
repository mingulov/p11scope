
fn slot(index: u32, name: &str) -> crate::plan::Slot {
    let descriptor_index = crate::kinds::function_id(name).unwrap() + 1;
    crate::plan::Slot {
        index,
        descriptor_index,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/proc/self/fd/42".into(),
        file_offset: 0x10 + u64::from(index) * 8,
        names: vec![name.into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    }
}

fn exact_plan(slots: Vec<crate::plan::Slot>) -> AttachPlan {
    let mut plan = AttachPlan::from_slots(slots);
    plan.modules = vec![crate::plan::ModuleSummary {
        id: ModuleId(0),
        object: crate::plan::TEST_PINNED_OBJECT,
        key: crate::plan::TEST_OBJECT,
        path: "/proc/self/fd/42".into(),
        tables: vec![],
        interfaces: 0,
        source: "manifest",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    }];
    plan
}

fn module(id: u32) -> crate::plan::ModuleSummary {
    let object = crate::discovery::identity::PinnedObjectId(id + 1);
    crate::plan::ModuleSummary {
        id: ModuleId(id),
        object,
        key: scopekit_procfs::maps::ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: u64::from(object.0),
        },
        path: format!("/proc/self/fd/{}", object.0),
        tables: vec![],
        interfaces: 0,
        source: "manifest",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    }
}

#[test]
fn percentiles_come_from_bucket_lower_bounds() {
    let mut b = [0u64; LATENCY_BUCKETS];
    // 100 observations at ~1µs, 10 at ~1ms.
    b[bucket_of(1_000) as usize] = 100;
    b[bucket_of(1_000_000) as usize] = 10;
    let p50 = percentile_ns(&b, 0.50).unwrap();
    let p99 = percentile_ns(&b, 0.99).unwrap();
    assert_eq!(p50, 512, "1_000ns falls in the [512,1024) bucket");
    assert_eq!(
        p99, 524_288,
        "1_000_000ns falls in the [524288,1048576) bucket"
    );
    assert!(p99 > p50);
}

/// F-58-T7: per-CPU and per-bucket totals saturate at `u64::MAX`
/// instead of wrapping (release) or panicking (debug).
#[test]
fn counter_totals_saturate_instead_of_wrapping() {
    assert_eq!(saturating_total([u64::MAX, 2]), u64::MAX);
    assert_eq!(saturating_total([1, u64::MAX, u64::MAX]), u64::MAX);
    assert_eq!(saturating_total([2, 3]), 5);
    // A wrapped total (0) would report no percentile; a wrapped running
    // sum would never reach the target.
    let mut b = [0u64; LATENCY_BUCKETS];
    b[bucket_of(1_000) as usize] = 1;
    b[bucket_of(1_000_000) as usize] = u64::MAX;
    assert_eq!(percentile_ns(&b, 0.50), Some(524_288));
    assert_eq!(percentile_ns(&b, 1.0), Some(524_288));
    // Every production total in this module goes through a saturating
    // add: outside comments there is no addition operator, sum,
    // wrapping/overflowing/checked add, and no fold except
    // `saturating_add` and the bitmask OR of the control names.
    let production: String = crate::test_support::split_sources::production("src/metrics.rs")
        .to_owned()
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for wrapping in [
        "+=",
        " + ",
        ".sum(",
        ".sum::<",
        "wrapping_add",
        "overflowing_add",
        "checked_add",
        "unchecked_add",
    ] {
        assert!(
            !production.contains(wrapping),
            "an unsaturated total: {wrapping}"
        );
    }
    for (at, _) in production.match_indices(".fold(") {
        let call = production[at..].lines().next().unwrap();
        assert!(
            call.contains("u64::saturating_add") || call.contains("mask | bit"),
            "an unsaturated fold: {call}"
        );
    }
}

fn halted_owner() -> KernelControl {
    KernelControl {
        owner_poison: OWNER_REFUND_FAILED,
        ..KernelControl::default()
    }
}

#[test]
fn owner_poison_and_kernel_refusals_force_a_concrete_gap() {
    let mut clean = crate::render::tests::evidence();
    clean.verdict();
    assert_eq!(clean.completeness, "COMPLETE", "the fixture starts clean");
    for control in [
        halted_owner(),
        KernelControl {
            owner_poison: OWNER_CLASSIFIER_FAILED,
            ..KernelControl::default()
        },
        KernelControl {
            owner_admission_failures: 1,
            ..KernelControl::default()
        },
        KernelControl {
            identity_unavailable: 1,
            identity_budget_exhausted: true,
            ..KernelControl::default()
        },
        KernelControl {
            root_failures: ROOT_CAPACITY,
            ..KernelControl::default()
        },
    ] {
        let mut evidence = crate::render::tests::evidence();
        evidence.kernel_control = control.evidence();
        evidence.verdict();
        assert_eq!(
            (evidence.completeness, evidence.verdict_detail),
            ("PARTIAL", crate::render::VERDICT_CONCRETE_GAP),
            "{control:?} must be a concrete gap"
        );
    }
    // A spent budget with no refusal yet lost nothing.
    let mut budget = crate::render::tests::evidence();
    budget.kernel_control = KernelControl {
        identity_budget_exhausted: true,
        ..KernelControl::default()
    }
    .evidence();
    budget.verdict();
    assert_eq!(budget.completeness, "COMPLETE");
}

// Identity budget (RED): the first-sighting notice names the
// refusal count and the spent budget.
#[test]
fn identity_notice_line_names_counts_and_budget() {
    let line = identity_notice_line(&KernelControl {
        identity_unavailable: 168_027,
        identity_budget_exhausted: true,
        ..KernelControl::default()
    })
    .expect("notice line");
    assert!(line.contains("168027"), "{line}");
    assert!(line.contains("262144"), "{line}");
    assert!(line.contains("PARTIAL"), "{line}");
}

// Identity budget (RED): refusals without a spent budget name
// the count and stay silent about the budget.
#[test]
fn identity_notice_line_without_spent_budget_names_counts_only() {
    let line = identity_notice_line(&KernelControl {
        identity_unavailable: 3,
        ..KernelControl::default()
    })
    .expect("notice line");
    assert!(line.contains('3'), "{line}");
    assert!(!line.contains("262144"), "{line}");
}

// Identity budget (RED twin): no refusals, no notice.
#[test]
fn identity_notice_line_quiet_twin_is_silent() {
    assert_eq!(identity_notice_line(&KernelControl::default()), None);
}

// Identity health (RED): the loop-end control read touches only
// the three control cells, so an unrelated EVIDENCE-cell failure
// cannot discard a readable spent COOKIE_CTL. A live Session with
// maps needs attached BPF, so the independence is pinned
// statically: adding any EVIDENCE read to `kernel_control`
// reddens this test.
#[test]
fn kernel_control_read_ignores_evidence_cells() {
    let body =
        crate::test_support::split_sources::item_body("src/metrics.rs", "fn kernel_control");
    let body = body
        .split_once("pub fn kernel_control(session: &Session) -> Result<KernelControl> {")
        .expect("the independent control read")
        .1;
    for (cell, read) in [
        ("OWNER_CTL", "identity_controls::thread_owner::report_cell("),
        ("COOKIE_CTL", "identity_controls::cookie::report_cell("),
        ("ROOT_CTL", "root_cell(session)"),
    ] {
        assert!(body.contains(read), "the control read maps {cell}");
    }
    assert!(
        !body.contains("EVIDENCE") && !body.contains("evidence"),
        "the control read must not touch evidence cells"
    );
}

#[test]
fn owner_poison_names_match_the_native_header_bits() {
    // The published names are keyed by the native bits: every #define in
    // task_owner.h must equal the Rust constant the name table uses.
    let header = include_str!("../../../crates/ebpf/native/task_owner.h");
    let native = |name: &str| -> u64 {
        let line = header
            .lines()
            .find(|line| line.starts_with(&format!("#define {name} ")))
            .unwrap_or_else(|| panic!("{name} missing from task_owner.h"));
        line.split_whitespace()
            .nth(2)
            .unwrap()
            .trim_end_matches("ULL")
            .parse()
            .unwrap()
    };
    for (name, bit) in [
        ("OWNER_BAD_CONTROL", OWNER_BAD_CONTROL),
        ("OWNER_LOOKUP_UNKNOWN", OWNER_LOOKUP_UNKNOWN),
        ("OWNER_BAD_RECORD", OWNER_BAD_RECORD),
        ("OWNER_DELETE_FAILED", OWNER_DELETE_FAILED),
        ("OWNER_BOOKKEEPING_FAILED", OWNER_BOOKKEEPING_FAILED),
        ("OWNER_REFUND_FAILED", OWNER_REFUND_FAILED),
        ("OWNER_CLASSIFIER_FAILED", OWNER_CLASSIFIER_FAILED),
        ("OWNER_STATE_DELETE_FAILED", OWNER_STATE_DELETE_FAILED),
        ("OWNER_START_KEY_MISMATCH", OWNER_START_KEY_MISMATCH),
        ("OWNER_START_COUNT_MISMATCH", OWNER_START_COUNT_MISMATCH),
        ("OWNER_START_ROW_MISSING", OWNER_START_ROW_MISSING),
        ("OWNER_DIRECTORY_MISMATCH", OWNER_DIRECTORY_MISMATCH),
    ] {
        assert_eq!(native(name), bit, "{name}");
        assert!(
            OWNER_POISON_NAMES.iter().any(|(named, _)| *named == bit),
            "{name}"
        );
    }
    // A bookkeeping poison names exactly which invariant failed.
    let control = KernelControl {
        owner_poison: OWNER_BOOKKEEPING_FAILED | OWNER_START_COUNT_MISMATCH,
        ..KernelControl::default()
    };
    assert_eq!(
        control.evidence().owner_poison,
        ["bookkeeping_failed", "start_count_mismatch"]
    );
}

#[test]
fn control_cells_publish_only_finite_names_and_counts() {
    let owner = ThreadOwnerControl {
        limit: 16_448,
        outstanding: 3,
        poison: OWNER_REFUND_FAILED | OWNER_BAD_CONTROL | (1 << 40),
        admission_failures: 2,
        reclamation_failures: 9,
        abandoned_start: 1,
        abandoned_discovery: 1,
    };
    let cookie = ImageIdentityControl {
        limit: 16_384,
        next_ticket: 16_384,
        unavailable: 5,
        create_failures: 0,
        retry_exhausted: 0,
    };
    let root = RootAffiliationControl {
        failure_flags: ROOT_RESERVE_CAS | ROOT_BAD_CELL,
        ..RootAffiliationControl::default()
    };
    let control = KernelControl::from_cells(Some(owner), Some(cookie), Some(root));
    assert!(control.halted());
    let evidence = control.evidence();
    assert_eq!(
        evidence,
        KernelControlEvidence {
            capture_halted: true,
            owner_poison: vec!["bad_control", "refund_failed", "unknown"],
            owner_admission_failures: 2,
            identity_unavailable: 5,
            identity_budget_exhausted: true,
            root_affiliation_failures: vec!["bad_cell", "reserve_contention"],
        }
    );
    let json = serde_json::to_value(&evidence).unwrap();
    assert_eq!(
        json.as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([
            "capture_halted",
            "identity_budget_exhausted",
            "identity_unavailable",
            "owner_admission_failures",
            "owner_poison",
            "root_affiliation_failures"
        ])
    );
    // Masks, outstanding leases and other private words never publish.
    let text = json.to_string();
    for private in ["1099511627809", "16448", "reclamation", "outstanding"] {
        assert!(!text.contains(private), "{private} leaked: {text}");
    }
    // Absent cells (Inventory objects) contribute nothing.
    assert_eq!(
        KernelControl::from_cells(None, None, None),
        KernelControl::default()
    );
    let unspent = ImageIdentityControl {
        next_ticket: 17,
        ..cookie
    };
    assert!(!KernelControl::from_cells(None, Some(unspent), None).identity_budget_exhausted);
}

#[test]
fn empty_buckets_have_no_percentile() {
    let b = [0u64; LATENCY_BUCKETS];
    assert_eq!(percentile_ns(&b, 0.5), None);
}

/// Review answer (c) / F-2: unnamed rows are distinct, keyed by their
/// exact target, and carry every table ordinal reaching them. The live
/// table and trace name them by ordinal — never a bare `unknown` and
/// never the positional guess as a name.
#[test]
fn unnamed_rows_carry_their_target_and_ordinals() {
    use crate::discovery::identity::ReconciledModule;
    use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable, standard_ordinal};
    use crate::process::{MountNamespaceId, ProcessViewId};
    use scopekit_procfs::maps::{Device, ObjectKey};
    use serde_json::json;

    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let entry = |name: &'static str, file_offset: u64| ScannedEntry {
        name,
        object: key,
        object_path: "/opt/p11.so".into(),
        file_offset,
    };
    let object = crate::plan::TEST_PINNED_OBJECT;
    let plan = crate::plan::build_from_reconciled_modules(&[ReconciledModule {
        object,
        entry_objects: vec![vec![object; 3]],
        forward_verified: vec![vec![false; 3]],
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: "/opt/p11.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                // A heuristic table: two ordinals share one stub.
                entries: vec![
                    entry("C_Sign", 0x10),
                    entry("C_SignUpdate", 0x10),
                    entry("C_Verify", 0x20),
                ],
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0x100),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }]);
    assert_eq!(plan.slots.len(), 2);
    let reports: Vec<SlotReport> = plan
        .slots
        .iter()
        .map(|slot| {
            slot_report(
                &plan,
                slot,
                SlotStats {
                    returned: 1,
                    entered: 1,
                    ..SlotStats::ZERO
                },
                BTreeMap::new(),
                0,
            )
        })
        .collect();
    let ordinal = |name| u64::from(standard_ordinal(name).expect("standard name"));
    let evidence = crate::render::tests::evidence();
    let document = crate::render::json(
        &reports,
        &evidence,
        &crate::render::CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: crate::attach::CapturePolicy::Allowlisted,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        },
        false,
    );
    let functions = document["functions"].as_array().unwrap();
    let row = |offset: u64| {
        functions
            .iter()
            .find(|function| function["target"]["file_offset"] == offset)
            .unwrap_or_else(|| panic!("no row targets {offset:#x}: {functions:?}"))
    };
    let shared = row(0x10);
    assert_eq!(
        shared["names"],
        json!(["unknown"]),
        "never a positional name"
    );
    assert_eq!(
        shared["ordinals"],
        json!([
            {"table_file_offset": 0x100, "ordinal": ordinal("C_Sign")},
            {"table_file_offset": 0x100, "ordinal": ordinal("C_SignUpdate")},
        ])
    );
    assert_eq!(
        row(0x20)["ordinals"],
        json!([{"table_file_offset": 0x100, "ordinal": ordinal("C_Verify")}])
    );
    assert_ne!(shared["target"], row(0x20)["target"], "rows are distinct");

    let live = crate::render::live(
        &reports,
        &evidence,
        std::time::Duration::ZERO,
        "/opt/p11.so",
        "profile",
        crate::attach::CapturePolicy::Allowlisted,
    );
    let shared_label = format!(
        "function #{} (unnamed)|function #{} (unnamed)",
        ordinal("C_Sign"),
        ordinal("C_SignUpdate")
    );
    assert!(live.contains(&shared_label), "{live}");
    assert!(
        live.contains(&format!("function #{} (unnamed)", ordinal("C_Verify"))),
        "{live}"
    );

    let shared_slot = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == 0x10)
        .unwrap()
        .index;
    let mut state = crate::semantics::State::new(&plan);
    let line = crate::trace::Tracer::new(&plan).on_event(
        &p11scope_ebpf_common::Event {
            slot: shared_slot,
            pid_tgid: 7 << 32,
            ..p11scope_ebpf_common::Event::default()
        },
        &mut state,
    );
    assert!(line.contains(&shared_label), "{line}");
}

#[test]
fn slot_reports_use_new_plan_slots_without_a_second_lookup_table() {
    let mut plan = exact_plan(vec![slot(0, "C_OpenSession")]);
    let delta = plan
        .extend_exact(exact_plan(vec![
            slot(0, "C_OpenSession"),
            slot(1, "C_Sign"),
        ]))
        .unwrap();
    assert_eq!(delta.new[0].index, 1);
    let report = slot_report(
        &plan,
        &plan.slots[1],
        SlotStats {
            returned: 3,
            ..SlotStats::ZERO
        },
        BTreeMap::new(),
        0,
    );

    assert_eq!(report.names, ["C_Sign"]);
    assert_eq!(report.calls, 3);
    assert_eq!(report.module, Some(ModuleId(0)));
    assert_eq!(
        plan.module_of_slot(99),
        None,
        "unknown slots are unattributed"
    );
}

#[test]
fn retired_slot_attribution_distinguishes_sole_ambiguous_and_unowned() {
    let mut plan = exact_plan(vec![slot(0, "C_Sign")]);
    plan.deactivate(0);

    let report = slot_report(
        &plan,
        &plan.slots[0],
        SlotStats {
            returned: 7,
            ..SlotStats::ZERO
        },
        BTreeMap::new(),
        0,
    );

    assert!(!plan.is_active(0));
    assert_eq!(report.calls, 7);
    assert_eq!(report.module, Some(ModuleId(0)));
    assert!(!report.module_ambiguous);
    assert!(!report.module_unresolved);

    let mut shared = slot(0, "C_Sign");
    shared.module_ids = vec![ModuleId(0), ModuleId(1)];
    let mut shared_plan = AttachPlan::from_slots(vec![shared]);
    shared_plan.deactivate(0);
    let shared_report = slot_report(
        &shared_plan,
        &shared_plan.slots[0],
        SlotStats::ZERO,
        BTreeMap::new(),
        0,
    );
    assert_eq!(shared_report.module, None);
    assert!(shared_report.module_ambiguous);
    assert!(
        !shared_report.module_unresolved,
        "two-module ambiguity is not an unresolved owner"
    );

    let mut unowned = slot(0, "C_Sign");
    unowned.module_ids.clear();
    let mut unowned_plan = AttachPlan::from_slots(vec![unowned]);
    unowned_plan.deactivate(0);
    let unowned_report = slot_report(
        &unowned_plan,
        &unowned_plan.slots[0],
        SlotStats::ZERO,
        BTreeMap::new(),
        0,
    );
    assert_eq!(unowned_report.module, None);
    assert!(!unowned_report.module_ambiguous);
    assert!(
        unowned_report.module_unresolved,
        "an allocated cell with no accepted sole owner is unresolved, \
             never a silent null"
    );
}

fn merge_fixture(
    name: &str,
    file_offset: u64,
    ino: u64,
    calls: u64,
    errors: u64,
    buckets: [u64; LATENCY_BUCKETS],
) -> SlotReport {
    let mut rv_counts = BTreeMap::new();
    rv_counts.insert(0u64, calls);
    SlotReport {
        names: vec![name.into()],
        aliased: false,
        semantic_authorized: false,
        module: Some(ModuleId(0)),
        module_ambiguous: false,
        module_unresolved: false,
        mode: CounterMode::Latency,
        calls,
        errors,
        in_flight: 0,
        total_ns: calls * 1000,
        max_ns: 2000,
        buckets,
        rv_counts,
        file_offset,
        target_object: Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino,
            sha256: Some("aa".into()),
        }),
        ordinals: vec![],
        unnamed_reasons: vec![],
        internal_calls: 0,
    }
}

fn buckets_with(first: u64, second: u64) -> [u64; LATENCY_BUCKETS] {
    let mut buckets = [0u64; LATENCY_BUCKETS];
    buckets[0] = first;
    buckets[1] = second;
    buckets
}

/// Two generations of one owned child count the same function in
/// the same file: the aggregate folds them into one row with
/// summed counts, buckets and return tallies, never two
/// unlabeled rows.
#[test]
fn merge_slot_reports_folds_same_function_same_file_rows() {
    let first = merge_fixture(
        "C_DigestUpdate",
        0x1234,
        4242,
        5625,
        1,
        buckets_with(10, 20),
    );
    let second = merge_fixture(
        "C_DigestUpdate",
        0x1234,
        4242,
        1494,
        2,
        buckets_with(30, 40),
    );
    let merged = merge_slot_reports(vec![first, second]);
    assert_eq!(merged.len(), 1, "one function reads one row");
    let row = &merged[0];
    assert_eq!(row.names, vec!["C_DigestUpdate".to_string()]);
    assert_eq!(row.calls, 7119);
    assert_eq!(row.errors, 3);
    assert_eq!(row.buckets[0], 40);
    assert_eq!(row.buckets[1], 60);
    assert_eq!(row.rv_counts.get(&0), Some(&7119));
    assert_eq!(row.file_offset, 0x1234);
}

/// Merged rows sum internal counts alongside app counts, never
/// into them.
#[test]
fn merge_slot_reports_sums_internal_calls_separately() {
    let mut first = merge_fixture("C_Sign", 0x10, 42, 5, 0, buckets_with(0, 0));
    first.internal_calls = 5;
    let mut second = merge_fixture("C_Sign", 0x10, 42, 7, 0, buckets_with(0, 0));
    second.internal_calls = 7;
    let merged = merge_slot_reports(vec![first, second]);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].calls, 12);
    assert_eq!(merged[0].internal_calls, 12);
}

/// Sharing a name never merges two modules: the same function in
/// different files stays two rows.
#[test]
fn merge_slot_reports_keeps_different_files_apart() {
    let left = merge_fixture("C_DigestUpdate", 0x1234, 4242, 10, 0, buckets_with(1, 0));
    let right = merge_fixture("C_DigestUpdate", 0x1234, 9999, 20, 0, buckets_with(0, 1));
    let merged = merge_slot_reports(vec![left, right]);
    assert_eq!(merged.len(), 2, "two files stay two rows");
    let calls: u64 = merged.iter().map(|row| row.calls).sum();
    assert_eq!(calls, 30);
}

/// Folded unknown rows union their unnamed reasons, sorted and
/// deduplicated, so no contributing source's reason is lost.
#[test]
fn merge_slot_reports_unions_unnamed_reasons() {
    let mut first = merge_fixture("unknown", 0x1234, 4242, 10, 0, buckets_with(1, 0));
    first.unnamed_reasons = vec!["heuristic_table".into()];
    let mut second = merge_fixture("unknown", 0x1234, 4242, 20, 0, buckets_with(0, 1));
    second.unnamed_reasons = vec![
        "selection_without_standard_proof".into(),
        "heuristic_table".into(),
    ];
    let merged = merge_slot_reports(vec![first, second]);
    assert_eq!(merged.len(), 1, "one target reads one row");
    assert_eq!(
        merged[0].unnamed_reasons,
        vec![
            "heuristic_table".to_string(),
            "selection_without_standard_proof".to_string(),
        ]
    );
    assert_eq!(merged[0].calls, 30);
}

/// Different counter modes never fold together: a counts row and
/// a latency row for the same function stay two rows, since their
/// cells measure different things.
#[test]
fn merge_slot_reports_keeps_different_modes_apart() {
    let mut counts = merge_fixture("C_DigestUpdate", 0x1234, 4242, 10, 0, buckets_with(1, 0));
    counts.mode = CounterMode::Counts;
    let mut latency = merge_fixture("C_DigestUpdate", 0x1234, 4242, 20, 0, buckets_with(0, 1));
    latency.mode = CounterMode::Latency;
    let merged = merge_slot_reports(vec![counts, latency]);
    assert_eq!(merged.len(), 2, "two modes stay two rows");
    let calls: u64 = merged.iter().map(|row| row.calls).sum();
    assert_eq!(calls, 30);
}

/// Authorized and unauthorized rows never fold together: one
/// function in one file across an authorization boundary (for
/// example two exec generations, one with standard-layout proof
/// and one without) stays two rows, so unauthorized counts are
/// never published under an authorized row.
#[test]
fn merge_slot_reports_keeps_authorized_and_unauthorized_rows_apart() {
    let mut authorized =
        merge_fixture("C_DigestUpdate", 0x1234, 4242, 10, 0, buckets_with(1, 0));
    authorized.semantic_authorized = true;
    let unauthorized = merge_fixture("C_DigestUpdate", 0x1234, 4242, 20, 0, buckets_with(0, 1));
    assert!(
        !unauthorized.semantic_authorized,
        "fixture must be the unauthorized side"
    );
    let merged = merge_slot_reports(vec![authorized, unauthorized]);
    assert_eq!(merged.len(), 2, "two authorizations stay two rows");
    assert_eq!(merged[0].calls, 10);
    assert!(merged[0].semantic_authorized);
    assert_eq!(merged[1].calls, 20);
    assert!(!merged[1].semantic_authorized);
}

/// Two sole owners never fold together: one function in one file
/// across an owner boundary (for example a retired generation and
/// a fresh rival generation) stays two rows, so one owner's calls
/// are never credited to another.
#[test]
fn merge_slot_reports_keeps_different_sole_owners_apart() {
    let first = merge_fixture("C_DigestUpdate", 0x1234, 4242, 10, 0, buckets_with(1, 0));
    assert_eq!(first.module, Some(ModuleId(0)));
    let mut second = merge_fixture("C_DigestUpdate", 0x1234, 4242, 20, 0, buckets_with(0, 1));
    second.module = Some(ModuleId(7));
    let merged = merge_slot_reports(vec![first, second]);
    assert_eq!(merged.len(), 2, "two owners stay two rows");
    assert_eq!(merged[0].module, Some(ModuleId(0)));
    assert_eq!(merged[0].calls, 10);
    assert_eq!(merged[1].module, Some(ModuleId(7)));
    assert_eq!(merged[1].calls, 20);
}

/// A sole-owned row never folds into an unattributed row: same
/// function, same file, but one side names its owner and the other
/// discloses ambiguity or an unresolved owner.
#[test]
fn merge_slot_reports_keeps_sole_and_unattributed_rows_apart() {
    let sole = merge_fixture("C_DigestUpdate", 0x1234, 4242, 10, 0, buckets_with(1, 0));
    let mut ambiguous =
        merge_fixture("C_DigestUpdate", 0x1234, 4242, 20, 0, buckets_with(0, 1));
    ambiguous.module = None;
    ambiguous.module_ambiguous = true;
    let merged = merge_slot_reports(vec![sole.clone(), ambiguous]);
    assert_eq!(
        merged.len(),
        2,
        "a sole row and an ambiguous row stay apart"
    );
    let mut unresolved =
        merge_fixture("C_DigestUpdate", 0x1234, 4242, 20, 0, buckets_with(0, 1));
    unresolved.module = None;
    unresolved.module_unresolved = true;
    let merged = merge_slot_reports(vec![sole, unresolved]);
    assert_eq!(
        merged.len(),
        2,
        "a sole row and an unresolved row stay apart"
    );
}

/// Only a cell that counted something can withhold a provider name.
#[test]
fn a_cell_without_a_provider_counts_only_when_it_saw_a_call() {
    let cell = |calls, in_flight, internal| {
        let mut cell = merge_fixture("C_DigestUpdate", 0x1234, 4242, calls, 0, buckets_with(0, 0));
        cell.module = None;
        cell.module_unresolved = true;
        cell.in_flight = in_flight;
        cell.internal_calls = internal;
        cell
    };
    assert!(!cell(0, 0, 0).counted_without_provider());
    for counted in [cell(1, 0, 0), cell(0, 1, 0), cell(0, 0, 1)] {
        assert!(counted.counted_without_provider());
        let mut owned = counted;
        owned.module_unresolved = false;
        assert!(!owned.counted_without_provider());
    }
    let (used, unused) = (cell(1, 0, 0), cell(0, 0, 0));
    assert_eq!(counted_without_provider(&[]), None);
    assert_eq!(counted_without_provider(std::slice::from_ref(&used)), None);
    assert_eq!(counted_without_provider(std::slice::from_ref(&unused)), Some(0));
    assert_eq!(counted_without_provider(&[used, unused]), Some(1));
}

/// The two unattributed reasons never fold together: an ambiguous
/// row and an unresolved row disclose different ownership states.
#[test]
fn merge_slot_reports_keeps_ambiguous_and_unresolved_rows_apart() {
    let mut ambiguous =
        merge_fixture("C_DigestUpdate", 0x1234, 4242, 10, 0, buckets_with(1, 0));
    ambiguous.module = None;
    ambiguous.module_ambiguous = true;
    let mut unresolved =
        merge_fixture("C_DigestUpdate", 0x1234, 4242, 20, 0, buckets_with(0, 1));
    unresolved.module = None;
    unresolved.module_unresolved = true;
    let merged = merge_slot_reports(vec![ambiguous, unresolved]);
    assert_eq!(merged.len(), 2, "ambiguous and unresolved stay two rows");
}

/// Each attribution bit splits the fold on its own: minimal pairs
/// differing in exactly one flag stay two rows. (The unattributed
/// side of each pair is synthetic — producers always name a reason
/// for a null owner — to isolate the one bit under test.)
#[test]
fn merge_slot_reports_distinguishes_each_attribution_bit() {
    let bare = || merge_fixture("C_DigestUpdate", 0x1234, 4242, 10, 0, buckets_with(1, 0));
    let mut ambiguous = bare();
    ambiguous.module = None;
    ambiguous.module_ambiguous = true;
    let mut unattributed = bare();
    unattributed.module = None;
    let merged = merge_slot_reports(vec![ambiguous, unattributed]);
    assert_eq!(merged.len(), 2, "the ambiguous bit alone splits the fold");
    let mut unresolved = bare();
    unresolved.module = None;
    unresolved.module_unresolved = true;
    let mut unattributed = bare();
    unattributed.module = None;
    let merged = merge_slot_reports(vec![unresolved, unattributed]);
    assert_eq!(merged.len(), 2, "the unresolved bit alone splits the fold");
}

#[test]
fn historical_shared_slot_counts_stay_unattributed_after_one_owner_survives() {
    let target = crate::discovery::identity::PinnedObjectId(10);
    let mut shared = slot(0, "C_Sign");
    shared.object = target;
    shared.descriptor_index = 0;
    shared.semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
    shared.semantic_ambiguous = true;
    shared.module_ids = vec![ModuleId(0), ModuleId(1)];
    let mut plan = AttachPlan::from_slots(vec![shared]);
    plan.modules = vec![module(0), module(1)];

    let mut survivor = slot(0, "C_Sign");
    survivor.object = target;
    survivor.module_ids = vec![ModuleId(1)];
    let mut rebuilt = AttachPlan::from_slots(vec![survivor]);
    rebuilt.modules = vec![module(1)];

    plan.extend_exact(rebuilt).unwrap();
    let report = slot_report(
        &plan,
        &plan.slots[0],
        SlotStats {
            returned: 7,
            ..SlotStats::ZERO
        },
        BTreeMap::new(),
        0,
    );

    assert_eq!(plan.slots[0].module_ids, [ModuleId(1)]);
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(report.calls, 7);
    assert_eq!(report.module, None);
    assert!(report.module_ambiguous);
    assert_eq!(plan.module_ambiguous, 1);
}
