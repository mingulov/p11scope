
#[test]
fn object_producer_cleanup_result_reaches_exec_exit_fault() {
    owner_fixture::run_object_subcommand(
        "object_producer_cleanup_result_reaches_exec_exit_fault",
        "object custody cleanup result passed",
    );
    let directory = tempfile::tempdir().expect("temporary object custody lifecycle check");
    let object = embedded_object(directory.path());
    let report = run_object_checker(&object, "exec-exit-fault");
    println!("{report}");
    // Only cleanup outcome 1 is failure: 0 is a healthy settle with no live
    // START, 2 is a healthy settle that abandoned at least one live START.
    // Both roots fault only on 1, before lifecycle bookkeeping, and never
    // return early. The exit root dirties the leader marker row on 2; the
    // exec root leaves 2 silently healthy (the new image is a fresh prefix).
    let source =
        std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF lifecycle roots");
    {
        let root = "fn sched_process_exec_impl(_ctx: RawTracePointContext) -> u32 {";
        let body = source_between(&source, root, "pub fn sched_process_exit");
        let guard = "if unsafe { p11_owner_cleanup() } == 1 {";
        let opened = body
            .find(guard)
            .unwrap_or_else(|| panic!("{root} must fault only on cleanup == 1"));
        let arm = &body[opened..];
        let closed = arm.find("\n    }\n").expect("guarded fault arm closes");
        let arm = &arm[..closed];
        assert!(
            arm.contains("p11_object_fault()"),
            "{root} must fault on cleanup failure"
        );
        assert!(
            !arm.contains("return"),
            "{root} must continue lifecycle bookkeeping after the fault"
        );
        let fault_at = opened + arm.find("p11_object_fault()").expect("fault site");
        for marker in ["p11_instance_exec()", "scope_auth()"] {
            let site = body
                .find(marker)
                .unwrap_or_else(|| panic!("{root} must still contain {marker}"));
            assert!(fault_at < site, "{root} must fault before {marker}");
        }
        assert!(
            body.contains("Only 1 is"),
            "{root} must document that only 1 is failure"
        );
        assert!(
            !body.contains("OWNER_CLEANUP_ABANDONED_START"),
            "{root} must not gap on 2 (fresh prefix leaves it healthy)"
        );
        assert!(
            !body.contains("p11_instance_scope_gap()"),
            "{root} must not gap on cleanup"
        );
    }
    {
        let root = "fn sched_process_exit_impl(_ctx: RawTracePointContext) -> u32 {";
        let body = source_between(&source, root, "fn cookie_of<C>");
        let read = "let cleanup = unsafe { p11_owner_cleanup() };";
        let read_at = body
            .find(read)
            .unwrap_or_else(|| panic!("{root} must read the cleanup outcome once"));
        let fault_guard = "if cleanup == 1 {";
        let fault_opened = body
            .find(fault_guard)
            .unwrap_or_else(|| panic!("{root} must fault only on cleanup == 1"));
        assert!(
            read_at < fault_opened,
            "{root} must read the cleanup result before the fault arm"
        );
        let arm = &body[fault_opened..];
        let closed = arm.find("\n    }\n").expect("guarded fault arm closes");
        let arm = &arm[..closed];
        assert!(
            arm.contains("p11_object_fault()"),
            "{root} must fault on cleanup failure"
        );
        assert!(
            !arm.contains("return"),
            "{root} must continue lifecycle bookkeeping after the fault"
        );
        let gap_guard = "if cleanup == OWNER_CLEANUP_ABANDONED_START {";
        let gap_opened = body
            .find(gap_guard)
            .unwrap_or_else(|| panic!("{root} must handle the abandoned-START outcome explicitly"));
        assert!(
            read_at < gap_opened,
            "{root} must read the cleanup result before the gap arm"
        );
        let gap_arm = &body[gap_opened..];
        let gap_closed = gap_arm
            .find("\n    }\n")
            .expect("abandoned-START gap arm closes");
        let gap_arm = &gap_arm[..gap_closed];
        assert!(
            gap_arm.contains("p11_instance_scope_gap()"),
            "{root} must dirty the leader row on the abandoned-START outcome"
        );
        assert!(
            !gap_arm.contains("p11_object_fault()"),
            "{root} must not fault on the healthy abandoned-START outcome"
        );
        let fault_at = fault_opened + arm.find("p11_object_fault()").expect("fault site");
        let gap_at = gap_opened + gap_arm.find("p11_instance_scope_gap()").expect("gap site");
        for marker in ["p11_root_current_exit()", "pid_tgid as u32 !="] {
            let site = body
                .find(marker)
                .unwrap_or_else(|| panic!("{root} must still contain {marker}"));
            assert!(
                fault_at < site && gap_at < site,
                "{root} must settle cleanup before {marker}"
            );
        }
        // Only comments may sit between the read, fault, gap and inventory
        // arms: any inserted statement (an early return, a shadowed outcome,
        // a hoisted filter) would reorder lifecycle teardown unseen.
        let contiguous = |text: &str| -> Option<()> {
            let read_block = "#[cfg(not(feature = \"inventory-only\"))]\n    let cleanup = unsafe { p11_owner_cleanup() };";
            let read_at = text.find(read_block)?;
            let read_end = read_at + read_block.len();
            let fault_open = "#[cfg(not(feature = \"inventory-only\"))]\n    if cleanup == 1 {";
            let fault_at = read_end + text[read_end..].find(fault_open)?;
            let fault_end = fault_at + text[fault_at..].find("\n    }\n")? + "\n    }".len();
            let gap_open = "#[cfg(p11scope_birth_marker)]\n    #[cfg(not(any(feature = \"inventory-only\", feature = \"counter-broad\")))]\n    if cleanup == OWNER_CLEANUP_ABANDONED_START {";
            let gap_at = fault_end + text[fault_end..].find(gap_open)?;
            let gap_end = gap_at + text[gap_at..].find("\n    }\n")? + "\n    }".len();
            let inventory_block =
                "#[cfg(feature = \"inventory-only\")]\n    let _ = unsafe { p11_owner_cleanup() };";
            let inventory_at = gap_end + text[gap_end..].find(inventory_block)?;
            for region in [
                &text[read_end..fault_at],
                &text[fault_end..gap_at],
                &text[gap_end..inventory_at],
            ] {
                let stripped: Vec<&str> = region
                    .lines()
                    .map(|line| match line.find("//") {
                        Some(at) => &line[..at],
                        None => line,
                    })
                    .collect();
                if !stripped.join("\n").trim().is_empty() {
                    return None;
                }
            }
            Some(())
        };
        assert!(
            contiguous(body).is_some(),
            "{root} exit prologue arms must be contiguous (comments only between them)"
        );
        // Mutant control: an early return slipped between the gap arm and
        // the inventory arm keeps every pin above (guards, sites, order),
        // so only the contiguity rule above catches it.
        let holed = body.replacen(
            "#[cfg(feature = \"inventory-only\")]",
            "    return 0;\n    #[cfg(feature = \"inventory-only\")]",
            1,
        );
        assert_ne!(holed, body, "early-return mutant must change the exit body");
        assert!(
            holed.contains(fault_guard) && holed.contains(gap_guard),
            "early-return mutant must keep the fault and gap guards"
        );
        let holed_gap = holed
            .find("p11_instance_scope_gap()")
            .expect("mutant keeps the gap site");
        let holed_root = holed
            .find("p11_root_current_exit()")
            .expect("mutant keeps the root exit");
        assert!(
            holed_gap < holed_root,
            "early-return mutant must keep the settle-before-exit order"
        );
        assert!(
            contiguous(&holed).is_none(),
            "early-return mutant must be caught by the contiguity rule"
        );
        for replacement in ["", "#[cfg(any())]"] {
            let altered = body.replacen("#[cfg(p11scope_birth_marker)]", replacement, 1);
            assert_ne!(altered, body, "marker selector mutant must change the body");
            assert!(
                contiguous(&altered).is_none(),
                "the exact marker selector must remain part of the contiguous gap arm"
            );
        }
    }
}

/// Idle cleanup with no live START settles exactly zero: the healthy twin
/// of the abandoned-START outcome, including discovery-only abandonment.
#[test]
fn object_producer_cleanup_idle_returns_zero() {
    owner_fixture::run_object_subcommand(
        "object_producer_cleanup_idle_returns_zero",
        "object custody idle cleanup passed",
    );
}

/// G06/E2: side-insert success followed by a readback miss never
/// authorizes ready storage: explicit failure, no publication, no orphan
/// row, exactly settled lease, visible bookkeeping, foreign rows
/// untouched, fail-closed successors and converging repeated cleanup.
#[test]
fn object_owner_readback_failure_never_authorizes() {
    owner_fixture::run_object_subcommand(
        "object_producer_alloc_readback_failure_preserves_cleanup_authority",
        "object custody alloc readback passed",
    );
}

/// G06/E2 fix round 1: a failed orphan sweep keeps START, its count
/// and its lease instead of stranding a permanent zeroed row: explicit
/// failure, no authorization, eventual teardown cleanup, converging
/// repeats and an untouched sibling lease.
#[test]
fn object_owner_orphan_delete_failure_keeps_retry_route() {
    owner_fixture::run_object_subcommand(
        "object_producer_orphan_delete_failure_keeps_cleanup_authority",
        "object custody orphan delete failure passed",
    );
}

/// G06/E2: empty-lease refund failure stays visible: rows retire, the
/// failure is never lost or double-refunded, repeats stay failed, and
/// the sibling lease keeps its row, record and unit. Reconciles the
/// historical empty-lease shorthand (no defect reproduced; pinned).
#[test]
fn object_owner_empty_refund_failure_faults() {
    owner_fixture::run_object_subcommand(
        "object_producer_empty_lease_refund_failure_remains_visible",
        "object custody empty refund passed",
    );
}

/// G06/E2: a sweep-adjacent side lookup miss preserves custody: the
/// hidden orphan is kept intact (never deleted blindly) and later live
/// work sweeps it exactly once with exact accounting and proven scrub.
#[test]
fn object_owner_sweep_adjacent_lookup_preserves_custody() {
    owner_fixture::run_object_subcommand(
        "object_owner_sweep_adjacent_lookup_preserves_custody",
        "object custody sweep adjacent passed",
    );
}

/// Independent birth-marker expectation from the switch requests and
/// the build inputs, never from the build's own output: the marker
/// follows the journal decision, and the journal ships in FULL, wide
/// and P0 builds (never SMALL, unsafe, proof or counter-artifact
/// configurations).
fn frames_expected_marker_enabled() -> bool {
    fn small_requested() -> bool {
        option_env!("P11SCOPE_SMALL_RING").is_some_and(|value| value == "1" || value == "true")
            || option_env!("P11SCOPE_SMALL_STATE_MAPS")
                .is_some_and(|value| value == "1" || value == "true")
            || option_env!("P11SCOPE_SMALL_DISCOVERY_RING")
                .is_some_and(|value| value == "1" || value == "true")
    }
    let journal_selected = match option_env!("P11SCOPE_JOURNAL") {
        None => {
            !cfg!(feature = "unsafe-unvalidated-metadata")
                && !small_requested()
                && option_env!("P11SCOPE_JOURNAL_PROOF") != Some("1")
                && option_env!("P11SCOPE_IMAGE_BANK_PROOF") != Some("1")
                && option_env!("P11SCOPE_COUNTER_ARTIFACTS") != Some("1")
        }
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_JOURNAL request {other:?}"),
    };
    match option_env!("P11SCOPE_BIRTH_MARKER") {
        None => journal_selected,
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_BIRTH_MARKER request {other:?}"),
    }
}

#[test]
fn object_producer_compiled_journal_frames_are_bounded() {
    // Journal-object frame bound (v0.8.0 keymeta Task 2, spec §8.5):
    // the same unmodified 512-byte chain limit covers the base pair
    // plus the length pair. P0 journal builds carry the base pair
    // only; builds that omit the journal object assert the omission.
    if p11scope::EBPF_JOURNAL_OBJECT.is_empty() {
        assert_ne!(
            env!("P11SCOPE_JOURNAL_ENABLED"),
            "1",
            "a journal-enabled build must embed the journal object"
        );
        return;
    }
    let directory = tempfile::tempdir().expect("temporary journal frame check");
    let object = directory.path().join("p11scope-ebpf-journal");
    std::fs::write(&object, p11scope::EBPF_JOURNAL_OBJECT).expect("write actual journal object");
    let mode = if cfg!(feature = "stub-object-attributes") {
        "journal-frames-p0"
    } else {
        "journal-frames"
    };
    let report = run_object_checker(&object, mode);
    println!("{report}");
}

#[test]
fn object_producer_compiled_frames_are_bounded() {
    let directory = tempfile::tempdir().expect("temporary object custody frame check");
    let object = embedded_object(directory.path());
    // Printed, not just carried in the assert message: with --nocapture this
    // is the map-allocation and frame/instruction measurement record.
    // The checker validates the object against the frozen inventory for
    // its exact profile: capacity (wide or default) crossed with
    // metadata (diagnostic or plain), and the marker set where the
    // build carries it.
    let marker = frames_expected_marker_enabled();
    let mode = match (
        cfg!(feature = "wide-detailed-2112"),
        cfg!(feature = "unsafe-unvalidated-metadata"),
        marker,
    ) {
        (true, true, _) => "frames-wide-diagnostic",
        (true, false, true) => "frames-wide-marker",
        (true, false, false) => "frames-wide",
        (false, true, _) => "frames-diagnostic",
        (false, false, _) => "frames",
    };
    let report = run_object_checker(&object, mode);
    println!("{report}");
}

#[test]
fn object_producer_compiled_function_abis_fit_five_registers() {
    let directory = tempfile::tempdir().expect("temporary actual BPF ABI check");
    let object = embedded_object(directory.path());
    println!("{}", run_object_checker(&object, "function-abis"));
}

#[test]
fn object_producer_scalar_globals_are_exact_and_reachable() {
    let directory = tempfile::tempdir().expect("temporary scalar object capture check");
    let object = embedded_object(directory.path());
    let mode = if cfg!(feature = "stub-object-attributes") {
        "scalar-globals-p0"
    } else {
        "scalar-globals"
    };
    println!("{}", run_object_checker(&object, mode));
}

#[test]
fn object_producer_sweep_path_within_jump_budget() {
    // Both teardown sweeps run every slot per cleanup through bpf_loop
    // callbacks; each per-slot branch still costs the callback's verified
    // paths and the runtime of every slot. The callbacks stay branch-lean
    // by construction, with no per-iteration carried accumulators: those
    // multiply verifier states (live 17k-state blowup). Bulk helpers and
    // the outlined sweep worker stay out for the same reason.
    let native =
        std::fs::read_to_string("crates/ebpf/native/task_owner.c").expect("read native owner");
    for forbidden in [
        "object_sweep_orphan_slot",
        "count_add",
        "u64 retired",
        "u64 swept",
    ] {
        assert!(
            !native.contains(forbidden),
            "sweep path must not carry {forbidden}"
        );
    }
    let sweep = source_between(
        &native,
        "static long owner_cleanup_start_callback(",
        "static long owner_cleanup_orphan_callback(",
    );
    assert!(
        !sweep.contains("int retired = "),
        "START sweep must test retirement directly, not materialize it"
    );
    let orphans = source_between(
        &native,
        "static long owner_cleanup_orphan_callback(",
        "#endif",
    );
    assert!(
        orphans.contains("count(&context->ctl->abandoned_start);"),
        "orphan sweep must count per retired row"
    );
    assert!(
        !native.contains("return side ? -1 : 0;"),
        "remove tail must settle branchlessly"
    );
    assert!(
        native.contains("marker - 2 > OBJECT_DESCRIPTORS_COUNT - 2"),
        "marker range must fuse into one unsigned comparison"
    );
    assert!(
        native.contains("^ start_u64(start_value, OBJECT_CALL_START_IMAGE_OFF)"),
        "binding check must combine by xor"
    );
}

#[test]
fn object_kem_owned_pointer_and_guard_clearing_matrix() {
    owner_fixture::run_object_subcommand(
        "object_kem_owned_pointer_and_guard_clearing_matrix",
        "object custody KEM clearing matrix passed",
    );
}

// ENTRY-to-emission through the real native transaction: actual native
// START/side allocation, the actual shared KEM entry adapter on that
// owned row, the real required=1 side query, the shared return fill,
// the real tail emission boundary, and the real native retire. No
// hand-built row, no substitute predicate, no quiet drain: the bridge
// exposes native setup plus read-only inspection only, so phase is
// asserted, never repaired, between the production adapters. Covers
// healthy calls, finite no-read refusals, and loud-failure cleanup.
#[test]
fn object_kem_native_entry_to_emission_connected() {
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::object_capture::handle_status as hst;
    use p11scope_ebpf_common::object_flow::{
        adapter_fill_return, adapter_kem_entry, adapter_tail_fill,
    };
    use p11scope_ebpf_common::object_wire::{ObjectCallWire, ObjectStart, canonical_object_wire};
    use std::ffi::{CString, c_int, c_long, c_void};
    use std::mem::{offset_of, size_of};

    // Native key/seed layouts (task_owner.h static asserts pin the C
    // side; the bridge-reported sizes pin the match at runtime).
    #[repr(C)]
    struct OwnerStartKey {
        pid_tgid: u64,
        slot: u32,
        pad: u32,
    }
    #[repr(C)]
    struct CallStartSeed {
        ts_ns: u64,
        task_cookie: u64,
        exec_id: u64,
        object_required: u64,
    }
    assert_eq!(size_of::<OwnerStartKey>(), 16);
    assert_eq!(size_of::<CallStartSeed>(), 32);
    assert_eq!(size_of::<ObjectStart>(), 432);
    assert_eq!(offset_of!(ObjectStart, phase), 31);

    unsafe fn lookup(handle: *mut c_void, name: &str) -> *mut c_void {
        let symbol = CString::new(name).unwrap();
        let found = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
        assert!(!found.is_null(), "bridge dlsym {name}");
        found
    }

    #[derive(Clone, Copy)]
    struct Leg {
        encapsulate: bool,
        layout: LinuxLayout,
        template: Option<u64>,
        count: Option<u64>,
        arg6: Option<u64>,
        stack_cell: Result<u64, ()>,
        stack_pointer: u64,
        kem_wired: bool,
        output_non_null: bool,
        loud: bool,
        row_function: u32,
        retained: u64,
        return_reads: u32,
        return_status: u8,
    }
    // Healthy FULL calls, finite no-read refusals (P0, query shape,
    // template/length overlap, unreadable cell, invalid span), and
    // loud failures (wrapping arg-7 address, row/descriptor
    // mismatch) that keep ENTRY for the caller's loud cleanup.
    const LEGS: [Leg; 12] = [
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0x7000,
            return_reads: 1,
            return_status: hst::VALUE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Ilp32,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0x7000,
            return_reads: 1,
            return_status: hst::VALUE,
        },
        Leg {
            encapsulate: false,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(9),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 93,
            retained: 0x7000,
            return_reads: 1,
            return_status: hst::VALUE,
        },
        Leg {
            encapsulate: false,
            layout: LinuxLayout::Ilp32,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(9),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 93,
            retained: 0x7000,
            return_reads: 1,
            return_status: hst::VALUE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: false,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: false,
            loud: false,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x6FF0),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x7004),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: false,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(9),
            stack_cell: Err(()),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 93,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(u64::MAX),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: u64::MAX,
            return_reads: 0,
            return_status: hst::INVALID_SPAN,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: u64::MAX - 15,
            kem_wired: true,
            output_non_null: true,
            loud: true,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: true,
            row_function: 93,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
    ];

    for small in [false, true] {
        let directory = tempfile::tempdir().expect("native KEM bridge directory");
        let library = owner_fixture::compile_owner_bridge(directory.path(), "kem-bridge.so", small);
        let path = CString::new(library.to_str().unwrap()).unwrap();
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null(), "dlopen {}", library.display());
        // SAFETY: signatures match task_owner.h and the bridge exports.
        let bridge_reset: unsafe extern "C" fn() =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_reset")) };
        let bridge_pid: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_pid")) };
        let bridge_phase: unsafe extern "C" fn(*const c_void) -> u32 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_phase")) };
        let bridge_outstanding: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_outstanding")) };
        let bridge_poison: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_poison")) };
        let bridge_start_present: unsafe extern "C" fn(*const OwnerStartKey) -> c_int =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_start_present")) };
        let bridge_side_present: unsafe extern "C" fn(*const OwnerStartKey) -> c_int =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_side_present")) };
        let bridge_idle: unsafe extern "C" fn() -> c_int =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_idle")) };
        let bridge_object_start_size: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_object_start_size")) };
        let bridge_phase_offset: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_phase_offset")) };
        let bridge_key_size: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_key_size")) };
        let bridge_seed_size: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_seed_size")) };
        let owner_start_begin: unsafe extern "C" fn(
            *const OwnerStartKey,
            *const CallStartSeed,
        ) -> *mut c_void = unsafe { std::mem::transmute(lookup(handle, "p11_owner_start_begin")) };
        let object_side_get: unsafe extern "C" fn(*const OwnerStartKey, u32, u32) -> *mut c_void =
            unsafe { std::mem::transmute(lookup(handle, "p11_object_side_get")) };
        let owner_start_remove: unsafe extern "C" fn(*const OwnerStartKey, u32) -> c_long =
            unsafe { std::mem::transmute(lookup(handle, "p11_owner_start_remove")) };
        // The shared row/key/seed layouts match on both sides of the
        // bridge before any owned row is touched.
        assert_eq!(unsafe { bridge_object_start_size() }, 432);
        assert_eq!(unsafe { bridge_phase_offset() }, 31);
        assert_eq!(unsafe { bridge_key_size() }, 16);
        assert_eq!(unsafe { bridge_seed_size() }, 32);

        for (variant, leg) in LEGS.iter().enumerate() {
            let tag = format!("small={small} variant={variant}");
            let descriptor = if leg.encapsulate { 93u32 } else { 94u32 };
            let action = if leg.encapsulate { 13u8 } else { 14u8 };
            let row = canonical_object_wire(leg.row_function);
            unsafe { bridge_reset() };
            let key = OwnerStartKey {
                pid_tgid: unsafe { bridge_pid() },
                slot: 7,
                pad: 0,
            };
            let seed = CallStartSeed {
                ts_ns: 0x1357_9BDF_0246_8ACE,
                task_cookie: 0x1234_5678_9ABC_DEF0,
                exec_id: 0x2468_ACE0_1357_9BDF,
                object_required: u64::from(descriptor + 1),
            };
            // Real native START plus subordinate side allocation.
            let start = unsafe { owner_start_begin(&key, &seed) };
            assert!(!start.is_null(), "{tag}: native START alloc");
            let side = unsafe { object_side_get(&key, descriptor, 0) };
            assert!(!side.is_null(), "{tag}: native side row");
            assert_eq!(side as usize % 8, 0, "{tag}: row alignment");
            assert_eq!(unsafe { bridge_phase(side) }, 1, "{tag}: ENTRY phase");
            // The real required gate refuses ENTRY before the adapter runs.
            assert!(
                unsafe { object_side_get(&key, descriptor, 1) }.is_null(),
                "{tag}: required refuses ENTRY"
            );
            // Native binding intact before the adapter touches the row.
            let probe = unsafe { &*(side as *const ObjectStart) };
            assert_eq!(probe.descriptor_index, descriptor, "{tag}: binding index");
            assert_eq!(probe.action, action, "{tag}: binding action");
            assert_eq!(
                probe.image.task_cookie, seed.task_cookie,
                "{tag}: image cookie"
            );
            assert_eq!(probe.image.exec_id, seed.exec_id, "{tag}: image exec");
            assert_eq!(probe.entry_ns, seed.ts_ns, "{tag}: entry time");
            assert_eq!(probe.result_ptrs, [0, 0], "{tag}: no result yet");

            let table: [(u8, Option<u64>); 7] = [
                (2, Some(0x1111)),
                (3, leg.template),
                (4, leg.count),
                (5, Some(0x8000)),
                (6, leg.arg6),
                (7, None),
                (0, None),
            ];
            let mut entry_reads = Vec::new();
            let entry_ok = adapter_kem_entry(
                unsafe { Some(&mut *(side as *mut ObjectStart)) },
                descriptor,
                Some(&row),
                leg.layout,
                leg.stack_pointer,
                leg.kem_wired,
                leg.output_non_null,
                false,
                &mut |index| {
                    table
                        .iter()
                        .find_map(|slot| (slot.0 == index).then_some(slot.1).flatten())
                },
                p11scope_ebpf_common::FnReader(|address, _layout| {
                    entry_reads.push(address);
                    leg.stack_cell
                }),
            );
            if leg.loud {
                assert!(!entry_ok, "{tag}: loud entry refuses");
                assert!(entry_reads.is_empty(), "{tag}: loud entry reads nothing");
                // ENTRY kept for the caller's loud cleanup; the
                // required gate still refuses.
                assert_eq!(unsafe { bridge_phase(side) }, 1, "{tag}: ENTRY kept");
                assert!(
                    unsafe { object_side_get(&key, descriptor, 1) }.is_null(),
                    "{tag}: required still refuses"
                );
            } else {
                assert!(entry_ok, "{tag}: entry acquires");
                // Query shapes keep the input only and return before
                // the arg-7 read; P0 refuses before any acquisition.
                let query_only = leg.encapsulate && !leg.output_non_null;
                if leg.kem_wired && !query_only {
                    let arg7 = if leg.layout == LinuxLayout::Lp64 {
                        0x1010
                    } else {
                        0x1020
                    };
                    assert_eq!(entry_reads, vec![arg7], "{tag}: exactly the cell read");
                } else {
                    assert!(entry_reads.is_empty(), "{tag}: entry reads nothing");
                }
                // The real shared adapter advanced ENTRY to READY; the
                // harness only asserts phase, never writes it.
                assert_eq!(unsafe { bridge_phase(side) }, 2, "{tag}: READY phase");
                let required = unsafe { object_side_get(&key, descriptor, 1) };
                assert!(
                    !required.is_null() && required == side,
                    "{tag}: required admits READY"
                );
                let probe = unsafe { &*(side as *const ObjectStart) };
                assert_eq!(
                    probe.result_ptrs,
                    [leg.retained, 0],
                    "{tag}: retained result"
                );
                let mut fill_reads = 0u32;
                let fill_ok = adapter_fill_return(
                    unsafe { Some(&mut *(side as *mut ObjectStart)) },
                    descriptor,
                    Some(&row),
                    0,
                    leg.layout,
                    0,
                    0,
                    true,
                    p11scope_ebpf_common::FnReader(|address, _layout| {
                        fill_reads += 1;
                        assert_eq!(address, 0x7000, "{tag}: fill reads the cell");
                        Ok(0x777)
                    }),
                );
                assert!(fill_ok, "{tag}: return fill");
                assert_eq!(fill_reads, leg.return_reads, "{tag}: return reads");
                assert_eq!(unsafe { bridge_phase(side) }, 3, "{tag}: RETURNING phase");
                let probe = unsafe { &*(side as *const ObjectStart) };
                assert_eq!(
                    probe.result_statuses,
                    [leg.return_status, hst::ABSENT],
                    "{tag}: result status"
                );
                // Real tail emission boundary on the RETURNING row.
                let mut tail = ObjectCallWire::default();
                let tail_ok = unsafe {
                    adapter_tail_fill(
                        &mut tail,
                        Some(&*(side as *const ObjectStart)),
                        descriptor,
                        Some(&row),
                    )
                };
                assert!(tail_ok, "{tag}: tail emission");
                assert_eq!(tail.version, 1, "{tag}: tail version");
                assert_eq!(tail.bytes, 240, "{tag}: tail bytes");
                assert_eq!(tail.descriptor_index, descriptor, "{tag}: tail index");
                assert_eq!(tail.action, row.action, "{tag}: tail action");
                assert_eq!(tail.input_handles, probe.inputs, "{tag}: tail inputs");
                assert_eq!(
                    tail.input_status, probe.input_statuses,
                    "{tag}: tail input status"
                );
                assert_eq!(
                    tail.result_handles, probe.result_ptrs,
                    "{tag}: tail results"
                );
                assert_eq!(
                    tail.result_status, probe.result_statuses,
                    "{tag}: tail result status"
                );
            }
            // Real native retire: re-validates, scrubs, deletes.
            let removed = unsafe { owner_start_remove(&key, 1) };
            assert_eq!(removed, 0, "{tag}: native retire");
            assert_eq!(
                unsafe { bridge_start_present(&key) },
                0,
                "{tag}: START gone"
            );
            assert_eq!(unsafe { bridge_side_present(&key) }, 0, "{tag}: side gone");
            assert_eq!(unsafe { bridge_outstanding() }, 0, "{tag}: lease refunded");
            assert_eq!(unsafe { bridge_poison() }, 0, "{tag}: no poison");
            assert_eq!(unsafe { bridge_idle() }, 1, "{tag}: owner idle");
        }
        println!("native KEM ENTRY-to-emission connected: 12 legs on small={small}");
    }
}
