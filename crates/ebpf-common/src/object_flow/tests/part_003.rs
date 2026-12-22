
// Duplicate, stale and lost KEM returns refuse with zero
// reads: a consumed (RETURNING) row, an unadvanced (ENTRY)
// row, a lost side, a mismatched descriptor and a foreign
// phase never reach the result reader. No read precedes any
// refusal.
#[test]
fn kem_return_duplicate_stale_and_custody_zero_reads() {
    use crate::object_capture::handle_status as hst;
    let row = kem_row(true);
    let descriptor = kem_descriptor(true);
    // The healthy route first: ENTRY -> READY -> one result
    // read -> RETURNING.
    let mut spy = KemSpy::new(
        [
            (2, Some(0x1111)),
            (3, Some(0x5000)),
            (4, Some(2)),
            (5, Some(0x8000)),
            (6, Some(0x6000)),
            (7, None),
            (0, None),
        ],
        Ok(0x7000),
    );
    let mut side = ObjectStart {
        phase: 1,
        ..ObjectStart::default()
    };
    assert!(spy.run(
        Some(&mut side),
        descriptor,
        Some(&row),
        LinuxLayout::Lp64,
        0x1000,
        true,
        true,
        false,
    ));
    assert_eq!(side.phase, 2);
    let reads = core::cell::Cell::new(0u32);
    let read = crate::FnReader(|address: u64, _layout: LinuxLayout| {
        reads.set(reads.get() + 1);
        assert_eq!(address, 0x7000);
        Ok(0x777)
    });
    assert!(adapter_fill_return(
        Some(&mut side),
        descriptor,
        Some(&row),
        0,
        LinuxLayout::Lp64,
        0,
        0,
        true,
        read,
    ));
    assert_eq!(reads.get(), 1);
    assert_eq!(side.result_statuses, [hst::VALUE, hst::ABSENT]);
    assert_eq!(side.phase, 3);
    // A duplicate return on the consumed row refuses.
    let read = crate::FnReader(|address: u64, _layout: LinuxLayout| {
        reads.set(reads.get() + 1);
        assert_eq!(address, 0x7000);
        Ok(0x777)
    });
    assert!(!adapter_fill_return(
        Some(&mut side),
        descriptor,
        Some(&row),
        0,
        LinuxLayout::Lp64,
        0,
        0,
        true,
        read,
    ));
    assert_eq!(reads.get(), 1, "duplicate return reads nothing");
    assert_eq!(side.phase, 3);
    // A stale return on an unadvanced ENTRY row refuses: the
    // row never reached READY (finding 1's pre-fix state).
    let mut stale = ObjectStart {
        phase: 1,
        ..ObjectStart::default()
    };
    stale.result_ptrs = [0x7000, 0];
    let read = crate::FnReader(|address: u64, _layout: LinuxLayout| {
        reads.set(reads.get() + 1);
        assert_eq!(address, 0x7000);
        Ok(0x777)
    });
    assert!(!adapter_fill_return(
        Some(&mut stale),
        descriptor,
        Some(&row),
        0,
        LinuxLayout::Lp64,
        0,
        0,
        true,
        read,
    ));
    assert_eq!(reads.get(), 1, "stale return reads nothing");
    // A lost side refuses.
    let read = crate::FnReader(|_: u64, _layout: LinuxLayout| {
        reads.set(reads.get() + 1);
        Ok(0x777)
    });
    assert!(!adapter_fill_return(
        None,
        descriptor,
        Some(&row),
        0,
        LinuxLayout::Lp64,
        0,
        0,
        true,
        read,
    ));
    assert_eq!(reads.get(), 1, "lost side reads nothing");
    // A mismatched descriptor refuses without reading.
    let mut side = ObjectStart {
        phase: 2,
        ..ObjectStart::default()
    };
    side.result_ptrs = [0x7000, 0];
    let read = crate::FnReader(|_: u64, _layout: LinuxLayout| {
        reads.set(reads.get() + 1);
        Ok(0x777)
    });
    assert!(!adapter_fill_return(
        Some(&mut side),
        descriptor,
        Some(&kem_row(false)),
        0,
        LinuxLayout::Lp64,
        0,
        0,
        true,
        read,
    ));
    assert_eq!(reads.get(), 1, "custody mismatch reads nothing");
    // A foreign phase refuses without reading.
    let mut side = ObjectStart {
        phase: 9,
        ..ObjectStart::default()
    };
    side.result_ptrs = [0x7000, 0];
    let read = crate::FnReader(|_: u64, _layout: LinuxLayout| {
        reads.set(reads.get() + 1);
        Ok(0x777)
    });
    assert!(!adapter_fill_return(
        Some(&mut side),
        descriptor,
        Some(&row),
        0,
        LinuxLayout::Lp64,
        0,
        0,
        true,
        read,
    ));
    assert_eq!(reads.get(), 1, "foreign phase reads nothing");
    // An unjoined return on a live READY row refuses before any
    // read: loss of continuity never advances the row. Both
    // families; the S1 verdict is irrelevant to the gate.
    for encapsulate in [true, false] {
        let lrow = kem_row(encapsulate);
        let ldescriptor = kem_descriptor(encapsulate);
        let mut lspy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut lside = ObjectStart {
            phase: 1,
            ..ObjectStart::default()
        };
        assert!(lspy.run(
            Some(&mut lside),
            ldescriptor,
            Some(&lrow),
            LinuxLayout::Lp64,
            0x1000,
            true,
            true,
            false,
        ));
        assert_eq!(lside.phase, 2);
        let lreads = core::cell::Cell::new(0u32);
        assert!(!adapter_fill_return(
            Some(&mut lside),
            ldescriptor,
            Some(&lrow),
            0,
            LinuxLayout::Lp64,
            0,
            0,
            false,
            crate::FnReader(|_: u64, _layout: LinuxLayout| {
                lreads.set(lreads.get() + 1);
                Ok(0x777)
            }),
        ));
        assert_eq!(lreads.get(), 0, "unjoined loss reads nothing");
        assert_eq!(lside.phase, 2, "unjoined loss advances nothing");
    }
    // Full-width boundary twins: the return read preserves full
    // words exactly (no truncation, no masking); over-wide words
    // on Ilp32 mark INVALID_SPAN with a zero word. The read itself
    // is attempted once in every leg.
    for (encapsulate, layout, word, status) in [
        (
            true,
            LinuxLayout::Lp64,
            0xFFFF_FFFF_FFFF_FFFFu64,
            hst::VALUE,
        ),
        (
            true,
            LinuxLayout::Lp64,
            0x8000_0000_0000_0000u64,
            hst::VALUE,
        ),
        (
            false,
            LinuxLayout::Lp64,
            0xFFFF_FFFF_FFFF_FFFFu64,
            hst::VALUE,
        ),
        (
            false,
            LinuxLayout::Lp64,
            0x8000_0000_0000_0000u64,
            hst::VALUE,
        ),
        (true, LinuxLayout::Ilp32, 0xFFFF_FFFFu64, hst::VALUE),
        (
            true,
            LinuxLayout::Ilp32,
            0x1_0000_0000u64,
            hst::INVALID_SPAN,
        ),
        (false, LinuxLayout::Ilp32, 0xFFFF_FFFFu64, hst::VALUE),
        (
            false,
            LinuxLayout::Ilp32,
            0x1_0000_0000u64,
            hst::INVALID_SPAN,
        ),
    ] {
        let brow = kem_row(encapsulate);
        let bdescriptor = kem_descriptor(encapsulate);
        let mut bspy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut bside = ObjectStart {
            phase: 1,
            ..ObjectStart::default()
        };
        assert!(bspy.run(
            Some(&mut bside),
            bdescriptor,
            Some(&brow),
            layout,
            0x1000,
            true,
            true,
            false,
        ));
        assert_eq!(bside.phase, 2);
        let breads = core::cell::Cell::new(0u32);
        assert!(adapter_fill_return(
            Some(&mut bside),
            bdescriptor,
            Some(&brow),
            0,
            layout,
            0,
            0,
            true,
            crate::FnReader(|address: u64, _layout: LinuxLayout| {
                breads.set(breads.get() + 1);
                assert_eq!(address, 0x7000);
                Ok(word)
            }),
        ));
        assert_eq!(breads.get(), 1, "boundary word read once");
        assert_eq!(
            bside.result_statuses,
            [status, hst::ABSENT],
            "boundary status"
        );
        assert_eq!(
            bside.result_ptrs,
            [if status == hst::VALUE { word } else { 0 }, 0],
            "boundary word preserved or zeroed"
        );
        assert_eq!(bside.phase, 3);
    }
}

/// Emission-tail custody gate: malformed custody refuses without
/// touching the tail; field values pass through verbatim for
/// downstream validation. Both KEM families; the tail carries no
/// find/requested sections for KEM rows.
#[test]
fn kem_tail_fill_refuses_malformed_custody() {
    use crate::object_capture::handle_status as hst;
    use crate::object_wire::ObjectCallWire;
    for encapsulate in [true, false] {
        let row = kem_row(encapsulate);
        let descriptor = kem_descriptor(encapsulate);
        let mut side = ObjectStart {
            phase: 3,
            descriptor_index: descriptor,
            layout: crate::object_wire::OBJECT_LAYOUT_LP64,
            action: row.action,
            inputs: [0x1111, 0],
            input_statuses: [hst::VALUE, hst::ABSENT],
            result_ptrs: [0x42, 0],
            result_statuses: [hst::VALUE, hst::ABSENT],
            ..ObjectStart::default()
        };
        // Healthy RETURNING side fills: header, handles and
        // statuses carried verbatim; KEM sections stay zero.
        let mut tail = ObjectCallWire::default();
        assert!(unsafe {
            adapter_tail_fill(&mut tail as *mut _, Some(&side), descriptor, Some(&row))
        });
        assert_eq!((tail.version, tail.bytes), (1, 240));
        assert_eq!(tail.descriptor_index, descriptor);
        assert_eq!(tail.action, row.action);
        assert_eq!(tail.input_handles, [0x1111, 0]);
        assert_eq!(tail.input_status, [hst::VALUE, hst::ABSENT]);
        assert_eq!(tail.result_handles, [0x42, 0]);
        assert_eq!(tail.result_status, [hst::VALUE, hst::ABSENT]);
        assert_eq!(tail.find_handles, [0; 8]);
        assert_eq!(tail.find_len, 0);
        // Malformed custody refuses; the tail stays untouched.
        for phase in [1u8, 2, 9] {
            side.phase = phase;
            let mut refused = ObjectCallWire::default();
            assert!(!unsafe {
                adapter_tail_fill(&mut refused as *mut _, Some(&side), descriptor, Some(&row))
            });
            assert_eq!(refused.version, 0, "phase {phase} writes nothing");
        }
        side.phase = 3;
        let mut refused = ObjectCallWire::default();
        assert!(!unsafe {
            adapter_tail_fill(&mut refused as *mut _, None, descriptor, Some(&row))
        });
        assert_eq!(refused.version, 0, "lost side writes nothing");
        assert!(!unsafe {
            adapter_tail_fill(core::ptr::null_mut(), Some(&side), descriptor, Some(&row))
        });
        let mut refused = ObjectCallWire::default();
        assert!(!unsafe {
            adapter_tail_fill(
                &mut refused as *mut _,
                Some(&side),
                descriptor + 1,
                Some(&row),
            )
        });
        assert_eq!(refused.version, 0, "descriptor mismatch writes nothing");
        let mut refused = ObjectCallWire::default();
        assert!(!unsafe {
            adapter_tail_fill(&mut refused as *mut _, Some(&side), descriptor, None)
        });
        assert_eq!(refused.version, 0, "missing row writes nothing");
        let mut refused = ObjectCallWire::default();
        assert!(!unsafe {
            adapter_tail_fill(
                &mut refused as *mut _,
                Some(&side),
                descriptor,
                Some(&kem_row(!encapsulate)),
            )
        });
        assert_eq!(refused.version, 0, "sibling-family row writes nothing");
    }
}

/// P0-only ship vehicle: the default build wires FULL object
/// attribute capture. Only the `stub-object-attributes` BPF build
/// shuts the gate; its qualification is the P0 artifact contract
/// plus the live 1M-kernel load, never this host suite. Gated
/// out of P0 builds so the feature-selected cell compiles and
/// runs its actual-constant and finite controls.
#[test]
#[cfg(not(feature = "stub-object-attributes"))]
fn default_build_wires_attribute_capture() {
    const {
        assert!(
            ATTRIBUTE_CAPTURE_WIRED,
            "default build must wire FULL attribute capture"
        );
        assert!(
            !cfg!(feature = "stub-object-attributes"),
            "host tests never run stubbed"
        );
    }
}

fn recorded_stamp() -> crate::InstanceStamp {
    crate::InstanceStamp {
        epoch: 7,
        global: 3,
        fault: 1,
        file_slot_plus1: 5,
        flags: instance::STAMP_VALID,
    }
}

fn continuity_of(entry: crate::InstanceStamp, ret: crate::InstanceStamp) -> InstanceContinuity {
    InstanceContinuity {
        entry_ip: 0x1000,
        entry_stamp: entry,
        return_stamp: ret,
    }
}

/// Healthy twin: a joined call never bumps; a genuine straddle
/// (recorded entry, moved return) and an unrecorded entry on an
/// ACTIVE system (per-call failure: exec race, LRU eviction) always
/// bump, on every coverage state.
#[test]
fn joined_and_straddle_join_refusal_accounting() {
    let recorded = recorded_stamp();
    let moved = crate::InstanceStamp {
        epoch: 8,
        ..recorded
    };
    let blank = crate::InstanceStamp::default();
    assert!(instance::stamp_joinable(recorded, recorded));
    assert!(!instance::stamp_joinable(recorded, moved));
    for coverage in [
        instance::COVERAGE_DISABLED,
        instance::COVERAGE_ENABLED,
        instance::COVERAGE_FAILED,
        u64::MAX,
    ] {
        assert!(
            !join_refusal_bump(&continuity_of(recorded, recorded), coverage),
            "joined call is silent on coverage {coverage}"
        );
        assert!(
            join_refusal_bump(&continuity_of(recorded, moved), coverage),
            "genuine straddle bumps on coverage {coverage}"
        );
    }
    assert!(
        join_refusal_bump(&continuity_of(blank, recorded), instance::COVERAGE_ENABLED),
        "unrecorded entry on an active system bumps"
    );
}

/// Failure twin: an unrecorded entry with coverage never-active
/// (LTO-unverifiable kernels: every vng guest) stays silent, while a
/// mid-run failure and an unreadable cell stay fail-closed (bump).
#[test]
fn never_active_coverage_silences_unstamped_join_refusal() {
    let recorded = recorded_stamp();
    let blank = crate::InstanceStamp::default();
    assert!(
        !join_refusal_bump(&continuity_of(blank, recorded), instance::COVERAGE_DISABLED),
        "unstamped refusal with never-active coverage stays silent"
    );
    assert!(
        join_refusal_bump(&continuity_of(blank, recorded), instance::COVERAGE_FAILED),
        "unstamped refusal after a mid-run failure bumps"
    );
    assert!(
        join_refusal_bump(&continuity_of(blank, recorded), u64::MAX),
        "unstamped refusal with an unreadable cell bumps"
    );
}

/// Healthy twin (trace-cgroup): a refused join on a RETIRED start is
/// a matched return with withheld object detail, never a return
/// without a recorded start. With a counting predicate it reports a
/// semantic capture failure; with a silent predicate (never-active
/// continuity) it reports nothing. Neither bumps unmatched.
#[test]
fn retired_refused_join_reports_semantic_or_silent_never_unmatched() {
    use super::{refused_join_accounting, RefusedBaseOutcome};
    for outcome in [
        RefusedBaseOutcome::Emitted,
        RefusedBaseOutcome::OutputFailed,
    ] {
        assert_eq!(
            refused_join_accounting(outcome, true),
            (false, true),
            "retired+counting reports semantic, not unmatched: {outcome:?}"
        );
        assert_eq!(
            refused_join_accounting(outcome, false),
            (false, false),
            "retired+silent stays silent: {outcome:?}"
        );
    }
}

/// Failure twin (trace-cgroup): a failed START retirement is genuinely
/// a return without a recorded start and always bumps unmatched, on
/// every predicate. Ring loss stays OutputFailed-only in the caller.
#[test]
fn failed_retirement_always_reports_unmatched() {
    use super::{refused_join_accounting, RefusedBaseOutcome};
    for predicate in [false, true] {
        assert_eq!(
            refused_join_accounting(RefusedBaseOutcome::RetirementFailed, predicate),
            (true, false),
            "failed retirement bumps unmatched on predicate {predicate}"
        );
    }
}

// ------------------------------------------------------------------
// Length-evidence adapters (v0.8.0 keymeta Task 2, spec §5.1/§8.2).
// ------------------------------------------------------------------

use crate::evidence_table::{LENGTH_CAPACITY_MAX, LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR};
use crate::object_capture::{CKR_BUFFER_TOO_SMALL, CKR_OK, CKR_PENDING};
use crate::object_wire::{OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64};

/// Scripted entry-argument table plus fetch/read spies for the length
/// adapters. `word` scripts the single target-word read each phase
/// performs at most (entry capacity, return value); `reads` logs every
/// read address in order, `fetches` every argument fetch.
struct LengthSpy {
    args: [(u8, Option<u64>); 7],
    fetches: Vec<u8>,
    reads: Vec<u64>,
    word: Result<u64, ()>,
}

impl LengthSpy {
    fn new(args: [(u8, Option<u64>); 7], word: Result<u64, ()>) -> Self {
        Self {
            args,
            fetches: Vec::new(),
            reads: Vec::new(),
            word,
        }
    }

    fn run_entry(
        &mut self,
        out: &mut EvidenceStart,
        descriptor: u32,
        layout: LinuxLayout,
        start_ts_ns: u64,
    ) -> bool {
        let args = &self.args;
        let word = self.word;
        let fetches = &mut self.fetches;
        let reads = &mut self.reads;
        let mut fetch = |index: u8| {
            fetches.push(index);
            args.iter()
                .find(|(slot, _)| *slot == index)
                .and_then(|(_, value)| *value)
        };
        let reader = crate::FnReader(|address: u64, _layout: LinuxLayout| {
            reads.push(address);
            word
        });
        adapter_length_entry(out, descriptor, layout, start_ts_ns, &mut fetch, reader)
    }

    fn run_return(
        &mut self,
        evidence: &EvidenceStart,
        start_ts_ns: Option<u64>,
        rv: u64,
        layout: LinuxLayout,
        joined: bool,
    ) -> LengthReturnVerdict {
        let reads = &mut self.reads;
        let word = self.word;
        let reader = crate::FnReader(|address: u64, _layout: LinuxLayout| {
            reads.push(address);
            word
        });
        adapter_length_return(evidence, start_ts_ns, rv, layout, joined, reader)
    }
}

fn length_args(pairs: &[(u8, Option<u64>)]) -> [(u8, Option<u64>); 7] {
    let mut args = [
        (0, None),
        (1, None),
        (2, None),
        (3, None),
        (4, None),
        (5, None),
        (6, None),
    ];
    for (index, value) in pairs {
        args[*index as usize] = (*index, *value);
    }
    args
}

fn length_function_ordinal(name: &str) -> u32 {
    (0..crate::MAX_DESCRIPTORS)
        .find(|index| pkcs11_module::function_name(*index as usize) == Some(name))
        .expect("the frozen catalog contains the length function")
}

fn length_descriptor(name: &str) -> u32 {
    length_function_ordinal(name) + 1
}

fn layout_code(layout: LinuxLayout) -> u8 {
    match layout {
        LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
        LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
    }
}

/// Whole-row zero assertion without `Debug` (stash rows hold target
/// words and deliberately lack it, like the other stash rows):
/// fieldwise equality with the default row.
fn assert_evidence_zeroed(out: &EvidenceStart, context: &str) {
    assert_eq!(out.ev_cell, 0, "{context}: cell");
    assert_eq!(out.ev_ts_ns, 0, "{context}: stamp");
    assert_eq!(out.ev_kind, 0, "{context}: kind");
    assert_eq!(out.ev_layout, 0, "{context}: layout");
    assert_eq!(out.ev_flags, 0, "{context}: flags");
    assert_eq!(out.reserved, [0; 12], "{context}: reserved");
}

/// Every S-shape (LP64 + ia32): a disjoint cell with an admitted
/// capacity retains (one capacity read at the cell), stamping the
/// cell pointer, the START timestamp and the S kind. The heap-buffer/
/// stack-word layout (cell above the buffer, the NSS and
/// pkcs11-provider shape) is the accepted control.
#[test]
fn length_entry_accepts_s_cell_shapes() {
    let shapes = [
        ("C_Sign", 4, 3),
        ("C_SignRecover", 4, 3),
        ("C_SignFinal", 2, 1),
        ("C_Encrypt", 4, 3),
        ("C_WrapKey", 5, 4),
        ("C_EncapsulateKey", 6, 5),
    ];
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for (name, cell_arg, base_arg) in shapes {
            let cell = 0x20_0000u64;
            let base = 0x10_0000u64;
            let capacity = 256u64;
            let mut spy = LengthSpy::new(
                length_args(&[(cell_arg, Some(cell)), (base_arg, Some(base))]),
                Ok(capacity),
            );
            let mut out = EvidenceStart::default();
            assert!(
                spy.run_entry(&mut out, length_descriptor(name), layout, 0x3030,),
                "{name} {layout:?}: disjoint cell retains"
            );
            assert_eq!(out.ev_cell, cell, "{name} {layout:?}: retained cell");
            assert_eq!(out.ev_ts_ns, 0x3030, "{name} {layout:?}: START stamp");
            assert_eq!(out.ev_kind, LENGTH_KIND_SCELL, "{name} {layout:?}: S kind");
            assert_eq!(
                out.ev_layout,
                layout_code(layout),
                "{name} {layout:?}: layout"
            );
            assert_eq!(
                spy.reads.as_slice(),
                &[cell],
                "{name} {layout:?}: one capacity read"
            );
            // The below-buffer layout is equally disjoint and retains.
            let mut spy = LengthSpy::new(
                length_args(&[(cell_arg, Some(base - 0x1000)), (base_arg, Some(base))]),
                Ok(capacity),
            );
            let mut out = EvidenceStart::default();
            assert!(
                spy.run_entry(&mut out, length_descriptor(name), layout, 0x3030),
                "{name} {layout:?}: below-buffer cell retains"
            );
        }
    }
}

/// Every V-shape (LP64 + ia32): the scalar snapshots with no
/// dereference and no read, stamping the snapshot and the V kind.
#[test]
fn length_entry_accepts_v_scalar_shapes() {
    let shapes = [
        ("C_Verify", 4, 256u64),
        ("C_VerifyFinal", 2, 64u64),
        ("C_Decrypt", 2, 256u64),
        ("C_UnwrapKey", 4, 296u64),
        ("C_DecapsulateKey", 6, 1088u64),
    ];
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for (name, scalar_arg, scalar) in shapes {
            let mut spy = LengthSpy::new(length_args(&[(scalar_arg, Some(scalar))]), Err(()));
            let mut out = EvidenceStart::default();
            assert!(
                spy.run_entry(&mut out, length_descriptor(name), layout, 0x4040,),
                "{name} {layout:?}: scalar snapshots"
            );
            assert_eq!(out.ev_cell, scalar, "{name} {layout:?}: snapshot held");
            assert_eq!(out.ev_ts_ns, 0x4040, "{name} {layout:?}: START stamp");
            assert_eq!(
                out.ev_kind, LENGTH_KIND_VSCALAR,
                "{name} {layout:?}: V kind"
            );
            assert_eq!(
                out.ev_layout,
                layout_code(layout),
                "{name} {layout:?}: layout"
            );
            assert!(
                spy.reads.is_empty(),
                "{name} {layout:?}: V snapshots read nothing"
            );
        }
    }
}

/// Length relay, end to end on the pure seam: a relay outer
/// (`C_VerifySignature`, `C_VerifySignatureFinal`) opens a pending
/// row with no fetch and no read; the suppressed nested inner's
/// own V-snapshot (`C_Verify` arg 4, `C_VerifyFinal` arg 2) fills
/// it once; the outer's return resolves the relayed value on
/// CKR_OK through the ordinary return adapter. A pending row
/// stays base-form and resolves unavailable if ever adapted.
#[test]
fn length_relay_opens_fills_once_and_resolves() {
    let pairs = [
        ("C_VerifySignature", "C_Verify", 4u8),
        ("C_VerifySignatureFinal", "C_VerifyFinal", 2u8),
    ];
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for (outer, inner, scalar_arg) in pairs {
            let context = alloc::format!("{outer}<-{inner} {layout:?}");
            let mut row = EvidenceStart::default();
            assert!(
                relay_pending_row(&mut row, length_descriptor(outer), layout, 0x5150),
                "{context}: pending row opens"
            );
            assert_eq!(row.ev_cell, 0, "{context}: no value yet");
            assert_eq!(row.ev_kind, 0, "{context}: no kind yet");
            assert_eq!(row.ev_ts_ns, 0x5150, "{context}: START stamp");
            assert_eq!(row.ev_layout, layout_code(layout), "{context}: layout");
            assert_eq!(row.ev_flags, EV_FLAG_RELAY_PENDING, "{context}: pending");
            assert_eq!(row.reserved, [0; 12], "{context}: reserved");
            assert!(!relay_row_relayed(&row), "{context}: pending is base form");
            assert_eq!(
                adapter_length_return(
                    &row,
                    Some(0x5150),
                    CKR_OK,
                    layout,
                    true,
                    crate::FnReader(|_: u64, _: LinuxLayout| -> Result<u64, ()> {
                        panic!("no read")
                    })
                ),
                LengthReturnVerdict::Unavailable,
                "{context}: a pending row never yields a value"
            );
            // The inner's own entry evidence, bound to the
            // outer's stamp (the relay passes the row's stamp).
            let mut spy = LengthSpy::new(length_args(&[(scalar_arg, Some(256))]), Err(()));
            let mut first = EvidenceStart::default();
            assert!(spy.run_entry(&mut first, length_descriptor(inner), layout, row.ev_ts_ns));
            assert!(relay_fill(&mut row, &first), "{context}: first inner fills");
            assert!(relay_row_relayed(&row), "{context}: relayed is length form");
            assert_eq!(row.ev_cell, 256, "{context}: relayed value");
            assert_eq!(row.ev_kind, LENGTH_KIND_VSCALAR, "{context}: V kind");
            assert_eq!(row.ev_flags, EV_FLAG_RELAYED, "{context}: relayed");
            // First inner wins: a second nested inner never
            // overwrites the relayed value.
            let mut second = first;
            second.ev_cell = 512;
            assert!(
                !relay_fill(&mut row, &second),
                "{context}: second inner refused"
            );
            assert_eq!(row.ev_cell, 256, "{context}: first value kept");
            assert!(spy.reads.is_empty(), "{context}: no target read");
            let mut reader_spy = LengthSpy::new(length_args(&[]), Err(()));
            assert_eq!(
                reader_spy.run_return(&row, Some(0x5150), CKR_OK, layout, true),
                LengthReturnVerdict::Value(256),
                "{context}: OK return resolves the relayed value"
            );
            assert_eq!(
                reader_spy.run_return(
                    &row,
                    Some(0x5150),
                    crate::object_flow::CKR_SIGNATURE_INVALID,
                    layout,
                    true
                ),
                LengthReturnVerdict::Unavailable,
                "{context}: a failed verify carries no length"
            );
            assert_eq!(
                reader_spy.run_return(&row, Some(0x5151), CKR_OK, layout, true),
                LengthReturnVerdict::StashMismatch,
                "{context}: another START's stamp mismatches"
            );
            assert!(
                reader_spy.reads.is_empty(),
                "{context}: V resolves without reads"
            );
        }
    }
}
