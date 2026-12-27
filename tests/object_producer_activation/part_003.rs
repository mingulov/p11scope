/// G02/E1: refused continuity performs zero result-handle reads. Healthy
/// twin reads the exact expected result once and retains the joined
/// stamps; every refusal (absent entry, straddled epoch/global/fault/
/// file-slot, missing VALID, each blocking flag) reads nothing, runs no
/// later adapter, leaves the tail zero and faults visibly. All fills run
/// through the production adapters, so neutering the production gate
/// fails this test.
#[test]
fn object_return_continuity_refuses_before_reads() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::capture;
    use p11scope_ebpf_common::object_capture::handle_status;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, ObjectCallWire};
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let row = harness_row(23, OBJECT_ACTION_CREATE, [5, ARG_NONE]);
        let healthy_side = || {
            let mut side = ready_side(23);
            side.result_ptrs = [0x10000, 0];
            side
        };
        // Healthy twin: one present result, CKR_OK, joined stamps.
        let target = adapter::FakeTarget::new(w);
        let target = std::cell::RefCell::new(target);
        target.borrow_mut().set_word(0x10000, 0x42);
        let (entry, ret) = clean_stamps();
        let outcome = run_production_return_arm(
            &target,
            layout,
            healthy_side(),
            &row,
            adapter::rv_ok(),
            &continuity_of(entry, ret),
            capture::MECHANISM_VALUE,
            0,
            true,
        );
        assert_eq!(
            target.borrow().log(),
            &[(adapter::READ_WORD, 0x10000, w)],
            "{layout:?} healthy twin must read the exact result once"
        );
        assert!(outcome.joined && outcome.filled && outcome.tailed && outcome.emitted);
        assert!(!outcome.base_emitted);
        assert_eq!(
            outcome.base_output_attempts, 0,
            "healthy 608 path copies no base"
        );
        assert_eq!(
            outcome.side.result_statuses,
            [handle_status::VALUE, handle_status::ABSENT]
        );
        assert_eq!(outcome.side.result_ptrs, [0x42, 0]);
        assert_eq!(outcome.side.phase, 3);
        assert_eq!(outcome.tail.result_handles, [0x42, 0]);
        assert_eq!(
            outcome.tail.result_status,
            [handle_status::VALUE, handle_status::ABSENT]
        );
        assert!(!outcome.fault_required, "healthy twin faults nothing");
        assert!(
            p11scope_ebpf_common::instance::stamp_joinable(entry, ret),
            "healthy twin retains the joined stamps"
        );
        // Failed reads are distinct from refused reads: a joined call
        // whose result word is unreadable attempts the read once and
        // carries UNREADABLE, never VALUE and never zero-read silence.
        // The finite failure still completes every stage.
        let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        target.borrow_mut().set_fail(0x10000);
        let (entry, ret) = clean_stamps();
        let outcome = run_production_return_arm(
            &target,
            layout,
            healthy_side(),
            &row,
            adapter::rv_ok(),
            &continuity_of(entry, ret),
            capture::MECHANISM_VALUE,
            0,
            true,
        );
        assert_eq!(
            target.borrow().log(),
            &[(adapter::READ_WORD, 0x10000, w)],
            "{layout:?} failed result word is attempted once"
        );
        assert!(outcome.joined && outcome.filled && outcome.tailed && outcome.emitted);
        assert_eq!(
            outcome.side.result_statuses,
            [handle_status::UNREADABLE, handle_status::ABSENT]
        );
        assert_eq!(outcome.side.result_ptrs, [0, 0]);
        // Ordinary accounting stays truthful: joined stamps with a
        // non-OK RV read nothing, keep the honest tail (unavailable
        // cells, never values) and fault nothing.
        let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        target.borrow_mut().set_word(0x10000, 0x42);
        let (entry, ret) = clean_stamps();
        let outcome = run_production_return_arm(
            &target,
            layout,
            healthy_side(),
            &row,
            7,
            &continuity_of(entry, ret),
            capture::MECHANISM_VALUE,
            0,
            true,
        );
        adapter::assert_no_target_reads(&target, &format!("{layout:?} result reads on RV 7"));
        assert!(outcome.joined && outcome.filled && outcome.tailed && outcome.emitted);
        assert_eq!(
            outcome.side.result_statuses,
            [handle_status::PROTOCOL_UNAVAILABLE, handle_status::ABSENT]
        );
        assert_eq!(
            outcome.tail.result_status,
            [handle_status::PROTOCOL_UNAVAILABLE, handle_status::ABSENT]
        );
        assert!(!outcome.fault_required, "non-OK RV faults nothing");
        // A failed native retirement faults even when every adapter
        // stage succeeded (the native half is executed by the G03 C
        // fixture; this input only threads its verdict).
        let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        target.borrow_mut().set_word(0x10000, 0x42);
        let (entry, ret) = clean_stamps();
        let outcome = run_production_return_arm(
            &target,
            layout,
            healthy_side(),
            &row,
            adapter::rv_ok(),
            &continuity_of(entry, ret),
            capture::MECHANISM_VALUE,
            0,
            false,
        );
        assert!(outcome.joined && outcome.filled && outcome.tailed && outcome.emitted);
        assert!(
            outcome.fault_required,
            "{layout:?} failed retirement faults visibly"
        );
        // Every refusal: zero reads, no later adapter, zero tail, the
        // retained pointers preserved, visible fault.
        for (name, entry, ret) in refused_stamp_pairs() {
            let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            target.borrow_mut().set_word(0x10000, 0x42);
            let outcome = run_production_return_arm(
                &target,
                layout,
                healthy_side(),
                &row,
                adapter::rv_ok(),
                &continuity_of(entry, ret),
                capture::MECHANISM_VALUE,
                0,
                true,
            );
            adapter::assert_no_target_reads(&target, &format!("{layout:?} result reads on {name}"));
            assert!(
                !outcome.joined && !outcome.filled && !outcome.tailed && !outcome.emitted,
                "{layout:?} {name}: refused continuity runs no adapter stage"
            );
            assert!(
                outcome.tail == ObjectCallWire::default(),
                "{layout:?} {name}: refused continuity leaves the tail zero"
            );
            assert_eq!(
                outcome.side.result_ptrs,
                [0x10000, 0],
                "{layout:?} {name}: refused continuity preserves retained pointers"
            );
            assert_eq!(outcome.side.phase, 2, "{layout:?} {name}: side stays READY");
            assert!(
                outcome.fault_required,
                "{layout:?} {name}: refused continuity faults visibly"
            );
            assert!(
                outcome.base_emitted,
                "{layout:?} {name}: retain one ordinary return"
            );
            assert_eq!(outcome.base_output_attempts, 1);

            let failed_retirement = run_production_return_arm(
                &target,
                layout,
                healthy_side(),
                &row,
                adapter::rv_ok(),
                &continuity_of(entry, ret),
                capture::MECHANISM_VALUE,
                0,
                false,
            );
            assert!(!failed_retirement.base_emitted);
            assert_eq!(failed_retirement.base_output_attempts, 0);
            adapter::assert_no_target_reads(&target, "failed retirement grants no object reads");
        }
    }
}

/// G02/E1: refused continuity performs zero Find reads: no count read,
/// no element reads, no reread. Healthy twin streams the exact
/// count/element/reread sequence through the production Find adapter;
/// every refusal reads nothing and streams no Find section.
#[test]
fn object_find_continuity_refuses_before_reads() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::capture;
    use p11scope_ebpf_common::object_capture::handle_status;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_FIND, ObjectCallWire};
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let row = harness_row(23, OBJECT_ACTION_FIND, [ARG_NONE, ARG_NONE]);
        let program_find = |target: &std::cell::RefCell<adapter::FakeTarget>| {
            let mut borrowed = target.borrow_mut();
            borrowed.set_word(0x21000, 2);
            borrowed.set_word(0x20000, 0x51);
            borrowed.set_word(0x20000 + w, 0x52);
        };
        let healthy_side = || {
            let mut side = ready_side(23);
            side.result_ptrs = [0x20000, 0];
            side.find_capacity = 8;
            side.find_count_ptr = 0x21000;
            side
        };
        // Healthy twin: count read, two elements, count reread.
        let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_find(&target);
        let (entry, ret) = clean_stamps();
        let outcome = run_production_return_arm(
            &target,
            layout,
            healthy_side(),
            &row,
            adapter::rv_ok(),
            &continuity_of(entry, ret),
            capture::MECHANISM_VALUE,
            0,
            true,
        );
        assert_eq!(
            target.borrow().log(),
            &[
                (adapter::READ_WORD, 0x21000, w),
                (adapter::READ_WORD, 0x20000, w),
                (adapter::READ_WORD, 0x20000 + w, w),
                (adapter::READ_WORD, 0x21000, w),
            ],
            "{layout:?} healthy Find twin must stream count, elements, reread"
        );
        assert!(outcome.joined && outcome.filled && outcome.tailed && outcome.emitted);
        assert_eq!(outcome.tail.find_valid, 1, "healthy Find twin validates");
        assert_eq!(outcome.tail.find_len, 2);
        assert_eq!(
            outcome.tail.find_status[..2],
            [handle_status::VALUE, handle_status::VALUE]
        );
        assert_eq!(outcome.tail.find_handles[..2], [0x51, 0x52]);
        assert_eq!(
            outcome.tail.result_status,
            [handle_status::PROTOCOL_UNAVAILABLE, handle_status::ABSENT],
            "{layout:?} Find result cell stays the constant unavailable cell"
        );
        assert!(!outcome.fault_required, "healthy Find twin faults nothing");
        // Ordinary accounting stays truthful: joined stamps with a
        // non-OK RV read neither count nor elements, validate nothing
        // and fault nothing, while every stage still completes.
        let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_find(&target);
        let (entry, ret) = clean_stamps();
        let outcome = run_production_return_arm(
            &target,
            layout,
            healthy_side(),
            &row,
            7,
            &continuity_of(entry, ret),
            capture::MECHANISM_VALUE,
            0,
            true,
        );
        adapter::assert_no_target_reads(&target, &format!("{layout:?} Find reads on RV 7"));
        assert!(outcome.joined && outcome.filled && outcome.tailed && outcome.emitted);
        assert_eq!(
            outcome.tail.find_valid, 0,
            "non-OK RV validates no Find batch"
        );
        assert!(!outcome.fault_required, "non-OK RV faults nothing");
        // Every refusal: the count word itself is unread.
        for (name, entry, ret) in refused_stamp_pairs() {
            let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            program_find(&target);
            let outcome = run_production_return_arm(
                &target,
                layout,
                healthy_side(),
                &row,
                adapter::rv_ok(),
                &continuity_of(entry, ret),
                capture::MECHANISM_VALUE,
                0,
                true,
            );
            adapter::assert_no_target_reads(&target, &format!("{layout:?} Find reads on {name}"));
            assert!(
                !outcome.joined && !outcome.filled && !outcome.tailed && !outcome.emitted,
                "{layout:?} {name}: refused continuity runs no adapter stage"
            );
            assert!(
                outcome.tail == ObjectCallWire::default(),
                "{layout:?} {name}: refused continuity leaves the tail zero"
            );
            assert!(
                outcome.fault_required,
                "{layout:?} {name}: refused continuity faults visibly"
            );
        }
    }
}

/// Fix round 1 mutation control for the G02 probe: the production gate
/// and adapter custody are load-bearing. Deleting `if !joined` from the
/// shared adapters, or substituting one stamp for the other in
/// `continuity_joins`, fails this test (verified by manual mutant during
/// the fix round). Refused custody reads nothing on every adapter.
#[test]
fn object_return_gate_and_custody_refuse_without_reads() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::capture;
    use p11scope_ebpf_common::object_flow::{
        adapter_derive_entry, adapter_emit_find, adapter_fill_return, adapter_tail_fill,
        continuity_joins,
    };
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_CREATE, OBJECT_ACTION_DERIVE, ObjectCallWire,
    };
    // The shared predicate joins clean stamps and refuses every
    // asymmetric pair.
    let (entry, ret) = clean_stamps();
    assert!(continuity_joins(&continuity_of(entry, ret)));
    for (name, entry, ret) in refused_stamp_pairs() {
        assert!(
            !continuity_joins(&continuity_of(entry, ret)),
            "{name} must not join"
        );
    }
    // Substituting the current stamp for the retained one would join the
    // absent-entry case: the predicate genuinely reads both fields, so a
    // substitution mutant fails the refusal asserts above.
    let (_, absent_entry, clean_ret) = refused_stamp_pairs()[0];
    assert!(continuity_joins(&continuity_of(clean_ret, clean_ret)));
    assert!(!continuity_joins(&continuity_of(absent_entry, clean_ret)));
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let row = harness_row(23, OBJECT_ACTION_CREATE, [5, ARG_NONE]);
        // `joined = false` refuses inside every reading adapter with
        // zero reads, however the adapter was reached.
        for gate in [true, false] {
            let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            target.borrow_mut().set_word(0x10000, 0x42);
            let mut side = ready_side(23);
            side.result_ptrs = [0x10000, 0];
            let (reader, _) = adapter::readers(&target);
            let filled = adapter_fill_return(
                Some(&mut side),
                23,
                Some(&row),
                adapter::rv_ok(),
                layout,
                capture::MECHANISM_VALUE,
                0,
                gate,
                reader,
            );
            assert_eq!(filled, gate, "{layout:?} fill follows the gate");
            if gate {
                assert_eq!(
                    target.borrow().log(),
                    &[(adapter::READ_WORD, 0x10000, w)],
                    "{layout:?} joined fill reads its result once"
                );
            } else {
                adapter::assert_no_target_reads(&target, &format!("{layout:?} gated fill"));
            }
            // Find emission follows the same gate.
            let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            target.borrow_mut().set_word(0x21000, 1);
            let mut side = ready_side(23);
            side.phase = 3;
            side.result_ptrs = [0x20000, 0];
            side.find_capacity = 8;
            side.find_count_ptr = 0x21000;
            let mut tail = ObjectCallWire::default();
            let (reader, _) = adapter::readers(&target);
            let emitted = unsafe {
                adapter_emit_find(
                    &mut tail as *mut _,
                    Some(&side),
                    23,
                    Some(&harness_row(
                        23,
                        p11scope_ebpf_common::object_wire::OBJECT_ACTION_FIND,
                        [ARG_NONE, ARG_NONE],
                    )),
                    layout,
                    adapter::rv_ok(),
                    gate,
                    reader,
                )
            };
            assert_eq!(emitted, gate, "{layout:?} Find emission follows the gate");
            if !gate {
                adapter::assert_no_target_reads(&target, &format!("{layout:?} gated Find"));
            }
        }
        // Custody failures refuse without reads: missing side, wrong
        // phase, missing or mismatched row, null tail.
        let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        target.borrow_mut().set_word(0x10000, 0x42);
        let mut side = ready_side(23);
        side.result_ptrs = [0x10000, 0];
        let (reader, _) = adapter::readers(&target);
        assert!(
            !adapter_fill_return(
                None,
                23,
                Some(&row),
                adapter::rv_ok(),
                layout,
                capture::MECHANISM_VALUE,
                0,
                true,
                reader,
            ),
            "{layout:?} missing side refuses the fill"
        );
        let mut wrong_phase = ready_side(23);
        wrong_phase.phase = 1;
        wrong_phase.result_ptrs = [0x10000, 0];
        let (reader, _) = adapter::readers(&target);
        assert!(
            !adapter_fill_return(
                Some(&mut wrong_phase),
                23,
                Some(&row),
                adapter::rv_ok(),
                layout,
                capture::MECHANISM_VALUE,
                0,
                true,
                reader,
            ),
            "{layout:?} non-READY phase refuses the fill"
        );
        let (reader, _) = adapter::readers(&target);
        assert!(
            !adapter_fill_return(
                Some(&mut side),
                23,
                None,
                adapter::rv_ok(),
                layout,
                capture::MECHANISM_VALUE,
                0,
                true,
                reader,
            ),
            "{layout:?} missing row refuses the fill"
        );
        let bad_row = harness_row(24, OBJECT_ACTION_CREATE, [5, ARG_NONE]);
        let (reader, _) = adapter::readers(&target);
        assert!(
            !adapter_fill_return(
                Some(&mut side),
                23,
                Some(&bad_row),
                adapter::rv_ok(),
                layout,
                capture::MECHANISM_VALUE,
                0,
                true,
                reader,
            ),
            "{layout:?} mismatched row refuses the fill"
        );
        let mut tail = ObjectCallWire::default();
        assert!(
            !unsafe { adapter_tail_fill(core::ptr::null_mut(), Some(&side), 23, Some(&row),) },
            "{layout:?} null tail refuses"
        );
        let (reader, _) = adapter::readers(&target);
        assert!(
            !unsafe {
                adapter_emit_find(
                    &mut tail as *mut _,
                    None,
                    23,
                    Some(&row),
                    layout,
                    adapter::rv_ok(),
                    true,
                    reader,
                )
            },
            "{layout:?} missing side refuses Find emission"
        );
        adapter::assert_no_target_reads(&target, &format!("{layout:?} custody refusals"));
        // The Derive adapter needs no continuity gate (entry runs before
        // any return stamp exists) but keeps its custody checks.
        let derive_row = harness_row(23, OBJECT_ACTION_DERIVE, [5, ARG_NONE]);
        let (reader, _) = adapter::readers(&target);
        let mut fetch = |_: u8| None;
        assert!(
            !adapter_derive_entry(None, 23, Some(&derive_row), layout, &mut fetch, reader),
            "{layout:?} missing side refuses Derive entry"
        );
        adapter::assert_no_target_reads(&target, &format!("{layout:?} Derive custody"));
    }
}

// H7-E4 production attribute paths (see `object_flow` seams). The tests
// below run the REAL shared protocol on each vector as the oracle (with
// independent literal expectations) and require the PRODUCTION path —
// same vectors, same readers — to match it cell for cell. RED while the
// production path is unwired (zero reads, zero cells); a budgeted E4
// implements the seams and flips these tests with no fixture change.

fn program_attr_slot(
    target: &std::cell::RefCell<adapter::FakeTarget>,
    base: u64,
    index: u64,
    w: u64,
    selector: u64,
    ptr: u64,
    len: u64,
) {
    let slot = base + index * 3 * w;
    let mut mem = target.borrow_mut();
    mem.set_word(slot, selector);
    mem.set_word(slot + w, ptr);
    mem.set_word(slot + 2 * w, len);
}

/// Program one eight-slot six-field template: class, key type, token,
/// value length, modulus bits and all three curves. Values live away
/// from the headers so no selected span aliases inspected headers.
fn program_six_field_template(
    target: &std::cell::RefCell<adapter::FakeTarget>,
    base: u64,
    values: u64,
    w: u64,
) {
    program_attr_slot(target, base, 0, w, 0x0000, values, w);
    target.borrow_mut().set_word(values, 3);
    program_attr_slot(target, base, 1, w, 0x0100, values + 0x10, w);
    target.borrow_mut().set_word(values + 0x10, 0x1f);
    program_attr_slot(target, base, 2, w, 0x0001, values + 0x20, 1);
    target.borrow_mut().set_bytes(values + 0x20, &[1]);
    program_attr_slot(target, base, 3, w, 0x0161, values + 0x30, w);
    target.borrow_mut().set_word(values + 0x30, 32);
    program_attr_slot(target, base, 4, w, 0x0121, values + 0x40, w);
    target.borrow_mut().set_word(values + 0x40, 2048);
    program_attr_slot(target, base, 5, w, 0x0180, values + 0x50, 10);
    target.borrow_mut().set_bytes(
        values + 0x50,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    );
    program_attr_slot(target, base, 6, w, 0x0180, values + 0x60, 7);
    target
        .borrow_mut()
        .set_bytes(values + 0x60, &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
    program_attr_slot(target, base, 7, w, 0x0180, values + 0x70, 7);
    target
        .borrow_mut()
        .set_bytes(values + 0x70, &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23]);
}

/// The values `program_six_field_template` places, as reads.
fn six_field_values(values: u64, w: u64) -> Vec<(u8, u64, u64)> {
    let word = adapter::READ_WORD;
    let bytes = adapter::READ_BYTES;
    [
        (word, 0x00, w),
        (word, 0x10, w),
        (bytes, 0x20, 1),
        (word, 0x30, w),
        (word, 0x40, w),
        (bytes, 0x50, 10),
        (bytes, 0x60, 7),
        (bytes, 0x70, 7),
    ]
    .map(|(kind, offset, len)| (kind, values + offset, len))
    .to_vec()
}

/// An inspected list from its leading cells: `(kind, status, value)`.
fn inspected_list(
    cells: &[(u8, u8, u16)],
) -> p11scope_ebpf_common::object_wire::ObjectAttributeListWire {
    use p11scope_ebpf_common::object_capture::attr_list_flag;
    use p11scope_ebpf_common::object_wire::{ObjectAttributeListWire, ObjectAttributeWire};
    let mut list = ObjectAttributeListWire {
        inspected: cells.len() as u8,
        flags: attr_list_flag::PRESENT,
        ..Default::default()
    };
    for (cell, &(kind, status, value)) in list.cells.iter_mut().zip(cells) {
        *cell = ObjectAttributeWire {
            kind,
            status,
            value,
        };
    }
    list
}

/// The list `program_six_field_template` must give: finite codes only.
fn six_field_list() -> p11scope_ebpf_common::object_wire::ObjectAttributeListWire {
    use p11scope_ebpf_common::object_capture::{attr_kind, attr_status};
    inspected_list(
        &[
            (attr_kind::CLASS, 3),
            (attr_kind::KEY_TYPE, 0x1f),
            (attr_kind::TOKEN, 1),
            (attr_kind::VALUE_LEN, 32),
            (attr_kind::MODULUS_BITS, 2048),
            (attr_kind::EC_PARAMS, 1),
            (attr_kind::EC_PARAMS, 2),
            (attr_kind::EC_PARAMS, 3),
        ]
        .map(|(kind, value)| (kind, attr_status::VALUE, value)),
    )
}
