/// Wired production attribute transport (H7-E4): entry-inspected
/// request pairs emit as inspected lists, while authorized-but-refused
/// pairs (failed argument acquisition, refused Derive) keep the honest
/// UNINSPECTED marking with zero cells, zero inspected count and zero
/// target reads. Absent pairs stay all-zero. The G05 six-field test
/// owns cell-level equality; this test owns the marking level
/// plus the failure twins that keep the transport honest.
#[test]
fn object_attributes_wired_marking_is_production() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::object_capture::{attr_list_flag, object_flag};
    use p11scope_ebpf_common::object_flow::{
        adapter_attributes_entry, adapter_emit_get_attributes, adapter_tail_fill,
    };
    use p11scope_ebpf_common::object_wire::{
        GET_ENTRY_UNINSPECTED, OBJECT_ACTION_CREATE, OBJECT_ACTION_DERIVE, OBJECT_ACTION_GET,
        OBJECT_DERIVE_SHA256, OBJECT_DERIVE_UNAVAILABLE, OBJECT_GUARD_SCALAR_DERIVE,
        OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64, ObjectAttributeListWire, ObjectCallWire,
    };
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let side_layout = if layout == LinuxLayout::Lp64 {
            OBJECT_LAYOUT_LP64
        } else {
            OBJECT_LAYOUT_ILP32
        };
        // Healthy creation: the full production path emits pair zero
        // as an inspected eight-slot list (present, no uninspected
        // marking) while the absent pair stays all-zero.
        let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&target, 0x40000, 0x50000, w);
        let (_, tail) = run_production_request_path(
            &target,
            layout,
            OBJECT_ACTION_CREATE,
            [(0x40000, 8), (0, 0)],
            [2, 3, ARG_NONE, ARG_NONE],
        );
        assert_eq!(tail.requested[0].inspected, 8);
        assert_eq!(
            tail.requested[0].flags & attr_list_flag::UNINSPECTED,
            0,
            "{layout:?} inspected pair carries no uninspected marking"
        );
        assert_eq!(
            tail.requested[0].flags & attr_list_flag::PRESENT,
            attr_list_flag::PRESENT,
            "{layout:?} inspected pair carries the present bit"
        );
        assert!(
            tail.requested[1] == ObjectAttributeListWire::default(),
            "{layout:?} absent pair stays all-zero"
        );
        // Failed argument acquisition: the adapter marks the present
        // pair honestly, books the read failure, reads nothing and
        // emits the marked-only list through the production tail.
        let fail_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&fail_target, 0x40000, 0x50000, w);
        let mut row = harness_row(23, OBJECT_ACTION_CREATE, [5, ARG_NONE]);
        row.template_args = [2, 3, ARG_NONE, ARG_NONE];
        let mut side = p11scope_ebpf_common::object_wire::ObjectStart {
            descriptor_index: 23,
            layout: side_layout,
            ..Default::default()
        };
        let mut fetches = 0u32;
        let mut fetch_arg = |_: u8| {
            fetches += 1;
            None
        };
        let (reader, bytes) = adapter::readers(&fail_target);
        assert!(
            adapter_attributes_entry(
                Some(&mut side),
                23,
                Some(&row),
                layout,
                &mut fetch_arg,
                reader,
                bytes,
            ),
            "{layout:?} acquisition failure is not custody failure"
        );
        assert_eq!(
            fetches, 2,
            "{layout:?} both present arguments are attempted before refusal"
        );
        adapter::assert_no_target_reads(&fail_target, &format!("{layout:?} acquisition refusal"));
        assert_eq!(
            side.requested[0].flags,
            attr_list_flag::UNINSPECTED,
            "{layout:?} failed acquisition marks the present pair"
        );
        assert_eq!(side.requested[0].inspected, 0);
        assert!(
            side.requested[0].cells == [ObjectAttributeListWire::default().cells[0]; 8],
            "{layout:?} failed acquisition keeps zero cells"
        );
        assert_eq!(
            side.flags & object_flag::ARG_READ_FAILURE as u16,
            object_flag::ARG_READ_FAILURE as u16,
            "{layout:?} failed acquisition books the read failure"
        );
        side.phase = 3;
        let mut tail = ObjectCallWire::default();
        assert!(
            unsafe { adapter_tail_fill(&mut tail as *mut _, Some(&side), 23, Some(&row)) },
            "{layout:?} production tail fills"
        );
        assert!(
            tail.requested[0]
                == ObjectAttributeListWire {
                    flags: attr_list_flag::UNINSPECTED,
                    ..ObjectAttributeListWire::default()
                },
            "{layout:?} failed acquisition emits the marked-only list"
        );
        // Refused Derive authorizes no template access: no fetch, no
        // read, no flag — the present pair keeps the honest marking
        // (the unavailable derive code tells the refusal story).
        let derive_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&derive_target, 0x40000, 0x50000, w);
        let mut derive_row = harness_row(23, OBJECT_ACTION_DERIVE, [5, ARG_NONE]);
        derive_row.template_args = [3, 4, ARG_NONE, ARG_NONE];
        derive_row.guard = OBJECT_GUARD_SCALAR_DERIVE;
        let mut derive_side = p11scope_ebpf_common::object_wire::ObjectStart {
            descriptor_index: 23,
            layout: side_layout,
            derive: OBJECT_DERIVE_UNAVAILABLE,
            ..Default::default()
        };
        let mut derive_fetches = 0u32;
        let mut derive_fetch = |_: u8| {
            derive_fetches += 1;
            None
        };
        let (reader, bytes) = adapter::readers(&derive_target);
        assert!(
            adapter_attributes_entry(
                Some(&mut derive_side),
                23,
                Some(&derive_row),
                layout,
                &mut derive_fetch,
                reader,
                bytes,
            ),
            "{layout:?} refused Derive is not custody failure"
        );
        assert_eq!(
            derive_fetches, 0,
            "{layout:?} refused Derive acquires zero arguments"
        );
        adapter::assert_no_target_reads(&derive_target, &format!("{layout:?} refused Derive"));
        assert_eq!(
            derive_side.flags, 0,
            "{layout:?} refused Derive sets no flag"
        );
        assert_eq!(
            derive_side.requested[0].flags,
            attr_list_flag::UNINSPECTED,
            "{layout:?} refused Derive marks its present pair"
        );
        derive_side.phase = 3;
        let mut tail = ObjectCallWire::default();
        assert!(
            unsafe {
                adapter_tail_fill(
                    &mut tail as *mut _,
                    Some(&derive_side),
                    23,
                    Some(&derive_row),
                )
            },
            "{layout:?} production tail fills"
        );
        assert_eq!(
            tail.requested[0].flags,
            attr_list_flag::UNINSPECTED,
            "{layout:?} refused Derive emits the marked-only list"
        );
        // Accepted Derive (evidence retained by the Derive adapter
        // earlier in the entry chain) inspects through the same
        // creation protocol.
        let expected = six_field_list();
        let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&prod_target, 0x40000, 0x50000, w);
        let mut accepted_side = p11scope_ebpf_common::object_wire::ObjectStart {
            descriptor_index: 23,
            layout: side_layout,
            derive: OBJECT_DERIVE_SHA256,
            ..Default::default()
        };
        let mut accepted_fetches = 0u32;
        let mut accepted_fetch = |arg: u8| {
            accepted_fetches += 1;
            match arg {
                3 => Some(0x40000),
                4 => Some(8),
                _ => None,
            }
        };
        let (reader, bytes) = adapter::readers(&prod_target);
        assert!(
            adapter_attributes_entry(
                Some(&mut accepted_side),
                23,
                Some(&derive_row),
                layout,
                &mut accepted_fetch,
                reader,
                bytes,
            ),
            "{layout:?} accepted Derive inspects"
        );
        assert_eq!(
            accepted_fetches, 2,
            "{layout:?} accepted Derive acquires its pair once"
        );
        assert_reads_within(
            &prod_target,
            w,
            &[(0x40000, 8)],
            &six_field_values(0x50000, w),
            &format!("{layout:?} accepted-Derive inspection"),
        );
        assert!(
            accepted_side.requested[0] == expected,
            "{layout:?} accepted Derive stores the inspected list"
        );
        // Failed Get acquisition: retention stays zero, the private
        // uninspected bit plus the read failure are booked, and the
        // production emission keeps the marked-only list with zero
        // reads.
        let get_fail_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&get_fail_target, 0x40000, 0x50000, w);
        let mut get_row = harness_row(23, OBJECT_ACTION_GET, [ARG_NONE, ARG_NONE]);
        get_row.template_args = [2, 3, ARG_NONE, ARG_NONE];
        let mut get_side = p11scope_ebpf_common::object_wire::ObjectStart {
            descriptor_index: 23,
            layout: side_layout,
            ..Default::default()
        };
        let mut get_fetches = 0u32;
        let mut get_fetch = |_: u8| {
            get_fetches += 1;
            None
        };
        let (reader, bytes) = adapter::readers(&get_fail_target);
        assert!(
            adapter_attributes_entry(
                Some(&mut get_side),
                23,
                Some(&get_row),
                layout,
                &mut get_fetch,
                reader,
                bytes,
            ),
            "{layout:?} Get acquisition failure is not custody failure"
        );
        assert_eq!(get_fetches, 2, "{layout:?} Get attempts both arguments");
        adapter::assert_no_target_reads(
            &get_fail_target,
            &format!("{layout:?} Get acquisition refusal"),
        );
        assert_eq!(get_side.get_template_base, 0);
        assert_eq!(get_side.get_inspected, 0);
        assert_eq!(
            get_side.flags & (object_flag::ARG_READ_FAILURE as u16 | GET_ENTRY_UNINSPECTED),
            object_flag::ARG_READ_FAILURE as u16 | GET_ENTRY_UNINSPECTED,
            "{layout:?} Get acquisition failure books read failure plus uninspected"
        );
        get_side.phase = 3;
        let mut tail = ObjectCallWire::default();
        assert!(
            unsafe { adapter_tail_fill(&mut tail as *mut _, Some(&get_side), 23, Some(&get_row)) },
            "{layout:?} production Get tail fills"
        );
        let (reader, bytes) = adapter::readers(&get_fail_target);
        assert!(
            unsafe {
                adapter_emit_get_attributes(
                    &mut tail as *mut _,
                    Some(&get_side),
                    23,
                    Some(&get_row),
                    layout,
                    adapter::rv_ok(),
                    true,
                    reader,
                    bytes,
                )
            },
            "{layout:?} Get emission accepts after acquisition failure"
        );
        assert!(
            tail.result_attributes
                == ObjectAttributeListWire {
                    flags: attr_list_flag::UNINSPECTED,
                    ..ObjectAttributeListWire::default()
                },
            "{layout:?} failed Get acquisition emits the marked-only list"
        );
    }
}

/// Wired production entry attribute path (H7-E4): the shared entry
/// adapter inspects creation vectors into the side request lists and
/// retains Get headers into the side Get fields (acquisition counted at
/// the seam by the drivers — dropped or duplicated fetches fail there).
/// Set still authorizes no template and touches nothing; entry-list
/// flags stay in private side bits, masked out of every public tail
/// copy. The refusal gates stay: refused continuity refuses Get
/// emission before any read, refused return values keep the UNINSPECTED
/// marking, non-Get families leave the result list zero, and custody
/// failures refuse without acquiring arguments.
#[test]
fn object_attributes_wired_entry_stores_inspected() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::object_capture::attr_list_flag;
    use p11scope_ebpf_common::object_flow::{
        adapter_attributes_entry, adapter_emit_get_attributes, adapter_tail_fill,
    };
    use p11scope_ebpf_common::object_wire::{
        GET_ENTRY_FLAGS_SHIFT, OBJECT_ACTION_CREATE, OBJECT_ACTION_GET, OBJECT_ACTION_SET,
        OBJECT_FLAGS_MASK, ObjectAttributeListWire, ObjectCallWire,
    };
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // Creation vector through the production entry adapter: the
        // stored request list equals the expected one (the G05 six-field
        // test owns the per-cell proof; this pins the entry store).
        let target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&target, 0x40000, 0x50000, w);
        let (side, tail) = run_production_request_path(
            &target,
            layout,
            OBJECT_ACTION_CREATE,
            [(0x40000, 8), (0, 0)],
            [2, 3, ARG_NONE, ARG_NONE],
        );
        let expected = six_field_list();
        assert!(
            side.requested[0] == expected,
            "{layout:?} wired entry stores the inspected request list"
        );
        assert!(
            side.requested[1] == ObjectAttributeListWire::default(),
            "{layout:?} wired entry leaves the absent pair zero"
        );
        assert!(
            tail.requested[0] == expected,
            "{layout:?} wired entry emits the inspected request list"
        );
        // Set authorizes no template: the adapter accepts the row and
        // touches nothing (its pair ordinals are all absent).
        let set_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        let (set_side, _) = run_production_request_path(
            &set_target,
            layout,
            OBJECT_ACTION_SET,
            [(0x40000, 8), (0, 0)],
            [ARG_NONE, ARG_NONE, ARG_NONE, ARG_NONE],
        );
        adapter::assert_no_target_reads(&set_target, &format!("{layout:?} Set entry"));
        assert!(
            set_side.requested == [ObjectAttributeListWire::default(); 2],
            "{layout:?} Set entry stores no request state"
        );
        // Get retention through the production entry adapter: the
        // base, header end, inspected count and dense selected prefix
        // match the entry protocol, and the return path establishes
        // the retained results (the G05 six-field test owns the
        // per-slot proof; this pins the retention shape).
        let get_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&get_target, 0x40000, 0x50000, w);
        let (get_side, get_tail) = run_production_get_path(&get_target, layout, 0x40000, 8);
        assert_eq!(get_side.get_template_base, 0x40000);
        assert_eq!(
            get_side.inspected_header_end,
            0x40000 + 8 * 3 * w,
            "{layout:?} wired Get entry retains the header end"
        );
        assert_eq!(get_side.get_inspected, 8);
        assert_eq!(
            retained_get_prefix_count(&get_side),
            8,
            "{layout:?} wired Get entry retains eight headers"
        );
        assert_eq!(
            get_tail.result_attributes.inspected, 8,
            "{layout:?} wired Get path establishes eight results"
        );
        // A nine-slot Get template truncates retention at eight: the
        // entry flag lives in private side bits (never in a public
        // tail copy) while the emitted result list carries it publicly.
        let trunc_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&trunc_target, 0x40000, 0x50000, w);
        let (trunc_side, trunc_tail) = run_production_get_path(&trunc_target, layout, 0x40000, 9);
        assert_eq!(trunc_side.get_inspected, 8);
        assert_eq!(
            trunc_side.flags,
            u16::from(attr_list_flag::TRUNCATED) << GET_ENTRY_FLAGS_SHIFT,
            "{layout:?} truncated Get entry keeps its flag in private bits"
        );
        assert_eq!(
            trunc_tail.flags & !OBJECT_FLAGS_MASK,
            0,
            "{layout:?} public tail flags carry no private entry bits"
        );
        assert_eq!(
            trunc_tail.result_attributes.flags & attr_list_flag::TRUNCATED,
            attr_list_flag::TRUNCATED,
            "{layout:?} emitted Get list carries truncation publicly"
        );
        // The Get emission refuses before any read unless continuity
        // joined, and keeps the marking on refused return values.
        let get_row = harness_row(23, OBJECT_ACTION_GET, [ARG_NONE, ARG_NONE]);
        let mut refused_tail = ObjectCallWire::default();
        let mut refused_side = get_side;
        refused_side.phase = 3;
        let refused_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        let (reader, bytes) = adapter::readers(&refused_target);
        assert!(
            !unsafe {
                adapter_emit_get_attributes(
                    &mut refused_tail as *mut _,
                    Some(&refused_side),
                    23,
                    Some(&get_row),
                    layout,
                    adapter::rv_ok(),
                    false,
                    reader,
                    bytes,
                )
            },
            "{layout:?} refused continuity refuses Get emission"
        );
        adapter::assert_no_target_reads(
            &refused_target,
            &format!("{layout:?} refused Get emission"),
        );
        let bad_rv_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        let mut bad_rv_tail = ObjectCallWire::default();
        assert!(
            unsafe {
                adapter_tail_fill(
                    &mut bad_rv_tail as *mut _,
                    Some(&refused_side),
                    23,
                    Some(&get_row),
                )
            },
            "{layout:?} production Get tail fills"
        );
        let (reader, bytes) = adapter::readers(&bad_rv_target);
        assert!(
            unsafe {
                adapter_emit_get_attributes(
                    &mut bad_rv_tail as *mut _,
                    Some(&refused_side),
                    23,
                    Some(&get_row),
                    layout,
                    5,
                    true,
                    reader,
                    bytes,
                )
            },
            "{layout:?} refused RV keeps the Get list without failing emission"
        );
        assert_eq!(
            bad_rv_tail.result_attributes.flags,
            attr_list_flag::UNINSPECTED,
            "{layout:?} refused RV keeps the UNINSPECTED marking"
        );
        adapter::assert_no_target_reads(&bad_rv_target, &format!("{layout:?} refused-RV Get"));
        // Non-Get families leave the result list zero through the Get
        // emission (their result list stays absent, never marked).
        let create_row = harness_row(23, OBJECT_ACTION_CREATE, [5, ARG_NONE]);
        let plain_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        let mut plain_tail = ObjectCallWire::default();
        assert!(
            unsafe {
                adapter_tail_fill(
                    &mut plain_tail as *mut _,
                    Some(&refused_side),
                    23,
                    Some(&create_row),
                )
            },
            "{layout:?} production tail fills"
        );
        let (reader, bytes) = adapter::readers(&plain_target);
        assert!(
            unsafe {
                adapter_emit_get_attributes(
                    &mut plain_tail as *mut _,
                    Some(&refused_side),
                    23,
                    Some(&create_row),
                    layout,
                    adapter::rv_ok(),
                    true,
                    reader,
                    bytes,
                )
            },
            "{layout:?} non-Get emission succeeds trivially"
        );
        assert!(
            plain_tail.result_attributes == ObjectAttributeListWire::default(),
            "{layout:?} non-Get result list stays all-zero"
        );
        // Custody: the entry adapter refuses missing rows without
        // reads — and without acquiring arguments.
        let custody_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        let create_row = harness_row(23, OBJECT_ACTION_CREATE, [5, ARG_NONE]);
        let mut custody_fetches = 0u32;
        let mut fetch_arg = |_: u8| {
            custody_fetches += 1;
            None
        };
        let (reader, bytes) = adapter::readers(&custody_target);
        assert!(
            !adapter_attributes_entry(
                None,
                23,
                Some(&create_row),
                layout,
                &mut fetch_arg,
                reader,
                bytes
            ),
            "{layout:?} missing side refuses entry"
        );
        let (reader, bytes) = adapter::readers(&custody_target);
        assert!(
            !adapter_attributes_entry(
                Some(&mut refused_side),
                23,
                None,
                layout,
                &mut fetch_arg,
                reader,
                bytes,
            ),
            "{layout:?} missing row refuses entry"
        );
        assert_eq!(
            custody_fetches, 0,
            "{layout:?} entry custody refuses before acquiring arguments"
        );
        adapter::assert_no_target_reads(&custody_target, &format!("{layout:?} entry custody"));
    }
}

/// G05/E4: the production attribute path captures all six attribute
/// fields, not UNINSPECTED-only transport. Creation-request and
/// GetAttributeValue vectors on LP64/ia32 must yield nonempty finite
/// cells for class, key type, token, value length, modulus bits and all
/// three curves, with distinct pair templates and no promotion of
/// requests to established results. Both halves drive the PRODUCTION
/// adapters the BPF programs call and assert on production side state
/// plus the EMITTED wire lists. RED while E4 is unwired (zero cells vs
/// the expected VALUE cells, UNINSPECTED transport); a budgeted E4 flips
/// these tests with zero test changes.
#[test]
fn object_attributes_real_adapter_six_fields() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::object_capture::{
        attr_kind, attr_status,
    };
    use p11scope_ebpf_common::object_flow::production_capture_get_return;
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_CREATE, OBJECT_ACTION_PAIR, ObjectAttributeListWire,
    };
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // Creation request: the PRODUCTION entry adapter — the same shared
        // function the BPF entry calls — must store the expected list cell
        // for cell while reading only the template's headers and values.
        // The harness never writes the side pair itself.
        let expected = six_field_list();
        let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&prod_target, 0x40000, 0x50000, w);
        let (prod_side, prod_tail) = run_production_request_path(
            &prod_target,
            layout,
            OBJECT_ACTION_CREATE,
            [(0x40000, 8), (0, 0)],
            [2, 3, ARG_NONE, ARG_NONE],
        );
        assert_reads_within(
            &prod_target,
            w,
            &[(0x40000, 8)],
            &six_field_values(0x50000, w),
            &format!("{layout:?} creation-request inspection"),
        );
        assert!(
            prod_side.requested[0].cells == expected.cells,
            "{layout:?} the production entry path must capture the six fields, not UNINSPECTED"
        );
        assert_eq!(
            prod_side.requested[0].inspected, expected.inspected,
            "{layout:?} the production entry path must report its inspection"
        );
        assert!(
            prod_side.requested[1] == ObjectAttributeListWire::default(),
            "{layout:?} the absent pair stays all-zero in production side state"
        );
        // Production transport: the stored list must EMIT as the
        // expected list through the production tail — UNINSPECTED stays RED at the
        // flags until E4 wires inspected emission.
        assert!(
            prod_tail.requested[0] == expected,
            "{layout:?} production tail must emit the inspected request list, not UNINSPECTED"
        );
        assert!(
            prod_tail.requested[1] == ObjectAttributeListWire::default(),
            "{layout:?} absent pair stays all-zero"
        );
        // GetAttributeValue: the production entry retains headers into
        // production side state and the production return emission
        // establishes the same six fields on the EMITTED Get wire list.
        let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&prod_target, 0x40000, 0x50000, w);
        let (prod_side, prod_tail) = run_production_get_path(&prod_target, layout, 0x40000, 8);
        assert_eq!(
            prod_side.get_template_base, 0x40000,
            "{layout:?} the production Get entry must retain the template base"
        );
        assert_eq!(
            prod_side.inspected_header_end,
            0x40000 + 8 * 3 * w,
            "{layout:?} the production Get entry must retain the header end"
        );
        assert_eq!(
            prod_side.get_inspected, 8,
            "{layout:?} the production Get entry must report its inspection"
        );
        assert_eq!(
            retained_get_prefix_count(&prod_side),
            8,
            "{layout:?} the production Get entry must retain eight headers"
        );
        let capacities = [w, w, 1, w, w, 10, 7, 7];
        for (k, (cell, capacity)) in expected.cells.iter().zip(capacities).enumerate() {
            let slot = &prod_side.slots[k];
            assert_eq!(
                (slot.value_ptr, slot.entry_capacity, slot.kind, slot.slot_index),
                (0x50000 + k as u64 * 0x10, capacity, cell.kind, k as u8),
                "{layout:?} the production Get entry must retain slot {k}"
            );
        }
        assert_reads_within(
            &prod_target,
            w,
            &[(0x40000, 8)],
            &six_field_values(0x50000, w),
            &format!("{layout:?} GetAttributeValue inspection"),
        );
        // The EMITTED Get wire list (cells plus flags) must equal the
        // expected list: seam-outcome comparisons alone cannot observe Get
        // transport, so this assert executes the production return-side
        // emission. RED today (UNINSPECTED emitted vs VALUE expected).
        assert!(
            prod_tail.result_attributes == expected,
            "{layout:?} production Get emission must establish the six fields, not UNINSPECTED"
        );
        // Pair separation: a second template keeps its own cells while
        // the peer's headers (not values) are re-read for alias checks.
        // The PRODUCTION entry adapter must store both pairs (pair one with
        // pair zero as its alias peer) and emit both.
        let expected_pair0 = six_field_list();
        let pair = inspected_list(&[(attr_kind::CLASS, attr_status::VALUE, 2)]);
        let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&prod_target, 0x40000, 0x50000, w);
        program_attr_slot(&prod_target, 0x60000, 0, w, 0x0000, 0x70000, w);
        prod_target.borrow_mut().set_word(0x70000, 2);
        let (prod_side, prod_tail) = run_production_request_path(
            &prod_target,
            layout,
            OBJECT_ACTION_PAIR,
            [(0x40000, 8), (0x60000, 1)],
            [2, 3, 4, 5],
        );
        let mut values = six_field_values(0x50000, w);
        values.push((adapter::READ_WORD, 0x70000, w));
        assert_reads_within(
            &prod_target,
            w,
            &[(0x40000, 8), (0x60000, 1)],
            &values,
            &format!("{layout:?} pair inspection"),
        );
        assert!(
            prod_target.borrow().reads_of(0x40000) >= 2,
            "{layout:?} pair inspection re-reads peer headers"
        );
        assert_eq!(
            prod_target.borrow().reads_of(0x50000),
            1,
            "{layout:?} pair inspection reads no peer value"
        );
        assert!(
            prod_side.requested[0] == expected_pair0,
            "{layout:?} the production entry path must capture pair zero"
        );
        assert!(
            prod_side.requested[1] == pair,
            "{layout:?} the production entry path must capture pair one with its peer"
        );
        assert!(
            prod_tail.requested[0] == expected_pair0,
            "{layout:?} production tail must emit pair zero"
        );
        assert!(
            prod_tail.requested[1] == pair,
            "{layout:?} production tail must emit pair one"
        );
        // No promotion: a Get return without entry state establishes
        // nothing, however valid the creation request was.
        let fresh_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&fresh_target, 0x40000, 0x50000, w);
        let (reader, bytes) = adapter::readers(&fresh_target);
        let mut unestablished = ObjectAttributeListWire::default();
        production_capture_get_return(
            &Default::default(),
            adapter::rv_ok(),
            adapter::owner_ready_authority(),
            layout,
            &mut unestablished,
            reader,
            bytes,
        );
        assert!(
            unestablished == ObjectAttributeListWire::default(),
            "{layout:?} a fresh Get list stays zero"
        );
    }
}
