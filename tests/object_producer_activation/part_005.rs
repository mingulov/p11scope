
/// Wired production attribute transport (H7-E4): entry-inspected
/// request pairs emit as inspected lists, while authorized-but-refused
/// pairs (failed argument acquisition, refused Derive) keep the honest
/// UNINSPECTED marking with zero cells, zero inspected count and zero
/// target reads. Absent pairs stay all-zero. The G05 six-field test
/// owns cell-level oracle equality; this test owns the marking level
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
        // creation protocol: the stored list equals the oracle wire.
        let accepted_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&accepted_target, 0x40000, 0x50000, w);
        let (reader, bytes) = adapter::readers(&accepted_target);
        let expected = p11scope_ebpf_common::object_capture::inspect_request_template(
            0x40000, 8, None, layout, reader, bytes,
        );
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
        assert_reads_subset(
            &prod_target,
            &accepted_target,
            &format!("{layout:?} accepted-Derive inspection"),
        );
        assert!(
            accepted_side.requested[0] == expected.to_wire(),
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
    use p11scope_ebpf_common::object_capture::{attr_list_flag, inspect_request_template};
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
        // stored request list equals the oracle wire (the G05 six-field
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
        let oracle_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&oracle_target, 0x40000, 0x50000, w);
        let (reader, bytes) = adapter::readers(&oracle_target);
        let expected = inspect_request_template(0x40000, 8, None, layout, reader, bytes);
        assert!(
            side.requested[0] == expected.to_wire(),
            "{layout:?} wired entry stores the inspected request list"
        );
        assert!(
            side.requested[1] == ObjectAttributeListWire::default(),
            "{layout:?} wired entry leaves the absent pair zero"
        );
        assert!(
            tail.requested[0] == expected.to_wire(),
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
        // per-slot oracle proof; this pins the retention shape).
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

/// G05/E4 BPF delegation: the entry and Get emission wrappers bind
/// BPF-local state and call the shared adapters the suite executes.
/// Comment-proof (prose stripped before counting): comments or strings
/// naming the adapters cannot satisfy this pin.
#[test]
fn object_attributes_bpf_wrappers_delegate_to_shared_adapters() {
    pin_attribute_wrappers_delegate_to_shared_adapters();
}

/// G05/E4: the production attribute path captures all six attribute
/// fields, not UNINSPECTED-only transport. Creation-request and
/// GetAttributeValue vectors on LP64/ia32 must yield nonempty finite
/// cells for class, key type, token, value length, modulus bits and all
/// three curves, with distinct pair templates and no promotion of
/// requests to established results. Both halves drive the PRODUCTION
/// adapters the BPF programs call and assert on production side state
/// plus the EMITTED wire lists. RED while E4 is unwired (zero cells vs
/// the oracle's VALUE cells, UNINSPECTED transport); a budgeted E4 flips
/// these tests with zero test changes.
#[test]
fn object_attributes_real_adapter_six_fields() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::object_capture::{
        GetEntryState, attr_kind, attr_list_flag, attr_status, capture_get_entry,
        capture_get_return, inspect_request_template,
    };
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_CREATE, OBJECT_ACTION_PAIR, ObjectAttributeListWire,
    };
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // Creation request: the oracle proves the vectors valid (with
        // independent literal expectations) on its own target, then the
        // PRODUCTION entry adapter — the same shared function the BPF
        // entry calls — runs on an identically programmed target and must
        // store the oracle wire cell for cell while reading only what it
        // reads. The harness never writes the side pair itself.
        let oracle_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&oracle_target, 0x40000, 0x50000, w);
        let (reader, bytes) = adapter::readers(&oracle_target);
        let expected = inspect_request_template(0x40000, 8, None, layout, reader, bytes);
        assert_eq!(expected.inspected, 8, "{layout:?} oracle inspects eight");
        assert_eq!(
            expected.flags & attr_list_flag::PRESENT,
            attr_list_flag::PRESENT
        );
        let kinds: Vec<u8> = expected.cells.iter().map(|cell| cell.kind).collect();
        assert_eq!(
            kinds,
            [
                attr_kind::CLASS,
                attr_kind::KEY_TYPE,
                attr_kind::TOKEN,
                attr_kind::VALUE_LEN,
                attr_kind::MODULUS_BITS,
                attr_kind::EC_PARAMS,
                attr_kind::EC_PARAMS,
                attr_kind::EC_PARAMS,
            ],
            "{layout:?} oracle classifies all six fields"
        );
        for (i, cell) in expected.cells.iter().enumerate() {
            assert_eq!(
                cell.status,
                attr_status::VALUE,
                "{layout:?} oracle cell {i} is VALUE"
            );
        }
        assert_eq!(
            expected
                .cells
                .iter()
                .map(|cell| cell.value)
                .collect::<Vec<u16>>(),
            [3, 0x1f, 1, 32, 2048, 1, 2, 3],
            "{layout:?} oracle values are the finite codes"
        );
        let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&prod_target, 0x40000, 0x50000, w);
        let (prod_side, prod_tail) = run_production_request_path(
            &prod_target,
            layout,
            OBJECT_ACTION_CREATE,
            [(0x40000, 8), (0, 0)],
            [2, 3, ARG_NONE, ARG_NONE],
        );
        assert_reads_subset(
            &prod_target,
            &oracle_target,
            &format!("{layout:?} creation-request inspection"),
        );
        assert!(
            prod_side.requested[0].cells == expected.to_wire().cells,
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
        // Production transport: the stored list must EMIT as the oracle
        // wire through the production tail — UNINSPECTED stays RED at the
        // flags until E4 wires inspected emission.
        assert!(
            prod_tail.requested[0] == expected.to_wire(),
            "{layout:?} production tail must emit the inspected request list, not UNINSPECTED"
        );
        assert!(
            prod_tail.requested[1] == ObjectAttributeListWire::default(),
            "{layout:?} absent pair stays all-zero"
        );
        // GetAttributeValue: the production entry retains headers into
        // production side state and the production return emission
        // establishes the same six fields on the EMITTED Get wire list.
        let oracle_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&oracle_target, 0x40000, 0x50000, w);
        let mut oracle_state = GetEntryState::default();
        let (reader, _) = adapter::readers(&oracle_target);
        let oracle_entry = capture_get_entry(0x40000, 8, layout, &mut oracle_state, reader);
        assert_eq!(
            oracle_entry.inspected, 8,
            "{layout:?} Get oracle entry inspects eight"
        );
        assert_eq!(
            oracle_entry.slot_count, 8,
            "{layout:?} Get oracle entry retains eight"
        );
        let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&prod_target, 0x40000, 0x50000, w);
        let (prod_side, prod_tail) = run_production_get_path(&prod_target, layout, 0x40000, 8);
        assert_eq!(
            prod_side.get_template_base, oracle_state.template_base,
            "{layout:?} the production Get entry must retain the template base"
        );
        assert_eq!(
            prod_side.inspected_header_end, oracle_state.header_end,
            "{layout:?} the production Get entry must retain the header end"
        );
        assert_eq!(
            prod_side.get_inspected, oracle_state.inspected,
            "{layout:?} the production Get entry must report its inspection"
        );
        assert_eq!(
            retained_get_prefix_count(&prod_side),
            oracle_state.slot_count,
            "{layout:?} the production Get entry must retain eight headers"
        );
        for k in 0..8 {
            assert_eq!(
                prod_side.slots[k].value_ptr, oracle_state.slots[k].value_ptr,
                "{layout:?} the production Get entry must retain slot {k} pointer"
            );
            assert_eq!(
                prod_side.slots[k].entry_capacity, oracle_state.slots[k].entry_capacity,
                "{layout:?} the production Get entry must retain slot {k} capacity"
            );
            assert_eq!(
                prod_side.slots[k].kind, oracle_state.slots[k].kind,
                "{layout:?} the production Get entry must retain slot {k} kind"
            );
            assert_eq!(
                prod_side.slots[k].slot_index, oracle_state.slots[k].slot_index,
                "{layout:?} the production Get entry must retain slot {k} index"
            );
        }
        let (reader, bytes) = adapter::readers(&oracle_target);
        let expected = capture_get_return(
            &oracle_state,
            adapter::rv_ok(),
            adapter::owner_ready_authority(),
            layout,
            reader,
            bytes,
        );
        assert_eq!(expected.inspected, 8);
        for (i, cell) in expected.cells.iter().enumerate() {
            assert_eq!(
                cell.status,
                attr_status::VALUE,
                "{layout:?} Get oracle cell {i} is VALUE"
            );
        }
        assert_reads_subset(
            &prod_target,
            &oracle_target,
            &format!("{layout:?} GetAttributeValue inspection"),
        );
        // The EMITTED Get wire list (cells plus flags) must equal the
        // oracle wire: seam-outcome comparisons alone cannot observe Get
        // transport, so this assert executes the production return-side
        // emission. RED today (UNINSPECTED emitted vs VALUE expected).
        assert!(
            prod_tail.result_attributes == expected.to_wire(),
            "{layout:?} production Get emission must establish the six fields, not UNINSPECTED"
        );
        // Pair separation: a second template keeps its own cells while
        // the peer's headers (not values) are re-read for alias checks.
        // The oracle proves the shape; the PRODUCTION entry adapter must
        // then store both pairs (pair one with pair zero as its alias
        // peer) and emit both as their oracle wires.
        let oracle_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_six_field_template(&oracle_target, 0x40000, 0x50000, w);
        program_attr_slot(&oracle_target, 0x60000, 0, w, 0x0000, 0x70000, w);
        oracle_target.borrow_mut().set_word(0x70000, 2);
        let (reader, bytes) = adapter::readers(&oracle_target);
        let expected_pair0 = inspect_request_template(0x40000, 8, None, layout, reader, bytes);
        let before = oracle_target.borrow().log().len();
        let (reader, bytes) = adapter::readers(&oracle_target);
        let pair = inspect_request_template(0x60000, 1, Some((0x40000, 8)), layout, reader, bytes);
        assert_eq!(pair.cells[0].kind, attr_kind::CLASS);
        assert_eq!(pair.cells[0].status, attr_status::VALUE);
        assert_eq!(pair.cells[0].value, 2);
        assert!(
            oracle_target.borrow().log()[before..]
                .iter()
                .any(|(_, addr, _)| *addr == 0x40000),
            "{layout:?} pair inspection re-reads peer headers"
        );
        assert_eq!(
            oracle_target.borrow().log()[before..]
                .iter()
                .filter(|(_, addr, _)| *addr == 0x50000)
                .count(),
            0,
            "{layout:?} pair inspection reads no peer value"
        );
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
        assert_reads_subset(
            &prod_target,
            &oracle_target,
            &format!("{layout:?} pair inspection"),
        );
        assert!(
            prod_side.requested[0] == expected_pair0.to_wire(),
            "{layout:?} the production entry path must capture pair zero"
        );
        assert!(
            prod_side.requested[1] == pair.to_wire(),
            "{layout:?} the production entry path must capture pair one with its peer"
        );
        assert!(
            prod_tail.requested[0] == expected_pair0.to_wire(),
            "{layout:?} production tail must emit pair zero"
        );
        assert!(
            prod_tail.requested[1] == pair.to_wire(),
            "{layout:?} production tail must emit pair one"
        );
        // No promotion: a fresh Get call without entry state establishes
        // nothing, however valid the creation request was.
        let fresh = GetEntryState::default();
        let (reader, bytes) = adapter::readers(&oracle_target);
        let unestablished = capture_get_return(
            &fresh,
            adapter::rv_ok(),
            adapter::owner_ready_authority(),
            layout,
            reader,
            bytes,
        );
        assert_eq!(unestablished.inspected, 0);
        for (i, cell) in unestablished.cells.iter().enumerate() {
            assert_eq!(
                (cell.kind, cell.status, cell.value),
                (0, 0, 0),
                "{layout:?} fresh Get cell {i} stays zero"
            );
        }
    }
}
