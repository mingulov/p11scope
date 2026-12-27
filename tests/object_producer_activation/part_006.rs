/// G05/E4: the production attribute path refuses before unsafe reads.
/// Unknown and excluded selectors authorize no pointer/length reads;
/// rejected cells carry finite status while usable disjoint neighbors
/// survive; SetAttributeValue authorizes zero template reads under the
/// approved policy. Contamination vectors are representable on their
/// layout (a 64-bit-only vector cannot arrive through a four-byte read).
/// Both layers drive the PRODUCTION entry adapter the BPF entry calls:
/// the stored side pair plus the emitted wire list. RED while E4 is
/// unwired; a budgeted E4 flips this test with zero test changes.
#[test]
fn object_attributes_refuse_before_unsafe_read() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::object_capture::{
        DeriveEntry, attr_kind, attr_status, authorize_entry_templates,
    };
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let set_fn: u32 = pkcs11_module::FUNCTION_NAMES
        .iter()
        .position(|name| *name == "C_SetAttributeValue")
        .expect("C_SetAttributeValue exists") as u32;
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // The fixture enforces target width: high bits programmed on a
        // four-byte target never reach the reader.
        if layout == LinuxLayout::Ilp32 {
            let width = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            width.borrow_mut().set_word(0x90000, 0x1_0000_0021);
            assert_eq!(width.borrow_mut().read_word(0x90000), Ok(0x21));
        }
        // Unknown and excluded selectors: no pointer/length reads, the
        // secret sentinel behind them unread, all-zero cells. The
        // full-width vector is LP64-only; ia32 uses the representable
        // high-bit refusal.
        let contamination = if layout == LinuxLayout::Lp64 {
            0x1_0000_0000u64
        } else {
            0x8000_0000u64
        };
        for (name, selector) in [
            ("unknown selector", 0xdead_beefu64),
            ("excluded CKA_ID", 0x0102u64),
            ("full-width contamination", contamination),
        ] {
            // Silent cell: present and inspected, nothing classified.
            let slot = 0x40000;
            let expected = inspected_list(&[(0, 0, 0)]);
            let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            program_attr_slot(&prod_target, 0x40000, 0, w, selector, 0x50000, w);
            prod_target.borrow_mut().set_word(0x50000, 0x5ec4e7);
            let (prod_side, prod_tail) = run_production_request_path(
                &prod_target,
                layout,
                OBJECT_ACTION_CREATE,
                [(0x40000, 1), (0, 0)],
                [2, 3, ARG_NONE, ARG_NONE],
            );
            // Only the selector: no pointer, length or secret value.
            assert_reads_within(
                &prod_target,
                w,
                &[],
                &[(adapter::READ_WORD, slot, w)],
                &format!("{layout:?} {name} inspection"),
            );
            assert!(
                prod_side.requested[0].cells == expected.cells,
                "{layout:?} {name}: the production path stays silent"
            );
            assert!(
                prod_side.requested[0] == expected,
                "{layout:?} {name}: production entry stores the inspected refusal"
            );
            assert!(
                prod_tail.requested[0] == expected,
                "{layout:?} {name}: production tail emits the inspected refusal"
            );
        }
        // A rejected cell carries finite status while its usable
        // disjoint neighbor survives as VALUE. The production path must
        // give both.
        let expected = inspected_list(&[
            (attr_kind::TOKEN, attr_status::INVALID_LENGTH, 0),
            (attr_kind::CLASS, attr_status::VALUE, 4),
        ]);
        let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_attr_slot(&prod_target, 0x40000, 0, w, 0x0001, 0x50000, 2);
        prod_target.borrow_mut().set_bytes(0x50000, &[1, 0]);
        program_attr_slot(&prod_target, 0x40000, 1, w, 0x0000, 0x50010, w);
        prod_target.borrow_mut().set_word(0x50010, 4);
        let (prod_side, prod_tail) = run_production_request_path(
            &prod_target,
            layout,
            OBJECT_ACTION_CREATE,
            [(0x40000, 2), (0, 0)],
            [2, 3, ARG_NONE, ARG_NONE],
        );
        assert_reads_within(
            &prod_target,
            w,
            &[(0x40000, 2)],
            &[(adapter::READ_WORD, 0x50010, w)],
            &format!("{layout:?} neighbor inspection"),
        );
        assert!(
            prod_side.requested[0].cells[1] == expected.cells[1],
            "{layout:?} the production path must keep the usable neighbor"
        );
        assert!(
            prod_side.requested[0].cells[0] == expected.cells[0],
            "{layout:?} the production path must carry the finite rejection"
        );
        assert!(
            prod_tail.requested[0] == expected,
            "{layout:?} production tail emits neighbor and rejection"
        );
        // SetAttributeValue is an invalidation/control call: zero
        // template reads under the approved policy.
        let templates =
            authorize_entry_templates(set_fn, [(0x40000, 2), (0, 0)], DeriveEntry::Unavailable);
        assert_eq!(
            templates,
            [None, None],
            "{layout:?} Set authorizes no template"
        );
    }
}
