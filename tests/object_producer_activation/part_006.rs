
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
        DeriveEntry, attr_kind, attr_status, authorize_entry_templates, inspect_request_template,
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
            let oracle_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            program_attr_slot(&oracle_target, 0x40000, 0, w, selector, 0x50000, w);
            oracle_target.borrow_mut().set_word(0x50000, 0x5ec4e7);
            let slot = 0x40000;
            let (reader, bytes) = adapter::readers(&oracle_target);
            let expected = inspect_request_template(0x40000, 1, None, layout, reader, bytes);
            assert_eq!(
                (
                    expected.cells[0].kind,
                    expected.cells[0].status,
                    expected.cells[0].value
                ),
                (0, 0, 0),
                "{layout:?} {name} leaves an all-zero cell"
            );
            assert_eq!(
                oracle_target.borrow().reads_of(slot + w),
                0,
                "{layout:?} {name} reads no pointer field"
            );
            assert_eq!(
                oracle_target.borrow().reads_of(slot + 2 * w),
                0,
                "{layout:?} {name} reads no length field"
            );
            assert_eq!(
                oracle_target.borrow().reads_of(0x50000),
                0,
                "{layout:?} {name} reads no secret value"
            );
            // The PRODUCTION entry adapter runs on the identically
            // programmed target: its stored cells must agree with the
            // silent oracle (and keep agreeing once E4 wires it), while
            // the stored list and the emitted wire must carry the
            // inspected refusal (PRESENT with silent cells), not the
            // UNINSPECTED marking.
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
            assert_reads_subset(
                &prod_target,
                &oracle_target,
                &format!("{layout:?} {name} inspection"),
            );
            assert!(
                prod_side.requested[0].cells == expected.to_wire().cells,
                "{layout:?} {name}: the production path stays silent"
            );
            assert!(
                prod_side.requested[0] == expected.to_wire(),
                "{layout:?} {name}: production entry stores the inspected refusal"
            );
            assert!(
                prod_tail.requested[0] == expected.to_wire(),
                "{layout:?} {name}: production tail emits the inspected refusal"
            );
        }
        // A rejected cell carries finite status while its usable
        // disjoint neighbor survives as VALUE. The production path must
        // match the oracle on both.
        let oracle_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
        program_attr_slot(&oracle_target, 0x40000, 0, w, 0x0001, 0x50000, 2);
        oracle_target.borrow_mut().set_bytes(0x50000, &[1, 0]);
        program_attr_slot(&oracle_target, 0x40000, 1, w, 0x0000, 0x50010, w);
        oracle_target.borrow_mut().set_word(0x50010, 4);
        let (reader, bytes) = adapter::readers(&oracle_target);
        let expected = inspect_request_template(0x40000, 2, None, layout, reader, bytes);
        assert_eq!(expected.cells[0].kind, attr_kind::TOKEN);
        assert_eq!(expected.cells[0].status, attr_status::INVALID_LENGTH);
        assert_eq!(expected.cells[1].status, attr_status::VALUE);
        assert_eq!(expected.cells[1].value, 4);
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
        assert_reads_subset(
            &prod_target,
            &oracle_target,
            &format!("{layout:?} neighbor inspection"),
        );
        assert!(
            prod_side.requested[0].cells[1] == expected.cells[1].to_wire(),
            "{layout:?} the production path must keep the usable neighbor"
        );
        assert!(
            prod_side.requested[0].cells[0] == expected.cells[0].to_wire(),
            "{layout:?} the production path must carry the finite rejection"
        );
        assert!(
            prod_tail.requested[0] == expected.to_wire(),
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

/// Killing test: a struct-to-enum section split across children in
/// declaration order. Path order puts the enum first and the section
/// end vanishes.
#[test]
fn admission_section_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let root = dir.path().join("src/fx.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    std::fs::write(&root, "mod b_part;\nmod a_part;\nfn root() {}\n").expect("root writes");
    let b_child = dir.path().join("src/fx/b_part.rs");
    std::fs::create_dir_all(b_child.parent().expect("child dir")).expect("child dir creates");
    std::fs::write(
        &b_child,
        "//! split-from: src/fx.rs\npub(crate) struct AdmittedInstanceCall {\n    tail: Option<u8>,\n}\n",
    )
    .expect("b writes");
    let a_child = dir.path().join("src/fx/a_part.rs");
    std::fs::write(
        &a_child,
        "//! split-from: src/fx.rs\nenum InstanceScope {\n    A,\n}\n",
    )
    .expect("a writes");
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let ordered = split_sources::join_chunk_texts(&chunks);
    let admitted = source_between(
        &ordered,
        "pub(crate) struct AdmittedInstanceCall {",
        "enum InstanceScope {",
    );
    assert!(admitted.contains("tail: Option<u8>"));
    let mut rest: Vec<_> = chunks.iter().skip(1).collect();
    rest.sort_by(|a, b| a.file.cmp(&b.file));
    let mut legacy = chunks[0].text.clone();
    for chunk in rest {
        if !legacy.ends_with('\n') && !chunk.text.starts_with('\n') {
            legacy.push('\n');
        }
        legacy.push_str(&chunk.text);
    }
    let after = legacy
        .split_once("pub(crate) struct AdmittedInstanceCall {")
        .expect("start exists");
    assert!(
        after.1.find("enum InstanceScope {").is_none(),
        "path order puts the section end before its start"
    );
}
