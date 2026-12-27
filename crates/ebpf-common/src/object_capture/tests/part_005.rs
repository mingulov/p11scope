
// Mutation caught: any retained unselected pointer, missed header/length/
// span/alias check, lost partial-RV neighbor, dropped duplicate, pair
// cross-talk or stale-retry reuse on the GetAttribute and pair paths.
#[test]
fn object_producer_attributes_partial_alias_retry() {
    const BASE: u64 = 0x5000;
    const PEER_BASE: u64 = 0x6000;

    // (a) Get entry retains only selected header facts; unknown selectors
    // authorize no pointer/length reads.
    let target = fresh_lp64();
    prog_attr(&target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    prog_attr(&target, BASE, 1, 8, 0x0102, 0x9100, 8);
    prog_attr(&target, BASE, 2, 8, SEL_TOKEN, 0, 1);
    prog_attr(&target, BASE, 3, 8, SEL_ECPARAMS, 0x9020, 10);
    let mut state = ObjectStart::default();
    let verdict = capture_get_entry(BASE, 4, LinuxLayout::Lp64, &mut state, word_reader(&target));
    assert_eq!(verdict.inspected, 4);
    assert_eq!(verdict.slot_count, 3);
    assert_eq!(verdict.entry_flags, 0);
    assert_eq!(retained_slots(&state), 3);
    assert_eq!(state.get_inspected, 4);
    assert_eq!(state.get_template_base, BASE);
    assert_eq!(state.inspected_header_end, BASE + 4 * 24);
    assert_eq!(state.slots[0].kind, ak::CLASS);
    assert_eq!(state.slots[0].slot_index, 0);
    assert_eq!(state.slots[0].value_ptr, 0x9000);
    assert_eq!(state.slots[0].entry_capacity, 8);
    assert_eq!(state.slots[1].kind, ak::TOKEN);
    assert_eq!(state.slots[1].slot_index, 2);
    assert_eq!(state.slots[1].value_ptr, 0);
    assert_eq!(state.slots[2].kind, ak::EC_PARAMS);
    assert_eq!(state.slots[2].slot_index, 3);
    assert_eq!(state.slots[2].entry_capacity, 10);
    assert_log(
        &target,
        &[
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
            (READ_WORD, 0x5018, 8),
            (READ_WORD, 0x5030, 8),
            (READ_WORD, 0x5038, 8),
            (READ_WORD, 0x5040, 8),
            (READ_WORD, 0x5048, 8),
            (READ_WORD, 0x5050, 8),
            (READ_WORD, 0x5058, 8),
        ],
    );
    assert_no_read_of(&target, 0x5020);
    assert_no_read_of(&target, 0x5028);

    // Entry truncation, header failure and invalid spans record flags.
    let target = fresh_lp64();
    for i in 0..8u64 {
        prog_attr(&target, BASE, i, 8, SEL_CLASS, 0x9000 + i * 8, 8);
    }
    let mut state = ObjectStart::default();
    let verdict = capture_get_entry(BASE, 9, LinuxLayout::Lp64, &mut state, word_reader(&target));
    assert_eq!(verdict.inspected, 8);
    assert_eq!(verdict.slot_count, 8);
    assert_eq!(verdict.entry_flags, alf::TRUNCATED);
    assert_no_read_of(&target, BASE + 8 * 24);

    let target = fresh_lp64();
    prog_attr(&target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    target.borrow_mut().set_fail(BASE + 24);
    let mut state = ObjectStart::default();
    let verdict = capture_get_entry(BASE, 2, LinuxLayout::Lp64, &mut state, word_reader(&target));
    assert_eq!(verdict.slot_count, 1);
    assert_eq!(verdict.entry_flags, alf::HEADER_READ_FAILURE);

    for (base, count) in [(0u64, 3u64), (BASE, u64::MAX)] {
        let target = fresh_lp64();
        let mut state = ObjectStart::default();
        let verdict = capture_get_entry(
            base,
            count,
            LinuxLayout::Lp64,
            &mut state,
            word_reader(&target),
        );
        assert_eq!(verdict.inspected, 0);
        assert_eq!(verdict.slot_count, 0);
        assert_eq!(verdict.entry_flags, alf::INVALID_SPAN);
        assert_log(&target, &[]);
    }
    let target = fresh_lp64();
    let mut state = ObjectStart::default();
    let verdict = capture_get_entry(0, 0, LinuxLayout::Lp64, &mut state, word_reader(&target));
    assert_eq!(verdict.inspected, 0);
    assert_eq!(verdict.entry_flags, 0);
    assert_log(&target, &[]);

    // (b) Get return happy path: two slots, exact fourteen-read log in
    // phase order (all headers, then per-slot value plus recheck).
    let entry_target = fresh_lp64();
    prog_attr(&entry_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    prog_attr(&entry_target, BASE, 1, 8, SEL_TOKEN, 0x9010, 2);
    let mut state = ObjectStart::default();
    let entry_verdict = capture_get_entry(
        BASE,
        2,
        LinuxLayout::Lp64,
        &mut state,
        word_reader(&entry_target),
    );
    assert_eq!(entry_verdict.slot_count, 2);
    let return_target = fresh_lp64();
    prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    return_target.borrow_mut().set_word(0x9000, 3);
    prog_attr(&return_target, BASE, 1, 8, SEL_TOKEN, 0x9010, 1);
    return_target.borrow_mut().set_bytes(0x9010, &[1]);
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &state,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.inspected, 2);
    assert_eq!(outcome.flags, alf::PRESENT);
    assert_eq!(outcome.object_flags, 0);
    assert_eq!(
        outcome.cells[0],
        AttrCell {
            kind: ak::CLASS,
            status: ast::VALUE,
            value: 3
        }
    );
    assert_eq!(
        outcome.cells[1],
        AttrCell {
            kind: ak::TOKEN,
            status: ast::VALUE,
            value: 1
        }
    );
    // This exact log is the old array reader's: all headers first. The
    // running code reads the same addresses slot by slot.
    let mut kept = super::GetEntryState::default();
    super::capture_get_entry(
        BASE,
        2,
        LinuxLayout::Lp64,
        &mut kept,
        word_reader(&entry_target),
    );
    return_target.borrow_mut().log_len = 0;
    let (read_word, read_bytes) = readers(&return_target);
    super::capture_get_return(
        &kept,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        read_word,
        read_bytes,
    );
    assert_log(
        &return_target,
        &[
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
            (READ_WORD, 0x5018, 8),
            (READ_WORD, 0x5020, 8),
            (READ_WORD, 0x5028, 8),
            (READ_WORD, 0x9000, 8),
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
            (READ_BYTES, 0x9010, 1),
            (READ_WORD, 0x5018, 8),
            (READ_WORD, 0x5020, 8),
            (READ_WORD, 0x5028, 8),
        ],
    );

    // Accepted partial RVs process normally; every other RV refuses.
    assert!(return_accepts_get_results(CKR_OK));
    assert!(return_accepts_get_results(CKR_ATTRIBUTE_SENSITIVE));
    assert!(return_accepts_get_results(CKR_ATTRIBUTE_TYPE_INVALID));
    assert!(return_accepts_get_results(CKR_BUFFER_TOO_SMALL));
    for rv in [
        ERR_FUNCTION_FAILED,
        ERR_ARGUMENTS_BAD,
        CKR_PENDING,
        0x8000_0000,
        u64::MAX,
    ] {
        assert!(!return_accepts_get_results(rv), "rv {rv:#x}");
    }
    for rv in [
        CKR_ATTRIBUTE_SENSITIVE,
        CKR_ATTRIBUTE_TYPE_INVALID,
        CKR_BUFFER_TOO_SMALL,
    ] {
        let return_target = fresh_lp64();
        prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
        return_target.borrow_mut().set_word(0x9000, 2);
        prog_attr(&return_target, BASE, 1, 8, SEL_TOKEN, 0x9010, 1);
        return_target.borrow_mut().set_bytes(0x9010, &[0]);
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &state,
            rv,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.cells[0].status, ast::VALUE, "partial rv {rv:#x}");
        assert_eq!(outcome.cells[1].status, ast::VALUE, "partial rv {rv:#x}");
    }
    for rv in [ERR_FUNCTION_FAILED, ERR_ARGUMENTS_BAD, CKR_PENDING] {
        let return_target = fresh_lp64();
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &state,
            rv,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.inspected, 0, "refused rv {rv:#x}");
        assert_eq!(outcome.flags, 0);
        assert_eq!(
            outcome.cells[0],
            AttrCell {
                kind: 0,
                status: 0,
                value: 0
            }
        );
        assert_log(&return_target, &[]);
    }
    let return_target = fresh_lp64();
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &state,
        CKR_OK,
        ReturnAuthority {
            owner_live: false,
            phase_ready: true,
            continuity_joined: true,
        },
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.inspected, 0, "denied authority");
    assert_log(&return_target, &[]);
    // Entry flags merge into the result list even when the entry outcome
    // carried them alone.
    let entry_target = fresh_lp64();
    for i in 0..8u64 {
        prog_attr(&entry_target, BASE, i, 8, SEL_CLASS, 0x9000 + i * 8, 8);
    }
    let mut trunc_state = ObjectStart::default();
    let entry_verdict = capture_get_entry(
        BASE,
        9,
        LinuxLayout::Lp64,
        &mut trunc_state,
        word_reader(&entry_target),
    );
    assert_eq!(entry_verdict.entry_flags, alf::TRUNCATED);
    let return_target = fresh_lp64();
    for i in 0..8u64 {
        prog_attr(&return_target, BASE, i, 8, SEL_CLASS, 0x9000 + i * 8, 8);
        return_target.borrow_mut().set_word(0x9000 + i * 8, i % 5);
    }
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &trunc_state,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.inspected, 8);
    assert_eq!(outcome.flags, alf::PRESENT | alf::TRUNCATED);
    assert!(outcome.cells.iter().all(|cell| cell.status == ast::VALUE));

    // (c) Width-correct unavailable sentinel; growing and inexact lengths.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // All-ones at the target width is unavailable, without a value read.
        let entry_target = fresh(w);
        prog_attr(&entry_target, BASE, 0, w, SEL_MODBITS, 0x9000, w);
        let mut one = ObjectStart::default();
        capture_get_entry(BASE, 1, layout, &mut one, word_reader(&entry_target));
        let return_target = fresh(w);
        prog_attr(
            &return_target,
            BASE,
            0,
            w,
            SEL_MODBITS,
            0x9000,
            unavailable_len(layout),
        );
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &one,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.cells[0].status, ast::UNAVAILABLE, "{layout:?}");
        assert_eq!(outcome.cells[0].kind, ak::MODULUS_BITS);
        assert_no_bytes_reads(&return_target);
        assert_eq!(return_target.borrow().log().len(), 3, "header only");

        // Width-incorrect all-ones is an invalid length, never unavailable.
        let wrong = if layout == LinuxLayout::Lp64 {
            u32::MAX as u64
        } else {
            u64::MAX
        };
        let return_target = fresh(w);
        prog_attr(&return_target, BASE, 0, w, SEL_MODBITS, 0x9000, wrong);
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &one,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.cells[0].status, ast::INVALID_LENGTH, "{layout:?}");

        // Entry capacity below the exact shape is insufficient capacity.
        let entry_target = fresh(w);
        prog_attr(&entry_target, BASE, 0, w, SEL_CLASS, 0x9000, w - 1);
        let mut small = ObjectStart::default();
        capture_get_entry(BASE, 1, layout, &mut small, word_reader(&entry_target));
        let return_target = fresh(w);
        prog_attr(&return_target, BASE, 0, w, SEL_CLASS, 0x9000, w - 1);
        return_target.borrow_mut().set_word(0x9000, 2);
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &small,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(
            outcome.cells[0].status,
            ast::INSUFFICIENT_CAPACITY,
            "{layout:?}"
        );
        assert_no_read_of(&return_target, 0x9000);

        // A returned length above capacity (growing) or merely inexact is
        // invalid, without a value read.
        for (capacity, returned) in [(w, w - 1), (w, w + 1), (w, 0), (2 * w, 3 * w)] {
            let entry_target = fresh(w);
            prog_attr(&entry_target, BASE, 0, w, SEL_CLASS, 0x9000, capacity);
            let mut grown = ObjectStart::default();
            capture_get_entry(BASE, 1, layout, &mut grown, word_reader(&entry_target));
            let return_target = fresh(w);
            prog_attr(&return_target, BASE, 0, w, SEL_CLASS, 0x9000, returned);
            return_target.borrow_mut().set_word(0x9000, 2);
            let (mut read_word, mut read_bytes) = readers(&return_target);
            let outcome = capture_get_return(
                &grown,
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                &mut read_word,
                &mut read_bytes,
            );
            assert_eq!(
                outcome.cells[0].status,
                ast::INVALID_LENGTH,
                "cap {capacity} ret {returned} {layout:?}"
            );
            assert_no_read_of(&return_target, 0x9000);
        }
        // A larger entry capacity with an exact returned length is valid.
        let entry_target = fresh(w);
        prog_attr(&entry_target, BASE, 0, w, SEL_TOKEN, 0x9000, 4);
        let mut roomy = ObjectStart::default();
        capture_get_entry(BASE, 1, layout, &mut roomy, word_reader(&entry_target));
        let return_target = fresh(w);
        prog_attr(&return_target, BASE, 0, w, SEL_TOKEN, 0x9000, 1);
        return_target.borrow_mut().set_bytes(0x9000, &[1]);
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &roomy,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.cells[0].status, ast::VALUE, "{layout:?} roomy");
        let value_entry = return_target.borrow().log()[3];
        assert_eq!(value_entry, (READ_BYTES, 0x9000, 1));
    }

    // (d) Null entry pointers stay size-only even when the return header
    // changes the pointer; other header changes discard the attribute.
    let entry_target = fresh_lp64();
    prog_attr(&entry_target, BASE, 0, 8, SEL_TOKEN, 0, 8);
    let mut null_entry = ObjectStart::default();
    capture_get_entry(
        BASE,
        1,
        LinuxLayout::Lp64,
        &mut null_entry,
        word_reader(&entry_target),
    );
    for return_ptr in [0u64, 0x9000] {
        let return_target = fresh_lp64();
        prog_attr(&return_target, BASE, 0, 8, SEL_TOKEN, return_ptr, 1);
        return_target.borrow_mut().set_bytes(0x9000, &[1]);
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &null_entry,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(
            outcome.cells[0],
            AttrCell {
                kind: ak::TOKEN,
                status: ast::SIZE_ONLY,
                value: 0
            },
            "null entry, return ptr {return_ptr:#x}"
        );
        assert_no_read_of(&return_target, 0x9000);
    }
    // Non-null entries require the unchanged selector and pointer; the
    // length legitimately narrows from capacity to exact size.
    let entry_target = fresh_lp64();
    prog_attr(&entry_target, BASE, 0, 8, SEL_CLASS, 0x9000, 16);
    let mut narrow = ObjectStart::default();
    capture_get_entry(
        BASE,
        1,
        LinuxLayout::Lp64,
        &mut narrow,
        word_reader(&entry_target),
    );
    let return_target = fresh_lp64();
    prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    return_target.borrow_mut().set_word(0x9000, 4);
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &narrow,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::VALUE, "capacity narrows");
    for (selector, ptr, label) in [
        (SEL_KEYTYPE, 0x9000u64, "selector flip"),
        (SEL_CLASS, 0x9010u64, "pointer flip"),
        (SEL_CLASS, 0u64, "pointer nulled"),
    ] {
        let return_target = fresh_lp64();
        prog_attr(&return_target, BASE, 0, 8, selector, ptr, 8);
        return_target.borrow_mut().set_word(0x9000, 4);
        return_target.borrow_mut().set_word(0x9010, 4);
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &narrow,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.cells[0].status, ast::CHANGED, "{label}");
        assert_eq!(outcome.object_flags, ofl::CHANGED_METADATA, "{label}");
    }
    // Post-read recheck races discard the value just read.
    let return_target = fresh_lp64();
    prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    return_target.borrow_mut().set_word(0x9000, 4);
    return_target.borrow_mut().script_word(4, BASE, SEL_TOKEN);
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &narrow,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::CHANGED, "recheck flip");
    let return_target = fresh_lp64();
    prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    return_target.borrow_mut().set_word(0x9000, 4);
    return_target.borrow_mut().script_fail(5, BASE + 8);
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &narrow,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::UNREADABLE, "recheck failure");

    // (e) Return rereads only retained slots; unknown selector pointers
    // stay unread across both phases.
    let entry_target = fresh_lp64();
    prog_attr(&entry_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    prog_attr(&entry_target, BASE, 1, 8, 0x0102, 0x9100, 8);
    prog_attr(&entry_target, BASE, 2, 8, SEL_TOKEN, 0x9020, 1);
    let mut sparse = ObjectStart::default();
    let entry_verdict = capture_get_entry(
        BASE,
        3,
        LinuxLayout::Lp64,
        &mut sparse,
        word_reader(&entry_target),
    );
    assert_eq!(entry_verdict.slot_count, 2);
    assert_no_read_of(&entry_target, 0x9100);
    let return_target = fresh_lp64();
    prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    return_target.borrow_mut().set_word(0x9000, 1);
    prog_attr(&return_target, BASE, 2, 8, SEL_TOKEN, 0x9020, 1);
    return_target.borrow_mut().set_bytes(0x9020, &[1]);
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &sparse,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    // The result list mirrors template slots: the unretained middle slot
    // stays a zero cell while its neighbors classify.
    assert_eq!(outcome.inspected, 3);
    assert_eq!(outcome.cells[0].status, ast::VALUE);
    assert_eq!(
        outcome.cells[1],
        AttrCell {
            kind: 0,
            status: 0,
            value: 0
        }
    );
    assert_eq!(outcome.cells[2].status, ast::VALUE);
    assert_eq!(outcome.cells[2].kind, ak::TOKEN);
    for addr in [0x5018u64, 0x5020, 0x5028, 0x9100] {
        assert_no_read_of(&return_target, addr);
    }

    // (f) Get span aliasing mirrors requests; adjacent spans stay valid.
    let entry_target = fresh_lp64();
    prog_attr(&entry_target, BASE, 0, 8, SEL_CLASS, 0x5010, 8);
    let mut headed = ObjectStart::default();
    capture_get_entry(
        BASE,
        1,
        LinuxLayout::Lp64,
        &mut headed,
        word_reader(&entry_target),
    );
    let return_target = fresh_lp64();
    prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x5010, 8);
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &headed,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::ALIAS, "value in headers");
    assert_eq!(outcome.object_flags, ofl::ALIAS);
    // 0x5010 is legitimately reread as the header length word; the exact
    // three-read log proves no separate value read happened there.
    assert_log(
        &return_target,
        &[
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
        ],
    );

    let entry_target = fresh_lp64();
    prog_attr(&entry_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    prog_attr(&entry_target, BASE, 1, 8, SEL_CLASS, 0x9004, 8);
    prog_attr(&entry_target, BASE, 2, 8, SEL_CLASS, 0x9010, 8);
    let mut crossed = ObjectStart::default();
    capture_get_entry(
        BASE,
        3,
        LinuxLayout::Lp64,
        &mut crossed,
        word_reader(&entry_target),
    );
    let return_target = fresh_lp64();
    for (i, ptr) in [0x9000u64, 0x9004, 0x9010].iter().enumerate() {
        prog_attr(&return_target, BASE, i as u64, 8, SEL_CLASS, *ptr, 8);
        return_target.borrow_mut().set_word(*ptr, 1);
    }
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &crossed,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::ALIAS, "overlap left");
    assert_eq!(outcome.cells[1].status, ast::ALIAS, "overlap right");
    assert_eq!(outcome.cells[2].status, ast::VALUE, "neighbor usable");

    // (g) Duplicates with disjoint spans persist as separate cells: equal
    // values for downstream coalescing, conflicting values for Conflict.
    for (left, right) in [(2u64, 2u64), (1, 3)] {
        let entry_target = fresh_lp64();
        prog_attr(&entry_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
        prog_attr(&entry_target, BASE, 1, 8, SEL_CLASS, 0x9010, 8);
        let mut dup = ObjectStart::default();
        capture_get_entry(
            BASE,
            2,
            LinuxLayout::Lp64,
            &mut dup,
            word_reader(&entry_target),
        );
        let return_target = fresh_lp64();
        prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
        prog_attr(&return_target, BASE, 1, 8, SEL_CLASS, 0x9010, 8);
        return_target.borrow_mut().set_word(0x9000, left);
        return_target.borrow_mut().set_word(0x9010, right);
        let (mut read_word, mut read_bytes) = readers(&return_target);
        let outcome = capture_get_return(
            &dup,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.inspected, 2, "dup {left}/{right}");
        assert_eq!(outcome.cells[0].status, ast::VALUE);
        assert_eq!(outcome.cells[1].status, ast::VALUE);
        assert_eq!(outcome.cells[0].value, left as u16);
        assert_eq!(outcome.cells[1].value, right as u16);
    }
    // One shared buffer is an alias, not a duplicate: duplicates require
    // disjoint spans.
    let entry_target = fresh_lp64();
    prog_attr(&entry_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    prog_attr(&entry_target, BASE, 1, 8, SEL_CLASS, 0x9000, 8);
    let mut shared = ObjectStart::default();
    capture_get_entry(
        BASE,
        2,
        LinuxLayout::Lp64,
        &mut shared,
        word_reader(&entry_target),
    );
    let return_target = fresh_lp64();
    prog_attr(&return_target, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    prog_attr(&return_target, BASE, 1, 8, SEL_CLASS, 0x9000, 8);
    return_target.borrow_mut().set_word(0x9000, 2);
    let (mut read_word, mut read_bytes) = readers(&return_target);
    let outcome = capture_get_return(
        &shared,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::ALIAS);
    assert_eq!(outcome.cells[1].status, ast::ALIAS);
    assert_no_read_of(&return_target, 0x9000);

    // (h) Retries are fresh calls: two entries from different memories stay
    // independent, with no pointer or capacity reuse.
    let first_entry = fresh_lp64();
    prog_attr(&first_entry, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    let mut first = ObjectStart::default();
    capture_get_entry(
        BASE,
        1,
        LinuxLayout::Lp64,
        &mut first,
        word_reader(&first_entry),
    );
    let second_entry = fresh_lp64();
    prog_attr(&second_entry, BASE, 0, 8, SEL_CLASS, 0x9100, 16);
    let mut second = ObjectStart::default();
    capture_get_entry(
        BASE,
        1,
        LinuxLayout::Lp64,
        &mut second,
        word_reader(&second_entry),
    );
    assert_eq!(first.slots[0].value_ptr, 0x9000);
    assert_eq!(first.slots[0].entry_capacity, 8);
    assert_eq!(second.slots[0].value_ptr, 0x9100);
    assert_eq!(second.slots[0].entry_capacity, 16);
    let first_return = fresh_lp64();
    prog_attr(&first_return, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    first_return.borrow_mut().set_word(0x9000, 1);
    let (mut read_word, mut read_bytes) = readers(&first_return);
    let outcome = capture_get_return(
        &first,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].value, 1);
    assert_no_read_of(&first_return, 0x9100);

    // (i) Pair members stay separated, with cross-template aliasing through
    // bounded peer header re-reads (peer values are never read).
    let both = fresh_lp64();
    prog_attr(&both, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    both.borrow_mut().set_word(0x9000, 2);
    prog_attr(&both, PEER_BASE, 0, 8, SEL_TOKEN, 0x9010, 1);
    both.borrow_mut().set_bytes(0x9010, &[1]);
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_a = inspect_request_template(
        BASE,
        1,
        Some((PEER_BASE, 1)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome_a.cells[0].status, ast::VALUE);
    assert_eq!(outcome_a.cells[0].value, 2);
    assert_no_read_of(&both, 0x9010);
    // The old array reader's log. The running code scans the headers again
    // for each span and reads three words more.
    both.borrow_mut().log_len = 0;
    let (read_word, read_bytes) = readers(&both);
    super::inspect_request_template(
        BASE,
        1,
        Some((PEER_BASE, 1)),
        LinuxLayout::Lp64,
        read_word,
        read_bytes,
    );
    assert_log(
        &both,
        &[
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
            (READ_WORD, 0x6000, 8),
            (READ_WORD, 0x6008, 8),
            (READ_WORD, 0x6010, 8),
            (READ_WORD, 0x9000, 8),
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
        ],
    );

    let both = fresh_lp64();
    prog_attr(&both, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    both.borrow_mut().set_word(0x9000, 2);
    prog_attr(&both, PEER_BASE, 0, 8, SEL_TOKEN, 0x9010, 1);
    both.borrow_mut().set_bytes(0x9010, &[1]);
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_b = inspect_request_template(
        PEER_BASE,
        1,
        Some((BASE, 1)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome_b.cells[0].status, ast::VALUE);
    assert_eq!(outcome_b.cells[0].value, 1);
    assert_eq!(outcome_b.cells[0].kind, ak::TOKEN);
    assert_no_read_of(&both, 0x9000);

    // A value inside the peer's inspected headers aliases that member only.
    let both = fresh_lp64();
    prog_attr(&both, BASE, 0, 8, SEL_CLASS, 0x6008, 8);
    prog_attr(&both, PEER_BASE, 0, 8, SEL_TOKEN, 0x9010, 1);
    both.borrow_mut().set_bytes(0x9010, &[1]);
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_a = inspect_request_template(
        BASE,
        1,
        Some((PEER_BASE, 1)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome_a.cells[0].status, ast::ALIAS, "peer-header alias");
    assert_eq!(outcome_a.object_flags, ofl::ALIAS);
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_b = inspect_request_template(
        PEER_BASE,
        1,
        Some((BASE, 1)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome_b.cells[0].status, ast::VALUE, "peer unaffected");

    // A value shared across members aliases both members.
    let both = fresh_lp64();
    prog_attr(&both, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    both.borrow_mut().set_word(0x9000, 2);
    prog_attr(&both, PEER_BASE, 0, 8, SEL_TOKEN, 0x9000, 1);
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_a = inspect_request_template(
        BASE,
        1,
        Some((PEER_BASE, 1)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome_a.cells[0].status, ast::ALIAS, "shared left");
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_b = inspect_request_template(
        PEER_BASE,
        1,
        Some((BASE, 1)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome_b.cells[0].status, ast::ALIAS, "shared right");

    // Unknown peer selectors re-read only their selector word: no peer
    // pointer/length/value access, and no peer value span to alias.
    let both = fresh_lp64();
    prog_attr(&both, BASE, 0, 8, SEL_CLASS, 0x9000, 8);
    both.borrow_mut().set_word(0x9000, 2);
    prog_attr(&both, PEER_BASE, 0, 8, 0x0102, 0x9000, 8);
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_a = inspect_request_template(
        BASE,
        1,
        Some((PEER_BASE, 1)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome_a.cells[0].status, ast::VALUE);
    assert_no_read_of(&both, 0x6008);
    assert_no_read_of(&both, 0x6010);

    // Overlap is checked against inspected headers: a value starting
    // exactly where the peer's inspected window ends stays valid.
    let both = fresh_lp64();
    prog_attr(&both, BASE, 0, 8, SEL_CLASS, PEER_BASE + 24, 8);
    both.borrow_mut().set_word(PEER_BASE + 24, 4);
    prog_attr(&both, PEER_BASE, 0, 8, SEL_TOKEN, 0x9010, 1);
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_a = inspect_request_template(
        BASE,
        1,
        Some((PEER_BASE, 1)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(
        outcome_a.cells[0].status,
        ast::VALUE,
        "adjacent peer window"
    );

    // Full pair windows stay fixed-bounded: 8+8 headers plus values and
    // rechecks never exceed 80 reads.
    let both = fresh_lp64();
    for i in 0..8u64 {
        prog_attr(&both, BASE, i, 8, SEL_CLASS, 0x9000 + i * 8, 8);
        both.borrow_mut().set_word(0x9000 + i * 8, i % 5);
        prog_attr(&both, PEER_BASE, i, 8, SEL_TOKEN, 0x9100 + i, 1);
        both.borrow_mut().set_bytes(0x9100 + i, &[(i % 2) as u8]);
    }
    let (mut read_word, mut read_bytes) = readers(&both);
    let outcome_a = inspect_request_template(
        BASE,
        8,
        Some((PEER_BASE, 8)),
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert!(outcome_a.cells.iter().all(|cell| cell.status == ast::VALUE));
    // The old array reader's bound. The running code takes 440 reads here.
    both.borrow_mut().log_len = 0;
    let (read_word, read_bytes) = readers(&both);
    super::inspect_request_template(
        BASE,
        8,
        Some((PEER_BASE, 8)),
        LinuxLayout::Lp64,
        read_word,
        read_bytes,
    );
    assert!(
        both.borrow().log().len() <= 80,
        "pair reads bounded: {}",
        both.borrow().log().len()
    );
}
