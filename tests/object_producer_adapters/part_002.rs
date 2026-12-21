
/// The extracted production fill agrees with the reviewed shared core on
/// a joined battery: identical statuses, words and flags, identical read
/// sets. (Refused continuity is intentionally excluded: the core returns
/// an unavailable verdict while the adapter refuses with `false`; G02
/// covers the refused half through the production path.)
#[test]
fn object_return_fill_matches_shared_core() {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::capture;
    use p11scope_ebpf_common::object_capture::{DeriveEntry, capture_return_handles};
    use p11scope_ebpf_common::object_flow::adapter_fill_return;
    use p11scope_ebpf_common::object_policy::ScalarDeriveMechanism;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DERIVE};
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // (result args, pointers, words-or-None-per-slot, rv, action,
        // derive code, S1 status, S1 mechanism).
        type FillVector = ([u8; 2], [u64; 2], [Option<u64>; 2], u64, u8, u8, u32, u64);
        let vectors: [FillVector; 8] = [
            (
                [5, ARG_NONE],
                [0x10000, 0],
                [Some(0x42), None],
                0,
                OBJECT_ACTION_CREATE,
                0,
                capture::MECHANISM_VALUE,
                0,
            ),
            (
                [5, 6],
                [0x10000, 0x10008],
                [Some(0x42), Some(0x43)],
                0,
                OBJECT_ACTION_CREATE,
                0,
                capture::MECHANISM_VALUE,
                0,
            ),
            // Alias: overlapping spans refuse both slots.
            (
                [5, 6],
                [0x10000, 0x10000],
                [Some(0x42), Some(0x42)],
                0,
                OBJECT_ACTION_CREATE,
                0,
                capture::MECHANISM_VALUE,
                0,
            ),
            // Duplicate: equal words invalidate both slots.
            (
                [5, 6],
                [0x10000, 0x10100],
                [Some(0x42), Some(0x42)],
                0,
                OBJECT_ACTION_CREATE,
                0,
                capture::MECHANISM_VALUE,
                0,
            ),
            // Partial: one value, one unreadable.
            (
                [5, 6],
                [0x10000, 0x10100],
                [Some(0x42), None],
                0,
                OBJECT_ACTION_CREATE,
                0,
                capture::MECHANISM_VALUE,
                0,
            ),
            // Non-OK RV: unavailable cells, no reads.
            (
                [5, 6],
                [0x10000, 0x10100],
                [Some(0x42), Some(0x43)],
                7,
                OBJECT_ACTION_CREATE,
                0,
                capture::MECHANISM_VALUE,
                0,
            ),
            // Derive match: accepted entry plus exact S1 reads phKey.
            (
                [5, ARG_NONE],
                [0x10000, 0],
                [Some(0x77), None],
                0,
                OBJECT_ACTION_DERIVE,
                1,
                capture::MECHANISM_VALUE,
                0x21,
            ),
            // Derive mismatch: S1 disagreement reads nothing.
            (
                [5, ARG_NONE],
                [0x10000, 0],
                [Some(0x77), None],
                0,
                OBJECT_ACTION_DERIVE,
                1,
                capture::MECHANISM_VALUE,
                0x393,
            ),
        ];
        for (case, vector) in vectors.iter().enumerate() {
            let (result_args, ptrs, words, rv, action, derive, status, mechanism) = *vector;
            let program = |target: &std::cell::RefCell<adapter::FakeTarget>| {
                for (slot, word) in words.iter().enumerate() {
                    match word {
                        Some(word) => target.borrow_mut().set_word(ptrs[slot], *word),
                        None if ptrs[slot] != 0 => target.borrow_mut().set_fail(ptrs[slot]),
                        None => {}
                    }
                }
            };
            // Shared-core oracle.
            let core_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            program(&core_target);
            let present = [result_args[0] != ARG_NONE, result_args[1] != ARG_NONE];
            let derive_entry = match derive {
                1 => DeriveEntry::Accepted(ScalarDeriveMechanism::DhPkcs),
                _ => DeriveEntry::Unavailable,
            };
            let authorized = if action == OBJECT_ACTION_DERIVE {
                let ok = p11scope_ebpf_common::object_capture::authorize_derive_return(
                    derive_entry,
                    rv,
                    status,
                    mechanism,
                );
                [ok, ok]
            } else {
                [true, true]
            };
            let (reader, _) = adapter::readers(&core_target);
            let (verdict, core_words) = capture_return_handles(
                present,
                authorized,
                ptrs,
                rv,
                adapter::owner_ready_authority(),
                layout,
                reader,
            );
            // Production adapter on the identical vector.
            let prod_target = std::cell::RefCell::new(adapter::FakeTarget::new(w));
            program(&prod_target);
            let (_, mut row) = derive_harness();
            row.action = action;
            row.result_args = result_args;
            let mut side = p11scope_ebpf_common::object_wire::ObjectStart {
                descriptor_index: 23,
                phase: 2,
                derive,
                result_ptrs: ptrs,
                ..Default::default()
            };
            let (reader, _) = adapter::readers(&prod_target);
            let filled = adapter_fill_return(
                Some(&mut side),
                23,
                Some(&row),
                rv,
                layout,
                status,
                mechanism,
                true,
                reader,
            );
            assert!(
                filled,
                "{layout:?} case {case}: joined battery always fills"
            );
            assert_eq!(
                side.result_statuses, verdict.statuses,
                "{layout:?} case {case}: statuses match the core"
            );
            assert_eq!(
                side.result_ptrs, core_words,
                "{layout:?} case {case}: words match the core"
            );
            assert_eq!(
                u32::from(side.flags),
                verdict.object_flags,
                "{layout:?} case {case}: flags match the core"
            );
            assert_eq!(
                prod_target.borrow().log(),
                core_target.borrow().log(),
                "{layout:?} case {case}: read sets match the core"
            );
        }
    }
}

/// G03/E2: the production emission cleanup decision retires before
/// gating. `emission_finalize` — the shared production function the BPF
/// return root calls — attempts the injected removal on ALL four
/// (emitted x retired) cells, never short-circuited by emission
/// failure; it submits only when both hold and faults otherwise. The
/// `emitted && remove()` mutant (skipped cleanup on emission failure)
/// fails here: the emitted=false cells observe zero attempts.
#[test]
fn object_emission_finalize_always_attempts_removal() {
    use p11scope_ebpf_common::object_flow::emission_finalize;
    for emitted in [false, true] {
        for retired in [false, true] {
            let mut attempts = 0;
            let outcome = emission_finalize(emitted, || {
                attempts += 1;
                retired
            });
            assert_eq!(
                attempts, 1,
                "emitted={emitted} retired={retired}: the removal is attempted exactly once"
            );
            assert_eq!(
                outcome.submitted,
                emitted && retired,
                "emitted={emitted} retired={retired}: submit only on both"
            );
            assert_eq!(
                outcome.faulted,
                !(emitted && retired),
                "emitted={emitted} retired={retired}: fault on either failure"
            );
        }
    }
}

fn pin_root_refusals_retire() {
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF return root");
    let returned = source_between(
        &source,
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    // Ready/agreement refusal arms retire ownership before returning, in
    // the generic journal-bearing copy and in the split ordinary copy
    // (which retires through the owned removal without a journal reason).
    let generic = source_between(
        &source,
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    let ordinary_copy = source_between(
        &source,
        "fn object_return_ordinary(",
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
    );
    for (copy, region, removal) in [
        (
            "generic",
            generic,
            "start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)",
        ),
        ("ordinary", ordinary_copy, "owned_start_remove(&key, true)"),
    ] {
        for arm in ["if ready.is_none() {", "if !agreed {"] {
            let at = region
                .find(arm)
                .unwrap_or_else(|| panic!("{copy} return must keep its {arm} refusal arm"));
            let end = region[at..].find("\n    }\n").expect("refusal arm closes");
            let body = &region[at..at + end];
            let expected = if copy == "generic" && arm == "if !agreed {" {
                "start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_ABI_REFUSED)"
            } else {
                removal
            };
            assert!(
                body.contains(expected),
                "{copy} {arm} must retire ownership"
            );
            assert!(
                body.contains("p11_object_fault()"),
                "{copy} {arm} must fault visibly"
            );
        }
    }
    // The object branch alone owns late retirement; ordinary returns
    // already retired before accounting and cannot delete twice.
    let object = &returned[returned
        .find("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        .expect("object branch")..];
    let image_at = object
        .find("image_pair_matches(unsafe { (*start).image }, image)")
        .expect("object return must retain its live START image refusal");
    let image_end = object[image_at..]
        .find("EVIDENCE_SEMANTIC_CAPTURE_FAILURES")
        .expect("image arm books its loss");
    let image_body = &object[image_at..image_at + image_end];
    for marker in [
        "start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_IDENTITY_REFUSED)",
        "p11_object_fault()",
    ] {
        assert!(
            image_body.contains(marker),
            "object image refusal must {marker}"
        );
    }
    let ordinary = source_between(
        returned,
        "fn ordinary_return(",
        "fn object_return_ordinary(",
    );
    assert_eq!(
        ordinary.matches("owned_start_remove(&key, true)").count(),
        1,
        "ordinary retirement happens once before accounting"
    );
    // Emission cleanup is the shared production decision: the root
    // calls `emission_finalize` exactly once with the checked removal,
    // then gates on its verdict. No inline retirement may remain for a
    // mutant to short-circuit, and no read may run after a failed
    // emission.
    assert_eq!(
        object.matches("emission_finalize(").count(),
        1,
        "emission must delegate its cleanup decision to the shared production function"
    );
    assert!(
        !returned.contains("let retired = "),
        "no inline retirement may bypass the shared decision"
    );
    let finalize = object
        .find("emission_finalize(emitted")
        .expect("emission delegates with its chained stage result");
    let stmt_end = object[finalize..]
        .find(';')
        .expect("delegated call terminates");
    let stmt = &object[finalize..finalize + stmt_end];
    assert!(
        stmt.contains("start_remove_for::<JOURNAL>(&key, true, reason)"),
        "the delegated decision must carry the checked removal"
    );
    let gate = object
        .find("if !outcome.submitted")
        .expect("emission keeps its success gate");
    assert!(
        finalize < gate,
        "the delegated decision must precede the emission gate"
    );
    let discard = object
        .rfind("entry.discard(0)")
        .expect("failed emission discards");
    let tail_region = &object[finalize..discard];
    for forbidden in [
        "p11_object_side_get",
        "object_fill_return(",
        "object_emit_find(",
        "read_word(",
    ] {
        assert!(
            !tail_region.contains(forbidden),
            "no {forbidden} may run after a failed emission"
        );
    }
}

/// G03/E2: every root-level return refusal attempts owned cleanup through
/// the checked owner path. Missing/non-ready side, attached-descriptor
/// and ABI mismatch, image refusal and failed fill/emission each scrub
/// and remove identifiable owned state, settle or explicitly fail the
/// lease, emit no successful tail and fault before returning; unproved
/// ownership never authorizes forced deletion. The native fixture drives
/// the real owner transactions; the emission cleanup decision itself is
/// the shared production `emission_finalize` (executed by
/// `object_emission_finalize_always_attempts_removal`, with the
/// `emitted && remove()` mutant failing there); the pins bind the root
/// arms and the single delegation call.
#[test]
fn object_root_refusal_always_attempts_owned_cleanup() {
    owner_fixture::run_object_subcommand(
        "object_producer_return_refusals_retire_owned_state",
        "object custody return refusals passed",
    );
    pin_root_refusals_retire();
}
