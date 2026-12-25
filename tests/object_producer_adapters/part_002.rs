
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

/// Each refusal arm of both object return copies retires the owned START and
/// faults before it returns; after the emission cleanup nothing reads START
/// or a side row, and the record is submitted only if that cleanup succeeded.
/// A kept row would be read by the thread's next call.
///
/// This reads the source: no host test runs the return probe, and the built
/// object does not tell one refusal arm from another.
fn check_return_refusals_retire() {
    let code = split_sources::read("crates/ebpf/src/main.rs")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ");
    for (copy, next, retire) in [
        (
            "fn object_return_ordinary(",
            "fn object_return<const JOURNAL: bool",
            "owned_start_remove(&key, true)",
        ),
        (
            "fn object_return<const JOURNAL: bool",
            "p11_link_fork_allowed",
            "start_remove_for::<JOURNAL>(",
        ),
    ] {
        let body = source_between(&code, copy, next);
        for refusal in [
            "if ready.is_none() {",
            "if !agreed {",
            "p11_link_current_identity(&mut image)",
        ] {
            let (_, arm) = body.split_once(refusal).expect(refusal);
            let (arm, _) = arm.split_once("return 0;").expect("the arm returns");
            assert!(arm.contains(retire), "{copy}: {refusal} must retire");
            assert!(arm.contains("p11_object_fault()"), "{copy}: {refusal} must fault");
        }
        let (_, after) = body.split_once("emission_finalize(").expect("emission cleanup");
        assert!(after.contains("if !outcome.submitted {"), "{copy}");
        assert!(after.find("if !outcome.submitted {") < after.find("entry.submit(0)"), "{copy}");
        assert_eq!(body.matches("entry.submit(0)").count(), 1, "{copy}");
        for read in ["(*start)", "&*start", "p11_object_side_get"] {
            assert!(!after.contains(read), "{copy}: {read} after the row was retired");
        }
    }
}

/// G03/E2: every root-level return refusal attempts owned cleanup through
/// the checked owner path, and unproved ownership never authorizes forced
/// deletion. The native fixture drives the real owner transactions; the
/// emission cleanup decision is the shared `emission_finalize` (run by
/// `object_emission_finalize_always_attempts_removal`).
#[test]
fn object_root_refusal_always_attempts_owned_cleanup() {
    owner_fixture::run_object_subcommand(
        "object_producer_return_refusals_retire_owned_state",
        "object custody return refusals passed",
    );
    check_return_refusals_retire();
}
