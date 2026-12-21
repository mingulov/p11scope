
fn pin_continuity_gate_precedes_fills() {
    let source = bpf_source();
    // Each object copy fills continuity and gates on the join before
    // every object result read; the refused gate arm retires ownership
    // through the copy's own removal and faults, preserves only the
    // ordinary base, then discards the unfilled object reservation.
    // The ordinary copy retires through the owned removal, the generic
    // copy through the journal removal with its identity reason.
    for (name, start, end, retire) in [
        (
            "ordinary copy",
            "fn object_return_ordinary(",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
            "owned_start_remove(&key, true)",
        ),
        (
            "generic copy",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
            "pub extern \"C\" fn p11_link_fork_allowed",
            "start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_IDENTITY_REFUSED)",
        ),
    ] {
        let body = source_between(&source, start, end);
        let continuity = body
            .find("p11_instance_return(&key,")
            .unwrap_or_else(|| panic!("{name} must fill continuity on the object arm"));
        let gate = body
            .find("continuity_joins(")
            .unwrap_or_else(|| panic!("{name} must gate object reads on the shared stamp join"));
        let fill = body
            .find("object_fill_return(")
            .unwrap_or_else(|| panic!("{name} emission fills after the gate"));
        let find = body
            .find("object_emit_find(")
            .unwrap_or_else(|| panic!("{name} Find emits after the gate"));
        assert!(
            continuity < gate && gate < fill && fill < find,
            "{name}: continuity fill, join gate, result fill and Find emission must run in that order"
        );
        let arm = &body[gate..fill];
        for marker in ["entry.discard(0)", retire, "p11_object_fault()"] {
            assert!(
                arm.contains(marker),
                "{name}: the refused gate arm must {marker} before any object read"
            );
        }
        // The copy threads its verdict into the fill adapters, which
        // enforce it again inside the executed production flow.
        let filled_call = source_between(body, "let filled = object_fill_return(", ");");
        assert!(
            filled_call.contains("joined"),
            "{name}: the result fill must receive the root continuity verdict"
        );
        let emitted_call = source_between(body, "let emitted =", ";");
        assert!(
            emitted_call.contains("joined"),
            "{name}: Find emission must receive the root continuity verdict"
        );
    }
    // Delegation: the BPF wrappers bind BPF-local state and call the
    // shared adapters the harness executes — no second inline copy.
    for (wrapper, shared) in [
        ("fn object_fill_return(", "adapter_fill_return_control("),
        ("fn object_tail_fill(", "adapter_tail_fill("),
        ("fn object_emit_find(", "adapter_emit_find_control("),
    ] {
        let body = source_between(&source, wrapper, "\n}\n");
        assert_eq!(
            body.matches(shared).count(),
            1,
            "{wrapper} must delegate to exactly one shared {shared}"
        );
    }
    // Executed order: inside the shared fill, the continuity gate runs
    // before any slot read.
    let flow = std::fs::read_to_string("crates/ebpf-common/src/object_flow.rs")
        .expect("read shared adapter flow");
    let shared_fill = source_between(
        &flow,
        "pub fn adapter_fill_return(",
        "pub unsafe fn adapter_tail_fill(",
    );
    let shared_gate = shared_fill
        .find("if !joined")
        .expect("the shared fill must gate on continuity");
    let first_read = shared_fill
        .find("slot_word(")
        .expect("the shared fill reads result words");
    assert!(
        shared_gate < first_read,
        "the executed fill must gate before its first read"
    );
}

/// Trace-cgroup accounting contract shared by every refused-join arm
/// (ordinary, generic, journal): the helper takes the coverage gate
/// (`bump`, silent when continuity was never active) and its returned
/// `unmatched` and `semantic` values must guard exactly one
/// corresponding bump each, and ring loss stays OutputFailed-only.
/// Comment- and whitespace-insensitive. Returns false for a dropped
/// gate, suppressed (`if unmatched && false`), unconditional
/// (`if true`), or missing bumps, and for any extra bump of these
/// kinds in the arm.
fn refused_join_accounting_guards_hold(arm: &str) -> bool {
    let code: String = arm
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect();
    let helper = "let(unmatched,semantic)=refused_join_accounting(outcome,bump);";
    let unmatched = "ifunmatched{bump_evidence(EVIDENCE_UNMATCHED_RETURNS);}";
    let semantic = "ifsemantic{bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);}";
    let loss = "ifoutcome==RefusedBaseOutcome::OutputFailed{bump_evidence(EVIDENCE_RING_LOSS);}";
    match (
        code.find(helper),
        code.find(unmatched),
        code.find(semantic),
        code.find(loss),
    ) {
        (Some(helper), Some(unmatched), Some(semantic), Some(loss)) => {
            // Ring loss precedes the helper and the helper precedes
            // both guards in every production arm; exactly one bump
            // of each kind (no suppressed duplicate, no extra
            // unconditional bump).
            loss < helper
                && helper < unmatched
                && unmatched < semantic
                && code
                    .matches("bump_evidence(EVIDENCE_UNMATCHED_RETURNS);")
                    .count()
                    == 1
                && code
                    .matches("bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);")
                    .count()
                    == 1
                && code.matches("bump_evidence(EVIDENCE_RING_LOSS);").count() == 1
        }
        _ => false,
    }
}

/// Mutation controls for one refused arm: a suppressed unmatched
/// bump, an unconditional unmatched bump, a missing semantic bump,
/// and a dropped coverage gate must all fail the accounting-guard
/// checker.
fn pin_refused_join_accounting_mutations(name: &str, arm: &str) {
    for (before, after) in [
        ("if unmatched {", "if unmatched && false {"),
        ("if unmatched {", "if true {"),
        ("bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);", ""),
        (
            "refused_join_accounting(outcome, bump)",
            "refused_join_accounting(outcome, true)",
        ),
    ] {
        assert!(
            arm.contains(before),
            "{name}: mutant must change the refused arm ({before:?})"
        );
        let mutant = arm.replacen(before, after, 1);
        assert!(
            !refused_join_accounting_guards_hold(&mutant),
            "{name}: the accounting guard must reject mutation of {before:?}"
        );
    }
}

/// Continuity refusal preserves the initialized ordinary return without
/// granting permission to fill an object tail. The shared adapter's executed
/// cleanup/output controls are covered by the common and raw decoder tests.
#[test]
fn object_return_refused_continuity_keeps_ordinary_base() {
    pin_continuity_gate_precedes_fills();
    let source = bpf_source();
    // Both object copies preserve exactly the initialized 368-byte base
    // on refused continuity: same output shape and stamps, same
    // outcome-split accounting (unmatched only when the retirement
    // failed, semantic capture otherwise), no fill/emission in the
    // refused arm, no second record on the healthy path. Only the
    // retirement differs per copy.
    for (name, start, end, retire) in [
        (
            "ordinary copy",
            "fn object_return_ordinary(",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
            "|| owned_start_remove(&key, true).is_ok()",
        ),
        (
            "generic copy",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
            "pub extern \"C\" fn p11_link_fork_allowed",
            "|| start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_IDENTITY_REFUSED).is_ok()",
        ),
    ] {
        let returned = source_between(&source, start, end);
        let arm = source_between(returned, "if !joined {", "let tail =");
        let preserve = arm.find("preserve_refused_base(").unwrap_or_else(|| {
            panic!("{name}: a refused object join must preserve one ordinary base after checked retirement")
        });
        let output = arm
            .find(".output::<EventRecord>(unsafe { &(*raw).base }, 0)")
            .unwrap_or_else(|| {
                panic!("{name}: copy exactly the initialized 368-byte EventRecord, with its original stamps")
            });
        let discard = arm
            .find("entry.discard(0)")
            .unwrap_or_else(|| panic!("{name}: release the original reservation"));
        assert!(
            preserve < output && output < discard,
            "{name}: output must run while the original reservation is owned"
        );
        assert!(
            arm.contains(retire),
            "{name}: refused arm must retire through its own removal"
        );
        assert!(arm.contains("RefusedBaseOutcome::OutputFailed"));
        assert!(arm.contains("bump_evidence(EVIDENCE_RING_LOSS)"));
        // Outcome-split accounting (trace-cgroup + guest-returns gate):
        // only a failed retirement bumps unmatched (genuinely no
        // recorded start); a retired start with a refused join bumps
        // semantic capture (observed call, withheld object detail)
        // when continuity was active and stays silent when never
        // active. The helper's returned values guard exactly one
        // corresponding bump each; ring loss stays OutputFailed-only.
        assert!(
            refused_join_accounting_guards_hold(arm),
            "{name}: refused arm must guard exactly one unmatched and one semantic bump from the helper"
        );
        pin_refused_join_accounting_mutations(name, arm);
        assert!(
            !arm[discard..].contains("raw"),
            "{name}: never read a discarded reservation"
        );
        assert!(!arm.contains("object_fill_return("));
        assert!(!arm.contains("object_tail_fill("));
        assert!(!arm.contains("object_emit_"));
        // Changed-image order (F4): the image refusal precedes the first
        // fill in the object return arm, so a return whose task image
        // changed retires before any read. The arm is
        // descriptor-agnostic; KEM flows through it (behind-required pin).
        assert_eq!(
            returned.matches("image_pair_matches").count(),
            1,
            "{name}: exactly one image check in the object arm"
        );
        let image_at = returned.find("image_pair_matches").unwrap();
        let fill_at = returned.find("object_fill_return(").unwrap();
        assert!(
            image_at < fill_at,
            "{name}: image refusal must precede the first fill"
        );
        let healthy = source_between(returned, "let tail =", "entry.submit(0)");
        assert!(
            !healthy.contains("EVENTS.output"),
            "{name}: healthy 608-byte returns do not copy a second record"
        );
    }
    // Journal copy (journal_roots.rs): the same accounting contract on
    // the third refused arm — the helper's returned values guard
    // exactly one corresponding bump each, ring loss stays
    // OutputFailed-only.
    let roots =
        std::fs::read_to_string("crates/ebpf/src/journal_roots.rs").expect("read journal roots");
    let journal = source_between(
        &roots,
        "let joined = unsafe { continuity_joins",
        "let Some(reason)",
    );
    assert!(
        refused_join_accounting_guards_hold(journal),
        "journal copy: refused arm must guard exactly one unmatched and one semantic bump from the helper"
    );
    pin_refused_join_accounting_mutations("journal copy", journal);
}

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
    pin_continuity_gate_precedes_fills();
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
    pin_continuity_gate_precedes_fills();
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
