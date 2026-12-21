
/// F1 composition (combined tip): the real predicate + preservation +
/// the helper's outcome split. Healthy never-active emits silently
/// (0/0); failed retirement bumps unmatched (1, never semantic)
/// without output or ring loss; output failure bumps ring loss only;
/// an active predicate reports semantic on retired starts and
/// unmatched only on failed retirement. The final decision here is
/// the `refused_join_accounting` contract; the per-caller source pin
/// above binds it to production.
fn check_refused_retirement_composition(tag: &str) {
    use p11scope_ebpf_common::object_flow::{
        RefusedBaseOutcome, continuity_joins, join_refusal_bump, preserve_refused_base,
        refused_join_accounting,
    };
    use p11scope_ebpf_common::{InstanceContinuity, InstanceStamp, instance};
    use std::cell::Cell;

    let recorded = InstanceStamp {
        epoch: 7,
        global: 3,
        fault: 1,
        file_slot_plus1: 5,
        flags: instance::STAMP_VALID,
    };
    let blank = InstanceStamp::default();
    let continuity = InstanceContinuity {
        entry_ip: 0x1000,
        entry_stamp: blank,
        return_stamp: recorded,
    };
    assert!(
        !continuity_joins(&continuity),
        "{tag}: the guest fixture must refuse the join"
    );
    let bump = join_refusal_bump(&continuity, instance::COVERAGE_DISABLED);
    assert!(
        !bump,
        "{tag}: never-active unstamped predicate stays silent"
    );

    let final_decision =
        |bump: bool, outcome: RefusedBaseOutcome| refused_join_accounting(outcome, bump);
    let final_ring_loss = |outcome: RefusedBaseOutcome| outcome == RefusedBaseOutcome::OutputFailed;

    {
        let output_called = Cell::new(false);
        let fault_called = Cell::new(false);
        let outcome = preserve_refused_base(
            || true,
            || fault_called.set(true),
            || {
                output_called.set(true);
                true
            },
        );
        assert_eq!(
            outcome,
            RefusedBaseOutcome::Emitted,
            "{tag}: healthy retires and emits"
        );
        assert!(
            fault_called.get(),
            "{tag}: healthy still faults object continuity"
        );
        assert!(
            output_called.get(),
            "{tag}: healthy outputs the preserved base"
        );
        assert_eq!(
            final_decision(bump, outcome),
            (false, false),
            "{tag}: healthy never-active emits silently (0 unmatched, 0 semantic)"
        );
        assert!(!final_ring_loss(outcome), "{tag}: healthy has no ring loss");
    }
    {
        let output_called = Cell::new(false);
        let fault_called = Cell::new(false);
        let outcome = preserve_refused_base(
            || false,
            || fault_called.set(true),
            || {
                output_called.set(true);
                true
            },
        );
        assert_eq!(
            outcome,
            RefusedBaseOutcome::RetirementFailed,
            "{tag}: failed retirement reports RetirementFailed"
        );
        assert!(fault_called.get(), "{tag}: failed retirement still faults");
        assert!(
            !output_called.get(),
            "{tag}: failed retirement never outputs"
        );
        assert_eq!(
            final_decision(bump, outcome),
            (true, false),
            "{tag}: failed retirement bumps unmatched even when the predicate is silent"
        );
        assert!(
            !final_ring_loss(outcome),
            "{tag}: failed retirement is not ring loss"
        );
    }
    {
        let outcome = preserve_refused_base(|| true, || {}, || false);
        assert_eq!(outcome, RefusedBaseOutcome::OutputFailed);
        assert_eq!(
            final_decision(bump, outcome),
            (false, false),
            "{tag}: OutputFailed with a silent predicate stays silent"
        );
        assert!(
            final_ring_loss(outcome),
            "{tag}: OutputFailed bumps ring loss"
        );
    }
    {
        let active_bump = join_refusal_bump(&continuity, instance::COVERAGE_ENABLED);
        assert!(active_bump, "{tag}: active unstamped predicate bumps");
        for (outcome, expected) in [
            (RefusedBaseOutcome::Emitted, (false, true)),
            (RefusedBaseOutcome::OutputFailed, (false, true)),
            (RefusedBaseOutcome::RetirementFailed, (true, false)),
        ] {
            assert_eq!(
                final_decision(active_bump, outcome),
                expected,
                "{tag}: active predicate splits {outcome:?} into (unmatched, semantic) = {expected:?}"
            );
        }
    }
}

/// The pin itself is non-vacuous: it accepts the fixed shape and rejects
/// a dropped coverage gate, an unconditional unmatched bump, a missing
/// semantic bump, and a dropped ring-loss guard. Runs before the
/// production assertion so RED still proves the helper works. Uses the
/// journal refused shape when the journal end marker is given, so both
/// production spellings are covered.
fn assert_retirement_pin_is_nonvacuous(end_marker: &str) {
    let head = if end_marker == "let Some(reason)" {
        "if !unsafe { continuity_joins(&(*raw).continuity) } {"
    } else {
        "if !joined {"
    };
    let fixed = format!(
        "{head} let bump = join_refusal_bump(); let outcome = preserve_refused_base(); \
         entry.discard(0); if outcome == RefusedBaseOutcome::OutputFailed {{ \
         bump_evidence(EVIDENCE_RING_LOSS); }} \
         let (unmatched, semantic) = refused_join_accounting(outcome, bump); \
         if unmatched {{ bump_evidence(EVIDENCE_UNMATCHED_RETURNS); }} \
         if semantic {{ bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES); }} \
         return 0; }} {end_marker}"
    );
    assert!(
        refused_unmatched_is_retirement_aware(&fixed, end_marker),
        "the pin must accept the fixed shape"
    );
    let dropped_gate = fixed.replace(
        "refused_join_accounting(outcome, bump)",
        "refused_join_accounting(outcome, true)",
    );
    assert!(
        !refused_unmatched_is_retirement_aware(&dropped_gate, end_marker),
        "the pin must reject a dropped coverage gate"
    );
    let unconditional = fixed.replace("if unmatched {", "if true {");
    assert!(
        !refused_unmatched_is_retirement_aware(&unconditional, end_marker),
        "the pin must reject an unconditional unmatched bump"
    );
    let missing_semantic = fixed.replace(
        "if semantic { bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES); }",
        "",
    );
    assert!(
        !refused_unmatched_is_retirement_aware(&missing_semantic, end_marker),
        "the pin must reject a missing semantic bump"
    );
    let dropped_loss = fixed.replace(
        "if outcome == RefusedBaseOutcome::OutputFailed { bump_evidence(EVIDENCE_RING_LOSS); }",
        "",
    );
    assert!(
        !refused_unmatched_is_retirement_aware(&dropped_loss, end_marker),
        "the pin must reject a dropped ring-loss guard"
    );
}

#[test]
fn guest_returns_ordinary_retirement_failure_is_still_unmatched() {
    assert_retirement_pin_is_nonvacuous("let tail =");
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF roots");
    let (_, ordinary) = source
        .split_once("fn object_return_ordinary(")
        .expect("ordinary object half");
    let (ordinary, _) = ordinary
        .split_once("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        .expect("ordinary object half end");
    assert!(
        refused_unmatched_is_retirement_aware(ordinary, "let tail ="),
        "ordinary refused arm must gate the helper on the coverage predicate and split failed retirement from retired joins"
    );
    check_refused_retirement_composition("ordinary");
}

#[test]
fn guest_returns_generic_retirement_failure_is_still_unmatched() {
    assert_retirement_pin_is_nonvacuous("let tail =");
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF roots");
    let (_, object) = source
        .split_once("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        .expect("object half");
    let (object, _) = object
        .split_once("pub extern \"C\" fn p11_link_fork_allowed")
        .expect("object half end");
    assert!(
        refused_unmatched_is_retirement_aware(object, "let tail ="),
        "generic refused arm must gate the helper on the coverage predicate and split failed retirement from retired joins"
    );
    check_refused_retirement_composition("generic");
}

#[test]
fn guest_returns_journal_retirement_failure_is_still_unmatched() {
    assert_retirement_pin_is_nonvacuous("let Some(reason)");
    let source =
        std::fs::read_to_string("crates/ebpf/src/journal_roots.rs").expect("read journal roots");
    let (_, journal) = source
        .split_once("pub(crate) fn ordinary_return<Record: ReturnPayload>(")
        .expect("journal ordinary half");
    assert!(
        refused_unmatched_is_retirement_aware(journal, "let Some(reason)"),
        "journal refused arm must gate the helper on the coverage predicate and split failed retirement from retired joins"
    );
    check_refused_retirement_composition("journal");
}
