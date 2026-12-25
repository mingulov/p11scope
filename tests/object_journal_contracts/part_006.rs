/// F1 composition (combined tip): the real predicate + preservation +
/// the helper's outcome split. Healthy never-active emits silently
/// (0/0); failed retirement bumps unmatched (1, never semantic)
/// without output or ring loss; output failure bumps ring loss only;
/// an active predicate reports semantic on retired starts and
/// unmatched only on failed retirement. The final decision here is
/// the `refused_join_accounting` contract, which the probe reading test
/// binds to the three return arms.
fn check_refused_retirement_composition() {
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
        "the guest fixture must refuse the join"
    );
    let bump = join_refusal_bump(&continuity, instance::COVERAGE_DISABLED);
    assert!(
        !bump,
        "never-active unstamped predicate stays silent"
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
            "healthy retires and emits"
        );
        assert!(
            fault_called.get(),
            "healthy still faults object continuity"
        );
        assert!(
            output_called.get(),
            "healthy outputs the preserved base"
        );
        assert_eq!(
            final_decision(bump, outcome),
            (false, false),
            "healthy never-active emits silently (0 unmatched, 0 semantic)"
        );
        assert!(!final_ring_loss(outcome), "healthy has no ring loss");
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
            "failed retirement reports RetirementFailed"
        );
        assert!(fault_called.get(), "failed retirement still faults");
        assert!(
            !output_called.get(),
            "failed retirement never outputs"
        );
        assert_eq!(
            final_decision(bump, outcome),
            (true, false),
            "failed retirement bumps unmatched even when the predicate is silent"
        );
        assert!(
            !final_ring_loss(outcome),
            "failed retirement is not ring loss"
        );
    }
    {
        let outcome = preserve_refused_base(|| true, || {}, || false);
        assert_eq!(outcome, RefusedBaseOutcome::OutputFailed);
        assert_eq!(
            final_decision(bump, outcome),
            (false, false),
            "OutputFailed with a silent predicate stays silent"
        );
        assert!(
            final_ring_loss(outcome),
            "OutputFailed bumps ring loss"
        );
    }
    {
        let active_bump = join_refusal_bump(&continuity, instance::COVERAGE_ENABLED);
        assert!(active_bump, "active unstamped predicate bumps");
        for (outcome, expected) in [
            (RefusedBaseOutcome::Emitted, (false, true)),
            (RefusedBaseOutcome::OutputFailed, (false, true)),
            (RefusedBaseOutcome::RetirementFailed, (true, false)),
        ] {
            assert_eq!(
                final_decision(active_bump, outcome),
                expected,
                "active predicate splits {outcome:?} into (unmatched, semantic) = {expected:?}"
            );
        }
    }
}
