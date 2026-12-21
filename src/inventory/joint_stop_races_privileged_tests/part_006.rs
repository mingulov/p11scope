
#[test]
fn stop_reconciliation_refuses_a_breakdown_mismatch() {
    // The row claims two shed calls but its labels sum to one.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "2 calls shed without a route (unobserved=1) with 2 bindings",
    );
    assert_semantic_reconciled(
        &mut coordinator,
        2,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 13, 1, 0]),
        ],
    )
    .expect_err("a breakdown mismatch must fail");
}

#[test]
fn stop_reconciliation_refuses_capacity_shed() {
    // Capacity shed has no lane counter, so any capacity row fails
    // even when the per-caller counts balance.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic call outcome capacity",
        "1 calls refused at the bounded finalization limit",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("a capacity gap must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("capacity"),
        "the failure names capacity: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_foreign_shed() {
    // Only fixtures call in this cell: a foreign-shed row names loss
    // outside the two owners.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted from other callers",
        "1 calls shed without a route (unobserved=1) from callers other than the 2 bound callers",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("a foreign shed row must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("foreign"),
        "the failure names foreign shed: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_a_non_slot_conversion_cause() {
    // A coverage input refusal for A is not a count-only slot
    // refusal: it must fail rather than hide in the deficit.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        Some(1),
        None,
        "semantic input refused",
        "coverage",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("a non-slot conversion cause must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("slot"),
        "the failure names the slot-only rule: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_an_instance_gap_without_a_refused_call() {
    // A retained per-call row with inst=0 is a gap without a count.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        Some(1),
        Some(1),
        "instance semantics refused",
        "instance_unproven",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("an instance gap without a refused call must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("without a refused call"),
        "the failure names the gap-without-count: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_suppressed_slot_disclosure() {
    // B's slot refusal balances its counts, but another distinct gap
    // overflowed the bound: the slot count is unproven.
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::new(8, 8, 8, 1, 8, 8).expect("a one-gap bound"),
    )
    .expect("a test coordinator builds");
    record_test_gap(
        &mut coordinator,
        Some(2),
        None,
        "semantic input refused",
        "slot",
    );
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "other subject",
        "other reason",
    );
    assert_eq!(
        coordinator.registry().gaps_suppressed(),
        1,
        "the second distinct gap suppresses"
    );
    assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("a suppressed slot disclosure must fail");
}

#[test]
fn stop_reconciliation_refuses_a_missing_owner() {
    // One owner cannot reconcile two callers: B's loss would be
    // invisible.
    let mut coordinator = reconciliation_test_coordinator();
    assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[stop_owner("a", 1, 1, [2, 0, 2, 0, 0])],
    )
    .expect_err("a single owner must fail");
}

#[test]
fn stop_reconciliation_refuses_duplicate_owners() {
    // Two ledgers for one caller leave the other caller uncovered.
    let mut coordinator = reconciliation_test_coordinator();
    assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("a2", 1, 1, [2, 0, 2, 0, 0]),
        ],
    )
    .expect_err("duplicate owners must fail");
}

#[test]
fn stop_reconciliation_refuses_over_attribution() {
    // A attributes more calls than its semantic ledger holds.
    let mut coordinator = reconciliation_test_coordinator();
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 3, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("over-attribution must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("over-attributes"),
        "the failure names over-attribution: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_over_refused_slots() {
    // A refuses more slots than its count-only ledger holds.
    let mut coordinator = reconciliation_test_coordinator();
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 1, 0]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("over-refused slots must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("over-refuses"),
        "the failure names over-refusal: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_a_blank_shed_cause() {
    // Otherwise balanced (one disclosed shed, B one short), but the
    // retained row leaves the cause blank: a counted shed with no
    // named reason is not disclosed loss.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed without a route (=1) with 2 bindings",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        1,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect_err("a blank shed cause must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("counted total"),
        "the failure names the unparsable row: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_an_unknown_shed_cause() {
    // Otherwise balanced, but the cause names no route-loss reason:
    // only the producer vocabulary discloses shed.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed without a route (test=1) with 2 bindings",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        1,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect_err("an unknown shed cause must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("counted total"),
        "the failure names the unparsable row: {text}"
    );
}

#[test]
fn stop_reconciliation_accepts_a_dropped_batch_shed() {
    // The second producer template discloses the same balanced shed:
    // one call from a dropped batch with a named cause.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed from a dropped abandoned batch (unobserved=1) with 2 bindings",
    );
    assert_semantic_reconciled(
        &mut coordinator,
        1,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect("a dropped-batch shed with a named cause reconciles");
}

#[test]
fn stop_reconciliation_refuses_a_blank_dropped_batch_cause() {
    // Dropped-batch shape with a blank cause: balanced counts do not
    // excuse an unnamed reason.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed from a dropped abandoned batch (=1) with 2 bindings",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        1,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect_err("a blank dropped-batch cause must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("counted total"),
        "the failure names the unparsable row: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_a_shed_row_with_an_unparsable_binding_count() {
    // Named cause and balanced counts, but the binding count is not
    // a number: the row matches neither producer template.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed without a route (unobserved=1) with two bindings",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        1,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect_err("an unparsable binding count must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("counted total"),
        "the failure names the unparsable row: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_a_shed_row_with_an_unknown_drop_word() {
    // Named cause and balanced counts, but the drop word names no
    // producer batch: the row matches neither template.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed from a dropped bogus batch (unobserved=1) with 2 bindings",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        1,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect_err("an unknown drop word must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("counted total"),
        "the failure names the unparsable row: {text}"
    );
}

/// Seal pending across stop, live (stop-time seal stall): the Finish
/// holds its seal take with the test seam (partition contention,
/// pending) across the production stop, with the held call still in
/// flight. The Finish is the single stop (FinishStop runs the H0 stop
/// inside the Finish drive; no direct capture stop, no q2 Running
/// quantum): its seal holds while the hold masks the Stopped latch,
/// and clearing the hold lets the take hit its final Stopped refusal
/// (no retry). The feeds fall back at once, and their calls land in
/// named capture-ended gaps with their exact counts. The Finish then
/// publishes, winds down, and hands off with no latch, no trip, no
/// abandon and no semantic_unavailable. Before the fix the stopped
/// take read as partition contention and every delivery retried
/// forever (the live s12b/s12c finish stall); before the r3 fix the
/// fallback refused its incomplete entries and the Finish abandoned.
#[test]
#[ignore = "privileged: live Joint seal pending across stop falls back with named loss"]
fn privileged_joint_seal_pending_across_stop_falls_back_live_lp64() -> Result<()> {
    seal_cell_across_stop(false)
}

/// Busy-host shed across stop, live: the same cell with its q1 shed
/// forced deterministically (every q1 tick sheds with the real
/// CoverageFault label and counting). The shed is acceptable only as
/// a counted, named gap (partial, never stop): the held call stays
/// in flight across the production Finish, the Finish publishes, and
/// the verdict pins the exact shed records plus the end-state
/// equation. Silent shedding, or a Finish that abandons, is red.
#[test]
#[ignore = "privileged: live Joint shed across stop publishes with named loss"]
fn privileged_joint_seal_shed_across_stop_falls_back_live_lp64() -> Result<()> {
    seal_cell_across_stop(true)
}
