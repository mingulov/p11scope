
#[test]
fn joint_branch_splits_s1_from_the_unattributed_default() {
    for fed in [false, true] {
        for starved in [false, true] {
            for shed in [false, true] {
                assert!(matches!(
                    joint_branch_from(2, true, fed, starved, shed),
                    JointBranch::Linked
                ));
                assert!(matches!(
                    joint_branch_from(0, false, fed, starved, shed),
                    JointBranch::S1
                ));
                assert!(matches!(
                    joint_branch_from(0, true, true, starved, shed),
                    JointBranch::FellBack
                ));
            }
        }
    }
    assert!(matches!(
        joint_branch_from(0, true, false, false, false),
        JointBranch::Unattributed
    ));
    assert!(matches!(
        joint_branch_from(0, true, false, true, false),
        JointBranch::ReceiptStarved
    ));
    assert!(matches!(
        joint_branch_from(0, true, false, true, true),
        JointBranch::ReceiptStarved
    ));
    assert!(matches!(
        joint_branch_from(0, true, false, false, true),
        JointBranch::CallsShed
    ));
}

#[test]
fn no_feed_tags_name_each_branch_cause() {
    assert_eq!(no_feed_branch_tag(&JointBranch::Linked), None);
    assert_eq!(no_feed_branch_tag(&JointBranch::S1), Some("s1-precluded"));
    assert_eq!(
        no_feed_branch_tag(&JointBranch::Unattributed),
        Some("no-feeds-unattributed")
    );
    assert_eq!(no_feed_reason(&JointBranch::Linked), None);
    assert_eq!(
        no_feed_reason(&JointBranch::S1),
        Some("no joint feeds with S1 seal (producers unlinked, zero installs)")
    );
    assert_eq!(
        no_feed_branch_tag(&JointBranch::ReceiptStarved),
        Some("no-feeds-receipt-starved")
    );
    let starved = no_feed_reason(&JointBranch::ReceiptStarved).expect("a cause");
    assert!(
        starved.contains("no_receipt") && starved.contains("partition"),
        "the starved cause names its typed gaps: {starved}"
    );
    assert_eq!(no_feed_receipt("no-feeds-receipt-starved"), starved);
    assert_eq!(
        no_feed_branch_tag(&JointBranch::CallsShed),
        Some("no-feeds-calls-shed")
    );
    let shed = no_feed_reason(&JointBranch::CallsShed).expect("a cause");
    assert!(shed.contains("shed"), "the shed cause names it: {shed}");
    assert_eq!(no_feed_receipt("no-feeds-calls-shed"), shed);
    assert_eq!(
        no_feed_branch_tag(&JointBranch::FellBack),
        Some("no-feeds-fell-back")
    );
    let fell_back = no_feed_reason(&JointBranch::FellBack).expect("a cause");
    assert!(
        fell_back.contains("none remained") && fell_back.contains("fallback"),
        "the fell-back cause names its count: {fell_back}"
    );
    assert_eq!(no_feed_receipt("no-feeds-fell-back"), fell_back);
    assert!(
        starved.contains("held caller") && starved.contains("caller-less"),
        "the starved cause binds no_receipt to the held caller and partition to \
         the session: {starved}"
    );
    assert!(
        shed.contains("not proven foreign"),
        "the shed cause never claims foreign shed: {shed}"
    );
    let unattributed = no_feed_reason(&JointBranch::Unattributed).expect("a cause");
    assert!(
        unattributed.contains("producers linked, zero installs unexplained"),
        "the unattributed cause reports what the cell sampled: {unattributed}"
    );
}

/// The join keeps a linked, feedless session serviced for exactly the
/// bound, never an unlinked one, and stops as soon as a feed installs.
#[test]
fn stop_join_services_a_linked_session_until_its_feed_or_the_bound() {
    assert!(
        stop_join_continues(0, true, 0),
        "one quantum is not a verdict"
    );
    assert!(stop_join_continues(0, true, STOP_JOIN_QUANTA - 1));
    assert!(!stop_join_continues(0, true, STOP_JOIN_QUANTA), "bounded");
    assert!(!stop_join_continues(1, true, 0), "a feed ends the join");
    assert!(!stop_join_continues(0, false, 0), "an S1 latch never waits");
    let mut quanta = 0;
    while stop_join_continues(0, true, quanta) {
        quanta += 1;
    }
    assert_eq!(quanta, STOP_JOIN_QUANTA);
}

/// A deferred admission or refused receipt is retried only on a
/// discovery pass: the join runs passes before the 2nd, 10th, 18th and
/// 26th quantum, never before the first, and four over the full bound.
#[test]
fn stop_join_runs_discovery_passes_on_its_schedule() {
    let due: Vec<u64> = (0..STOP_JOIN_QUANTA)
        .filter(|quanta| stop_join_pass_due(*quanta))
        .collect();
    assert_eq!(due, [1, 9, 17, 25]);
    for quanta in 0..=STOP_JOIN_QUANTA {
        assert_eq!(
            stop_join_passes_for(quanta),
            (0..quanta).filter(|q| stop_join_pass_due(*q)).count() as u64,
            "the pass count of a {quanta}-quantum join"
        );
    }
    assert_eq!(
        stop_join_passes_for(1),
        0,
        "a one-quantum join runs no pass"
    );
    assert_eq!(stop_join_passes_for(2), 1);
    assert_eq!(stop_join_passes_for(STOP_JOIN_QUANTA), 4);
}

/// The drive's join loop follows `stop_join_step` verbatim: a linked,
/// feedless session runs the full bound with its four passes; a feed
/// arriving after quantum `k` stops the join at `k` with the schedule's
/// passes; an unlinked latch never steps.
#[test]
fn stop_join_steps_until_a_feed_or_the_bound() {
    fn run(feed_after: Option<u64>, linked: bool) -> (u64, u64) {
        let (mut quanta, mut passes) = (0u64, 0u64);
        loop {
            let feeds = usize::from(feed_after.is_some_and(|k| quanta >= k));
            match stop_join_step(feeds, linked, quanta) {
                JoinStep::Stop => return (quanta, passes),
                JoinStep::PassThenQuantum => passes += 1,
                JoinStep::Quantum => {}
            }
            quanta += 1;
        }
    }
    assert_eq!(run(None, true), (STOP_JOIN_QUANTA, 4));
    assert_eq!(run(None, false), (0, 0));
    assert_eq!(run(Some(0), true), (0, 0));
    for k in 1..=STOP_JOIN_QUANTA {
        assert_eq!(
            run(Some(k), true),
            (k, stop_join_passes_for(k)),
            "feed after {k}"
        );
    }
    assert_eq!(stop_join_step(0, true, 0), JoinStep::Quantum);
    assert_eq!(stop_join_step(0, true, 1), JoinStep::PassThenQuantum);
    assert_eq!(stop_join_step(0, true, STOP_JOIN_QUANTA), JoinStep::Stop);
    assert_eq!(stop_join_step(1, true, 1), JoinStep::Stop);
    assert_eq!(stop_join_step(0, false, 1), JoinStep::Stop);
}

/// Shed proven foreign never names fixture loss: only the unproven
/// rest selects the calls-shed cause.
#[test]
fn lane_shed_split_separates_proven_foreign_shed() {
    assert_eq!(
        lane_shed_split_from(18, 1),
        LaneShedSplit {
            unproven: 17,
            foreign: 1
        }
    );
    assert_eq!(
        lane_shed_split_from(5, 5),
        LaneShedSplit {
            unproven: 0,
            foreign: 5
        },
        "foreign-only shed is not a calls-shed cause"
    );
    assert_eq!(lane_shed_split_from(0, 0), LaneShedSplit::default());
}

/// A no-feed probe's gap rows count repeats, the unit of its typed
/// counters: two registry entries of one (subject, reason) with 1 and 2
/// repeats are one row of 3.
#[test]
fn no_feed_gaps_sum_repeats_per_subject_and_reason() {
    let gaps = [
        ("semantic receipt refused", "partition", 1),
        ("semantic receipt refused", "partition", 2),
        ("semantic receipt refused", "domain", 4),
    ];
    assert_eq!(
        no_feed_gaps_from(gaps.into_iter()),
        vec![
            NoFeedGap {
                subject: "semantic receipt refused".to_string(),
                reason: "domain".to_string(),
                count: 4,
            },
            NoFeedGap {
                subject: "semantic receipt refused".to_string(),
                reason: "partition".to_string(),
                count: 3,
            },
        ]
    );
}

/// The fallback count reads only the named `joint_fallback_*`
/// endings of retained-S1 Joint feeds, with repeats.
#[test]
fn joint_fallbacks_count_only_their_named_endings() {
    let subject = crate::inventory_present::JOINT_RETAINED_S1_SUBJECT;
    let gaps = [
        (subject, "joint_fallback_unsealable", 2),
        (subject, "joint_fallback_no_owner", 3),
        (subject, "joint_seal_refused", 5),
        ("semantic receipt refused", "joint_fallback_unsealable", 7),
    ];
    assert_eq!(joint_fallbacks_from(gaps.into_iter()), 5);
    assert_eq!(joint_fallbacks_from(std::iter::empty()), 0);
}

#[test]
#[should_panic(expected = "the join runs its scheduled discovery passes")]
fn stop_ledger_refuses_a_no_feed_verdict_without_discovery_passes() {
    let mut ledger = full_stop_ledger();
    ledger.open(0).link(
        &JointBranch::ReceiptStarved,
        StopJoin {
            passes: 0,
            ..SPENT_JOIN
        },
    );
}

/// The join's pass is a real discovery pass, driven before the quantum
/// it is scheduled for; the pin reads the drive above its own body and
/// strips line comments.
#[test]
fn stop_join_drives_a_discovery_pass_when_due() {
    let source = crate::test_support::split_sources::read(
        "src/inventory/joint_stop_races_privileged_tests.rs",
    );
    let head = source
        .split_once("fn stop_join_drives_a_discovery_pass_when_due(")
        .expect("the pin keeps its name")
        .0;
    let drive = head
        .split_once("fn run_stop_offset(")
        .expect("the drive keeps its name")
        .1;
    let code: String = drive
        .lines()
        .map(|line| line.split("//").next().unwrap_or("").trim())
        .collect();
    assert!(
        code.contains(concat!(
            "let mut join = StopJoin::default();",
            "loop {",
            "let step = stop_join_step(",
            "coordinator.registry().joint_feeds(),",
            "coordinator.registry().journal_linked(),",
            "join.quanta,",
            ");",
            "if step == JoinStep::Stop {",
            "break;",
            "}",
            "if step == JoinStep::PassThenQuantum {",
            "drive_native_passes_until(&mut coordinator, &mut |passes| Ok(passes >= 1))?;",
            "join.passes += 1;",
            "}",
            "join.quanta += 1;",
            "service_to_published(",
            "&mut lane,",
            "&mut coordinator,",
            "false,",
            "&format!(\"{tag}-join{}\", join.quanta),",
            ")?;",
            "}",
            "join.feeds = coordinator.registry().joint_feeds() as u64;",
        )),
        "the join follows stop_join_step: stops when it says, drives a discovery pass \
         before its scheduled quantum, and records the feeds it ended with"
    );
}

/// Feeds that install during the join and then all fall back before
/// the linkage decision are product behavior, not a ledger bug: the
/// case links to its own fell-back cause, records the join it ended
/// (early, with feeds) and prints a failing no-feed terminal instead
/// of panicking.
#[test]
fn stop_ledger_records_feeds_that_fell_back_after_the_join() {
    assert!(matches!(
        joint_branch_from(0, true, true, false, false),
        JointBranch::FellBack
    ));
    let mut ledger = full_stop_ledger();
    completed_stop_cases(&mut ledger, 1);
    link_no_feed(ledger.open(1), JointBranch::FellBack);
    let case = &ledger.cases[1];
    assert_eq!(
        (
            case.branch,
            case.join_quanta,
            case.join_passes,
            case.join_feeds
        ),
        (Some("no-feeds-fell-back"), Some(3), Some(1), Some(2))
    );
    assert!(matches!(
        stop_terminal_of(ledger, Err(anyhow::anyhow!("not attempted"))),
        StopTerminal::NoFeed {
            case: 1,
            cause: "no-feeds-fell-back",
            ..
        }
    ));
}

/// A full-spend cause on a join that ended early is impossible in
/// the drive (the loop ends early only on a feed or an unlinked
/// latch), but its inputs are product state: the ledger records the
/// join as it was so the validator's `join-bound` check refuses the
/// record by name, never a panic that prints no record.
#[test]
fn stop_ledger_records_an_early_join_for_every_linked_no_feed_cause() {
    for branch in [
        JointBranch::ReceiptStarved,
        JointBranch::CallsShed,
        JointBranch::Unattributed,
    ] {
        let mut ledger = full_stop_ledger();
        let case = ledger.open(0);
        case.link(
            &branch,
            StopJoin {
                quanta: 1,
                passes: 0,
                feeds: 0,
            },
        );
        assert_eq!(
            (case.join_quanta, case.join_passes, case.join_feeds),
            (Some(1), Some(0), Some(0))
        );
    }
}

#[test]
#[should_panic(expected = "the join spends at most")]
fn stop_ledger_refuses_a_join_past_its_bound() {
    let mut ledger = full_stop_ledger();
    ledger.open(0).link(
        &JointBranch::Linked,
        StopJoin {
            quanta: STOP_JOIN_QUANTA + 1,
            ..SPENT_JOIN
        },
    );
}

/// The starvation cause counts the exact frozen codes with repeats and
/// nothing else; a starved case is a failing no-feed terminal.
#[test]
fn receipt_starvation_counts_only_its_typed_codes() {
    const HELD: u32 = 1;
    const OTHER: u32 = 2;
    let gaps = [
        (
            Some(HELD),
            "semantic admission deferred",
            "semantic_unavailable:no_receipt",
            3,
        ),
        (None, "semantic receipt refused", "partition", 2),
        (Some(HELD), "semantic receipt refused", "domain", 5),
        (
            Some(HELD),
            "semantic admission deferred",
            "semantic_unavailable:other",
            7,
        ),
        (None, "semantic calls unrouted", "partition", 11),
    ];
    assert_eq!(
        receipt_starvation_from(HELD, gaps.into_iter()),
        ReceiptStarvation {
            no_receipt: 3,
            partition: 2
        }
    );
    assert_eq!(
        receipt_starvation_from(HELD, std::iter::empty()),
        ReceiptStarvation::default()
    );
    // Another caller's deferral, a caller-less deferral and a partition
    // bound to a caller never name the held caller's receipt.
    let foreign = [
        (
            Some(OTHER),
            "semantic admission deferred",
            "semantic_unavailable:no_receipt",
            4,
        ),
        (
            None,
            "semantic admission deferred",
            "semantic_unavailable:no_receipt",
            6,
        ),
        (Some(HELD), "semantic receipt refused", "partition", 8),
    ];
    assert_eq!(
        receipt_starvation_from(HELD, foreign.into_iter()),
        ReceiptStarvation::default()
    );
    let mut ledger = full_stop_ledger();
    completed_stop_cases(&mut ledger, 2);
    link_no_feed(ledger.open(2), JointBranch::ReceiptStarved);
    assert!(matches!(
        stop_terminal_of(ledger, Err(anyhow::anyhow!("not attempted"))),
        StopTerminal::NoFeed {
            case: 2,
            cause: "no-feeds-receipt-starved",
            ..
        }
    ));
    let mut ledger = full_stop_ledger();
    link_no_feed(ledger.open(0), JointBranch::CallsShed);
    assert!(matches!(
        stop_terminal_of(ledger, Err(anyhow::anyhow!("not attempted"))),
        StopTerminal::NoFeed {
            case: 0,
            cause: "no-feeds-calls-shed",
            ..
        }
    ));
}

/// Empty coordinator for the reconciliation twins: the equation reads
/// only the registry gaps and the suppression counter, so no live
/// lane is needed.
fn reconciliation_test_coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .expect("a test coordinator builds")
}

/// Twin owner ledger: `counts` is (sem, count_only, api, slot, inst).
fn stop_owner(name: &'static str, caller: u32, module: u32, counts: [u64; 5]) -> StopOwnerLedger {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let [sem, count_only, api, slot, inst] = counts;
    StopOwnerLedger {
        name,
        caller: CallerId(caller),
        module: ModuleId(module),
        sem,
        count_only,
        entered: sem + count_only,
        api,
        slot,
        inst,
    }
}

fn record_test_gap(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    caller: Option<u32>,
    module: Option<u32>,
    subject: &str,
    reason: &str,
) {
    use crate::discovery::caller_registry::{CallerId, ModuleId, RegistryGap};
    coordinator.registry_mut().record_gap(RegistryGap {
        caller: caller.map(CallerId),
        module: module.map(ModuleId),
        pid: None,
        subject: subject.to_string(),
        reason: reason.to_string(),
        budget: None,
        units: None,
    });
    coordinator.registry_mut().publish();
}

#[test]
fn stop_reconciliation_accepts_healthy_two_owner_counts() {
    let mut coordinator = reconciliation_test_coordinator();
    assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect("healthy A=2/2 and B=15+1/16 reconcile");
}

#[test]
fn stop_reconciliation_refuses_cross_caller_compensation() {
    // An extra instance refusal charged to A must not hide a missing
    // B call: the pooled sums match (18 entered vs 16 api + 1 slot +
    // 1 inst) but per-caller A over-refuses and B under-accounts.
    let mut coordinator = reconciliation_test_coordinator();
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 1]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect_err("an A-side extra refusal hiding a B-side loss must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains('a') || text.contains('b'),
        "the failure names the offending caller: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_a_b_side_silent_loss_without_refusals() {
    // B loses one call with no refusal anywhere: no cap trips, so
    // only the caller-deficit equation can catch the shortfall.
    let mut coordinator = reconciliation_test_coordinator();
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect_err("a B-side silent loss with no refusals must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("deficit"),
        "the failure names the caller deficit: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_instance_refusal_without_retained_reason() {
    // A's counts balance only through its instance refusal, but no
    // retained gap row discloses that refusal for A's edge.
    let mut coordinator = reconciliation_test_coordinator();
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 1, 0, 1]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("an undisclosed instance refusal must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("instance"),
        "the failure names the instance disclosure: {text}"
    );
}

#[test]
fn stop_reconciliation_accepts_instance_refusal_with_retained_reason() {
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        Some(1),
        Some(1),
        "instance semantics refused",
        "instance_unproven",
    );
    assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 1, 0, 1]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect("a disclosed instance refusal reconciles");
}

#[test]
fn stop_reconciliation_accepts_disclosed_shed_per_caller() {
    // B is one call short and the lane shed counts and discloses it
    // in the named caller-less gap: each caller's deficit is
    // nonnegative and the deficits sum to the shed.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed without a route (unobserved=1) with 2 bindings",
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
    .expect("a counted and disclosed shed reconciles per caller");
}

#[test]
fn stop_reconciliation_settles_aggregated_shed_before_reading() {
    // Killing twin for the terminal settle inside
    // assert_semantic_reconciled: an aggregated (silent until settle)
    // shed must reconcile. Mutation: drop the settle and
    // unrouted_total reads 0 != lane_shed 3.
    let mut coordinator = reconciliation_test_coordinator();
    coordinator.registry_mut().record_aggregated_unrouted(
        "semantic calls unrouted".into(),
        3,
        vec![("unobserved".into(), 3)],
        2,
    );
    // Production commits records during the run; the terminal settle
    // inside the helper discloses them.
    coordinator.registry_mut().publish();
    assert_semantic_reconciled(
        &mut coordinator,
        3,
        "wp7-stop0-settle",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 12, 1, 0]),
        ],
    )
    .expect("a settled aggregated shed reconciles per caller");
}

#[test]
fn stop_reconciliation_refuses_instance_refusal_when_disclosure_suppressed() {
    // The instance reason row is retained for A, but another distinct
    // gap overflowed the bound: with suppression nonzero the lane
    // cannot prove no instance disclosure was dropped.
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
        Some(1),
        Some(1),
        "instance semantics refused",
        "instance_unproven",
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
            stop_owner("a", 1, 1, [2, 0, 1, 0, 1]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("a suppressed disclosure with instance refusals must fail");
}

#[test]
fn stop_reconciliation_accepts_caller_unbound_with_retained_reason() {
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        Some(1),
        Some(1),
        "instance semantics refused",
        "caller_unbound",
    );
    assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 1, 0, 1]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect("a disclosed caller_unbound refusal reconciles");
}

#[test]
fn stop_reconciliation_refuses_registration_only_reason_for_a_call_refusal() {
    // A's per-call refusal carries inst=1, but its only retained row
    // names a registration-only cause: the call disclosure is missing.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        Some(1),
        Some(1),
        "instance semantics refused",
        "negative_state_capacity",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 1, 0, 1]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("a registration-only reason must not disclose a call refusal");
    let text = format!("{error:?}");
    assert!(
        text.contains("per-call"),
        "the failure names the per-call reason class: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_shared_reason_when_registration_refused() {
    // The retained row names a per-call reason, but the caller also
    // refused a registration: the row could be the registration's,
    // so the call disclosure is unproven.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        Some(1),
        Some(1),
        "instance semantics refused",
        "instance_unproven",
    );
    coordinator
        .registry_mut()
        .note_registration_refused(crate::discovery::caller_registry::CallerId(1));
    let error = assert_semantic_reconciled(
        &mut coordinator,
        0,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 1, 0, 1]),
            stop_owner("b", 2, 2, [15, 1, 15, 1, 0]),
        ],
    )
    .expect_err("a shared reason with a refused registration must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("registration"),
        "the failure names the registration refusal: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_two_shed_with_one_disclosed() {
    // Two calls shed and missing, but the retained row accounts for
    // one: the deficits match the lane count while the disclosure
    // covers half the loss.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed without a route (unobserved=1) with 2 bindings",
    );
    let error = assert_semantic_reconciled(
        &mut coordinator,
        2,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 13, 1, 0]),
        ],
    )
    .expect_err("a half-disclosed shed must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("unrouted total"),
        "the failure names the unrouted total: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_shed_without_a_gap() {
    // The lane counts one shed call and B is one short, but no
    // retained row discloses it.
    let mut coordinator = reconciliation_test_coordinator();
    let error = assert_semantic_reconciled(
        &mut coordinator,
        1,
        "wp7-stop0-stop",
        &[
            stop_owner("a", 1, 1, [2, 0, 2, 0, 0]),
            stop_owner("b", 2, 2, [15, 1, 14, 1, 0]),
        ],
    )
    .expect_err("a shed count without a gap must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("unrouted total"),
        "the failure names the unrouted total: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_gap_without_a_shed_count() {
    // Healthy counts with no shed, but a retained row discloses one
    // shed call: a gap without the lane count.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "1 calls shed without a route (unobserved=1) with 2 bindings",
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
    .expect_err("a gap without a shed count must fail");
    let text = format!("{error:?}");
    assert!(
        text.contains("unrouted total"),
        "the failure names the unrouted total: {text}"
    );
}

#[test]
fn stop_reconciliation_refuses_an_unparsable_unrouted_total() {
    // The retained row names the shed subject but carries no counted
    // total: the oracle cannot verify the amount.
    let mut coordinator = reconciliation_test_coordinator();
    record_test_gap(
        &mut coordinator,
        None,
        None,
        "semantic calls unrouted",
        "shed happened",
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
    .expect_err("an unparsable unrouted total must fail");
}
