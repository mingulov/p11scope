
fn freshness_coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap()
}

pub(super) fn unexamined_application() -> crate::inspect_identity::InspectApplicationResult {
    crate::inspect_identity::InspectApplicationResult::Unknown(
        crate::inspect_identity::InspectIdentityUnknown::NotExamined,
    )
}

/// An applied pass records exactly its examined tasks: deep-scanned
/// and maps-matched members join cross-pass memory (even without a
/// generation), unselected and unreadable members stay fresh for a
/// retry, and a task from an earlier pass that this pass never saw is
/// pruned instead of lingering as scanned.
#[test]
fn applied_pass_records_only_examined_tasks() {
    use crate::discovery::scan_pass::MemberOutcome;
    use crate::inspect_system::{MemberStatus, ProcessRecord};
    let mut coordinator = freshness_coordinator();
    coordinator
        .engine
        .budget
        .pass_owner()
        .cursor_mut()
        .note_member_outcomes(&[((999_999_999, Some(7)), MemberOutcome::Examined, 0)]);
    let generation = |start_time| {
        Some(crate::inspect_system::MemberGeneration {
            start_time,
            exe: None,
        })
    };
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        generation(Some(110)),
    );
    let record = |pid, start_time, status| ProcessRecord {
        pid,
        status,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: Vec::new(),
        generation: generation(start_time),
        complete_scan: None,
        application: unexamined_application(),
        hints_examined: true,
    };
    catalog
        .processes
        .push(record(12, Some(120), MemberStatus::MapsMatched));
    catalog.processes.push(record(
        13,
        Some(130),
        MemberStatus::NotSelected { loss: None },
    ));
    catalog.processes.push(record(
        14,
        Some(140),
        MemberStatus::Unreadable {
            reason: "injected".into(),
        },
    ));
    catalog
        .processes
        .push(record(15, None, MemberStatus::Scanned));
    coordinator.note_applied_scan_tasks(&catalog);
    let expected: BTreeSet<(u32, Option<u64>)> = [(11, Some(110)), (12, Some(120)), (15, None)]
        .into_iter()
        .collect();
    assert_eq!(coordinator.scan_freshness_for_test(), expected);
}

/// Churn bound (v080-rss-churn-bound twin G3): enumeration memory
/// must not keep every departed churn child forever. A task the
/// latest pass no longer enumerates leaves `ever_enumerated` on
/// that pass (a departed pid can never re-verify, and a recycled
/// pid reads fresh), while tasks the latest pass still enumerates
/// stay remembered.
#[test]
fn applied_pass_evicts_departed_tasks_from_enumeration_memory() {
    use crate::inspect_system::{MemberStatus, ProcessRecord};
    let mut coordinator = freshness_coordinator();
    let generation = |start_time| {
        Some(crate::inspect_system::MemberGeneration {
            start_time,
            exe: None,
        })
    };
    let record = |pid, start_time, status| ProcessRecord {
        pid,
        status,
        objects: Vec::new(),
        generation: generation(start_time),
        complete_scan: None,
        application: unexamined_application(),
        hints_examined: true,
        own_work: 0,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
    };
    let mut first = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        generation(Some(110)),
    );
    first
        .processes
        .push(record(12, Some(120), MemberStatus::Scanned));
    coordinator.note_applied_scan_tasks(&first);
    assert_eq!(
        coordinator.ever_enumerated_for_test(),
        BTreeSet::from([(11, Some(110)), (12, Some(120))]),
        "the first pass remembers both enumerated tasks"
    );
    let second = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        generation(Some(110)),
    );
    coordinator.note_applied_scan_tasks(&second);
    assert_eq!(
        coordinator.ever_enumerated_for_test(),
        BTreeSet::from([(11, Some(110))]),
        "the departed churn child leaves enumeration memory on the next pass"
    );
}

/// Pid reuse through enumeration memory: a task the latest pass
/// re-enumerates under the same pid with a new start time drops its
/// old generation (reuse inherits nothing) and remembers the new one.
#[test]
fn applied_pass_evicts_reused_pid_from_enumeration_memory() {
    let mut coordinator = freshness_coordinator();
    let generation = |start_time| {
        Some(crate::inspect_system::MemberGeneration {
            start_time,
            exe: None,
        })
    };
    let first = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        generation(Some(110)),
    );
    coordinator.note_applied_scan_tasks(&first);
    assert_eq!(
        coordinator.ever_enumerated_for_test(),
        BTreeSet::from([(11, Some(110))]),
        "the first pass remembers the enumerated task"
    );
    let second = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        generation(Some(999)),
    );
    coordinator.note_applied_scan_tasks(&second);
    assert_eq!(
        coordinator.ever_enumerated_for_test(),
        BTreeSet::from([(11, Some(999))]),
        "pid reuse drops the old generation and remembers the new one"
    );
}

/// Unknown generations stay conservative through enumeration memory:
/// without positive start-time mismatch evidence nothing drops. Both
/// directions: a recorded `None` survives a proven live generation,
/// and a proven recorded generation survives a live `None`; the new
/// observations are remembered beside them.
#[test]
fn applied_pass_keeps_unknown_generation_tasks() {
    use crate::inspect_system::{MemberStatus, ProcessRecord};
    let mut coordinator = freshness_coordinator();
    let generation = |start_time| {
        Some(crate::inspect_system::MemberGeneration {
            start_time,
            exe: None,
        })
    };
    let record = |pid, start_time, status| ProcessRecord {
        pid,
        status,
        objects: Vec::new(),
        generation: generation(start_time),
        complete_scan: None,
        application: unexamined_application(),
        hints_examined: true,
        own_work: 0,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
    };
    let mut first = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        12,
        generation(None),
    );
    first
        .processes
        .push(record(13, Some(130), MemberStatus::Scanned));
    coordinator.note_applied_scan_tasks(&first);
    assert_eq!(
        coordinator.ever_enumerated_for_test(),
        BTreeSet::from([(12, None), (13, Some(130))]),
        "the first pass remembers both tasks"
    );
    let mut second = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        12,
        generation(Some(200)),
    );
    second
        .processes
        .push(record(13, None, MemberStatus::Scanned));
    coordinator.note_applied_scan_tasks(&second);
    assert_eq!(
        coordinator.ever_enumerated_for_test(),
        BTreeSet::from([(12, None), (12, Some(200)), (13, Some(130)), (13, None)]),
        "unknown generations keep both the recorded and the live task"
    );
}

/// The selection projection re-validates recorded start-times against
/// live `/proc`: the running test process projects examined, a
/// mismatched start-time reads fresh (pid reuse inherits nothing), a
/// nonexistent pid drops, and a task recorded without a start-time
/// stays examined (nothing verifiable, nothing dropped).
#[test]
fn scanned_projection_validates_start_time_against_live_proc() {
    use crate::discovery::scan_pass::MemberOutcome;
    let me = std::process::id();
    let live = crate::process::process_start_time(me).unwrap();
    let project = |tasks: &[(u32, Option<u64>)]| {
        let mut coordinator = freshness_coordinator();
        let outcomes: Vec<_> = tasks
            .iter()
            .map(|task| (*task, MemberOutcome::Examined, 0))
            .collect();
        coordinator
            .engine
            .budget
            .pass_owner()
            .cursor_mut()
            .note_member_outcomes(&outcomes);
        coordinator.tiers_for_selection().examined
    };
    assert_eq!(
        project(&[(me, Some(live))]),
        BTreeSet::from([me]),
        "the live incarnation projects examined"
    );
    assert!(
        project(&[(me, Some(live.wrapping_add(1)))]).is_empty(),
        "a mismatched start-time reads fresh"
    );
    assert!(
        project(&[(u32::MAX, Some(7))]).is_empty(),
        "a nonexistent pid drops"
    );
    assert_eq!(
        project(&[(u32::MAX, None)]),
        BTreeSet::from([u32::MAX]),
        "an unknown generation stays examined"
    );
}

/// Adopted bug-1 twin (ported): a deep-scanned member whose own
/// scan a truncating gap cut short stays fresh for a retry
/// instead of joining cross-pass memory.
#[test]
fn applied_pass_keeps_cut_short_members_fresh_for_retry() {
    use crate::inspect_system::{MemberStatus, ProcessRecord};
    let mut coordinator = freshness_coordinator();
    let generation = |start_time| {
        Some(crate::inspect_system::MemberGeneration {
            start_time,
            exe: None,
        })
    };
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        generation(Some(110)),
    );
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(11),
        subject: "libcopy.so".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
        generic: false,
        repeats: 1,
    });
    catalog.processes.push(ProcessRecord {
        pid: 12,
        status: MemberStatus::Scanned,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: Vec::new(),
        generation: generation(Some(120)),
        complete_scan: None,
        application: unexamined_application(),
        hints_examined: true,
    });
    coordinator.note_applied_scan_tasks(&catalog);
    let expected: BTreeSet<(u32, Option<u64>)> = [(12, Some(120))].into_iter().collect();
    assert_eq!(coordinator.scan_freshness_for_test(), expected);
}

/// Adopted bug-1 twin (ported): one member whose own scan
/// exhausts the pass window every pass keeps fresh retry
/// priority for `BUDGET_STOP_DEMOTE_AFTER` passes, then scans
/// after never-scanned members until one of its scans
/// completes.
#[test]
fn applied_pass_demotes_budget_stopped_member_behind_newcomers() {
    let mut coordinator = freshness_coordinator();
    let pid = std::process::id();
    let live = crate::process::process_start_time(pid).unwrap();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        pid,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(live),
            exe: None,
        }),
    );
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::StoppedDuringScan {
            full_allowance: true,
        };
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: "libcopy.so".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
        generic: false,
        repeats: 1,
    });
    for streak in 1..BUDGET_STOP_DEMOTE_AFTER {
        coordinator.note_applied_scan_tasks(&catalog);
        assert_eq!(
            coordinator.budget_stop_streaks_for_test(),
            BTreeMap::from([((pid, Some(live)), streak)]),
            "pass {streak} still retries the budget-stopped member first"
        );
        let tiers = coordinator.tiers_for_selection();
        assert!(
            !tiers.examined.contains(&pid) && !tiers.demoted.contains(&pid),
            "pass {streak}: the retrying member still counts as fresh"
        );
    }
    coordinator.note_applied_scan_tasks(&catalog);
    assert!(
        !coordinator
            .scan_freshness_for_test()
            .contains(&(pid, Some(live))),
        "the demoted member never joins examined memory"
    );
    assert_eq!(
        coordinator.tiers_for_selection().demoted,
        BTreeSet::from([pid]),
        "past the bound the stuck member scans after never-scanned pids"
    );
    // A gap-free scan completes it: the streak clears and the
    // member joins examined memory genuinely.
    catalog.skipped.clear();
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::NoBudgetStop;
    coordinator.note_applied_scan_tasks(&catalog);
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "completing a scan clears the streak"
    );
    assert_eq!(
        coordinator.scan_freshness_for_test(),
        BTreeSet::from([(pid, Some(live))]),
        "the completed scan joins examined memory"
    );
}

/// Adopted bug-1 twin (ported): the demotion files one bounded
/// named gap for the stuck member — exactly one row when the
/// streak reaches the bound, none while it stays stuck, and the
/// row stays once a later scan completes.
#[test]
fn demoted_member_files_one_bounded_gap_until_it_completes() {
    let mut coordinator = freshness_coordinator();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(110),
            exe: None,
        }),
    );
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::StoppedDuringScan {
            full_allowance: true,
        };
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(11),
        subject: "libcopy.so".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
        generic: false,
        repeats: 1,
    });
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    coordinator.registry.publish();
    let gaps: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.pid == Some(11))
        .collect();
    assert_eq!(gaps.len(), 1, "one named gap for the stuck member");
    assert_eq!(
        gaps[0].subject,
        format!("member scan budget-stopped {BUDGET_STOP_DEMOTE_AFTER} passes without completing")
    );
    assert!(
        gaps[0].reason.contains("pid 11")
            && gaps[0].reason.contains("capture budget stop")
            && gaps[0].reason.contains("scans after never-scanned members"),
        "the gap names the member, the stop and the yield: {}",
        gaps[0].reason
    );
    for _ in 0..2 {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    coordinator.registry.publish();
    assert_eq!(
        coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.pid == Some(11))
            .count(),
        1,
        "no per-pass flood while the member stays stuck"
    );
    catalog.skipped.clear();
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::NoBudgetStop;
    coordinator.note_applied_scan_tasks(&catalog);
    coordinator.registry.publish();
    assert_eq!(
        coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.pid == Some(11))
            .count(),
        1,
        "the completed scan keeps the episode's gap row"
    );
}

/// v0.7.2 I4: the demotion row is a scheduling note, never a loss.
/// While the member stays demoted it is a typed note (no gap in the
/// presentation); once a scan completes it clears; a new stuck
/// episode raises the same note again. The record compared is the
/// typed `(pid, class)` table, exactly.
#[test]
fn demotion_row_is_a_note_that_clears_on_completion() {
    use crate::discovery::caller_registry::{GapClass, NoteKind};
    let classes = |coordinator: &InventoryCoordinator<_>| -> Vec<(Option<u32>, GapClass)> {
        let registry = coordinator.registry();
        registry
            .gaps()
            .iter()
            .zip(registry.gap_classes())
            .filter(|(gap, _)| gap.subject == crate::discovery::scan_pass::demotion_gap_subject())
            .map(|(gap, class)| (gap.pid, *class))
            .collect()
    };
    let mut coordinator = freshness_coordinator();
    let stuck = |catalog: &mut crate::inspect_system::Catalog| {
        catalog.processes[0].work_disposition =
            crate::inspect_system::MemberWorkDisposition::StoppedDuringScan {
                full_allowance: true,
            };
        catalog.skipped = vec![crate::inspect_system::PidGap {
            pid: Some(11),
            subject: "libcopy.so".into(),
            reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
            generic: false,
            repeats: 1,
        }];
    };
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(110),
            exe: None,
        }),
    );
    stuck(&mut catalog);
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER - 1 {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    coordinator.registry.publish();
    assert_eq!(classes(&coordinator), Vec::new(), "not yet demoted");
    coordinator.note_applied_scan_tasks(&catalog);
    coordinator.registry.publish();
    assert_eq!(
        classes(&coordinator),
        vec![(Some(11), GapClass::Note(NoteKind::MemberDemoted))],
        "the demotion is a typed note"
    );
    coordinator.note_applied_scan_tasks(&catalog);
    coordinator.registry.publish();
    assert_eq!(
        classes(&coordinator),
        vec![(Some(11), GapClass::Note(NoteKind::MemberDemoted))],
        "a still-stuck pass changes nothing"
    );
    catalog.skipped.clear();
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::NoBudgetStop;
    coordinator.note_applied_scan_tasks(&catalog);
    coordinator.registry.publish();
    assert_eq!(
        classes(&coordinator),
        vec![(Some(11), GapClass::Cleared)],
        "a completed scan clears the note"
    );
    stuck(&mut catalog);
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    coordinator.registry.publish();
    assert_eq!(
        classes(&coordinator),
        vec![(Some(11), GapClass::Note(NoteKind::MemberDemoted))],
        "a new stuck episode raises the note again"
    );
}

/// Adopted bug-1 twin (ported): budget-stop streaks key by task
/// identity — a reused pid number with a new start-time restarts
/// instead of inheriting the old incarnation's streak.
#[test]
fn budget_stop_streak_restarts_on_pid_reuse() {
    let mut coordinator = freshness_coordinator();
    let generation = |start_time| {
        Some(crate::inspect_system::MemberGeneration {
            start_time,
            exe: None,
        })
    };
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        generation(Some(110)),
    );
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::StoppedDuringScan {
            full_allowance: true,
        };
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(11),
        subject: "libcopy.so".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
        generic: false,
        repeats: 1,
    });
    coordinator.note_applied_scan_tasks(&catalog);
    assert_eq!(
        coordinator.budget_stop_streaks_for_test(),
        BTreeMap::from([((11, Some(110)), 1)]),
    );
    catalog.processes[0].generation = generation(Some(200));
    coordinator.note_applied_scan_tasks(&catalog);
    assert_eq!(
        coordinator.budget_stop_streaks_for_test(),
        BTreeMap::from([((11, Some(200)), 1)]),
        "a reused pid inherits no streak"
    );
}

/// Adopted bug-1 twin (ported): the demotion streak counts only
/// scans a capture budget stop ended early; routine per-member
/// refusals without a budget stop keep fresh retry priority but
/// never accrue and never file the yield gap.
#[test]
fn demotion_streak_counts_only_budget_stops() {
    let mut coordinator = freshness_coordinator();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        None,
    );
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(11),
        subject: "libcopy.so".into(),
        reason: crate::discovery::scan::REPLACED_PROVIDER_REASON.into(),
        generic: false,
        repeats: 1,
    });
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(11),
        subject: "libcopy.so".into(),
        reason: "module has no comparable pinned identity; it was not attached".into(),
        generic: false,
        repeats: 1,
    });
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER + 2 {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "refusals without a budget stop never accrue"
    );
    coordinator.registry.publish();
    assert_eq!(
        coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.pid == Some(11))
            .count(),
        0,
        "no yield gap without a budget stop streak"
    );
    assert!(
        !coordinator.scan_freshness_for_test().contains(&(11, None)),
        "the refused member keeps fresh retry priority"
    );
    let tiers = coordinator.tiers_for_selection();
    assert!(
        !tiers.examined.contains(&11) && !tiers.demoted.contains(&11),
        "the refused member still scans first"
    );
}

/// Adopted bug-1 twin (ported): a member stopped at the pass
/// boundary on a drained residual never accrues, however often
/// the position repeats.
#[test]
fn budget_stop_without_full_allowance_never_accrues() {
    let mut coordinator = freshness_coordinator();
    let pid = std::process::id();
    let live = crate::process::process_start_time(pid).unwrap();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        pid,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(live),
            exe: None,
        }),
    );
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::StoppedDuringScan {
            full_allowance: false,
        };
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: "libcopy.so".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
        generic: false,
        repeats: 1,
    });
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER + 2 {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "an inherited shortage never accrues, however often it repeats"
    );
    coordinator.registry.publish();
    assert_eq!(
        coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.pid == Some(pid))
            .count(),
        0,
        "no yield gap for a member without own-exhaustion evidence"
    );
    assert!(
        !coordinator
            .scan_freshness_for_test()
            .contains(&(pid, Some(live))),
        "the boundary member keeps fresh retry priority"
    );
    let tiers = coordinator.tiers_for_selection();
    assert!(
        !tiers.examined.contains(&pid) && !tiers.demoted.contains(&pid),
        "the boundary member still scans first"
    );
}

/// Adopted bug-1 twin (ported): a stop tripped in view
/// preparation never accrues.
#[test]
fn view_preparation_stop_never_accrues() {
    let mut coordinator = freshness_coordinator();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(110),
            exe: None,
        }),
    );
    catalog.processes[0].status = crate::inspect_system::MemberStatus::Unreadable {
        reason: "the process generation could not be pinned".into(),
    };
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::StoppedInViewPreparation;
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(11),
        subject: "capture discovery".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
        generic: false,
        repeats: 1,
    });
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER + 2 {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "a view-preparation stop never accrues"
    );
    let tiers = coordinator.tiers_for_selection();
    assert!(
        !tiers.examined.contains(&11) && !tiers.demoted.contains(&11),
        "the member keeps fresh retry priority"
    );
}

/// Adopted bug-1 twin (ported): a member deferred before doing
/// any work never accrues.
#[test]
fn deferred_member_never_accrues() {
    let mut coordinator = freshness_coordinator();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(110),
            exe: None,
        }),
    );
    catalog.processes[0].status = crate::inspect_system::MemberStatus::Unreadable {
        reason: "the process generation could not be pinned".into(),
    };
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::DeferredBeforeWork;
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER + 2 {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "a deferred member never accrues"
    );
    let tiers = coordinator.tiers_for_selection();
    assert!(
        !tiers.examined.contains(&11) && !tiers.demoted.contains(&11),
        "the deferred member keeps fresh retry priority"
    );
}

/// Adopted bug-1 twin (ported): the accrual line is the member's
/// work, not its result variant — a degraded scan that engaged
/// the stop with the standard allowance accrues like a full scan.
#[test]
fn degraded_scan_with_full_allowance_stop_accrues() {
    let mut coordinator = freshness_coordinator();
    let pid = std::process::id();
    let live = crate::process::process_start_time(pid).unwrap();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        pid,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(live),
            exe: None,
        }),
    );
    catalog.processes[0].status = crate::inspect_system::MemberStatus::MemoryUnavailable {
        reason: "ptrace refused",
    };
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::StoppedDuringScan {
            full_allowance: true,
        };
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: "libcopy.so".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
        generic: false,
        repeats: 1,
    });
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER + 2 {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    assert_eq!(
        coordinator.budget_stop_streaks_for_test(),
        BTreeMap::from([((pid, Some(live)), BUDGET_STOP_DEMOTE_AFTER + 2)]),
        "a full-allowance stop accrues whatever the result variant"
    );
    assert_eq!(
        coordinator.tiers_for_selection().demoted,
        BTreeSet::from([pid]),
        "past the bound the stuck member scans after never-scanned pids"
    );
}

/// Own-spend accrual: a mid-queue member that tripped a budget stop
/// without the full allowance still accrues when its own turn spent
/// the pass allowance — the member that actually spent the window,
/// not the inherited-shortage boundary. A boundary member with small
/// own spend never accrues (see
/// `budget_stop_without_full_allowance_never_accrues`).
#[test]
fn hog_with_large_own_spend_accrues_without_full_allowance() {
    let mut coordinator = freshness_coordinator();
    let pid = std::process::id();
    let live = crate::process::process_start_time(pid).unwrap();
    let hog_spend = coordinator
        .engine
        .budget
        .pass_owner_ref()
        .work_allowance_for_scheduling();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        pid,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(live),
            exe: None,
        }),
    );
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::StoppedDuringScan {
            full_allowance: false,
        };
    catalog.processes[0].own_work = hog_spend;
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: "libcopy.so".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.into(),
        generic: false,
        repeats: 1,
    });
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    assert_eq!(
        coordinator.budget_stop_streaks_for_test(),
        BTreeMap::from([((pid, Some(live)), BUDGET_STOP_DEMOTE_AFTER)]),
        "a hog accrues on its own spend, without the full allowance"
    );
    assert_eq!(
        coordinator.tiers_for_selection().demoted,
        BTreeSet::from([pid]),
        "past the bound the hog scans after never-scanned pids"
    );
}
