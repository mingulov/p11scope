
/// Adopted bug-1 twin (ported): an unproven generation never
/// accrues; a later completion with a proven start-time examines
/// normally with no surviving streak.
#[test]
fn unknown_generation_stop_never_accrues_and_known_completion_examines() {
    let mut coordinator = freshness_coordinator();
    let pid = 999_999_999;
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        pid,
        None,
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
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "unproven stops never accrue"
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
        "no yield gap without a proven streak"
    );
    let tiers = coordinator.tiers_for_selection();
    assert!(
        !tiers.examined.contains(&pid) && !tiers.demoted.contains(&pid),
        "the unproven member keeps newcomer priority"
    );
    catalog.processes[0].generation = Some(crate::inspect_system::MemberGeneration {
        start_time: Some(100),
        exe: None,
    });
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::NoBudgetStop;
    catalog.skipped.clear();
    coordinator.note_applied_scan_tasks(&catalog);
    assert_eq!(
        coordinator.scan_freshness_for_test(),
        BTreeSet::from([(pid, Some(100))]),
        "the proven completion examines the member"
    );
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "no streak survives the proven completion"
    );
}

/// Adopted bug-1 twin (ported): a recycled pid keeps newcomer
/// priority across unproven stops, a proven reset and reuse.
#[test]
fn recycled_pid_after_unknown_stops_keeps_newcomer_priority() {
    let mut coordinator = freshness_coordinator();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        None,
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
    catalog.processes[0].generation = Some(crate::inspect_system::MemberGeneration {
        start_time: Some(100),
        exe: None,
    });
    catalog.processes[0].status = crate::inspect_system::MemberStatus::MapsMatched;
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::NoBudgetStop;
    catalog.skipped.clear();
    coordinator.note_applied_scan_tasks(&catalog);
    catalog.processes[0].generation = Some(crate::inspect_system::MemberGeneration {
        start_time: Some(200),
        exe: None,
    });
    catalog.processes[0].status = crate::inspect_system::MemberStatus::Unreadable {
        reason: "the process generation could not be pinned".into(),
    };
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::DeferredBeforeWork;
    coordinator.note_applied_scan_tasks(&catalog);
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "no streak survives the proven reset and the reuse"
    );
    let tiers = coordinator.tiers_for_selection();
    assert!(
        !tiers.examined.contains(&11) && !tiers.demoted.contains(&11),
        "the recycled newcomer keeps newcomer priority"
    );
    assert_eq!(
        tiers.order_under_cap(&[11, 12]),
        vec![11, 12],
        "the recycled newcomer scans before incumbents"
    );
}

/// Adopted bug-1 twin (ported): a pid absent from a pass's census
/// drops its proven streak, so a later reuse inherits nothing.
#[test]
fn absent_pid_drops_proven_streak_before_reuse() {
    let mut coordinator = freshness_coordinator();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        Some(crate::inspect_system::MemberGeneration {
            start_time: Some(100),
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
    assert_eq!(
        coordinator.budget_stop_streaks_for_test(),
        BTreeMap::from([((11, Some(100)), BUDGET_STOP_DEMOTE_AFTER)]),
        "the proven member accrues to the bound first"
    );
    catalog.processes[0].pid = 12;
    catalog.processes[0].generation = Some(crate::inspect_system::MemberGeneration {
        start_time: Some(120),
        exe: None,
    });
    catalog.processes[0].status = crate::inspect_system::MemberStatus::Unreadable {
        reason: "the process generation could not be pinned".into(),
    };
    catalog.processes[0].work_disposition =
        crate::inspect_system::MemberWorkDisposition::DeferredBeforeWork;
    catalog.skipped.clear();
    coordinator.note_applied_scan_tasks(&catalog);
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "the absent pid drops its streak"
    );
    catalog.processes[0].pid = 11;
    catalog.processes[0].generation = Some(crate::inspect_system::MemberGeneration {
        start_time: Some(200),
        exe: None,
    });
    coordinator.note_applied_scan_tasks(&catalog);
    let tiers = coordinator.tiers_for_selection();
    assert!(
        !tiers.examined.contains(&11) && !tiers.demoted.contains(&11),
        "the recycled newcomer keeps newcomer priority"
    );
}

/// Adopted bug-1 twin (ported): a pin-wait gap whose module
/// pathname contains budget-stop vocabulary never accrues —
/// scheduling reads the typed disposition, never rendered text.
#[test]
fn pin_wait_pathname_with_budget_phrase_never_accrues() {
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
    let path = format!(
        "/tmp/probe-{}/libx.so",
        crate::discovery::scan::WORK_CEILING_REASON
    );
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: crate::discovery::identity::PIN_WAIT_SUBJECT.into(),
        reason: format!(
            "{}: {}; the pin waits for the next tick",
            path,
            crate::discovery::identity::PIN_RESERVE_STOP_DETAIL
        ),
        generic: false,
        repeats: 1,
    });
    for _ in 0..BUDGET_STOP_DEMOTE_AFTER + 2 {
        coordinator.note_applied_scan_tasks(&catalog);
    }
    assert!(
        coordinator.budget_stop_streaks_for_test().is_empty(),
        "a pathname carrying the ceiling phrase never accrues"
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
        "no yield gap for a pin wait"
    );
    let tiers = coordinator.tiers_for_selection();
    assert!(
        !tiers.examined.contains(&pid) && !tiers.demoted.contains(&pid),
        "the waiting member keeps fresh retry priority"
    );
}
