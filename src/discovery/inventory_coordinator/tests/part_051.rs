// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// One pass over this process, with `late` hooks drained between the end
/// of the collection and its apply and `early` ones before that end; then
/// the stop, which finds `live` alive. Returns the run's gap reasons under
/// the three newcomer subjects: not scanned, short-lived, missed at stop.
fn stop_after_one_pass(early: &[u32], late: &[u32], live: &[u32]) -> [Vec<String>; 3] {
    let mut coordinator = coordinator();
    let collect = coordinator.collector(
        InventoryScope::Pid(std::process::id()),
        None,
        scopekit_cgroup::walk::CollectionProgress::new(),
    );
    // What the hook intake does for a process no pass has admitted.
    let hook = |coordinator: &mut InventoryCoordinator<_>, pid: u32| {
        coordinator
            .newcomers
            .started_after_pass(pid, Some(u64::from(pid)));
        coordinator.track_exec_newcomer(pid);
    };
    for pid in early {
        hook(&mut coordinator, *pid);
    }
    let catalog = collect().unwrap();
    for pid in late {
        hook(&mut coordinator, *pid);
    }
    coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut crate::discovery::native_binding::ScanOnlyIdentity,
        u64::MAX,
        10,
    );
    coordinator.commit_batch(false).unwrap();
    // The two terminal disclosures, in the driver's order.
    coordinator.note_post_pass_newcomers(live, 0);
    coordinator.note_short_lived_never_scanned();
    coordinator.commit_batch(false).unwrap();
    [
        "discovery coverage ended before stop",
        SHORT_LIVED_NEVER_SCANNED_SUBJECT,
        "processes missed by the latest scan",
    ]
    .map(|subject| {
        coordinator
            .registry()
            .gaps()
            .iter()
            .filter(|gap| gap.subject == subject)
            .map(|gap| gap.reason.clone())
            .collect()
    })
}

/// A pass covers the starts its collection could have listed. One drained
/// between the collection's end and its apply, of a process that then ends,
/// is still named at the stop, and counted there only once.
#[test]
fn a_start_drained_after_the_collection_is_still_owed_at_the_stop() {
    const AFTER: u32 = 4_000_000_002;
    let [unscanned, short_lived, missed] = stop_after_one_pass(&[], &[AFTER], &[]);
    assert_eq!(unscanned.len(), 1, "{unscanned:?}");
    assert!(
        unscanned[0].starts_with("calls of 1 process(es) may be missing"),
        "{unscanned:?}"
    );
    assert!(
        unscanned[0].ends_with(&format!("(pids {AFTER})")),
        "{unscanned:?}"
    );
    assert!(short_lived.is_empty(), "{short_lived:?}");
    assert!(missed.is_empty(), "{missed:?}");
}

/// The pass examined this process, so a hook for it that drains after the
/// collection is not a process left unscanned.
#[test]
fn an_examined_process_with_a_late_hook_is_not_owed() {
    let me = std::process::id();
    for (early, late) in [(vec![], vec![me]), (vec![me], vec![])] {
        let rows = stop_after_one_pass(&early, &late, &[me]);
        assert!(rows[0].is_empty(), "{rows:?}");
        assert!(rows[1].is_empty(), "{rows:?}");
    }
}

/// A start drained before the collection ended, not listed and gone by the
/// stop, is missed once; the stop counts it. One still alive is not
/// short-lived and is left out of the count.
#[test]
fn a_start_missed_once_and_gone_is_counted_short_lived_at_the_stop() {
    const ENDED: u32 = 4_000_000_001;
    const ALIVE: u32 = 4_000_000_003;
    let [unscanned, short_lived, _] = stop_after_one_pass(&[ENDED, ALIVE], &[], &[ALIVE]);
    assert!(unscanned.is_empty(), "{unscanned:?}");
    assert_eq!(short_lived, [short_lived_never_scanned_reason(1, 0)]);
}

/// A stop during a scan of the machine is heard before the next process, not
/// when the scan is over; what was not looked at is named. Only the first scan
/// may go on for a moment, until a second stop: without it the report is empty.
#[test]
fn a_stopped_scan_of_the_machine_begins_no_further_process() {
    for (stops, first, ends) in [
        (0, false, false),
        (1, false, true),
        (1, true, false),
        (2, true, true),
    ] {
        let mut coordinator = coordinator();
        if !first {
            coordinator.scan_pass.advance();
        }
        let signals = crate::run::SignalState::new();
        let now = crate::attach::monotonic_ns().unwrap();
        for stop in 0..stops {
            let apart = crate::run::DUPLICATE_STOP_WINDOW.as_nanos() as u64;
            signals.observe_delivery(libc::SIGTERM, Some(now + stop * apart));
        }
        coordinator.set_stop_token(signals.stop_token());
        let catalog = coordinator.collector(
            InventoryScope::System,
            Some(1),
            scopekit_cgroup::walk::CollectionProgress::new(),
        )()
        .unwrap();
        assert_eq!(catalog.stopped, ends, "{stops} {first}");
        if ends {
            assert_eq!((catalog.scanned, catalog.scan_status), (0, "partial"));
            assert!(catalog.skipped.iter().any(|gap| gap.reason
                == "the recording was stopped during the scan: 1 of 1 processes were not looked at"));
        }
    }
}

/// The moment the first scan may go on is counted from the signal, also when
/// the scan asks late for the first time.
#[test]
fn a_stopped_first_scan_ends_after_its_moment() {
    let may_finish = crate::discovery::scan::FIRST_SCAN_MAY_FINISH.as_nanos() as u64;
    for (ago_ns, ends) in [(may_finish / 100, false), (may_finish, true)] {
        let signals = crate::run::SignalState::new();
        let now = crate::attach::monotonic_ns().unwrap();
        signals.observe_delivery(libc::SIGTERM, Some(now - ago_ns));
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        budget.set_user_stop(Some(crate::discovery::scan::ScanStop::new(
            signals.stop_token(),
            true,
        )));
        assert_eq!(budget.user_stopped(), ends, "{ago_ns}");
    }
}

/// A first scan cut in the middle shows what it looked at and names how many
/// it did not.
#[test]
fn a_first_scan_cut_in_the_middle_shows_what_it_has() {
    let mut children: Vec<_> = (0..3)
        .map(|_| {
            std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("sleep starts")
        })
        .collect();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    budget.set_user_stop(Some(crate::discovery::scan::ScanStop::after(2)));
    let catalog = crate::inspect_system::collect_with_count_manifests(
        &[],
        &crate::discovery::hooks::HookRegistry::builtin(),
        Some(3),
        crate::plan::AdmissionPolicy::Inventory(coordinator().attach_set.budget()),
        budget,
        &Default::default(),
        &[],
        0,
        0,
        &crate::inspect_system::ScanPriors::empty(),
        false,
    );
    for child in &mut children {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let catalog = catalog.unwrap();
    assert!(catalog.stopped);
    assert_eq!(catalog.scan_status, "partial");
    let deep = (catalog.processes.iter())
        .filter(|process| {
            !matches!(
                process.status,
                crate::inspect_system::MemberStatus::NotSelected { .. }
            )
        })
        .count();
    assert_eq!(deep, 2);
    let rows: Vec<_> = (catalog.skipped.iter())
        .filter(|gap| gap.subject == "scan stopped")
        .map(|gap| gap.reason.as_str())
        .collect();
    assert_eq!(
        rows,
        ["the recording was stopped during the scan: 1 of 3 processes were not looked at"]
    );
}
