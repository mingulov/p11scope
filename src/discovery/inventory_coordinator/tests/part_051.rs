// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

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
