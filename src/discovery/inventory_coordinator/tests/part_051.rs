// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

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
