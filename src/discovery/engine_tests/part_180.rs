// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

#[test]
fn refresh_completion_preserves_new_pid_exec_during_apply() {
    refresh_completion_interleaving(false);
}

#[test]
fn refresh_completion_preserves_same_pid_exec_during_apply() {
    refresh_completion_interleaving(true);
}

#[test]
fn retained_refresh_failures_rotate_with_one_scan_quantum() {
    let mut fixture = RefreshFairnessFixture::new();
    let mut failing = e06_spawn_sleeps(1);
    let failed_view = ProcessView::open(ProcessViewId::for_test(0), failing[0].pid()).unwrap();
    failing[0].reap().unwrap();
    let successful_view = ProcessView::open(ProcessViewId::for_test(1), fixture.children[0].pid()).unwrap();
    fixture.engine.view_table.views = vec![failed_view, successful_view];
    fixture.engine.scheduler.set_tick_quantum_ns_for_test(1);
    let views = BTreeSet::from([ProcessViewId::for_test(0), ProcessViewId::for_test(1)]);
    let mut successful = Vec::new();
    let mut failures = BTreeSet::new();
    for _ in 0..2 {
        fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
        let mut polls = 0;
        let (scans, failed, _, _) =
            fixture
                .engine
                .scan_inventory_views(&views, "scripted retained failure", &mut || {
                    polls += 1;
                    Some(u64::from(polls > 1))
                });
        successful.extend(scans);
        failures.extend(failed);
    }
    assert!(
        failures.contains(&failing[0].pid()),
        "lower-ID scan genuinely failed"
    );
    assert!(
        successful.iter().any(|(view, modules, pins)| {
            *view == ProcessViewId::for_test(1)
                && modules.iter().any(|module| !module.tables.is_empty())
                && pins.pinned().next().is_some()
        }),
        "a failing low view cannot consume every finite scan turn"
    );
}
