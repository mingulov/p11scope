//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine_tests.rs
//!
//! Executable sampling and exit-rescan evidence.

use super::{
    CaptureWorkBudget, DiscoveryCounters, Engine, FORCE_ENDING_AT_SCAN_START, HookRegistry,
    ParkedSleep, ProcessView, ProcessViewId, TeardownDeferralBudget, render, scan_and_pin_with,
};

/// The executable is never sampled from a group already in its final
/// exit at scan start, and a failed later sample keeps the earlier path.
#[test]
fn the_executable_sample_skips_ending_groups_and_keeps_a_good_path() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(9601), pid).unwrap();
    FORCE_ENDING_AT_SCAN_START.with(|force| force.set(true));
    let mut budget = CaptureWorkBudget::default();
    let _ = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut budget,
        &mut DiscoveryCounters::default(),
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |request, view, budget| {
            crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
                request,
                view,
                budget,
                "opening retained proc member: No such file or directory (os error 2)",
            )
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    FORCE_ENDING_AT_SCAN_START.with(|force| force.set(false));
    assert_eq!(view.sampled_exe(), None, "an ending group is never sampled");

    view.sample_exe();
    let sampled = view.sampled_exe();
    assert!(
        matches!(&sampled, Some(Some(path)) if path.starts_with('/')),
        "{sampled:?}"
    );
    let mut child = child;
    child.inner_mut().kill().unwrap();
    child.inner_mut().wait().unwrap();
    view.sample_exe();
    assert_eq!(
        view.sampled_exe(),
        sampled,
        "a failed resample keeps the path"
    );

    drop(child);

    // Never read successfully: the typed unreadable unknown.
    let mut late = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let late_view = ProcessView::open(ProcessViewId::for_test(9602), late.pid()).unwrap();
    late.inner_mut().kill().unwrap();
    late.inner_mut().wait().unwrap();
    late_view.sample_exe();
    assert_eq!(late_view.sampled_exe(), Some(None));
    drop(late);
}

/// Each executable state maps to its typed evidence: a sampled path, a
/// failed sample (`unreadable`) and no sample (`not_retained`).
#[test]
fn exit_rescan_executable_states_publish_typed() {
    use crate::discovery::exit_rescan::ExitRescan;
    let mut engine = Engine::empty();
    for (pid, executable) in [
        (801, Some(Some("/usr/lib/firefox/firefox-bin".to_string()))),
        (802, Some(None)),
        (803, None),
    ] {
        engine.budget.exit_rescans_mut().hold(
            ExitRescan::new(ProcessViewId::for_test(pid), pid, 1, Some(5), true, None)
                .with_executable(executable),
        );
    }
    engine.settle_exit_rescans(Vec::new());
    let list = engine.exit_rescan_evidence().list;
    assert_eq!(list.len(), 3);
    assert_eq!(
        (list[0].executable.as_deref(), list[0].executable_unknown),
        (Some("/usr/lib/firefox/firefox-bin"), None)
    );
    assert_eq!(
        (list[1].executable.as_deref(), list[1].executable_unknown),
        (None, Some(render::EXIT_RESCAN_EXECUTABLE_UNREADABLE))
    );
    assert_eq!(
        (list[2].executable.as_deref(), list[2].executable_unknown),
        (None, Some(render::EXIT_RESCAN_EXECUTABLE_NOT_RETAINED))
    );
}
