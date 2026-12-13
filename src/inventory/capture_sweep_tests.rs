//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture_tests.rs
//! Terminal-sweep stranding: the named gap and its clean twin.
use super::*;

/// The terminal lifecycle sweep names the records it strands: a lane
/// whose ring never drains (every quantum stops at its record bound)
/// ends the sweep at its deadline, and the stop files one scope gap
/// naming the sweep — the tally stays a lower bound, never silence.
#[test]
fn a_terminal_sweep_that_strands_records_files_a_named_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // The ring never drains: every quantum stops at its record bound.
    lane.undrained_after_reads = Some((0, usize::MAX));
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let stranded: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "lifecycle terminal sweep stranded ring records")
        .collect();
    assert_eq!(stranded.len(), 1, "one stranding gap: {gaps:?}");
    assert!(
        stranded[0].reason.contains("deadline")
            && stranded[0].reason.contains("record bound")
            && stranded[0].reason.contains("lower bound"),
        "the gap names the sweep and its bound: {}",
        stranded[0].reason
    );
}

/// Twin: a sweep that drains completely files no stranding gap.
#[test]
fn a_terminal_sweep_that_drains_completely_files_no_stranding_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    assert!(
        gaps.iter()
            .all(|gap| gap.subject != "lifecycle terminal sweep stranded ring records"),
        "a clean sweep files no stranding gap: {gaps:?}"
    );
}

/// The terminal sweep is bounded: a sweep that never completes stops
/// reading at the budget and the stop goes on (its reads are not clean).
#[test]
fn a_terminal_sweep_that_never_completes_is_bounded() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // 10 ms reads, partial up to read 300: the 500 ms budget allows ~50.
    lane.partial_reads.extend(2..=300);
    lane.read_delay = Duration::from_millis(10);
    let (stopped, _) = run(&mut scene, lane, 1);
    let reads = terminal_reads(&entries(&log)).len() / 2;
    assert!((1..150).contains(&reads), "{reads}");
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
}
