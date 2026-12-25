//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What one pass reads to learn whether its processes run. A system can have
//! thousands of them, so no question may read more than it did.
use super::*;
use crate::discovery::caller_registry::ProcessSource;
use crate::process::generation_probe_test::{Work, work_of};
use crate::process::stale_view_ids;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Runs,
    /// It ended, and its parent has not collected it.
    Finished,
    Collected,
}

fn in_state(child: &mut ParkedSleep, state: State) {
    if state == State::Runs {
        return;
    }
    let pid = child.pid();
    child.inner_mut().kill().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .unwrap()
        .contains(") Z ")
    {
        assert!(std::time::Instant::now() < deadline, "it did not finish");
        std::thread::yield_now();
    }
    if state == State::Collected {
        child.inner_mut().wait().unwrap();
    }
}

/// Its name, what it costs as (readings of `stat`, looks at a pidfd), and itself.
/// The costs: of a process that runs, finished, is collected, first under a
/// pidfd and then held by its start time.
type Question = (&'static str, [(u64, u64); 6], fn(&mut Engine, u32));

const VIEW: ProcessViewId = ProcessViewId::for_test(9_903);

/// The questions of a pass, each through the function that asks it.
const QUESTIONS: [Question; 8] = [
    (
        "stale views",
        [(0, 1), (0, 1), (0, 1), (1, 0), (1, 0), (1, 0)],
        |engine, _| {
            stale_view_ids(engine.view_table.views());
        },
    ),
    (
        "all stale views dead",
        [(0, 1), (1, 1), (1, 1), (1, 0), (1, 0), (1, 0)],
        |engine, _| {
            stale_views_all_dead(&BTreeSet::from([VIEW]), engine.view_table.views(), &[]);
        },
    ),
    (
        "its scan failed",
        [(1, 1), (0, 1), (0, 1), (2, 0), (1, 0), (1, 0)],
        |engine, _| {
            engine.unread_view(0, "refused");
        },
    ),
    (
        "why it retires",
        [(0, 1), (0, 1), (0, 1), (1, 0), (1, 0), (1, 0)],
        |engine, _| {
            engine.retirement_proof_for(VIEW);
        },
    ),
    (
        "did the scan end with it",
        [(0, 6), (0, 1), (0, 1), (0, 0), (0, 0), (0, 0)],
        |engine, _| {
            mid_scan_exit_proven(&engine.view_table.views()[0], None);
        },
    ),
    (
        "the end of a late record",
        [(1, 1), (0, 1), (0, 1), (2, 0), (1, 0), (1, 0)],
        |engine, pid| {
            engine.record_generation_ended(pid, crate::attach::monotonic_ns().unwrap());
        },
    ),
    (
        "gone from the registry",
        [(1, 0), (1, 0), (1, 0), (1, 0), (1, 0), (1, 0)],
        |_, pid| {
            crate::discovery::caller_registry::OsProcessSource.gone(pid);
        },
    ),
    (
        "its main thread runs",
        [(1, 1), (1, 0), (1, 0), (0, 0), (0, 0), (0, 0)],
        |engine, pid| {
            let pin = engine.view_table.views()[0].retained_pin();
            crate::discovery::caller_registry::OsProcessSource.leader_proven_live(pid, pin);
        },
    ),
];

#[test]
fn a_pass_reads_no_more_about_its_processes() {
    for (row, by_pidfd) in [true, false].into_iter().enumerate() {
        for (column, state) in [State::Runs, State::Finished, State::Collected]
            .into_iter()
            .enumerate()
        {
            let mut child =
                ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
            let pid = child.pid();
            let view = if by_pidfd {
                ProcessView::open(VIEW, pid).unwrap()
            } else {
                crate::process::start_time_pinned_process_view_for_test(VIEW, pid).unwrap()
            };
            let mut engine = Engine::empty();
            engine.view_table.views.push(view);
            in_state(&mut child, state);
            for (what, costs, ask) in QUESTIONS {
                let ((), Work { stat_reads, polls }) = work_of(|| ask(&mut engine, pid));
                assert_eq!(
                    (stat_reads, polls),
                    costs[row * 3 + column],
                    "{what}: {state:?}, by_pidfd={by_pidfd}"
                );
            }
            drop(child);
        }
    }
}
