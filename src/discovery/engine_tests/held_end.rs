//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A program ends while it is read. If it was stopped at each file without
//! hooks until they were set, that look missed nothing, whatever it says.

use super::file_read_tables::system_engine;
use super::*;
use crate::discovery::scan::{
    MAPPING_CHANGED_REASON, MAPPINGS_KEPT_CHANGING_REASON, SCAN_DEADLINE_REASON,
};

const LIBRARY: &str = "/usr/lib/libz.so.1";

/// What a look says when its program ends under it: about the program, and
/// about the libraries that it had not come to.
const ITS_END: [&str; 5] = [
    "original process exited before proc acquisition",
    "original process exited during proc acquisition",
    "partial snapshot of one data mapping: read 0 of 4096 bytes: the process exited during the snapshot",
    "memory scan refused: initial mapping validation unavailable: No such process (os error 3)",
    MAPPING_CHANGED_REASON,
];

/// Never the program's end: limits of the capture, and a path nobody can open.
const OTHERS: [&str; 3] = [
    SCAN_DEADLINE_REASON,
    "memory scan refused: initial mapping validation unavailable: capture discovery deadline reached; remaining provider bytes were not scanned",
    "target path cannot be normalized; object was not pinned",
];

/// One look at a `sleep` that `ends` (or not) meanwhile.
fn look(
    held: bool,
    ends: bool,
    outcome: impl FnOnce(u32) -> ScanOutcome,
) -> (DiscoveryCounters, CaptureWorkBudget) {
    let child = spawn_sleep();
    let view = ProcessView::open(ProcessViewId::for_test(730), child.pid()).unwrap();
    let mut counters = DiscoveryCounters::default();
    let mut budget = CaptureWorkBudget::default();
    budget.set_end_loses_nothing(held);
    let mut child = Some(child);
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, view, _| {
            if ends {
                child.take().unwrap().close();
            }
            Ok::<_, String>(outcome(view.pid()))
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    assert_eq!(result.is_ok(), !ends, "an ended program cannot be pinned");
    assert!(!budget.take_end_loses_nothing(), "the mark is for one look");
    if let Some(child) = child {
        child.close();
    }
    (counters, budget)
}

#[test]
fn the_end_of_a_held_program_is_no_gap() {
    for (held, ends) in [(true, true), (true, false), (false, true), (false, false)] {
        for reason in ITS_END.iter().chain(&OTHERS) {
            let row = Skipped {
                subject: LIBRARY.into(),
                reason: (*reason).into(),
            };
            let (counters, _) = look(held, ends, |_| ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: vec![row.clone()],
                scan_ms: 0,
            });
            let excused = held && ends && ITS_END.contains(reason);
            assert_eq!(
                counters.object_skips.contains(&row),
                !excused,
                "held {held}, ends {ends}: {reason}"
            );
            assert_eq!(
                counters.ending_suppressed_skips > 0,
                excused,
                "held {held}, ends {ends}: {reason}: such a look counts as none"
            );
        }
    }
}

/// The same for a program whose memory was gone when it was opened. Of others
/// a record is kept until it is known what they called.
#[test]
fn the_memory_of_a_held_program_that_ended_is_no_gap() {
    for held in [true, false] {
        let (counters, budget) = look(held, true, |pid| ScanOutcome::Unavailable {
            reason: "gone",
            modules: Vec::new(),
            skipped: vec![Skipped {
                subject: crate::discovery::scan::mem_open_subject(pid),
                reason: "No such file or directory (os error 2)".into(),
            }],
        });
        assert_eq!(counters.object_skips, Vec::new(), "held {held}");
        assert_eq!(counters.scan_unavailable, None, "held {held}");
        assert_eq!(
            budget.exit_rescans().records().len(),
            usize::from(!held),
            "held {held}"
        );
    }
}

/// The loader still writes to a library while its program is read. A held
/// program lost no call by that, whether it is looked at again or not.
#[test]
fn a_library_that_a_held_program_was_just_loading_leaves_no_row() {
    let row = |reason: &str| Skipped {
        subject: LIBRARY.into(),
        reason: reason.into(),
    };
    let unfinished = crate::discovery::scan::unfinished_tables_reason();
    let empty = "memory scan refused: final mapping validation unavailable: empty";
    let view = ProcessViewId::for_test(731);
    for held in [true, false] {
        let mut engine = system_engine();
        if held {
            engine.unseen.new_programs_are_held(FAKE_PID);
        }
        // What the scan files at once.
        let mut counters = DiscoveryCounters {
            of_held_program: held,
            ..Default::default()
        };
        counters.object_skips = vec![row(MAPPING_CHANGED_REASON), row(empty)];
        let rows = engine.absorb_scan_counters(counters);
        assert_eq!(rows.len(), 2, "both ask for another look");
        let filed = &engine.publish.counters.object_skips;
        assert_eq!(filed.contains(&row(MAPPING_CHANGED_REASON)), !held);
        assert!(filed.contains(&row(empty)), "held {held}");

        // What waits for the other look, and what is said without one.
        let waiting = vec![row(MAPPING_CHANGED_REASON), row(&unfinished)];
        engine.owned_watch.wait_for_test(view, waiting);
        let before = row(MAPPINGS_KEPT_CHANGING_REASON);
        let mut skipped = vec![before.clone(), before.clone(), row(empty)];
        engine.settle_moved_files(view, FAKE_PID_2, &mut skipped, 1);
        let rows = engine.owned_watch.take_table_rows(view);
        assert_eq!(rows.len(), if held { 1 } else { 2 }, "held {held}");
        let mut left = vec![before.clone(), before, row(empty)];
        if held {
            left.remove(1);
        }
        assert_eq!(skipped, left, "held {held}: only the scan's own rows");
    }
}
