//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan_pass.rs

use super::{
    CommittedCursorProgress, DecodeCursorKey, MAX_DECODE_CURSORS, ResumeHistory, SweepFrontier,
};

fn key(pid: u32, start_time: u64) -> DecodeCursorKey {
    let file = std::fs::File::open("/bin/sh").unwrap();
    DecodeCursorKey {
        pid,
        start_time,
        file: crate::discovery::scan::InspectedFileKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 11,
            stamp: scopekit_identity::Stamp::joined(
                7,
                scopekit_identity::file::change::pin_of(&file).unwrap(),
                None,
            ),
        },
        exec: None,
    }
}

fn progress(complete: bool) -> CommittedCursorProgress {
    CommittedCursorProgress {
        layout: 1,
        tables: SweepFrontier {
            snapshot: 0,
            word: 1,
        },
        interfaces: SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        tables_decoded: 0,
        complete,
    }
}

/// Records `count` dead pairs (unfinished and completed alternating)
/// of generation `start_time` from `first` pid on, forgetting each
/// generation once it is proven dead when `prune` is set.
fn churn(history: &mut ResumeHistory, prune: bool) {
    for round in 0..4u64 {
        for index in 0..5_000u32 {
            history.record(
                &key(1_000_000 + index, 100 + round),
                &progress(index % 2 == 0),
            );
        }
        if prune {
            let dead = 100 + round;
            history.forget_generations(&mut |_, start_time| start_time == dead);
        }
    }
}

/// v0.7.2 I3: 20,000 pairs of proven-dead generations (start time
/// in the key: they can never return), then a newcomer that stops
/// mid-decode on the budget. With the dead pairs forgotten the
/// newcomer is admitted and nothing is refused; the twin without
/// forgetting fills the bounded record and refuses it (the named
/// `scan resume history full` gap). The 16k bound is unchanged.
#[test]
fn forgotten_dead_pairs_admit_a_budget_stopped_newcomer() {
    let mut pruned = ResumeHistory::default();
    churn(&mut pruned, true);
    assert_eq!(pruned.pairs(), 0, "every dead pair is forgotten");
    assert!(
        pruned.evictable_index_consistent_for_test(),
        "the eviction index forgets them too"
    );
    pruned.record(&key(42, 7), &progress(false));
    assert_eq!(
        (pruned.len(), pruned.refused()),
        (1, 0),
        "the newcomer is admitted"
    );

    let mut kept = ResumeHistory::default();
    churn(&mut kept, false);
    assert!(
        kept.pairs() <= 2 * MAX_DECODE_CURSORS,
        "the record stays bounded"
    );
    let refused_before = kept.refused();
    kept.record(&key(42, 7), &progress(false));
    assert_eq!(
        kept.refused(),
        refused_before + 1,
        "control: dead pairs fill the record and refuse the newcomer"
    );
}

/// Forgetting is exact: only pairs of generations the predicate
/// proves gone go; a live generation's covered, protected and
/// completed ground is untouched, and it still never earns a pass
/// on a restart behind its frontier.
#[test]
fn forgetting_keeps_live_ground_exactly() {
    let mut history = ResumeHistory::default();
    history.record(&key(5, 50), &progress(false));
    history.record(&key(6, 60), &progress(true));
    history.record(&key(7, 70), &progress(false));
    let forgotten = history.forget_generations(&mut |pid, start_time| (pid, start_time) == (7, 70));
    assert_eq!(forgotten, 1);
    assert!(history.evictable_index_consistent_for_test());
    let mut generations = history.generations_for_test();
    generations.sort_unstable();
    assert_eq!(generations, vec![(5, 50), (6, 60)]);
    history.begin_pass();
    history.record(&key(5, 50), &progress(false));
    assert!(
        !history.raised(),
        "no new ground: the live frontier is kept"
    );
}
