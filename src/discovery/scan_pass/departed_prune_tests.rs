//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan_pass.rs

use super::{
    CommittedCursorProgress, DecodeCursor, DecodeCursorKey, DecodeCursorStore, HistoryPrune,
    SweepFrontier,
};
use std::collections::BTreeMap;

fn key(pid: u32, start_time: u64, inode: u64) -> DecodeCursorKey {
    let file = std::fs::File::open("/bin/sh").unwrap();
    DecodeCursorKey {
        pid,
        start_time,
        file: crate::discovery::scan::InspectedFileKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode,
            stamp: scopekit_identity::Stamp::joined(
                7,
                scopekit_identity::file::change::pin_of(&file).unwrap(),
                None,
            ),
        },
        exec: None,
    }
}

fn cursor(complete: bool) -> DecodeCursor {
    DecodeCursor {
        fingerprint: Vec::new(),
        tables: SweepFrontier {
            snapshot: 0,
            word: u64::from(complete),
        },
        interfaces: SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        tables_reprove_below: None,
        relocations_refused: false,
        anchors: None,
        cached_tables: Vec::new(),
        cached_interfaces: Vec::new(),
        unlinked: Vec::new(),
        targets: Vec::new(),
        complete,
        validated: complete,
        seq: 0,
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

const A: (u32, u64) = (5, 50);
const B: (u32, u64) = (6, 60);
const LIVE: (u32, u64) = (7, 70);
const DONE: (u32, u64) = (8, 80);

/// Two departed generations with unfinished work (interleaved
/// inodes), one live generation, and one departed generation whose
/// cursors all completed; every cursor also folds its progress into
/// the history (covered, evictable and completion-record entries).
fn store() -> DecodeCursorStore {
    let mut store = DecodeCursorStore::default();
    for (generation, inode, complete) in [
        (A, 1, true),
        (B, 2, false),
        (A, 3, false),
        (B, 4, false),
        (A, 5, true),
        (LIVE, 6, false),
        (DONE, 7, true),
    ] {
        let key = key(generation.0, generation.1, inode);
        store.history.record(&key, &progress(complete));
        store.insert(key, cursor(complete));
    }
    store
}

fn generations(store: &DecodeCursorStore) -> Vec<((u32, u64), bool)> {
    store
        .cursors
        .iter()
        .map(|(key, cursor)| ((key.pid, key.start_time), cursor.complete))
        .collect()
}

/// v0.7.2 r3 INV-2: the prune's one cursor pass counts every touched
/// generation exactly (decoded of total, before the drop), asks the
/// predicate once per unfinished cursor and never for a completed
/// one, and visits exactly the charged extent. RED for a second
/// counting pass (extra visits), a dropped flush (the last touched
/// generation unnamed) and a count that leaks across generations.
#[test]
fn one_pass_counts_each_departed_generation_exactly() {
    let mut store = store();
    let extent = store.prune_extent();
    assert_eq!(
        extent,
        store.len() + store.history.walk_extent(),
        "setup: the extent is the cursors plus the history walk"
    );
    let mut asked = Vec::new();
    let outcome = store.drop_departed_generations(
        &mut |pid, start_time| {
            asked.push((pid, start_time));
            [A, B, DONE].contains(&(pid, start_time))
        },
        HistoryPrune::Dropped,
    );
    assert_eq!(
        outcome.unfinished_generations,
        BTreeMap::from([(A, (2, 3)), (B, (0, 2))]),
        "exact decoded/total per touched generation; DONE lost nothing unfinished"
    );
    assert_eq!(
        outcome.walked, extent,
        "one pass: exactly the charged extent"
    );
    assert_eq!(
        asked,
        vec![A, B, B, LIVE],
        "asked once per unfinished cursor, in key order"
    );
    assert_eq!(
        generations(&store),
        vec![(A, true), (A, true), (LIVE, false), (DONE, true)]
    );
    assert_eq!(
        store.progress_totals(),
        Some((3, 4, 0)),
        "the incremental totals follow the drop"
    );
}

/// The two history modes: `Departed` forgets every departed
/// generation's pairs (DONE included); `Dropped` forgets only the
/// generations whose unfinished cursors dropped (DONE kept). Both
/// visit exactly the charged extent.
#[test]
fn history_prune_modes_forget_exactly_their_generations() {
    for (mode, kept) in [
        (HistoryPrune::Departed, vec![LIVE]),
        (HistoryPrune::Dropped, vec![LIVE, DONE]),
    ] {
        let mut store = store();
        let extent = store.prune_extent();
        let outcome = store.drop_departed_generations(
            &mut |pid, start_time| [A, B, DONE].contains(&(pid, start_time)),
            mode,
        );
        assert_eq!(outcome.walked, extent, "{mode:?}");
        let mut remembered = store.history_generations_for_test();
        remembered.sort_unstable();
        remembered.dedup();
        assert_eq!(remembered, kept, "{mode:?}");
    }
}
