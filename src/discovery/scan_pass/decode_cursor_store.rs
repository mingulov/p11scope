//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan_pass.rs
//!
//! The retained decode cursors and resume values.

use super::*;

/// The carried decode cursors with their incrementally kept totals and
/// the resume history: the single owner of cursor-map mutation. Reads go
/// through `Deref`; every insert and removal goes through the store, so
/// the `(done, total, tables)` totals and the history never need a pass
/// over the map.
#[derive(Clone, Debug, Default)]
pub(crate) struct DecodeCursorStore {
    pub(super) cursors: BTreeMap<DecodeCursorKey, DecodeCursor>,
    pub(super) done: usize,
    pub(super) tables: usize,
    pub(super) history: ResumeHistory,
}

impl std::ops::Deref for DecodeCursorStore {
    type Target = BTreeMap<DecodeCursorKey, DecodeCursor>;

    fn deref(&self) -> &Self::Target {
        &self.cursors
    }
}

impl DecodeCursorStore {
    pub(super) fn count_out(&mut self, cursor: &DecodeCursor) {
        self.done -= usize::from(cursor.complete);
        self.tables -= cursor.cached_tables.len();
    }

    pub(super) fn count_in(&mut self, cursor: &DecodeCursor) {
        self.done += usize::from(cursor.complete);
        self.tables += cursor.cached_tables.len();
    }

    /// Store one recorded cursor (its committed progress is folded into
    /// the resume history by the recorder, which sees every record).
    pub(super) fn insert(&mut self, key: DecodeCursorKey, cursor: DecodeCursor) {
        self.count_in(&cursor);
        if let Some(old) = self.cursors.insert(key, cursor) {
            self.count_out(&old);
        }
    }

    pub(super) fn remove(&mut self, key: &DecodeCursorKey) -> Option<DecodeCursor> {
        let old = self.cursors.remove(key)?;
        self.count_out(&old);
        Some(old)
    }

    pub(super) fn begin_pass(&mut self) {
        self.history.begin_pass();
    }

    /// Test-only: the generation of every remembered history pair.
    #[cfg(test)]
    pub(crate) fn history_generations_for_test(&self) -> Vec<(u32, u64)> {
        self.history.generations_for_test()
    }

    /// Entries a departed-generation prune visits: every carried
    /// cursor plus every resume-history entry its forget walks. The
    /// caller charges this before the prune, and the prune's
    /// [`DepartedPruneOutcome::walked`] equals it.
    pub(crate) fn prune_extent(&self) -> usize {
        self.cursors
            .len()
            .saturating_add(self.history.walk_extent())
    }

    /// Drop every unfinished cursor of a generation `departed` proves
    /// gone (`(pid, start_time)`), and the history pairs `history`
    /// selects. A departed member's unfinished cursor would otherwise
    /// keep the run "in progress" for good, and its history pairs
    /// would fill the bounded record. Completed cursors count as done
    /// (no progress row) and are already the first reclamation victims
    /// under pressure, so they stay. `departed` is asked only for
    /// unfinished cursors, so a caller may meter a proof behind it.
    ///
    /// One pass over the cursors does all the cursor work: it finds the
    /// stale keys and, since the key order puts one generation's
    /// cursors together, counts each generation's objects as it goes.
    /// `decoded` counts a touched generation's completed cursors
    /// (kept); `total` counts all its cursors. A touched generation
    /// always holds an unfinished cursor, so `decoded` is always below
    /// `total`. The only other walk is the history forget; the two
    /// together visit exactly [`DecodeCursorStore::prune_extent`]
    /// entries.
    pub(crate) fn drop_departed_generations(
        &mut self,
        departed: &mut dyn FnMut(u32, u64) -> bool,
        history: HistoryPrune,
    ) -> DepartedPruneOutcome {
        let mut walked = 0usize;
        let mut stale: Vec<DecodeCursorKey> = Vec::new();
        let mut unfinished_generations: BTreeMap<(u32, u64), (usize, usize)> = BTreeMap::new();
        // The generation being counted: `(generation, decoded, total,
        // touched)`, flushed into the outcome when a touched one ends.
        type Open = Option<((u32, u64), usize, usize, bool)>;
        fn flush(current: Open, into: &mut BTreeMap<(u32, u64), (usize, usize)>) {
            if let Some((generation, decoded, total, true)) = current {
                into.insert(generation, (decoded, total));
            }
        }
        let mut current: Open = None;
        for (key, cursor) in self.cursors.iter() {
            walked += 1;
            let generation = (key.pid, key.start_time);
            if current.is_none_or(|(open, ..)| open != generation) {
                debug_assert!(
                    current.is_none_or(|(open, ..)| open < generation),
                    "cursor keys order by generation first"
                );
                flush(current.take(), &mut unfinished_generations);
                current = Some((generation, 0, 0, false));
            }
            if let Some((_, decoded, total, touched)) = current.as_mut() {
                *total += 1;
                if cursor.complete {
                    *decoded += 1;
                } else if departed(key.pid, key.start_time) {
                    *touched = true;
                    stale.push(key.clone());
                }
            }
        }
        flush(current, &mut unfinished_generations);
        let mut freed = 0u64;
        for key in &stale {
            if let Some(old) = self.remove(key) {
                freed = freed.saturating_add(decode_cursor_bytes(key, &old));
            }
        }
        let (_, history_walked) = match history {
            HistoryPrune::Departed => self.history.forget_generations_walked(departed),
            HistoryPrune::Dropped => {
                self.history
                    .forget_generations_walked(&mut |pid, start_time| {
                        unfinished_generations.contains_key(&(pid, start_time))
                    })
            }
        };
        DepartedPruneOutcome {
            freed_bytes: freed,
            unfinished_generations,
            walked: walked.saturating_add(history_walked),
        }
    }

    /// `(done, total, tables)` over the store; `None` when no cursor is
    /// unfinished. `O(1)`.
    pub(crate) fn progress_totals(&self) -> Option<(usize, usize, usize)> {
        let total = self.cursors.len();
        (self.done < total).then_some((self.done, total, self.tables))
    }

    /// This pass's resume summary. `O(1)`.
    pub(crate) fn resume_observation(&self) -> ResumeObservation {
        ResumeObservation {
            unfinished: self.done < self.cursors.len(),
            raised: self.history.raised(),
            history_refused: self.history.refused(),
        }
    }
}

/// Resumable per-object decode state: the cursor store plus the
/// per-pass probe cache. The shared retained-byte accounting stays on
/// the budget (one ceiling across file facts and cursors); the owner
/// takes it as a parameter wherever admission or eviction moves it.
#[derive(Debug, Clone, Default)]
pub(crate) struct DecodeResume {
    pub(super) cursors: DecodeCursorStore,
    pub(super) liveness: BTreeMap<(u32, u64), bool>,
    /// Process-liveness probes performed for reclamation. Tests only.
    #[cfg(test)]
    pub(super) probes: u64,
    /// Whether this pass records decode cursors (armed by installing a
    /// carried bundle: multi-pass inventory collectors only).
    pub(super) resume_armed: bool,
    pub(super) table_resume: SweepResume,
    pub(super) iface_resume: SweepResume,
    /// Interface-triple addresses the sweep examined while their target
    /// table was still unknown: hints the link step re-reads from
    /// current memory once tables are final. Drained into staging per
    /// object; only armed scans record.
    pub(super) unlinked_triples: Vec<u64>,
}

/// Transient per-call sweep resume: the word to start at plus the cached
/// export anchors (table sweep only), taken at call entry; the words
/// swept plus whether the sweep finished, reported at every exit. Fully
/// examined words only: every early break excludes its current word, so
/// a resume re-examines exactly the words no pass finished. Completion
/// is loop exit, never word arithmetic: the interface sweep examines
/// triple starts (stride 3), so its swept words never equal the snapshot
/// length even when finished.
#[derive(Debug, Clone, Default)]
pub(super) struct SweepResume {
    pub(super) start_word: u64,
    pub(super) swept_words: u64,
    pub(super) swept_completed: bool,
    pub(super) anchors: Option<BTreeMap<u64, Vec<usize>>>,
    pub(super) anchors_out: Option<BTreeMap<u64, Vec<usize>>>,
}
