//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan_pass.rs
//!
//! Covered frontiers kept across passes.

use super::*;

/// Subject of the named resume-history capacity refusal.
pub(crate) const SCAN_RESUME_HISTORY_FULL_SUBJECT: &str = "scan resume history full";

/// Render the capacity refusal: `refused` records of unfinished work
/// the snapshot resume history could not admit over the run.
pub(crate) fn scan_resume_history_full_reason(refused: u64) -> String {
    format!(
        "{refused} resume record(s) of unfinished work were refused: the snapshot resume \
         history tracks at most {MAX_DECODE_CURSORS} work-identity/layout pairs plus \
         {MAX_DECODE_CURSORS} completed ones, and none could make room; the refused progress \
         earned no further resumed pass"
    )
}

/// Covered ground of one (work identity, layout) pair in the resume
/// history: the furthest lexicographic sweep position, the most decoded
/// tables and completion, each only rising. `protected` marks a pair
/// whose progress once rose past its covered ground — the only kind of
/// observation that earns a pass; it is never evicted. `seq` orders
/// admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CoveredFrontier {
    pub(super) sweep: (usize, u64, usize, u64),
    pub(super) tables_decoded: usize,
    pub(super) complete: bool,
    pub(super) protected: bool,
    pub(super) seq: u64,
}

impl CoveredFrontier {
    /// Whether `progress` reaches past this covered ground. A completed
    /// sweep is never passed: a restart under the same identity and
    /// layout re-scans ground an earlier pass already finished.
    pub(super) fn passed_by(&self, progress: &CommittedCursorProgress) -> bool {
        !self.complete
            && (progress.sweep_position() > self.sweep
                || progress.tables_decoded > self.tables_decoded
                || progress.complete)
    }

    pub(super) fn raise(&mut self, progress: &CommittedCursorProgress) {
        self.sweep = self.sweep.max(progress.sweep_position());
        self.tables_decoded = self.tables_decoded.max(progress.tables_decoded);
        self.complete |= progress.complete;
    }
}

/// The snapshot resume history: the single owner of whether committed
/// decode progress is new ground. Updated where each cursor is recorded
/// (inside the credited scan, `O(log n)` per record), never by a
/// foreground pass over the carried cursors; publication reads the
/// per-pass [`ResumeObservation`] in `O(1)`.
///
/// Termination: a pass's progress earns another pass only when a record
/// rises past the covered ground of an admitted pair, and that rise marks
/// the pair protected. Protected pairs are never evicted and each pair's
/// ground is bounded by its layout, so rises — and the passes they earn —
/// are finite. Pairs are keyed by layout as well as identity, so a layout
/// change never overwrites another layout's ground; a revisited layout, a
/// restart behind a frontier or after completion, a disappearance or an
/// alternation all compare against everything covered before.
///
/// Capacity: at [`MAX_DECODE_CURSORS`] pairs, admitting new unfinished
/// work evicts the oldest *unprotected completed* pair — one that arrived
/// complete and never earned a pass. An evicted pair moves to the bounded
/// completion record (`completed`, at most [`MAX_DECODE_CURSORS`]
/// pairs), and a complete arrival at capacity joins it directly: a pair
/// in that record is covered ground for good, so a restart on a layout
/// that once completed never earns a pass again, even after eviction.
/// Completed-only history therefore never starves advancing work while
/// the record has room. Admission at capacity is refused — counted and
/// named ([`SCAN_RESUME_HISTORY_FULL_SUBJECT`]) — when no unprotected
/// completed pair exists or the completion record is full (the victim
/// could not be remembered). Only [`ResumeHistory::forget_generations`]
/// shrinks the record, for proven-dead generations, so once it is full
/// no pair is admitted at capacity again; a complete arrival that
/// cannot be recorded then is harmless (it can only return as a
/// newcomer, which is refused).
#[derive(Clone, Debug, Default)]
pub(crate) struct ResumeHistory {
    pub(super) covered: BTreeMap<(DecodeCursorKey, u64), CoveredFrontier>,
    /// Unprotected completed pairs by admission order: the only
    /// eviction candidates.
    pub(super) evictable: BTreeMap<u64, (DecodeCursorKey, u64)>,
    /// Completed pairs no longer in `covered` (evicted, or complete on
    /// arrival at capacity): covered ground for good. Bounded by
    /// [`MAX_DECODE_CURSORS`]; only [`ResumeHistory::forget_generations`]
    /// removes entries, for proven-dead generations.
    pub(super) completed: std::collections::BTreeSet<(DecodeCursorKey, u64)>,
    pub(super) next_seq: u64,
    /// Some record this pass rose past covered ground.
    pub(super) raised: bool,
    /// Unfinished records refused at capacity, over the run.
    pub(super) refused: u64,
}

impl ResumeHistory {
    /// Start one pass: rises are per pass.
    pub(crate) fn begin_pass(&mut self) {
        self.raised = false;
    }

    /// Fold one recorded cursor's committed progress into the history.
    pub(crate) fn record(&mut self, key: &DecodeCursorKey, progress: &CommittedCursorProgress) {
        self.fold(key, progress, true);
    }

    /// Fold a bracket-accepted completion whose cursor the cache refused:
    /// the pair's ground becomes covered and complete exactly like a
    /// retained completion, but without earning a pass (nothing
    /// resumable was kept). A completion that cannot be remembered at the
    /// bound is harmless: the completion record is then full, so the
    /// pair can only return as a newcomer, and newcomers at the bound
    /// are refused and counted.
    pub(crate) fn record_unretained_completion(
        &mut self,
        key: &DecodeCursorKey,
        progress: &CommittedCursorProgress,
    ) {
        debug_assert!(progress.complete);
        self.fold(key, progress, false);
    }

    pub(super) fn fold(
        &mut self,
        key: &DecodeCursorKey,
        progress: &CommittedCursorProgress,
        resumable: bool,
    ) {
        let pair = (key.clone(), progress.layout);
        if let Some(covered) = self.covered.get_mut(&pair) {
            if covered.passed_by(progress) {
                if resumable {
                    self.raised = true;
                    if !covered.protected {
                        covered.protected = true;
                        self.evictable.remove(&covered.seq);
                    }
                } else if !covered.protected && progress.complete {
                    // Complete and never risen: evictable into the
                    // completion record, which keeps it covered.
                    self.evictable.insert(covered.seq, pair.clone());
                }
            }
            covered.raise(progress);
            return;
        }
        if self.completed.contains(&pair) {
            // Ground this layout once finished: never progress again.
            return;
        }
        if self.covered.len() >= MAX_DECODE_CURSORS {
            let record_room = self.completed.len() < MAX_DECODE_CURSORS;
            if progress.complete {
                if record_room {
                    self.completed.insert(pair);
                }
                return;
            }
            if !record_room || self.evictable.is_empty() {
                self.refused = self.refused.saturating_add(1);
                return;
            }
            if let Some((_, victim)) = self.evictable.pop_first() {
                self.covered.remove(&victim);
                self.completed.insert(victim);
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if progress.complete {
            self.evictable.insert(seq, pair.clone());
        }
        self.covered.insert(
            pair,
            CoveredFrontier {
                sweep: progress.sweep_position(),
                tables_decoded: progress.tables_decoded,
                complete: progress.complete,
                protected: false,
                seq,
            },
        );
    }

    /// Whether some record this pass rose past covered ground.
    pub(crate) fn raised(&self) -> bool {
        self.raised
    }

    /// Unfinished records refused at capacity over the run.
    pub(crate) fn refused(&self) -> u64 {
        self.refused
    }

    /// Tracked pairs (bounded by [`MAX_DECODE_CURSORS`]).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.covered.len()
    }

    #[cfg(test)]
    pub(super) fn generations_for_test(&self) -> Vec<(u32, u64)> {
        self.covered
            .keys()
            .chain(self.completed.iter())
            .map(|(key, _)| (key.pid, key.start_time))
            .collect()
    }

    /// Test-only: the eviction index names only pairs still covered.
    #[cfg(test)]
    pub(super) fn evictable_index_consistent_for_test(&self) -> bool {
        self.evictable
            .values()
            .all(|(key, generation)| self.covered.contains_key(&(key.clone(), *generation)))
    }

    /// Remembered pairs over both records (covered plus completed).
    pub(crate) fn pairs(&self) -> usize {
        self.covered.len().saturating_add(self.completed.len())
    }

    /// Entries a [`ResumeHistory::forget_generations`] walk visits: the
    /// covered pairs, their eviction index and the completion record.
    /// The departed-generation prune charges for exactly this many.
    pub(crate) fn walk_extent(&self) -> usize {
        self.covered
            .len()
            .saturating_add(self.evictable.len())
            .saturating_add(self.completed.len())
    }

    /// Forget every pair whose `(pid, start_time)` generation `departed`
    /// proves gone. The key carries the start time, so such a pair can
    /// never be recorded again: dropping it changes no decision for any
    /// live generation (no rise is earned or lost, no live ground is
    /// uncovered) and frees its slot for live work. Returns the pairs
    /// forgotten. (The prune uses
    /// [`ResumeHistory::forget_generations_walked`].)
    #[cfg(test)]
    pub(super) fn forget_generations(
        &mut self,
        departed: &mut dyn FnMut(u32, u64) -> bool,
    ) -> usize {
        self.forget_generations_walked(departed).0
    }

    /// [`ResumeHistory::forget_generations`], also returning the entries
    /// the walk visited (always [`ResumeHistory::walk_extent`] before
    /// the walk), counted where each entry is visited.
    pub(super) fn forget_generations_walked(
        &mut self,
        departed: &mut dyn FnMut(u32, u64) -> bool,
    ) -> (usize, usize) {
        let before = self.pairs();
        let mut walked = 0usize;
        let mut gone = |key: &DecodeCursorKey| {
            walked += 1;
            departed(key.pid, key.start_time)
        };
        self.covered.retain(|(key, _), _| !gone(key));
        self.evictable.retain(|_, (key, _)| !gone(key));
        self.completed.retain(|(key, _)| !gone(key));
        (before.saturating_sub(self.pairs()), walked)
    }
}

/// Which resume-history pairs a departed-generation prune forgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HistoryPrune {
    /// Every pair of a generation the predicate proves gone (a complete
    /// walk proves every unseen generation gone).
    Departed,
    /// Only the pairs of generations whose unfinished cursors this
    /// prune dropped (an incomplete walk proves only what it probed).
    Dropped,
}

/// One accepted pass's resume summary, read in `O(1)` at publication:
/// whether unfinished cursors remain, whether the pass's progress rose
/// past covered ground, and the run's capacity refusals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResumeObservation {
    pub(crate) unfinished: bool,
    pub(crate) raised: bool,
    pub(crate) history_refused: u64,
}

/// What a departed-generation prune removed: the cursors' freed
/// bytes, and — for every generation that lost at least one
/// unfinished cursor — its `(decoded, total)` held-cursor counts, so the
/// caller can name the unfinished scan the departed member leaves
/// behind. Generations that lost only history pairs name nothing:
/// their cursors (if any) were complete. `walked` is the entries the
/// prune visited, counted where each is visited: always the
/// [`DecodeCursorStore::prune_extent`] the caller charged before it.
#[derive(Clone, Debug, Default)]
pub(crate) struct DepartedPruneOutcome {
    pub(crate) freed_bytes: u64,
    pub(crate) unfinished_generations: BTreeMap<(u32, u64), (usize, usize)>,
    pub(crate) walked: usize,
}
