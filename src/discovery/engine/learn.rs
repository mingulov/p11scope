//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;
use crate::discovery::identity::kernel_key::{FileId, KernelFile};
use scopekit_identity::Stamp;

mod file_learning;
mod file_tables;
mod harvest;
mod learned_settlement;
mod learned_stats;
mod owned_learn;
mod table_reading;

owned_state! {
    pub(in crate::discovery::engine) struct LearnState {
        /// Kernel file-open learning: the fanotify drain handle, armed for
        /// system scope only. `None` before arming, when the scope is not
        /// system, or when fanotify is unavailable (then the capture keeps
        /// ordinary discovery and files the unavailable-learning gap).
        file_learner: Option<crate::fanotify::FileLearner>,
        /// Drain-to-engine channel. `None` exactly when no learner runs.
        learned_rx: Option<std::sync::mpsc::Receiver<crate::fanotify::LearnMsg>>,
        /// Staged learned files' loader notes, keyed by the stable pin
        /// identity (never the capture-local object id, which rebuilds
        /// renumber): the render join for `first_loaded_by`. Presence also
        /// enforces the per-capture learned-file cap.
        learned_notes: BTreeMap<ObjectKey, render::FirstLoadedBy>,
        /// Which file a note is about, where the kernel told it: a library and
        /// its changed copy have one key.
        noted_files: BTreeMap<ObjectKey, KernelFile>,
        /// Distinct loader pids per unstaged learned identity: the staged
        /// note's opens-before-staging count. Taken at staging; capped.
        learned_load_tally: BTreeMap<(u64, u64), BTreeSet<u32>>,
        /// Staged files whose function table no scan has read yet. Bounded by
        /// the learned-file cap.
        unread_tables: BTreeMap<ObjectKey, table_reading::UnreadTable>,
        /// Staged files whose own data is still searched for tables, one after
        /// the other. Bounded by the learned-file cap and the files the
        /// operator named.
        file_searches: Vec<file_tables::WaitingFile>,
        /// Turns that were given out for reading them.
        table_turns: u64,
        /// Learned files past staging-or-refusal, under their numbers the
        /// stamp they had: later `Load` tallies for these drop (their runs
        /// are covered, not missed). Read only through
        /// [`Engine::learned_is_settled`]. Bounded: past the cap new numbers
        /// are simply not retained (a re-staged candidate dedupes by pinned
        /// identity instead).
        learned_settled: BTreeMap<FileId, Stamp>,
        /// Learned identities the table deferred at least once and not
        /// yet staged-or-refused, each with the maps key its first prove
        /// filed under: their retries requeue without re-proving while
        /// the table stays full, and share a lendable resident row
        /// first. Bounded: an identity enters only beside its requeue
        /// into the bounded `pending_learned` (or settles straight out
        /// past the bound) and leaves at settle.
        learned_waited: BTreeMap<FileId, ObjectKey>,
        /// Learned pin-failure retries per identity: a file-changed pin
        /// (the file was modified mid-identify) or a used-up pass allowance
        /// requeues for a later tick
        /// instead of filing immediately, so the retry re-proves the
        /// settled file and stages. Bounded like the load tally; past the
        /// cap a failure files at once, past the per-identity retry bound
        /// it files as a persistent loss, and at the end-of-capture flush
        /// it files at once (no later tick exists). Entries leave at
        /// settle.
        learned_pin_retries: BTreeMap<FileId, u8>,
        /// End-of-capture flush is running: failing learned pins file
        /// immediately instead of requeueing. Set once by the flush;
        /// the engine is discarded after it.
        learned_finalize: bool,
        /// Candidates past the per-tick pin bound: staged first next tick.
        /// Queue entries, not library handles: fanotify event fds stay
        /// outside the table by design (D2) and only file a row once
        /// their staging pin acquires through `DeferredReason::Learned`.
        pending_learned: Vec<crate::fanotify::LearnedCandidate>,
        /// Run-persistent learned tables (E1): transient owned-run scans'
        /// decoded tables and interfaces, unioned by file identity under
        /// the reserved [`Self::RUN_LEARNED_VIEW_ID`] owner. Every live
        /// candidate binds them as scan inputs, so a getter-only
        /// provider (hidden symbols, nothing to pre-arm) attaches its
        /// table functions without waiting for frame admission. Never
        /// retired (no view owns them) and never rescanned; bounded by
        /// the learned-file cap, with loud refusal past it.
        run_learned_modules: Vec<ScannedModule>,
        /// Reserved-owner aliases refused past the 32-entry alias budget.
        /// Test-only: the harvest path names refusals on the diagnostics
        /// channel in product.
        run_learned_alias_refused: u64,
        /// Provider files the fanotify drain staged for attachment.
        learned_staged_files: u64,
        /// Learning loss: queue overflows, lost tails, drain deaths.
        learned_event_loss: u64,
        /// Learned candidates refused by the per-capture file cap.
        learned_cap_skipped: u64,
        /// Settled proofs that stayed unproven: one per parked doubt
        /// (informational: the fixed-name gap row carries the verdict,
        /// never this count).
        learned_proof_gaps: u64,
        /// Owned-run proofs whose files already staged, settled, or refused:
        /// exact (proving-file digest, scan identity) keys. Later proofs
        /// for the same file skip the held-file duplicate/stat before
        /// either check (INV-2: no repeated native calls or closes across
        /// applies) while their tables still harvest. Bounded like
        /// `learned_settled`: past the cap new keys are not retained and
        /// fall back to the stat-then-settled path under the per-apply
        /// stride. The digest (never a store-local numeric id) keys the
        /// file: watch scans mint ids independently, so a numeric leg
        /// would both miss skips (same file, new id) and false-skip
        /// (different file, colliding id). Only hashed proofs consult or
        /// record here; unhashed proofs bypass the set (fail closed).
        owned_learned_staged: BTreeSet<OwnedLearnedKey>,
        /// Test-only: held-file probes (`file_for` reaches) and staging
        /// attempts (proofs passing the per-apply stride gate) performed by
        /// [`Self::learn_owned_proofs`], cumulative per engine.
        #[cfg(test)]
        owned_learn_file_probes_for_test: u64,
        /// Test-only: see `owned_learn_file_probes_for_test`.
        #[cfg(test)]
        owned_learn_stage_attempts_for_test: u64,
        /// Rotation offset into the owned-run proof list for the next
        /// [`Self::learn_owned_proofs`] apply: each apply starts at
        /// `cursor % proofs.len()` and advances the cursor past the proofs it
        /// attempted, so a persistently unstageable head cannot starve the tail
        /// across applies (bounded rotation over regenerated committed-row
        /// proofs; proofs whose rows cannot regenerate wait in
        /// `owned_learn_deferred` instead).
        owned_learn_cursor: u64,
        /// Paced-out proofs whose rows cannot regenerate, held past
        /// their scan (F4): the watch builds proofs from a transient
        /// scan and removes its entry after the paced call, so without
        /// this a member that exits before the next round takes its
        /// unattempted proofs with it; newcomer proofs queue here too
        /// when their rows may never commit. Each entry holds stable
        /// custody (proving pin plus proving pins), so a later drain
        /// names and stages it under credit without another scan.
        /// Bounded by [`OWNED_LEARN_DEFERRED_CAP`]; past it excess
        /// proofs refuse loudly with counted loss. Proofs from
        /// committed rows never queue here (their rows regenerate next
        /// apply).
        owned_learn_deferred: VecDeque<DeferredOwnedLearn>,
        /// Test-only: loader namings (`loader_name_for_proving_view` /
        /// pidfd naming) performed by [`Self::learn_owned_proofs`],
        /// cumulative per engine. Producers no longer name; every naming
        /// happens here under a stride credit.
        #[cfg(test)]
        owned_learn_naming_for_test: u64,
        /// Test-only fault injection: fail the held-file duplicate in
        /// [`Self::stage_learned_file`] (descriptor-pressure shape).
        #[cfg(test)]
        fail_learned_stage_clone_for_test: bool,
        /// Test-only fault injection: fail the held-file stat in
        /// [`Self::stage_learned_file`].
        #[cfg(test)]
        fail_learned_stage_stat_for_test: bool,
        /// Fresh tables the per-module merge cap dropped (counted overflow,
        /// never silent). Drops are only possible past 64 distinct tables
        /// for one module, far above any legitimate provider surface.
        merge_tables_dropped: u64,
        /// A learned staging, or an owned member's bounded rescan after an
        /// incomplete scan, owes an expedited discovery frame so attach lands
        /// promptly instead of at the next cadence boundary.
        learned_frame_owed: bool,
        /// A learned staging mutated the pre-arm inputs since the last
        /// inventory refresh consumed them: shallow-idle frames must not
        /// skip the apply that attaches the new file.
        learned_unapplied: bool,
        /// Files that a program could use before all their functions were
        /// hooked. The rows about it do not say which files they are about.
        used_early: BTreeSet<(ObjectKey, Option<KernelFile>)>,
        /// Files with a function table that was never read, so functions of
        /// theirs never got a hook.
        never_hooked: BTreeSet<(ObjectKey, Option<KernelFile>)>,
        /// The drain was shut down orderly (joined): its channel closing
        /// afterwards is the expected terminal state, not drain death.
        /// Genuine loss at shutdown rides the drain's lost-tail report.
        learned_close_expected: bool,
        /// Test-only one-shot: unlink this path inside learned staging,
        /// after the entry link-count check and before the pin, modelling
        /// a deletion (or rename-over) inside that window.
        #[cfg(test)]
        learned_unlink_before_pin_for_test: Option<std::path::PathBuf>,
    }
}

impl LearnState {
    /// Tables the per-module merge cap has dropped so far.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn tables_dropped(&self) -> u64 {
        self.merge_tables_dropped
    }

    /// A module merge dropped `tables` past its cap.
    pub(in crate::discovery::engine) fn note_tables_dropped(&mut self, tables: u64) {
        self.merge_tables_dropped = self.merge_tables_dropped.saturating_add(tables);
    }

    /// Nothing learned waits to be staged or applied.
    pub(in crate::discovery::engine) fn is_idle(&self) -> bool {
        !self.learned_unapplied && self.pending_learned.is_empty()
    }

    /// A program could use the file before all its functions were hooked. A
    /// library and its changed copy have one key: `kernel` says which it was.
    pub(in crate::discovery::engine) fn note_used_early(
        &mut self,
        key: ObjectKey,
        kernel: Option<KernelFile>,
    ) {
        self.used_early.insert((key, kernel));
    }

    pub(in crate::discovery::engine) fn note_never_hooked(
        &mut self,
        key: ObjectKey,
        kernel: Option<KernelFile>,
    ) {
        self.never_hooked.insert((key, kernel));
    }

    pub(in crate::discovery::engine) fn never_hooked(
        &self,
    ) -> &BTreeSet<(ObjectKey, Option<KernelFile>)> {
        &self.never_hooked
    }

    pub(in crate::discovery::engine) fn used_early(
        &self,
    ) -> &BTreeSet<(ObjectKey, Option<KernelFile>)> {
        &self.used_early
    }

    /// Something was staged that no accepted attach has consumed yet.
    pub(in crate::discovery::engine) fn has_unapplied(&self) -> bool {
        self.learned_unapplied
    }

    /// An accepted candidate ran its attach call, so it consumed the staging.
    pub(in crate::discovery::engine) fn note_staging_attached(&mut self) {
        self.learned_unapplied = false;
    }

    /// Owe an expedited discovery frame.
    pub(in crate::discovery::engine) fn owe_frame(&mut self) {
        self.learned_frame_owed = true;
    }

    /// Remembers who loaded the file first. A later note about the same key
    /// takes its place, unless the first one is to stay.
    pub(in crate::discovery::engine) fn note_loader(
        &mut self,
        key: ObjectKey,
        kernel: Option<KernelFile>,
        note: &render::FirstLoadedBy,
        keeps_first: bool,
    ) {
        if keeps_first && self.learned_notes.contains_key(&key) {
            return;
        }
        self.learned_notes.insert(key, note.clone());
        match kernel {
            Some(kernel) => self.noted_files.insert(key, kernel),
            None => self.noted_files.remove(&key),
        };
    }

    /// Loader notes of the staged files, for the report join.
    pub(in crate::discovery::engine) fn notes(
        &self,
    ) -> &BTreeMap<ObjectKey, render::FirstLoadedBy> {
        &self.learned_notes
    }

    /// Files the drain staged, with the kernel file where it told it: their
    /// loads were observed, so unless in `used_early`/`never_hooked` their
    /// mappers waited for the hooks.
    pub(in crate::discovery::engine) fn staged_pairs(
        &self,
    ) -> BTreeSet<(ObjectKey, Option<KernelFile>)> {
        self.learned_notes
            .keys()
            .map(|key| (*key, self.noted_files.get(key).copied()))
            .collect()
    }

    /// Tables learned from short-lived scans of the owned run.
    pub(in crate::discovery::engine) fn run_modules(&self) -> &[ScannedModule] {
        &self.run_learned_modules
    }

    /// The tables that name `key` were read from bytes it no longer has.
    pub(in crate::discovery::engine) fn forget_run_modules_of(&mut self, key: ObjectKey) {
        self.run_learned_modules.retain(|module| {
            let mut entries = module.tables.iter().flat_map(|table| &table.entries);
            module.key != key && entries.all(|entry| entry.object != key)
        });
        self.file_searches.retain(|waiting| waiting.key() != key);
    }

    /// `file` still waits in the staging queue. The queue holds the file open, so
    /// its numbers are its own.
    pub(in crate::discovery) fn is_queued(&self, file: &FileId) -> bool {
        self.pending_learned
            .iter()
            .any(|queued| queued.id().may_be(file))
    }

    /// A proof with this key has been filed.
    pub(in crate::discovery::engine) fn is_filed(&self, key: &OwnedLearnedKey) -> bool {
        self.owned_learned_staged.contains(key)
    }

    /// Queues a candidate for staging; a full queue gives it back.
    pub(in crate::discovery) fn queue_candidate(
        &mut self,
        candidate: crate::fanotify::LearnedCandidate,
    ) -> Option<crate::fanotify::LearnedCandidate> {
        if self.pending_learned.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
            return Some(candidate);
        }
        self.pending_learned.push(candidate);
        None
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            file_learner: None,
            learned_rx: None,
            learned_notes: BTreeMap::new(),
            noted_files: BTreeMap::new(),
            learned_load_tally: BTreeMap::new(),
            unread_tables: BTreeMap::new(),
            file_searches: Vec::new(),
            table_turns: 0,
            learned_settled: BTreeMap::new(),
            learned_waited: BTreeMap::new(),
            learned_pin_retries: BTreeMap::new(),
            learned_finalize: false,
            pending_learned: Vec::new(),
            run_learned_modules: Vec::new(),
            run_learned_alias_refused: 0,
            learned_staged_files: 0,
            learned_event_loss: 0,
            never_hooked: BTreeSet::new(),
            learned_cap_skipped: 0,
            learned_proof_gaps: 0,
            owned_learned_staged: BTreeSet::new(),
            #[cfg(test)]
            owned_learn_file_probes_for_test: 0,
            #[cfg(test)]
            owned_learn_stage_attempts_for_test: 0,
            owned_learn_cursor: 0,
            owned_learn_deferred: VecDeque::new(),
            #[cfg(test)]
            owned_learn_naming_for_test: 0,
            #[cfg(test)]
            fail_learned_stage_clone_for_test: false,
            #[cfg(test)]
            fail_learned_stage_stat_for_test: false,
            merge_tables_dropped: 0,
            learned_frame_owed: false,
            learned_unapplied: false,
            used_early: BTreeSet::new(),
            learned_close_expected: false,
            #[cfg(test)]
            learned_unlink_before_pin_for_test: None,
        }
    }
}

/// The already-staged key for one owned-learn proof: the proving
/// file's digest plus the raw observation (mount namespace, maps
/// key, path). See `owned_learned_staged`.
pub(super) type OwnedLearnedKey = (String, crate::process::MountNamespaceId, ObjectKey, String);

/// What one [`Engine::stage_learned_file`] call did: terminal
/// (staged, refused past the cap, or settled through another path —
/// the key is noted either way) or failed duplicating/statting the
/// held file (nothing noted, so a later proof re-attempts).
/// Deferred callers refuse a failure loudly (the popped proof cannot
/// regenerate); fresh proofs regenerate next apply, so their caller
/// ignores it.
pub(super) enum LearnedStageOutcome {
    Terminal,
    CloneFailed,
    StatFailed,
}

/// The already-staged key for one proof, resolved in the proof's own
/// source store (the draining call's pins for fresh proofs, the
/// stashed proving pins for deferred ones): the proving file's
/// digest plus the raw observation. Store-local numeric ids never
/// enter the key (see `owned_learned_staged`). `None` when the
/// proving file carries no digest: an empty digest proves nothing
/// (two generations of one locus would share one `""` key), so
/// unhashed proofs bypass the staged set in both directions and pay
/// one duplicate/stat per attempt under the stride instead of ever
/// false-skipping.
pub(super) fn owned_learn_key(
    source: &PinnedObjects,
    proof: &OwnedLearnProof,
) -> Option<OwnedLearnedKey> {
    let digest = source
        .summary(proof.object)
        .map(|summary| summary.sha256.to_string())
        .filter(|digest| !digest.is_empty())?;
    Some((
        digest,
        proof.module.mount_namespace,
        proof.module.key,
        proof.module.path.clone(),
    ))
}

/// One paced-out owned-learn proof held past its scan (F4): the proof
/// shell plus the proving view's retained pin (shared `Arc`, no FD
/// dup) plus the proving scan's proof-scoped pins (shared `Rc`, no
/// new FDs; the engine is tick-synchronous, so a thread-share type
/// would lie). The pin keeps the pidfd open, so a later drain names
/// the exact proving generation under credit even after the member
/// exits — a recycled pid is never named, and an exited loader
/// resolves to the finite unknown exactly as a live naming would.
/// The stashed pins keep the proven file, so the drain stages and
/// harvests from the proving namespace no matter which store the
/// draining call passes (scan-local ids never cross stores). The
/// proving view's owned-child-ness and retention are snapshotted at
/// defer time: the numeric view id may recycle before the drain, and
/// a recycled id must never drop the proof or silence its first-use
/// row. Bounded by [`OWNED_LEARN_DEFERRED_CAP`]; past it excess
/// proofs refuse loudly with counted loss instead of queueing.
pub(super) struct DeferredOwnedLearn {
    pub(super) proof: OwnedLearnProof,
    pub(super) pin: std::sync::Arc<crate::process::PidPin>,
    pub(super) scan_pins: std::rc::Rc<PinnedObjects>,
    pub(super) is_direct_child: bool,
    pub(super) proving_retained: bool,
}

/// How many paced-out watch proofs wait past their scan (two
/// strides of backlog). Each holds one shared pidfd pin against
/// the member's exit; past this the excess refuses loudly with
/// counted loss (never silent).
pub(super) const OWNED_LEARN_DEFERRED_CAP: usize = 128;

/// Names the loader behind a run-tree proof through the proving
/// view's pidfd: the exe link is read only while the pinned
/// generation provably still lives, so an exited-and-recycled pid
/// is never named. A pin without a pidfd (start-time fallback
/// custody) or an exited loader resolves to the finite unknown.
pub(super) fn loader_name_for_proving_view(
    view: &ProcessView,
) -> (Option<String>, Option<&'static str>) {
    match view.retained_pin().pidfd() {
        Ok(pidfd) => crate::fanotify::loader_exe_for_pidfd(pidfd),
        Err(_) => (None, Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON)),
    }
}

mod small_helpers;
#[cfg(test)]
mod test_support;
pub(super) use self::file_tables::prefer_tables_of_processes;
pub(super) use self::small_helpers::exact_owned_string;
pub(super) use self::small_helpers::skipped_out;
