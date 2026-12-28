//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// The cgroup scope's transaction and the facts carried between its passes.
    pub(crate) struct CgroupPass {
        /// Tells a pass that works on its own thread who replaced its program.
        execs: crate::inspect_system::inventory_cgroup::ExecNotes,
        pending_cgroup: Option<(CgroupCollection, u64)>,
        completed_cgroup: Option<CgroupCompletion>,
        /// File-derived scan facts carried between cgroup passes. Each entry
        /// keeps the opened file's identity and pin, so an unchanged file is
        /// not re-read on the next pass and a changed file is. Only the
        /// cgroup serial collector installs and takes this bundle; the other
        /// scopes keep their own budget lifetimes.
        cgroup_file_facts: crate::discovery::scan::RetainedFileFacts,
        /// The run's counted resume-history refusals, stashed from the
        /// bundle at every take and accepted return (see
        /// `stash_history_refusals`).
        history_refusals: u64,
        /// Accepted cgroup passes whose membership walk stopped on the
        /// shared work limit while decode cursors were unfinished (the
        /// "translated" passes that record no per-pass transaction row),
        /// counted since the last complete walk. A complete walk resets
        /// it; while it is nonzero the terminal view names it.
        walk_incomplete_passes: u64,
        /// One of them belongs to the round that is not at its end yet.
        round_was_cut: bool,
        /// What went away while the passes of this run looked at it.
        left: crate::inspect_system::inventory_cgroup::LeftCounts,
        /// The programs that no pass could read because their main thread has
        /// ended, by number and start. Every pass meets them again.
        headless: BTreeSet<(u32, Option<u64>)>,
        /// The members the pass being published took, until its members are
        /// recorded. Set for the cgroup scope only.
        taken: Option<BTreeSet<u32>>,
        /// How many members a pass takes, when fewer than asked for: set
        /// after a pass that ran out of work allowance.
        share: Option<usize>,
        /// What the passes know of a cgroup too large for one of them.
        parts: crate::inspect_system::inventory_cgroup::CgroupParts,
        /// Members that alone are too much for one pass.
        too_large: crate::discovery::scan_pass::TooLarge,
        /// Last valid scan-progress summary while the carried bundle is out
        /// with the worker: the completed pass stashes it as it takes the
        /// bundle back, and collecting the next job stashes the same
        /// summary as the bundle leaves. The live terminal gap reads this
        /// (never the moved bundle), so progress stays named across the
        /// handoff; a discarded worker keeps the last valid summary.
        last_scan_progress: Option<(usize, usize, usize)>,
    }
}

impl CgroupPass {
    pub(crate) fn new() -> Self {
        Self {
            execs: Default::default(),
            pending_cgroup: None,
            completed_cgroup: None,
            cgroup_file_facts: crate::discovery::scan::RetainedFileFacts::default(),
            history_refusals: 0,
            walk_incomplete_passes: 0,
            round_was_cut: false,
            left: Default::default(),
            headless: BTreeSet::new(),
            taken: None,
            share: None,
            parts: Default::default(),
            too_large: Default::default(),
            last_scan_progress: None,
        }
    }

    /// The process replaced its program at `at`: a pass under way or waiting
    /// to publish must not use what it read of it before.
    pub(crate) fn note_exec(&mut self, pid: u32, at: Option<u64>) {
        self.execs.note(pid, at);
    }

    /// The same when only a call of the new program proves it.
    pub(crate) fn note_proven_exec(&self, pid: u32) {
        self.execs.note_proven(pid);
    }

    /// Whether the passes have walked the whole cgroup at least once.
    pub(crate) fn first_round_done(&self) -> bool {
        self.parts.round_done
    }

    pub(crate) fn publishing(&mut self, taken: BTreeSet<u32>) {
        self.taken = Some(taken);
    }

    /// The deep-scan limit of the next pass, given the one asked for.
    fn share_of(&self, asked: Option<usize>) -> Option<usize> {
        let Some(share) = self.share else {
            return asked;
        };
        let asked =
            asked.unwrap_or(crate::inspect_system::inventory_cgroup::DEFAULT_DEEP_SCAN_LIMIT);
        Some(asked.min(share))
    }

    /// A pass that ran out of work allowance took `taken` members: the next
    /// one does a part of that. With room to spare the part grows again.
    pub(crate) fn note_work(&mut self, taken: usize, out_of_work: bool, used: (usize, usize)) {
        if out_of_work {
            self.share = Some((taken / 2).max(1));
        } else if used.0 < used.1 / 2 {
            self.share = self.share.map(|share| share.saturating_mul(2));
        }
    }

    pub(crate) fn too_large(&mut self) -> &mut crate::discovery::scan_pass::TooLarge {
        &mut self.too_large
    }

    pub(crate) fn take_taken(&mut self) -> Option<BTreeSet<u32>> {
        self.taken.take()
    }

    pub(crate) fn take_pending(&mut self) -> Option<(CgroupCollection, u64)> {
        self.pending_cgroup.take()
    }

    /// Counts a pass whose walk was `cut` short but can go on, until the
    /// `whole` cgroup was walked after it: by one pass, however much of that
    /// pass came after the walk, or by a round of passes that began later.
    pub(crate) fn walked(&mut self, whole: bool, round_ends: bool, cut: bool) {
        if cut && !whole {
            self.walk_incomplete_passes = self.walk_incomplete_passes.saturating_add(1);
            self.round_was_cut = true;
        }
        if whole || (round_ends && !self.round_was_cut) {
            self.walk_incomplete_passes = 0;
        }
        if round_ends {
            self.round_was_cut = false;
        }
    }

    pub(crate) fn count_left(&mut self, pass: crate::inspect_system::inventory_cgroup::LeftCounts) {
        self.left.ended = self.left.ended.saturating_add(pass.ended);
        self.left.moved = self.left.moved.saturating_add(pass.moved);
        self.left.replaced = self.left.replaced.saturating_add(pass.replaced);
        self.left.touched = self.left.touched.saturating_add(pass.touched);
        self.left.groups = self.left.groups.saturating_add(pass.groups);
    }

    pub(crate) fn note_headless(&mut self, pass: impl Iterator<Item = (u32, Option<u64>)>) {
        self.headless.extend(pass);
    }

    pub(crate) fn file_facts(&self) -> &crate::discovery::scan::RetainedFileFacts {
        &self.cgroup_file_facts
    }

    pub(crate) fn pass_completed(
        &mut self,
        completion: CgroupCompletion,
        parts: crate::inspect_system::inventory_cgroup::CgroupParts,
    ) {
        self.completed_cgroup = Some(completion);
        self.parts = parts;
    }
}

/// Delivered after the actual publication boundary. Cg4 must service its
/// newly available target delta and emit these delayed admission events.
#[cfg_attr(not(test), allow(dead_code))] // Cg4 consumes completion after commit.
pub(crate) struct CgroupCompletion {
    pub(crate) state: CgroupWalkState,
    pub(crate) outcome: ScopedCollectionOutcome,
    pub(crate) events: Vec<CallerEvent>,
    pub(crate) admitted: usize,
    /// Validated callers in this pass, including already-published same images.
    pub(crate) scan_callers: usize,
    /// Structured resume progress (done, total, tables) when this pass
    /// holds unfinished decode cursors: the driver warning and the
    /// terminal projection translate a work stop with genuine progress
    /// into a continuation instead of a terminal exhaustion verdict.
    /// `None` once converged (or when no scan ever ran).
    pub(crate) progress: Option<(usize, usize, usize)>,
    /// The accepted pass's resume summary beside
    /// [`progress`](Self::progress), read in `O(1)` from the cursor
    /// store's history (kept where each cursor was recorded): unfinished
    /// work, whether progress rose past covered ground, and capacity
    /// refusals.
    pub(crate) resume: crate::discovery::scan_pass::ResumeObservation,
}

impl CgroupCompletion {
    /// The driver's stderr line for this completion: a work stop with
    /// genuine resumable progress warns as a continuation (done/total),
    /// while completed passes stay silent and every other incomplete
    /// outcome keeps its raw reason.
    pub(crate) fn driver_warning(&self) -> Option<String> {
        if self.outcome == ScopedCollectionOutcome::Complete {
            return None;
        }
        match (self.outcome, self.progress) {
            (
                ScopedCollectionOutcome::Incomplete(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionGap::Membership(
                        scopekit_cgroup::walk::CgroupIncomplete::WorkLimit,
                    ),
                ),
                Some((done, total, tables)),
            ) => Some(format!(
                "p11scope: cgroup collection in progress: {}",
                crate::discovery::scan_pass::scan_in_progress_reason(done, total, tables)
            )),
            _ => Some(format!(
                "p11scope: cgroup collection incomplete: {}",
                self.outcome.reason()
            )),
        }
    }
}

/// The typed scheduling note for one member demoted behind newcomers
/// after repeated budget stops (exact identity: recorded once per
/// episode, cleared when a scan completes).
pub(super) fn member_demotion_row(pid: u32) -> RegistryGap {
    RegistryGap {
        caller: None,
        module: None,
        pid: Some(pid),
        subject: crate::discovery::scan_pass::demotion_gap_subject(),
        reason: format!(
            "pid {pid} had its scan stopped by a capture budget stop on {} passes \
             without an intervening completed scan or maps match; it now scans after \
             never-scanned members until one of its scans completes, so it cannot stall \
             later newcomers",
            crate::discovery::scan_pass::BUDGET_STOP_DEMOTE_AFTER
        ),
        budget: None,
        units: None,
    }
}

/// Whether a walk whose record of the pid is `seen` (`None`: not seen;
/// else its recorded start time) proves the `(pid, start_time)`
/// generation departed: the pid was not seen, or was seen at another
/// start time. An unreadable start time proves nothing. Only meaningful
/// for a complete walk.
pub(super) fn walk_generation_departed(seen: Option<Option<u64>>, start_time: u64) -> bool {
    match seen {
        Some(Some(seen_start)) => seen_start != start_time,
        Some(None) => false,
        None => true,
    }
}

/// Terminal row subject for membership walks cut short by the shared
/// work limit with no complete walk after them.
pub(crate) const CGROUP_WALK_INCOMPLETE_SUBJECT: &str = "cgroup membership walk incomplete";

/// Row subject for programs that went away during a pass.
pub(crate) const CGROUP_MEMBERS_LEFT_SUBJECT: &str = "cgroup programs that went away";

pub(crate) fn cgroup_walk_incomplete_reason(passes: u64) -> String {
    format!(
        "the membership walk stopped on the shared work limit on {passes} pass(es) with no \
         complete walk since; a member only an unwalked part of the scope holds may be missing"
    )
}

/// Terminal row subject for a member generation that exited before its
/// scan finished: the prune dropped its unfinished cursors, so the run
/// names the unfinished scan instead of reading converged.
pub(crate) const MEMBER_EXITED_MID_SCAN_SUBJECT: &str = "member exited before its scan finished";

/// The row counts the departed generation's *held* decode cursors
/// (`decoded` complete of `total` held when the prune ran): a completed
/// cursor the cache evicted under pressure, or never retained, is in
/// neither count, so the text says so instead of claiming exact object
/// counts. Exact counts across eviction are on the later list.
pub(crate) fn member_exited_mid_scan_reason(pid: u32, decoded: usize, total: usize) -> String {
    format!(
        "pid {pid} exited with {decoded} of its {total} held decode cursors complete; objects \
         whose cursors were not held are not counted; a provider only its undecoded objects \
         reach may be missing"
    )
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The callers of these members, as far as they are still the same
    /// processes running the same programs.
    pub(super) fn callers_of<'a>(
        &self,
        members: impl Iterator<Item = (u32, &'a crate::inspect_system::MemberGeneration)>,
    ) -> BTreeSet<CallerId> {
        members
            .filter_map(|(pid, generation)| {
                let caller = self.adapter.live_id(pid)?;
                let record = self.adapter.record(caller)?;
                (record.start_time == generation.start_time && record.exe == generation.exe)
                    .then_some(caller)
            })
            .collect()
    }

    /// Install a carried scan bundle directly (presentation twins of the
    /// terminal in-progress row).
    #[cfg(test)]
    pub(crate) fn set_cgroup_file_facts_for_test(
        &mut self,
        facts: crate::discovery::scan::RetainedFileFacts,
    ) {
        self.cgroup_pass.cgroup_file_facts = facts;
    }

    #[cfg(test)]
    pub(crate) fn hold_no_library_for_test(&mut self) {
        self.cgroup_pass.parts.hold_nobody();
    }

    /// Pose one cgroup completion for a driver `finish_pass` twin: the
    /// transaction outcome posed, nothing admitted or scanned.
    #[cfg(test)]
    pub(crate) fn pose_cgroup_completion_for_test(&mut self, outcome: ScopedCollectionOutcome) {
        self.cgroup_pass.completed_cgroup = Some(CgroupCompletion {
            state: CgroupWalkState::default(),
            outcome,
            events: Vec::new(),
            admitted: 0,
            scan_callers: 0,
            progress: None,
            resume: crate::discovery::scan_pass::ResumeObservation::default(),
        });
    }

    /// Drop the carried decode cursors and resume-history pairs of
    /// member generations this accepted pass proves gone, so dead pairs
    /// never fill the bounded history — and name each generation whose
    /// unfinished scan the prune drops, so a member that exited
    /// mid-decode never reads as converged. A complete membership walk
    /// proves every generation it did not see gone (start times are in
    /// the keys, so a gone generation never returns). A walk that did
    /// not complete proves nothing by absence: only unfinished cursors'
    /// generations it did not see are probed, each through the metered
    /// generation proof, and only a proven change drops. Charged from
    /// the collection's own work without latching any stop: one unit
    /// per 64 entries the prune visits plus one, before any of them is
    /// visited, and one per probe unit; a refused charge leaves
    /// everything for the next pass and the collection's outcome
    /// untouched. The prune makes one pass over the cursors (finding
    /// what to drop, probing in that same pass, and counting each
    /// generation's objects) and one over the history it forgets; the
    /// walk's member record is read by point lookups, never re-walked.
    /// A pid whose start time the walk could not read keeps all its
    /// generations. Sibling: a death proven inside the member's own
    /// scan drops its cursors before the view names its gaps, so the
    /// raw stops stay verbatim (the pid-wide retirement in `scan.rs`).
    pub(super) fn drop_departed_decode_generations(
        &mut self,
        collection: &CgroupCollection,
        work: &crate::inspect_system::inventory_cgroup::SharedCollectionWork,
    ) {
        use crate::discovery::scan_pass::HistoryPrune;
        let extent = self.cgroup_pass.cgroup_file_facts.decode_prune_extent();
        if extent == 0 {
            return;
        }
        let departed_from_walk = |pid: u32, start_time: u64| {
            walk_generation_departed(collection.member_start_time(pid), start_time)
        };
        let outcome = match collection.outcome() {
            ScopedCollectionOutcome::Complete => {
                if !work.try_charge(extent.div_ceil(64).saturating_add(1)) {
                    return;
                }
                self.cgroup_pass
                    .cgroup_file_facts
                    .drop_departed_decode_generations(
                        &mut |pid, start_time| departed_from_walk(pid, start_time),
                        HistoryPrune::Departed,
                    )
            }
            ScopedCollectionOutcome::Cancelled(_) => return,
            ScopedCollectionOutcome::Incomplete(_) => {
                // Absence proves nothing here: without an unfinished
                // cursor there is nothing to probe or drop (`O(1)`).
                if self
                    .cgroup_pass
                    .cgroup_file_facts
                    .scan_progress_totals()
                    .is_none()
                    || !work.try_charge(extent.div_ceil(64).saturating_add(1))
                {
                    return;
                }
                // Each unseen generation is probed once, inside the
                // prune's own cursor pass; a refused probe unit ends
                // probing for this pass (the rest wait for the next).
                let mut proofs: BTreeMap<(u32, u64), bool> = BTreeMap::new();
                let mut probing = true;
                self.cgroup_pass
                    .cgroup_file_facts
                    .drop_departed_decode_generations(
                        &mut |pid, start_time| {
                            if !departed_from_walk(pid, start_time) {
                                return false;
                            }
                            if let Some(gone) = proofs.get(&(pid, start_time)) {
                                return *gone;
                            }
                            if !probing {
                                return false;
                            }
                            let gone = match crate::process::life_by_start_metered(
                                pid,
                                start_time,
                                &mut || work.try_charge(1),
                            ) {
                                Some(crate::process::Life::Ended(_)) => true,
                                Some(_) => false,
                                None => {
                                    probing = false;
                                    return false;
                                }
                            };
                            proofs.insert((pid, start_time), gone);
                            gone
                        },
                        HistoryPrune::Dropped,
                    )
            }
        };
        debug_assert_eq!(
            outcome.walked, extent,
            "the prune visits exactly the entries it charged for"
        );
        self.name_pruned_unfinished_scans(outcome.unfinished_generations);
    }

    pub(crate) fn take_cgroup_completion(&mut self) -> Option<CgroupCompletion> {
        self.cgroup_pass.completed_cgroup.take()
    }

    /// Prepare one bounded cgroup job over exactly the root retained by the
    /// engine. A legacy System/PID job can never stand in for this request.
    #[cfg_attr(not(test), allow(dead_code))] // Cg4 supplies the runtime owner.
    pub(crate) fn cgroup_collector(
        &mut self,
        state: CgroupWalkState,
        limits: CgroupWalkLimits,
        control: CollectionControl,
        max_scan_pids: Option<usize>,
        progress: scopekit_cgroup::walk::CollectionProgress,
    ) -> Result<impl FnOnce() -> CgroupCollection + Send + 'static> {
        self.cgroup_collector_observed(state, limits, control, max_scan_pids, None, progress)
    }

    /// Stash the last valid progress summary before the bundle leaves
    /// for a worker. Only non-empty bundles update the stash (an empty
    /// take is a first pass or a post-discard restart, never new
    /// information); a converged bundle clears it. The stash stays
    /// meaningful only while the worker owns the bundle or a return
    /// was discarded; an accepted return replaces it outright (see
    /// [`Self::replace_scan_progress_stash`]).
    fn stash_scan_progress(&mut self) {
        if self.cgroup_pass.cgroup_file_facts.has_decode_cursors() {
            self.cgroup_pass.last_scan_progress =
                self.cgroup_pass.cgroup_file_facts.scan_progress_totals();
        }
        self.stash_history_refusals();
    }

    /// Keep the run's counted resume-history refusals on the
    /// coordinator: the bundle's total only rises while the bundle lives
    /// (refusals never uncount), so the stash takes the larger of the
    /// two — a carried total is never added twice, and a worker's
    /// unreturned refusals never count. The stash outlives worker
    /// custody and a discarded return.
    fn stash_history_refusals(&mut self) {
        self.cgroup_pass.history_refusals = self.cgroup_pass.history_refusals.max(
            self.cgroup_pass
                .cgroup_file_facts
                .resume_observation()
                .history_refused,
        );
    }

    /// Replace the stashed progress summary with the returned bundle's
    /// current progress, unconditionally: an accepted worker return
    /// brings the bundle home, so its progress — or its converged or
    /// empty absence — is current. A sole hinted object that unmapped
    /// before the next pass returns an empty bundle; the stash must
    /// clear instead of projecting the old live progress as a pending
    /// resume.
    fn replace_scan_progress_stash(&mut self) {
        self.cgroup_pass.last_scan_progress =
            self.cgroup_pass.cgroup_file_facts.scan_progress_totals();
        self.stash_history_refusals();
    }

    /// The live in-progress gap for the terminal view: when decode
    /// cursors are unfinished (a run stopped before converging), the
    /// terminal names it with global done/total instead of leaving the
    /// incompleteness silent. `None` once converged (or when no scan
    /// ever ran): per-pass in-progress gaps never accumulate, so the
    /// converged terminal shows no stale gap. Reads the carried bundle
    /// first, the stashed summary while the worker owns the bundle.
    pub(crate) fn live_scan_progress_gap(&self) -> Option<crate::inventory_present::GapView> {
        self.cgroup_pass
            .cgroup_file_facts
            .scan_progress_totals()
            .or(self.cgroup_pass.last_scan_progress)
            .map(|(done, total, tables)| crate::inventory_present::GapView {
                caller: None,
                module: None,
                pid: None,
                subject: crate::discovery::scan_pass::SCAN_IN_PROGRESS_SUBJECT.to_string(),
                reason: crate::discovery::scan_pass::scan_in_progress_reason(done, total, tables),
                budget: None,
                repeats: 1,
            })
    }

    /// The named resume-history capacity refusal for the terminal view:
    /// unfinished work the snapshot resume history could not admit is
    /// counted and named, never dropped silently. Reads the home bundle
    /// and the coordinator's stash, so the count survives worker custody
    /// and a discarded return. `None` when nothing was refused.
    pub(crate) fn live_scan_history_gap(&self) -> Option<crate::inventory_present::GapView> {
        let refused = self.cgroup_pass.history_refusals.max(
            self.cgroup_pass
                .cgroup_file_facts
                .resume_observation()
                .history_refused,
        );
        (refused > 0).then(|| crate::inventory_present::GapView {
            caller: None,
            module: None,
            pid: None,
            subject: crate::discovery::scan_pass::SCAN_RESUME_HISTORY_FULL_SUBJECT.to_string(),
            reason: crate::discovery::scan_pass::scan_resume_history_full_reason(refused),
            budget: None,
            repeats: 1,
        })
    }

    /// The counted membership-walk row for the terminal view: passes
    /// whose walk stopped on the shared work limit while decode cursors
    /// were unfinished record no per-pass transaction row, so the run
    /// names them here until a complete walk follows. `None` when the
    /// latest walks were complete.
    pub(crate) fn live_walk_incomplete_gap(&self) -> Option<crate::inventory_present::GapView> {
        let passes = self.cgroup_pass.walk_incomplete_passes;
        (passes > 0).then(|| crate::inventory_present::GapView {
            caller: None,
            module: None,
            pid: None,
            subject: CGROUP_WALK_INCOMPLETE_SUBJECT.to_string(),
            reason: cgroup_walk_incomplete_reason(passes),
            budget: None,
            repeats: 1,
        })
    }

    /// The programs that a pass had to leave out alone, one row for each way
    /// they went.
    pub(crate) fn live_members_left_gaps(&self) -> Vec<crate::inventory_present::GapView> {
        let left = self.cgroup_pass.left;
        let rows = [
            (
                left.ended,
                "program(s) ended while a pass looked at them; calls that no earlier pass had bound to \
                 a library may be missing",
            ),
            (
                left.moved,
                "program(s) were moved to another cgroup while a pass looked at them; one that is still \
                 inside the watched cgroup is found again by a later pass, and its keys and \
                 calls may be missing from the move on",
            ),
            (
                left.replaced,
                "program(s) replaced themselves with another one (exec) while a pass looked at \
                 them; the next pass looks at them anew, and their calls until then may be \
                 missing",
            ),
            (
                left.touched,
                "program(s) run from a file whose time was changed (touch) while a pass looked at \
                 them; the next pass looks at them anew, and their calls until then may be \
                 without a key",
            ),
            (
                self.cgroup_pass.headless.len(),
                "program(s) go on with several threads after their main thread has ended, and are \
                 not read then; calls they make may be missing or without a key",
            ),
            (
                left.groups,
                "cgroup(s) were removed while a pass read them; a program that was only in \
                 one of them may be missing",
            ),
        ];
        (rows.into_iter().filter(|(count, _)| *count > 0))
            .map(|(count, what)| crate::inventory_present::GapView {
                caller: None,
                module: None,
                pid: None,
                subject: CGROUP_MEMBERS_LEFT_SUBJECT.to_string(),
                reason: format!("{count} {what}"),
                budget: None,
                repeats: 1,
            })
            .collect()
    }

    /// Whether libraries of the cgroup may be unknown only because no pass has
    /// come to the programs that use them.
    pub(crate) fn first_round_open(&self) -> bool {
        matches!(self.engine.inputs.scope(), Scope::Cgroup { .. })
            && !self.cgroup_pass.first_round_done()
    }

    /// Why keys are not tracked yet in a cgroup too large for one pass. Not a
    /// word once the tracking has started.
    pub(crate) fn live_cgroup_parts_gap(&self) -> Option<crate::inventory_present::GapView> {
        let parts = self.cgroup_pass.parts.progress()?;
        if self.registry.counts_a_ring() {
            return None;
        }
        Some(crate::inventory_present::GapView {
            caller: None,
            module: None,
            pid: None,
            subject: "key operations unavailable".into(),
            reason: format!(
                "{parts}; key tracking starts some passes after all of them were looked at"
            ),
            budget: None,
            repeats: 1,
        })
    }

    pub(crate) fn cgroup_collector_observed(
        &mut self,
        state: CgroupWalkState,
        limits: CgroupWalkLimits,
        control: CollectionControl,
        max_scan_pids: Option<usize>,
        observer: Option<crate::cgroup_stop_acceptance::Observer>,
        progress: scopekit_cgroup::walk::CollectionProgress,
    ) -> Result<impl FnOnce() -> CgroupCollection + Send + 'static> {
        let Scope::Cgroup { dir, .. } = self.engine.inputs.scope() else {
            bail!("scoped cgroup collection requires a retained cgroup root");
        };
        let crate::discovery::scan::DiscoveryPolicy::Inventory(work) = self.engine.budget.policy()
        else {
            bail!("cgroup inventory collection requires the immutable Inventory work policy");
        };
        // Hand the previous pass's file-derived facts to this pass's fresh
        // budget. The take happens only after the request is known valid:
        // a refused collector keeps the facts for the next attempt.
        // The root Arc clones first so the scope borrow ends before the
        // stash and take borrow mutably.
        let root = Arc::clone(dir);
        self.stash_scan_progress();
        let carried = std::mem::take(&mut self.cgroup_pass.cgroup_file_facts);
        let round = crate::inspect_system::inventory_cgroup::CgroupRound {
            tiers: self.tiers_for_selection(),
            looked: self.looked_rows.looked().clone(),
            too_large: self.cgroup_pass.too_large.pids().collect(),
            parts: self.cgroup_pass.parts.clone(),
        };
        let request = CgroupCollectRequest {
            round,
            root,
            execs: self.cgroup_pass.execs.issue(),
            state,
            limits,
            control,
            max_scan_pids: self.cgroup_pass.share_of(max_scan_pids),
            scan_budget: self.collector_budget(
                crate::discovery::scan::CaptureWorkBudget::for_inventory(work)
                    .with_retained_file_facts(carried),
                false,
            ),
            observer,
            count_manifests: self.count_manifests.clone(),
            prearm_prior: self.prearm_watch.charged(),
            progress,
            #[cfg(test)]
            scripted_member_gaps: Vec::new(),
            #[cfg(test)]
            scripted_member_gaps_only: None,
        };
        let hints = self.engine.inputs.module_hints().to_vec();
        let hooks = self.engine.inputs.hooks().clone();
        let policy = crate::plan::AdmissionPolicy::Inventory(self.attach_set.budget());
        Ok(move || {
            crate::inspect_system::inventory_cgroup::collect(request, &hints, &hooks, policy)
        })
    }

    /// A pass took only this member and still ran out of work. After some such
    /// passes that was its turn, so that the others get theirs, and the report
    /// names it.
    pub(super) fn pass_over_too_large(&mut self, task: crate::discovery::scan_pass::MemberTask) {
        if !self.cgroup_pass.too_large.note(task) {
            return;
        }
        let cursor = self.engine.budget.pass_owner().cursor_mut();
        cursor.note_turns([task]);
        self.record_until_looked(RegistryGap {
            caller: self.adapter.live_id(task.0),
            module: None,
            pid: Some(task.0),
            subject: "process too large for one pass".into(),
            reason: "looking at this process alone used up the work allowance of several passes, \
                     so its libraries may not be counted; the other processes go on, and it is tried \
                     again later, less and less often"
                .into(),
            budget: None,
            units: None,
        });
    }

    /// Store custody until commit, reconcile old lifecycle only, and withhold
    /// all new facts. The final grouped sample runs inside commit_batch.
    pub(crate) fn apply_cgroup_collection(
        &mut self,
        mut collection: CgroupCollection,
        now_ns: u64,
    ) -> Result<PassReport> {
        if self.publication_pending() {
            bail!("the previous Joint publication retains its cgroup continuation");
        }
        if self.stop.is_stopped() {
            bail!(
                "the coordinator stopped; the collection starts no new scan, attach, \
                 successor admission, or retry"
            );
        }
        let Scope::Cgroup { dir, .. } = self.engine.inputs.scope() else {
            bail!("scoped cgroup collection cannot apply to a PID/System coordinator");
        };
        if !collection.issued_by(&self.cgroup_pass.execs) {
            bail!("cgroup collection was not issued by this coordinator");
        }
        if !Arc::ptr_eq(dir, collection.root()) {
            bail!("cgroup collection retained a different root from the coordinator");
        }
        if self.cgroup_pass.pending_cgroup.is_some() || self.cgroup_pass.completed_cgroup.is_some()
        {
            bail!(
                "previous cgroup transaction must be committed and its continuation consumed first"
            );
        }
        // Keep this pass's file-derived facts for the next pass. They are
        // keyed and pin-validated per opened file, so reuse never outlives
        // a file change. The bundle left the coordinator when the
        // collector took it; a collection discarded between that take and
        // this point (worker failure, stop, or a refusal above) leaves the
        // coordinator without facts, so the next pass re-reads instead of
        // reusing anything stale. This accepted return replaces the stash
        // outright (an empty bundle clears it); only worker custody or a
        // discarded return keeps the older summary.
        self.cgroup_pass.cgroup_file_facts = collection.take_retained_file_facts();
        let work = collection.work();
        self.drop_departed_decode_generations(&collection, &work);
        self.replace_scan_progress_stash();
        let events = self
            .adapter
            .reconcile_scoped(now_ns, &mut || work.charge(5));
        self.apply_reconcile_events(&events, now_ns);
        // Any history absent from this bounded pass stays live and uncertain;
        // a partial census is never an exit or physical-unmap proof. The
        // marker is provisional, not an early placeholder: the commit tail
        // proves continued authority or stages the genuine uncertainty,
        // never before the catalog is known. The loop charges nothing:
        // records are admission-bounded (one marker per live caller), and
        // failed walks exhaust the collection work that a charge would
        // draw on — those passes need their markers most.
        for record in self.adapter.records() {
            if !record.retired {
                self.semantic_tail.adjudicate_later(record.id, record.pid);
            }
        }
        let scanned = collection.member_pids().count();
        self.cgroup_pass.pending_cgroup = Some((collection, now_ns));
        let pass = self.scan_pass.number();
        self.advance_pass_clock();
        Ok(PassReport {
            pass,
            scanned,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events,
            timings: crate::timing::StageTimings::new(),
        })
    }

    /// Members whose own deep scan a truncating gap cut short: every gap
    /// naming a pid except refusals without an answer (a member whose
    /// witness never answered was never attempted, not cut short).
    pub(super) fn truncated_member_pids(catalog: &crate::inspect_system::Catalog) -> BTreeSet<u32> {
        catalog
            .skipped
            .iter()
            .filter(|gap| {
                gap.pid.is_some()
                    && !crate::discovery::overlay_witness::witness_gave_no_answer(&gap.reason)
            })
            .filter_map(|gap| gap.pid)
            .collect()
    }

    /// Maps one cataloged member to its cursor outcome. A budget stop
    /// on a proven generation accrues whatever the result variant when
    /// the member's own work proves exhaustion: a head turn begun with
    /// the standard allowance, or a mid-queue turn whose own spend
    /// reached the pass allowance (the hog that actually spent the
    /// window). Otherwise a maps match or a gap-free scan examines, any
    /// other truncation stays fresh without accruing, and anything else
    /// was never attempted.
    pub(super) fn member_outcome(
        process: &crate::inspect_system::ProcessRecord,
        cut_short: &BTreeSet<u32>,
        hog_threshold: u64,
    ) -> crate::discovery::scan_pass::MemberOutcome {
        use crate::discovery::scan_pass::MemberOutcome;
        use crate::inspect_system::{MemberStatus, MemberWorkDisposition};
        let proven_generation = process
            .generation
            .as_ref()
            .is_some_and(|member| member.start_time.is_some());
        let own_exhaustion = match process.work_disposition {
            MemberWorkDisposition::StoppedDuringScan { full_allowance } => {
                full_allowance || process.own_work >= hog_threshold
            }
            _ => false,
        };
        if proven_generation && cut_short.contains(&process.pid) && own_exhaustion {
            return MemberOutcome::CutShortBudgetStop;
        }
        if matches!(process.status, MemberStatus::MapsMatched) {
            return MemberOutcome::Examined;
        }
        if matches!(process.status, MemberStatus::Unreadable { .. })
            && process.work_disposition == MemberWorkDisposition::NoBudgetStop
        {
            return MemberOutcome::Unreadable;
        }
        if !matches!(process.status, MemberStatus::Scanned) {
            return MemberOutcome::Unattempted;
        }
        if !cut_short.contains(&process.pid) {
            return MemberOutcome::Decoded;
        }
        MemberOutcome::CutShortOther
    }
}
