//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;
mod member_scan;
mod revalidate;

owned_state! {
    pub(in crate::discovery::engine) struct OwnedWatchState {
        /// Test-only: proof shells built by the producers (apply + watch),
        /// cumulative per engine. Outside owned runs both producers exit
        /// before building anything.
        #[cfg(test)]
        owned_learn_proofs_built_for_test: u64,
        /// Watched owned-tree members (E1). A member joins at notice and
        /// leaves when it exits or the rescan horizon passes. One whose
        /// providers are proven is settled: it is not scanned again while its
        /// [`MemberState`] stays and no rewritten file is read. The unproven
        /// ones rotate through scans; `OWNED_WATCH_UNPROVEN_CAP` bounds them,
        /// and overflow members stay for the ordinary frame path.
        owned_watch_members: BTreeMap<u32, OwnedWatchEntry>,
        /// Incomplete scans per owned run member view, for the bounded
        /// prompt rescan (`OWNED_INCOMPLETE_SCAN_RETRIES`). A complete scan
        /// forgets the view; each tick prunes views no longer retained.
        owned_incomplete_scans: BTreeMap<ProcessViewId, (u32, u64)>,
        /// Table-gap scans per owned run member view, for the bounded gap
        /// rescan (the same `OWNED_INCOMPLETE_SCAN_RETRIES` bound, its own
        /// counter). A scan without a gap forgets the view; each tick
        /// prunes views no longer retained. Separate from the incomplete
        /// budget above: gap retries must never spend it, and incomplete
        /// retries must never spend this one.
        owned_table_gap_scans: BTreeMap<ProcessViewId, (u32, u64)>,
        /// The rows of a view's last scan about tables it could not read,
        /// while a rescan is owed. A scan that sees the file again settles
        /// them. They are filed when the file, the program or the process
        /// went first, or the capture ends.
        owed_table_gap_rows: BTreeMap<ProcessViewId, Vec<WaitingRow>>,
        /// The serials of the requests by which this tick's scans ask for
        /// another look at an open table.
        table_rescans: BTreeMap<ProcessViewId, u64>,
        /// First-seen mono-ns per noticed owned-tree pid, for the rescan
        /// horizon. Pruned by liveness every run (an exit forgets, so a
        /// later pid reuse notices fresh); entries outlive rotation
        /// membership, so an aged-out live member is not re-noticed.
        /// Bounded by live-tree membership. Deliberately separate from
        /// the newcomer arrival marks, which the frames own (the watch
        /// never marks: unpruned marks would risk ledger overflow while
        /// an armed pause holds frames back, and exits already gap
        /// never-admitted members exactly).
        owned_watch_seen: BTreeMap<u32, u64>,
        /// Last mono-ns the owned-tree watch ran: bounds watch work to
        /// two scans per `OWNED_WATCH_SCAN_MIN_NS`. `None` before the
        /// first run.
        owned_watch_last_ns: Option<u64>,
        /// Last pid the owned-tree watch scanned: the fair-rotation
        /// cursor; each run continues after it (wrapping). `None` before
        /// the first scan.
        owned_watch_cursor: Option<u32>,
        /// Last settled member a run looked at: the next one goes on after it.
        owned_watch_look_cursor: Option<u32>,
        /// Per-run wall-time budget for the owned-tree watch, in
        /// nanoseconds: `OWNED_WATCH_RUN_BUDGET_NS` in production. Tests
        /// that pin exact per-run scan counts set `u64::MAX` (a wall
        /// budget is inherently load-sensitive; the budget mechanism
        /// itself is pinned separately with a tight budget).
        owned_watch_run_budget_ns: u64,
        /// Cheap-scan bound for the watch backoff
        /// (`OWNED_WATCH_CHEAP_SCAN_BYTES`); tests that pin the backoff of
        /// every member set `0`.
        owned_watch_cheap_scan_bytes: u64,
    }
}

/// A row about a table that waits for the rescan of its process.
#[derive(Clone, Debug)]
pub(in crate::discovery::engine) struct WaitingRow {
    row: Skipped,
    /// When the scan that wrote it had ended.
    scanned_ns: Option<u64>,
    /// The file had hooks from another process before this one was scanned.
    /// Hooks are per file, so they count its calls too.
    hooked: bool,
}

impl OwnedWatchState {
    /// The view was released: a reused number starts with a full retry
    /// budget.
    pub(in crate::discovery::engine) fn forget_view(&mut self, view: ProcessViewId) {
        self.owned_incomplete_scans.remove(&view);
        self.owned_table_gap_scans.remove(&view);
        self.owed_table_gap_rows.remove(&view);
        self.table_rescans.remove(&view);
    }

    /// The hooks of `view` could not be taken off: its request stays as it is.
    pub(in crate::discovery::engine) fn forget_table_rescan(&mut self, view: ProcessViewId) {
        self.table_rescans.remove(&view);
    }

    /// Takes the rows of `view` that wait for a rescan.
    pub(in crate::discovery::engine) fn take_table_rows(
        &mut self,
        view: ProcessViewId,
    ) -> Vec<WaitingRow> {
        self.owed_table_gap_rows.remove(&view).unwrap_or_default()
    }

    /// A scan read the tables of these modules whole.
    pub(in crate::discovery::engine) fn settle_table_rows(
        &mut self,
        view: ProcessViewId,
        modules: &[ScannedModule],
    ) {
        if let Some(rows) = self.owed_table_gap_rows.get_mut(&view) {
            rows.retain(|waiting| {
                !modules.iter().any(|module| {
                    module.path == waiting.row.subject
                        && module.tables_scan_finished
                        && !module.tables.is_empty()
                })
            });
        }
    }

    /// The program of `view` was held at each file without hooks, so a file
    /// that moved while it was read cost no call: no row waits for that.
    pub(in crate::discovery::engine) fn forget_moved_files(&mut self, view: ProcessViewId) {
        if let Some(rows) = self.owed_table_gap_rows.get_mut(&view) {
            rows.retain(|waiting| waiting.row.reason != MAPPING_CHANGED_REASON);
        }
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn wait_for_test(
        &mut self,
        view: ProcessViewId,
        rows: Vec<Skipped>,
    ) {
        let rows = rows.into_iter().map(|row| WaitingRow {
            row,
            scanned_ns: None,
            hooked: false,
        });
        (self.owed_table_gap_rows).insert(view, rows.collect());
    }

    /// A tick began: retry counts stay only for retained views.
    pub(in crate::discovery::engine) fn prune_retries(&mut self, views: &[ProcessView]) {
        self.table_rescans.clear();
        if self.owned_incomplete_scans.is_empty() && self.owned_table_gap_scans.is_empty() {
            return;
        }
        let retained: BTreeSet<ProcessViewId> = views.iter().map(ProcessView::id).collect();
        self.owned_incomplete_scans
            .retain(|view, _| retained.contains(view));
        self.owned_table_gap_scans
            .retain(|view, _| retained.contains(view));
    }

    /// Every settled member is to be scanned again.
    pub(in crate::discovery::engine) fn unsettle(&mut self) {
        for entry in self.owned_watch_members.values_mut() {
            if entry.settled.take().is_some() {
                entry.unproductive = 0;
                entry.next_eligible_ns = 0;
            }
        }
    }

    /// A provider file was staged: members sitting out a rescan backoff are
    /// eligible at once. Returns how many members the rotation holds.
    pub(in crate::discovery::engine) fn end_backoff(&mut self) -> usize {
        for entry in self.owned_watch_members.values_mut() {
            entry.unproductive = 0;
            entry.next_eligible_ns = 0;
        }
        self.owned_watch_members.len()
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn note_proofs_built_for_test(&mut self, proofs: usize) {
        self.owned_learn_proofs_built_for_test = self
            .owned_learn_proofs_built_for_test
            .saturating_add(proofs as u64);
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            #[cfg(test)]
            owned_learn_proofs_built_for_test: 0,
            owned_watch_members: BTreeMap::new(),
            owned_incomplete_scans: BTreeMap::new(),
            owned_table_gap_scans: BTreeMap::new(),
            owed_table_gap_rows: BTreeMap::new(),
            table_rescans: BTreeMap::new(),
            owned_watch_seen: BTreeMap::new(),
            owned_watch_last_ns: None,
            owned_watch_cursor: None,
            owned_watch_look_cursor: None,
            owned_watch_run_budget_ns: OWNED_WATCH_RUN_BUDGET_NS,
            owned_watch_cheap_scan_bytes: OWNED_WATCH_CHEAP_SCAN_BYTES,
        }
    }
}

fn different_function_lists(tables: &[ScannedTable]) -> usize {
    let same = |one: &ScannedTable, other: &ScannedTable| {
        one.version == other.version
            && one.entries == other.entries
            && one.null_entries == other.null_entries
            && one.unpinned == other.unpinned
    };
    tables
        .iter()
        .enumerate()
        .filter(|(index, table)| !tables[..*index].iter().any(|before| same(before, table)))
        .count()
}

/// The providers of the owned child known at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OwnedProviders {
    /// The execs of the child so far: which program these belong to.
    pub(crate) program: u64,
    /// Provider files and different function lists.
    pub(crate) known: usize,
}

impl OwnedProviders {
    /// Whether these show a provider or a list that `seen` did not have.
    pub(crate) fn adds_to(self, seen: Self) -> bool {
        self.known
            > if self.program == seen.program {
                seen.known
            } else {
                0
            }
    }
}

impl Engine {
    /// How many provider files and function tables of the owned child `pid`
    /// are known now. Hooks sit on the functions, so the same functions in a
    /// table at another address are nothing new. After an exec nothing is
    /// known until the new program has been scanned: the modules are still
    /// those of the old one.
    pub(crate) fn owned_providers_known(&self, pid: u32) -> OwnedProviders {
        let views: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .map(|view| (view.pid(), view.id()))
            .filter(|(owner, view)| {
                *owner == pid && !self.view_table.exec_rearm_views().contains_key(view)
            })
            .map(|(_, view)| view)
            .collect();
        let known = self
            .publish
            .modules()
            .iter()
            .filter(|module| views.contains(&module.scanned.view))
            .map(|module| 1 + different_function_lists(&module.scanned.tables))
            .sum();
        OwnedProviders {
            program: self.owned_run.execs(),
            known,
        }
    }

    /// Whether the owned child `pid` still has a provider whose function
    /// table is not published (GT-4): a loader memory scan deferred at an
    /// RT_ADD hit, or a live count-only `C_GetFunctionList` seed for an
    /// object mapped in the child's views while none of that object's
    /// modules in those views carries a typed live-returned table. A
    /// typed live-returned table is a table a live provider export
    /// returned (`live_return`) that is not confined to opaque
    /// interfaces; only it proves the table the seed awaited. The pause
    /// keeps the child's epoch armed through exactly this window.
    pub(crate) fn owned_publication_pending(&self, pid: u32) -> bool {
        let views: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        if self.loader.scan_views().any(|view| views.contains(&view)) {
            return true;
        }
        let objects: BTreeSet<_> = self
            .publish
            .modules()
            .iter()
            .filter(|module| views.contains(&module.scanned.view))
            .map(|module| module.object)
            .collect();
        self.publish
            .plan()
            .provisional_objects()
            .filter(|object| objects.contains(object))
            .any(|object| {
                !self.publish.modules().iter().any(|module| {
                    module.object == object
                        && views.contains(&module.scanned.view)
                        && module
                            .scanned
                            .tables
                            .iter()
                            .enumerate()
                            .any(|(index, table)| {
                                table.live_return
                                    && !table_has_only_opaque_interfaces(
                                        index,
                                        &module.scanned.interfaces,
                                    )
                            })
                })
            })
    }

    /// Handed-back run-tree survivors measured at run end (run-lane only).
    pub(crate) fn run_tree_handed_back(&self) -> u64 {
        self.owned_run.handed_back()
    }

    /// Whether this capture owns its run tree: owned runs learn
    /// providers from their own descendants (with the member-stop
    /// backstop), so the metrics short-lived scope row — which
    /// discloses the no-learning metrics lane — never applies to
    /// them, even though their descendant gaps still gate the
    /// verdict like every other lane.
    pub(crate) fn is_owned_run(&self) -> bool {
        self.owned_run.child_pid().is_some()
    }

    /// `--pid` leaves the children of its process out; a started command's
    /// scope has them, and so have the others.
    pub(in crate::discovery) fn watch_child_programs(&mut self, scope: &Scope) {
        if let Scope::Pid(pid) = scope {
            self.children = ChildPrograms::of_process(*pid);
        }
    }

    /// One look for children; rate-limited inside.
    pub(crate) fn look_for_child_programs(&self) {
        self.children.look();
    }

    /// See [`ChildPrograms::not_included`].
    pub(crate) fn child_programs_not_included(&self) -> Option<Option<u64>> {
        if self.is_owned_run() {
            return None;
        }
        self.children.not_included()
    }

    pub(crate) fn members_not_held(&self) -> bool {
        self.owned_run.members_not_held()
    }

    /// Each new program of the run is stopped until its hooks are set, but not
    /// the command itself.
    pub(crate) fn note_members_held(&mut self, command: u32) {
        self.unseen.new_programs_are_held(command);
    }

    /// The run holds no child process, by the operator's choice.
    pub(crate) fn note_members_not_held(&mut self) {
        self.owned_run.set_members_not_held();
    }

    pub(super) fn mark_owned_selection_pending(&mut self, generation: NonZeroU64) {
        self.selection
            .begin_owned(if self.a_selection_can_be_lost() {
                SelectionCoverageState::Uncovered
            } else {
                SelectionCoverageState::OwnedPending(generation)
            });
    }

    /// Whether the call of a getter can be among what was lost so far. Then a
    /// hook that saw none proves nothing.
    pub(super) fn a_selection_can_be_lost(&self) -> bool {
        let history = self.publish.capture_facts().visible_history();
        history.selection_truncated
            || history
                .losses
                .keys()
                .any(|(subject, _)| subject == "live interface selection")
            || self.publish.counters().ring_loss > 0
            || self.publish.counters().export_state_failures > 0
            || self.publish.counters().export_bounded_read_failures > 0
            || self.publish.counters().abi_refusals > 0
            || self.intake.malformed() > 0
    }

    /// Owned run-tree membership watch (E1): notice short-lived
    /// descendants within milliseconds and prove their provider files
    /// by direct scan, without waiting for frame admission (which an
    /// armed pause holds back) or loader arming (which a millisecond
    /// dlopen beats). The loops call this every tick; it runs at most
    /// every `OWNED_WATCH_SCAN_MIN_NS`, notices unseen user members,
    /// and scans up to two unproven members per run — just-noticed
    /// members first (promptness for newborns, whose dlopen may be
    /// milliseconds away), then fair rotation after the cursor — until
    /// a scan proves a provider (then the file stages), the member
    /// leaves, or the rescan horizon passes. Unproductive members back
    /// off per member, and each run stops at its time/I-O budget, so
    /// provider-free mapping-heavy members cannot starve the frame's
    /// own discovery.
    /// Scans open a fresh transient view per attempt (released right
    /// after, never retained) and charge the capture budget like frame
    /// scans. No-op outside owned `run` captures on their cgroup scope
    /// (a degraded exact-PID run has no tree to watch). Files no gaps
    /// of its own: the frames stay the authoritative membership and
    /// gap proof, so members the watch never proves keep their honest
    /// descendant gaps. Kernel threads never join the rotation.
    pub(crate) fn owned_tree_watch(&mut self, now_ns: Option<u64>) {
        if self.module_only_active() {
            // Module-only never walks the run tree: no scope enumeration,
            // no member scan, no learned staging. The listed inodes are
            // already pinned and attached before release.
            return;
        }
        if self.owned_run.child_pid().is_none()
            || !matches!(self.inputs.scope(), Scope::Cgroup { .. })
        {
            return;
        }
        let Some(now_ns) = now_ns.or_else(crate::attach::monotonic_ns) else {
            return;
        };
        if self
            .owned_watch
            .owned_watch_last_ns
            .is_some_and(|last| now_ns.saturating_sub(last) < OWNED_WATCH_SCAN_MIN_NS)
        {
            return;
        }
        self.owned_watch.owned_watch_last_ns = Some(now_ns);
        let (pids, _) = scope_pids(self.inputs.scope());
        let live: BTreeSet<u32> = pids.into_iter().filter(|pid| *pid != 0).collect();
        // Retained pid set, built once: members the frames own (their
        // admission scans and loader hooks prove them) never join the
        // rotation, and members that gain a retained view below leave
        // it, so the watch never scans them twice.
        let retained: BTreeSet<u32> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::pid)
            .collect();
        // Forget departed members, so a later pid reuse notices fresh.
        // (An exit and reuse inside one watch interval inherits the old
        // first-seen time; the frames still own that generation and its
        // gaps stay honest.)
        self.owned_watch
            .owned_watch_seen
            .retain(|pid, _| live.contains(pid));
        let horizon_aged = |seen: &BTreeMap<u32, u64>, pid: u32| {
            seen.get(&pid)
                .is_some_and(|first| now_ns.saturating_sub(*first) >= OWNED_WATCH_RESCAN_HORIZON_NS)
        };
        // Drop members that left, gained a retained view, or aged past
        // the rescan horizon, so a stable tree costs no steady-state
        // scans. An exec is not an exit: views open fresh per scan
        // below, so a replaced image is simply rescanned.
        self.owned_watch.owned_watch_members.retain(|pid, _| {
            live.contains(pid)
                && !retained.contains(pid)
                && !horizon_aged(&self.owned_watch.owned_watch_seen, *pid)
        });
        // Notice unseen user members that never aged out. Retained
        // views are owned by the frames (admission scans and loader
        // hooks prove them); kernel threads never join.
        let unseen: Vec<u32> = live
            .iter()
            .copied()
            .filter(|pid| {
                !retained.contains(pid)
                    && !self.owned_watch.owned_watch_members.contains_key(pid)
                    && !horizon_aged(&self.owned_watch.owned_watch_seen, *pid)
            })
            .collect();
        // Members noticed this run, in pid order: they scan first
        // below (promptness for newborns).
        let mut just_inserted = Vec::new();
        if !unseen.is_empty() {
            let unproven = self.owned_watch.owned_watch_members.values();
            let room = OWNED_WATCH_UNPROVEN_CAP
                .saturating_sub(unproven.filter(|entry| entry.settled.is_none()).count());
            // Lazily classify in pid order (`unseen` inherits the live
            // `BTreeSet` order), stopping once `room` user pids are taken;
            // a full rotation (`room == 0`) pays zero stat reads. Re-noticed
            // members keep their original first-seen time (true rejoins are
            // unaffected: `retain` above pruned their seen entry on leave,
            // so they still get a fresh clock).
            let selected = select_user_pids_lazily(
                &unseen,
                |pid| pid_is_user_process(self.inputs.proc_root(), pid),
                room,
            );
            for pid in selected {
                self.owned_watch.owned_watch_members.insert(
                    pid,
                    OwnedWatchEntry {
                        scans: 0,
                        unproductive: 0,
                        next_eligible_ns: 0,
                        image: None,
                        settled: None,
                    },
                );
                self.owned_watch
                    .owned_watch_seen
                    .entry(pid)
                    .or_insert(now_ns);
                just_inserted.push(pid);
            }
        }
        // The run's time budget pays for the looks and then for the scans.
        // It measures its own wall interval, never the run's logical clock
        // (tests drive that clock synthetically).
        let wall_start = crate::attach::monotonic_ns();
        let budget_ns = self.owned_watch.owned_watch_run_budget_ns;
        self.look_at_settled_members(now_ns, wall_start, budget_ns);
        // Scan up to two members per run: just-noticed members first
        // (promptness for newborns, whose dlopen may be milliseconds
        // away), then fair rotation after the cursor over
        // backoff-eligible members, so continuous newborns cannot
        // starve a rescan forever and no middle member starves behind
        // the extremes.
        let mut picks: Vec<u32> = Vec::new();
        for pid in &just_inserted {
            if picks.len() >= 2 {
                break;
            }
            picks.push(*pid);
        }
        if picks.len() < 2 {
            // Pids ascend from after the cursor, wrapping once.
            let ordered: Vec<u32> = crate::discovery::scheduler::wrapping_after(
                &self.owned_watch.owned_watch_members,
                self.owned_watch.owned_watch_cursor,
            )
            .map(|(pid, _)| *pid)
            .collect();
            for pid in ordered {
                if picks.len() >= 2 {
                    break;
                }
                if picks.contains(&pid)
                    || self.owned_watch.owned_watch_members[&pid].settled.is_some()
                {
                    continue;
                }
                // A backed-off member that exec'd a new image is a new
                // member to prove: one stat notices it without waiting
                // out the old image's backoff.
                if let Some(entry) = self.owned_watch.owned_watch_members.get_mut(&pid)
                    && entry.next_eligible_ns > now_ns
                    && entry.image.is_some()
                {
                    let image = owned_watch_member_image(self.inputs.proc_root(), pid);
                    if image.is_some() && image != entry.image {
                        entry.unproductive = 0;
                        entry.next_eligible_ns = 0;
                    }
                }
                let eligible = self
                    .owned_watch
                    .owned_watch_members
                    .get(&pid)
                    .is_some_and(|entry| entry.next_eligible_ns <= now_ns);
                if eligible {
                    picks.push(pid);
                }
            }
        }
        // At least one eligible member scans per run (progress); the
        // rest stop at the run's time/I-O budget, keeping their slots
        // for the next run.
        let io_start = self.budget.attempted_io_bytes();
        // One shared teardown-deferral budget for this watch run.
        self.begin_teardown_pass();
        for (index, pid) in picks.into_iter().enumerate() {
            let wall_now = wall_start.and_then(|_| crate::attach::monotonic_ns());
            if index > 0
                && watch_run_over_budget(
                    io_start,
                    self.budget.attempted_io_bytes(),
                    wall_start.unwrap_or(0),
                    wall_now,
                    budget_ns,
                )
            {
                break;
            }
            self.scan_owned_watch_member(pid, now_ns);
            self.owned_watch.owned_watch_cursor = Some(pid);
        }
    }

    /// Returns settled members to the rotation when their state differs: a
    /// new or gone file mapping of code, an exec, or another process under
    /// the number. A look costs one maps read and no discovery allowance.
    /// The due ones take turns, and a run stops looking when its time is up.
    fn look_at_settled_members(&mut self, now_ns: u64, wall_start: Option<u64>, budget_ns: u64) {
        let proc_root = self.inputs.proc_root();
        let due: Vec<u32> = crate::discovery::scheduler::wrapping_after(
            &self.owned_watch.owned_watch_members,
            self.owned_watch.owned_watch_look_cursor,
        )
        .filter(|(_, entry)| entry.settled.is_some() && entry.next_eligible_ns <= now_ns)
        .map(|(pid, _)| *pid)
        .take(OWNED_WATCH_SETTLED_LOOKS)
        .collect();
        for (index, pid) in due.into_iter().enumerate() {
            // One look runs whatever the budget says, so that they all get one.
            let spent = wall_start
                .zip(crate::attach::monotonic_ns())
                .is_some_and(|(start, now)| now.saturating_sub(start) >= budget_ns);
            if index > 0 && spent {
                break;
            }
            self.owned_watch.owned_watch_look_cursor = Some(pid);
            let Some(entry) = self.owned_watch.owned_watch_members.get_mut(&pid) else {
                continue;
            };
            let Some(was) = entry.settled else {
                continue;
            };
            let is = owned_watch_member_state(proc_root, pid);
            if is == Some(was) {
                entry.unproductive = entry.unproductive.saturating_add(1).min(4);
                entry.next_eligible_ns =
                    now_ns.saturating_add(owned_watch_rescan_delay_ns(entry.unproductive));
                continue;
            }
            entry.settled = None;
            entry.unproductive = 0;
            entry.next_eligible_ns = 0;
            // Another process gets the time a newly noticed one gets. An exec
            // is the same process and keeps what is left of its time.
            if is.is_some_and(|is| is.start != was.start) {
                self.owned_watch.owned_watch_seen.insert(pid, now_ns);
            }
        }
    }

    /// Whether this retiring slot's entry pin belongs to a module of the
    /// owned run child's current view. Slots no claimed module maps fail
    /// closed to the ordinary async global path.
    ///
    /// Both the committed modules and the candidate's modules count: the
    /// candidate is what this same apply commits, and the first scan after
    /// pre-arm introduces the owned child's module in the very candidate
    /// that retires the static pre-arm slots (static -> exact transition).
    /// Judging only the committed set (still empty then) sent that retire
    /// to the async worker, parked the pause tick incomplete and released
    /// the owned child before attach.
    ///
    /// Lane-A (pre-6.8 overlay) split: the pre-arm pin and the scanned
    /// identity are distinct pins over identical bytes, and only the
    /// scanned identity lands in `entry_objects`. A retiring static slot
    /// hung off the pin belongs to the same owned-view module all the
    /// same; matching it by digest keeps the owned-only retire on the
    /// synchronous path so the refresh tick still completes inside the
    /// pause. An empty digest never matches: unhashed pins fail closed.
    pub(super) fn slot_owned_by_run(&self, slot: &plan::Slot, candidate: &LiveCandidate) -> bool {
        // Pin ids are shared between the committed and candidate pin sets
        // (the candidate extends the committed one), but on the split the
        // pre-arm pin and the scanned pin may each be known to only one of
        // them: resolve every digest from either.
        let digest = |id: PinnedObjectId| {
            candidate
                .pinned
                .summary(id)
                .or_else(|| self.publish.pinned().summary(id))
                .map(|summary| summary.sha256)
                .filter(|sha256| !sha256.is_empty())
        };
        let slot_digest = digest(slot.object);
        let same_file = |id: PinnedObjectId| {
            id == slot.object
                || slot_digest.is_some_and(|slot_digest| digest(id) == Some(slot_digest))
        };
        // The module's own object counts as well as its table entry
        // objects: a module first seen in this candidate has no entry
        // objects bound yet (they bind in a later candidate), while the
        // static pre-arm slots it supersedes sit on the module file itself.
        self.publish
            .modules()
            .iter()
            .chain(&candidate.modules)
            .any(|module| {
                self.owned_run_view(module.scanned.view)
                    && (same_file(module.object)
                        || module
                            .entry_objects
                            .iter()
                            .flatten()
                            .copied()
                            .any(same_file))
            })
    }

    /// The owned direct child's view when this tick's arming should
    /// prioritize it: an owned run-tree capture whose child's live
    /// view is scheduled in `order` (refreshed or new this tick).
    /// Moves the child to the front so its arm lands before
    /// descendants' arming lift; returns the child id so the arm loop
    /// can defer provider-free descendants around it. `None` outside
    /// owned runs or when the child is not scheduled (today's order
    /// stands).
    pub(super) fn owned_child_arm_priority(
        &self,
        view_ids: &[ProcessViewId],
        order: &mut Vec<usize>,
    ) -> Option<ProcessViewId> {
        let owned = self.owned_run.child_pid()?;
        if !matches!(self.inputs.scope(), Scope::Cgroup { .. }) {
            return None;
        }
        let child = self
            .view_table
            .views()
            .iter()
            .find(|view| view.pid() == owned && view.still_the_same())
            .map(ProcessView::id)?;
        let at = order
            .iter()
            .position(|position| view_ids[*position] == child)?;
        if at != 0 {
            let position = order.remove(at);
            order.insert(0, position);
        }
        Some(child)
    }

    /// Whether dispatching a matched EXEC for `view` would consume the owned
    /// initial prearm as an acknowledgment instead of queueing a refresh.
    /// Read-only preview of `acknowledge_owned_initial_exec` for the pressure
    /// lookahead: the same checks without consuming the one-shot prearm.
    pub(super) fn owned_initial_exec_would_acknowledge(&self, view: ProcessViewId) -> bool {
        let Some(initial) = self.owned_run.initial_exec_of(view) else {
            return false;
        };
        self.initial_exec_acknowledges(view, initial)
    }

    pub(super) fn acknowledge_owned_initial_exec(&mut self, view: ProcessViewId) -> bool {
        let Some(initial) = self.owned_run.initial_exec_of(view) else {
            return false;
        };
        // Consume even a refused acknowledgment. A later identity recheck
        // cannot turn a later EXEC into the original barrier handoff.
        self.owned_run.doubt_initial_exec();
        self.initial_exec_acknowledges(view, initial)
    }

    /// The conditions under which the prearm of `initial` stands for an EXEC
    /// of `view`: one list for the preview and for the dispatch.
    fn initial_exec_acknowledges(&self, view: ProcessViewId, initial: OwnedInitialExec) -> bool {
        initial.revalidated
            && self.publish.counters().ring_loss == 0
            && self.intake.is_lossless()
            && self
                .view_table
                .view(view)
                .is_some_and(|retained| retained.still_the_same())
            && self
                .loader_registry
                .context(initial.context)
                .is_some_and(|context| {
                    // Loader-scoped pin condition: the ack relies on the
                    // prearm loader's identity, not on capture-wide pin
                    // stability (the capture-pristine counters above stay
                    // capture-wide by design). A loader no longer in the
                    // set keeps the old vacuous pass (custody was ended
                    // by a proven retirement elsewhere).
                    context.spec.view == view
                        && context.spec.mapping.is_none()
                        && context.was_attached
                        && !self.loader_registry.is_tombstoned(initial.context)
                        && (self.publish.pinned().summary(context.spec.loader).is_none()
                            || self
                                .publish
                                .pinned()
                                .check_object_unchanged(context.spec.loader)
                                .unwrap_or(false))
                })
    }
}

/// Scan attempts per unproven owned-tree member under watch (E1),
/// for rotation diagnostics. First-seen times live in
/// `owned_watch_seen`, which outlives rotation entries so aged-out
/// members are not re-noticed. Views are opened fresh per scan (an
/// exec between scans must not read as an exit).
pub(super) struct OwnedWatchEntry {
    pub(super) scans: u32,
    /// Consecutive scans that proved no provider (and were not cut
    /// short by a member exit): drives the rescan backoff, so
    /// provider-free mapping-heavy members stop burning every frame.
    pub(super) unproductive: u32,
    /// Mono-ns this member is next eligible for a rescan (the backoff
    /// deadline from its last unproductive scan): `0` scans at once.
    pub(super) next_eligible_ns: u64,
    /// The member's executable identity (`/proc/<pid>/exe` stat) at its
    /// last scan: an exec to a new image restarts the streak, so an
    /// interpreter's re-exec is proven promptly, not after a backoff.
    pub(super) image: Option<(u64, u64)>,
    /// Set when a scan proved all this member has: the state it was in then.
    pub(super) settled: Option<MemberState>,
}

/// What says that a settled member is still the one that was scanned: its
/// start time and its executable file mappings (place, file and name).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct MemberState {
    pub(super) start: u64,
    maps: u64,
}

/// How many settled members one watch run looks at. A member is due again
/// 100 ms after its last look; with more than 80 settled members the turns
/// come round more slowly (300 of them: every 375 ms).
const OWNED_WATCH_SETTLED_LOOKS: usize = 8;

/// The state of member `pid`, or `None` when it cannot be read.
pub(super) fn owned_watch_member_state(proc_root: &Path, pid: u32) -> Option<MemberState> {
    use std::hash::{Hash as _, Hasher as _};
    let dir = proc_root.join(pid.to_string());
    let stat = scopekit_procfs::stat::read_stat_path(dir.join("stat")).ok()?;
    // The whole listing or none: a cut one would hide what comes after it.
    let maps = scopekit_procfs::maps_read::read_maps_bytes(dir.join("maps")).ok()?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for line in maps.split(|byte| *byte == b'\n') {
        let perms = line.split(|byte| *byte == b' ').nth(1);
        if perms.is_some_and(|perms| perms.get(2) == Some(&b'x')) && line.contains(&b'/') {
            line.hash(&mut hasher);
        }
    }
    Some(MemberState {
        start: scopekit_procfs::stat::start_time_from_stat(&stat).ok()?,
        maps: hasher.finish(),
    })
}

/// Minimum gap between owned-tree watch runs, in nanoseconds: the
/// watch enumerates and scans at most this often, so a fork burst in
/// the owned tree is noticed within milliseconds without scanning on
/// every tick. 10 ms notices tens-of-ms workers early in their lives
/// while bounding watch scans to two per 10 ms.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_SCAN_MIN_NS: u64 = 10_000_000;

/// How many unproven members the owned-tree watch tracks at once:
/// overflow members stay for the ordinary frame path (no fast-path
/// scan, honest gaps as today), so a fork bomb cannot grow watch
/// state without bound.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_UNPROVEN_CAP: usize = 64;

/// How long the owned-tree watch rescans an unproven member, in
/// nanoseconds: slow starters (a worker that dlopens seconds after
/// birth) stay in rotation this long, then drop so a stable tree of
/// never-mapping members costs no steady-state scans. Members that
/// prove a provider leave at once, however young.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_RESCAN_HORIZON_NS: u64 = 5_000_000_000;

/// Per-run attempted-I/O budget for the owned-tree watch, in bytes:
/// the same stop condition in I/O terms, for cache-hot scans whose
/// wall time understates their cost.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_RUN_IO_CAP_BYTES: u64 = 2_097_152;

/// How many prompt rescans an owned run member's view gets after an
/// incomplete scan (a member mapping its provider while the scan read its
/// maps). Each retry is the next expedited frame's rescan, so a
/// short-lived worker still attaches inside its life; past the bound the
/// view keeps its partial result and the scan's own gaps, as before.
pub(crate) const OWNED_INCOMPLETE_SCAN_RETRIES: u32 = 3;

/// How many rescans a view gets, in every scope, while the program loader has
/// not finished a provider's tables. The first
/// [`OWNED_INCOMPLETE_SCAN_RETRIES`] are prompt, the others come with the
/// ordinary ticks: on a busy machine the process may not run for a while.
/// After the last one the gap stays named.
pub(crate) const UNFINISHED_TABLES_RETRIES: u32 = 30;

/// Lazily selects up to `limit` user pids from `pids` in order, calling
/// `is_user` one pid at a time and stopping once `limit` are taken (or
/// `pids` ends). With `limit == 0` calls nothing and returns empty, so a
/// full rotation pays zero stat reads. The owned-tree watch passes
/// `pid_is_user_process`; tests pass a counting closure to prove the bound.
pub(super) fn select_user_pids_lazily(
    pids: &[u32],
    mut is_user: impl FnMut(u32) -> bool,
    limit: usize,
) -> Vec<u32> {
    let mut out = Vec::new();
    if limit == 0 {
        return out;
    }
    for pid in pids {
        if out.len() >= limit {
            break;
        }
        if is_user(*pid) {
            out.push(*pid);
        }
    }
    out
}

/// Whether an owned-tree watch run has spent its per-run budget and
/// must stop scanning further members: either the `budget_ns`
/// wall-time or the attempted-I/O ceiling stops the run. A failed
/// clock read never stops the run alone (the I/O ceiling still binds
/// it).
pub(super) fn watch_run_over_budget(
    io_start: u64,
    io_now: u64,
    ns_start: u64,
    ns_now: Option<u64>,
    budget_ns: u64,
) -> bool {
    io_now.saturating_sub(io_start) >= OWNED_WATCH_RUN_IO_CAP_BYTES
        || ns_now.is_some_and(|now| now.saturating_sub(ns_start) >= budget_ns)
}

/// Rescan delay after `unproductive` consecutive unproductive scans
/// of one watched member, in nanoseconds: the first rescan stays
/// prompt (tens-of-ms workers still get caught), then the member
/// backs off to sparse rescans so provider-free mapping-heavy
/// members stop burning every frame. Slow starters stay covered:
/// the delay caps at one second, far inside the rescan horizon.
/// Provisional — ratify by measurement.
pub(super) fn owned_watch_rescan_delay_ns(unproductive: u32) -> u64 {
    match unproductive {
        0 => 0,
        1 => 10_000_000,
        2 => 25_000_000,
        3 => 50_000_000,
        4 => 100_000_000,
        5 => 250_000_000,
        6 => 500_000_000,
        _ => 1_000_000_000,
    }
}

/// One watched member's executable identity: the `/proc/<pid>/exe`
/// target's (`st_dev`, `st_ino`), or `None` when unreadable. Identity
/// only, compared with itself across scans; never published.
pub(super) fn owned_watch_member_image(proc_root: &Path, pid: u32) -> Option<(u64, u64)> {
    std::fs::metadata(proc_root.join(pid.to_string()).join("exe"))
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

/// Builds unnamed owned-learn proof shells for one scan's eligible
/// modules (decoded tables or interfaces, resolving in these pins):
/// the watch producer's construction. Shells carry no loader naming;
/// the consumer names each under its proving pidfd once a stride
/// credit is available (INV-2).
pub(super) fn build_owned_learn_proofs(
    modules: &[ScannedModule],
    pins: &PinnedObjects,
    view: ProcessViewId,
) -> Vec<OwnedLearnProof> {
    modules
        .iter()
        .filter(|module| !module.tables.is_empty() || !module.interfaces.is_empty())
        .filter_map(|module| {
            pins.id_of_scanned(module).map(|object| OwnedLearnProof {
                view,
                path: module.path.clone(),
                object,
                loader_exe: None,
                loader_unknown_reason: None,
                module: module.clone(),
            })
        })
        .collect()
}
