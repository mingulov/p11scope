//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct EngineCgroupState {
        base_counters: DiscoveryCounters,
        pid_descendant_gaps: u64,
        /// Fresh mid-run admissions inside `pid_descendant_gaps`: the gap
        /// sites for exits, prune and finish sweeps, sentinels,
        /// removal-boundary gaps and the lifecycle floor never bump this.
        /// Read alongside the total; the remainder was never observed.
        pid_descendant_gaps_admitted: u64,
        admitted_cgroup_views: BTreeMap<ProcessViewId, CgroupAdmission>,
        /// Per-pid admission counts behind `admitted_cgroup_views`: one entry
        /// per pid on record (open or closed), counting its admissions. The
        /// tick reads the keys instead of rebuilding the pid set from every
        /// admission, so per-tick newcomer work stays proportional to live
        /// admissions, not to admissions since capture start.
        admitted_cgroup_pid_counts: BTreeMap<u32, usize>,
    }
}

impl EngineCgroupState {
    /// A gap of the startup scan.
    pub(in crate::discovery::engine) fn note_base_skip(&mut self, skip: Skipped) {
        self.base_counters.object_skips.push(skip);
    }

    /// A gap of the startup scan, kept once per subject shape.
    pub(in crate::discovery::engine) fn note_base_skip_once(&mut self, skip: Skipped) {
        skip_dedup::object_skips_upsert(&mut self.base_counters.object_skips, skip);
    }

    /// Gaps of the startup scan.
    pub(in crate::discovery::engine) fn note_base_skips(&mut self, skips: Vec<Skipped>) {
        self.base_counters.object_skips.extend(skips);
    }

    /// A race the startup scan expects: counted per class, never a gap row.
    pub(in crate::discovery::engine) fn note_base_noise(&mut self, subject: &str, reason: &str) {
        self.base_counters.noise.note_skip(subject, reason);
    }

    /// The gap of a member the startup scan could not read; `None` when it
    /// had ended, which is counted as noise.
    pub(in crate::discovery::engine) fn unreadable_member(
        &mut self,
        pid: u32,
        gone: bool,
        detail: &str,
    ) -> Option<Skipped> {
        unreadable_member_skip(pid, gone, detail, &mut self.base_counters.noise)
    }

    /// The startup scan's retry noise was reported: counting starts anew.
    pub(in crate::discovery::engine) fn clear_base_noise(&mut self) {
        self.base_counters.noise.clear();
    }

    /// The counters of a startup scan whose view was not kept.
    pub(in crate::discovery::engine) fn note_dropped_scan(&mut self, counters: &DiscoveryCounters) {
        self.base_counters.scan_unavailable = self
            .base_counters
            .scan_unavailable
            .take()
            .or(counters.scan_unavailable);
        self.base_counters.scan_ms = self.base_counters.scan_ms.saturating_add(counters.scan_ms);
        self.base_counters
            .object_skips
            .extend(counters.object_skips.iter().cloned());
        self.base_counters.noise.merge(&counters.noise);
    }

    /// A row the startup scan filed no longer holds.
    pub(in crate::discovery::engine) fn withdraw_base_skip(&mut self, record: &Skipped) {
        self.base_counters
            .object_skips
            .retain(|skip| skip != record);
    }

    /// The counters of the startup scan that belong to no retained view.
    pub(in crate::discovery::engine) fn base_counters(&self) -> &DiscoveryCounters {
        &self.base_counters
    }

    /// One process generation came and went without a view.
    pub(in crate::discovery::engine) fn note_descendant_gap(&mut self) {
        self.pid_descendant_gaps = self.pid_descendant_gaps.saturating_add(1);
    }

    /// The admission record of `view`.
    pub(in crate::discovery::engine) fn admission(
        &self,
        view: ProcessViewId,
    ) -> Option<&CgroupAdmission> {
        self.admitted_cgroup_views.get(&view)
    }

    /// An admitted generation of `pid` was alive at `at`.
    pub(in crate::discovery::engine) fn covers(&self, at: u64, pid: u32) -> bool {
        self.admitted_cgroup_views
            .values()
            .any(|admission| admission.covers(at, pid))
    }

    /// An exec proves the admitted generation is still alive.
    pub(in crate::discovery::engine) fn reopen_admission(&mut self, view: ProcessViewId) {
        if let Some(admission) = self.admitted_cgroup_views.get_mut(&view) {
            admission.closed_ns = None;
        }
    }

    /// Admissions on record, by pid.
    pub(in crate::discovery::engine) fn admitted_pid_counts(&self) -> &BTreeMap<u32, usize> {
        &self.admitted_cgroup_pid_counts
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            base_counters: DiscoveryCounters::default(),
            pid_descendant_gaps: 0,
            pid_descendant_gaps_admitted: 0,
            admitted_cgroup_views: BTreeMap::new(),
            admitted_cgroup_pid_counts: BTreeMap::new(),
        }
    }
}

impl Engine {
    pub(crate) fn pid_descendant_gaps(&self) -> u64 {
        if self.admits_generations() {
            self.cgroup.pid_descendant_gaps
        } else {
            0
        }
    }

    /// Fresh mid-run admissions inside [`Self::pid_descendant_gaps`]:
    /// members the capture admitted (and scanned) whose pre-admission
    /// life is still unobserved. Zero where generations never admit.
    /// The caller renders the remainder (never observed) as the total
    /// minus this, saturating.
    pub(crate) fn pid_descendant_gaps_admitted(&self) -> u64 {
        if self.admits_generations() {
            self.cgroup.pid_descendant_gaps_admitted
        } else {
            0
        }
    }

    /// Record one admission, keeping the pid-count map in step with
    /// `admitted_cgroup_views`: overwriting an id moves its count from the
    /// old pid to the new one, so a re-seed never double-counts. Returns
    /// the displaced admission, like `BTreeMap::insert`.
    pub(super) fn insert_cgroup_admission(
        &mut self,
        view: ProcessViewId,
        admission: CgroupAdmission,
    ) -> Option<CgroupAdmission> {
        let pid = admission.pid;
        let old = self.cgroup.admitted_cgroup_views.insert(view, admission);
        match old.as_ref().map(|previous| previous.pid) {
            Some(previous) if previous == pid => {}
            Some(previous) => {
                self.note_cgroup_admission_removed(previous);
                self.note_cgroup_admission_added(pid);
            }
            None => self.note_cgroup_admission_added(pid),
        }
        old
    }

    /// Bump the admitted-pid count for one fresh admission.
    pub(super) fn note_cgroup_admission_added(&mut self, pid: u32) {
        *self
            .cgroup
            .admitted_cgroup_pid_counts
            .entry(pid)
            .or_insert(0) += 1;
    }

    /// Drop the admitted-pid count for one removed admission; the pid
    /// leaves the map only when its last admission goes, so a reused pid
    /// keeps its older retained admission on record.
    pub(super) fn note_cgroup_admission_removed(&mut self, pid: u32) {
        let count = self
            .cgroup
            .admitted_cgroup_pid_counts
            .entry(pid)
            .or_insert(0);
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.cgroup.admitted_cgroup_pid_counts.remove(&pid);
        }
    }

    pub(super) fn seed_initial_cgroup_views(&mut self) {
        if self.admits_generations() {
            let seeds: Vec<(ProcessViewId, CgroupAdmission)> = self
                .view_table
                .views()
                .iter()
                .map(|view| {
                    (
                        view.id(),
                        CgroupAdmission {
                            pid: view.pid(),
                            admitted_ns: view.admitted_ns(),
                            closed_ns: None,
                        },
                    )
                })
                .collect();
            for (view, admission) in seeds {
                self.insert_cgroup_admission(view, admission);
            }
        }
    }

    pub(super) fn record_cgroup_view_admissions(
        &mut self,
        views: impl IntoIterator<Item = ProcessViewId>,
    ) {
        if !self.admits_generations() {
            return;
        }
        for view in views {
            let Some(view_data) = self
                .view_table
                .views()
                .iter()
                .find(|candidate| candidate.id() == view)
                .map(|candidate| CgroupAdmission {
                    pid: candidate.pid(),
                    admitted_ns: candidate.admitted_ns(),
                    closed_ns: None,
                })
            else {
                continue;
            };
            let pid = view_data.pid;
            let admitted_ns = view_data.admitted_ns;
            // A view id is reused after its process is gone: only the same
            // process recorded again is not a new admission.
            let recorded_again = self
                .insert_cgroup_admission(view, view_data)
                .is_some_and(|old| old.pid == pid && old.admitted_ns == admitted_ns);
            if !recorded_again {
                self.cgroup.pid_descendant_gaps = self.cgroup.pid_descendant_gaps.saturating_add(1);
                self.cgroup.pid_descendant_gaps_admitted =
                    self.cgroup.pid_descendant_gaps_admitted.saturating_add(1);
            }
            // 6.14 Option B: an admitted PID's exits match its
            // admission, never a gap, so its stash entry is dead.
            self.extensive.drop_stash_for_pid(pid);
            // 6.14 Option A: same for the exec timing behind the
            // late-watch rule.
            self.leader_exit.drop_exec(pid);
        }
    }

    pub(super) fn close_cgroup_admission(&mut self, view: ProcessViewId, closed_ns: u64) {
        if let Some(admission) = self.cgroup.admitted_cgroup_views.get_mut(&view)
            && admission.closed_ns.is_none()
        {
            admission.closed_ns = Some(closed_ns);
        }
    }

    pub(super) fn update_cgroup_admissions_at_removal(
        &mut self,
        views: &BTreeSet<ProcessViewId>,
        closed_ns: Option<u64>,
    ) {
        if !self.admits_generations() {
            return;
        }
        // A removed admitted view is gone from the ledger (dead,
        // migrated out of the scope cgroup, or evicted), so its
        // pending exe identity and exec timing die with it, exactly
        // like a matched exit. Under --cgroup a member that migrates
        // out produces no exit record at all (the BPF exit hook only
        // emits for tasks in the scope cgroup at exit); without this
        // drop a fork-only reused PID would consume the dead image
        // with no loss and no PARTIAL.
        // Only open admissions drop here: an already-closed admission
        // dropped its generation's entries when it closed (a matched
        // exit closes before retirement), so any entry under its PID
        // now belongs to a reused PID's new generation and survives.
        let removed_pids: Vec<u32> = views
            .iter()
            .filter_map(|view| {
                self.cgroup
                    .admitted_cgroup_views
                    .get(view)
                    .filter(|admission| admission.closed_ns.is_none())
                    .map(|admission| admission.pid)
            })
            .collect();
        for pid in removed_pids {
            self.extensive.drop_stash_for_pid(pid);
            self.leader_exit.drop_exec(pid);
        }
        if let Some(closed_ns) = closed_ns {
            for view in views {
                self.close_cgroup_admission(*view, closed_ns);
            }
            return;
        }
        let before = self.cgroup.admitted_cgroup_views.len();
        // The complement of the retain predicate below: open admissions
        // for the removed views. Their pids leave the count map with them.
        let uncounted_pids: Vec<u32> = self
            .cgroup
            .admitted_cgroup_views
            .iter()
            .filter(|(view, admission)| views.contains(*view) && admission.closed_ns.is_none())
            .map(|(_, admission)| admission.pid)
            .collect();
        self.cgroup
            .admitted_cgroup_views
            .retain(|view, admission| !views.contains(view) || admission.closed_ns.is_some());
        for pid in uncounted_pids {
            self.note_cgroup_admission_removed(pid);
        }
        if self.cgroup.admitted_cgroup_views.len() == before {
            return;
        }
        let skipped = Skipped {
            subject: self.admission_removal_subject().into(),
            reason: "the monotonic removal boundary was unavailable; the descendant gap count is a lower bound".into(),
        };
        if !self.cgroup.base_counters.object_skips.contains(&skipped) {
            self.cgroup.pid_descendant_gaps = self.cgroup.pid_descendant_gaps.saturating_add(1);
            attribution::note(&skipped);
            self.cgroup.base_counters.object_skips.push(skipped.clone());
        }
        if self.publish.file_exact_skip(skipped) {
            self.note_facts_mutated();
        }
    }

    pub(super) fn close_cgroup_admission_at_removal(&mut self, view: ProcessViewId) {
        self.update_cgroup_admissions_at_removal(
            &[view].into_iter().collect(),
            crate::attach::monotonic_ns(),
        );
    }

    pub(super) fn close_cgroup_admissions_at_removal(&mut self, views: &BTreeSet<ProcessViewId>) {
        self.update_cgroup_admissions_at_removal(views, crate::attach::monotonic_ns());
    }

    pub(super) fn record_session_lifecycle_tracking(&mut self, session: &impl EngineSession) {
        self.record_lifecycle_tracking_unavailable(session.lifecycle_tracking_unavailable());
        if self.admits_generations()
            && session.capture_policy().uses_events()
            && (session.process_creation_tracking_unavailable().is_some()
                || session.lifecycle_tracking_unavailable().is_some())
        {
            if self.cgroup.pid_descendant_gaps == 0 {
                self.cgroup.pid_descendant_gaps = 1;
            }
            let boundary = match self.inputs.scope() {
                Scope::System => {
                    "a required process-creation or lifecycle boundary was unavailable"
                }
                _ => "a required cgroup creation or lifecycle boundary was unavailable",
            };
            self.mark_partial("live lifecycle tracking", boundary);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CgroupWorkRefusal {
    BudgetDeferred,
    Refused(TraceProofUnknown),
}

impl From<CgroupWorkRefusal> for TraceWorkError {
    fn from(reason: CgroupWorkRefusal) -> Self {
        match reason {
            CgroupWorkRefusal::BudgetDeferred => Self::Deferred,
            CgroupWorkRefusal::Refused(reason) => Self::Unknown(reason),
        }
    }
}

pub(super) struct TraceWorkState {
    pub(super) proof: ProofSession,
    pub(super) deadline: u64,
    pub(super) last_clock: u64,
    pub(super) visits: u32,
    pub(super) reads: u32,
    pub(super) health_attempted: bool,
    pub(super) closed: Option<CgroupWorkRefusal>,
    pub(super) terminal: bool,
    pub(super) cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CgroupAdmission {
    pub(super) pid: u32,
    pub(super) admitted_ns: u64,
    pub(super) closed_ns: Option<u64>,
}

/// External-read allowance a fresh trace ticket starts with. The
/// cgroup sampler compares against it to tell shared-budget pressure
/// (a partially consumed ticket) from a sample that fails on its own.
pub(super) const TRACE_TICKET_READ_ALLOWANCE: u32 = 32;

impl TraceWorkTicket {
    /// Whether the shared ticket still holds its full read allowance.
    /// A sample that begins here owns its deferral; one starting on a
    /// partially consumed ticket resumes next pass without burning a
    /// start toward the park bound.
    pub(crate) fn read_allowance_full(&self) -> bool {
        self.state
            .as_ref()
            .and_then(|state| state.lock().ok())
            .is_some_and(|state| state.reads == TRACE_TICKET_READ_ALLOWANCE)
    }
    /// Remaining external-read allowance on the shared ticket state, for
    /// tests that pin per-sample read costs. `None` without a ticket.
    #[cfg(test)]
    pub(crate) fn test_reads_remaining(&self) -> Option<u32> {
        self.state
            .as_ref()
            .and_then(|state| state.lock().ok())
            .map(|state| state.reads)
    }
}

impl CgroupAdmission {
    pub(super) fn covers(self, hook_ts_ns: u64, pid: u32) -> bool {
        self.pid == pid
            && hook_ts_ns >= self.admitted_ns
            && self
                .closed_ns
                .is_none_or(|closed_ns| hook_ts_ns <= closed_ns)
    }
}
