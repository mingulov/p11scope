//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct EngineCgroupState {
        base_counters: DiscoveryCounters,
        /// Programs that were read only after they had started.
        read_late: u64,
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

    /// Records one admission, keeping the pid counts in step: overwriting an
    /// id moves its count from the old pid to the new one, so a re-seed never
    /// double-counts. Returns the displaced admission, like
    /// `BTreeMap::insert`.
    fn record(
        &mut self,
        view: ProcessViewId,
        admission: CgroupAdmission,
    ) -> Option<CgroupAdmission> {
        let pid = admission.pid;
        let old = self.admitted_cgroup_views.insert(view, admission);
        if old.as_ref().is_none_or(|previous| previous.pid != pid) {
            if let Some(previous) = &old {
                self.uncount(previous.pid);
            }
            *self.admitted_cgroup_pid_counts.entry(pid).or_insert(0) += 1;
        }
        old
    }

    /// Takes one admission of `pid` off its count; the pid leaves the map only
    /// with its last one, so a reused pid keeps its older retained admission.
    fn uncount(&mut self, pid: u32) {
        if let Some(count) = self.admitted_cgroup_pid_counts.get_mut(&pid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.admitted_cgroup_pid_counts.remove(&pid);
            }
        }
    }

    /// Forgets the open admissions of `views` and their counts; `false` when
    /// there was none.
    fn forget_open(&mut self, views: &BTreeSet<ProcessViewId>) -> bool {
        let gone: Vec<u32> = self
            .admitted_cgroup_views
            .extract_if(.., |view, admission| {
                views.contains(view) && admission.closed_ns.is_none()
            })
            .map(|(_, admission)| admission.pid)
            .collect();
        for pid in &gone {
            self.uncount(*pid);
        }
        !gone.is_empty()
    }

    /// The admission record of `view`.
    pub(in crate::discovery::engine) fn admission(
        &self,
        view: ProcessViewId,
    ) -> Option<&CgroupAdmission> {
        self.admitted_cgroup_views.get(&view)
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
            read_late: 0,
            admitted_cgroup_views: BTreeMap::new(),
            admitted_cgroup_pid_counts: BTreeMap::new(),
        }
    }
}

impl Engine {
    /// Programs of which the start or everything is missing: those that were
    /// never read ([`Self::unseen_programs`]) and those that were read late.
    #[cfg(test)]
    pub(crate) fn pid_descendant_gaps(&self) -> u64 {
        (self.unseen_programs().total()).saturating_add(self.pid_descendant_gaps_admitted())
    }

    /// The programs that ran without being read. In PID scope only the named
    /// process and what it execs.
    pub(crate) fn unseen_programs(&self) -> p11scope_unseen::Unseen {
        self.unseen.report().clone()
    }

    /// Fresh mid-run admissions inside [`Self::pid_descendant_gaps`]:
    /// members the capture admitted (and scanned) whose pre-admission
    /// life is still unobserved. Zero where generations never admit.
    /// The caller renders the remainder (never observed) as the total
    /// minus this, saturating.
    pub(crate) fn pid_descendant_gaps_admitted(&self) -> u64 {
        if self.admits_generations() {
            self.cgroup.read_late
        } else {
            0
        }
    }

    pub(super) fn seed_initial_cgroup_views(&mut self) {
        for view in self.view_table.views() {
            tell_read(&mut self.unseen, view);
        }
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
                self.cgroup.record(view, admission);
            }
        }
    }

    /// What the next scan is told about its process `pid`: whether it is
    /// stopped now, and whether its end could lose anything.
    pub(super) fn mark_scan_of(&mut self, pid: u32) {
        let stopped = self.member_stops.is_held(pid);
        self.budget.set_scan_view_held(stopped);
        self.budget
            .set_end_loses_nothing(self.unseen.is_held_now(pid));
    }

    /// The process of `view` was read when the view was taken.
    pub(super) fn tell_view_read(&mut self, view: &ProcessView) {
        tell_read(&mut self.unseen, view);
    }

    /// A scan of a kept view that began at `began` read the program that its
    /// process ran then.
    pub(super) fn tell_view_scanned(&mut self, position: usize, began: Option<u64>) {
        let view = &self.view_table.views()[position];
        let born = process::born(view.start_time());
        (self.unseen).read(view.pid(), began.unwrap_or(view.admitted_ns()), born);
    }

    pub(super) fn record_cgroup_view_admissions(
        &mut self,
        views: impl IntoIterator<Item = ProcessViewId>,
    ) {
        let ids: BTreeSet<_> = views.into_iter().collect();
        for view in self.view_table.views() {
            if ids.contains(&view.id()) {
                tell_read(&mut self.unseen, view);
            }
        }
        if !self.admits_generations() {
            return;
        }
        for view in ids {
            let Some(view_data) = self.view_table.view(view).map(|candidate| CgroupAdmission {
                pid: candidate.pid(),
                admitted_ns: candidate.admitted_ns(),
                closed_ns: None,
            }) else {
                continue;
            };
            let pid = view_data.pid;
            let admitted_ns = view_data.admitted_ns;
            // A view id is reused after its process is gone: only the same
            // process recorded again is not a new admission.
            let recorded_again = self
                .cgroup
                .record(view, view_data)
                .is_some_and(|old| old.pid == pid && old.admitted_ns == admitted_ns);
            // One that was stopped until its hooks were set lost nothing
            // before it was read.
            if !recorded_again && !self.unseen.is_held(pid) {
                self.cgroup.read_late = self.cgroup.read_late.saturating_add(1);
            }
            // 6.14 Option B and A: an admitted PID's exits match its
            // admission, never a gap, so what waits for one is dead.
            self.forget_dead_pid(pid);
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
            self.forget_dead_pid(pid);
        }
        if let Some(closed_ns) = closed_ns {
            for view in views {
                self.close_cgroup_admission(*view, closed_ns);
            }
            return;
        }
        if !self.cgroup.forget_open(views) {
            return;
        }
        let skipped = Skipped {
            subject: self.admission_removal_subject().into(),
            reason: "the monotonic removal boundary was unavailable; the descendant gap count is a lower bound".into(),
        };
        if !self.cgroup.base_counters.object_skips.contains(&skipped) {
            self.unseen.note_end_without_time();
            attribution::note(&skipped);
            self.cgroup.base_counters.object_skips.push(skipped.clone());
        }
        if self.publish.file_exact_skip(skipped) {
            self.note_facts_mutated();
        }
    }

    pub(super) fn close_cgroup_admission_at_removal(&mut self, view: ProcessViewId) {
        self.close_cgroup_admissions_at_removal(&[view].into_iter().collect());
    }

    pub(super) fn close_cgroup_admissions_at_removal(&mut self, views: &BTreeSet<ProcessViewId>) {
        self.lose_cgroup_views(views, crate::attach::monotonic_ns());
    }

    /// The processes of `views` ended or left the scope by `at`. One whose view
    /// was only given away to another is still followed.
    pub(super) fn lose_cgroup_views(&mut self, views: &BTreeSet<ProcessViewId>, at: Option<u64>) {
        let open = |view: &&ProcessView| {
            let admission = self.cgroup.admission(view.id());
            views.contains(&view.id()) && admission.is_some_and(|known| known.closed_ns.is_none())
        };
        for view in self.view_table.views().iter().filter(open) {
            let born = process::born(view.start_time());
            let at = at.unwrap_or(view.admitted_ns());
            let in_hand = || pids_in_hand(&self.intake, &self.terminal);
            self.unseen.found_gone(view.pid(), at, born, in_hand);
        }
        self.update_cgroup_admissions_at_removal(views, at);
    }
}

fn tell_read(unseen: &mut UnseenPrograms, view: &ProcessView) {
    let born = process::born(view.start_time());
    unseen.read(view.pid(), view.admitted_ns(), born);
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
