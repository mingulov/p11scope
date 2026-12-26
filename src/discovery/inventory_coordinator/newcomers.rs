//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
use crate::inspect_system::MemberStatus;

owned_state! {
    /// Processes that started after the last scan pass looked.
    pub(crate) struct Newcomers {
        /// Distinct (pid, producer task ticket) EXEC hooks that drained
        /// since the last completed scan pass (`apply_catalog` clears): the
        /// post-pass newcomers the terminal disclosure names. The ticket is
        /// the task identity: a re-exec keeps its ticket and counts once,
        /// while pid reuse mints a new task and counts again; a missing
        /// ticket (`None`) keys by pid alone. Arrival order, not hook
        /// stamps, so no clock comparison is needed. Cgroup scope never
        /// inserts (transaction coverage, not scan passes).
        post_pass_exec_newcomers: BTreeMap<(u32, Option<u64>), u64>,
        /// Hooks drained so far. Each entry above keeps the number of its
        /// latest one, so a pass covers only those its collection had seen.
        /// Shared with the collection job, which reads it when it ends.
        arrivals: std::sync::Arc<std::sync::atomic::AtomicU64>,
        /// Every task identity the latest applied pass enumerated: the
        /// terminal stop diff reports live tasks this never saw, so a
        /// starter that never execs cannot stay invisible. Each applied
        /// pass evicts tasks it no longer enumerates first (a departed
        /// pid can never re-verify, and a recycled pid reads fresh), so
        /// churn cannot grow this past the live enumeration; the cap
        /// below stays as the backstop and discarded passes record
        /// nothing.
        ever_enumerated: BTreeSet<(u32, Option<u64>)>,
        /// The terminal stop diff already disclosed: a repeated terminal
        /// call stays silent.
        stop_diff_done: bool,
        /// EXEC hooks for never-admitted pids, awaiting reconcile against
        /// scan examinations: each entry counts the consecutive completed
        /// passes that missed it. `apply_catalog` reconciles (admitted pids
        /// are covered and drop; examined pids were disclosed elsewhere and
        /// drop; two misses count the pid as short-lived and drop it); the
        /// terminal disclosure names what is left plus the accumulated
        /// count. Arrival order, not hook stamps, so no clock comparison is
        /// needed. Cgroup scope never inserts (transaction coverage, not
        /// scan passes).
        pending_exec_newcomers: BTreeMap<u32, u8>,
        /// Never-admitted exec newcomers no scan ever examined: short-lived
        /// programs that started and exited before any examination.
        /// Terminal-disclosed, then drained.
        short_lived_never_scanned: u64,
        /// EXEC arrivals dropped while the pending map was full:
        /// unreconciled, disclosed beside the confirmed count, then drained.
        short_lived_untracked: u64,
        /// At least one scan pass completed: the terminal disclosure reads
        /// against the last completed scan, never a zero-pass run.
        completed_scan_pass: bool,
    }
}

impl Newcomers {
    pub(crate) fn new() -> Self {
        Self {
            post_pass_exec_newcomers: BTreeMap::new(),
            arrivals: Default::default(),
            ever_enumerated: BTreeSet::new(),
            stop_diff_done: false,
            pending_exec_newcomers: BTreeMap::new(),
            short_lived_never_scanned: 0,
            short_lived_untracked: 0,
            completed_scan_pass: false,
        }
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> crate::memory_counters::CounterRow {
        use crate::memory_counters::*;
        use std::mem::size_of;
        counter_row(
            self.ever_enumerated.len(),
            size_of::<(u32, Option<u64>)>(),
            HEAP_MAP_ENTRY,
        )
    }

    /// A process started since the last completed scan pass.
    pub(crate) fn started_after_pass(&mut self, pid: u32, ticket: Option<u64>) {
        let number = 1 + self
            .arrivals
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.post_pass_exec_newcomers.insert((pid, ticket), number);
    }

    /// The hook count for a collection job to read as it ends.
    pub(crate) fn arrivals(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.arrivals.clone()
    }

    /// The scan pass is being applied: it covers the starts that had
    /// drained when its collection ended, and every process it examined,
    /// also one whose hook drained later. Other later ones stay owed. A
    /// catalog without a count was assembled here and now, and covers all.
    pub(crate) fn pass_covers_starts(&mut self, catalog: &crate::inspect_system::Catalog) {
        let Some(last) = catalog.arrivals_seen else {
            self.post_pass_exec_newcomers.clear();
            return;
        };
        self.post_pass_exec_newcomers
            .retain(|_, number| *number > last);
        if !self.post_pass_exec_newcomers.is_empty() {
            let examined = examined_pids(catalog);
            self.post_pass_exec_newcomers
                .retain(|(pid, _), _| !examined.contains(pid));
        }
    }

    /// A caller now stands for `pid`, so the report shows its program:
    /// it is no longer a start that no pass has named.
    pub(crate) fn shown_as_caller(&mut self, pid: u32) {
        self.pending_exec_newcomers.remove(&pid);
        self.post_pass_exec_newcomers
            .retain(|(known, _), _| *known != pid);
    }

    pub(crate) fn pass_completed(&mut self) {
        self.completed_scan_pass = true;
    }
}

/// A member the pass left unread because its maps are the prior pass's.
pub(super) fn unchanged_unread(
    catalog: &crate::inspect_system::Catalog,
    process: &crate::inspect_system::ProcessRecord,
) -> bool {
    catalog.unchanged.contains(&process.pid)
        && matches!(process.status, MemberStatus::NotSelected { loss: None })
}

/// The members a pass examined: every listed one but those that had
/// exited before their scan.
fn examined_pids(catalog: &crate::inspect_system::Catalog) -> BTreeSet<u32> {
    catalog
        .processes
        .iter()
        .filter(|process| !matches!(process.status, crate::inspect_system::MemberStatus::Exited))
        .map(|process| process.pid)
        .collect()
}

/// Bound on distinct never-admitted EXEC pids awaiting reconcile against
/// scan enumerations. A quiet host holds tens across two passes and a
/// tight fork loop hundreds; 4096 (one per retainable caller) absorbs
/// floods without unbounded growth. Arrivals past the bound count as
/// untracked instead, disclosed beside the confirmed short-lived count.
pub(crate) const MAX_PENDING_EXEC_NEWCOMERS: usize = 4096;

/// Terminal gap subject for short-lived programs no scan pass ever
/// enumerated. Pinned verbatim by the coordinator tests below.
pub(crate) const SHORT_LIVED_NEVER_SCANNED_SUBJECT: &str = "short-lived processes never scanned";

/// Terminal wording for the short-lived never-scanned count: `confirmed`
/// programs were never enumerated twice in a row or were listed only as
/// exited before their scan, so no scan ever examined them; `untracked`
/// further arrivals could not be reconciled while the pending map was
/// full. Pinned verbatim below.
pub(crate) fn short_lived_never_scanned_reason(confirmed: u64, untracked: u64) -> String {
    let mut reason = format!(
        "{confirmed} short-lived process(es) started and exited before any scan could examine \
         them; their provider mappings are unknown; any calls to an already-watched provider \
         are counted only as module-level unidentified use"
    );
    if untracked > 0 {
        reason.push_str(&format!(
            "; {untracked} further exec arrival(s) could not be tracked while the newcomer set \
             was full; their scan coverage is unknown"
        ));
    }
    reason
}

/// A recorded start-time still names the live task: equal proven
/// generations match, while an unknown generation on either side
/// matches conservatively (without positive start-time mismatch
/// evidence nothing is dropped).
fn same_task_generation(recorded: Option<u64>, live: Option<u64>) -> bool {
    match (recorded, live) {
        (Some(was), Some(is)) => was == is,
        _ => true,
    }
}

/// Prune enumeration memory to the latest enumeration: drop entries
/// for departed pids and for pid reuse (same number, new start time),
/// keep tasks still present with an unchanged generation. Unknown
/// generations stay conservative: without positive start-time mismatch
/// evidence nothing is dropped.
fn retain_current_tasks(
    tasks: &mut BTreeSet<(u32, Option<u64>)>,
    current: &BTreeMap<u32, Option<u64>>,
) {
    tasks.retain(|(pid, start)| match current.get(pid) {
        None => false,
        Some(now) => same_task_generation(*start, *now),
    });
}

/// Enumeration memory holds this many distinct tasks at most; past it
/// departed tasks evict first (one bounded sweep per pass), so a fork
/// storm cannot grow the observer without bound.
pub(super) const EVER_ENUMERATED_CAP: usize = 65_536;

/// Liveness checks per overflow sweep: enough to drain churn (departed
/// tasks are plentiful past the cap) without stalling a pass.
pub(super) const EVER_ENUMERATED_SWEEP: usize = 4_096;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    #[cfg(test)]
    pub(crate) fn ever_enumerated_for_test(&self) -> BTreeSet<(u32, Option<u64>)> {
        self.newcomers.ever_enumerated.clone()
    }

    /// Post-pass newcomers: EXEC hooks for never-admitted pids that
    /// drained after the last completed scan pass, plus the stop-diff
    /// over tasks live at the stop that the latest completed pass did
    /// not enumerate (starters that never exec leave no hook, so only
    /// the diff sees them). Each population gets its own scope gap
    /// naming the unknown
    /// provider mappings; a pid the exec gap names never double-reports
    /// in the diff. Silent when nothing is owed or no scan completed
    /// (the zero-pass diagnostic owns that run). Cgroup scope stays
    /// unjudged (transaction coverage, not scan passes). Drains the exec
    /// set and latches the diff (loss mark included), so a repeated
    /// terminal call stays silent. A start a pass already missed once and
    /// that is neither alive nor named here joins the short-lived count,
    /// which `note_short_lived_never_scanned` then discloses: no further
    /// pass will miss it a second time. `stop_lost` counts stop-time
    /// enumeration members that could not be listed at all: late
    /// starters among them are invisible, so a nonzero count marks the
    /// diff incomplete. True when anything staged, so a tail that
    /// discloses outside the lane stop can publish it.
    pub(crate) fn note_post_pass_newcomers(
        &mut self,
        live_at_stop: &[u32],
        stop_lost: usize,
    ) -> bool {
        let mut staged = false;
        let pending: BTreeSet<(u32, Option<u64>)> =
            std::mem::take(&mut self.newcomers.post_pass_exec_newcomers)
                .into_keys()
                .collect();
        if self.newcomers.completed_scan_pass && !pending.is_empty() {
            // Name the unscanned processes, not just their count; the
            // list is bounded so a fork storm cannot flood the report.
            let mut unique: Vec<u32> = pending.iter().map(|(pid, _)| *pid).collect();
            unique.sort();
            unique.dedup();
            let pids = Self::bounded_pid_list(pending.len(), &unique);
            self.note_scope_gap(
                "discovery coverage ended before stop".into(),
                format!(
                    "calls of {} process(es) may be missing: they started after the last completed pass and were not scanned; their provider mappings are unknown ({pids})",
                    pending.len()
                ),
            );
            staged = true;
        }
        self.count_once_missed_newcomers(live_at_stop, &pending);
        if !self.newcomers.completed_scan_pass
            || matches!(self.engine.inputs.scope(), Scope::Cgroup { .. })
            || self.newcomers.stop_diff_done
        {
            return staged;
        }
        self.newcomers.stop_diff_done = true;
        if stop_lost > 0 {
            self.note_scope_gap(
                "stop-time enumeration incomplete".into(),
                format!(
                    "{stop_lost} /proc member(s) could not be listed at stop; late starters among them are invisible to the stop diff"
                ),
            );
            staged = true;
        }
        let newcomers = self.stop_diff_newcomers(live_at_stop, &pending);
        if newcomers.is_empty() {
            return staged;
        }
        let pids = Self::bounded_pid_list(newcomers.len(), &newcomers);
        self.note_scope_gap(
            "processes missed by the latest scan".into(),
            format!(
                "calls of {} process(es) may be missing: they were live at stop and not enumerated by the latest completed pass; their provider mappings are unknown ({pids})",
                newcomers.len()
            ),
        );
        true
    }

    /// At the stop: drain the pending starts, counting as short-lived
    /// those a pass missed that are gone and that the post-pass gap
    /// (`named`) does not already carry.
    fn count_once_missed_newcomers(
        &mut self,
        live_at_stop: &[u32],
        named: &BTreeSet<(u32, Option<u64>)>,
    ) {
        if self.newcomers.pending_exec_newcomers.is_empty() {
            return;
        }
        let live: BTreeSet<u32> = live_at_stop.iter().copied().collect();
        let named: BTreeSet<u32> = named.iter().map(|(pid, _)| *pid).collect();
        let pending = std::mem::take(&mut self.newcomers.pending_exec_newcomers);
        let counted = pending
            .into_iter()
            .filter(|(pid, misses)| {
                *misses > 0
                    && !live.contains(pid)
                    && !named.contains(pid)
                    && self.adapter.live_id(*pid).is_none()
            })
            .count() as u64;
        self.newcomers.short_lived_never_scanned = self
            .newcomers
            .short_lived_never_scanned
            .saturating_add(counted);
    }

    /// Track one EXEC hook for a never-admitted pid: pending until a
    /// scan examination covers it or two consecutive examinations miss
    /// it. Bounded: repeat hooks for a tracked pid change nothing, and
    /// arrivals past [`MAX_PENDING_EXEC_NEWCOMERS`] distinct pids count
    /// as untracked instead of growing the map.
    pub(super) fn track_exec_newcomer(&mut self, pid: u32) {
        if self.newcomers.pending_exec_newcomers.contains_key(&pid) {
            return;
        }
        if self.newcomers.pending_exec_newcomers.len() >= MAX_PENDING_EXEC_NEWCOMERS {
            self.newcomers.short_lived_untracked =
                self.newcomers.short_lived_untracked.saturating_add(1);
            return;
        }
        self.newcomers.pending_exec_newcomers.insert(pid, 0);
    }

    /// Reconcile pending never-admitted EXEC hooks against one completed
    /// pass: admitted pids are covered, and so are pids the pass examined
    /// far enough to disclose elsewhere (deep-scanned, maps-matched,
    /// unreadable with its skip gap, or past the cap with the unexamined
    /// record). A pid missing from the examination — absent from the
    /// listing, or listed only as exited before its scan — earns a miss;
    /// two consecutive misses count one short-lived never-scanned
    /// program. An empty pending map costs nothing.
    pub(super) fn reconcile_exec_newcomers(&mut self, catalog: &crate::inspect_system::Catalog) {
        if self.newcomers.pending_exec_newcomers.is_empty() {
            return;
        }
        let examined = examined_pids(catalog);
        let adapter = &self.adapter;
        let mut counted = 0u64;
        self.newcomers.pending_exec_newcomers.retain(|pid, misses| {
            if adapter.live_id(*pid).is_some() || examined.contains(pid) {
                return false;
            }
            *misses = misses.saturating_add(1);
            if *misses >= 2 {
                counted += 1;
                return false;
            }
            true
        });
        self.newcomers.short_lived_never_scanned = self
            .newcomers
            .short_lived_never_scanned
            .saturating_add(counted);
    }

    /// What the next pass owes no scan, by pid, with whether it holds a
    /// provider or a mapping edge. A process enters by a scan that
    /// finished with no gap of its own and no provider left without a
    /// table; it stays while the passes leave it as unchanged. New,
    /// failed, cut-short, demoted and unread processes are absent.
    fn settled_members(&self, catalog: &crate::inspect_system::Catalog) -> BTreeMap<u32, bool> {
        let gapped: BTreeSet<u32> = catalog.skipped.iter().filter_map(|gap| gap.pid).collect();
        let untabled: BTreeSet<u32> = catalog
            .objects
            .iter()
            .flat_map(|object| &object.observations)
            .filter(|seen| seen.tables.is_empty() && !seen.exports.is_empty())
            .map(|seen| seen.pid)
            .collect();
        let cut_short = Self::truncated_member_pids(catalog);
        let mut settled = BTreeMap::new();
        for process in &catalog.processes {
            let pid = process.pid;
            let holds = if catalog.unchanged.contains(&pid)
                && matches!(
                    process.status,
                    MemberStatus::MapsMatched | MemberStatus::NotSelected { loss: None }
                ) {
                self.scan_pass.settled(pid)
            } else {
                let finished = Self::member_outcome(process, &cut_short, u64::MAX)
                    == crate::discovery::scan_pass::MemberOutcome::Decoded
                    && !gapped.contains(&pid)
                    && !untabled.contains(&pid);
                finished.then_some(!process.objects.is_empty())
            };
            if let Some(holds) = holds {
                settled.insert(pid, holds || self.has_mapping_edge(pid));
            }
        }
        settled
    }

    /// Whether `pid`'s live caller has an edge a later pass must still
    /// confirm or end.
    pub(super) fn has_mapping_edge(&self, pid: u32) -> bool {
        self.adapter.live_id(pid).is_some_and(|caller| {
            self.registry
                .edges_of(caller)
                .any(|edge| matches!(edge.mapping, MappingState::Mapped | MappingState::Uncertain))
        })
    }

    /// Whether nothing shown mapped for `caller` is older than `started_ns`,
    /// the start of the pass's collection: the pass then has nothing to
    /// confirm or end. A call made while it collected maps a provider, and
    /// that is newer than the maps comparison that left the process unread.
    pub(super) fn nothing_mapped_before(&self, caller: CallerId, started_ns: Option<u64>) -> bool {
        self.registry
            .edges_of(caller)
            .filter(|edge| matches!(edge.mapping, MappingState::Mapped | MappingState::Uncertain))
            .all(|edge| started_ns.is_some_and(|started| edge.mapping_last_seen_ns >= started))
    }

    /// Record an applied pass's tasks: examined members (deep-scanned
    /// and maps-matched) join next-pass freshness after pruning to the
    /// pass enumeration, while every enumerated member joins cross-pass
    /// enumeration memory for the terminal stop diff. Memory-unavailable,
    /// unreadable, exited and not-selected members stay fresh so the
    /// next pass retries them. The pass's sweep digests replace the
    /// deep-scan skip priors wholesale, and its watch-feeding mappers
    /// group by object for next-pass representatives. Discarded passes
    /// record nothing.
    pub(super) fn note_applied_scan_tasks(&mut self, catalog: &crate::inspect_system::Catalog) {
        // Group watch-feeding mappers by prior object: next pass one
        // live stable member per group re-decodes as its representative
        // and the stable peers skip into maps matches. Members mapping
        // solely refused/unresolved objects join no group and skip
        // safely (their modules carry no watch, so no edge can flap).
        // A re-admission a skip would miss waits for the backstop at
        // most. Dangling indices cannot occur (both lists are built
        // together); if they ever do, each dangling mapper files as a
        // per-pid singleton, failing toward never-skip rather than
        // risking a flap or a false grouping.
        let mut groups: BTreeMap<usize, BTreeSet<u32>> = BTreeMap::new();
        for process in &catalog.processes {
            for index in &process.objects {
                match catalog.objects.get(*index) {
                    Some(object) if object.admission.feeds_watch() => {
                        groups.entry(*index).or_default().insert(process.pid);
                    }
                    Some(_) => {}
                    None => {
                        groups
                            .entry(catalog.objects.len() + process.pid as usize)
                            .or_default()
                            .insert(process.pid);
                    }
                }
            }
        }
        groups.retain(|_, members| !members.is_empty());
        let settled = self.settled_members(catalog);
        self.scan_pass
            .leave_priors(catalog.sweep_digests.clone(), groups, settled);
        let current: BTreeMap<u32, Option<u64>> = catalog
            .processes
            .iter()
            .map(|process| {
                (
                    process.pid,
                    process
                        .generation
                        .as_ref()
                        .and_then(|member| member.start_time),
                )
            })
            .collect();
        // Enumeration memory keeps the latest pass only: tasks this
        // pass no longer enumerates leave before the inserts, so
        // departed churn children never accumulate across passes. A
        // live task this pass missed over-reports as unknown at the
        // stop — the safe direction, like the overflow sweep below.
        retain_current_tasks(&mut self.newcomers.ever_enumerated, &current);
        // Feed the pass cursor one typed outcome plus own spend per
        // enumerated member. A deep scan a truncating gap cut short
        // examined nothing to completion: budget stops on proven
        // own-exhaustion accrue toward demotion, other truncations stay
        // fresh for retry, and unattempted members stay never-attempted
        // ahead of retries; only a completed scan or a maps match clears
        // the streak. Own spend accumulates for fair-share ordering.
        let cut_short = Self::truncated_member_pids(catalog);
        let hog_threshold = self
            .engine
            .budget
            .pass_owner_ref()
            .work_allowance_for_scheduling();
        let taken = self.cgroup_pass.take_taken();
        let mut outcomes = Vec::with_capacity(catalog.processes.len());
        for process in &catalog.processes {
            let task = (
                process.pid,
                process
                    .generation
                    .as_ref()
                    .and_then(|member| member.start_time),
            );
            self.newcomers.ever_enumerated.insert(task);
            // Nothing was attempted because nothing changed: what the
            // cursor knows about this member stays.
            if unchanged_unread(catalog, process) {
                continue;
            }
            // The same for a cgroup member this pass did not take.
            let taken_now = taken.as_ref().map(|taken| taken.contains(&process.pid));
            if taken_now == Some(false) && !matches!(process.status, MemberStatus::MapsMatched) {
                // It waited once more; what was known about it stays.
                if !self
                    .engine
                    .budget
                    .pass_owner_ref()
                    .cursor()
                    .is_examined(&task)
                {
                    let outcome = crate::discovery::scan_pass::MemberOutcome::Unattempted;
                    outcomes.push((task, outcome, 0));
                }
                continue;
            }
            let mut outcome = Self::member_outcome(process, &cut_short, hog_threshold);
            // A cgroup member that was taken and could not be read had its
            // turn: it does not stay ahead of those still waiting.
            if taken_now == Some(true)
                && outcome == crate::discovery::scan_pass::MemberOutcome::Unattempted
            {
                outcome = crate::discovery::scan_pass::MemberOutcome::Examined;
            }
            outcomes.push((task, outcome, process.own_work));
        }
        let listed: BTreeSet<u32> = catalog
            .processes
            .iter()
            .map(|process| process.pid)
            .collect();
        let mut live_pids = listed.clone();
        if taken.is_some() {
            // One pass may list only a part of the cgroup: a member it does
            // not list is remembered while it runs.
            let cursor = self.engine.budget.pass_owner_ref().cursor();
            live_pids.extend(
                (cursor.pids().into_iter())
                    .filter(|pid| crate::process::process_start_time(*pid).is_ok()),
            );
        }
        self.note_looked_members(catalog, &outcomes, taken.as_ref());
        self.retire_examined_rows(catalog, taken.as_ref());
        // Demoted tasks whose scan completes this pass: their
        // scheduling note clears (the demotion ended).
        let completed_demoted: Vec<u32> = {
            let cursor = self.engine.budget.pass_owner().cursor_mut();
            outcomes
                .iter()
                .filter(|(task, outcome, _)| outcome.clears_demotion() && cursor.is_demoted(task))
                .map(|(task, _, _)| task.0)
                .collect()
        };
        let newly_demoted = self
            .engine
            .budget
            .pass_owner()
            .cursor_mut()
            .note_member_outcomes(&outcomes);
        self.engine
            .budget
            .pass_owner()
            .cursor_mut()
            .prune_to_live(&live_pids);
        if taken.is_some() {
            self.engine
                .budget
                .pass_owner()
                .cursor_mut()
                .new_round_when_done(&listed);
        }
        // The demotion row is scheduling, never a loss: the budget
        // stops that caused it keep their own rows. A typed note while
        // the member stays demoted; it clears once a scan completes.
        for pid in completed_demoted {
            self.registry.classify_gap(
                member_demotion_row(pid),
                crate::discovery::caller_registry::GapClass::Cleared,
            );
        }
        for (pid, _) in newly_demoted {
            self.registry.record_note(
                member_demotion_row(pid),
                crate::discovery::caller_registry::NoteKind::MemberDemoted,
            );
        }
        self.evict_enumerated_overflow();
    }

    /// Records whom this pass looked at: whoever it scanned to the end, the
    /// cgroup members it took, and whoever maps nothing left unexamined.
    fn note_looked_members(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        outcomes: &[(
            crate::discovery::scan_pass::MemberTask,
            crate::discovery::scan_pass::MemberOutcome,
            u64,
        )],
        taken: Option<&BTreeSet<u32>>,
    ) {
        use crate::discovery::scan_pass::MemberOutcome;
        let unexamined: BTreeSet<u32> = (catalog.skipped.iter())
            .filter(|gap| crate::inspect_system::is_unexamined_maps_gap(gap))
            .filter_map(|gap| gap.pid)
            .collect();
        let matched: BTreeSet<u32> = (catalog.processes.iter())
            .filter(|process| matches!(process.status, MemberStatus::MapsMatched))
            .map(|process| process.pid)
            .collect();
        let looked = outcomes.iter().filter(|(task, outcome, _)| {
            *outcome == MemberOutcome::Decoded
                || taken.is_some_and(|taken| taken.contains(&task.0))
                || (matched.contains(&task.0) && !unexamined.contains(&task.0))
        });
        let looked: Vec<_> = looked
            .map(|(task, _, _)| {
                let digest = catalog
                    .sweep_digests
                    .get(&task.0)
                    .map(|(_, digest)| *digest);
                (*task, digest)
            })
            .collect();
        self.scan_pass.note_looked(looked);
    }

    /// Whether `pid` was looked at and, as far as this pass knows, maps what
    /// it mapped then.
    pub(super) fn looked_unchanged(
        looked: &BTreeMap<u32, Option<u64>>,
        catalog: &crate::inspect_system::Catalog,
        pid: u32,
    ) -> bool {
        looked.get(&pid).is_some_and(|then| {
            let now = catalog.sweep_digests.get(&pid).map(|(_, digest)| *digest);
            then.is_none_or(|then| now.is_none_or(|now| now == then))
        })
    }

    /// Takes back the rows of earlier passes that say something was not
    /// looked at, once it has been. A row stays for a process no pass looked
    /// at; the rows about the whole scope stay while there is one.
    fn retire_examined_rows(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        taken: Option<&BTreeSet<u32>>,
    ) {
        use crate::discovery::caller_registry::GapClass;
        let looked = self.scan_pass.looked();
        let done = |pid: u32| Self::looked_unchanged(&looked, catalog, pid);
        let mut waiting = (catalog.skipped.iter())
            .filter(|gap| crate::inspect_system::is_unexamined_maps_gap(gap))
            .any(|gap| gap.pid.is_some_and(|pid| !done(pid)));
        let mut retired = Vec::new();
        let mut scope = Vec::new();
        for (gap, class) in (self.registry.gaps().iter()).zip(self.registry.gap_classes()) {
            if *class != GapClass::Loss {
                continue;
            }
            match gap.pid {
                Some(pid)
                    if crate::inspect_system::is_unexamined_maps_row(&gap.subject, &gap.reason) =>
                {
                    if done(pid) {
                        retired.push(gap.clone());
                    } else {
                        waiting = true;
                    }
                }
                None if (gap.subject == "discovery capped"
                    && !gap.reason.starts_with("attribution complete"))
                    || (taken.is_some()
                        && gap.subject == "cgroup scope transaction incomplete"
                        && (gap.reason.ends_with("has been looked at yet")
                            || gap.reason.ends_with("shared work allowance exhausted"))) =>
                {
                    scope.push(gap.clone());
                }
                _ => {}
            }
        }
        // A cgroup pass that could not hook looked at nobody, and a pass that
        // could not read someone's maps cannot say all were looked at.
        let all_looked = !waiting
            && taken.is_none_or(|taken| !taken.is_empty())
            && catalog.snapshots_unavailable == 0;
        self.scan_pass.set_all_looked(all_looked);
        if all_looked {
            retired.append(&mut scope);
        }
        for gap in retired {
            self.registry.classify_gap(gap, GapClass::Cleared);
        }
    }

    /// Terminal EXEC-newcomer disclosure: hooks still pending after the
    /// last completed scan pass started too late to be scanned, so one
    /// scope gap names their unknown provider mappings; the accumulated
    /// short-lived count names the programs that started and exited
    /// between passes. Silent when nothing is pending or counted, or no
    /// scan completed (the zero-pass diagnostic owns that run). Cgroup
    /// scope stays unjudged (transaction coverage, not scan passes).
    /// Drains every count, so a repeated terminal call stays silent.
    ///
    /// Test-only: production terminal paths disclose the counted gap
    /// through `note_short_lived_never_scanned` beside the stop-diff
    /// disclosure (which already names the pending pids), so staging
    /// this count-only pending gap there would double-report.
    #[cfg(test)]
    pub(crate) fn note_post_pass_exec_newcomers(&mut self) {
        let pending = std::mem::take(&mut self.newcomers.pending_exec_newcomers);
        if !self.newcomers.completed_scan_pass {
            // Drain the counts silently; the zero-pass diagnostic owns this run.
            self.note_short_lived_never_scanned();
            return;
        }
        if !pending.is_empty() {
            self.note_scope_gap(
                "discovery coverage ended before stop".into(),
                format!(
                    "calls of {} process(es) may be missing: they started after the last completed pass and were not scanned; their provider mappings are unknown",
                    pending.len()
                ),
            );
        }
        self.note_short_lived_never_scanned();
    }

    /// Terminal short-lived disclosure: stage the accumulated
    /// never-scanned count (plus untracked arrivals) as its named gap.
    /// The pending population itself is NOT named here: the stop-diff
    /// disclosure (`note_post_pass_newcomers`) already names those
    /// pids, so naming them again would double-report. Silent when
    /// nothing was counted or no scan completed (drains either way, so
    /// a repeated terminal call stays silent). True when anything
    /// staged, so the tail can publish it.
    pub(crate) fn note_short_lived_never_scanned(&mut self) -> bool {
        let confirmed = std::mem::take(&mut self.newcomers.short_lived_never_scanned);
        let untracked = std::mem::take(&mut self.newcomers.short_lived_untracked);
        if !self.newcomers.completed_scan_pass || (confirmed == 0 && untracked == 0) {
            return false;
        }
        self.note_scope_gap(
            SHORT_LIVED_NEVER_SCANNED_SUBJECT.into(),
            short_lived_never_scanned_reason(confirmed, untracked),
        );
        true
    }

    /// A bounded `pids a, b, ...` list for coverage gaps: names the
    /// first ten of the sorted unique `pids` and counts the rest
    /// against the exact entry `count`, so a fork storm cannot flood
    /// the report while the count stays exact. The count may exceed the
    /// listed pids when one pid number carried several tasks.
    pub(super) fn bounded_pid_list(count: usize, pids: &[u32]) -> String {
        const PIDS_SHOWN: usize = 10;
        let shown = pids.len().min(PIDS_SHOWN);
        let listed: Vec<String> = pids[..shown].iter().map(|pid| pid.to_string()).collect();
        let mut rendered = format!("pids {}", listed.join(", "));
        if count > shown {
            rendered.push_str(&format!(", and {} more", count - shown));
        }
        rendered
    }

    /// Keep enumeration memory capped: one bounded sweep evicts departed
    /// tasks first; if the set still overflows (more live tasks than the
    /// cap holds), the lowest identities evict, and a live evicted task
    /// over-reports as unknown at the stop — the safe direction, and the
    /// gap list stays bounded.
    fn evict_enumerated_overflow(&mut self) {
        if self.newcomers.ever_enumerated.len() <= EVER_ENUMERATED_CAP {
            return;
        }
        let source = self.adapter.source();
        let mut checked = 0;
        self.newcomers.ever_enumerated.retain(|(pid, _)| {
            if checked >= EVER_ENUMERATED_SWEEP {
                return true;
            }
            checked += 1;
            !source.gone(*pid)
        });
        while self.newcomers.ever_enumerated.len() > EVER_ENUMERATED_CAP {
            self.newcomers.ever_enumerated.pop_first();
        }
    }

    /// In-scope tasks live at the stop that the latest completed
    /// pass did not enumerate: never-seen pids, and pids whose live
    /// generation matches no recorded one (pid reuse reads as its own
    /// newcomer, never as its predecessor). Enumeration memory keeps
    /// the latest pass only, so a task an older pass saw but the
    /// latest missed still reports here. Unknown generations match
    /// conservatively, and pids the exec set already names stay out
    /// (the exec gap reports them instead). Sorted ascending; cgroup
    /// scope reports nothing (transaction coverage, not scan passes).
    pub(super) fn stop_diff_newcomers(
        &self,
        live_at_stop: &[u32],
        exec_newcomers: &BTreeSet<(u32, Option<u64>)>,
    ) -> Vec<u32> {
        if matches!(self.engine.inputs.scope(), Scope::Cgroup { .. }) {
            return Vec::new();
        }
        let exec_pids: BTreeSet<u32> = exec_newcomers.iter().map(|(pid, _)| *pid).collect();
        let mut newcomers = Vec::new();
        for pid in live_at_stop {
            if exec_pids.contains(pid) {
                continue;
            }
            if matches!(self.engine.inputs.scope(), Scope::Pid(target) if pid != target) {
                continue;
            }
            let recorded: Vec<Option<u64>> = self
                .newcomers
                .ever_enumerated
                .range((*pid, None)..=(*pid, Some(u64::MAX)))
                .map(|(_, start)| *start)
                .collect();
            if recorded.is_empty() {
                newcomers.push(*pid);
                continue;
            }
            let live = self.adapter.source().start_time(*pid);
            if !recorded
                .iter()
                .any(|start| same_task_generation(*start, live))
            {
                newcomers.push(*pid);
            }
        }
        newcomers.sort_unstable();
        newcomers.dedup();
        newcomers
    }
}
