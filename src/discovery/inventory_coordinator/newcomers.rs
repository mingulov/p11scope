//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs
//! What an applied pass leaves for the next one, and which programs a pass
//! has read. The programs that nobody read are in the book of the engine
//! ([`crate::discovery::unseen`]), as for every other command.

use super::*;
use crate::discovery::scan_pass::MemberOutcome;
use crate::inspect_system::MemberStatus;

/// The row that names the programs nobody read.
pub(crate) const UNSEEN_PROGRAMS_SUBJECT: &str = "programs not read, calls may be missing";

/// At most this many programs are remembered as read. One past it is named as
/// not read when it is still there at the end.
const MAX_READ_PROGRAMS: usize = 65_536;

/// A program that a pass has read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadProgram {
    pub(super) start_time: Option<u64>,
    /// Start of the pass that read it first. It ran then, so an older end
    /// belongs to another program.
    since: u64,
    /// The last pass did not list it. Its end is recorded before the next one
    /// is applied, so one more pass is enough to remember it.
    left: bool,
}

owned_state! {
    /// The programs that the passes have read, by process number.
    pub(crate) struct ReadPrograms {
        read: BTreeMap<u32, ReadProgram>,
        /// At least one pass completed: without one another row says so.
        completed_pass: bool,
        /// The report at the end is made once.
        said: bool,
    }
}

impl ReadPrograms {
    pub(crate) fn new() -> Self {
        Self {
            read: BTreeMap::new(),
            completed_pass: false,
            said: false,
        }
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> crate::memory_counters::CounterRow {
        use crate::memory_counters::*;
        use std::mem::size_of;
        counter_row(
            self.read.len(),
            size_of::<(u32, ReadProgram)>(),
            HEAP_MAP_ENTRY,
        )
    }

    pub(crate) fn pass_completed(&mut self) {
        self.completed_pass = true;
    }

    /// Whether the process `pid` that started at `start_time` was read. A
    /// start time that is not known speaks for no other process.
    fn knows(&self, pid: u32, start_time: Option<u64>) -> bool {
        self.read.get(&pid).is_some_and(|read| {
            read.start_time
                .zip(start_time)
                .is_none_or(|(was, is)| was == is)
        })
    }

    fn note(&mut self, pid: u32, start_time: Option<u64>, since: u64) {
        let known = self.read.get(&pid).filter(|_| self.knows(pid, start_time));
        let since = known.map_or(since, |known| known.since);
        let start_time = start_time.or(known.and_then(|known| known.start_time));
        if self.read.len() < MAX_READ_PROGRAMS || self.read.contains_key(&pid) {
            let left = false;
            self.read.insert(
                pid,
                ReadProgram {
                    start_time,
                    since,
                    left,
                },
            );
        }
    }

    /// The end at `at` is that of a program that was read.
    fn take_end(&mut self, pid: u32, at: u64) -> bool {
        let read = self.read.get(&pid).is_some_and(|read| read.since <= at);
        if read {
            self.read.remove(&pid);
        }
        read
    }

    fn listed(&mut self, live: &BTreeSet<u32>) {
        self.read.retain(|pid, read| {
            let left = std::mem::replace(&mut read.left, !live.contains(pid));
            !(left && read.left)
        });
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

impl<Source: ProcessSource> InventoryCoordinator<Source> {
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
    /// pass enumeration. Memory-unavailable,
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
        self.note_read_programs(catalog, taken.as_ref());
        let mut outcomes = Vec::with_capacity(catalog.processes.len());
        let mut turns = Vec::new();
        for process in &catalog.processes {
            let task = (
                process.pid,
                process
                    .generation
                    .as_ref()
                    .and_then(|member| member.start_time),
            );
            // Nothing was attempted because nothing changed: what the
            // cursor knows about this member stays.
            if unchanged_unread(catalog, process) {
                continue;
            }
            let mut outcome = Self::member_outcome(process, &cut_short, hog_threshold);
            // Each member of a cgroup has one turn in a round: it is taken,
            // or the scans of others examined all it maps.
            match taken.as_ref().map(|taken| taken.contains(&process.pid)) {
                None => {}
                Some(true) => {
                    turns.push(task);
                    // It could not be read: that was its turn.
                    if matches!(
                        outcome,
                        MemberOutcome::Unattempted | MemberOutcome::Unreadable
                    ) {
                        outcome = MemberOutcome::Examined;
                    }
                }
                Some(false) if catalog.seen.covered.contains(&process.pid) => {
                    turns.push(task);
                    outcome = MemberOutcome::Examined;
                }
                Some(false) => {
                    // It waited once more, unless it had its turn: then what
                    // is known about it stays.
                    let cursor = self.engine.budget.pass_owner_ref().cursor();
                    if !cursor.had_turn(&task) {
                        outcomes.push((task, MemberOutcome::Unattempted, 0));
                    }
                    continue;
                }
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
        self.retire_looked_rows(catalog, taken.as_ref());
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
            let cursor = self.engine.budget.pass_owner().cursor_mut();
            cursor.note_turns(turns);
            if cursor.new_round_when_done(&listed) {
                cursor.note_turns(self.cgroup_pass.too_large().new_round());
            }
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
    }

    /// The time of a kernel record on this program's own clock.
    fn record_time(&self, hook_ts_ns: u64) -> Option<u64> {
        if self.leader_exit.clocks_comparable() {
            Some(hook_ts_ns)
        } else {
            crate::attach::monotonic_ns()
        }
    }

    /// A program without a caller started: no pass has read it yet.
    pub(super) fn note_unread_start(&mut self, pid: u32, hook_ts_ns: u64) {
        let at = self.record_time(hook_ts_ns);
        self.read_programs.read.remove(&pid);
        // The end can have been handled first. On another clock its order is
        // not known.
        let since = if self.leader_exit.clocks_comparable() {
            hook_ts_ns
        } else {
            0
        };
        self.engine.unseen.started(pid, at, since);
    }

    /// The main thread of `pid` ended: it counts unless the program was read.
    pub(super) fn note_program_end(&mut self, pid: u32, hook_ts_ns: u64) {
        let Some(at) = self.record_time(hook_ts_ns) else {
            self.engine.unseen.note_end_without_time();
            return;
        };
        if self.adapter.live_id(pid).is_some() || self.read_programs.take_end(pid, at) {
            return;
        }
        if self.engine.unseen.wants_room() {
            self.engine.unseen.forget_old_ends(&BTreeSet::new());
        }
        self.engine.unseen.ended(pid, at);
    }

    /// A caller now stands for `pid`, so the report shows its program.
    pub(super) fn shown_as_caller(&mut self, pid: u32) {
        let since = self.engine.unseen.earliest_end(pid);
        self.engine.unseen.was_read(pid, since);
    }

    /// The applied pass read every process that it lists as not exited. A
    /// pass over a cgroup (`taken`) read only those it took and those whose
    /// files others had: the rest waits.
    fn note_read_programs(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        taken: Option<&BTreeSet<u32>>,
    ) {
        let (start, end) = (catalog.collection_start_ns, catalog.collection_end_ns);
        let mut live = BTreeSet::new();
        let mut unread = Vec::new();
        for process in &catalog.processes {
            if matches!(process.status, MemberStatus::Exited) {
                continue;
            }
            let pid = process.pid;
            let start_time = (process.generation.as_ref()).and_then(|member| member.start_time);
            live.insert(pid);
            if taken.is_some_and(|taken| !taken.contains(&pid))
                && !catalog.seen.covered.contains(&pid)
            {
                if !self.read_programs.knows(pid, start_time) {
                    unread.push(pid);
                }
                continue;
            }
            // It started another program after the pass had looked.
            let seen = self.engine.unseen.waiting().get(&pid).copied().flatten();
            if seen.zip(end).is_some_and(|(seen, end)| seen > end) {
                continue;
            }
            let since = start.unwrap_or(0);
            self.read_programs.note(pid, start_time, since);
            self.engine.unseen.was_read(pid, since);
        }
        // A pass may list only a part of the processes: who still runs is not
        // gone.
        let waiting = self.engine.unseen.waiting().keys();
        let missing: Vec<u32> = (waiting.chain(self.read_programs.read.keys()))
            .filter(|pid| !live.contains(pid) && !self.adapter.source().gone(**pid))
            .copied()
            .collect();
        live.extend(missing);
        self.read_programs.listed(&live);
        self.engine.unseen.listed(&live, start, end);
        self.engine.unseen.forget_old_ends(&BTreeSet::new());
        for pid in unread {
            if pid_is_user_process(self.engine.inputs.proc_root(), pid) {
                let since = self.engine.unseen.earliest_end(pid);
                self.engine.unseen.wait_for(pid, start, since);
            }
        }
    }

    /// The report at the end of the capture: lists the scope once more, for
    /// the programs that started after the last pass.
    pub(crate) fn note_unseen_programs(&mut self) -> bool {
        let (live, lost) = self.engine.user_programs_in_scope();
        self.note_unseen_at_stop(&live, lost)
    }

    /// Names the programs that nobody read, `live_at_stop` being who still
    /// runs. Silent when no pass completed, and the second time. True when it
    /// filed a row.
    pub(crate) fn note_unseen_at_stop(&mut self, live_at_stop: &[u32], stop_lost: usize) -> bool {
        if !self.read_programs.completed_pass
            || std::mem::replace(&mut self.read_programs.said, true)
        {
            return false;
        }
        let scope = self.engine.inputs.scope();
        let target = match scope {
            Scope::Pid(pid) => Some(*pid),
            _ => None,
        };
        // These have a row of their own.
        let looked: BTreeSet<u32> = self.looked_rows.named_pids().into_iter().collect();
        for pid in &looked {
            self.engine.unseen.settle(*pid);
        }
        let (adapter, programs) = (&self.adapter, &self.read_programs);
        let source = adapter.source();
        let read = |_: &UnseenPrograms, pid: u32| {
            target.is_some_and(|target| target != pid)
                || looked.contains(&pid)
                || adapter.live_id(pid).is_some()
                || programs.knows(pid, source.start_time(pid))
        };
        (self.engine.unseen).finish(live_at_stop, read, |pid| {
            !live_at_stop.contains(&pid) && source.gone(pid)
        });
        if stop_lost > 0 {
            self.note_scope_gap(
                "stop-time enumeration incomplete".into(),
                format!(
                    "{stop_lost} /proc member(s) could not be listed at stop; programs that \
                     started late can be missing from the report"
                ),
            );
        }
        let text = self.engine.unseen.report().text();
        let named = text.is_some();
        if let Some(text) = text {
            self.note_scope_gap(UNSEEN_PROGRAMS_SUBJECT.into(), text);
        }
        named || stop_lost > 0
    }
}
