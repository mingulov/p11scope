//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs
//! What an applied pass leaves for the next one, and what it tells the book of
//! the programs that nobody read ([`p11scope_unseen`]), which is the engine's.

use super::*;
use crate::discovery::caller_registry::CallerRecord;
use crate::discovery::scan_pass::{Libraries, MemberOutcome};
use crate::inspect_system::MemberStatus;
use p11scope_unseen::{
    Born, ENDED_PROGRAMS_SUBJECT, LOADED_LAST_SUBJECT, UNSEEN_PROGRAMS_SUBJECT,
    ended_after_read_text, loaded_last_text,
};

/// How long the stop may take to compare what the programs map now with what
/// they mapped at the last look.
const LAST_MAPS_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// One look at the process `pid`: `None` when it is gone.
fn look_at<Source: ProcessSource>(source: &Source, pid: u32) -> Option<Option<Born>> {
    (!source.gone(pid)).then(|| crate::process::born(source.start_time(pid)))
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

    /// The process started another program, whether it has a caller or not.
    pub(super) fn note_unread_start(&mut self, pid: u32, hook_ts_ns: u64) {
        let at = self.record_time(hook_ts_ns);
        let exact = self.leader_exit.clocks_comparable();
        (self.engine.unseen).started(pid, at.unwrap_or(u64::MAX), exact);
    }

    /// The main thread of `pid` ended.
    pub(super) fn note_program_end(&mut self, pid: u32, hook_ts_ns: u64) {
        let Some(at) = self.record_time(hook_ts_ns) else {
            self.engine.unseen.note_end_without_time();
            return;
        };
        self.tell_caller(pid, |record| record.first_seen_ns);
        let exact = self.leader_exit.clocks_comparable();
        (self.engine.unseen).ended(pid, at, exact, BTreeSet::new);
    }

    /// The report shows the program that the caller of `pid` ran when it was
    /// taken in, and not one that the process started later.
    fn tell_caller(&mut self, pid: u32, at: fn(&CallerRecord) -> u64) {
        let record = (self.adapter.live_id(pid)).and_then(|caller| self.adapter.record(caller));
        if let Some(record) = record {
            let born = crate::process::born(record.start_time);
            let at = at(record);
            self.engine.unseen.has_own_row(pid, at, born);
        }
    }

    /// A call made `pid` a caller just now, and its program was looked at after
    /// that. (No clock then: not before the pass began.)
    pub(super) fn shown_as_caller(&mut self, pid: u32) {
        self.tell_caller(pid, |record| record.admitted_ns.max(record.first_seen_ns));
    }

    /// Another row names the program that `pid` started at `hook_ts_ns`.
    pub(super) fn note_start_has_own_row(&mut self, pid: u32, hook_ts_ns: u64) {
        let at = self.record_time(hook_ts_ns).unwrap_or(u64::MAX);
        self.engine.unseen.has_own_row(pid, at, None);
    }

    /// Tells the book what the applied pass listed and read. A pass over a
    /// cgroup (`taken`) read only those it took and those whose files others
    /// had: the rest waits.
    fn note_read_programs(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        taken: Option<&BTreeSet<u32>>,
    ) {
        let start = catalog.collection_start_ns;
        let mut live = BTreeSet::new();
        let mut unread = Vec::new();
        for process in &catalog.processes {
            if matches!(process.status, MemberStatus::Exited) {
                continue;
            }
            let pid = process.pid;
            live.insert(pid);
            if taken.is_none_or(|taken| taken.contains(&pid)) || catalog.seen.covered.contains(&pid)
            {
                let at = catalog.read_ns.get(&pid).copied().or(start);
                (self.engine.unseen).read(pid, at.unwrap_or(0), born_of(process));
            } else {
                unread.push(process);
            }
        }
        let source = self.adapter.source();
        let whole = !catalog.seen.part_of_scope;
        (self.engine.unseen).listed(
            &live,
            start,
            catalog.collection_end_ns,
            whole,
            |pid| look_at(source, pid),
            BTreeSet::new,
        );
        self.note_unread_members(unread, start);
    }

    /// Processes that a pass listed from `start` on and did not read.
    pub(super) fn note_unread_members<'a>(
        &mut self,
        unread: impl IntoIterator<Item = &'a crate::inspect_system::ProcessRecord>,
        start: Option<u64>,
    ) {
        for process in unread {
            if pid_is_user_process(self.engine.inputs.proc_root(), process.pid) {
                (self.engine.unseen).arrived(process.pid, start, born_of(process));
            }
        }
    }

    /// How many running programs loaded a library after their last scan. No
    /// look follows, so it is in no row.
    fn loaded_after_the_last_look(&self, live: &[u32]) -> u64 {
        let until = crate::clock::now() + LAST_MAPS_LIMIT;
        let before = self.looked_rows.libraries();
        let loaded = live.iter().filter(|pid| {
            before.get(pid).is_some_and(|before| {
                crate::clock::now() < until
                    && Libraries::now(**pid).is_some_and(|now| now.has_more_than(before))
            })
        });
        loaded.count() as u64
    }

    /// The report at the end of the capture: lists the scope once more, for
    /// the programs that started after the last pass.
    pub(crate) fn note_unseen_programs(&mut self) -> bool {
        let (live, lost) = self.engine.user_programs_in_scope();
        self.note_unseen_at_stop(&live, lost)
    }

    /// Names the programs that nobody read, `live_at_stop` being who is still
    /// listed. Silent when no pass completed (another row says so), and the
    /// second time. True when it filed a row.
    pub(crate) fn note_unseen_at_stop(&mut self, live_at_stop: &[u32], stop_lost: usize) -> bool {
        if !self.engine.unseen.has_list() || self.engine.unseen.is_finished() {
            return false;
        }
        let mut live = live_at_stop.to_vec();
        if let Scope::Pid(target) = self.engine.inputs.scope() {
            live.retain(|pid| pid == target);
        }
        let now = crate::attach::monotonic_ns().unwrap_or(u64::MAX);
        for pid in self.looked_rows.named_pids() {
            // The row speaks for what the process ran last, also when it has
            // ended since.
            if self.engine.unseen.is_known(pid) {
                self.engine.unseen.last_has_own_row(pid);
            } else {
                self.engine.unseen.has_own_row(pid, now, None);
            }
        }
        for pid in &live {
            self.tell_caller(*pid, |record| record.first_seen_ns);
        }
        let source = self.adapter.source();
        (self.engine.unseen).finish(&live, |pid| look_at(source, pid));
        if stop_lost > 0 {
            self.note_scope_gap(
                "stop-time enumeration incomplete".into(),
                format!(
                    "{stop_lost} /proc member(s) could not be listed at stop; programs that \
                     started late can be missing from the report"
                ),
            );
        }
        let overflow = (self.engine.unseen.new_overflow()).then(|| ENDS_OVERFLOW_REASON.into());
        let text = self.engine.unseen.report().text();
        let named = text.is_some();
        for reason in text.into_iter().chain(overflow) {
            self.note_scope_gap(UNSEEN_PROGRAMS_SUBJECT.into(), reason);
        }
        let ended = self.engine.unseen.ended_after_read();
        if ended > 0 {
            // Until `inventory` has hooks on the loader, only the next look
            // finds a library, and these had none.
            let reason = ended_after_read_text(ended);
            self.note_scope_gap(ENDED_PROGRAMS_SUBJECT.into(), reason);
        }
        let loaded = self.loaded_after_the_last_look(&live);
        if loaded > 0 {
            self.note_scope_gap(LOADED_LAST_SUBJECT.into(), loaded_last_text(loaded));
        }
        named || stop_lost > 0 || ended > 0 || loaded > 0
    }
}

/// When the process of this record started.
fn born_of(process: &crate::inspect_system::ProcessRecord) -> Option<Born> {
    let generation = process.generation.as_ref();
    crate::process::born(generation.and_then(|member| member.start_time))
}
